package portscan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultPQCPorts are the 15 TCP ports relevant to pqscout's PQC perimeter assessment:
// FTP(21), SSH(22), SMTP(25/587), POP3(110), IMAP(143), LDAP(389), HTTPS(443/8443),
// SMTPS(465), LDAPS(636), FTPS(990), IMAPS(993), POP3S(995), OpenVPN-TCP(1194).
var DefaultPQCPorts = []int{
	21, 22, 25, 110, 143, 389, 443, 465, 587, 636, 990, 993, 995, 1194, 8443,
}

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type Config struct {
	Ports       []int
	Concurrency int
	Timeout     time.Duration
	RateLimit   int    // max dials per second (0 = unlimited; default 500 to avoid flooding)
	Backend     string // "builtin" (default pure-Go TCP connect) | "naabu"
	Dialer      DialFunc
}

// ParsePorts parses a comma-separated port list (e.g. "22,443,8443") into a sorted,
// deduplicated slice of valid TCP ports.
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return append([]int(nil), DefaultPQCPorts...), nil
	}
	seen := make(map[int]struct{})
	var out []int
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", tok)
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid ports in %q", spec)
	}
	slices.Sort(out)
	return out, nil
}

// Scan checks which TCP ports are open on each unique IP in ips using a lightweight,
// rate-limited TCP connect scan (zero service-probe banners, no nmap -sV flooding).
func Scan(ctx context.Context, ips []string, cfg Config) (map[string][]int, error) {
	if len(ips) == 0 {
		return map[string][]int{}, nil
	}
	ports := cfg.Ports
	if len(ports) == 0 {
		ports = DefaultPQCPorts
	}
	if cfg.Backend == "naabu" {
		return scanNaabu(ctx, ips, ports, cfg)
	}
	return scanBuiltin(ctx, ips, ports, cfg), nil
}

func scanBuiltin(ctx context.Context, ips []string, ports []int, cfg Config) map[string][]int {
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 100
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	dialer := cfg.Dialer
	if dialer == nil {
		d := &net.Dialer{Timeout: timeout}
		dialer = d.DialContext
	}

	type job struct {
		ip   string
		port int
	}

	totalJobs := len(ips) * len(ports)
	jobs := make(chan job, min(totalJobs, concurrency*2))

	var rateCh <-chan time.Time
	var ticker *time.Ticker
	if cfg.RateLimit > 0 {
		interval := time.Second / time.Duration(cfg.RateLimit)
		if interval < time.Microsecond {
			interval = time.Microsecond
		}
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		rateCh = ticker.C
	}

	go func() {
		defer close(jobs)
		// Iterate ports outer, IPs inner to spread probes across hosts instead of
		// bursting all 15 ports at a single IP simultaneously.
		for _, port := range ports {
			for _, ip := range ips {
				if rateCh != nil {
					select {
					case <-rateCh:
					case <-ctx.Done():
						return
					}
				}
				select {
				case jobs <- job{ip: ip, port: port}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	var mu sync.Mutex
	open := make(map[string][]int)

	workers := min(concurrency, totalJobs)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				dialCtx, cancel := context.WithTimeout(ctx, timeout)
				conn, err := dialer(dialCtx, "tcp", net.JoinHostPort(j.ip, strconv.Itoa(j.port)))
				cancel()
				if err == nil && conn != nil {
					_ = conn.Close()
					mu.Lock()
					open[j.ip] = append(open[j.ip], j.port)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	for ip := range open {
		slices.Sort(open[ip])
	}
	return open
}

// FindNaabu locates the naabu binary in PATH or ~/go/bin.
func FindNaabu() string {
	if p, err := exec.LookPath("naabu"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, "go", "bin", "naabu")
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func scanNaabu(ctx context.Context, ips []string, ports []int, cfg Config) (map[string][]int, error) {
	bin := FindNaabu()
	if bin == "" {
		return nil, fmt.Errorf("naabu binary not found in PATH or ~/go/bin")
	}

	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	rate := cfg.RateLimit
	if rate <= 0 {
		rate = 500
	}
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 50
	}
	timeoutMS := int(cfg.Timeout.Milliseconds())
	if timeoutMS <= 0 {
		timeoutMS = 1500
	}

	// Strictly connect scan (-s c) on only the configured PQC ports, no nmap (-nmap-cli).
	args := []string{
		"-s", "c",
		"-silent",
		"-no-color",
		"-p", strings.Join(portStrs, ","),
		"-rate", strconv.Itoa(rate),
		"-c", strconv.Itoa(concurrency),
		"-timeout", strconv.Itoa(timeoutMS),
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(strings.Join(ips, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && stdout.Len() == 0 {
		return nil, fmt.Errorf("naabu failed: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}

	return ParseNaabuOutput(&stdout), nil
}

// ParseNaabuOutput parses "host:port" lines produced by naabu -silent.
func ParseNaabuOutput(r *bytes.Buffer) map[string][]int {
	open := make(map[string][]int)
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(line)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		key := host + ":" + portStr
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		open[host] = append(open[host], port)
	}
	for ip := range open {
		slices.Sort(open[ip])
	}
	return open
}
