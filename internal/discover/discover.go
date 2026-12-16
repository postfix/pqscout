package discover

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/portscan"
)

var fqdnRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

type Options struct {
	Domains             []string
	Ports               []int
	IncludeQUIC         bool
	PortScanner         string // "builtin" (default) | "naabu"
	PortScanRate        int
	PortScanConcurrency int
	PortScanTimeout     time.Duration
	DNSServers          []string
	DNSConcurrency      int
	Progress            io.Writer

	// Optional test hooks.
	EnumerateFunc func(ctx context.Context, domain string) ([]string, string, error)
	ResolveFunc   func(ctx context.Context, hosts []string) (map[string][]string, string, error)
	PortScanFunc  func(ctx context.Context, ips []string, cfg portscan.Config) (map[string][]int, error)
}

type Stats struct {
	SubdomainsFound int
	ResolvedNames   int // unique names with at least one public IP (LiveHosts counts host-IP mappings)
	LiveHosts       int
	UniquePublicIPs int
	// IPsWithOpenPorts counts IPs with at least one open scanned port.
	IPsWithOpenPorts int
	OpenEndpoints    int
}

func logProgress(w io.Writer, format string, args ...any) {
	if w != nil {
		_, _ = fmt.Fprintf(w, "[discover] "+format+"\n", args...)
	}
}

// Run executes the end-to-end perimeter discovery pipeline for opts.Domains:
// 1. Subdomain enumeration (subfinder if available, else built-in parallel CT/passive HTTP)
// 2. High-concurrency DNS resolution (dnsx if available, else direct 1.1.1.1/8.8.8.8 Go resolver)
// 3. Lightweight rate-limited TCP connect port scan on PQC ports only (no nmap -sV flooding)
// 4. Target expansion back to per-SNI pqscout targets.
func Run(ctx context.Context, opts Options) ([]model.Target, Stats, error) {
	var stats Stats
	if len(opts.Domains) == 0 {
		return nil, stats, fmt.Errorf("no domains specified")
	}

	enumFn := opts.EnumerateFunc
	if enumFn == nil {
		enumFn = EnumerateSubdomains
	}
	resolveFn := opts.ResolveFunc
	if resolveFn == nil {
		resolveFn = func(ctx context.Context, hosts []string) (map[string][]string, string, error) {
			return ResolveHostsWithConcurrency(ctx, hosts, opts.DNSConcurrency, opts.DNSServers)
		}
	}
	scanFn := opts.PortScanFunc
	if scanFn == nil {
		scanFn = portscan.Scan
	}

	hostSet := make(map[string]struct{})
	for _, rawDomain := range opts.Domains {
		domain := normalizeDomain(rawDomain)
		if domain == "" {
			return nil, stats, fmt.Errorf("invalid domain %q", rawDomain)
		}
		logProgress(opts.Progress, "enumerating subdomains for %s...", domain)
		hosts, backend, err := enumFn(ctx, domain)
		if err != nil {
			logProgress(opts.Progress, "subdomain enumeration warning for %s (%s): %v", domain, backend, err)
		} else {
			logProgress(opts.Progress, "%s returned %d hostname(s) for %s", backend, len(hosts), domain)
		}
		for _, h := range hosts {
			hostSet[h] = struct{}{}
		}
		hostSet[domain] = struct{}{}
	}

	allHosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		allHosts = append(allHosts, h)
	}
	slices.Sort(allHosts)
	stats.SubdomainsFound = len(allHosts)

	logProgress(opts.Progress, "resolving %d hostname(s)...", len(allHosts))
	ipToHosts, dnsBackend, err := resolveFn(ctx, allHosts)
	if err != nil {
		return nil, stats, fmt.Errorf("DNS resolution failed: %w", err)
	}

	liveCount := 0
	resolvedNames := make(map[string]struct{})
	uniqueIPs := make([]string, 0, len(ipToHosts))
	for ip, hs := range ipToHosts {
		uniqueIPs = append(uniqueIPs, ip)
		liveCount += len(hs)
		for _, h := range hs {
			resolvedNames[h] = struct{}{}
		}
	}
	stats.ResolvedNames = len(resolvedNames)
	slices.Sort(uniqueIPs)
	stats.LiveHosts = liveCount
	stats.UniquePublicIPs = len(uniqueIPs)
	logProgress(opts.Progress, "%s resolved %d of %d name(s) (%d do not resolve), %d host-IP mapping(s) across %d unique public IP(s)",
		dnsBackend, stats.ResolvedNames, len(allHosts), len(allHosts)-stats.ResolvedNames, liveCount, len(uniqueIPs))

	if len(uniqueIPs) == 0 {
		return nil, stats, nil
	}

	ports := opts.Ports
	if len(ports) == 0 {
		ports = portscan.DefaultPQCPorts
	}
	backend := opts.PortScanner
	if backend == "" {
		backend = "builtin"
	}
	rate := opts.PortScanRate
	if rate == 0 {
		rate = 500
	}
	conc := opts.PortScanConcurrency
	if conc <= 0 {
		conc = 100
	}
	timeout := opts.PortScanTimeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	logProgress(opts.Progress, "port-scanning %d unique IP(s) across %d PQC port(s) using %s (rate=%d/s)...",
		len(uniqueIPs), len(ports), backend, rate)
	openByIP, err := scanFn(ctx, uniqueIPs, portscan.Config{
		Ports:       ports,
		Concurrency: conc,
		Timeout:     timeout,
		RateLimit:   rate,
		Backend:     backend,
	})
	if err != nil {
		return nil, stats, fmt.Errorf("port scan failed: %w", err)
	}

	for _, open := range openByIP {
		if len(open) > 0 {
			stats.IPsWithOpenPorts++
		}
	}
	targets := ExpandTargets(ipToHosts, openByIP, opts.IncludeQUIC)
	stats.OpenEndpoints = len(targets)
	logProgress(opts.Progress, "%d IP(s) have an open port; discovered %d scannable PQC endpoint(s)", stats.IPsWithOpenPorts, len(targets))
	return targets, stats, nil
}

// ExpandTargets converts (ip -> hostnames) and (ip -> open TCP ports) into deduplicated
// pqscout Targets with proper protocol mapping and SNI assignment.
func ExpandTargets(ipToHosts map[string][]string, openByIP map[string][]int, includeQUIC bool) []model.Target {
	ips := make([]string, 0, len(openByIP))
	for ip := range openByIP {
		ips = append(ips, ip)
	}
	slices.Sort(ips)

	type targetKey struct {
		host     string
		port     int
		protocol model.Protocol
		sni      string
	}
	seen := make(map[targetKey]struct{})
	var out []model.Target

	add := func(t model.Target) {
		k := targetKey{host: t.Host, port: t.Port, protocol: t.Protocol, sni: t.SNI}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		out = append(out, t)
	}

	for _, ip := range ips {
		hosts := ipToHosts[ip]
		slices.Sort(hosts)
		ports := append([]int(nil), openByIP[ip]...)
		slices.Sort(ports)

		for _, port := range ports {
			proto, ok := MapTCPPortToProtocol(port)
			if !ok {
				continue
			}

			// Protocols without SNI (SSH, OpenVPN-TCP): scan once per unique IP.
			if proto == model.ProtocolSSH || proto == model.ProtocolOpenVPNTCP {
				add(model.Target{
					Host:     ip,
					Port:     port,
					Protocol: proto,
					Source:   "discover",
				})
				continue
			}

			// TLS/STARTTLS protocols: expand per hostname so SNI & vhost certs are inspected.
			if len(hosts) == 0 {
				add(model.Target{
					Host:         ip,
					Port:         port,
					Protocol:     proto,
					Source:       "discover",
					InitWarnings: []string{"missing_sni_hostname"},
				})
				continue
			}
			for _, h := range hosts {
				add(model.Target{
					Host:     ip,
					Port:     port,
					Protocol: proto,
					SNI:      h,
					Source:   "discover",
				})
				if includeQUIC && port == 443 {
					add(model.Target{
						Host:     ip,
						Port:     443,
						Protocol: model.ProtocolQUIC,
						SNI:      h,
						Source:   "discover",
					})
				}
			}
		}
	}
	return out
}

// MapTCPPortToProtocol maps a discovered open TCP port to the corresponding pqscout protocol.
func MapTCPPortToProtocol(port int) (model.Protocol, bool) {
	switch port {
	case 21:
		return model.ProtocolFTP, true
	case 22:
		return model.ProtocolSSH, true
	case 25, 587:
		return model.ProtocolSMTP, true
	case 110:
		return model.ProtocolPOP3, true
	case 143:
		return model.ProtocolIMAP, true
	case 389:
		return model.ProtocolLDAP, true
	case 443, 465, 636, 990, 993, 995, 8443:
		return model.ProtocolTLS, true
	case 1194:
		return model.ProtocolOpenVPNTCP, true
	default:
		return "", false
	}
}

// FindBinary searches PATH and ~/go/bin for a CLI tool (e.g., subfinder, dnsx).
func FindBinary(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, "go", "bin", name)
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

// EnumerateSubdomains discovers subdomains using subfinder when installed, falling back
// to built-in parallel passive CT/DNS HTTP sources.
func EnumerateSubdomains(ctx context.Context, domain string) ([]string, string, error) {
	if sf := FindBinary("subfinder"); sf != "" {
		cmdCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cmdCtx, sf, "-d", domain, "-silent")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil || stdout.Len() > 0 {
			hosts := ParseSubdomainText(stdout.String(), domain)
			if len(hosts) > 0 {
				return hosts, "subfinder", nil
			}
		}
	}

	hosts, err := enumerateBuiltinHTTP(ctx, domain)
	return hosts, "builtin-ct", err
}

func enumerateBuiltinHTTP(ctx context.Context, domain string) ([]string, error) {
	qDom := url.QueryEscape(domain)
	urls := []string{
		"https://api.certspotter.com/v1/issuances?domain=" + qDom + "&include_subdomains=true&expand=dns_names",
		"https://crt.sh/?q=" + url.QueryEscape("%."+domain) + "&output=json&exclude=expired&deduplicate=Y",
		"https://urlscan.io/api/v1/search/?q=domain:" + qDom + "&size=10000",
		"https://api.hackertarget.com/hostsearch/?q=" + qDom,
	}

	var mu sync.Mutex
	found := make(map[string]struct{})
	var lastErr error
	anyOK := false

	var wg sync.WaitGroup
	for _, u := range urls {
		wg.Add(1)
		go func(targetURL string) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "pqscout (+https://github.com/postfix/pqscout)")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				mu.Lock()
				lastErr = err
				mu.Unlock()
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				mu.Lock()
				lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
				mu.Unlock()
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
			if err != nil {
				return
			}
			hosts := ParseSubdomainText(string(body), domain)
			mu.Lock()
			anyOK = true
			for _, h := range hosts {
				found[h] = struct{}{}
			}
			mu.Unlock()
		}(u)
	}
	wg.Wait()

	out := make([]string, 0, len(found))
	for h := range found {
		out = append(out, h)
	}
	slices.Sort(out)
	if !anyOK && lastErr != nil {
		return out, lastErr
	}
	return out, nil
}

// ParseSubdomainText extracts deduplicated, validated FQDNs belonging to rootDomain
// from plain text, CSV (host,ip), or CT/urlscan JSON responses.
func ParseSubdomainText(raw, rootDomain string) []string {
	root := normalizeDomain(rootDomain)
	if root == "" {
		return nil
	}
	found := make(map[string]struct{})
	consider := func(candidate string) {
		// Unescape literal JSON newline/tab sequences (e.g. crt.sh name_value).
		candidate = strings.NewReplacer(`\n`, "\n", `\r`, "\n", `\t`, "\n").Replace(candidate)
		for _, line := range strings.Split(candidate, "\n") {
			// Handle CSV "host,ip" lines (e.g. hackertarget hostsearch).
			token, _, _ := strings.Cut(line, ",")
			h := strings.TrimRight(strings.ToLower(strings.TrimSpace(token)), ".")
			h = strings.TrimPrefix(h, "*.")
			if h == "" || strings.ContainsAny(h, "*@ \t") {
				continue
			}
			if (h == root || strings.HasSuffix(h, "."+root)) && fqdnRe.MatchString(h) {
				found[h] = struct{}{}
			}
		}
	}

	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var walk func(v any)
		walk = func(v any) {
			switch x := v.(type) {
			case string:
				consider(x)
			case []any:
				for _, item := range x {
					walk(item)
				}
			case map[string]any:
				for _, val := range x {
					walk(val)
				}
			}
		}
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			walk(parsed)
		} else {
			// Line-delimited JSON or mixed text: split on quotes/newlines.
			for _, part := range strings.FieldsFunc(trimmed, func(r rune) bool {
				return r == '\n' || r == '\r' || r == '"' || r == '\''
			}) {
				consider(part)
			}
		}
	} else {
		for _, line := range strings.Split(raw, "\n") {
			lineTrim := strings.TrimSpace(line)
			if strings.HasPrefix(lineTrim, "{") && strings.HasSuffix(lineTrim, "}") {
				var obj map[string]any
				if err := json.Unmarshal([]byte(lineTrim), &obj); err == nil {
					for _, val := range obj {
						if s, ok := val.(string); ok {
							consider(s)
						}
					}
					continue
				}
			}
			consider(lineTrim)
		}
	}

	out := make([]string, 0, len(found))
	for h := range found {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// ResolveHosts resolves hostnames to globally routable public IPs using dnsx when
// installed, falling back to a high-concurrency pure-Go UDP DNS resolver (1.1.1.1 / 8.8.8.8).
func ResolveHosts(ctx context.Context, hosts []string, dnsServers ...string) (map[string][]string, string, error) {
	return ResolveHostsWithConcurrency(ctx, hosts, 0, dnsServers)
}

// ResolveHostsWithConcurrency is ResolveHosts with an explicit in-flight query cap.
// dnsConcurrency <= 0 selects the default (200). Lower it on VPN/split-tunnel links
// where a 200-query burst at UDP/53 would itself be flagged as abuse.
func ResolveHostsWithConcurrency(ctx context.Context, hosts []string, dnsConcurrency int, dnsServers []string) (map[string][]string, string, error) {
	if len(hosts) == 0 {
		return map[string][]string{}, "none", nil
	}

	if dnsxBin := FindBinary("dnsx"); dnsxBin != "" {
		ipMap, err := resolveWithDNSX(ctx, dnsxBin, hosts, dnsServers, dnsConcurrency)
		if err == nil {
			return ipMap, "dnsx", nil
		}
	}

	ipMap := resolveBuiltinDNS(ctx, hosts, dnsServers, dnsConcurrency)
	return ipMap, "builtin-dns", nil
}

type dnsxRecord struct {
	Host string   `json:"host"`
	A    []string `json:"a"`
	AAAA []string `json:"aaaa"`
}

func resolveWithDNSX(ctx context.Context, bin string, hosts []string, dnsServers []string, dnsConcurrency int) (map[string][]string, error) {
	threads := 200
	if dnsConcurrency > 0 {
		threads = dnsConcurrency
	}
	args := []string{"-a", "-resp", "-json", "-silent", "-t", strconv.Itoa(threads)}
	if len(dnsServers) > 0 {
		args = append(args, "-r", strings.Join(dnsServers, ","))
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(strings.Join(hosts, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && stdout.Len() == 0 {
		return nil, fmt.Errorf("dnsx failed: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return ParseDNSXJSON(&stdout), nil
}

// ParseDNSXJSON parses newline-delimited JSON output from `dnsx -a -resp -json -silent`
// into a map of public IP -> sorted unique hostnames.
func ParseDNSXJSON(r io.Reader) map[string][]string {
	ipHostSet := make(map[string]map[string]struct{})
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec dnsxRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		host := strings.TrimRight(strings.ToLower(strings.TrimSpace(rec.Host)), ".")
		if host == "" {
			continue
		}
		for _, ipStr := range append(rec.A, rec.AAAA...) {
			addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !IsGlobalPublicIP(addr) {
				continue
			}
			ipKey := addr.String()
			if ipHostSet[ipKey] == nil {
				ipHostSet[ipKey] = make(map[string]struct{})
			}
			ipHostSet[ipKey][host] = struct{}{}
		}
	}

	out := make(map[string][]string, len(ipHostSet))
	for ip, set := range ipHostSet {
		hs := make([]string, 0, len(set))
		for h := range set {
			hs = append(hs, h)
		}
		slices.Sort(hs)
		out[ip] = hs
	}
	return out
}

func resolveBuiltinDNS(ctx context.Context, hosts []string, dnsServers []string, dnsConcurrency int) map[string][]string {
	// Use direct UDP resolvers to avoid systemd-resolved stub bottlenecks on thousands of hosts.
	// Operator-supplied --dns-servers take precedence (required on split-tunnel/VPN networks
	// where egress UDP/53 to public resolvers is blocked by an edge firewall).
	resolvers := []string{"1.1.1.1:53", "8.8.8.8:53"}
	if len(dnsServers) > 0 {
		resolvers = make([]string, 0, len(dnsServers))
		for _, srv := range dnsServers {
			if _, _, err := net.SplitHostPort(srv); err != nil {
				srv = net.JoinHostPort(srv, "53")
			}
			resolvers = append(resolvers, srv)
		}
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			var err error
			for _, srv := range resolvers {
				var conn net.Conn
				conn, err = d.DialContext(dialCtx, "udp", srv)
				if err == nil {
					return conn, nil
				}
			}
			return nil, err
		},
	}

	var mu sync.Mutex
	ipHostSet := make(map[string]map[string]struct{})
	jobs := make(chan string, min(len(hosts), 512))
	go func() {
		defer close(jobs)
		for _, h := range hosts {
			select {
			case jobs <- h:
			case <-ctx.Done():
				return
			}
		}
	}()

	maxWorkers := dnsConcurrency
	if maxWorkers <= 0 {
		maxWorkers = 200
	}
	workers := min(maxWorkers, len(hosts))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				if ctx.Err() != nil {
					return
				}
				qCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				addrs, err := r.LookupNetIP(qCtx, "ip4", h)
				cancel()
				if err != nil || len(addrs) == 0 {
					continue
				}
				mu.Lock()
				for _, addr := range addrs {
					addr = addr.Unmap()
					if !IsGlobalPublicIP(addr) {
						continue
					}
					ipKey := addr.String()
					if ipHostSet[ipKey] == nil {
						ipHostSet[ipKey] = make(map[string]struct{})
					}
					ipHostSet[ipKey][h] = struct{}{}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	out := make(map[string][]string, len(ipHostSet))
	for ip, set := range ipHostSet {
		hs := make([]string, 0, len(set))
		for h := range set {
			hs = append(hs, h)
		}
		slices.Sort(hs)
		out[ip] = hs
	}
	return out
}

// IsGlobalPublicIP returns true only for globally routable unicast public IP addresses.
func IsGlobalPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.IsGlobalUnicast() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// Exclude CGNAT 100.64.0.0/10 and documentation ranges only if private; keep 192.0.2.0/24 etc. usable in tests.
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if cgnat.Contains(addr) {
		return false
	}
	return true
}

func normalizeDomain(raw string) string {
	d := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), ".")
	d = strings.TrimPrefix(d, "*.")
	if !fqdnRe.MatchString(d) {
		return ""
	}
	return d
}
