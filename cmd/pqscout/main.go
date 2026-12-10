package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/dtlsprobe"
	"github.com/postfix/pqscout/internal/ikeprobe"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/openvpnprobe"
	"github.com/postfix/pqscout/internal/policy"
	"github.com/postfix/pqscout/internal/quicprobe"
	"github.com/postfix/pqscout/internal/report"
	"github.com/postfix/pqscout/internal/scanner"
	"github.com/postfix/pqscout/internal/sshprobe"
	"github.com/postfix/pqscout/internal/targets"
	"github.com/postfix/pqscout/internal/tlsprobe"
)

const maxCABundleBytes = 1 << 20 // 1 MiB

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type cliOptions struct {
	targetsFile      string
	nmapXMLFile      string
	policyName       string
	policyFile       string
	caBundle         string
	ehloHost         string
	format           string
	jsonOut          string
	mdOut            string
	concurrency      int
	perHostDelay     time.Duration
	timeout          time.Duration
	targetTimeout    time.Duration
	maxProbesPerHost int
	failOnWarn       bool
	showVersion      bool
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opts, positional, code, done := parseFlags(args, stderr)
	if done {
		return code
	}

	if opts.showVersion {
		_, _ = fmt.Fprintln(stdout, version)
		return 0
	}

	if err := validateOptions(opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 3
	}

	loadRes, err := targets.Load(positional, opts.targetsFile, opts.nmapXMLFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error loading targets: %v\n", err)
		return 3
	}

	pol, err := policy.Load(opts.policyName, opts.policyFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error loading policy: %v\n", err)
		return 3
	}

	var rootPool *x509.CertPool
	if opts.caBundle != "" {
		rootPool, err = loadCABundle(opts.caBundle)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error loading CA bundle: %v\n", err)
			return 3
		}
	}

	tlsProber := tlsprobe.NewProber(rootPool, opts.ehloHost)
	sshProber := sshprobe.NewProber()
	ikeProber := ikeprobe.NewProber()
	quicProber := quicprobe.NewProber(rootPool)
	dtlsProber := dtlsprobe.NewProber(rootPool)
	ovpnProber := openvpnprobe.NewProber(rootPool)
	probers := map[model.Protocol]model.Prober{
		model.ProtocolTLS:        tlsProber,
		model.ProtocolSMTP:       tlsProber,
		model.ProtocolIMAP:       tlsProber,
		model.ProtocolPOP3:       tlsProber,
		model.ProtocolLDAP:       tlsProber,
		model.ProtocolFTP:        tlsProber,
		model.ProtocolSSH:        sshProber,
		model.ProtocolIKE:        ikeProber,
		model.ProtocolIKENATT:    ikeProber,
		model.ProtocolQUIC:       quicProber,
		model.ProtocolDTLS:       dtlsProber,
		model.ProtocolOpenVPN:    ovpnProber,
		model.ProtocolOpenVPNTCP: ovpnProber,
	}

	cfg := scanner.Config{
		Concurrency:      opts.concurrency,
		PerHostDelay:     opts.perHostDelay,
		ProbeTimeout:     opts.timeout,
		TargetTimeout:    opts.targetTimeout,
		MaxProbesPerHost: opts.maxProbesPerHost,
	}

	scanStart := time.Now().UTC()
	endpoints := scanner.NewRunner(cfg, probers).Run(ctx, loadRes.Targets)
	if ctx.Err() != nil {
		_, _ = fmt.Fprintf(stderr, "scan cancelled: %v\n", ctx.Err())
		return 2
	}

	scanReport := buildReport(scanStart, loadRes.SkippedNmapPorts, len(loadRes.Targets), pol, endpoints)

	if opts.jsonOut != "" {
		if err := writeReportFile(opts.jsonOut, func(w io.Writer) error {
			return report.WriteJSON(w, scanReport)
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing JSON report %q: %v\n", opts.jsonOut, err)
			return 3
		}
	}
	if opts.mdOut != "" {
		if err := writeReportFile(opts.mdOut, func(w io.Writer) error {
			return report.WriteMarkdown(w, scanReport)
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing Markdown report %q: %v\n", opts.mdOut, err)
			return 3
		}
	}

	if err := renderStdout(stdout, opts.format, scanReport); err != nil {
		_, _ = fmt.Fprintf(stderr, "error rendering %s output: %v\n", opts.format, err)
		return 3
	}

	return exitCodeForEndpoints(scanReport.Endpoints, opts.failOnWarn)
}

func buildReport(scanStart time.Time, skippedNmapPorts, targetsTotal int, pol policy.Policy, endpoints []model.EndpointResult) model.ScanReport {
	now := time.Now().UTC()
	summary := model.Summary{
		Total:            len(endpoints),
		Overall:          model.NewStatusCounts(),
		KEXHNDL:          model.NewStatusCounts(),
		AuthLifetime:     model.NewStatusCounts(),
		ClassicalHygiene: model.NewStatusCounts(),
		Risk:             model.NewRiskCounts(),
	}

	for i := range endpoints {
		endpoints[i].Grade = policy.Evaluate(endpoints[i], pol, now)
		if endpoints[i].Error != nil {
			summary.Errored++
		}
		if endpoints[i].ProbesTruncated {
			summary.Truncated++
		}
		summary.Overall[endpoints[i].Grade.Overall]++
		summary.KEXHNDL[endpoints[i].Grade.KEXHNDL.Status]++
		summary.AuthLifetime[endpoints[i].Grade.AuthLifetime.Status]++
		summary.ClassicalHygiene[endpoints[i].Grade.ClassicalHygiene.Status]++
		riskLevel := endpoints[i].Grade.Risk.Level
		if riskLevel == "" {
			riskLevel = model.RiskUnknown
		}
		summary.Risk[riskLevel]++
	}

	return model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata: model.ScanMetadata{
			ToolVersion:      version,
			ScannedAt:        scanStart,
			DurationMS:       time.Since(scanStart).Milliseconds(),
			PolicyName:       pol.Name,
			PolicyBase:       pol.Base,
			TargetsTotal:     targetsTotal,
			SkippedNmapPorts: skippedNmapPorts,
		},
		Summary:   summary,
		Endpoints: endpoints,
	}
}

func renderStdout(w io.Writer, format string, scanReport model.ScanReport) error {
	switch format {
	case "table":
		return report.WriteTable(w, scanReport)
	case "markdown":
		return report.WriteMarkdown(w, scanReport)
	case "json":
		return report.WriteJSON(w, scanReport)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func exitCodeForEndpoints(endpoints []model.EndpointResult, failOnWarn bool) int {
	hasPolicyFailure := false
	for _, ep := range endpoints {
		if ep.Error != nil || ep.ProbesTruncated {
			return 2
		}
		switch ep.Grade.Overall {
		case model.GradeFail, model.GradeUnknown:
			hasPolicyFailure = true
		case model.GradeWarn:
			if failOnWarn {
				hasPolicyFailure = true
			}
		}
	}
	if hasPolicyFailure {
		return 1
	}
	return 0
}

func writeReportFile(outPath string, render func(io.Writer) error) error {
	dir := filepath.Dir(outPath)
	base := filepath.Base(outPath)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	bw := bufio.NewWriter(tmp)
	if err := render(bw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func parseFlags(args []string, stderr io.Writer) (cliOptions, []string, int, bool) {
	var opts cliOptions
	fs := flag.NewFlagSet("pqscout", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&opts.targetsFile, "targets", "", "Path to target list file")
	fs.StringVar(&opts.nmapXMLFile, "nmap-xml", "", "Path to nmap XML output file")
	fs.StringVar(&opts.policyName, "policy", "nist", "Built-in policy profile (nist, cnsa2, bsi-anssi)")
	fs.StringVar(&opts.policyFile, "policy-file", "", "Path to custom YAML/JSON policy override file")
	fs.StringVar(&opts.caBundle, "ca-bundle", "", "Path to PEM CA bundle replacing system roots")
	fs.StringVar(&opts.ehloHost, "ehlo-host", "pqscout.local", "FQDN sent in SMTP EHLO")
	fs.StringVar(&opts.format, "format", "table", "Stdout output format (table, markdown, json)")
	fs.StringVar(&opts.jsonOut, "json-out", "", "Optional file path for JSON report")
	fs.StringVar(&opts.mdOut, "md-out", "", "Optional file path for Markdown report")
	fs.IntVar(&opts.concurrency, "concurrency", 16, "Max concurrent target lanes")
	fs.DurationVar(&opts.perHostDelay, "per-host-delay", 25*time.Millisecond, "Minimum delay between probes to the same IP")
	fs.DurationVar(&opts.timeout, "timeout", 5*time.Second, "Per-probe dial and I/O timeout")
	fs.DurationVar(&opts.targetTimeout, "target-timeout", 60*time.Second, "Total scan timeout per target after lane acquisition")
	fs.IntVar(&opts.maxProbesPerHost, "max-probes-per-host", 120, "Maximum probes sent per target")
	fs.BoolVar(&opts.failOnWarn, "fail-on-warn", false, "Exit 1 when any endpoint has overall grade warn")
	fs.BoolVar(&opts.showVersion, "version", false, "Print version and exit")

	var positional []string
	remaining := args
	for len(remaining) > 0 {
		if err := fs.Parse(remaining); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return opts, nil, 0, true
			}
			return opts, nil, 3, true
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if idx := len(remaining) - len(rest) - 1; idx >= 0 && remaining[idx] == "--" {
			positional = append(positional, rest...)
			break
		}
		positional = append(positional, rest[0])
		remaining = rest[1:]
	}
	return opts, positional, 0, false
}

func validateOptions(opts cliOptions) error {
	switch opts.format {
	case "table", "markdown", "json":
	default:
		return fmt.Errorf("invalid --format %q: must be table, markdown, or json", opts.format)
	}
	if opts.concurrency <= 0 {
		return fmt.Errorf("--concurrency must be > 0, got %d", opts.concurrency)
	}
	if opts.perHostDelay < 0 {
		return fmt.Errorf("--per-host-delay must be >= 0, got %s", opts.perHostDelay)
	}
	if opts.timeout <= 0 {
		return fmt.Errorf("--timeout must be > 0, got %s", opts.timeout)
	}
	if opts.targetTimeout <= 0 {
		return fmt.Errorf("--target-timeout must be > 0, got %s", opts.targetTimeout)
	}
	if opts.maxProbesPerHost <= 0 {
		return fmt.Errorf("--max-probes-per-host must be > 0, got %d", opts.maxProbesPerHost)
	}
	return nil
}

func loadCABundle(path string) (*x509.CertPool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	if info, statErr := f.Stat(); statErr == nil && info.Size() > maxCABundleBytes {
		return nil, fmt.Errorf("CA bundle %q exceeds %d bytes", path, maxCABundleBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxCABundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxCABundleBytes {
		return nil, fmt.Errorf("CA bundle %q exceeds %d bytes", path, maxCABundleBytes)
	}

	pool := x509.NewCertPool()
	count := 0
	rest := data
	for len(bytes.TrimSpace(rest)) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM data in %q", path)
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q in %q", block.Type, path)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid X.509 certificate in %q: %w", path, err)
		}
		pool.AddCert(cert)
		count++
		rest = next
	}
	if count == 0 {
		return nil, fmt.Errorf("no valid certificates found in %q", path)
	}
	return pool, nil
}
