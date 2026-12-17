package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/certinspect"
	"github.com/postfix/pqscout/internal/cloudip"
	"github.com/postfix/pqscout/internal/discover"
	"github.com/postfix/pqscout/internal/dtlsprobe"
	"github.com/postfix/pqscout/internal/ikeprobe"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/openvpnprobe"
	"github.com/postfix/pqscout/internal/policy"
	"github.com/postfix/pqscout/internal/portscan"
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

// Package-level hooks allow unit tests to run completely offline without network discovery or feed fetches.
var (
	discoverFunc       = discover.Run
	loadCloudFeedsFunc = defaultLoadCloudFeeds
	cloudDetectPTR     = true
	cloudDetectCNAME   = true
	cloudDetectHTTP    = true
)

func defaultLoadCloudFeeds(ctx context.Context, d *cloudip.Detector) {
	if os.Getenv("PQSCOUT_OFFLINE") == "1" {
		return
	}
	feedCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d.LoadCloudFeeds(feedCtx)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type cliOptions struct {
	targetsFile      string
	nmapXMLFile      string
	domains          string
	ports            string
	portScanner      string
	portScanRate     int
	includeQUIC      bool
	dnsServers       string
	dnsConcurrency   int
	noCloudDetect    bool
	noHTTPProbe      bool
	policyName       string
	policyFile       string
	caBundle         string
	ehloHost         string
	format           string
	formatSet        bool
	fromJSON         string
	jsonOut          string
	mdOut            string
	htmlOut          string
	pdfOut           string
	xlsxOut          string
	cbomOut          string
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

	if opts.fromJSON != "" {
		if len(positional) > 0 || opts.targetsFile != "" || opts.nmapXMLFile != "" || opts.domains != "" {
			_, _ = fmt.Fprintln(stderr, "error: --from-json cannot be combined with target arguments, --targets, --nmap-xml, or --domain")
			return 3
		}
		scanReport, err := loadScanReportJSON(opts.fromJSON)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error loading JSON report %q: %v\n", opts.fromJSON, err)
			return 3
		}
		if code := writeAllReportFiles(opts, scanReport, stderr); code != 0 {
			return code
		}
		if opts.formatSet || !hasAnyFileOut(opts) {
			if err := renderStdout(stdout, opts.format, scanReport); err != nil {
				_, _ = fmt.Fprintf(stderr, "error rendering %s output: %v\n", opts.format, err)
				return 3
			}
		}
		return 0
	}

	domains := parseCommaList(opts.domains)
	var loadRes targets.LoadResult
	var err error
	if len(domains) == 0 || len(positional) > 0 || opts.targetsFile != "" || opts.nmapXMLFile != "" {
		loadRes, err = targets.Load(positional, opts.targetsFile, opts.nmapXMLFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error loading targets: %v\n", err)
			return 3
		}
	}

	var discoveredTargets []model.Target
	var discStats discover.Stats
	if len(domains) > 0 {
		ports, pErr := portscan.ParsePorts(opts.ports)
		if pErr != nil {
			_, _ = fmt.Fprintf(stderr, "error parsing --ports: %v\n", pErr)
			return 3
		}
		discoveredTargets, discStats, err = discoverFunc(ctx, discover.Options{
			Domains:        domains,
			Ports:          ports,
			IncludeQUIC:    opts.includeQUIC,
			PortScanner:    opts.portScanner,
			PortScanRate:   opts.portScanRate,
			DNSServers:     parseCommaList(opts.dnsServers),
			DNSConcurrency: opts.dnsConcurrency,
			Progress:       stderr,
		})
		if ctx.Err() != nil {
			_, _ = fmt.Fprintf(stderr, "scan cancelled: %v\n", ctx.Err())
			return 2
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error discovering targets: %v\n", err)
			return 3
		}
	}

	scanTargets := mergeTargets(loadRes.Targets, discoveredTargets)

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

	probers := newProbers(rootPool, opts.ehloHost, opts.timeout)

	dnsServers := parseCommaList(opts.dnsServers)
	var progressOut io.Writer
	if opts.domains != "" || len(scanTargets) > 1 {
		progressOut = stderr
	}

	cfg := scanner.Config{
		Concurrency:      opts.concurrency,
		PerHostDelay:     opts.perHostDelay,
		ProbeTimeout:     opts.timeout,
		TargetTimeout:    opts.targetTimeout,
		MaxProbesPerHost: opts.maxProbesPerHost,
		DNSServers:       dnsServers,
		Progress:         progressOut,
	}

	scanStart := time.Now().UTC()
	endpoints := scanner.NewRunner(cfg, probers).Run(ctx, scanTargets)
	if ctx.Err() != nil {
		_, _ = fmt.Fprintf(stderr, "scan cancelled: %v\n", ctx.Err())
		return 2
	}

	if !opts.noCloudDetect && len(endpoints) > 0 {
		detector := cloudip.NewDetector()
		if len(dnsServers) > 0 {
			detector.SetDNSServers(dnsServers)
		}
		loadCloudFeedsFunc(ctx, detector)
		detector.EnrichEndpointsWithOptions(ctx, endpoints, cloudip.EnrichOptions{
			DoPTR:       cloudDetectPTR,
			DoCNAME:     cloudDetectCNAME,
			DoHTTPProbe: cloudDetectHTTP && !opts.noHTTPProbe,
			DNSServers:  dnsServers,
			Progress:    progressOut,
		})
		if ctx.Err() != nil {
			_, _ = fmt.Fprintf(stderr, "scan cancelled: %v\n", ctx.Err())
			return 2
		}
	}

	scanReport := buildReport(scanStart, loadRes.SkippedNmapPorts, len(scanTargets), pol, endpoints)
	if len(domains) > 0 {
		scanReport.Metadata.Discovery = discoveryFunnel(discStats)
	}

	if code := writeAllReportFiles(opts, scanReport, stderr); code != 0 {
		return code
	}

	if err := renderStdout(stdout, opts.format, scanReport); err != nil {
		_, _ = fmt.Fprintf(stderr, "error rendering %s output: %v\n", opts.format, err)
		return 3
	}

	code, msg := exitDecision(scanReport.Endpoints, opts.failOnWarn)
	if msg != "" {
		_, _ = fmt.Fprintln(stderr, msg)
	}
	return code
}

// discoveryFunnel converts the discovery stats to the report funnel.
func discoveryFunnel(s discover.Stats) *model.Discovery {
	return &model.Discovery{
		DNSNames: s.SubdomainsFound, ResolvedNames: s.ResolvedNames, UnresolvedNames: s.SubdomainsFound - s.ResolvedNames,
		UniqueIPs: s.UniquePublicIPs, IPsWithOpenPorts: s.IPsWithOpenPorts, Endpoints: s.OpenEndpoints,
	}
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
		if endpoints[i].TLS != nil && endpoints[i].TLS.CAIssuer == "" && len(endpoints[i].TLS.CertChain) > 0 {
			endpoints[i].TLS.CAIssuer = certinspect.ExtractCAIssuer(endpoints[i].TLS.CertChain[0])
		}
		model.ApplyClassification(&endpoints[i])
		endpoints[i].Grade = policy.Evaluate(endpoints[i], pol, now)
		endpoints[i].Remediation = policy.BuildRemediation(endpoints[i], pol)
		countClass(&summary, endpoints[i])
		if endpoints[i].ProbesTruncated {
			summary.Truncated++
		}
		for _, p := range endpoints[i].Probes {
			// Probe-level counters use final statuses only: a probe that recovered after
			// retries is ok and is not counted as throttled.
			switch p.Status {
			case model.StatusRejected:
				summary.Rejected++
			case model.StatusThrottled:
				summary.Throttled++
			case model.StatusPQIntolerant:
				summary.PQIntolerant++
			}
		}
		if endpoints[i].EndpointClass == model.ClassGraded {
			summary.Overall[endpoints[i].Grade.Overall]++
			summary.KEXHNDL[endpoints[i].Grade.KEXHNDL.Status]++
			summary.AuthLifetime[endpoints[i].Grade.AuthLifetime.Status]++
			summary.ClassicalHygiene[endpoints[i].Grade.ClassicalHygiene.Status]++
		}
		if endpoints[i].HasData() {
			// graded + partial(ok>=1); the partial risk is flagged incomplete in its summary.
			riskLevel := endpoints[i].Grade.Risk.Level
			if riskLevel == "" {
				riskLevel = model.RiskUnknown
			}
			summary.Risk[riskLevel]++
		}

		if endpoints[i].TLS != nil && endpoints[i].TLS.CAIssuer != "" {
			if summary.CAIssuers == nil {
				summary.CAIssuers = make(map[string]int)
			}
			summary.CAIssuers[endpoints[i].TLS.CAIssuer]++
		}
		endpoints[i].CloudProvider = model.CanonicalCloudProvider(endpoints[i].CloudProvider)
		if endpoints[i].CloudProvider != "" {
			if summary.CloudProviders == nil {
				summary.CloudProviders = make(map[string]int)
			}
			summary.CloudProviders[endpoints[i].CloudProvider]++
		}
		if endpoints[i].Server == "" && endpoints[i].SSH != nil && endpoints[i].SSH.Banner != "" {
			endpoints[i].Server = cloudip.SanitizeServerBanner(endpoints[i].SSH.Banner)
		}
		if endpoints[i].Server != "" {
			if summary.Servers == nil {
				summary.Servers = make(map[string]int)
			}
			summary.Servers[endpoints[i].Server]++
		}
	}

	summary.ApplyServices(endpoints)

	overridden := ""
	if pol.TreatRejectedPQGroupAs != "" && pol.TreatRejectedPQGroupAs != policy.RejectedPQNonPQFinding {
		overridden = pol.TreatRejectedPQGroupAs
	}
	return model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata: model.ScanMetadata{
			TreatRejectedPQGroupAs: overridden,
			ToolVersion:            version,
			ScannedAt:              scanStart,
			DurationMS:             time.Since(scanStart).Milliseconds(),
			PolicyName:             pol.Name,
			PolicyBase:             pol.Base,
			TargetsTotal:           targetsTotal,
			SkippedNmapPorts:       skippedNmapPorts,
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
	case "html":
		return report.WriteHTML(w, scanReport)
	case "cbom":
		return report.WriteCBOM(w, scanReport)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func hasAnyFileOut(opts cliOptions) bool {
	return opts.jsonOut != "" || opts.mdOut != "" || opts.htmlOut != "" || opts.pdfOut != "" || opts.xlsxOut != "" || opts.cbomOut != ""
}

func loadScanReportJSON(path string) (model.ScanReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.ScanReport{}, err
	}
	defer f.Close()
	var rep model.ScanReport
	dec := json.NewDecoder(bufio.NewReader(f))
	if err := dec.Decode(&rep); err != nil {
		return model.ScanReport{}, err
	}
	return rep, nil
}

func writeAllReportFiles(opts cliOptions, scanReport model.ScanReport, stderr io.Writer) int {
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
	if opts.htmlOut != "" {
		var err error
		if report.IsHTMLSitePath(opts.htmlOut) {
			err = report.WriteHTMLSite(opts.htmlOut, scanReport)
		} else {
			err = writeReportFile(opts.htmlOut, func(w io.Writer) error {
				return report.WriteHTML(w, scanReport)
			})
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing HTML report %q: %v\n", opts.htmlOut, err)
			return 3
		}
	}
	if opts.pdfOut != "" {
		if err := writeReportFile(opts.pdfOut, func(w io.Writer) error {
			return report.WritePDF(w, scanReport)
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing PDF report %q: %v\n", opts.pdfOut, err)
			return 3
		}
	}
	if opts.xlsxOut != "" {
		if err := writeReportFile(opts.xlsxOut, func(w io.Writer) error {
			return report.WriteXLSX(w, scanReport)
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing Excel report %q: %v\n", opts.xlsxOut, err)
			return 3
		}
	}
	if opts.cbomOut != "" {
		if err := writeReportFile(opts.cbomOut, func(w io.Writer) error {
			return report.WriteCBOM(w, scanReport)
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "error writing CBOM report %q: %v\n", opts.cbomOut, err)
			return 3
		}
	}
	return 0
}

// countClass adds ep to the class counters. total = graded + errored + n/a + partial +
// unconfirmed + unreachable; reachable = graded + errored + n/a + partial.
func countClass(s *model.Summary, ep model.EndpointResult) {
	switch ep.EffectiveClass() {
	case model.ClassGraded:
		s.Graded++
	case model.ClassErrored:
		s.Errored++
	case model.ClassNA:
		s.NA++
	case model.ClassPartial:
		s.Partial++
	case model.ClassUnconfirmed:
		s.Unconfirmed++
		return
	case model.ClassUnreachable:
		s.Unreachable++
		return
	}
	s.Reachable++
}

func exitCodeForEndpoints(endpoints []model.EndpointResult, failOnWarn bool) int {
	code, _ := exitDecision(endpoints, failOnWarn)
	return code
}

// exitDecision implements the exit-code truth table, keyed on endpoint class (never on
// the legacy error field, which stays populated for n/a and unreachable endpoints):
//
//	any errored endpoint or error probe        -> 2 (wins over everything)
//	else graded/partial(ok>=1) fail or unknown -> 1 (a known failure is never masked)
//	else warn with --fail-on-warn              -> 1
//	else any partial                           -> 4
//	else no reachable endpoint (total > 0)     -> 2, "no reachable endpoints"
//	else                                       -> 0
//
// A partial endpoint with no ok probe never takes the fail/warn/unknown branch.
func exitDecision(endpoints []model.EndpointResult, failOnWarn bool) (int, string) {
	var errored, failed, warned, partial bool
	reachable := 0
	for _, ep := range endpoints {
		class := ep.EffectiveClass()
		if class != model.ClassUnreachable && class != model.ClassUnconfirmed {
			reachable++
		}
		if class == model.ClassErrored || (ep.Diagnostic != nil && ep.Diagnostic.Reason == model.ReasonProbeError) {
			errored = true
		}
		for _, p := range ep.Probes {
			if p.Status == model.StatusError {
				errored = true
			}
		}
		if class == model.ClassPartial {
			partial = true
		}
		if !ep.HasData() {
			continue
		}
		switch ep.Grade.Overall {
		case model.GradeFail, model.GradeUnknown:
			failed = true
		case model.GradeWarn:
			warned = true
		}
	}
	switch {
	case errored:
		return 2, ""
	case failed, warned && failOnWarn:
		return 1, ""
	case partial:
		return 4, ""
	case len(endpoints) > 0 && reachable == 0:
		return 2, "no reachable endpoints"
	}
	return 0, ""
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
	fs.StringVar(&opts.domains, "domain", "", "Comma-separated domains for native perimeter discovery")
	fs.StringVar(&opts.ports, "ports", "", "Comma-separated TCP ports for --domain discovery (default: 15 PQC ports)")
	fs.StringVar(&opts.portScanner, "portscanner", "builtin", "Discovery TCP port scanner backend (builtin, naabu)")
	fs.IntVar(&opts.portScanRate, "portscan-rate", 500, "Max dials/sec for discovery port scan")
	fs.BoolVar(&opts.includeQUIC, "include-quic", false, "Also probe QUIC/HTTP3 on open TCP 443 hosts during --domain discovery")
	fs.IntVar(&opts.dnsConcurrency, "dns-concurrency", 0, "Max in-flight DNS queries during --domain discovery (0 = default 200)")
	fs.StringVar(&opts.dnsServers, "dns-servers", "", "Comma-separated DNS servers (e.g. 1.1.1.1:53,8.8.8.8:53) to bypass systemd-resolved")
	fs.BoolVar(&opts.noCloudDetect, "no-cloud-detect", false, "Disable cloud/CDN IP attribution")
	fs.BoolVar(&opts.noHTTPProbe, "no-http-probe", false, "Disable single HEAD / HTTP header probe for gateway/server detection")
	fs.StringVar(&opts.policyName, "policy", "nist", "Built-in policy profile (nist, nist-hva, cnsa2, bsi-anssi)")
	fs.StringVar(&opts.policyFile, "policy-file", "", "Path to custom YAML/JSON policy override file")
	fs.StringVar(&opts.caBundle, "ca-bundle", "", "Path to PEM CA bundle replacing system roots")
	fs.StringVar(&opts.ehloHost, "ehlo-host", "pqscout.local", "FQDN sent in SMTP EHLO")
	fs.StringVar(&opts.format, "format", "table", "Stdout output format (table, markdown, json, html, cbom)")
	fs.StringVar(&opts.fromJSON, "from-json", "", "Load an existing pqscout JSON report and render outputs offline without scanning")
	fs.StringVar(&opts.jsonOut, "json-out", "", "Optional file path for JSON report")
	fs.StringVar(&opts.mdOut, "md-out", "", "Optional file path for Markdown report")
	fs.StringVar(&opts.pdfOut, "pdf-out", "", "Optional file path for the PDF report (pure Go, no external tools)")
	fs.StringVar(&opts.xlsxOut, "xlsx-out", "", "Optional file path for the Excel (.xlsx) CBOM workbook (pure Go)")
	fs.StringVar(&opts.cbomOut, "cbom-out", "", "Optional file path for the CycloneDX 1.6 CBOM JSON report")
	fs.StringVar(&opts.htmlOut, "html-out", "", "Optional HTML report: a .html file path writes one self-contained page; a directory (existing, ending in /, or without a .html suffix) writes a multi-page static site")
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
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "format" {
			opts.formatSet = true
		}
	})
	return opts, positional, 0, false
}

func validateOptions(opts cliOptions) error {
	switch opts.format {
	case "table", "markdown", "json", "html", "cbom":
	default:
		return fmt.Errorf("invalid --format %q: must be table, markdown, json, html, or cbom", opts.format)
	}
	switch opts.portScanner {
	case "builtin", "naabu":
	default:
		return fmt.Errorf("invalid --portscanner %q: must be builtin or naabu", opts.portScanner)
	}
	if opts.portScanRate < 0 {
		return fmt.Errorf("--portscan-rate must be >= 0, got %d", opts.portScanRate)
	}
	if strings.TrimSpace(opts.ports) != "" {
		if _, err := portscan.ParsePorts(opts.ports); err != nil {
			return fmt.Errorf("invalid --ports: %w", err)
		}
	}
	if opts.domains != "" && len(parseCommaList(opts.domains)) == 0 {
		return fmt.Errorf("invalid --domain %q: no domains specified", opts.domains)
	}
	if opts.dnsServers != "" {
		servers := parseCommaList(opts.dnsServers)
		if len(servers) == 0 {
			return fmt.Errorf("invalid --dns-servers %q: no servers specified", opts.dnsServers)
		}
		for _, srv := range servers {
			if err := validateDNSServer(srv); err != nil {
				return fmt.Errorf("invalid --dns-servers entry %q: %w", srv, err)
			}
		}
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

func validateDNSServer(srv string) error {
	if strings.ContainsAny(srv, " \t\r\n/") {
		return fmt.Errorf("contains invalid whitespace or slash")
	}
	if host, portStr, err := net.SplitHostPort(srv); err == nil {
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("empty host")
		}
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %q", portStr)
		}
		return nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(srv, "[]")); err == nil && addr.IsValid() {
		return nil
	}
	if strings.Contains(srv, ":") {
		return fmt.Errorf("invalid host:port syntax")
	}
	return nil
}

func parseCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func mergeTargets(explicit, discovered []model.Target) []model.Target {
	if len(discovered) == 0 {
		return explicit
	}
	type targetKey struct {
		host     string
		port     int
		protocol model.Protocol
		sni      string
	}
	seen := make(map[targetKey]struct{}, len(explicit)+len(discovered))
	out := make([]model.Target, 0, len(explicit)+len(discovered))
	add := func(t model.Target) {
		k := targetKey{host: t.Host, port: t.Port, protocol: t.Protocol, sni: t.SNI}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		out = append(out, t)
	}
	for _, t := range explicit {
		add(t)
	}
	for _, t := range discovered {
		add(t)
	}
	return out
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

// newProbers builds the protocol probers; timeout (--timeout) is the base of the
// 5/10/20 s retry escalation in every prober that retries.
func newProbers(rootPool *x509.CertPool, ehloHost string, timeout time.Duration) map[model.Protocol]model.Prober {
	tlsProber := tlsprobe.NewProber(rootPool, ehloHost)
	tlsProber.SetProbeTimeout(timeout)
	sshProber := sshprobe.NewProber()
	sshProber.SetProbeTimeout(timeout)
	ikeProber := ikeprobe.NewProber()
	ikeProber.SetProbeTimeout(timeout)
	quicProber := quicprobe.NewProber(rootPool)
	quicProber.SetProbeTimeout(timeout)
	dtlsProber := dtlsprobe.NewProber(rootPool)
	dtlsProber.SetProbeTimeout(timeout)
	ovpnProber := openvpnprobe.NewProber(rootPool)
	ovpnProber.SetProbeTimeout(timeout)
	return map[model.Protocol]model.Prober{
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
}
