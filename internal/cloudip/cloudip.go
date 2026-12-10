package cloudip

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

const (
	awsIPRangesURL          = "https://ip-ranges.amazonaws.com/ip-ranges.json"
	gcpIPRangesURL          = "https://www.gstatic.com/ipranges/cloud.json"
	googleGoogIPRangesURL   = "https://www.gstatic.com/ipranges/goog.json"
	feedCacheTTL            = 24 * time.Hour
	maxFeedBytes            = 16 << 20 // 16 MiB
	defaultProgressInterval = 2 * time.Second
)

type prefixEntry struct {
	prefix   netip.Prefix
	provider string
	priority int // higher wins on overlapping prefixes (e.g., CloudFront > generic AWS)
}

// Detector identifies whether an IP address (and optional hostnames/PTR/CNAME/HTTP headers)
// belongs to a known cloud, CDN/WAF, or gateway provider such as Cloudflare, AWS, GCP, Azure,
// Fastly, or Akamai.
type Detector struct {
	mu              sync.RWMutex
	prefixes        []prefixEntry
	lookupPT        func(ctx context.Context, addr string) ([]string, error)
	lookupCNAME     func(ctx context.Context, host string) (string, error)
	defaultPTPtr    uintptr
	defaultCNAMEPtr uintptr
	httpProbe       func(ctx context.Context, ep model.EndpointResult) (int, http.Header, error)
}

// NewDetector returns a Detector preloaded with embedded Cloudflare and Fastly CIDRs.
func NewDetector() *Detector {
	cnameFn, ptrFn := newDirectDNSLookups(nil)
	d := &Detector{
		lookupPT:        ptrFn,
		lookupCNAME:     cnameFn,
		defaultPTPtr:    reflect.ValueOf(ptrFn).Pointer(),
		defaultCNAMEPtr: reflect.ValueOf(cnameFn).Pointer(),
		httpProbe:       defaultHTTPProbe,
	}
	d.addCIDRs(cloudflareCIDRs, "Cloudflare", 100)
	d.addCIDRs(fastlyCIDRs, "Fastly", 100)
	return d
}

// SetDNSServers configures the direct UDP DNS servers used for CNAME and PTR lookups.
func (d *Detector) SetDNSServers(servers []string) {
	cnameFn, ptrFn := newDirectDNSLookups(servers)
	d.mu.Lock()
	d.lookupPT = ptrFn
	d.lookupCNAME = cnameFn
	d.defaultPTPtr = reflect.ValueOf(ptrFn).Pointer()
	d.defaultCNAMEPtr = reflect.ValueOf(cnameFn).Pointer()
	d.mu.Unlock()
}

func normalizeDNSServers(servers []string) []string {
	var out []string
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err == nil {
			out = append(out, s)
			continue
		}
		out = append(out, net.JoinHostPort(strings.Trim(s, "[]"), "53"))
	}
	if len(out) == 0 {
		return []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return out
}

func newDirectDNSResolver(servers []string) *net.Resolver {
	normalized := normalizeDNSServers(servers)
	var rr atomic.Uint64
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			start := int(rr.Add(1)-1) % len(normalized)
			var lastErr error
			for i := range len(normalized) {
				srv := normalized[(start+i)%len(normalized)]
				conn, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

func newDirectDNSLookups(servers []string) (func(context.Context, string) (string, error), func(context.Context, string) ([]string, error)) {
	normalized := normalizeDNSServers(servers)
	resolvers := make([]*net.Resolver, len(normalized))
	for i, srv := range normalized {
		resolvers[i] = newDirectDNSResolver([]string{srv})
	}

	perTryCtx := func(ctx context.Context) (context.Context, context.CancelFunc) {
		perTry := 1500 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				return context.WithTimeout(ctx, 0)
			}
			if len(resolvers) > 1 && rem/2 < perTry {
				perTry = max(rem/2, 200*time.Millisecond)
			} else if rem < perTry {
				perTry = rem
			}
		}
		return context.WithTimeout(ctx, perTry)
	}

	cnameFn := func(ctx context.Context, host string) (string, error) {
		return lookupWithFailover(ctx, resolvers, perTryCtx, func(tryCtx context.Context, r *net.Resolver) (string, error) {
			return r.LookupCNAME(tryCtx, host)
		})
	}
	ptrFn := func(ctx context.Context, addr string) ([]string, error) {
		return lookupWithFailover(ctx, resolvers, perTryCtx, func(tryCtx context.Context, r *net.Resolver) ([]string, error) {
			return r.LookupAddr(tryCtx, addr)
		})
	}

	return cnameFn, ptrFn
}

func lookupWithFailover[T any](
	ctx context.Context,
	resolvers []*net.Resolver,
	perTryCtx func(context.Context) (context.Context, context.CancelFunc),
	fn func(context.Context, *net.Resolver) (T, error),
) (T, error) {
	var zero T
	var lastErr error
	for _, res := range resolvers {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		tryCtx, cancel := perTryCtx(ctx)
		val, err := fn(tryCtx, res)
		cancel()
		if err == nil {
			return val, nil
		}
		lastErr = err
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			break
		}
	}
	return zero, lastErr
}

func (d *Detector) addCIDRs(cidrs []string, provider string, priority int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, raw := range cidrs {
		if p, err := netip.ParsePrefix(raw); err == nil {
			d.prefixes = append(d.prefixes, prefixEntry{
				prefix:   p,
				provider: provider,
				priority: priority,
			})
		}
	}
}

// LoadCloudFeeds loads official AWS, GCP, and Google Frontend IP range JSON feeds
// (using a 24h local cache under the user cache directory when available). Errors are
// non-fatal; any feed that cannot be fetched simply leaves embedded CIDRs and
// PTR/CNAME/hostname detection active.
func (d *Detector) LoadCloudFeeds(ctx context.Context) {
	cacheDir := ""
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		cacheDir = filepath.Join(base, "pqscout")
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		if data, err := fetchWithCache(ctx, awsIPRangesURL, cachePath(cacheDir, "aws-ip-ranges.json")); err == nil {
			d.ParseAWSRanges(data)
		}
	}()
	go func() {
		defer wg.Done()
		if data, err := fetchWithCache(ctx, gcpIPRangesURL, cachePath(cacheDir, "gcp-ip-ranges.json")); err == nil {
			d.ParseGCPRanges(data)
		}
	}()
	go func() {
		defer wg.Done()
		if data, err := fetchWithCache(ctx, googleGoogIPRangesURL, cachePath(cacheDir, "google-goog-ip-ranges.json")); err == nil {
			d.ParseGoogleGoogRanges(data)
		}
	}()
	wg.Wait()
}

func cachePath(dir, name string) string {
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, name)
}

func fetchWithCache(ctx context.Context, url, path string) ([]byte, error) {
	if path != "" {
		if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) < feedCacheTTL {
			if data, readErr := os.ReadFile(path); readErr == nil && len(data) > 0 {
				return data, nil
			}
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqscout (+https://github.com/postfix/pqscout)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// Fall back to stale cache if offline.
		if path != "" {
			if data, readErr := os.ReadFile(path); readErr == nil && len(data) > 0 {
				return data, nil
			}
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, http.ErrNotSupported
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
	if err != nil {
		return nil, err
	}
	if path != "" {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, data, 0o644)
	}
	return data, nil
}

type awsRangesDoc struct {
	Prefixes []struct {
		IPPrefix string `json:"ip_prefix"`
		Service  string `json:"service"`
	} `json:"prefixes"`
	IPv6Prefixes []struct {
		IPv6Prefix string `json:"ipv6_prefix"`
		Service    string `json:"service"`
	} `json:"ipv6_prefixes"`
}

// ParseAWSRanges ingests an AWS ip-ranges.json document into the detector.
func (d *Detector) ParseAWSRanges(data []byte) int {
	var doc awsRangesDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0
	}
	var added []prefixEntry
	addAWS := func(raw, svc string) {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return
		}
		label, prio := mapAWSService(svc)
		added = append(added, prefixEntry{prefix: p, provider: label, priority: prio})
	}
	for _, e := range doc.Prefixes {
		addAWS(e.IPPrefix, e.Service)
	}
	for _, e := range doc.IPv6Prefixes {
		addAWS(e.IPv6Prefix, e.Service)
	}
	d.mu.Lock()
	d.prefixes = append(d.prefixes, added...)
	d.mu.Unlock()
	return len(added)
}

func mapAWSService(svc string) (string, int) {
	switch strings.ToUpper(strings.TrimSpace(svc)) {
	case "CLOUDFRONT":
		return "AWS (CloudFront)", 90
	case "GLOBALACCELERATOR":
		return "AWS (Global Accelerator)", 85
	case "API_GATEWAY":
		return "AWS (API Gateway)", 80
	case "S3":
		return "AWS (S3)", 75
	case "EC2":
		return "AWS (EC2)", 70
	default:
		return "AWS", 60
	}
}

type gcpRangesDoc struct {
	Prefixes []struct {
		IPv4Prefix string `json:"ipv4Prefix"`
		IPv6Prefix string `json:"ipv6Prefix"`
	} `json:"prefixes"`
}

// ParseGCPRanges ingests a Google Cloud cloud.json IP ranges document.
func (d *Detector) ParseGCPRanges(data []byte) int {
	return d.parseGoogleJSONRanges(data, "GCP", 70)
}

// ParseGoogleGoogRanges ingests a Google goog.json IP ranges document at priority 65
// (below cloud.json "GCP" priority 70 so Compute/GKE ranges stay "GCP" while GFE-only
// ranges are recognized as "GCP / Google Frontend").
func (d *Detector) ParseGoogleGoogRanges(data []byte) int {
	return d.parseGoogleJSONRanges(data, "GCP / Google Frontend", 65)
}

func (d *Detector) parseGoogleJSONRanges(data []byte, provider string, priority int) int {
	var doc gcpRangesDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0
	}
	var added []prefixEntry
	for _, e := range doc.Prefixes {
		if e.IPv4Prefix != "" {
			if p, err := netip.ParsePrefix(e.IPv4Prefix); err == nil {
				added = append(added, prefixEntry{prefix: p, provider: provider, priority: priority})
			}
		}
		if e.IPv6Prefix != "" {
			if p, err := netip.ParsePrefix(e.IPv6Prefix); err == nil {
				added = append(added, prefixEntry{prefix: p, provider: provider, priority: priority})
			}
		}
	}
	d.mu.Lock()
	d.prefixes = append(d.prefixes, added...)
	d.mu.Unlock()
	return len(added)
}

// Detect returns the detected cloud or CDN provider for ipStr and any associated
// hostnames/PTRs, or "" if unknown.
func (d *Detector) Detect(ipStr string, hostnames ...string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(ipStr)); err == nil {
		addr = addr.Unmap()
		if prov := d.matchCIDR(addr); prov != "" {
			return prov
		}
	}
	for _, h := range hostnames {
		if prov := MatchHostname(h); prov != "" {
			return prov
		}
	}
	return ""
}

func (d *Detector) matchCIDR(addr netip.Addr) string {
	d.mu.RLock()
	defer d.mu.RUnlock()

	bestProv := ""
	bestPrio := -1
	bestBits := -1
	for _, e := range d.prefixes {
		if e.prefix.Contains(addr) {
			bits := e.prefix.Bits()
			if e.priority > bestPrio || (e.priority == bestPrio && bits > bestBits) {
				bestProv = e.provider
				bestPrio = e.priority
				bestBits = bits
			}
		}
	}
	return bestProv
}

type hostSuffixRule struct {
	suffix   string
	provider string
}

var hostSuffixRules = []hostSuffixRule{
	{suffix: ".cfargotunnel.com", provider: "Cloudflare (Zero Trust Tunnel)"},
	{suffix: ".cloudflareaccess.com", provider: "Cloudflare (Zero Trust Access)"},
	{suffix: ".cloudflaregateway.com", provider: "Cloudflare (Zero Trust Gateway)"},
	{suffix: ".cloudflare.net", provider: "Cloudflare"},
	{suffix: ".cloudflare.com", provider: "Cloudflare"},
	{suffix: ".cloudfront.net", provider: "AWS (CloudFront)"},
	{suffix: ".elb.amazonaws.com", provider: "AWS (ALB/ELB)"},
	{suffix: ".awsglobalaccelerator.com", provider: "AWS (Global Accelerator)"},
	{suffix: ".compute.amazonaws.com", provider: "AWS (EC2)"},
	{suffix: ".compute-1.amazonaws.com", provider: "AWS (EC2)"},
	{suffix: ".amazonaws.com", provider: "AWS"},
	{suffix: ".run.app", provider: "GCP (Cloud Run)"},
	{suffix: ".appspot.com", provider: "GCP (App Engine)"},
	{suffix: ".googleusercontent.com", provider: "GCP"},
	{suffix: ".1e100.net", provider: "GCP / Google"},
	{suffix: ".ghs.googlehosted.com", provider: "GCP / Google"},
	{suffix: ".azurefd.net", provider: "Azure (Front Door)"},
	{suffix: ".azureedge.net", provider: "Azure (CDN)"},
	{suffix: ".azurewebsites.net", provider: "Azure"},
	{suffix: ".cloudapp.azure.com", provider: "Azure"},
	{suffix: ".trafficmanager.net", provider: "Azure"},
	{suffix: ".msedge.net", provider: "Azure"},
	{suffix: ".akamaitechnologies.com", provider: "Akamai"},
	{suffix: ".akamaiedge.net", provider: "Akamai"},
	{suffix: ".edgesuite.net", provider: "Akamai"},
	{suffix: ".edgekey.net", provider: "Akamai"},
	{suffix: ".akamaized.net", provider: "Akamai"},
	{suffix: ".fastly.net", provider: "Fastly"},
	{suffix: ".fastlylb.net", provider: "Fastly"},
	{suffix: ".impervadns.net", provider: "Imperva"},
	{suffix: ".incapdns.net", provider: "Imperva"},
	{suffix: ".sucuri.net", provider: "Sucuri"},
	{suffix: ".digitalocean.com", provider: "DigitalOcean"},
	{suffix: ".ondigitalocean.app", provider: "DigitalOcean"},
	{suffix: ".oraclecloud.com", provider: "Oracle Cloud"},
}

// MatchHostname checks whether a hostname, CNAME, or PTR record belongs to a known cloud/CDN.
func MatchHostname(host string) string {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return ""
	}
	if (strings.Contains(h, ".execute-api.") || strings.HasPrefix(h, "execute-api.")) && strings.HasSuffix(h, ".amazonaws.com") {
		return "AWS (API Gateway)"
	}
	for _, rule := range hostSuffixRules {
		if strings.HasSuffix(h, rule.suffix) {
			return rule.provider
		}
	}
	return ""
}

// EnrichOptions controls optional active/DNS enrichment steps in EnrichEndpointsWithOptions.
type EnrichOptions struct {
	DoPTR            bool
	DoCNAME          bool
	DoHTTPProbe      bool
	DNSServers       []string
	Progress         io.Writer
	ProgressInterval time.Duration
}

// ClassifyHTTPHeaders refines a base cloud/CDN provider using HTTP response headers
// from a lightweight HEAD / probe.
func ClassifyHTTPHeaders(baseProvider string, statusCode int, hdr http.Header) string {
	_ = statusCode
	server := strings.TrimSpace(headerGet(hdr, "Server"))
	serverLower := strings.ToLower(server)
	viaLower := strings.ToLower(headerGet(hdr, "Via"))
	locLower := strings.ToLower(headerGet(hdr, "Location"))

	// Cloudflare Zero Trust Access
	if strings.Contains(locLower, ".cloudflareaccess.com") ||
		strings.Contains(locLower, "/cdn-cgi/access/login") ||
		hasCookieNamed(hdr, "CF_AppSession", "CF_Authorization") ||
		hasHeader(hdr, "Cf-Access-Domain") {
		return "Cloudflare (Zero Trust Access)"
	}

	// Cloudflare Zero Trust Gateway
	if strings.Contains(locLower, ".cloudflaregateway.com") ||
		hasHeader(hdr, "Cf-Gateway") {
		return "Cloudflare (Zero Trust Gateway)"
	}

	// Cloudflare CDN/WAF (preserve existing Zero Trust Tunnel/Access/Gateway)
	isCFZeroTrust := baseProvider == "Cloudflare (Zero Trust Tunnel)" ||
		baseProvider == "Cloudflare (Zero Trust Access)" ||
		baseProvider == "Cloudflare (Zero Trust Gateway)"
	if !isCFZeroTrust && (baseProvider == "Cloudflare" || hasHeader(hdr, "Cf-Ray") || strings.EqualFold(server, "cloudflare")) {
		return "Cloudflare (CDN/WAF)"
	}

	// AWS CloudFront
	if hasHeader(hdr, "X-Amz-Cf-Id") ||
		hasHeader(hdr, "X-Amz-Cf-Pop") ||
		strings.Contains(viaLower, "cloudfront.net") ||
		strings.EqualFold(server, "CloudFront") {
		return "AWS (CloudFront)"
	}

	// AWS API Gateway
	if hasHeader(hdr, "X-Amz-Apigw-Id") {
		return "AWS (API Gateway)"
	}

	// AWS ALB/ELB
	if strings.Contains(serverLower, "awselb") {
		return "AWS (ALB/ELB)"
	}

	// GCP Cloud LB / IAP
	if hasHeader(hdr, "X-Goog-Iap-Generated-Response") {
		return "GCP (Cloud LB / IAP)"
	}

	// GCP Cloud LB / GKE Gateway
	if (strings.HasPrefix(baseProvider, "GCP") || strings.Contains(viaLower, "1.1 google")) &&
		(strings.Contains(viaLower, "1.1 google") || strings.EqualFold(server, "envoy") || hasHeader(hdr, "X-Envoy-Upstream-Service-Time")) {
		return "GCP (Cloud LB / GKE Gateway)"
	}

	// GCP Cloud Run / GFE
	if (strings.HasPrefix(baseProvider, "GCP") || strings.EqualFold(server, "Google Frontend")) &&
		strings.EqualFold(server, "Google Frontend") {
		return "GCP (Cloud Run / GFE)"
	}

	return baseProvider
}

// ExtractHTTPServer extracts a clean web server banner from Server (falling back to
// X-Powered-By when Server is absent), trimmed and capped at 64 characters.
func ExtractHTTPServer(hdr http.Header) string {
	if hdr == nil {
		return ""
	}
	if srv := SanitizeServerBanner(headerGet(hdr, "Server")); srv != "" {
		return srv
	}
	return SanitizeServerBanner(headerGet(hdr, "X-Powered-By"))
}

// SanitizeServerBanner normalizes a server or service banner string, trimming
// whitespace and control characters and capping length at 64 characters.
func SanitizeServerBanner(raw string) string {
	s := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return truncateRunes(s, 64)
}

func truncateRunes(s string, max int) string {
	count := 0
	for i := range s {
		if count == max {
			return strings.TrimSpace(s[:i])
		}
		count++
	}
	return s
}

func headerValues(hdr http.Header, name string) []string {
	if hdr == nil {
		return nil
	}
	if vals, ok := hdr[http.CanonicalHeaderKey(name)]; ok {
		return vals
	}
	for k, vals := range hdr {
		if strings.EqualFold(k, name) {
			return vals
		}
	}
	return nil
}

func headerGet(hdr http.Header, name string) string {
	vals := headerValues(hdr, name)
	if len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func hasHeader(hdr http.Header, name string) bool {
	return len(headerValues(hdr, name)) > 0
}

func hasCookieNamed(hdr http.Header, names ...string) bool {
	for _, raw := range headerValues(hdr, "Set-Cookie") {
		for _, n := range names {
			if strings.Contains(raw, n) {
				return true
			}
		}
	}
	return false
}

func defaultHTTPProbe(ctx context.Context, ep model.EndpointResult) (int, http.Header, error) {
	if ep.Error != nil || ep.Target.Protocol != model.ProtocolTLS || ep.Target.Port <= 0 {
		return 0, nil, errors.New("not a probeable TLS endpoint")
	}
	dialHost := strings.Trim(strings.TrimSpace(ep.ResolvedIP), "[]")
	if dialHost == "" {
		dialHost = strings.Trim(strings.TrimSpace(ep.Target.Host), "[]")
	}
	if dialHost == "" {
		return 0, nil, errors.New("missing target address")
	}

	serverName := strings.TrimSpace(ep.Target.SNI)
	if serverName == "" {
		h := strings.Trim(strings.TrimSpace(ep.Target.Host), "[]")
		if h != "" {
			if _, err := netip.ParseAddr(h); err != nil {
				serverName = h
			}
		}
	}

	dialAddr := net.JoinHostPort(dialHost, strconv.Itoa(ep.Target.Port))
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, dialAddr)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // #nosec G402 - passive banner/header probe; cert trust is checked separately by tlsprobe
		},
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	hostForURL := serverName
	if hostForURL == "" {
		hostForURL = dialHost
	}
	authority := hostForURL
	if ep.Target.Port != 443 {
		authority = net.JoinHostPort(strings.Trim(hostForURL, "[]"), strconv.Itoa(ep.Target.Port))
	} else if addr, err := netip.ParseAddr(strings.Trim(hostForURL, "[]")); err == nil && addr.Is6() {
		authority = "[" + addr.String() + "]"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+authority+"/", nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "pqscout (+https://github.com/postfix/pqscout)")

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Clone(), nil
}

// EnrichEndpoints populates CloudProvider on each EndpointResult using CIDR matching,
// hostname hints, and (when doPTR is true) bounded concurrent reverse-DNS PTR lookups
// for unique unresolved IPs.
func (d *Detector) EnrichEndpoints(ctx context.Context, endpoints []model.EndpointResult, doPTR bool) {
	d.EnrichEndpointsWithOptions(ctx, endpoints, EnrichOptions{DoPTR: doPTR})
}

// EnrichEndpointsWithOptions populates CloudProvider (and Server via HTTP HEAD /
// when enabled) on each EndpointResult using CIDR matching, hostname hints, optional
// CNAME lookups, optional PTR lookups, and optional single HEAD / TLS probes.
func (d *Detector) EnrichEndpointsWithOptions(ctx context.Context, endpoints []model.EndpointResult, opts EnrichOptions) {
	d.mu.RLock()
	lookupCNAME := d.lookupCNAME
	lookupPT := d.lookupPT
	httpProbe := d.httpProbe
	defaultCNAMEPtr := d.defaultCNAMEPtr
	defaultPTPtr := d.defaultPTPtr
	d.mu.RUnlock()

	if len(opts.DNSServers) > 0 {
		overrideCNAME, overridePT := newDirectDNSLookups(opts.DNSServers)
		if lookupCNAME != nil && reflect.ValueOf(lookupCNAME).Pointer() == defaultCNAMEPtr {
			lookupCNAME = overrideCNAME
		}
		if lookupPT != nil && reflect.ValueOf(lookupPT).Pointer() == defaultPTPtr {
			lookupPT = overridePT
		}
	}

	cnameHosts := make(map[string]struct{})
	for i := range endpoints {
		ip := endpointIP(endpoints[i])
		if prov := d.Detect(ip, endpoints[i].Target.Host, endpoints[i].Target.SNI); prov != "" {
			endpoints[i].CloudProvider = prov
		}
		if opts.DoCNAME && shouldLookupCNAME(endpoints[i].CloudProvider) {
			if host := endpointHostname(endpoints[i]); host != "" {
				cnameHosts[host] = struct{}{}
			}
		}
	}

	if opts.DoCNAME && len(cnameHosts) > 0 && lookupCNAME != nil {
		if opts.Progress != nil {
			_, _ = fmt.Fprintf(opts.Progress, "[enrich] resolving CNAME for %d hostname(s)...\n", len(cnameHosts))
		}
		cnameResults := make(map[string]string, len(cnameHosts))
		var mu sync.Mutex
		jobs := make(chan string, len(cnameHosts))
		for h := range cnameHosts {
			jobs <- h
		}
		close(jobs)

		workers := min(32, len(cnameHosts))
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for host := range jobs {
					if ctx.Err() != nil {
						return
					}
					cCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
					cname, err := lookupCNAME(cCtx, host)
					cancel()
					if err != nil {
						continue
					}
					if prov := MatchHostname(cname); prov != "" {
						mu.Lock()
						cnameResults[host] = prov
						mu.Unlock()
					}
				}
			}()
		}
		wg.Wait()

		for i := range endpoints {
			host := endpointHostname(endpoints[i])
			if host == "" {
				continue
			}
			if prov, ok := cnameResults[host]; ok && shouldRefineWithCNAME(endpoints[i].CloudProvider, prov) {
				endpoints[i].CloudProvider = prov
			}
		}
	}

	unresolvedIPs := make(map[string]struct{})
	if opts.DoPTR && lookupPT != nil {
		for i := range endpoints {
			if endpoints[i].CloudProvider != "" {
				continue
			}
			if ip := endpointIP(endpoints[i]); ip != "" {
				unresolvedIPs[ip] = struct{}{}
			}
		}
	}

	if opts.DoPTR && len(unresolvedIPs) > 0 && lookupPT != nil {
		if opts.Progress != nil {
			_, _ = fmt.Fprintf(opts.Progress, "[enrich] resolving PTR for %d IP(s)...\n", len(unresolvedIPs))
		}
		ptrResults := make(map[string]string, len(unresolvedIPs))
		var mu sync.Mutex
		jobs := make(chan string, len(unresolvedIPs))
		for ip := range unresolvedIPs {
			jobs <- ip
		}
		close(jobs)

		workers := min(32, len(unresolvedIPs))
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ip := range jobs {
					if ctx.Err() != nil {
						return
					}
					ptCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
					names, err := lookupPT(ptCtx, ip)
					cancel()
					if err != nil {
						continue
					}
					for _, n := range names {
						if prov := MatchHostname(n); prov != "" {
							mu.Lock()
							ptrResults[ip] = prov
							mu.Unlock()
							break
						}
					}
				}
			}()
		}
		wg.Wait()

		for i := range endpoints {
			if endpoints[i].CloudProvider != "" {
				continue
			}
			if prov, ok := ptrResults[endpointIP(endpoints[i])]; ok {
				endpoints[i].CloudProvider = prov
			}
		}
	}

	if opts.DoHTTPProbe && httpProbe != nil {
		var probeIdxs []int
		for i := range endpoints {
			if endpoints[i].Error == nil && endpoints[i].Target.Protocol == model.ProtocolTLS {
				probeIdxs = append(probeIdxs, i)
			}
		}
		if len(probeIdxs) > 0 {
			var httpDone atomic.Int64
			var stopHTTPProgress func()
			if opts.Progress != nil {
				_, _ = fmt.Fprintf(opts.Progress, "[enrich] probing HTTP headers for %d TLS endpoint(s)...\n", len(probeIdxs))
				stopHTTPProgress = startEnrichProgressReporter(opts.Progress, int64(len(probeIdxs)), &httpDone, opts.ProgressInterval)
			}

			jobs := make(chan int, len(probeIdxs))
			for _, idx := range probeIdxs {
				jobs <- idx
			}
			close(jobs)

			workers := min(64, len(probeIdxs))
			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for idx := range jobs {
						if ctx.Err() != nil {
							httpDone.Add(1)
							continue
						}
						pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
						statusCode, hdr, err := httpProbe(pCtx, endpoints[idx])
						cancel()
						httpDone.Add(1)
						if err != nil {
							continue
						}
						endpoints[idx].CloudProvider = ClassifyHTTPHeaders(endpoints[idx].CloudProvider, statusCode, hdr)
						if srv := ExtractHTTPServer(hdr); srv != "" {
							endpoints[idx].Server = srv
						}
					}
				}()
			}
			wg.Wait()
			if stopHTTPProgress != nil {
				stopHTTPProgress()
			}
		}
	}
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

type progressLineWriter struct {
	w   io.Writer
	tty bool
}

func (p progressLineWriter) write(final bool, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if p.tty {
		if final {
			_, _ = fmt.Fprintf(p.w, "\r\033[2K%s\n", msg)
			return
		}
		_, _ = fmt.Fprintf(p.w, "\r\033[2K%s", msg)
		return
	}
	_, _ = fmt.Fprintf(p.w, "%s\n", msg)
}

func startEnrichProgressReporter(w io.Writer, total int64, completed *atomic.Int64, interval time.Duration) func() {
	return startEnrichProgressReporterWithMode(w, isTerminalWriter(w), total, completed, interval)
}

func startEnrichProgressReporterWithMode(w io.Writer, tty bool, total int64, completed *atomic.Int64, interval time.Duration) func() {
	if interval <= 0 {
		interval = defaultProgressInterval
	}
	pw := progressLineWriter{w: w, tty: tty}
	start := time.Now()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				doneCount := completed.Load()
				elapsed := time.Since(start)
				rate := 0.0
				if elapsed > 0 {
					rate = float64(doneCount) / elapsed.Seconds()
				}
				pct := float64(doneCount) * 100 / float64(total)
				etaStr := "--"
				if doneCount >= total {
					etaStr = "0s"
				} else if doneCount > 0 && rate > 0 {
					rem := float64(total - doneCount)
					eta := time.Duration(rem / rate * float64(time.Second))
					etaStr = formatEnrichDuration(eta)
				}
				pw.write(false, "[enrich] HTTP headers %d/%d (%.1f%%, %.1f/s, ETA %s)", doneCount, total, pct, rate, etaStr)
			case <-done:
				doneCount := completed.Load()
				elapsed := time.Since(start)
				rate := 0.0
				if elapsed > 0 {
					rate = float64(doneCount) / elapsed.Seconds()
				}
				pw.write(true, "[enrich] completed HTTP headers %d/%d in %s (%.1f/s)", doneCount, total, formatEnrichDuration(elapsed), rate)
				return
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
	}
}

func formatEnrichDuration(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	sec := int64(d.Round(time.Second) / time.Second)
	if sec >= 3600 {
		return fmt.Sprintf("%dh%02dm%02ds", sec/3600, (sec%3600)/60, sec%60)
	}
	if sec >= 60 {
		return fmt.Sprintf("%dm%02ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%ds", sec)
}

func endpointIP(ep model.EndpointResult) string {
	if ep.ResolvedIP != "" {
		return ep.ResolvedIP
	}
	if addr, err := netip.ParseAddr(strings.Trim(ep.Target.Host, "[]")); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

func endpointHostname(ep model.EndpointResult) string {
	for _, cand := range []string{ep.Target.SNI, ep.Target.Host} {
		h := strings.TrimSpace(cand)
		if h == "" {
			continue
		}
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err != nil {
			return h
		}
	}
	return ""
}

func shouldLookupCNAME(current string) bool {
	return current == "" || isRefinableProvider(current)
}

func isRefinableProvider(p string) bool {
	switch p {
	case "Cloudflare", "AWS", "AWS (EC2)", "GCP", "GCP / Google", "GCP / Google Frontend", "Azure", "Fastly", "Akamai", "DigitalOcean", "Oracle Cloud":
		return true
	default:
		return false
	}
}

func shouldRefineWithCNAME(current, cnameProv string) bool {
	if cnameProv == "" || current == cnameProv {
		return false
	}
	if current == "" {
		return true
	}
	if !isRefinableProvider(current) {
		return false
	}
	if strings.Contains(cnameProv, "(") {
		return providerVendor(current) == providerVendor(cnameProv)
	}
	return current == "GCP / Google" && cnameProv == "GCP"
}

func providerVendor(p string) string {
	if idx := strings.IndexAny(p, " /("); idx > 0 {
		return p[:idx]
	}
	return p
}

// Official Cloudflare IPv4 & IPv6 ranges (https://www.cloudflare.com/ips/).
var cloudflareCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// Official Fastly IPv4 & IPv6 ranges (https://api.fastly.com/public-ip-list).
var fastlyCIDRs = []string{
	"23.235.32.0/20",
	"43.249.72.0/22",
	"103.244.50.0/24",
	"103.245.222.0/23",
	"103.245.224.0/24",
	"104.156.80.0/20",
	"140.248.64.0/18",
	"140.248.128.0/17",
	"146.75.0.0/17",
	"151.101.0.0/16",
	"157.52.64.0/18",
	"167.82.0.0/17",
	"167.82.128.0/20",
	"167.82.160.0/20",
	"167.82.224.0/20",
	"172.111.64.0/18",
	"185.31.16.0/22",
	"199.27.72.0/21",
	"199.232.0.0/16",
	"2a04:4e40::/32",
	"2a04:4e42::/32",
}
