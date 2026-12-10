package cloudip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

func TestDetector_EmbeddedCIDRsAndAWSGCP(t *testing.T) {
	d := NewDetector()

	if got := d.Detect("104.16.132.229"); got != "Cloudflare" {
		t.Errorf("Detect(Cloudflare IPv4) = %q, want Cloudflare", got)
	}
	if got := d.Detect("2606:4700:4700::1111"); got != "Cloudflare" {
		t.Errorf("Detect(Cloudflare IPv6) = %q, want Cloudflare", got)
	}
	if got := d.Detect("151.101.1.69"); got != "Fastly" {
		t.Errorf("Detect(Fastly IPv4) = %q, want Fastly", got)
	}

	awsJSON := []byte(`{
		"prefixes": [
			{"ip_prefix": "13.32.0.0/15", "service": "AMAZON"},
			{"ip_prefix": "13.32.0.0/15", "service": "CLOUDFRONT"},
			{"ip_prefix": "52.94.76.0/22", "service": "EC2"}
		],
		"ipv6_prefixes": [
			{"ipv6_prefix": "2600:9000::/28", "service": "CLOUDFRONT"}
		]
	}`)
	if n := d.ParseAWSRanges(awsJSON); n != 4 {
		t.Fatalf("ParseAWSRanges = %d, want 4", n)
	}
	// CloudFront priority (90) must win over generic AMAZON (60) on identical prefix.
	if got := d.Detect("13.32.10.5"); got != "AWS (CloudFront)" {
		t.Errorf("Detect(CloudFront) = %q, want AWS (CloudFront)", got)
	}
	if got := d.Detect("52.94.76.10"); got != "AWS (EC2)" {
		t.Errorf("Detect(EC2) = %q, want AWS (EC2)", got)
	}
	if got := d.Detect("2600:9000::1"); got != "AWS (CloudFront)" {
		t.Errorf("Detect(CloudFront IPv6) = %q, want AWS (CloudFront)", got)
	}

	gcpJSON := []byte(`{
		"prefixes": [
			{"ipv4Prefix": "34.64.0.0/10"},
			{"ipv6Prefix": "2600:1900::/28"}
		]
	}`)
	if n := d.ParseGCPRanges(gcpJSON); n != 2 {
		t.Fatalf("ParseGCPRanges = %d, want 2", n)
	}
	if got := d.Detect("34.100.1.2"); got != "GCP" {
		t.Errorf("Detect(GCP IPv4) = %q, want GCP", got)
	}
	if got := d.Detect("2600:1900::1"); got != "GCP" {
		t.Errorf("Detect(GCP IPv6) = %q, want GCP", got)
	}
}

func TestDetector_HostnameAndPTR(t *testing.T) {
	d := NewDetector()
	d.lookupPT = func(_ context.Context, addr string) ([]string, error) {
		switch addr {
		case "198.51.100.10":
			return []string{"ec2-198-51-100-10.compute-1.amazonaws.com."}, nil
		case "198.51.100.20":
			return []string{"a23-45-67-89.deploy.static.akamaitechnologies.com."}, nil
		default:
			return nil, nil
		}
	}

	endpoints := []model.EndpointResult{
		{Target: model.Target{Host: "cf.example.com", Port: 443}, ResolvedIP: "104.16.1.1"},
		{Target: model.Target{Host: "ec2.example.com", Port: 443}, ResolvedIP: "198.51.100.10"},
		{Target: model.Target{Host: "ak.example.com", Port: 443}, ResolvedIP: "198.51.100.20"},
		{Target: model.Target{Host: "app.azurewebsites.net", Port: 443}, ResolvedIP: "198.51.100.30"},
		{Target: model.Target{Host: "onprem.example.com", Port: 443}, ResolvedIP: "198.51.100.40"},
	}

	d.EnrichEndpoints(context.Background(), endpoints, true)

	wants := []string{"Cloudflare", "AWS (EC2)", "Akamai", "Azure", ""}
	for i, want := range wants {
		if endpoints[i].CloudProvider != want {
			t.Errorf("endpoints[%d].CloudProvider = %q, want %q", i, endpoints[i].CloudProvider, want)
		}
	}
}

func TestParseGoogleGoogRanges_PriorityVsGCPRanges(t *testing.T) {
	d := NewDetector()

	googJSON := []byte(`{
		"prefixes": [
			{"ipv4Prefix": "34.64.0.0/10"},
			{"ipv4Prefix": "142.250.0.0/15"},
			{"ipv6Prefix": "2607:f8b0::/32"}
		]
	}`)
	if n := d.ParseGoogleGoogRanges(googJSON); n != 3 {
		t.Fatalf("ParseGoogleGoogRanges = %d, want 3", n)
	}

	gcpJSON := []byte(`{
		"prefixes": [
			{"ipv4Prefix": "34.64.0.0/10"}
		]
	}`)
	if n := d.ParseGCPRanges(gcpJSON); n != 1 {
		t.Fatalf("ParseGCPRanges = %d, want 1", n)
	}

	// Overlapping prefix must stay "GCP" (priority 70 > goog.json priority 65).
	if got := d.Detect("34.100.1.2"); got != "GCP" {
		t.Errorf("Detect(overlapping GCP) = %q, want GCP", got)
	}
	// GFE-only IPv4/IPv6 ranges must resolve to "GCP / Google Frontend".
	if got := d.Detect("142.250.1.1"); got != "GCP / Google Frontend" {
		t.Errorf("Detect(GFE IPv4) = %q, want GCP / Google Frontend", got)
	}
	if got := d.Detect("2607:f8b0:4005:800::200e"); got != "GCP / Google Frontend" {
		t.Errorf("Detect(GFE IPv6) = %q, want GCP / Google Frontend", got)
	}
}

func TestMatchHostname_GatewaysAndCloudServices(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"a1b2c3d4.cfargotunnel.com.", "Cloudflare (Zero Trust Tunnel)"},
		{"team.cloudflareaccess.com", "Cloudflare (Zero Trust Access)"},
		{"gw.cloudflaregateway.com.", "Cloudflare (Zero Trust Gateway)"},
		{"svc-xyz.a.run.app", "GCP (Cloud Run)"},
		{"myapp.uc.r.appspot.com", "GCP (App Engine)"},
		{"d111111abcdef8.cloudfront.net", "AWS (CloudFront)"},
		{"my-alb-123456.us-east-1.elb.amazonaws.com", "AWS (ALB/ELB)"},
		{"abc123def.execute-api.us-east-1.amazonaws.com", "AWS (API Gateway)"},
		{"execute-api.eu-west-1.amazonaws.com", "AWS (API Gateway)"},
		{"ec2-198-51-100-1.compute-1.amazonaws.com", "AWS (EC2)"},
		{"s3.amazonaws.com", "AWS"},
	}
	for _, tc := range cases {
		if got := MatchHostname(tc.host); got != tc.want {
			t.Errorf("MatchHostname(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestClassifyHTTPHeaders(t *testing.T) {
	hdr := func(kv ...string) http.Header {
		h := make(http.Header)
		for i := 0; i+1 < len(kv); i += 2 {
			h.Add(kv[i], kv[i+1])
		}
		return h
	}

	cases := []struct {
		name string
		base string
		code int
		hdr  http.Header
		want string
	}{
		{
			name: "cf_access_location_domain",
			base: "Cloudflare",
			code: http.StatusFound,
			hdr:  hdr("Location", "https://corp.cloudflareaccess.com/cdn-cgi/access/login/app"),
			want: "Cloudflare (Zero Trust Access)",
		},
		{
			name: "cf_access_location_path",
			base: "Cloudflare",
			code: http.StatusFound,
			hdr:  hdr("Location", "/cdn-cgi/access/login?kid=abc"),
			want: "Cloudflare (Zero Trust Access)",
		},
		{
			name: "cf_access_cookie_appsession",
			base: "Cloudflare",
			code: http.StatusOK,
			hdr:  hdr("Set-Cookie", "other=1", "Set-Cookie", "CF_AppSession=token; Path=/"),
			want: "Cloudflare (Zero Trust Access)",
		},
		{
			name: "cf_access_cookie_authorization",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Set-Cookie", "CF_Authorization=jwt; HttpOnly"),
			want: "Cloudflare (Zero Trust Access)",
		},
		{
			name: "cf_access_domain_header_upgrades_tunnel",
			base: "Cloudflare (Zero Trust Tunnel)",
			code: http.StatusFound,
			hdr:  hdr("Cf-Access-Domain", "corp.cloudflareaccess.com", "Cf-Ray", "12345"),
			want: "Cloudflare (Zero Trust Access)",
		},
		{
			name: "cf_gateway_location",
			base: "Cloudflare",
			code: http.StatusFound,
			hdr:  hdr("Location", "https://policy.cloudflaregateway.com/blocked"),
			want: "Cloudflare (Zero Trust Gateway)",
		},
		{
			name: "cf_gateway_header",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Cf-Gateway", "true"),
			want: "Cloudflare (Zero Trust Gateway)",
		},
		{
			name: "cf_cdn_base_provider",
			base: "Cloudflare",
			code: http.StatusOK,
			hdr:  hdr("Server", "nginx"),
			want: "Cloudflare (CDN/WAF)",
		},
		{
			name: "cf_cdn_cf_ray",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Cf-Ray", "8abc123-IAD"),
			want: "Cloudflare (CDN/WAF)",
		},
		{
			name: "cf_cdn_server_cloudflare",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Server", "Cloudflare"),
			want: "Cloudflare (CDN/WAF)",
		},
		{
			name: "cf_zero_trust_tunnel_not_downgraded_by_cfray",
			base: "Cloudflare (Zero Trust Tunnel)",
			code: http.StatusOK,
			hdr:  hdr("Cf-Ray", "8abc123-IAD", "Server", "cloudflare"),
			want: "Cloudflare (Zero Trust Tunnel)",
		},
		{
			name: "aws_cloudfront_id",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("X-Amz-Cf-Id", "abc123"),
			want: "AWS (CloudFront)",
		},
		{
			name: "aws_cloudfront_pop",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("X-Amz-Cf-Pop", "IAD89-P1"),
			want: "AWS (CloudFront)",
		},
		{
			name: "aws_cloudfront_via",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Via", "1.1 d12345.cloudfront.net (CloudFront)"),
			want: "AWS (CloudFront)",
		},
		{
			name: "aws_cloudfront_server",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Server", "CloudFront"),
			want: "AWS (CloudFront)",
		},
		{
			name: "aws_apigw_id",
			base: "AWS",
			code: http.StatusForbidden,
			hdr:  hdr("X-Amz-Apigw-Id", "xyz789"),
			want: "AWS (API Gateway)",
		},
		{
			name: "aws_alb_elb_server",
			base: "AWS (EC2)",
			code: http.StatusOK,
			hdr:  hdr("Server", "awselb/2.0"),
			want: "AWS (ALB/ELB)",
		},
		{
			name: "gcp_iap",
			base: "GCP",
			code: http.StatusFound,
			hdr:  hdr("X-Goog-Iap-Generated-Response", "true"),
			want: "GCP (Cloud LB / IAP)",
		},
		{
			name: "gcp_cloud_lb_via_with_base",
			base: "GCP",
			code: http.StatusOK,
			hdr:  hdr("Via", "1.1 google"),
			want: "GCP (Cloud LB / GKE Gateway)",
		},
		{
			name: "gcp_cloud_lb_via_without_base",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Via", "1.1 google"),
			want: "GCP (Cloud LB / GKE Gateway)",
		},
		{
			name: "gcp_gke_gateway_envoy",
			base: "GCP / Google Frontend",
			code: http.StatusOK,
			hdr:  hdr("Server", "envoy"),
			want: "GCP (Cloud LB / GKE Gateway)",
		},
		{
			name: "gcp_gke_gateway_envoy_header",
			base: "GCP",
			code: http.StatusOK,
			hdr:  hdr("X-Envoy-Upstream-Service-Time", "12"),
			want: "GCP (Cloud LB / GKE Gateway)",
		},
		{
			name: "gcp_cloud_run_gfe",
			base: "GCP / Google Frontend",
			code: http.StatusOK,
			hdr:  hdr("Server", "Google Frontend"),
			want: "GCP (Cloud Run / GFE)",
		},
		{
			name: "gcp_gfe_without_base",
			base: "",
			code: http.StatusOK,
			hdr:  hdr("Server", "Google Frontend"),
			want: "GCP (Cloud Run / GFE)",
		},
		{
			name: "unrelated_headers_preserve_base",
			base: "Fastly",
			code: http.StatusOK,
			hdr:  hdr("Server", "nginx/1.24.0"),
			want: "Fastly",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyHTTPHeaders(tc.base, tc.code, tc.hdr); got != tc.want {
				t.Errorf("ClassifyHTTPHeaders(%q, %d, %v) = %q, want %q", tc.base, tc.code, tc.hdr, got, tc.want)
			}
		})
	}
}

func TestExtractHTTPServer(t *testing.T) {
	cases := []struct {
		name string
		hdr  http.Header
		want string
	}{
		{
			name: "server_nginx",
			hdr:  http.Header{"Server": {"  nginx/1.24.0  "}},
			want: "nginx/1.24.0",
		},
		{
			name: "server_apache",
			hdr:  http.Header{"Server": {"Apache/2.4.58 (Ubuntu)"}},
			want: "Apache/2.4.58 (Ubuntu)",
		},
		{
			name: "fallback_x_powered_by",
			hdr:  http.Header{"X-Powered-By": {"Express"}},
			want: "Express",
		},
		{
			name: "server_preferred_over_x_powered_by",
			hdr:  http.Header{"Server": {"Caddy"}, "X-Powered-By": {"PHP/8.3"}},
			want: "Caddy",
		},
		{
			name: "capped_at_64_chars",
			hdr:  http.Header{"Server": {strings.Repeat("A", 80)}},
			want: strings.Repeat("A", 64),
		},
		{
			name: "empty_when_absent",
			hdr:  http.Header{"Content-Type": {"text/html"}},
			want: "",
		},
		{
			name: "nil_header",
			hdr:  nil,
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExtractHTTPServer(tc.hdr); got != tc.want {
				t.Errorf("ExtractHTTPServer = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEnrichEndpointsWithOptions_CNAMEMockPTRAndTLSProbe(t *testing.T) {
	// Real TLS servers to exercise the single non-redirect-following HEAD / probe.
	var cfProbeCount atomic.Int32
	cfSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		cfProbeCount.Add(1)
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Cf-Access-Domain", "corp.cloudflareaccess.com")
		w.Header().Set("Location", "https://corp.cloudflareaccess.com/cdn-cgi/access/login")
		w.WriteHeader(http.StatusFound) // Must NOT follow redirect
	}))
	defer cfSrv.Close()

	nginxSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Amz-Cf-Id", "cf-req-123")
		w.WriteHeader(http.StatusOK)
	}))
	defer nginxSrv.Close()

	parsePort := func(rawURL string) int {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", rawURL, err)
		}
		p, err := strconv.Atoi(u.Port())
		if err != nil {
			t.Fatalf("Atoi(%q): %v", u.Port(), err)
		}
		return p
	}
	cfPort := parsePort(cfSrv.URL)
	nginxPort := parsePort(nginxSrv.URL)

	d := NewDetector()
	var cnameCalls atomic.Int32
	d.lookupCNAME = func(ctx context.Context, host string) (string, error) {
		cnameCalls.Add(1)
		if _, ok := ctx.Deadline(); !ok {
			t.Errorf("lookupCNAME(%q) missing deadline", host)
		}
		switch host {
		case "tunnel.example.com":
			return "uuid-1234.cfargotunnel.com.", nil
		case "run.example.com":
			return "svc-abc.a.run.app.", nil
		default:
			return host + ".", nil
		}
	}
	d.lookupPT = func(_ context.Context, addr string) ([]string, error) {
		if addr == "198.51.100.55" {
			return []string{"lb.us-east-1.elb.amazonaws.com."}, nil
		}
		return nil, nil
	}

	endpoints := []model.EndpointResult{
		// 0: Cloudflare IP upgraded by CNAME to Zero Trust Tunnel (no HTTP probe).
		{Target: model.Target{Host: "tunnel.example.com", Port: 443, Protocol: model.ProtocolSSH}, ResolvedIP: "104.16.1.1"},
		// 1: Duplicate hostname should deduplicate CNAME lookup.
		{Target: model.Target{Host: "104.16.1.2", Port: 22, Protocol: model.ProtocolSSH, SNI: "tunnel.example.com"}, ResolvedIP: "104.16.1.2"},
		// 2: Unknown IP filled by CNAME to GCP (Cloud Run).
		{Target: model.Target{Host: "run.example.com", Port: 443, Protocol: model.ProtocolSSH}, ResolvedIP: "198.51.100.10"},
		// 3: Unknown IP filled by PTR to AWS (ALB/ELB).
		{Target: model.Target{Host: "ptr.example.com", Port: 443, Protocol: model.ProtocolSSH}, ResolvedIP: "198.51.100.55"},
		// 4: Live TLS server returning 302 + Cf-Access-Domain + Server: cloudflare (no redirect followed).
		{Target: model.Target{Host: "127.0.0.1", Port: cfPort, Protocol: model.ProtocolTLS, SNI: "app.example.com"}, ResolvedIP: "127.0.0.1"},
		// 5: Live TLS server returning X-Amz-Cf-Id + Server: nginx/1.24.0.
		{Target: model.Target{Host: "127.0.0.1", Port: nginxPort, Protocol: model.ProtocolTLS}, ResolvedIP: "127.0.0.1"},
		// 6: Errored TLS endpoint must NOT be HTTP-probed.
		{Target: model.Target{Host: "127.0.0.1", Port: cfPort, Protocol: model.ProtocolTLS}, ResolvedIP: "127.0.0.1", Error: &model.EndpointError{Code: "timeout"}},
	}

	d.EnrichEndpointsWithOptions(context.Background(), endpoints, EnrichOptions{
		DoPTR:       true,
		DoCNAME:     true,
		DoHTTPProbe: true,
	})

	if got := cnameCalls.Load(); got != 4 { // tunnel.example.com (deduped), run.example.com, ptr.example.com, app.example.com
		t.Errorf("lookupCNAME calls = %d, want 4 (deduplicated)", got)
	}
	if got := cfProbeCount.Load(); got != 1 {
		t.Errorf("cfSrv HEAD probes = %d, want 1 (single non-redirect request, errored endpoint skipped)", got)
	}

	wantProviders := []string{
		"Cloudflare (Zero Trust Tunnel)",
		"Cloudflare (Zero Trust Tunnel)",
		"GCP (Cloud Run)",
		"AWS (ALB/ELB)",
		"Cloudflare (Zero Trust Access)",
		"AWS (CloudFront)",
		"",
	}
	for i, want := range wantProviders {
		if endpoints[i].CloudProvider != want {
			t.Errorf("endpoints[%d].CloudProvider = %q, want %q", i, endpoints[i].CloudProvider, want)
		}
	}
	if endpoints[4].Server != "cloudflare" {
		t.Errorf("endpoints[4].Server = %q, want cloudflare", endpoints[4].Server)
	}
	if endpoints[5].Server != "nginx/1.24.0" {
		t.Errorf("endpoints[5].Server = %q, want nginx/1.24.0", endpoints[5].Server)
	}
}
