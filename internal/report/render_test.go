package report

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func TestWriteJSON_SchemaAndRoundTrip(t *testing.T) {
	scannedAt := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	in := model.ScanReport{
		Metadata: model.ScanMetadata{
			ToolVersion:  "1.0.0",
			ScannedAt:    scannedAt,
			DurationMS:   420,
			PolicyName:   "nist",
			PolicyBase:   "nist",
			TargetsTotal: 1,
		},
		Summary: model.Summary{
			Total: 1,
			Overall: map[model.GradeStatus]int{
				model.GradePass: 1,
			},
			CAIssuers:      map[string]int{"DigiCert": 1},
			CloudProviders: map[string]int{"Cloudflare": 1},
			Servers:        map[string]int{"cloudflare": 1},
		},
		Endpoints: []model.EndpointResult{
			{
				Target:        model.Target{Host: "example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "example.com", Source: "cli"},
				ResolvedIP:    "104.16.132.229",
				CloudProvider: "Cloudflare",
				Server:        "cloudflare",
				ScannedAt:     scannedAt,
				DurationMS:    120,
				ProbesSent:    12,
				Warnings:      []string{"missing_sni_hostname"},
				TLS:           &model.TLSResult{CAIssuer: "DigiCert"},
				Grade: model.GradeVerdict{
					Overall:          model.GradePass,
					KEXHNDL:          model.DimensionGrade{Status: model.GradePass},
					AuthLifetime:     model.DimensionGrade{Status: model.GradePass},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradePass},
					Risk: model.RiskAssessment{
						Score:   10,
						Level:   model.RiskLow,
						Summary: "Supports approved PQC key exchange (X25519MLKEM768).",
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, in); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatalf("json.Unmarshal raw: %v", err)
	}
	if raw["schema_version"] != "1.1" {
		t.Errorf("schema_version = %v, want 1.1", raw["schema_version"])
	}
	summaryRaw := raw["summary"].(map[string]any)
	for _, dim := range []string{"overall", "kex_hndl", "auth_lifetime", "classical_hygiene"} {
		m := summaryRaw[dim].(map[string]any)
		for _, k := range []string{"pass", "warn", "fail", "unknown"} {
			if _, ok := m[k]; !ok {
				t.Errorf("summary.%s missing key %q", dim, k)
			}
		}
	}
	riskRaw := summaryRaw["risk"].(map[string]any)
	for _, k := range []string{"critical", "high", "medium", "low", "unknown"} {
		if _, ok := riskRaw[k]; !ok {
			t.Errorf("summary.risk missing key %q", k)
		}
	}

	var decoded model.ScanReport
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("json.Unmarshal ScanReport: %v", err)
	}
	if decoded.SchemaVersion != model.SchemaVersion {
		t.Errorf("decoded.SchemaVersion = %q, want %q", decoded.SchemaVersion, model.SchemaVersion)
	}
	if len(decoded.Endpoints) != 1 || decoded.Endpoints[0].CloudProvider != "Cloudflare" || decoded.Endpoints[0].Server != "cloudflare" || decoded.Endpoints[0].TLS.CAIssuer != "DigiCert" {
		t.Errorf("decoded.Endpoints = %+v", decoded.Endpoints)
	}

	var emptyBuf bytes.Buffer
	if err := WriteJSON(&emptyBuf, model.ScanReport{}); err != nil {
		t.Fatalf("WriteJSON empty: %v", err)
	}
	if !strings.Contains(emptyBuf.String(), `"endpoints": []`) {
		t.Errorf("empty Endpoints JSON:\n%s", emptyBuf.String())
	}
}

func TestWriteTableAndMarkdown_RiskCAProviderAndSNIFormatting(t *testing.T) {
	scannedAt := time.Date(2026, 12, 9, 15, 30, 0, 0, time.UTC)
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata: model.ScanMetadata{
			ToolVersion:  "1.2.3",
			ScannedAt:    scannedAt,
			DurationMS:   750,
			PolicyName:   "custom-nist",
			PolicyBase:   "nist",
			TargetsTotal: 4,
		},
		Summary: model.Summary{
			Total:     4,
			Reachable: 4,
			Errored:   1,
			Truncated: 0,
			Overall:   map[model.GradeStatus]int{model.GradePass: 1, model.GradeWarn: 1, model.GradeFail: 1, model.GradeUnknown: 0},
			Risk: map[model.RiskLevel]int{
				model.RiskCritical: 0,
				model.RiskHigh:     1,
				model.RiskMedium:   1,
				model.RiskLow:      1,
				model.RiskUnknown:  1,
			},
			CAIssuers: map[string]int{
				"DigiCert":      1,
				"Let's Encrypt": 1,
			},
			CloudProviders: map[string]int{
				"Cloudflare":       1,
				"AWS (CloudFront)": 1,
			},
			Servers: map[string]int{
				"nginx/1.24.0": 1,
				"cloudflare":   1,
			},
		},
		Endpoints: []model.EndpointResult{
			{
				Target:        model.Target{Host: "2001:db8::1", Port: 443, Protocol: model.ProtocolTLS, SNI: "vhost.example.com", Source: "discover"},
				CloudProvider: "Cloudflare",
				Server:        "cloudflare",
				TLS:           &model.TLSResult{CAIssuer: "DigiCert"},
				Grade: model.GradeVerdict{
					Overall: model.GradePass,
					Risk: model.RiskAssessment{
						Score:   10,
						Level:   model.RiskLow,
						Summary: "Supports approved PQC key exchange (X25519MLKEM768). Certificates are valid through 2027-02-21.",
					},
				},
			},
			{
				Target:        model.Target{Host: "mail.example.com", Port: 25, Protocol: model.ProtocolSMTP, SNI: "mail.example.com", Source: "cli"},
				CloudProvider: "AWS (CloudFront)",
				Server:        "nginx/1.24.0",
				TLS:           &model.TLSResult{CAIssuer: "Let's Encrypt"},
				Grade: model.GradeVerdict{
					Overall: model.GradeWarn,
					Risk: model.RiskAssessment{
						Score:   30,
						Level:   model.RiskMedium,
						Summary: "Partial PQC key-exchange protection: hybrid group not preferred.",
					},
				},
			},
			{
				Target: model.Target{Host: "2001:db8::2", Port: 22, Protocol: model.ProtocolSSH, Source: "cli"},
				Grade: model.GradeVerdict{
					Overall: model.GradeFail,
					Risk: model.RiskAssessment{
						Score:   55,
						Level:   model.RiskHigh,
						Summary: "Exposed to harvest-now-decrypt-later attacks: no policy-approved PQC SSH key exchange is offered. Enable mlkem768x25519-sha256 on SSH.",
					},
				},
			},
			{
				Target: model.Target{Host: "down.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "down.example.com", Source: "cli"},
				Error:  &model.EndpointError{Code: "dial_error", Stage: "tls_handshake", Message: "connection refused | timeout"},
				Grade: model.GradeVerdict{
					Overall: model.GradeUnknown,
					Risk: model.RiskAssessment{
						Score:   -1,
						Level:   model.RiskUnknown,
						Summary: "Scan failed during tls_handshake (dial_error): connection refused | timeout. Verify reachability and re-scan.",
					},
				},
			},
		},
	}

	var tableBuf bytes.Buffer
	if err := WriteTable(&tableBuf, rep); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	tableOut := tableBuf.String()
	if strings.Contains(tableOut, "\x1b") {
		t.Errorf("WriteTable contains ANSI escape sequence")
	}
	for _, want := range []string{
		"Endpoint", "Protocol", "Provider", "Server", "CA Issuer", "Risk", "Risk Summary",
		"Probe targets (IP+port+transport per service): Total=4 Reachable=4 | Grade (graded probe targets): pass=1 warn=1 fail=1 unknown=0 | Risk (probe targets with data): critical=0 high=1 medium=1 low=1 unknown=1 | Partial=0 | Errored=1",
		"CA Issuers: DigiCert (1), Let's Encrypt (1)",
		"Cloud / CDN: AWS (CloudFront) (1), Cloudflare (CDN/WAF) (1)",
		"Servers: cloudflare (1), nginx/1.24.0 (1)",
		"[2001:db8::1]:443 (vhost.example.com)",
		"Cloudflare",
		"cloudflare",
		"DigiCert",
		"LOW (10/100)",
		"mail.example.com:25",
		"nginx/1.24.0",
		"Let's Encrypt",
		"MEDIUM (30/100)",
		"[2001:db8::2]:22",
		"HIGH (55/100)",
		"down.example.com:443",
		"UNKNOWN",
	} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("WriteTable missing %q\nOutput:\n%s", want, tableOut)
		}
	}
	if strings.Contains(tableOut, "mail.example.com:25 (mail.example.com)") {
		t.Errorf("WriteTable duplicated identical SNI in Endpoint column:\n%s", tableOut)
	}

	var mdBuf bytes.Buffer
	if err := WriteMarkdown(&mdBuf, rep); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}
	mdOut := mdBuf.String()
	for _, want := range []string{
		"## Risk Summary",
		"## CA Issuers",
		"| DigiCert | 1 |",
		"| Let's Encrypt | 1 |",
		"## Cloud / CDN Providers",
		"| AWS (CloudFront) | 1 |",
		"| Cloudflare (CDN/WAF) | 1 |",
		"## Servers",
		"| cloudflare | 1 |",
		"| nginx/1.24.0 | 1 |",
		"| Endpoint | Protocol | Provider | Server | CA Issuer | Risk | Risk Summary |",
		"| [2001:db8::1]:443 (vhost.example.com) | tls | Cloudflare (CDN/WAF) | cloudflare | DigiCert | LOW (10/100) | Supports approved PQC key exchange (X25519MLKEM768). Certificates are valid through 2027-02-21. |",
		"| mail.example.com:25 | smtp | AWS (CloudFront) | nginx/1.24.0 | Let's Encrypt | MEDIUM (30/100) | Partial PQC key-exchange protection: hybrid group not preferred. |",
		"| [2001:db8::2]:22 | ssh | - | - | - | HIGH (55/100) | Exposed to harvest-now-decrypt-later attacks: no policy-approved PQC SSH key exchange is offered. Enable mlkem768x25519-sha256 on SSH. |",
		`| down.example.com:443 | tls | - | - | - | UNKNOWN | Scan failed during tls_handshake (dial_error): connection refused \| timeout. Verify reachability and re-scan. |`,
	} {
		if !strings.Contains(mdOut, want) {
			t.Errorf("WriteMarkdown missing %q\nOutput:\n%s", want, mdOut)
		}
	}
}

func TestWriteTable_EmptyRiskFallbacks(t *testing.T) {
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata:      model.ScanMetadata{ToolVersion: "1.0.0", PolicyName: "nist", PolicyBase: "nist"},
		Summary:       model.Summary{Total: 2, Errored: 1},
		Endpoints: []model.EndpointResult{
			{
				Target: model.Target{Host: "err.example.com", Port: 443, Protocol: model.ProtocolTLS},
				Error:  &model.EndpointError{Code: "timeout", Stage: "resolve", Message: "deadline exceeded"},
			},
			{
				Target: model.Target{Host: "empty.example.com", Port: 443, Protocol: model.ProtocolTLS},
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"UNKNOWN",
		"Scan failed during resolve (timeout): deadline exceeded.",
		"Risk summary unavailable.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("WriteTable missing fallback %q\nOutput:\n%s", want, out)
		}
	}
}

func TestWriteMarkdown_RemediationActionPlanGroupingAndSorting(t *testing.T) {
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata:      model.ScanMetadata{ToolVersion: "1.0.0", PolicyName: "nist", PolicyBase: "nist"},
		Summary:       model.Summary{Total: 5},
		Endpoints: []model.EndpointResult{
			{
				Target: model.Target{Host: "low.example.com", Port: 443, Protocol: model.ProtocolTLS},
				Remediation: &model.RemediationPlan{
					Priority:  "P3-Low",
					Platform:  "Nginx",
					Ownership: "self-managed",
					Summary:   "Maintain Nginx PQC config.",
					Steps:     []string{"Keep OpenSSL 3.5+ patched."},
				},
			},
			{
				Target: model.Target{Host: "cf1.example.com", Port: 443, Protocol: model.ProtocolTLS},
				Remediation: &model.RemediationPlan{
					Priority:  "P1-High",
					Platform:  "Cloudflare (CDN/WAF)",
					Ownership: "cloud-managed",
					Summary:   "Enable Cloudflare PQC.",
					Steps:     []string{"Enable TLS 1.3.", "Enable X25519MLKEM768."},
					CANote:    "CA (Cloudflare): Monitor edge ML-DSA rollout.",
				},
			},
			{
				Target: model.Target{Host: "ssh1.example.com", Port: 22, Protocol: model.ProtocolSSH},
				Remediation: &model.RemediationPlan{
					Priority:  "P1-High",
					Platform:  "OpenSSH",
					Ownership: "self-managed",
					Summary:   "Upgrade OpenSSH to 9.9+.",
					Steps:     []string{"Set KexAlgorithms mlkem768x25519-sha256."},
				},
			},
			{
				Target: model.Target{Host: "cf2.example.com", Port: 443, Protocol: model.ProtocolTLS},
				Remediation: &model.RemediationPlan{
					Priority:  "P1-High",
					Platform:  "Cloudflare (CDN/WAF)",
					Ownership: "cloud-managed",
					Summary:   "Enable Cloudflare PQC.",
					Steps:     []string{"Enable TLS 1.3.", "Enable X25519MLKEM768."},
					CANote:    "CA (DigiCert): Automate CertCentral renewal.",
				},
			},
			{
				Target: model.Target{Host: "support.example.com", Port: 443, Protocol: model.ProtocolTLS},
				Remediation: &model.RemediationPlan{
					Priority:      "P0-Critical",
					Platform:      "Zendesk",
					Ownership:     "vendor-managed",
					Summary:       "Escalate to Zendesk support.",
					Steps:         []string{"Open Zendesk security ticket."},
					VendorContact: "Open a security/support ticket with Zendesk requesting X25519MLKEM768.",
					CANote:        "CA (Let's Encrypt): Keep ACME automation current.",
				},
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, rep); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"## Remediation Action Plan",
		"[P0-Critical] Zendesk",
		"Vendor-Managed",
		"1 endpoint",
		"Escalate to Zendesk support.",
		"1. [ ] Open Zendesk security ticket.",
		"Contact Vendor",
		"Open a security/support ticket with Zendesk requesting X25519MLKEM768.",
		"CA (Let's Encrypt): Keep ACME automation current.",
		"[P1-High] Cloudflare (CDN/WAF)",
		"Cloud-Managed",
		"2 endpoints",
		"CA (Cloudflare): Monitor edge ML-DSA rollout.",
		"CA (DigiCert): Automate CertCentral renewal.",
		"[P1-High] OpenSSH",
		"Self-Managed",
		"[P3-Low] Nginx",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("WriteMarkdown missing %q\nOutput:\n%s", want, out)
		}
	}

	// Verify sort order: P0-Critical -> P1-High (Cloudflare 2 endpoints before OpenSSH 1 endpoint) -> P3-Low
	idxP0 := strings.Index(out, "[P0-Critical] Zendesk")
	idxCF := strings.Index(out, "[P1-High] Cloudflare (CDN/WAF)")
	idxSSH := strings.Index(out, "[P1-High] OpenSSH")
	idxP3 := strings.Index(out, "[P3-Low] Nginx")
	if !(idxP0 < idxCF && idxCF < idxSSH && idxSSH < idxP3) {
		t.Errorf("unexpected remediation sort order: P0=%d CF=%d SSH=%d P3=%d", idxP0, idxCF, idxSSH, idxP3)
	}

	// Verify section is omitted when no endpoints have Remediation.
	noRemRep := rep
	noRemRep.Endpoints = []model.EndpointResult{
		{Target: model.Target{Host: "plain.example.com", Port: 443, Protocol: model.ProtocolTLS}},
	}
	buf.Reset()
	if err := WriteMarkdown(&buf, noRemRep); err != nil {
		t.Fatalf("WriteMarkdown without remediation: %v", err)
	}
	if strings.Contains(buf.String(), "## Remediation Action Plan") {
		t.Errorf("WriteMarkdown should omit Remediation Action Plan when no endpoint has Remediation")
	}
}

func funnelReport(withDiscovery bool) model.ScanReport {
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata:      model.ScanMetadata{PolicyName: "nist", PolicyBase: "nist", ToolVersion: "t"},
		Summary:       model.Summary{Total: 7, Reachable: 5, Partial: 1, NamesReachable: 3},
		Endpoints: []model.EndpointResult{{
			Target:          model.Target{Host: "192.0.2.1", Port: 443, Protocol: model.ProtocolTLS, SNI: "a.example.com"},
			ProbesTruncated: true, TruncatedStage: "tls_groups", TruncatedReason: "io_timeout",
		}},
	}
	if withDiscovery {
		rep.Metadata.Discovery = &model.Discovery{DNSNames: 9822, ResolvedNames: 1751, UnresolvedNames: 8071,
			UniqueIPs: 1142, IPsWithOpenPorts: 431, Endpoints: 10153}
	}
	return rep
}

func renderAll(t *testing.T, rep model.ScanReport) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, fn := range map[string]func(io.Writer, model.ScanReport) error{
		"table": WriteTable, "markdown": WriteMarkdown, "html": WriteHTML, "json": WriteJSON} {
		var b bytes.Buffer
		if err := fn(&b, rep); err != nil {
			t.Fatal(err)
		}
		out[name] = b.String()
	}
	return out
}

func TestFunnelShownFirstInAllFormats(t *testing.T) {
	for name, s := range renderAll(t, funnelReport(true)) {
		if name == "json" {
			for _, k := range []string{`"discovery"`, `"dns_names": 9822`, `"resolved_names": 1751`, `"unresolved_names": 8071`,
				`"unique_ips": 1142`, `"ips_with_open_ports": 431`, `"endpoints": 10153`, `"names_reachable": 3`, `"truncated"`} {
				if !strings.Contains(s, k) {
					t.Errorf("json missing %s", k)
				}
			}
			continue
		}
		for _, want := range []string{"9822", "1751", "8071", "1142", "431", "10153", "not resolving"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s missing %q", name, want)
			}
		}
		if name != "html" && strings.Index(s, "9822") > strings.Index(s, "Total=") {
			t.Errorf("%s: funnel must precede the endpoint summary", name)
		}
		if !strings.Contains(s, "Endpoints (DNS names): 1 | reachable: 3") {
			t.Errorf("%s missing endpoints (DNS names) line with names_reachable", name)
		}
	}
}

func TestFunnelAbsentWithoutDiscovery(t *testing.T) {
	for name, s := range renderAll(t, funnelReport(false)) {
		if strings.Contains(s, "not resolving") || strings.Contains(s, `"discovery"`) || strings.Contains(s, "DNS names found") {
			t.Errorf("%s shows a funnel without discovery", name)
		}
	}
}

func TestNoTruncatedLabelInMainView(t *testing.T) {
	for name, s := range renderAll(t, funnelReport(true)) {
		if name == "json" {
			continue
		}
		if strings.Contains(s, "Truncated") {
			t.Errorf("%s contains the label %q", name, "Truncated")
		}
	}
	if !strings.Contains(renderAll(t, funnelReport(true))["html"], `"Partial (cut by "`) {
		t.Errorf("html detail row must be 'Partial (cut by <reason>)'")
	}
}

func TestMainViewSummaryNamesItsUnitInEveryHumanOutput(t *testing.T) {
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata:      model.ScanMetadata{PolicyName: "nist", PolicyBase: "nist", ToolVersion: "t"},
		Summary: model.Summary{Total: 4, Reachable: 3, Partial: 1, Errored: 2,
			Overall: map[model.GradeStatus]int{model.GradePass: 1, model.GradeWarn: 1, model.GradeFail: 1},
			Risk:    map[model.RiskLevel]int{model.RiskHigh: 2}},
	}
	want := "Probe targets (IP+port+transport per service): Total=4 Reachable=3 | Grade (graded probe targets): pass=1 warn=1 fail=1 unknown=0 | Risk (probe targets with data): critical=0 high=2 medium=0 low=0 unknown=0 | Partial=1 | Errored=2"
	for name, out := range renderAll(t, rep) {
		if name == "json" {
			if !strings.Contains(out, `"total": 4`) || !strings.Contains(out, `"reachable": 3`) {
				t.Errorf("json keys summary.total/reachable must stay")
			}
			continue
		}
		if !strings.Contains(strings.ReplaceAll(out, "&#43;", "+"), want) {
			t.Errorf("%s missing unit-labelled summary line:\n%s", name, out)
		}
		if strings.Contains(out, "Summary: Total=") || strings.Contains(out, "Totals:** Total=") {
			t.Errorf("%s still prints the ambiguous legacy summary line", name)
		}
		if strings.Count(out, "Probe targets") < 1 || strings.Count(out, "Total=4 Reachable=3") != 1 {
			t.Errorf("%s must print Total/Reachable exactly once", name)
		}
	}
}

func TestMergedCloudProviderLabels(t *testing.T) {
	rep := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Summary: model.Summary{Total: 2, CloudProviders: map[string]int{
			"Cloudflare": 3, "Cloudflare (CDN/WAF)": 2, "AWS (EC2)": 1, "AWS (CloudFront)": 4}},
		Endpoints: []model.EndpointResult{
			{Target: model.Target{Host: "1.1.1.1", Port: 443, Protocol: model.ProtocolTLS}, CloudProvider: "Cloudflare"}},
	}
	for name, out := range renderAll(t, rep) {
		if name == "json" {
			continue
		}
		if strings.Contains(out, "Cloudflare (3)") || strings.Contains(out, "Cloudflare (CDN/WAF) (2)") {
			t.Errorf("%s still lists split Cloudflare labels", name)
		}
		if name == "table" && !strings.Contains(out, "Cloudflare (CDN/WAF) (5)") || name == "markdown" && !strings.Contains(out, "| Cloudflare (CDN/WAF) | 5 |") {
			t.Errorf("%s missing merged Cloudflare count:\n%s", name, out)
		}
		if name == "table" && (!strings.Contains(out, "AWS (EC2) (1)") || !strings.Contains(out, "AWS (CloudFront) (4)")) {
			t.Errorf("%s must keep AWS sub-products distinct", name)
		}
	}
	if got := model.CanonicalCloudProvider("Cloudflare"); got != "Cloudflare (CDN/WAF)" {
		t.Errorf("canonical = %q", got)
	}
}
