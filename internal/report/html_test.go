package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func sampleHTMLReport() model.ScanReport {
	scannedAt := time.Date(2026, 12, 10, 12, 30, 0, 0, time.UTC)
	pqcPref := true
	hostnameMatched := true
	return model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata: model.ScanMetadata{
			ToolVersion:  "v0.3.0-test",
			ScannedAt:    scannedAt,
			DurationMS:   1250,
			PolicyName:   "nist",
			PolicyBase:   "nist",
			TargetsTotal: 3,
		},
		Summary: model.Summary{
			Total:     3,
			Errored:   1,
			Truncated: 0,
			Overall: map[model.GradeStatus]int{
				model.GradePass:    1,
				model.GradeWarn:    0,
				model.GradeFail:    1,
				model.GradeUnknown: 1,
			},
			KEXHNDL: map[model.GradeStatus]int{
				model.GradePass:    1,
				model.GradeWarn:    0,
				model.GradeFail:    1,
				model.GradeUnknown: 1,
			},
			AuthLifetime: map[model.GradeStatus]int{
				model.GradePass:    2,
				model.GradeWarn:    0,
				model.GradeFail:    0,
				model.GradeUnknown: 1,
			},
			ClassicalHygiene: map[model.GradeStatus]int{
				model.GradePass:    1,
				model.GradeWarn:    1,
				model.GradeFail:    0,
				model.GradeUnknown: 1,
			},
			Risk: map[model.RiskLevel]int{
				model.RiskCritical: 0,
				model.RiskHigh:     1,
				model.RiskMedium:   0,
				model.RiskLow:      1,
				model.RiskUnknown:  1,
			},
			CAIssuers: map[string]int{
				"DigiCert": 1,
			},
			CloudProviders: map[string]int{
				"Cloudflare": 1,
			},
			Servers: map[string]int{
				"cloudflare":          1,
				"SSH-2.0-OpenSSH_9.6": 1,
			},
		},
		Endpoints: []model.EndpointResult{
			{
				Target:        model.Target{Host: "api.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "api.example.com", Source: "cli"},
				ResolvedIP:    "104.16.132.229",
				CloudProvider: "Cloudflare",
				Server:        "cloudflare",
				ScannedAt:     scannedAt,
				DurationMS:    180,
				ProbesSent:    10,
				TLS: &model.TLSResult{
					NegotiatedVersion: "TLS 1.3",
					NegotiatedCipher:  "TLS_AES_256_GCM_SHA384",
					NegotiatedGroup:   "X25519MLKEM768",
					PQCKEXPreferred:   &pqcPref,
					AcceptedVersions:  []string{"TLS 1.3", "TLS 1.2"},
					CAIssuer:          "DigiCert",
					SupportedGroups: []model.NamedGroupInfo{
						{ID: 0x11ec, Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true, NISTLevel: 3, DetectionMode: "handshake"},
					},
					CertChain: []model.CertInfo{
						{
							Position:           0,
							Subject:            "CN=api.example.com",
							Issuer:             "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US",
							SignatureAlgorithm: "SHA256-RSA",
							PublicKeyAlgorithm: "RSA",
							PublicKeyBits:      2048,
							NotBefore:          scannedAt.Add(-24 * time.Hour),
							NotAfter:           scannedAt.Add(365 * 24 * time.Hour),
							RemainingDays:      365,
							SHA256Fingerprint:  strings.Repeat("ab", 32),
						},
					},
					ChainTrust: &model.ChainTrustInfo{
						Trusted:         true,
						HostnameMatched: &hostnameMatched,
					},
				},
				Grade: model.GradeVerdict{
					Overall:          model.GradePass,
					KEXHNDL:          model.DimensionGrade{Status: model.GradePass, Reasons: []string{"Negotiated approved hybrid PQC group X25519MLKEM768."}},
					AuthLifetime:     model.DimensionGrade{Status: model.GradePass, Reasons: []string{"Leaf certificate valid for 365 days."}},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradeWarn, Reasons: []string{"TLS 1.2 remains enabled."}},
					Risk: model.RiskAssessment{
						Score:   10,
						Level:   model.RiskLow,
						Summary: "Supports approved PQC key exchange (X25519MLKEM768).",
					},
				},
			},
			{
				Target:     model.Target{Host: "ssh.example.com", Port: 22, Protocol: model.ProtocolSSH, Source: "cli"},
				ResolvedIP: "198.51.100.10",
				Server:     "SSH-2.0-OpenSSH_9.6",
				ScannedAt:  scannedAt,
				DurationMS: 95,
				ProbesSent: 2,
				SSH: &model.SSHResult{
					Banner:        "SSH-2.0-OpenSSH_9.6",
					KEXAlgorithms: []string{"curve25519-sha256"},
				},
				Grade: model.GradeVerdict{
					Overall:          model.GradeFail,
					KEXHNDL:          model.DimensionGrade{Status: model.GradeFail, Reasons: []string{"No PQC SSH KEX algorithm offered."}},
					AuthLifetime:     model.DimensionGrade{Status: model.GradePass},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradePass},
					Risk: model.RiskAssessment{
						Score:   65,
						Level:   model.RiskHigh,
						Summary: "Exposed to harvest-now-decrypt-later attacks on SSH.",
					},
				},
			},
			{
				Target: model.Target{Host: "down.example.com", Port: 443, Protocol: model.ProtocolTLS, Source: "cli"},
				Error:  &model.EndpointError{Code: "timeout", Stage: "tls_handshake", Message: "i/o timeout"},
				Grade: model.GradeVerdict{
					Overall: model.GradeUnknown,
					Risk: model.RiskAssessment{
						Score:   -1,
						Level:   model.RiskUnknown,
						Summary: "Scan failed during tls_handshake (timeout): i/o timeout.",
					},
				},
			},
		},
	}
}

func extractEmbeddedReportJSON(t *testing.T, htmlStr string) string {
	t.Helper()
	re := regexp.MustCompile(`(?is)<script[^>]*id=["']pqscout-report-data["'][^>]*>(.*?)</script>`)
	m := re.FindStringSubmatch(htmlStr)
	if len(m) != 2 {
		t.Fatalf("could not find embedded <script id=\"pqscout-report-data\"> JSON block")
	}
	return strings.TrimSpace(m[1])
}

func TestWriteHTML_StructureSelfContainedAndDashboard(t *testing.T) {
	rep := sampleHTMLReport()
	var buf bytes.Buffer
	if err := WriteHTML(&buf, rep); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	out := buf.String()

	// Valid HTML5 document structure.
	if !strings.HasPrefix(strings.TrimSpace(out), "<!DOCTYPE html>") {
		t.Errorf("HTML output does not start with <!DOCTYPE html>")
	}
	for _, structural := range []string{"<html", "<head>", "<meta charset=", "<title>", "<style>", "<body>", "<script", "</html>"} {
		if !strings.Contains(out, structural) {
			t.Errorf("HTML output missing structural element %q", structural)
		}
	}

	// Zero external CDN / http(s) script or stylesheet references.
	extRefRe := regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']https?://|@import\s+url\(|cdn\.|unpkg\.com|jsdelivr\.net|googleapis\.com`)
	if loc := extRefRe.FindString(out); loc != "" {
		t.Errorf("HTML output contains external network reference %q", loc)
	}

	// Executive header, KPI cards, charts, interactive controls, print rules.
	for _, want := range []string{
		"PQC Perimeter Assessment Report",
		"v0.3.0-test",
		"2026-12-10T12:30:00Z",
		"nist",
		"Print / PDF",
		"Export CSV",
		"Export Filtered CSV",
		"Total Endpoints",
		"PQC-Ready",
		"Critical & High Risk",
		"Unique CA Issuers",
		"Unique Cloud / CDN Providers",
		"Risk Distribution",
		"PQC Compliance Dimensions",
		"Top CA Issuers",
		"Top Cloud / CDN Providers",
		"Top Servers",
		"Reset Filters",
		"@media print",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML output missing expected dashboard text %q", want)
		}
	}

	// Filter/search/sort controls present.
	for _, controlID := range []string{
		`id="filter-search"`,
		`id="filter-risk"`,
		`id="filter-protocol"`,
		`id="filter-provider"`,
		`id="filter-ca"`,
		`id="reset-filters"`,
		`id="filter-count"`,
		`id="export-filtered-csv"`,
		`id="endpoints-table"`,
	} {
		if !strings.Contains(out, controlID) {
			t.Errorf("HTML output missing control %s", controlID)
		}
	}

	// Embedded JSON round-trips accurately into model.ScanReport.
	rawJSON := extractEmbeddedReportJSON(t, out)
	var decoded model.ScanReport
	if err := json.Unmarshal([]byte(rawJSON), &decoded); err != nil {
		t.Fatalf("json.Unmarshal embedded report JSON: %v", err)
	}
	if decoded.SchemaVersion != model.SchemaVersion {
		t.Errorf("decoded.SchemaVersion = %q, want %q", decoded.SchemaVersion, model.SchemaVersion)
	}
	if decoded.Metadata.ToolVersion != "v0.3.0-test" || len(decoded.Endpoints) != 3 {
		t.Errorf("decoded metadata/endpoints mismatch: meta=%+v len=%d", decoded.Metadata, len(decoded.Endpoints))
	}
}

func TestWriteHTML_XSSAndScriptBreakoutEscaping(t *testing.T) {
	xssPayload := `</script><img src=x onerror=alert(1)>`
	xssAttrPayload := `" onmouseover="alert(2)" data-x="<script>alert(3)</script>`
	rep := sampleHTMLReport()
	rep.Metadata.PolicyName = xssAttrPayload
	rep.Endpoints[0].Server = xssPayload
	rep.Endpoints[0].CloudProvider = xssAttrPayload
	rep.Endpoints[0].Target.SNI = xssPayload
	rep.Endpoints[0].TLS.CAIssuer = xssPayload
	rep.Endpoints[0].TLS.CertChain[0].Subject = xssPayload
	rep.Endpoints[0].TLS.CertChain[0].Issuer = xssPayload
	rep.Endpoints[0].Grade.Risk.Summary = xssPayload
	rep.Endpoints[2].Error.Message = xssPayload
	rep.Endpoints[0].Remediation = &model.RemediationPlan{
		Priority:      "P1-High",
		Platform:      xssPayload,
		Ownership:     "vendor-managed",
		Summary:       xssPayload,
		Steps:         []string{xssPayload},
		VendorContact: xssAttrPayload,
		CANote:        xssPayload,
	}

	var buf bytes.Buffer
	if err := WriteHTML(&buf, rep); err != nil {
		t.Fatalf("WriteHTML with XSS payloads: %v", err)
	}
	out := buf.String()

	// Ensure no unescaped script breakout or HTML injection tag exists anywhere in the output.
	if gotClose := strings.Count(strings.ToLower(out), "</script>"); gotClose != 2 {
		t.Errorf("expected exactly 2 </script> tags (JSON + app script), got %d", gotClose)
	}
	for _, forbidden := range []string{
		`</script><img`,
		`<img src=x onerror=alert(1)>`,
		`<script>alert(3)</script>`,
		`" onmouseover="alert(2)"`,
	} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(forbidden)) {
			t.Errorf("HTML output contains unescaped injection payload %q", forbidden)
		}
	}

	// Verify the embedded JSON still unmarshals cleanly back to the exact untrusted strings.
	rawJSON := extractEmbeddedReportJSON(t, out)
	var decoded model.ScanReport
	if err := json.Unmarshal([]byte(rawJSON), &decoded); err != nil {
		t.Fatalf("json.Unmarshal embedded JSON with XSS payloads: %v", err)
	}
	if decoded.Endpoints[0].Server != xssPayload {
		t.Errorf("decoded Server = %q, want %q", decoded.Endpoints[0].Server, xssPayload)
	}
	if decoded.Endpoints[2].Error.Message != xssPayload {
		t.Errorf("decoded Error.Message = %q, want %q", decoded.Endpoints[2].Error.Message, xssPayload)
	}
}

func TestWriteHTML_EmptyReport(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, model.ScanReport{}); err != nil {
		t.Fatalf("WriteHTML empty: %v", err)
	}
	out := buf.String()
	rawJSON := extractEmbeddedReportJSON(t, out)

	var decoded model.ScanReport
	if err := json.Unmarshal([]byte(rawJSON), &decoded); err != nil {
		t.Fatalf("json.Unmarshal empty embedded JSON: %v", err)
	}
	if decoded.SchemaVersion != model.SchemaVersion {
		t.Errorf("decoded.SchemaVersion = %q, want %q", decoded.SchemaVersion, model.SchemaVersion)
	}
	if decoded.Endpoints == nil || len(decoded.Endpoints) != 0 {
		t.Errorf("decoded.Endpoints = %#v, want non-nil empty slice", decoded.Endpoints)
	}
	if decoded.Summary.Risk == nil || decoded.Summary.Overall == nil {
		t.Errorf("expected normalized summary maps, got %+v", decoded.Summary)
	}
}

func TestWriteHTML_RemediationActionPlanAndDrawer(t *testing.T) {
	rep := sampleHTMLReport()
	rep.Endpoints[0].Remediation = &model.RemediationPlan{
		Priority:  "P3-Low",
		Platform:  "Cloudflare (CDN/WAF)",
		Ownership: "cloud-managed",
		Summary:   "Maintain Cloudflare TLS 1.3 and X25519MLKEM768 configuration.",
		Steps:     []string{"Verify Post-Quantum Key Agreement remains enabled."},
		CANote:    "CA (DigiCert): DigiCert offers PQC/ML-DSA testing via CertCentral.",
	}
	rep.Endpoints[1].Remediation = &model.RemediationPlan{
		Priority:  "P1-High",
		Platform:  "OpenSSH",
		Ownership: "self-managed",
		Summary:   "Upgrade OpenSSH to 9.9+ and enable mlkem768x25519-sha256.",
		Steps:     []string{"Upgrade to OpenSSH 9.9+.", "Reload sshd."},
	}
	rep.Endpoints = append(rep.Endpoints, model.EndpointResult{
		Target: model.Target{Host: "acme.zendesk.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.zendesk.com", Source: "cli"},
		Grade: model.GradeVerdict{
			Overall: model.GradeFail,
			Risk:    model.RiskAssessment{Score: 80, Level: model.RiskCritical, Summary: "No PQC KEX."},
		},
		Remediation: &model.RemediationPlan{
			Priority:      "P0-Critical",
			Platform:      "Zendesk",
			Ownership:     "vendor-managed",
			Summary:       "Escalate to Zendesk support.",
			Steps:         []string{"Open Zendesk ticket."},
			VendorContact: "Open a security/support ticket with Zendesk requesting X25519MLKEM768.",
			CANote:        "CA (Let's Encrypt): Keep ACME automation current.",
		},
	})

	var buf bytes.Buffer
	if err := WriteHTML(&buf, rep); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		`id="remediation-section"`,
		"Remediation Action Plan",
		"Remediation Plan",
		"Contact Vendor",
		"CA PQC Readiness",
		"Self-Managed",
		"Cloud-Managed",
		"Vendor-Managed",
		"affected endpoint",
		"remediationGroup",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML output missing %q", want)
		}
	}
	if strings.Contains(out, ".innerHTML") {
		t.Errorf("HTML template JS must not use innerHTML")
	}

	rawJSON := extractEmbeddedReportJSON(t, out)
	var decoded model.ScanReport
	if err := json.Unmarshal([]byte(rawJSON), &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.Endpoints[3].Remediation == nil || decoded.Endpoints[3].Remediation.VendorContact == "" {
		t.Errorf("decoded remediation missing VendorContact: %+v", decoded.Endpoints[3].Remediation)
	}
}
