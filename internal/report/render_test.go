package report

import (
	"bytes"
	"encoding/json"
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
	if raw["schema_version"] != "1.0" {
		t.Errorf("schema_version = %v, want 1.0", raw["schema_version"])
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
			Errored:   1,
			Truncated: 0,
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
		"Total=4 Errored=1 Truncated=0 | Risk: critical=0 high=1 medium=1 low=1 unknown=1",
		"CA Issuers: DigiCert (1), Let's Encrypt (1)",
		"Cloud / CDN: AWS (CloudFront) (1), Cloudflare (1)",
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
		"| Cloudflare | 1 |",
		"## Servers",
		"| cloudflare | 1 |",
		"| nginx/1.24.0 | 1 |",
		"| Endpoint | Protocol | Provider | Server | CA Issuer | Risk | Risk Summary |",
		"| [2001:db8::1]:443 (vhost.example.com) | tls | Cloudflare | cloudflare | DigiCert | LOW (10/100) | Supports approved PQC key exchange (X25519MLKEM768). Certificates are valid through 2027-02-21. |",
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
