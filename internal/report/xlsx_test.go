package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func sampleCBOMReport() model.ScanReport {
	tTrue := true
	return model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Metadata: model.ScanMetadata{
			ToolVersion: "v0.4.2",
			PolicyName:  "nist",
			PolicyBase:  "nist",
			ScannedAt:   time.Date(2026, 12, 16, 19, 0, 0, 0, time.UTC),
			DurationMS:  1234,
		},
		Endpoints: []model.EndpointResult{
			{
				Target:        model.Target{Host: "198.51.100.1", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
				ResolvedIP:    "198.51.100.1",
				CloudProvider: "AWS (CloudFront)",
				Server:        "=CMD|' /C calc'!A0", // formula injection test
				EndpointClass: model.ClassGraded,
				TLS: &model.TLSResult{
					NegotiatedVersion: "TLS 1.3",
					NegotiatedCipher:  "TLS_AES_256_GCM_SHA384",
					NegotiatedGroup:   "X25519MLKEM768",
					AcceptedVersions:  []string{"TLS 1.3", "TLS 1.2"},
					SupportedGroups: []model.NamedGroupInfo{
						{Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true, NISTLevel: 3},
						{Name: "X25519", TLSVersion: "TLS 1.3"},
					},
					AcceptedCiphers: []model.CipherSuiteInfo{
						{Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
					},
					CAIssuer: "Amazon Trust Services",
					CertChain: []model.CertInfo{
						{
							Position:           0,
							Subject:            "CN=app.example.com",
							Issuer:             "CN=Amazon RSA 2048 M01",
							Serial:             "01ab",
							PublicKeyAlgorithm: "RSA",
							PublicKeyBits:      2048,
							SignatureAlgorithm: "SHA256-RSA",
							SignatureOID:       "1.2.840.113549.1.1.11",
							NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
							NotAfter:           time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC),
							RemainingDays:      46,
							SHA256Fingerprint:  strings.Repeat("a", 64),
						},
						{
							Position:           1,
							Subject:            "CN=Amazon Root CA 1",
							Issuer:             "CN=Starfield Services Root CA",
							Serial:             "02cd",
							IsCA:               true,
							SelfSigned:         false,
							PublicKeyAlgorithm: "RSA",
							PublicKeyBits:      2048,
							SignatureAlgorithm: "SHA256-RSA",
							NotBefore:          time.Date(2015, 5, 25, 0, 0, 0, 0, time.UTC),
							NotAfter:           time.Date(2037, 12, 31, 1, 0, 0, 0, time.UTC),
							RemainingDays:      4032,
							SHA256Fingerprint:  strings.Repeat("b", 64),
						},
					},
					ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: &tTrue},
				},
				Grade: model.GradeVerdict{
					Overall:          model.GradeFail,
					KEXHNDL:          model.DimensionGrade{Status: model.GradePass, Reasons: []string{"approved PQC KEX supported: X25519MLKEM768"}},
					AuthLifetime:     model.DimensionGrade{Status: model.GradeFail, Reasons: []string{"cert[1] expires 2037-12-31 after policy fail cutoff 2035-12-31"}},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradePass, Reasons: []string{"TLS versions and cipher suites meet policy hygiene requirements"}},
					Risk:             model.RiskAssessment{Score: 30, Level: model.RiskMedium, Summary: "Supports approved PQC key exchange (X25519MLKEM768). Immediate defects: cert[1] expires 2037-12-31 after policy fail cutoff 2035-12-31."},
				},
				Remediation: &model.RemediationPlan{
					Priority:  "P2-Medium",
					Platform:  "AWS (CloudFront)",
					Ownership: "cloud-managed",
					Summary:   "Review long-lived CA chain.",
					Steps:     []string{"Review ACM certificate chain."},
				},
			},
			// Second IP for the same service (deduplicated into one row on Services sheet).
			{
				Target:        model.Target{Host: "198.51.100.2", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
				ResolvedIP:    "198.51.100.2",
				CloudProvider: "AWS (CloudFront)",
				EndpointClass: model.ClassGraded,
				TLS:           &model.TLSResult{NegotiatedVersion: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768"},
				Grade: model.GradeVerdict{
					Overall: model.GradePass,
					KEXHNDL: model.DimensionGrade{Status: model.GradePass},
					Risk:    model.RiskAssessment{Score: 10, Level: model.RiskLow, Summary: "low risk"},
				},
			},
			// SSH service.
			{
				Target:        model.Target{Host: "203.0.113.5", Port: 22, Protocol: model.ProtocolSSH},
				ResolvedIP:    "203.0.113.5",
				EndpointClass: model.ClassGraded,
				SSH: &model.SSHResult{
					Banner:        "SSH-2.0-OpenSSH_9.9",
					KEXAlgorithms: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
					CiphersC2S:    []string{"aes256-gcm@openssh.com"},
					MACsC2S:       []string{"hmac-sha2-256-etm@openssh.com"},
					HostKeys: []model.SSHHostKeyInfo{
						{Algorithm: "ssh-ed25519", KeyType: "Ed25519", Bits: 256, SHA256Fingerprint: "SHA256:abc123"},
					},
				},
				Grade: model.GradeVerdict{
					Overall:          model.GradePass,
					KEXHNDL:          model.DimensionGrade{Status: model.GradePass},
					AuthLifetime:     model.DimensionGrade{Status: model.GradePass},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradePass},
					Risk:             model.RiskAssessment{Score: 5, Level: model.RiskLow, Summary: "Supports approved PQC SSH key exchange."},
				},
			},
		},
	}
}

func readZipMap(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	files := make(map[string]string, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		files[f.Name] = string(b)
	}
	return files
}

func TestWriteXLSX_ValidOOXMLSheetsAndFormulaSafety(t *testing.T) {
	rep := sampleCBOMReport()
	var buf bytes.Buffer
	if err := WriteXLSX(&buf, rep); err != nil {
		t.Fatalf("WriteXLSX: %v", err)
	}
	files := readZipMap(t, buf.Bytes())

	required := []string{
		"[Content_Types].xml",
		"_rels/.rels",
		"xl/workbook.xml",
		"xl/_rels/workbook.xml.rels",
		"xl/styles.xml",
		"xl/sharedStrings.xml",
		"xl/worksheets/sheet1.xml",
		"xl/worksheets/sheet2.xml",
		"xl/worksheets/sheet3.xml",
		"xl/worksheets/sheet4.xml",
		"xl/worksheets/sheet5.xml",
	}
	for _, name := range required {
		content, ok := files[name]
		if !ok {
			t.Fatalf("missing OOXML entry %q", name)
		}
		// Verify every XML part parses cleanly.
		dec := xml.NewDecoder(strings.NewReader(content))
		for {
			_, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("invalid XML in %s: %v", name, err)
			}
		}
	}

	wb := files["xl/workbook.xml"]
	for _, sheet := range []string{"Summary", "Services", "Certificates", "Algorithms", "Remediation"} {
		if !strings.Contains(wb, `name="`+sheet+`"`) {
			t.Errorf("workbook.xml missing sheet %q", sheet)
		}
	}

	var sst struct {
		Items []struct {
			Text string `xml:"t"`
		} `xml:"si"`
	}
	if err := xml.Unmarshal([]byte(files["xl/sharedStrings.xml"]), &sst); err != nil {
		t.Fatalf("unmarshal sharedStrings.xml: %v", err)
	}
	joinedSST := make([]string, len(sst.Items))
	for i, it := range sst.Items {
		joinedSST[i] = it.Text
	}
	allStrings := strings.Join(joinedSST, "\n")
	for _, want := range []string{
		"app.example.com:443/tls",
		"198.51.100.1, 198.51.100.2",
		"X25519MLKEM768",
		"mlkem768x25519-sha256",
		"CN=Amazon Root CA 1",
		"X.509 Cross-Signed Root",
		"SSH Host Key",
		"Supports approved PQC key exchange (X25519MLKEM768).",
		"'=CMD|' /C calc'!A0", // neutralized formula injection
	} {
		if !strings.Contains(allStrings, want) {
			t.Errorf("sharedStrings missing %q", want)
		}
	}
	for _, s := range joinedSST {
		if strings.HasPrefix(s, "=CMD|") {
			t.Errorf("unneutralized formula string reached sharedStrings: %q", s)
		}
	}

	// Services sheet has header + 2 deduplicated services (not 3 IP targets) and autoFilter.
	svcSheet := files["xl/worksheets/sheet2.xml"]
	if !strings.Contains(svcSheet, `<autoFilter ref="A1:AL3"/>`) {
		t.Errorf("Services sheet autoFilter unexpected; got snippet: %s", svcSheet[max(0, len(svcSheet)-120):])
	}
}

func TestWriteXLSX_DeterministicAndEmptyReport(t *testing.T) {
	rep := sampleCBOMReport()
	var a, b bytes.Buffer
	if err := WriteXLSX(&a, rep); err != nil {
		t.Fatal(err)
	}
	if err := WriteXLSX(&b, rep); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatalf("WriteXLSX is not deterministic (%d vs %d bytes)", a.Len(), b.Len())
	}

	var empty bytes.Buffer
	if err := WriteXLSX(&empty, model.ScanReport{}); err != nil {
		t.Fatalf("WriteXLSX empty report: %v", err)
	}
	_ = readZipMap(t, empty.Bytes())
}
