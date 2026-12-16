package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// cdnReport builds n endpoints that share a few cert chains, cipher/group lists,
// grades and remediation plans the way a CDN-fronted perimeter does.
func cdnReport(n int) model.ScanReport {
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	chains := make([][]model.CertInfo, 40)
	for i := range chains {
		for pos := 0; pos < 3; pos++ {
			chains[i] = append(chains[i], model.CertInfo{
				Position: pos, Subject: fmt.Sprintf("CN=cdn%d-%d.example.net,O=Example Corp,C=US", i, pos),
				Issuer: "CN=Example Issuing CA 2,O=Example Trust,C=US", Serial: strings.Repeat("a1", 16),
				SignatureAlgorithm: "SHA256-RSA", SignatureOID: "1.2.840.113549.1.1.11", PublicKeyAlgorithm: "RSA",
				PublicKeyOID: "1.2.840.113549.1.1.1", PublicKeyBits: 2048, NotBefore: at, NotAfter: at.Add(8000 * time.Hour),
				RemainingDays: 300, SANDNS: []string{"a.example.net", "b.example.net", "c.example.net"},
				SHA256Fingerprint: strings.Repeat(fmt.Sprintf("%02x", i), 32), ParseMode: "x509",
			})
		}
	}
	suites := make([]model.CipherSuiteInfo, 20)
	for i := range suites {
		suites[i] = model.CipherSuiteInfo{ID: uint16(0xc000 + i), Name: fmt.Sprintf("TLS_ECDHE_RSA_WITH_AES_%d_GCM_SHA384", i), TLSVersion: "TLS 1.2", KeyExchange: "ECDHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256}
	}
	groups := []model.NamedGroupInfo{
		{ID: 0x11ec, Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true, NISTLevel: 3, DetectionMode: "handshake"},
		{ID: 0x1d, Name: "X25519", TLSVersion: "TLS 1.3", DetectionMode: "handshake"},
	}
	rems := []*model.RemediationPlan{
		{Priority: "P2-Medium", Platform: "Cloudflare (CDN/WAF)", Ownership: "cloud-managed", Summary: strings.Repeat("Enable the hybrid group. ", 6),
			Steps: []string{strings.Repeat("Open the dashboard and change TLS settings. ", 4), strings.Repeat("Verify with a probe. ", 4)}, CANote: strings.Repeat("CA note. ", 10)},
		{Priority: "P1-High", Platform: "Nginx", Ownership: "self-managed", Summary: "Upgrade OpenSSL.", Steps: []string{strings.Repeat("Install OpenSSL 3.5. ", 5)}},
	}
	eps := make([]model.EndpointResult, 0, n)
	for i := 0; i < n; i++ {
		ep := model.EndpointResult{
			Target:     model.Target{Host: fmt.Sprintf("h%d.example.com", i), Port: 443, Protocol: model.ProtocolTLS, SNI: fmt.Sprintf("h%d.example.com", i), Source: "discover"},
			ResolvedIP: fmt.Sprintf("104.16.%d.%d", i/250%250, i%250), CloudProvider: "Cloudflare", Server: "cloudflare",
			ScannedAt: at, DurationMS: 900, ProbesSent: 12,
		}
		for j := 0; j < 12; j++ {
			ep.Probes = append(ep.Probes, model.ProbeRecord{Stage: "tls_groups", Group: fmt.Sprintf("g%d", j), Status: model.StatusOK, Connected: true})
		}
		if i%10 == 9 { // not graded: unreachable, keeps its probes for Diagnostics
			ep.Probes = []model.ProbeRecord{{Stage: "tcp_connect", Status: model.StatusTimeout, Reason: model.ReasonConnectTimeout, Evidence: "retries=2", Retries: 2}}
			model.ApplyClassification(&ep)
			ep.Grade = model.GradeVerdict{Overall: model.GradeNA}
		} else {
			ep.EndpointClass = model.ClassGraded
			ep.TLS = &model.TLSResult{NegotiatedVersion: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768", CAIssuer: "Example Trust",
				AcceptedVersions: []string{"TLS 1.3", "TLS 1.2"}, AcceptedCiphers: suites, SupportedGroups: groups[:1+i%2],
				CertChain: chains[i%len(chains)], PQCGroupScanComplete: true, CipherScanComplete: true}
			ep.Grade = model.GradeVerdict{Overall: model.GradeWarn,
				KEXHNDL: model.DimensionGrade{Status: model.GradePass, Reasons: []string{"Negotiated approved hybrid PQC group X25519MLKEM768."}},
				Risk:    model.RiskAssessment{Score: 20 + 10*(i%2), Level: model.RiskLow, Summary: "Supports approved PQC key exchange (X25519MLKEM768)."}}
			ep.Remediation = rems[i%2]
		}
		eps = append(eps, ep)
	}
	return model.ScanReport{SchemaVersion: model.SchemaVersion, Metadata: model.ScanMetadata{PolicyName: "nist", PolicyBase: "nist"},
		Summary: model.Summary{Total: n}, Endpoints: eps}
}

var embeddedRe = regexp.MustCompile(`(?is)<script[^>]*id=["']pqscout-report-data["'][^>]*>(.*?)</script>`)

func TestHTMLEmbeddedPayloadIsSlim(t *testing.T) {
	rep := cdnReport(10000)
	naive, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteHTML(&b, rep); err != nil {
		t.Fatal(err)
	}
	embedded := embeddedRe.FindStringSubmatch(b.String())[1]
	if limit := len(naive) * 30 / 100; len(embedded) >= limit {
		t.Fatalf("embedded payload = %d bytes, naive = %d (%.1f%%), want < 30%%", len(embedded), len(naive), 100*float64(len(embedded))/float64(len(naive)))
	}
	t.Logf("embedded %d of naive %d bytes (%.1f%%)", len(embedded), len(naive), 100*float64(len(embedded))/float64(len(naive)))
}

// pageView is the original endpoint as the page may see it: scanned_at is not used by the
// page and probes are embedded only for endpoints that are not graded.
func pageView(t *testing.T, ep model.EndpointResult) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(ep)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "scanned_at")
	if ep.EffectiveClass() == model.ClassGraded {
		delete(m, "probes")
	}
	return m
}

// The page's own expand step, run by node, must give back every field the page uses.
func TestHTMLExpandRoundTripsEndpoints(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	rep := cdnReport(500)
	var b bytes.Buffer
	if err := WriteHTML(&b, rep); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	i, j := strings.Index(page, "function expandEndpoints("), strings.Index(page, "const endpoints = expandEndpoints(report)")
	if i < 0 || j < i {
		t.Fatal("expandEndpoints not found from page script")
	}
	dir := t.TempDir()
	script := dir + "/expand.js"
	js := page[i:j] + "\nconst r = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));\nprocess.stdout.write(JSON.stringify(expandEndpoints(r)));\n"
	data := dir + "/data.json"
	if err := os.WriteFile(script, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(data, []byte(embeddedRe.FindStringSubmatch(page)[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, script, data).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got []map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(rep.Endpoints) {
		t.Fatalf("got %d endpoints, want %d", len(got), len(rep.Endpoints))
	}
	for k, ep := range rep.Endpoints {
		if want := pageView(t, ep); !reflect.DeepEqual(got[k], want) {
			g, _ := json.Marshal(got[k])
			w, _ := json.Marshal(want)
			t.Fatalf("endpoint %d differs after expand\n got: %s\nwant: %s", k, g, w)
		}
	}
}

// decodeEmbedded turns the slim embedded payload back into a report: the Go twin of
// the page's expandEndpoints (that one is exercised through node above).
func decodeEmbedded(t *testing.T, raw string) model.ScanReport {
	t.Helper()
	var p struct {
		Tables map[string][]json.RawMessage `json:"tables"`
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("json.Unmarshal embedded tables: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("json.Unmarshal embedded report: %v", err)
	}
	var eps []map[string]json.RawMessage
	if err := json.Unmarshal(doc["endpoints"], &eps); err != nil {
		t.Fatalf("json.Unmarshal embedded endpoints: %v", err)
	}
	pick := func(obj map[string]json.RawMessage, key, table string) {
		var i int
		if v, ok := obj[key]; ok && json.Unmarshal(v, &i) == nil {
			obj[key] = p.Tables[table][i]
		}
	}
	for _, ep := range eps {
		pick(ep, "grade", "grades")
		pick(ep, "remediation", "rems")
		if tl, ok := ep["tls"]; ok {
			var tls map[string]json.RawMessage
			if err := json.Unmarshal(tl, &tls); err != nil {
				t.Fatal(err)
			}
			pick(tls, "cert_chain", "chains")
			pick(tls, "accepted_ciphers", "ciphers")
			pick(tls, "supported_groups", "groups")
			ep["tls"], _ = json.Marshal(tls)
		}
	}
	doc["endpoints"], _ = json.Marshal(eps)
	delete(doc, "tables")
	full, _ := json.Marshal(doc)
	var rep model.ScanReport
	if err := json.Unmarshal(full, &rep); err != nil {
		t.Fatalf("json.Unmarshal expanded report: %v", err)
	}
	return rep
}
