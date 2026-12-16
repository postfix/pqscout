package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

func diagReport() model.ScanReport {
	mk := func(host string, proto model.Protocol, provider string, probes ...model.ProbeRecord) model.EndpointResult {
		ep := model.EndpointResult{Target: model.Target{Host: host, Port: 443, Protocol: proto}, CloudProvider: provider, Probes: probes}
		model.ApplyClassification(&ep)
		return ep
	}
	eps := []model.EndpointResult{
		mk("ok.example.com", model.ProtocolTLS, "", model.ProbeRecord{Stage: "tls_handshake", Status: model.StatusOK}),
		mk("edge.example.com", model.ProtocolQUIC, "Cloudflare", model.ProbeRecord{Stage: "quic_handshake", Status: model.StatusRejected, Reason: model.ReasonHandshakeRejectedUnknownCause, Evidence: "close 0x128"}),
		mk("down.example.com", model.ProtocolTLS, "", model.ProbeRecord{Stage: "tls_handshake", Status: model.StatusRefused, Reason: model.ReasonRefused, Evidence: "ECONNREFUSED"}),
		mk("silent.example.com", model.ProtocolDTLS, "", model.ProbeRecord{Stage: "dtls_handshake", Status: model.StatusTimeout, Reason: model.ReasonIOTimeout}),
		mk("part.example.com", model.ProtocolTLS, "", model.ProbeRecord{Stage: "tls_handshake", Status: model.StatusOK},
			model.ProbeRecord{Stage: "tls_groups", Status: model.StatusTimeout, Reason: model.ReasonTargetTimeout, Evidence: "retries=2"}),
	}
	return model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Summary: model.Summary{Total: 5, Reachable: 3, Graded: 1, NA: 1, Partial: 1, Unconfirmed: 1, Unreachable: 1,
			Overall: map[model.GradeStatus]int{model.GradePass: 1}},
		Endpoints: eps,
	}
}

func TestDiagnosticsListEveryNonOKProbeInAllFormats(t *testing.T) {
	rep := diagReport()
	var tbl, md, htm bytes.Buffer
	if err := WriteTable(&tbl, rep); err != nil {
		t.Fatal(err)
	}
	if err := WriteMarkdown(&md, rep); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(&htm, rep); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"table": tbl.String(), "markdown": md.String(), "html": htm.String()} {
		for _, want := range []string{"Diagnostics", "edge.example.com", "handshake_rejected_unknown_cause", "close 0x128", "down.example.com", "ECONNREFUSED", "silent.example.com", "io_timeout", "part.example.com", "target_timeout", "retries=2"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s output missing %q", name, want)
			}
		}
		if strings.Contains(out, "describes the edge") != true {
			t.Errorf("%s output missing the CDN edge note", name)
		}
	}
}

func TestDiagnosticsEdgeNoteOnlyWhenCloudProviderSet(t *testing.T) {
	rep := diagReport()
	for i := range rep.Endpoints {
		rep.Endpoints[i].CloudProvider = ""
	}
	var tbl bytes.Buffer
	_ = WriteTable(&tbl, rep)
	if strings.Contains(tbl.String(), "describes the edge") {
		t.Fatal("edge note must only appear when CloudProvider is set")
	}
}

func TestMainViewShowsOnlyTotalReachableGradeRiskPartialAndErroredWhenPositive(t *testing.T) {
	rep := diagReport()
	var tbl, md bytes.Buffer
	_ = WriteTable(&tbl, rep)
	_ = WriteMarkdown(&md, rep)
	for name, out := range map[string]string{"table": tbl.String(), "markdown": md.String()} {
		head := out
		if i := strings.Index(head, "Diagnostics"); i >= 0 {
			head = head[:i]
		}
		// the Services line deliberately lists service counts by class (user decision)
		head = regexp.MustCompile(`(?m)^.*Services \(name\+port\+protocol\).*$`).ReplaceAllString(head, "")
		if re := regexp.MustCompile(`(?i)\b(unreachable|unconfirmed|n/a|errored)=\d`); re.MatchString(head) {
			t.Errorf("%s main view must not show count %q (errored only when >0):\n%s", name, re.FindString(head), head)
		}
		if !strings.Contains(out, "Reachable=") {
			t.Errorf("%s main view missing Reachable:\n%s", name, head)
		}
		if strings.Contains(strings.ToLower(head), "probe target") {
			t.Errorf("%s main view must not name probe targets:\n%s", name, head)
		}
	}
	// Errored services appear in the services-by-class line (the probe-target Errored=
	// counter was removed with the probe-target line).
	tbl.Reset()
	_ = WriteTable(&tbl, rep)
	if !regexp.MustCompile(`errored=\d`).MatchString(tbl.String()) {
		t.Errorf("errored service count missing:\n%s", tbl.String())
	}
}

func TestHTMLMainViewHasNoUnreachableNAOrUnconfirmedCounts(t *testing.T) {
	var htm bytes.Buffer
	if err := WriteHTML(&htm, diagReport()); err != nil {
		t.Fatal(err)
	}
	out := htm.String()
	out = regexp.MustCompile(`(?is)<script[^>]*id=["']pqscout-report-data["'][^>]*>.*?</script>`).ReplaceAllString(out, "")
	out = regexp.MustCompile(`(?is)<section[^>]*id="diagnostics-section".*?</section>`).ReplaceAllString(out, "")
	// the Services line deliberately lists service counts by class (user decision)
	out = regexp.MustCompile(`<div>Services \(name(?:\+|&#43;)port(?:\+|&#43;)protocol\)[^<]*</div>`).ReplaceAllString(out, "")
	if re := regexp.MustCompile(`(?i)unreachable|unconfirmed|n/a\s*[:=(]`); re.MatchString(out) {
		t.Fatalf("HTML main view mentions %q", re.FindString(out))
	}
	if !strings.Contains(htm.String(), `id="diagnostics-section"`) {
		t.Fatal("diagnostics section missing")
	}
	if !strings.Contains(out, "Reachable") || !strings.Contains(out, "Partial") {
		t.Fatal("HTML main view must show reachable and partial")
	}
}

func TestNAEndpointRendersInAllFormatsWithoutFailStyle(t *testing.T) {
	rep := diagReport()
	for _, render := range []func(*bytes.Buffer) error{
		func(b *bytes.Buffer) error { return WriteTable(b, rep) },
		func(b *bytes.Buffer) error { return WriteMarkdown(b, rep) },
		func(b *bytes.Buffer) error { return WriteJSON(b, rep) },
		func(b *bytes.Buffer) error { return WriteHTML(b, rep) },
	} {
		var b bytes.Buffer
		if err := render(&b); err != nil {
			t.Fatalf("render: %v", err)
		}
	}
	ep := rep.Endpoints[1] // n/a
	ep.Grade.Overall = model.GradeNA
	if got := formatRiskBadge(ep); got != "N/A" {
		t.Fatalf("n/a badge = %q, want N/A", got)
	}
}

func TestHeaderShowsActiveRejectedPQOverride(t *testing.T) {
	rep := diagReport()
	var none bytes.Buffer
	_ = WriteTable(&none, rep)
	if strings.Contains(none.String(), "treat_rejected_pq_group_as") {
		t.Fatal("default policy must not print an override line")
	}
	rep.Metadata.TreatRejectedPQGroupAs = "ignore"
	for name, write := range map[string]func(*bytes.Buffer) error{
		"table":    func(b *bytes.Buffer) error { return WriteTable(b, rep) },
		"markdown": func(b *bytes.Buffer) error { return WriteMarkdown(b, rep) },
		"html":     func(b *bytes.Buffer) error { return WriteHTML(b, rep) },
	} {
		var b bytes.Buffer
		if err := write(&b); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "treat_rejected_pq_group_as=ignore") || !strings.Contains(b.String(), "weakens a security finding") {
			t.Errorf("%s header missing override line", name)
		}
	}
	rep.Metadata.TreatRejectedPQGroupAs = "warn"
	var w bytes.Buffer
	_ = WriteTable(&w, rep)
	if !strings.Contains(w.String(), "treat_rejected_pq_group_as=warn") {
		t.Error("warn override not shown")
	}
}

// The Retries field is shown even when the evidence text does not mention it.
func TestDiagnosticsShowRetriesField(t *testing.T) {
	ep := model.EndpointResult{Target: model.Target{Host: "r.example.com", Port: 22, Protocol: model.ProtocolSSH},
		Probes: []model.ProbeRecord{{Stage: "ssh_kexinit", Status: model.StatusClosedByPeer, Reason: model.ReasonClosedByPeer, Retries: 3}}}
	model.ApplyClassification(&ep)
	rep := model.ScanReport{SchemaVersion: model.SchemaVersion, Summary: model.Summary{Total: 1}, Endpoints: []model.EndpointResult{ep}}
	var tbl bytes.Buffer
	if err := WriteTable(&tbl, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tbl.String(), "retries=3") {
		t.Errorf("table output missing retries=3:\n%s", tbl.String())
	}
}
