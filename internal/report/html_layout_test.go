package report

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

var dataScriptRe = regexp.MustCompile(`(?is)<script[^>]*id=["']pqscout-report-data["'][^>]*>.*?</script>`)

// bulkReport builds n endpoints with perEP non-ok probes each; withProbes=false
// renders the same endpoints with no probe records.
func bulkReport(n, perEP int, withProbes bool) model.ScanReport {
	eps := make([]model.EndpointResult, 0, n)
	for i := 0; i < n; i++ {
		ep := model.EndpointResult{Target: model.Target{Host: fmt.Sprintf("h%d.example.com", i), Port: 443, Protocol: model.ProtocolTLS}}
		if withProbes {
			for j := 0; j < perEP; j++ {
				ep.Probes = append(ep.Probes, model.ProbeRecord{Stage: "tls_groups", Group: fmt.Sprintf("g%d", j), Status: model.StatusTimeout, Reason: model.ReasonIOTimeout, Evidence: "retries=1"})
			}
			model.ApplyClassification(&ep)
		}
		eps = append(eps, ep)
	}
	return model.ScanReport{SchemaVersion: model.SchemaVersion, Summary: model.Summary{Total: n}, Endpoints: eps}
}

func htmlBody(t *testing.T, rep model.ScanReport) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteHTML(&b, rep); err != nil {
		t.Fatal(err)
	}
	return dataScriptRe.ReplaceAllString(b.String(), "")
}

// Probe data lives only in the embedded JSON; the body must not grow with it.
func TestHTMLBodyDoesNotScaleWithProbes(t *testing.T) {
	with := htmlBody(t, bulkReport(10000, 7, true))
	without := htmlBody(t, bulkReport(10000, 7, false))
	if float64(len(with)) > float64(len(without))*1.05 {
		t.Fatalf("body with probes = %d bytes, without = %d (> +5%%)", len(with), len(without))
	}
	if a, b := strings.Count(with, "<tr>"), strings.Count(without, "<tr>"); a != b {
		t.Fatalf("<tr> count with probes = %d, without = %d", a, b)
	}
}

func TestHTMLDiagnosticsIsALazyTab(t *testing.T) {
	body := htmlBody(t, diagReport())
	order := []string{`class="container"`, `id="funnel"`, `id="kpi-grid"`, `id="view-tabs"`, `id="endpoints-table"`}
	last := -1
	for _, s := range order {
		i := strings.Index(body, s)
		if i < 0 {
			t.Fatalf("missing %s", s)
		}
		if i < last {
			t.Fatalf("%s out of order", s)
		}
		last = i
	}
	for _, s := range []string{`id="tab-endpoints"`, `id="tab-diagnostics"`, `id="panel-diagnostics"`, "#diagnostics", `id="diag-filter-class"`, "describes the edge"} {
		if !strings.Contains(body, s) {
			t.Errorf("missing %s", s)
		}
	}
	if strings.Contains(body, `id="diagnostics-table"`) {
		t.Error("static diagnostics table must not be server-rendered")
	}
	if !regexp.MustCompile(`id="panel-diagnostics"[^>]*\shidden`).MatchString(body) {
		t.Error("diagnostics panel must be hidden by default")
	}
}
