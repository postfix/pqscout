package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

// svcOracle folds the synthetic probe targets into services by hand (every probe
// target of a synthetic service carries the same grade), independent of serviceStats.
type svcOracle struct {
	total, graded, ready int
	risk                 map[model.RiskLevel]int
	ca                   map[string]int
}

func oracleOf(rep model.ScanReport) svcOracle {
	o := svcOracle{risk: map[model.RiskLevel]int{}, ca: map[string]int{}}
	seen := map[string]bool{}
	for _, ep := range rep.Endpoints {
		k := model.ServiceKey(ep.Target)
		if seen[k] {
			continue
		}
		seen[k] = true
		o.total++
		if ep.EndpointClass != model.ClassGraded {
			continue
		}
		o.graded++
		o.risk[ep.Grade.Risk.Level]++
		if ep.Grade.KEXHNDL.Status == model.GradePass {
			o.ready++
		}
		o.ca[ep.TLS.CAIssuer]++
	}
	return o
}

func render(t *testing.T, fn func(*bytes.Buffer) error) string {
	t.Helper()
	var b bytes.Buffer
	if err := fn(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

func TestServiceUnit_TableLines(t *testing.T) {
	rep := syntheticSiteReport()
	o := oracleOf(rep)
	out := render(t, func(b *bytes.Buffer) error { return WriteTable(b, rep) })
	wantSvc := fmt.Sprintf("Services (name+port+protocol): Total=%d Reachable=", o.total)
	wantRisk := fmt.Sprintf("| Graded=%d | Risk (graded services): critical=%d high=%d medium=%d low=%d unknown=%d | PQC-ready (KEX/HNDL pass)=%d",
		o.graded, o.risk[model.RiskCritical], o.risk[model.RiskHigh], o.risk[model.RiskMedium], o.risk[model.RiskLow], o.risk[model.RiskUnknown], o.ready)
	for _, w := range []string{wantSvc, wantRisk,
		fmt.Sprintf("CA Issuers (services): Test CA (%d)", o.ca["Test CA"])} {
		if !strings.Contains(out, w) {
			t.Errorf("table lacks %q", w)
		}
	}
	if strings.Contains(strings.ToLower(out), "probe target") || strings.Contains(out, "Risk (probe targets") || strings.Contains(out, "Grade (graded probe targets)") {
		t.Errorf("table still shows a probe-target risk/grade line")
	}
}

func TestServiceUnit_MarkdownTables(t *testing.T) {
	rep := syntheticSiteReport()
	o := oracleOf(rep)
	out := render(t, func(b *bytes.Buffer) error { return WriteMarkdown(b, rep) })
	want := fmt.Sprintf("| %d | %d | %d | %d | %d |", o.risk[model.RiskCritical], o.risk[model.RiskHigh], o.risk[model.RiskMedium], o.risk[model.RiskLow], o.risk[model.RiskUnknown])
	for _, w := range []string{"## Risk Summary (graded services)", want, fmt.Sprintf("| Test CA | %d |", o.ca["Test CA"]),
		"| CA Issuer | Services |", fmt.Sprintf("PQC-ready (KEX/HNDL pass)=%d", o.ready)} {
		if !strings.Contains(out, w) {
			t.Errorf("markdown lacks %q", w)
		}
	}
}

func TestServiceUnit_SiteIndexFigures(t *testing.T) {
	rep := syntheticSiteReport()
	o := oracleOf(rep)
	idx := builtSite(t)["index.html"]
	legend := regexp.MustCompile(`legend-val">(\d+) \(`).FindAllStringSubmatch(idx, -1)
	sum := 0
	for _, m := range legend {
		n, _ := strconv.Atoi(m[1])
		if n > o.total {
			t.Errorf("legend figure %d exceeds services total %d", n, o.total)
		}
		sum += n
	}
	if len(legend) != 5 || sum != o.graded {
		t.Errorf("legend has %d entries summing to %d, want 5 summing to graded services %d", len(legend), sum, o.graded)
	}
	text := tagRe.ReplaceAllString(idx, "|")
	for _, w := range []string{fmt.Sprintf("%d of %d services", o.ready, o.total), ">Graded services</text>", "Graded services by risk level"} {
		if !strings.Contains(idx, w) && !strings.Contains(text, w) {
			t.Errorf("index lacks %q", w)
		}
	}
	if strings.Contains(idx, "Graded probe targets") || strings.Contains(idx, "probe targets: KEX") {
		t.Errorf("index still counts probe targets in the overview")
	}
	if !strings.Contains(idx, fmt.Sprintf("Critical: %d · High: %d (services)", o.risk[model.RiskCritical], o.risk[model.RiskHigh])) {
		t.Errorf("critical/high KPI is not in services")
	}
	if !strings.Contains(idx, fmt.Sprintf("Test CA: %d service(s)", o.ca["Test CA"])) {
		t.Errorf("CA top list is not in services")
	}
}

func TestServiceUnit_SingleFileHTMLCarriesServiceStats(t *testing.T) {
	rep := syntheticSiteReport()
	o := oracleOf(rep)
	out := render(t, func(b *bytes.Buffer) error { return WriteHTML(b, rep) })
	for _, w := range []string{fmt.Sprintf(`"services_graded":%d`, o.graded), fmt.Sprintf(`"services_pqc_ready":%d`, o.ready),
		`summary.service_risk`, `summary.service_dimensions`, `"Graded services"`, ` services: KEX / HNDL pass`} {
		if !strings.Contains(out, w) {
			t.Errorf("single-file html lacks %q", w)
		}
	}
	for _, bad := range []string{`"Probe targets"`, `probe targets: KEX / HNDL pass`, `summary.risk`} {
		if strings.Contains(out, bad) {
			t.Errorf("single-file html still contains %q", bad)
		}
	}
}

// Probe targets are not a user-facing unit: no human-readable output names them.
func TestServiceUnit_NoProbeTargetWordingInHumanOutputs(t *testing.T) {
	rep := syntheticSiteReport()
	scriptRe := regexp.MustCompile(`(?is)<script[^>]*id=["']pqscout-report-data["'][^>]*>.*?</script>`)
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	outs := map[string]string{
		"table":    render(t, func(b *bytes.Buffer) error { return WriteTable(b, rep) }),
		"markdown": render(t, func(b *bytes.Buffer) error { return WriteMarkdown(b, rep) }),
		"html":     scriptRe.ReplaceAllString(render(t, func(b *bytes.Buffer) error { return WriteHTML(b, rep) }), ""),
		"pdf":      strings.Join(d.texts, "\n"),
	}
	for n, c := range builtSite(t) {
		if strings.HasSuffix(n, ".html") {
			outs["site/"+n] = c
		}
	}
	for name, out := range outs {
		if i := strings.Index(strings.ToLower(out), "probe target"); i >= 0 {
			t.Errorf("%s names probe targets: ...%s...", name, out[max(0, i-60):min(len(out), i+60)])
		}
	}
}

// Manual check on a real scan: PQSCOUT_HTML_SRC=<report.json> PQSCOUT_TEXT_OUT=<dir>
// writes report.md and report.txt (table).
func TestRenderRealMarkdownAndTable(t *testing.T) {
	src, dir := os.Getenv("PQSCOUT_HTML_SRC"), os.Getenv("PQSCOUT_TEXT_OUT")
	if src == "" || dir == "" {
		t.Skip("PQSCOUT_HTML_SRC / PQSCOUT_TEXT_OUT not set")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	var rep model.ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	for name, fn := range map[string]func(io.Writer, model.ScanReport) error{"report.md": WriteMarkdown, "report.txt": WriteTable} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := fn(f, rep); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
}
