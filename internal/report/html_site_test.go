package report

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// syntheticSiteReport: 3,000 names, 10,000 services, 30,000 probe targets, mixed classes.
func syntheticSiteReport() model.ScanReport {
	protos := []struct {
		port  int
		proto model.Protocol
	}{{443, model.ProtocolTLS}, {8443, model.ProtocolTLS}, {22, model.ProtocolSSH}, {25, model.ProtocolSMTP}, {993, model.ProtocolIMAP}}
	reasons := []model.Reason{model.ReasonPortClosed, model.ReasonConnectTimeout, model.ReasonSilentDrop, model.ReasonTargetTimeout, model.ReasonUnsupportedService}
	rep := model.ScanReport{SchemaVersion: model.SchemaVersion}
	rep.Metadata = model.ScanMetadata{ToolVersion: "test", PolicyName: "nist", PolicyBase: "nist", ScannedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	rep.Summary.Risk = model.NewRiskCounts()
	rep.Summary.Overall = model.NewStatusCounts()
	rep.Summary.KEXHNDL = model.NewStatusCounts()
	rep.Summary.CAIssuers = map[string]int{}
	rep.Summary.CloudProviders = map[string]int{}
	svc := 0
	for i := 0; svc < 10000; i++ {
		name := fmt.Sprintf("host%04d.example.com", i%3000)
		if i >= 3000 { // names beyond 3000 would repeat; services per name are 3 or 4 instead
			break
		}
		n := 3
		if i < 1000 {
			n = 4
		}
		for j := 0; j < n && svc < 10000; j++ {
			p := protos[(i+j)%len(protos)]
			k := svc % 20
			var class model.EndpointClass
			switch {
			case k == 0:
				class = model.ClassErrored
			case k <= 3:
				class = model.ClassPartial
			case k <= 6:
				class = model.ClassNA
			case k <= 9:
				class = model.ClassUnconfirmed
			case k <= 12:
				class = model.ClassUnreachable
			default:
				class = model.ClassGraded
			}
			for t := 0; t < 3; t++ {
				ep := model.EndpointResult{
					Target:        model.Target{Host: fmt.Sprintf("10.%d.%d.%d", svc/250%250, svc%250, t+1), Port: p.port, Protocol: p.proto, SNI: name, Source: "discover"},
					ResolvedIP:    fmt.Sprintf("10.%d.%d.%d", svc/250%250, svc%250, t+1),
					EndpointClass: class,
					Reachability:  model.Reachability("reachable"),
				}
				if i%4 == 0 {
					ep.CloudProvider = "Cloudflare"
				}
				if class == model.ClassGraded {
					lvl := model.RiskLow
					switch {
					case svc%7 == 0:
						lvl = model.RiskCritical
					case svc%5 == 0:
						lvl = model.RiskHigh
					case svc%3 == 0:
						lvl = model.RiskMedium
					}
					st := model.GradePass
					if lvl == model.RiskCritical || lvl == model.RiskHigh {
						st = model.GradeFail
					}
					ep.Grade = model.GradeVerdict{Overall: st, KEXHNDL: model.DimensionGrade{Status: st},
						Risk: model.RiskAssessment{Score: 10, Level: lvl, Summary: "risk summary " + string(lvl)}}
					ep.TLS = &model.TLSResult{CAIssuer: "Test CA", CertChain: []model.CertInfo{{Subject: "CN=" + name, Issuer: "CN=Test CA", RemainingDays: 90, NotAfter: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}, {Position: 1, Subject: "CN=Test CA"}}}
					ep.Remediation = &model.RemediationPlan{Priority: fmt.Sprintf("P%d-X", svc%4), Platform: fmt.Sprintf("Platform %d", svc%45), Ownership: "self-managed", Summary: "fix it", Steps: []string{"step one"}}
					rep.Summary.Risk[lvl]++
					rep.Summary.Overall[st]++
					rep.Summary.CAIssuers["Test CA"]++
				} else {
					r := reasons[svc%len(reasons)]
					ep.Diagnostic = &model.Diagnostic{Status: model.StatusTimeout, Reason: r, Evidence: "evidence text"}
					for q := 0; q < 6; q++ {
						ep.Probes = append(ep.Probes, model.ProbeRecord{Stage: "tls_groups", Group: fmt.Sprintf("g%d", q), Status: model.StatusTimeout, Reason: r, Retries: q % 2})
					}
				}
				rep.Endpoints = append(rep.Endpoints, ep)
			}
			svc++
		}
	}
	rep.Summary.Total = len(rep.Endpoints)
	return rep
}

var (
	siteOnce  sync.Once
	siteDir   string
	siteFiles map[string]string
	siteErr   error
)

// builtSite renders the synthetic report once per test binary and returns file contents.
func builtSite(t *testing.T) map[string]string {
	t.Helper()
	siteOnce.Do(func() {
		siteDir, siteErr = os.MkdirTemp("", "pqscout-site-*")
		if siteErr != nil {
			return
		}
		if siteErr = WriteHTMLSite(siteDir, syntheticSiteReport()); siteErr != nil {
			return
		}
		siteFiles = map[string]string{}
		ents, err := os.ReadDir(siteDir)
		if err != nil {
			siteErr = err
			return
		}
		for _, e := range ents {
			b, err := os.ReadFile(filepath.Join(siteDir, e.Name()))
			if err != nil {
				siteErr = err
				return
			}
			siteFiles[e.Name()] = string(b)
		}
	})
	if siteErr != nil {
		t.Fatal(siteErr)
	}
	return siteFiles
}

func TestMain(m *testing.M) {
	code := m.Run()
	if siteDir != "" {
		_ = os.RemoveAll(siteDir)
	}
	os.Exit(code)
}

func pagesOf(files map[string]string, prefix string) []string {
	var out []string
	for n := range files {
		if strings.HasPrefix(n, prefix+"-") && strings.HasSuffix(n, ".html") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

var (
	hrefRe = regexp.MustCompile(`href="([^"]*)"`)
	idRe   = regexp.MustCompile(`id="([^"]*)"`)
)

func TestSite_PageCountsSizesAndLinks(t *testing.T) {
	files := builtSite(t)
	if got := len(pagesOf(files, "endpoints")); got != 15 {
		t.Errorf("endpoints pages = %d, want 15 (3000 names / 200)", got)
	}
	if got := len(pagesOf(files, "services")); got < 20 {
		t.Errorf("services pages = %d, want >= 20 (10000 services / 500)", got)
	}
	for _, n := range []string{"index.html", "remediation.html", "style.css", "endpoints-001.html", "services-001.html", "diagnostics-001.html"} {
		if _, ok := files[n]; !ok {
			t.Errorf("missing %s", n)
		}
	}
	ids := map[string]map[string]bool{}
	for n, c := range files {
		if len(c) > 3<<20 {
			t.Errorf("%s is %d bytes, over 3 MB", n, len(c))
		}
		if strings.HasSuffix(n, ".html") {
			ids[n] = map[string]bool{}
			for _, m := range idRe.FindAllStringSubmatch(c, -1) {
				ids[n][m[1]] = true
			}
		}
	}
	checked := 0
	for n, c := range files {
		if !strings.HasSuffix(n, ".html") {
			continue
		}
		for _, m := range hrefRe.FindAllStringSubmatch(c, -1) {
			h := m[1]
			if strings.HasPrefix(h, "http") || h == "style.css" {
				continue
			}
			file, frag, _ := strings.Cut(h, "#")
			if file == "" {
				file = n
			}
			set, ok := ids[file]
			if !ok {
				t.Fatalf("%s: link %q targets a missing file", n, h)
			}
			if frag != "" && !set[frag] {
				t.Fatalf("%s: link %q targets a missing anchor", n, h)
			}
			checked++
		}
	}
	if checked < 10000 {
		t.Errorf("only %d internal links checked", checked)
	}
}

func TestSite_NavOnEveryPageAndCurrentTabHighlighted(t *testing.T) {
	files := builtSite(t)
	tabs := []string{"Overview", "Endpoints", "Services", "Diagnostics", "Remediation"}
	cur := regexp.MustCompile(`<a class="site-tab" aria-current="page" href="[^"]*">([^<]*)</a>`)
	for n, c := range files {
		if !strings.HasSuffix(n, ".html") {
			continue
		}
		for _, tb := range tabs {
			if !strings.Contains(c, ">"+tb+"</a>") {
				t.Errorf("%s: tab %s missing", n, tb)
			}
		}
		want := map[string]string{"index": "Overview", "endpoints": "Endpoints", "services": "Services", "diagnostics": "Diagnostics", "remediation": "Remediation"}[strings.SplitN(strings.TrimSuffix(n, ".html"), "-", 2)[0]]
		m := cur.FindAllStringSubmatch(c, -1)
		if len(m) != 1 || m[0][1] != want {
			t.Errorf("%s: current tab = %v, want exactly %s", n, m, want)
		}
		if n != "index.html" && !strings.Contains(c, "Back to overview") {
			t.Errorf("%s: no back-to-overview link", n)
		}
	}
	p2 := files["services-002.html"]
	for _, w := range []string{`>Prev</a>`, `>Next</a>`, `href="services-001.html"`, `href="services-003.html"`} {
		if !strings.Contains(p2, w) {
			t.Errorf("services-002 pager lacks %s", w)
		}
	}
}

var (
	rowRe   = regexp.MustCompile(`<tr class="data-row" id="[^"]*" data-class="([^"]*)" data-risk="([^"]*)"`)
	groupRe = regexp.MustCompile(`data-group="([^"|]*)\|([^"]*)" data-count="(\d+)"`)
)

func TestSite_DiagnosticsPageOneHasGroupedCountsAndOnlyNonGraded(t *testing.T) {
	files := builtSite(t)
	// Independent oracle: fold the synthetic probe targets into services by hand.
	type svcKey struct {
		name  string
		port  int
		proto model.Protocol
	}
	first := map[svcKey]model.EndpointResult{}
	for _, ep := range syntheticSiteReport().Endpoints {
		k := svcKey{ep.Target.SNI, ep.Target.Port, ep.Target.Protocol}
		if _, ok := first[k]; !ok {
			first[k] = ep
		}
	}
	want := map[string]int{}
	nonGraded := 0
	for _, ep := range first {
		if ep.EndpointClass != model.ClassGraded {
			want[string(ep.EndpointClass)+"|"+string(ep.Diagnostic.Reason)]++
			nonGraded++
		}
	}
	got := map[string]int{}
	for _, m := range groupRe.FindAllStringSubmatch(files["diagnostics-001.html"], -1) {
		n, _ := strconv.Atoi(m[3])
		got[m[1]+"|"+m[2]] = n
	}
	if len(want) == 0 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("grouped counts on diagnostics-001:\n got %v\nwant %v", got, want)
	}
	if strings.Contains(files["diagnostics-002.html"], "data-group=") {
		t.Errorf("grouped counts repeated on page 2")
	}
	rows := 0
	for _, p := range pagesOf(files, "diagnostics") {
		for _, m := range rowRe.FindAllStringSubmatch(files[p], -1) {
			rows++
			if m[1] == "graded" {
				t.Fatalf("%s lists a graded service", p)
			}
		}
	}
	if rows != nonGraded {
		t.Errorf("diagnostic rows = %d, want %d non-graded services", rows, nonGraded)
	}
	p1 := files["diagnostics-001.html"]
	for _, w := range []string{"result describes the edge, not the origin", "<details>", "tls_groups", "Services by class"} {
		if !strings.Contains(p1, w) {
			t.Errorf("diagnostics-001 lacks %q", w)
		}
	}
}

// tier: 0 errored or critical, 1 high, 2 other non-graded, 3 medium or low graded.
func tierOf(class, risk string) int {
	switch {
	case class == "errored" || (class == "graded" && risk == "critical"):
		return 0
	case class == "graded" && risk == "high":
		return 1
	case class != "graded":
		return 2
	}
	return 3
}

func TestSite_ListsSortWorstFirst(t *testing.T) {
	files := builtSite(t)
	for _, prefix := range []string{"services", "endpoints", "diagnostics"} {
		last, seen := -1, 0
		for _, p := range pagesOf(files, prefix) {
			for _, m := range rowRe.FindAllStringSubmatch(files[p], -1) {
				tier := tierOf(m[1], m[2])
				if prefix == "endpoints" && m[1] == "graded" && m[2] != "critical" && m[2] != "high" {
					tier = 3
				}
				if tier < last {
					t.Fatalf("%s %s: row tier %d after tier %d (class=%s risk=%s)", prefix, p, tier, last, m[1], m[2])
				}
				last = tier
				seen++
			}
		}
		if seen == 0 {
			t.Errorf("%s: no rows parsed", prefix)
		}
	}
	m := rowRe.FindStringSubmatch(files["services-001.html"])
	if m[1] != "errored" {
		t.Errorf("first service row class = %s, want errored", m[1])
	}
}

func TestSite_RemediationFullAndIndexCapped(t *testing.T) {
	files := builtSite(t)
	groups := groupRemediations(syntheticSiteReport().Endpoints)
	if len(groups) <= siteRemediationOnIndex {
		t.Fatalf("fixture has only %d groups; need more than the index cap", len(groups))
	}
	if got := strings.Count(files["remediation.html"], `class="rem-card"`); got != len(groups) {
		t.Errorf("remediation.html cards = %d, want %d", got, len(groups))
	}
	if got := strings.Count(files["index.html"], `class="rem-card"`); got != siteRemediationOnIndex {
		t.Errorf("index cards = %d, want %d", got, siteRemediationOnIndex)
	}
	if !strings.Contains(files["index.html"], fmt.Sprintf(`href="remediation.html">All %d remediation groups`, len(groups))) {
		t.Errorf("index lacks the link to the full remediation list")
	}
	if !strings.Contains(files["remediation.html"], `id="r31"`) {
		t.Errorf("remediation.html lacks group anchors")
	}
}

func TestSite_IndexOverviewContent(t *testing.T) {
	files := builtSite(t)
	idx := files["index.html"]
	for _, w := range []string{
		"Endpoints (DNS names): 3000", "Services (name+port+protocol): 10000",
		`class="kpi-card"`, `class="donut-svg"`, ">Graded services</text>", "services: KEX / HNDL pass",
		"Services by class", `data-group="errored|port_closed"`, "CA issuers", "Cloud / CDN providers", "Servers", "Test CA", "Cloudflare",
		"KEX / HNDL", "Auth Lifetime", "Classical Hygiene",
	} {
		if !strings.Contains(idx, w) {
			t.Errorf("index.html lacks %q", w)
		}
	}
	for n, c := range files {
		if strings.HasSuffix(n, ".html") && strings.Contains(c, "<script") {
			t.Errorf("%s uses a script", n)
		}
	}
}

func TestIsHTMLSitePath(t *testing.T) {
	dir := t.TempDir()
	dotHTMLDir := filepath.Join(dir, "looks.html")
	if err := os.Mkdir(dotHTMLDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"report.html":                   false,
		"out/report.HTML":               false,
		"site":                          true,
		"out/site/":                     true,
		"report.htm":                    true,
		filepath.Join(dir, "newsite"):   true,
		dir:                             true,
		dotHTMLDir:                      true, // an existing directory wins over the suffix
		filepath.Join(dir, "file.html"): false,
	}
	for p, want := range cases {
		if got := IsHTMLSitePath(p); got != want {
			t.Errorf("IsHTMLSitePath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestWriteHTMLSite_DoesNotCreateMissingParent(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope", "site")
	if err := WriteHTMLSite(missing, model.ScanReport{}); err == nil {
		t.Fatal("expected an error for a missing parent directory")
	}
}

func TestWriteHTMLSite_EmptyReportAndStalePagesRemoved(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "services-099.html")
	if err := os.WriteFile(stale, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTMLSite(dir, model.ScanReport{}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"index.html", "endpoints-001.html", "services-001.html", "diagnostics-001.html", "remediation.html", "style.css"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("missing %s: %v", n, err)
		}
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale page not removed: %v", err)
	}
}

func TestREADMEDocumentsBothHTMLModes(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(b)
	for _, w := range []string{"### Multi-page HTML site", "index.html", "endpoints-NNN.html", "services-NNN.html", "diagnostics-NNN.html", "remediation.html", "ends in `.html`", "no JavaScript"} {
		if !strings.Contains(readme, w) {
			t.Errorf("README lacks %q", w)
		}
	}
}

func TestSite_EndpointsPageIncludesRiskSummary(t *testing.T) {
	files := builtSite(t)
	ep1 := files["endpoints-001.html"]
	if !strings.Contains(ep1, "<th>Risk summary</th>") {
		t.Errorf("endpoints-001.html lacks %q", "<th>Risk summary</th>")
	}
	foundGradedSummary := false
	for _, p := range pagesOf(files, "endpoints") {
		if strings.Contains(files[p], `<td class="summary-cell">risk summary `) {
			foundGradedSummary = true
			break
		}
	}
	if !foundGradedSummary {
		t.Errorf("no endpoints-*.html page contains graded risk summary cells")
	}
}
