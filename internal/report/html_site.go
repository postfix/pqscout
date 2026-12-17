package report

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

// Multi-page static HTML report (--html-out DIR). Vocabulary: ENDPOINT = DNS name,
// SERVICE = name+port+protocol, PROBE TARGET = one IP per service. Pages link to each
// other with relative hrefs only and need no JavaScript, so the site opens from file://.

const (
	siteEndpointsPerPage   = 200
	siteServicesPerPage    = 500
	siteDiagnosticsPerPage = 200
	siteRemediationOnIndex = 30
	// A page is closed early once it holds this many bytes of rows, so a page stays well
	// below 3 MB even when single rows are large (many probes).
	sitePageByteBudget = 2 << 20
)

// IsHTMLSitePath reports whether an --html-out value selects the multi-page site: an
// existing directory, a path ending in "/" or a path without a ".html" suffix.
func IsHTMLSitePath(p string) bool {
	if strings.HasSuffix(p, "/") || strings.HasSuffix(p, string(filepath.Separator)) {
		return true
	}
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return true
	}
	return !strings.HasSuffix(strings.ToLower(p), ".html")
}

type siteService struct {
	idx     int
	name    string
	port    int
	proto   model.Protocol
	targets []model.EndpointResult
	class   model.EndpointClass
	rep     model.EndpointResult // the probe target that decides the service class and risk
	sev     int
	anchor  string
	page    int // services page number, 1-based
}

type siteName struct {
	idx      int
	name     string
	services []*siteService
	class    model.EndpointClass
	rep      *siteService
	sev      int
}

// severity orders worst first: errored and critical, high, partial, n/a, unconfirmed,
// unreachable, then medium and low graded.
func severity(c model.EndpointClass, lvl model.RiskLevel) int {
	switch c {
	case model.ClassErrored:
		return 0
	case model.ClassPartial:
		return 3
	case model.ClassNA:
		return 4
	case model.ClassUnconfirmed:
		return 5
	case model.ClassUnreachable:
		return 6
	}
	switch lvl {
	case model.RiskCritical:
		return 1
	case model.RiskHigh:
		return 2
	case model.RiskMedium:
		return 7
	case model.RiskLow:
		return 8
	}
	return 9
}

func riskOf(ep model.EndpointResult) model.RiskLevel {
	if !ep.HasData() || ep.Grade.Risk.Level == "" {
		return model.RiskUnknown
	}
	return ep.Grade.Risk.Level
}

func buildSiteModel(eps []model.EndpointResult) ([]*siteService, []*siteName) {
	byKey := map[string]*siteService{}
	var services []*siteService
	for _, ep := range eps {
		k := model.ServiceKey(ep.Target)
		s := byKey[k]
		if s == nil {
			s = &siteService{name: model.NameOf(ep.Target), port: ep.Target.Port, proto: ep.Target.Protocol}
			byKey[k] = s
			services = append(services, s)
		}
		s.targets = append(s.targets, ep)
	}
	for _, s := range services {
		classes := make([]model.EndpointClass, len(s.targets))
		for i, t := range s.targets {
			classes[i] = t.EffectiveClass()
		}
		s.class = model.ServiceClass(classes...)
		best := -1
		for i, t := range s.targets {
			if t.EffectiveClass() != s.class {
				continue
			}
			if v := severity(s.class, riskOf(t)); best < 0 || v < best {
				best, s.rep = v, s.targets[i]
			}
		}
		s.sev = severity(s.class, riskOf(s.rep))
	}
	sort.SliceStable(services, func(i, j int) bool {
		if services[i].sev != services[j].sev {
			return services[i].sev < services[j].sev
		}
		if a, b := strings.ToLower(services[i].name), strings.ToLower(services[j].name); a != b {
			return a < b
		}
		if services[i].port != services[j].port {
			return services[i].port < services[j].port
		}
		return services[i].proto < services[j].proto
	})
	byName := map[string]*siteName{}
	var names []*siteName
	for i, s := range services {
		s.idx, s.anchor = i, "s"+strconv.Itoa(i+1)
		k := strings.ToLower(s.name)
		n := byName[k]
		if n == nil {
			n = &siteName{name: s.name}
			byName[k] = n
			names = append(names, n)
		}
		n.services = append(n.services, s)
	}
	for _, n := range names {
		classes := make([]model.EndpointClass, len(n.services))
		for i, s := range n.services {
			classes[i] = s.class
		}
		n.class = model.ServiceClass(classes...)
		n.rep = n.services[0] // services are already worst first
		for _, s := range n.services {
			if s.class == n.class {
				n.rep = s
				break
			}
		}
		n.sev = severity(n.class, riskOf(n.rep.rep))
	}
	sort.SliceStable(names, func(i, j int) bool {
		if names[i].sev != names[j].sev {
			return names[i].sev < names[j].sev
		}
		return strings.ToLower(names[i].name) < strings.ToLower(names[j].name)
	})
	for i, n := range names {
		n.idx = i + 1
	}
	return services, names
}

// paginate splits rows into pages of at most per rows and sitePageByteBudget bytes.
func paginate(rows []string, per int) [][]string {
	var pages [][]string
	var cur []string
	size := 0
	for _, r := range rows {
		if len(cur) > 0 && (len(cur) >= per || size+len(r) > sitePageByteBudget) {
			pages = append(pages, cur)
			cur, size = nil, 0
		}
		cur = append(cur, r)
		size += len(r)
	}
	if len(cur) > 0 || len(pages) == 0 {
		pages = append(pages, cur)
	}
	return pages
}

func pageName(prefix string, n int) string { return fmt.Sprintf("%s-%03d.html", prefix, n) }

var esc = html.EscapeString

type siteCtx struct {
	rep   model.ScanReport
	files map[string]string
}

var siteTabs = []struct{ key, label, href string }{
	{"index", "Overview", "index.html"},
	{"endpoints", "Endpoints", "endpoints-001.html"},
	{"services", "Services", "services-001.html"},
	{"diagnostics", "Diagnostics", "diagnostics-001.html"},
	{"remediation", "Remediation", "remediation.html"},
}

// page wraps a body in the shared header, tab bar and stylesheet link.
func (c *siteCtx) page(title, current, body string) string {
	m := c.rep.Metadata
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
	fmt.Fprintf(&b, "<title>%s - PQC Perimeter Assessment Report</title>\n<link rel=\"stylesheet\" href=\"style.css\">\n</head>\n<body>\n<div class=\"container\">\n", esc(title))
	fmt.Fprintf(&b, "<header class=\"header-card\"><div class=\"header-title-group\"><h1>PQC Perimeter Assessment Report</h1><div class=\"meta-row\"><span class=\"policy-badge\">Policy: %s (base: %s)</span><span class=\"meta-pill\">Tool: <strong>%s</strong></span><span class=\"meta-pill\">Scanned: <strong>%s</strong></span></div></div></header>\n",
		esc(orDash(m.PolicyName)), esc(orDash(m.PolicyBase)), esc(orDash(m.ToolVersion)), esc(scannedAtText(m)))
	b.WriteString("<nav class=\"site-tabs no-print\" aria-label=\"Report sections\">")
	for _, t := range siteTabs {
		if t.key == current {
			fmt.Fprintf(&b, "<a class=\"site-tab\" aria-current=\"page\" href=\"%s\">%s</a>", t.href, t.label)
		} else {
			fmt.Fprintf(&b, "<a class=\"site-tab\" href=\"%s\">%s</a>", t.href, t.label)
		}
	}
	b.WriteString("</nav>\n")
	if current != "index" {
		b.WriteString("<p class=\"site-back no-print\"><a href=\"index.html\">Back to overview</a></p>\n")
	}
	b.WriteString(body)
	b.WriteString("\n</div>\n</body>\n</html>\n")
	return b.String()
}

func orDash(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return "-"
	}
	return s
}

func scannedAtText(m model.ScanMetadata) string {
	if m.ScannedAt.IsZero() {
		return "-"
	}
	return m.ScannedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
}

// pagerHTML is the prev/next/page-index bar of a paged section.
func pagerHTML(prefix string, cur, total int) string {
	var b strings.Builder
	b.WriteString("<nav class=\"site-pager no-print\" aria-label=\"Pages\">")
	if cur > 1 {
		fmt.Fprintf(&b, "<a href=\"%s\">Prev</a>", pageName(prefix, cur-1))
	} else {
		b.WriteString("<span class=\"off\">Prev</span>")
	}
	for i := 1; i <= total; i++ {
		if i == cur {
			fmt.Fprintf(&b, "<span class=\"cur\">%d</span>", i)
		} else {
			fmt.Fprintf(&b, "<a href=\"%s\">%d</a>", pageName(prefix, i), i)
		}
	}
	if cur < total {
		fmt.Fprintf(&b, "<a href=\"%s\">Next</a>", pageName(prefix, cur+1))
	} else {
		b.WriteString("<span class=\"off\">Next</span>")
	}
	b.WriteString("</nav>")
	return b.String()
}

func (c *siteCtx) paged(prefix, title, tab, intro string, head string, rows []string, per int) {
	pages := paginate(rows, per)
	for i, p := range pages {
		n := i + 1
		var b strings.Builder
		fmt.Fprintf(&b, "<section class=\"table-card\"><div class=\"site-sec\"><h2>%s <span class=\"site-count\">page %d of %d</span></h2>", esc(title), n, len(pages))
		if n == 1 {
			b.WriteString(intro)
		}
		b.WriteString(pagerHTML(prefix, n, len(pages)))
		b.WriteString("</div><div class=\"table-scroll\"><table class=\"site-table\">")
		b.WriteString(head)
		b.WriteString("<tbody>")
		for _, r := range p {
			b.WriteString(r)
		}
		b.WriteString("</tbody></table></div><div class=\"site-sec\">")
		b.WriteString(pagerHTML(prefix, n, len(pages)))
		b.WriteString("</div></section>")
		c.files[pageName(prefix, n)] = c.page(title, tab, b.String())
	}
}

func riskClass(ep model.EndpointResult) string {
	switch ep.EffectiveClass() {
	case model.ClassNA, model.ClassUnreachable, model.ClassUnconfirmed:
		return "unknown"
	}
	return string(riskOf(ep))
}

func riskBadgeHTML(ep model.EndpointResult) string {
	return fmt.Sprintf("<span class=\"risk-badge risk-%s\">%s</span>", riskClass(ep), esc(formatRiskBadge(ep)))
}

func classTag(c model.EndpointClass) string {
	return fmt.Sprintf("<span class=\"tag\">%s</span>", esc(string(c)))
}

func serviceLabel(s *siteService) string {
	return fmt.Sprintf("%s:%d/%s", s.name, s.port, s.proto)
}

func (c *siteCtx) servicesRows(services []*siteService, remIdx map[remediationGroupKey]int) []string {
	rows := make([]string, len(services))
	for i, s := range services {
		rep := s.rep
		var b strings.Builder
		pq, ca := "-", "-"
		if rep.EffectiveClass() == model.ClassGraded || rep.EffectiveClass() == model.ClassPartial {
			pq = string(rep.Grade.KEXHNDL.Status)
			if rep.TLS != nil && rep.TLS.NegotiatedGroup != "" {
				pq += " (" + rep.TLS.NegotiatedGroup + ")"
			}
		}
		if rep.TLS != nil && rep.TLS.CAIssuer != "" {
			ca = rep.TLS.CAIssuer
		}
		grade := "-"
		if rep.HasData() {
			grade = fmt.Sprintf("<span class=\"grade-pill grade-%s\">%s</span>", esc(string(rep.Grade.Overall)), esc(string(rep.Grade.Overall)))
		}
		fmt.Fprintf(&b, "<tr class=\"data-row\" id=\"%s\" data-class=\"%s\" data-risk=\"%s\"><td class=\"mono\">%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td class=\"summary-cell\">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
			s.anchor, esc(string(s.class)), esc(riskClass(rep)), esc(serviceLabel(s)), classTag(s.class), len(s.targets), grade, riskBadgeHTML(rep),
			esc(formatRiskSummary(rep)), esc(pq), esc(ca), esc(orDash(model.CanonicalCloudProvider(rep.CloudProvider))))
		fmt.Fprintf(&b, "<tr class=\"detail-row\"><td colspan=\"9\"><details><summary>%d IP address(es), certificate and remediation</summary>", len(s.targets))
		if rep.TLS != nil && len(rep.TLS.CertChain) > 0 {
			l := rep.TLS.CertChain[0]
			fmt.Fprintf(&b, "<p class=\"site-cert\">Leaf: %s | issuer: %s | expires: %s (%d days) | chain length: %d</p>",
				esc(l.Subject), esc(l.Issuer), l.NotAfter.UTC().Format("2006-01-02"), l.RemainingDays, len(rep.TLS.CertChain))
		}
		if r := rep.Remediation; r != nil {
			key := remediationGroupKey{Platform: r.Platform, Ownership: r.Ownership, Priority: r.Priority}
			fmt.Fprintf(&b, "<p>Remediation: <a href=\"remediation.html#r%d\">%s (%s)</a> - %s</p>", remIdx[key]+1, esc(r.Platform), esc(r.Priority), esc(r.Summary))
		}
		b.WriteString("<table class=\"site-table\"><thead><tr><th>IP address</th><th>Class</th><th>Diagnostic</th><th>Retries</th></tr></thead><tbody>")
		for _, t := range s.targets {
			diag := "-"
			if t.Diagnostic != nil {
				diag = model.DiagnosticText(t.EffectiveClass(), *t.Diagnostic)
			}
			ip := t.ResolvedIP
			if ip == "" {
				ip = t.Target.Host
			}
			retries := 0
			for _, p := range t.Probes {
				retries += p.Retries
			}
			fmt.Fprintf(&b, "<tr><td class=\"mono\">%s</td><td>%s</td><td>%s</td><td>%d</td></tr>", esc(ip), classTag(t.EffectiveClass()), esc(diag), retries)
		}
		b.WriteString("</tbody></table></details></td></tr>\n")
		rows[i] = b.String()
	}
	return rows
}

func (c *siteCtx) endpointsRows(names []*siteName) []string {
	rows := make([]string, len(names))
	for i, n := range names {
		provs := map[string]bool{}
		var b strings.Builder
		var links []string
		for _, s := range n.services {
			for _, t := range s.targets {
				if t.CloudProvider != "" {
					provs[model.CanonicalCloudProvider(t.CloudProvider)] = true
				}
			}
			links = append(links, fmt.Sprintf("<a href=\"%s#%s\">%d/%s</a>", pageName("services", s.page), s.anchor, s.port, esc(string(s.proto))))
		}
		var pl []string
		for p := range provs {
			pl = append(pl, p)
		}
		sort.Strings(pl)
		fmt.Fprintf(&b, "<tr class=\"data-row\" id=\"n%d\" data-class=\"%s\" data-risk=\"%s\"><td class=\"mono\">%s</td><td>%d</td><td class=\"site-links\">%s</td><td>%s</td><td>%s</td><td class=\"summary-cell\">%s</td><td>%s</td></tr>\n",
			n.idx, esc(string(n.class)), esc(riskClass(n.rep.rep)), esc(n.name), len(n.services), strings.Join(links, " "), classTag(n.class),
			riskBadgeHTML(n.rep.rep), esc(formatRiskSummary(n.rep.rep)), esc(orDash(strings.Join(pl, ", "))))
		rows[i] = b.String()
	}
	return rows
}

// WriteHTMLSite writes the multi-page static report into dir (created if missing; its
// parent must exist).
func WriteHTMLSite(dir string, report model.ScanReport) error {
	if report.SchemaVersion == "" {
		report.SchemaVersion = model.SchemaVersion
	}
	report.Summary = summaryOf(report)
	c := &siteCtx{rep: report, files: map[string]string{"style.css": siteCSS()}}
	services, names := buildSiteModel(report.Endpoints)
	groups := groupRemediations(report.Endpoints)
	remIdx := map[remediationGroupKey]int{}
	for i, g := range groups {
		remIdx[remediationGroupKey{g.Platform, g.Ownership, g.Priority}] = i
	}

	svcPages := paginate(c.servicesRows(services, remIdx), siteServicesPerPage)
	// Page numbers must be known before the endpoint rows can link to services.
	pos := 0
	for pn, p := range svcPages {
		for range p {
			services[pos].page = pn + 1
			pos++
		}
	}
	c.paged("services", "Services (name:port/protocol)", "services", "", "<thead><tr><th>Service</th><th>Class</th><th>IPs</th><th>Grade</th><th>Risk</th><th>Risk summary</th><th>PQ group result</th><th>CA</th><th>Provider</th></tr></thead>", flatten(svcPages), siteServicesPerPage)
	c.paged("endpoints", "Endpoints (DNS names)", "endpoints", "", "<thead><tr><th>Endpoint (DNS name)</th><th>Services</th><th>Service links (port/protocol)</th><th>Worst class</th><th>Worst risk</th><th>Risk summary</th><th>Providers</th></tr></thead>", c.endpointsRows(names), siteEndpointsPerPage)
	c.diagnosticsPages(services)
	c.remediationPage(groups)
	c.files["index.html"] = c.page("Overview", "index", c.indexBody(services, groups))

	// Create the site directory itself but not its parents, like the single-file mode
	// that fails when the target directory is missing.
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
		return err
	}
	// Remove pages of an earlier, larger run so no stale page stays linked-to-nothing.
	for _, pat := range []string{"endpoints-*.html", "services-*.html", "diagnostics-*.html"} {
		old, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, f := range old {
			_ = os.Remove(f)
		}
	}
	for name, content := range c.files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func flatten(pages [][]string) []string {
	var out []string
	for _, p := range pages {
		out = append(out, p...)
	}
	return out
}

// siteCSS reuses the single-file report's stylesheet and adds the site-only rules.
func siteCSS() string {
	src := htmlReportTemplateSource
	a := strings.Index(src, "<style>")
	z := strings.Index(src, "</style>")
	base := ""
	if a >= 0 && z > a {
		base = src[a+len("<style>") : z]
	}
	return base + siteExtraCSS
}

const siteExtraCSS = `
  .site-tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; border-bottom: 1px solid var(--border-strong); }
  .site-tab { padding: 9px 18px; border: 1px solid transparent; border-bottom: none; border-radius: 8px 8px 0 0; color: var(--text-muted); text-decoration: none; font-weight: 600; font-size: 0.9rem; }
  .site-tab:hover { color: var(--text); background: var(--surface-subtle); }
  .site-tab[aria-current="page"] { background: var(--surface); color: var(--indigo-dark); border-color: var(--border-strong); }
  .site-back { margin: 0 0 14px; font-size: 0.85rem; }
  .site-back a, .site-pager a, .site-links a, .site-sec a { color: var(--indigo-dark); }
  .site-sec { padding: 14px 20px; }
  .site-sec h2 { margin: 0 0 8px; font-size: 1.05rem; }
  .site-count { font-size: 0.8rem; font-weight: 500; color: var(--text-soft); margin-left: 8px; }
  .site-pager { display: flex; flex-wrap: wrap; gap: 4px; margin: 8px 0; font-size: 0.85rem; }
  .site-pager a, .site-pager span { padding: 3px 9px; border: 1px solid var(--border-strong); border-radius: 6px; text-decoration: none; background: var(--surface); }
  .site-pager .cur { background: var(--indigo); color: #fff; border-color: var(--indigo); }
  .site-pager .off { color: var(--text-soft); background: var(--surface-subtle); }
  .site-table { width: 100%; border-collapse: collapse; }
  .site-table th { text-align: left; padding: 8px 10px; background: var(--surface-subtle); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.03em; color: var(--text-muted); }
  .site-table td { padding: 7px 10px; border-top: 1px solid var(--border); vertical-align: top; font-size: 0.85rem; }
  .site-table .site-table { margin: 6px 0; }
  .detail-row > td { background: #f8fafc; padding: 4px 10px; }
  .detail-row summary { cursor: pointer; color: var(--indigo-dark); font-size: 0.8rem; }
  .site-cert { font-size: 0.8rem; color: var(--text-muted); margin: 6px 0; word-break: break-word; }
  .site-links a { margin-right: 8px; white-space: nowrap; }
  .site-table .summary-cell { max-width: 280px; font-size: 0.78rem; line-height: 1.35; }
  .site-table td, .site-table th { padding: 6px 8px; }
  .detail-row .site-table td { padding: 3px 8px; line-height: 1.3; }
  .detail-row .site-table { width: auto; min-width: 60%; }
  .kpi-sub { white-space: normal; }
  .table-card { margin-bottom: 20px; }
  .remediation-section { margin-top: 24px; }
  .site-sub { margin: 18px 20px 6px; font-size: 0.95rem; }
  .site-hbar { display: grid; grid-template-columns: minmax(120px, 220px) 1fr 60px; gap: 8px; align-items: center; font-size: 0.82rem; margin: 4px 0; }
  .site-hbar .bar { height: 10px; border-radius: 3px; background: #f1f5f9; }
  .site-hbar .bar i { display: block; height: 100%; border-radius: 3px; }
  .site-hbar .lbl { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
`
