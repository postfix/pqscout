package report

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

var diagClassOrder = []model.EndpointClass{model.ClassErrored, model.ClassPartial, model.ClassNA, model.ClassUnconfirmed, model.ClassUnreachable}

func diagReason(s *siteService) string {
	if s.rep.Diagnostic != nil && s.rep.Diagnostic.Reason != "" {
		return string(s.rep.Diagnostic.Reason)
	}
	return "unspecified"
}

// reasonCount is the number of non-graded services in one class with one reason.
type reasonCount struct {
	Class  model.EndpointClass
	Reason string
	N      int
}

// reasonCounts counts non-graded services per class and reason: classes in
// diagClassOrder, then count descending, then reason.
func reasonCounts(services []*siteService) []reasonCount {
	counts := map[model.EndpointClass]map[string]int{}
	for _, s := range services {
		if s.class == model.ClassGraded {
			continue
		}
		if counts[s.class] == nil {
			counts[s.class] = map[string]int{}
		}
		counts[s.class][diagReason(s)]++
	}
	var out []reasonCount
	for _, cl := range diagClassOrder {
		start := len(out)
		for r, n := range counts[cl] {
			out = append(out, reasonCount{cl, r, n})
		}
		part := out[start:]
		sort.Slice(part, func(i, j int) bool {
			if part[i].N != part[j].N {
				return part[i].N > part[j].N
			}
			return part[i].Reason < part[j].Reason
		})
	}
	return out
}

// groupedReasonTable counts non-graded services per class and reason, as static HTML.
func groupedReasonTable(services []*siteService) string {
	var b strings.Builder
	b.WriteString("<table class=\"site-table\"><thead><tr><th>Class</th><th>Reason</th><th>Services</th></tr></thead><tbody>")
	rows := reasonCounts(services)
	for _, e := range rows {
		fmt.Fprintf(&b, "<tr data-group=\"%s|%s\" data-count=\"%d\"><td>%s</td><td>%s</td><td>%d</td></tr>", esc(string(e.Class)), esc(e.Reason), e.N, classTag(e.Class), esc(e.Reason), e.N)
	}
	if len(rows) == 0 {
		b.WriteString("<tr><td colspan=\"3\">No non-graded services.</td></tr>")
	}
	b.WriteString("</tbody></table>")
	return b.String()
}

func serviceClassLine(s model.Summary) string {
	sc := s.ServiceClasses
	return fmt.Sprintf("Services by class: graded=%d errored=%d n/a=%d partial=%d unconfirmed=%d unreachable=%d (total=%d, reachable=%d)",
		sc["graded"], sc["errored"], sc["n/a"], sc["partial"], sc["unconfirmed"], sc["unreachable"], s.Services, s.ServicesReachable)
}

func (c *siteCtx) diagnosticsPages(services []*siteService) {
	var rows []string
	edge := false
	for _, s := range services {
		if s.class == model.ClassGraded {
			continue
		}
		note := "-"
		for _, t := range s.targets {
			if t.CloudProvider != "" {
				note, edge = edgeNote+" ("+model.CanonicalCloudProvider(t.CloudProvider)+")", true
				break
			}
		}
		diag := "-"
		if s.rep.Diagnostic != nil {
			diag = model.DiagnosticText(s.class, *s.rep.Diagnostic)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "<tr class=\"data-row\" id=\"d%d\" data-class=\"%s\" data-risk=\"%s\"><td class=\"mono\">%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
			s.idx+1, esc(string(s.class)), esc(riskClass(s.rep)), esc(serviceLabel(s)), classTag(s.class), esc(diagReason(s)), esc(diag), esc(note))
		fmt.Fprintf(&b, "<tr class=\"detail-row\"><td colspan=\"5\"><details><summary>%d probe target(s): probes</summary>", len(s.targets))
		for _, t := range s.targets {
			ip := t.ResolvedIP
			if ip == "" {
				ip = t.Target.Host
			}
			fmt.Fprintf(&b, "<p class=\"site-cert\"><span class=\"mono\">%s</span> %s</p><table class=\"site-table\"><thead><tr><th>Stage</th><th>Group</th><th>Status</th><th>Reason</th><th>Evidence / retries</th></tr></thead><tbody>", esc(ip), classTag(t.EffectiveClass()))
			for _, r := range diagnosticRows([]model.EndpointResult{t}) {
				fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>", esc(r.Stage), esc(r.Group), esc(r.Status), esc(r.Reason), esc(r.Evidence))
			}
			b.WriteString("</tbody></table>")
		}
		b.WriteString("</details></td></tr>\n")
		rows = append(rows, b.String())
	}
	sum := normalizeSummary(c.rep.Summary)
	var intro strings.Builder
	intro.WriteString("<h3 class=\"site-sub\">Why services are not graded</h3>")
	fmt.Fprintf(&intro, "<p class=\"diag-note\">%s</p>", esc(serviceClassLine(sum)))
	fmt.Fprintf(&intro, "<p class=\"diag-note\">Probe targets by class: %s</p>", esc(strings.TrimPrefix(classCountsLine(sum), "Classes: ")))
	if edge {
		fmt.Fprintf(&intro, "<p class=\"diag-note\">CDN / cloud-fronted services: %s.</p>", edgeNote)
	}
	intro.WriteString(groupedReasonTable(services))
	c.paged("diagnostics", "Diagnostics", "diagnostics", intro.String(), "<thead><tr><th>Service</th><th>Class</th><th>Reason</th><th>Diagnostic</th><th>Note</th></tr></thead>", rows, siteDiagnosticsPerPage)
}

var priorityRisk = map[string]string{"P0-Critical": "critical", "P1-High": "high", "P2-Medium": "medium", "P3-Low": "low"}

func ownershipClass(o string) string {
	switch o {
	case "self-managed":
		return "ownership-self"
	case "cloud-managed":
		return "ownership-cloud"
	}
	return "ownership-vendor"
}

func remCardHTML(g remediationGroup, idx int) string {
	lvl := priorityRisk[g.Priority]
	if lvl == "" {
		lvl = "unknown"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<article class=\"rem-card\" id=\"r%d\"><div class=\"rem-card-head\"><div class=\"rem-title-group\"><span class=\"risk-badge risk-%s\">%s</span><span class=\"rem-platform\">%s</span><span class=\"ownership-badge %s\">%s</span></div><span class=\"site-count\">%d probe target(s)</span></div>",
		idx+1, lvl, esc(g.Priority), esc(g.Platform), ownershipClass(g.Ownership), esc(formatOwnershipLabel(g.Ownership)), g.Count)
	if g.Summary != "" {
		fmt.Fprintf(&b, "<p class=\"rem-summary\">%s</p>", esc(g.Summary))
	}
	if len(g.Steps) > 0 {
		b.WriteString("<ol class=\"rem-steps\">")
		for _, st := range g.Steps {
			fmt.Fprintf(&b, "<li>%s</li>", esc(st))
		}
		b.WriteString("</ol>")
	}
	for _, v := range g.VendorContacts {
		fmt.Fprintf(&b, "<div class=\"vendor-callout\"><strong>Contact Vendor</strong> %s</div>", esc(v))
	}
	for _, n := range g.CANotes {
		fmt.Fprintf(&b, "<div class=\"ca-note-box\"><strong>CA PQC Readiness</strong> %s</div>", esc(n))
	}
	b.WriteString("</article>")
	return b.String()
}

func remGrid(groups []remediationGroup, limit int) string {
	if limit > len(groups) {
		limit = len(groups)
	}
	var b strings.Builder
	b.WriteString("<div class=\"remediation-grid\">")
	for i := 0; i < limit; i++ {
		b.WriteString(remCardHTML(groups[i], i))
	}
	b.WriteString("</div>")
	return b.String()
}

func (c *siteCtx) remediationPage(groups []remediationGroup) {
	body := fmt.Sprintf("<section class=\"remediation-section\"><div class=\"remediation-section-header\"><h2 class=\"remediation-section-title\">Remediation Action Plan</h2><span class=\"remediation-section-sub\">%d groups, worst priority first</span></div>", len(groups))
	if len(groups) == 0 {
		body += "<p class=\"empty-state\">No remediation actions.</p>"
	}
	c.files["remediation.html"] = c.page("Remediation", "remediation", body+remGrid(groups, len(groups))+"</section>")
}

func kpiHTML(label, value, sub, cls string) string {
	return fmt.Sprintf("<div class=\"kpi-card\"><div class=\"kpi-label\">%s</div><div class=\"kpi-value %s\">%s</div><div class=\"kpi-sub\">%s</div></div>", esc(label), cls, esc(value), esc(sub))
}

var riskColors = map[model.RiskLevel]string{model.RiskCritical: "#dc2626", model.RiskHigh: "#ea580c", model.RiskMedium: "#d97706", model.RiskLow: "#16a34a", model.RiskUnknown: "#64748b"}
var riskOrder = []model.RiskLevel{model.RiskCritical, model.RiskHigh, model.RiskMedium, model.RiskLow, model.RiskUnknown}
var statusColors = map[model.GradeStatus]string{model.GradePass: "#16a34a", model.GradeWarn: "#d97706", model.GradeFail: "#dc2626", model.GradeUnknown: "#64748b"}
var statusOrder = []model.GradeStatus{model.GradePass, model.GradeWarn, model.GradeFail, model.GradeUnknown}

func chartCard(span, title, hint, inner string) string {
	return fmt.Sprintf("<div class=\"chart-card %s\"><div class=\"chart-header\"><h2 class=\"chart-title\">%s</h2><span class=\"chart-hint\">%s</span></div>%s</div>", span, esc(title), esc(hint), inner)
}

// donutHTML counts graded probe targets by risk level.
func donutHTML(risk map[model.RiskLevel]int) string {
	total := 0
	for _, l := range riskOrder {
		total += risk[l]
	}
	var b strings.Builder
	b.WriteString("<div class=\"donut-wrap\"><svg viewBox=\"0 0 200 200\" class=\"donut-svg\" role=\"img\" aria-label=\"Risk distribution donut chart\">")
	const r, circ = 72.0, 2 * math.Pi * 72.0
	if total == 0 {
		b.WriteString("<circle cx=\"100\" cy=\"100\" r=\"72\" fill=\"none\" stroke=\"#e2e8f0\" stroke-width=\"28\"></circle>")
	}
	off := 0.0
	for _, l := range riskOrder {
		n := risk[l]
		if n <= 0 {
			continue
		}
		seg := float64(n) / float64(total) * circ
		fmt.Fprintf(&b, "<circle cx=\"100\" cy=\"100\" r=\"72\" fill=\"none\" stroke=\"%s\" stroke-width=\"28\" stroke-dasharray=\"%.3f %.3f\" stroke-dashoffset=\"%.3f\" transform=\"rotate(-90 100 100)\"><title>%s: %d</title></circle>", riskColors[l], seg, circ-seg, -off, l, n)
		off += seg
	}
	fmt.Fprintf(&b, "<text x=\"100\" y=\"98\" text-anchor=\"middle\" font-size=\"28\" font-weight=\"700\" fill=\"#0f172a\">%d</text><text x=\"100\" y=\"118\" text-anchor=\"middle\" font-size=\"12\" font-weight=\"600\" fill=\"#64748b\">Probe targets</text></svg><ul class=\"legend-list\">", total)
	for _, l := range riskOrder {
		pct := 0.0
		if total > 0 {
			pct = float64(risk[l]) / float64(total) * 100
		}
		fmt.Fprintf(&b, "<li><span class=\"legend-btn\"><span class=\"legend-left\"><span class=\"swatch\" style=\"background:%s\"></span><span>%s</span></span><span class=\"legend-val\">%d (%.1f%%)</span></span></li>", riskColors[l], strings.ToUpper(string(l)[:1])+string(l)[1:], risk[l], pct)
	}
	b.WriteString("</ul></div><p class=\"diag-note\">Graded probe targets (one IP per service) by risk level.</p>")
	return b.String()
}

func dimensionsHTML(s model.Summary) string {
	dims := []struct {
		label string
		c     map[model.GradeStatus]int
	}{{"KEX / HNDL", s.KEXHNDL}, {"Auth Lifetime", s.AuthLifetime}, {"Classical Hygiene", s.ClassicalHygiene}}
	var b strings.Builder
	b.WriteString("<svg viewBox=\"0 0 600 132\" style=\"width:100%;height:auto;display:block;\" role=\"img\" aria-label=\"PQC compliance dimensions stacked bar chart\">")
	for i, d := range dims {
		y := i*42 + 8
		total := 0
		for _, st := range statusOrder {
			total += d.c[st]
		}
		fmt.Fprintf(&b, "<text x=\"0\" y=\"%d\" font-size=\"13\" font-weight=\"600\" fill=\"#1e293b\">%s</text>", y+15, d.label)
		if total == 0 {
			fmt.Fprintf(&b, "<rect x=\"140\" y=\"%d\" width=\"310\" height=\"22\" rx=\"4\" fill=\"#e2e8f0\"></rect>", y)
		}
		x := 140.0
		for _, st := range statusOrder {
			if d.c[st] <= 0 {
				continue
			}
			w := float64(d.c[st]) / float64(total) * 310
			fmt.Fprintf(&b, "<rect x=\"%.2f\" y=\"%d\" width=\"%.2f\" height=\"22\" fill=\"%s\"><title>%s %s: %d</title></rect>", x, y, math.Max(w, 1), statusColors[st], d.label, st, d.c[st])
			x += w
		}
		fmt.Fprintf(&b, "<text x=\"462\" y=\"%d\" font-size=\"12\" fill=\"#475569\">%dP / %dW / %dF / %dU</text>", y+15, d.c[model.GradePass], d.c[model.GradeWarn], d.c[model.GradeFail], d.c[model.GradeUnknown])
	}
	b.WriteString("</svg><p class=\"diag-note\">Graded probe targets by dimension status (P pass, W warn, F fail, U unknown).</p>")
	return b.String()
}

// topList is a static top-10 bar list; counts are graded or reached probe targets.
func topList(counts map[string]int, color, empty string) string {
	entries := sortedCounts(counts)
	if len(entries) == 0 {
		return "<div class=\"empty-state\">" + esc(empty) + "</div>"
	}
	if len(entries) > 10 {
		entries = entries[:10]
	}
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "<div class=\"site-hbar\" title=\"%s: %d probe target(s)\"><span class=\"lbl\">%s</span><span class=\"bar\"><i style=\"width:%.1f%%;background:%s\"></i></span><span>%d</span></div>", esc(e.Name), e.Count, esc(e.Name), math.Max(4, float64(e.Count)/float64(entries[0].Count)*100), color, e.Count)
	}
	return b.String()
}

// countsOr returns the summary map, or derives it from the probe targets when absent.
func countsOr(m map[string]int, services []*siteService, f func(model.EndpointResult) string) map[string]int {
	if len(m) > 0 {
		return m
	}
	out := map[string]int{}
	for _, s := range services {
		for _, t := range s.targets {
			if v := f(t); v != "" {
				out[v]++
			}
		}
	}
	return out
}

func (c *siteCtx) indexBody(services []*siteService, groups []remediationGroup) string {
	sum := normalizeSummary(c.rep.Summary)
	var b strings.Builder
	if n := policyOverrideNote(c.rep.Metadata); n != "" {
		fmt.Fprintf(&b, "<div class=\"policy-override-note\" role=\"note\">%s</div>", esc(n))
	}
	b.WriteString("<section class=\"funnel\" aria-label=\"Discovery funnel\">")
	for _, l := range funnelLines(c.rep.Metadata, sum) {
		fmt.Fprintf(&b, "<div>%s</div>", esc(l))
	}
	b.WriteString("</section>")

	ca := countsOr(sum.CAIssuers, services, func(e model.EndpointResult) string {
		if e.TLS != nil {
			return e.TLS.CAIssuer
		}
		return ""
	})
	prov := countsOr(sum.CloudProviders, services, func(e model.EndpointResult) string { return model.CanonicalCloudProvider(e.CloudProvider) })
	srv := countsOr(sum.Servers, services, func(e model.EndpointResult) string { return e.Server })
	kexPass, total := sum.KEXHNDL[model.GradePass], sum.Total
	pct := 0.0
	if total > 0 {
		pct = float64(kexPass) / float64(total) * 100
	}
	critHigh := sum.Risk[model.RiskCritical] + sum.Risk[model.RiskHigh]
	topOf := func(m map[string]int, none string) string {
		if e := sortedCounts(m); len(e) > 0 {
			return fmt.Sprintf("Top: %s (%d)", e[0].Name, e[0].Count)
		}
		return none
	}
	cls := func(ok bool, good string) string {
		if ok {
			return good
		}
		return "accent-indigo"
	}
	critCls := "accent-good"
	if critHigh > 0 {
		critCls = "accent-danger"
	}
	b.WriteString("<section class=\"kpi-grid\" aria-label=\"Key Performance Indicators\">")
	b.WriteString(kpiHTML("Total Endpoints", strconv.Itoa(sum.Names), fmt.Sprintf("%d services | %d probe targets", sum.Services, sum.Total), "accent-indigo"))
	b.WriteString(kpiHTML("PQC-Ready (KEX Pass %)", fmt.Sprintf("%.1f%%", pct), fmt.Sprintf("%d of %d probe targets: KEX / HNDL pass", kexPass, total), cls(total > 0 && kexPass == total, "accent-good")))
	b.WriteString(kpiHTML("Critical & High Risk", strconv.Itoa(critHigh), fmt.Sprintf("Critical: %d · High: %d (probe targets)", sum.Risk[model.RiskCritical], sum.Risk[model.RiskHigh]), critCls))
	b.WriteString(kpiHTML("Unique CA Issuers", strconv.Itoa(len(ca)), topOf(ca, "No TLS CA issuers"), ""))
	b.WriteString(kpiHTML("Unique Cloud / CDN Providers", strconv.Itoa(len(prov)), topOf(prov, "No providers detected"), ""))
	b.WriteString("</section>")

	b.WriteString("<section class=\"charts-grid\" aria-label=\"Executive Charts\">")
	b.WriteString(chartCard("span-5", "Risk Distribution", "", donutHTML(sum.Risk)))
	b.WriteString(chartCard("span-7", "PQC Compliance Dimensions", "", dimensionsHTML(sum)))
	b.WriteString(chartCard("span-4", "CA issuers", "top 10", topList(ca, "#4f46e5", "No TLS CA issuers")))
	b.WriteString(chartCard("span-4", "Cloud / CDN providers", "top 10", topList(prov, "#0ea5e9", "No providers detected")))
	b.WriteString(chartCard("span-4", "Servers", "top 10", topList(srv, "#14b8a6", "No server banners")))
	b.WriteString("</section>")

	fmt.Fprintf(&b, "<section class=\"table-card\"><div class=\"site-sec\"><h2>Service classes</h2><p class=\"diag-note\">%s</p><p class=\"diag-note\">Reasons for non-graded services (full list with probes: <a href=\"diagnostics-001.html\">Diagnostics</a>).</p></div>%s</section>",
		esc(serviceClassLine(sum)), groupedReasonTable(services))

	b.WriteString("<section class=\"remediation-section\"><div class=\"remediation-section-header\"><h2 class=\"remediation-section-title\">Remediation Action Plan</h2>")
	if len(groups) > siteRemediationOnIndex {
		fmt.Fprintf(&b, "<span class=\"remediation-section-sub\">Top %d of %d groups</span></div>%s<p><a href=\"remediation.html\">All %d remediation groups</a></p>", siteRemediationOnIndex, len(groups), remGrid(groups, siteRemediationOnIndex), len(groups))
	} else {
		fmt.Fprintf(&b, "<span class=\"remediation-section-sub\">%d groups</span></div>%s<p><a href=\"remediation.html\">Open remediation page</a></p>", len(groups), remGrid(groups, len(groups)))
	}
	b.WriteString("</section>")
	return b.String()
}
