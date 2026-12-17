package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

// isHighRisk reports whether a graded service's decisive probe target is critical or high.
func isHighRisk(s *siteService) bool {
	if !s.rep.HasData() {
		return false
	}
	l := riskOf(s.rep)
	return l == model.RiskCritical || l == model.RiskHigh
}

func providerOf(s *siteService) string {
	return orDash(model.CanonicalCloudProvider(s.rep.CloudProvider))
}

// pqResult is the PQ group result column: KEX / HNDL status and the negotiated group.
func pqResult(ep model.EndpointResult) string {
	if c := ep.EffectiveClass(); c != model.ClassGraded && c != model.ClassPartial {
		return "-"
	}
	out := string(ep.Grade.KEXHNDL.Status)
	if ep.TLS != nil && ep.TLS.NegotiatedGroup != "" {
		out += " (" + ep.TLS.NegotiatedGroup + ")"
	}
	return out
}

func priorityColor(p string) string {
	if l, ok := priorityRisk[p]; ok {
		return riskColor(model.RiskLevel(l))
	}
	return riskColor(model.RiskUnknown)
}

func (d *pdfDoc) topFindings() {
	d.section("top", "Top findings")
	var list []*siteService
	for _, s := range d.services { // already worst first
		if isHighRisk(s) {
			list = append(list, s)
		}
	}
	if len(list) == 0 {
		d.note("No service has a critical or high risk rating.")
		return
	}
	d.note("Services rated critical or high, worst first. The risk and fix shown are those of the service's worst IP address. Remediation groups are described in the next section.")
	shown := min(len(list), pdfTopFindingsCap)
	for _, s := range list[:shown] {
		rep := s.rep
		d.font("", 8)
		sum := d.wrap(formatRiskSummary(rep), pdfContentW-18, 3)
		fix := "Fix: no remediation plan recorded"
		if r := rep.Remediation; r != nil {
			fix = fmt.Sprintf("Fix: %s (%s): %s", r.Platform, r.Priority, r.Summary)
		}
		d.font("", 7.5)
		fixLines := d.wrap(fix, pdfContentW-18, 3)
		h := 17 + float64(len(sum))*10 + float64(len(fixLines))*9.5 + 8
		d.ensure(h)
		y := d.y
		d.fill(riskColor(riskOf(rep)))
		d.p.Rect(pdfMargin, y, 3, h-4, "F")
		d.badge(pdfMargin+10, y+1, 62, riskLabel(rep), riskColor(riskOf(rep)))
		d.font("B", 9)
		d.ink(colInk)
		d.text(pdfMargin+80, y, pdfContentW-80-130, 13, serviceLabel(s), "L")
		d.font("", 7.5)
		d.ink(colMuted)
		d.text(pdfPageW-pdfMargin-125, y+1, 125, 11, providerOf(s), "R")
		ty := y + 16
		d.font("", 8)
		d.ink(colInk)
		for _, l := range sum {
			d.text(pdfMargin+10, ty, pdfContentW-18, 10, l, "L")
			ty += 10
		}
		d.font("", 7.5)
		d.ink(colMuted)
		for _, l := range fixLines {
			d.text(pdfMargin+10, ty+1, pdfContentW-18, 9.5, l, "L")
			ty += 9.5
		}
		d.pen(colLine)
		d.p.Line(pdfMargin, y+h-3, pdfPageW-pdfMargin, y+h-3)
		d.y += h
	}
	d.more(shown, len(list), "services")
}

func (d *pdfDoc) remediation() {
	d.section("rem", "Remediation plan")
	if len(d.groups) == 0 {
		d.note("No remediation actions were generated.")
		return
	}
	d.note("Services are grouped by platform, ownership and priority; one set of steps fixes every service in a group. Counts are services.")
	for i, g := range d.groups {
		d.ensure(70)
		title := fmt.Sprintf("[%s] %s (%s, %s)", g.Priority, g.Platform, formatOwnershipLabel(g.Ownership), servicesN(g.Count))
		d.mark("rem"+strconv.Itoa(i), title, 1)
		d.fill(colTile)
		d.p.RoundedRect(pdfMargin, d.y, pdfContentW, 17, 4, "1234", "F")
		d.badge(pdfMargin+5, d.y+3, 66, g.Priority, priorityColor(g.Priority))
		d.font("B", 9.5)
		d.ink(colDark)
		d.text(pdfMargin+78, d.y+2, pdfContentW-78-150, 13, g.Platform, "L")
		d.font("", 7.5)
		d.ink(colMuted)
		unit := "services"
		if g.Count == 1 {
			unit = "service"
		}
		d.text(pdfPageW-pdfMargin-150, d.y+3, 145, 11, fmt.Sprintf("%s | %d %s", formatOwnershipLabel(g.Ownership), g.Count, unit), "R")
		d.y += 22
		d.font("", 8.5)
		d.ink(colInk)
		d.para(pdfMargin+4, pdfContentW-8, 11, g.Summary, 8)
		d.font("", 8)
		for k, step := range g.Steps {
			if k == pdfStepsCap {
				d.ink(colMuted)
				d.ensure(11)
				d.text(pdfMargin+10, d.y, pdfContentW-14, 10, fmt.Sprintf("%d more steps not shown; see the JSON report.", len(g.Steps)-pdfStepsCap), "L")
				d.y += 11
				break
			}
			d.ink(colInk)
			d.para(pdfMargin+10, pdfContentW-14, 10.5, fmt.Sprintf("%d. %s", k+1, step), 8)
		}
		d.font("", 8)
		d.ink(colMuted)
		for _, vc := range g.VendorContacts {
			d.para(pdfMargin+4, pdfContentW-8, 10.5, "Contact vendor: "+vc, 6)
		}
		for k, n := range g.CANotes {
			if k == 3 {
				break
			}
			d.para(pdfMargin+4, pdfContentW-8, 10.5, "CA PQC readiness: "+n, 6)
		}
		d.y += 8
	}
}

// bars draws a labelled horizontal bar list of the top entries of counts.
func (d *pdfDoc) bars(title string, counts map[string]int, base int, color string, isPQC func(string) bool) {
	entries := sortedCounts(counts)
	shown := min(len(entries), pdfInventoryTop)
	d.ensure(40 + float64(shown)*13)
	d.h2(title)
	if len(entries) == 0 {
		d.font("", 8)
		d.ink(colMuted)
		d.text(pdfMargin, d.y, pdfContentW, 11, "None detected.", "L")
		d.y += 16
		return
	}
	for _, e := range entries[:shown] {
		c := color
		if isPQC != nil && isPQC(e.Name) {
			c = colGood
		}
		d.font("", 8)
		d.ink(colInk)
		d.text(pdfMargin, d.y, 196, 11, e.Name, "L")
		d.fill(colLine)
		d.p.RoundedRect(pdfMargin+202, d.y+2, 220, 8, 2, "1234", "F")
		d.fill(c)
		d.p.Rect(pdfMargin+202, d.y+2, max(2, 220*float64(e.Count)/float64(entries[0].Count)), 8, "F")
		d.ink(colInk)
		d.text(pdfMargin+428, d.y, 40, 11, strconv.Itoa(e.Count), "R")
		d.ink(colMuted)
		d.text(pdfMargin+472, d.y, pdfContentW-472, 11, fmt.Sprintf("%.1f%%", float64(e.Count)/float64(base)*100), "R")
		d.y += 13
	}
	d.more(shown, len(entries), "entries")
	d.y += 4
}

func (d *pdfDoc) inventory() {
	d.section("inv", "Inventory")
	d.note("Counts are services (name + port + protocol) reporting the item on at least one IP address; a service with several IP addresses counts once per item. The percentage is the share of the services that report any item of that kind. Cloud / CDN provider labels are merged to one canonical name.")
	ca, caN := serviceCounts(d.services, func(e model.EndpointResult) []string {
		if e.TLS != nil {
			return one(e.TLS.CAIssuer)
		}
		return nil
	})
	prov, provN := serviceCounts(d.services, func(e model.EndpointResult) []string { return one(model.CanonicalCloudProvider(e.CloudProvider)) })
	srv, srvN := serviceCounts(d.services, func(e model.EndpointResult) []string { return one(e.Server) })
	pqc := map[string]bool{}
	groups, grpN := serviceCounts(d.services, func(e model.EndpointResult) []string {
		if e.TLS == nil {
			return nil
		}
		var out []string
		for _, g := range e.TLS.SupportedGroups {
			out = append(out, g.Name)
			if g.IsPQC || g.IsHybrid {
				pqc[g.Name] = true
			}
		}
		return out
	})
	d.bars("Certificate authorities (services)", ca, caN, colAccent, nil)
	d.bars("Cloud / CDN providers (services)", prov, provN, "#0ea5e9", nil)
	d.bars("Servers (services)", srv, srvN, "#14b8a6", nil)
	d.bars("TLS key-exchange groups offered (services; post-quantum groups in green)", groups, grpN, colAccent, func(n string) bool { return pqc[n] })
}

func (d *pdfDoc) diagnostics() {
	d.section("diag", "Diagnostics")
	d.h2("Why services are not graded")
	d.note(serviceClassLine(d.sum))
	rows := reasonCounts(d.services)
	t := d.newTable([]pdfCol{{"Class", 80, "L", 0}, {"Reason", 175, "L", 0}, {"Services", 48, "R", 0}, {"What it means", pdfContentW - 303, "L", 4}})
	shown := min(len(rows), pdfReasonRowsCap)
	for _, r := range rows[:shown] {
		t.row(pdfCell{S: string(r.Class), Badge: classColors[r.Class]}, pdfCell{S: r.Reason}, pdfCell{S: strconv.Itoa(r.N)}, pdfCell{S: classMeaning[r.Class]})
	}
	if len(rows) == 0 {
		d.note("Every service was graded.")
	}
	d.more(shown, len(rows), "reason groups")

	edge := false
	for _, s := range d.services {
		for _, tg := range s.targets {
			if tg.CloudProvider != "" {
				edge = true
			}
		}
	}
	if edge {
		d.y += 4
		d.note("Services behind a CDN or cloud edge: the " + edgeNote + ". Rejected or silently dropped offers show what the edge accepts, which may differ from the origin server.")
	}

	// pq_intolerant services: every one is listed with the IP addresses that failed.
	type intol struct {
		label, provider string
		groups          []string // sorted failed groups (union over the IP addresses)
	}
	var list []intol
	for _, s := range d.services {
		set, ips, prov := map[string]bool{}, []string{}, ""
		for _, tg := range s.targets {
			hit := false
			for _, p := range tg.Probes {
				if p.Status == model.StatusPQIntolerant {
					set[orDash(p.Group)] = true
					hit = true
				}
			}
			if !hit {
				continue
			}
			ip := tg.ResolvedIP
			if ip == "" {
				ip = tg.Target.Host
			}
			ips = append(ips, ip)
			if prov == "" {
				prov = orDash(model.CanonicalCloudProvider(tg.CloudProvider))
			}
		}
		if len(set) == 0 {
			continue
		}
		var gs []string
		for g := range set {
			gs = append(gs, g)
		}
		sort.Strings(gs)
		sort.Strings(ips)
		list = append(list, intol{serviceLabel(s) + " @ " + strings.Join(ips, ", "), prov, gs})
	}
	d.ensure(110)
	d.h2(fmt.Sprintf("Services that fail when offered post-quantum groups (pq_intolerant): %d", len(list)))
	if len(list) == 0 {
		d.note("None. No service broke the handshake when a post-quantum group was offered.")
	} else {
		d.note("These servers closed or reset the connection when a post-quantum key-exchange group was offered, so clients that offer one by default may fail to connect.")
		// The most frequent failed-group set is stated once; rows show only how they differ.
		freq := map[string]int{}
		for _, r := range list {
			freq[strings.Join(r.groups, "\x00")]++
		}
		commonKey, best := "", 0
		for k, n := range freq {
			if n > best || (n == best && k < commonKey) {
				commonKey, best = k, n
			}
		}
		common := strings.Split(commonKey, "\x00")
		inCommon := map[string]bool{}
		for _, g := range common {
			inCommon[g] = true
		}
		d.font("", 8)
		d.ink(colMuted)
		d.para(pdfMargin, pdfContentW, 11, fmt.Sprintf("Groups that failed on %d of %d services: %s.", best, len(list), strings.Join(common, ", ")), 40)
		d.y += 3
		differs := func(r intol) string {
			have := map[string]bool{}
			var add, lack []string
			for _, g := range r.groups {
				have[g] = true
				if !inCommon[g] {
					add = append(add, g)
				}
			}
			for _, g := range common {
				if !have[g] {
					lack = append(lack, g)
				}
			}
			var parts []string
			if len(add) > 0 {
				parts = append(parts, "adds "+strings.Join(add, ", "))
			}
			if len(lack) > 0 {
				parts = append(parts, "lacks "+strings.Join(lack, ", "))
			}
			return strings.Join(parts, "; ")
		}
		anyDiff := best < len(list)
		cols := []pdfCol{{"Service @ IP addresses", pdfContentW - 70, "L", 2}, {"Provider", 70, "L", 0}}
		if anyDiff {
			cols = []pdfCol{{"Service @ IP addresses", 215, "L", 2}, {"Provider", 70, "L", 0}, {"Differs from the common groups", pdfContentW - 285, "L", 3}}
		}
		pt := d.newTable(cols)
		shown := min(len(list), pdfIntolerantCap)
		for _, r := range list[:shown] {
			if anyDiff {
				pt.row(pdfCell{S: r.label}, pdfCell{S: r.provider}, pdfCell{S: differs(r)})
			} else {
				pt.row(pdfCell{S: r.label}, pdfCell{S: r.provider})
			}
		}
		d.more(shown, len(list), "services")
	}

	// Non-graded services appendix.
	var ng []*siteService
	for _, s := range d.services {
		if s.class != model.ClassGraded {
			ng = append(ng, s)
		}
	}
	d.ensure(110)
	d.h2(fmt.Sprintf("Non-graded services: %d", len(ng)))
	if len(ng) == 0 {
		return
	}
	nt := d.newTable([]pdfCol{{"Service", 165, "L", 0}, {"Class", 66, "L", 0}, {"Reason", 140, "L", 2}, {"Diagnostic", pdfContentW - 371, "L", 4}})
	ngShown := min(len(ng), pdfNonGradedCap)
	for _, s := range ng[:ngShown] {
		diag := "-"
		if s.rep.Diagnostic != nil {
			diag = model.DiagnosticText(s.class, *s.rep.Diagnostic)
		}
		nt.row(pdfCell{S: serviceLabel(s)}, pdfCell{S: string(s.class), Badge: classColors[s.class]}, pdfCell{S: diagReason(s)}, pdfCell{S: diag})
	}
	d.more(ngShown, len(ng), "services")
}

func (d *pdfDoc) appendixA() {
	d.section("appa", "Appendix A: failing and high-risk services")
	var list []*siteService
	for _, s := range d.services {
		if s.rep.HasData() && (s.rep.Grade.Overall == model.GradeFail || isHighRisk(s)) {
			list = append(list, s)
		}
	}
	if len(list) == 0 {
		d.note("0 services have overall grade fail or risk critical / high.")
		return
	}
	shown := min(len(list), pdfAppendixACap)
	type reasonGroup struct {
		reason   string
		worst    *siteService
		services []*siteService
	}
	byReason := make(map[string]*reasonGroup)
	var groups []*reasonGroup
	for _, s := range list[:shown] {
		r := formatRiskSummary(s.rep)
		g, ok := byReason[r]
		if !ok {
			g = &reasonGroup{reason: r, worst: s}
			byReason[r] = g
			groups = append(groups, g)
		} else if s.rep.Grade.Risk.Score > g.worst.rep.Grade.Risk.Score {
			g.worst = s
		}
		g.services = append(g.services, s)
	}
	for _, g := range groups {
		sort.SliceStable(g.services, func(i, j int) bool {
			return g.services[i].rep.Grade.Risk.Score > g.services[j].rep.Grade.Risk.Score
		})
	}
	sort.Slice(groups, func(i, j int) bool {
		si, sj := groups[i].worst.rep.Grade.Risk.Score, groups[j].worst.rep.Grade.Risk.Score
		if si != sj {
			return si > sj
		}
		if groups[i].worst.sev != groups[j].worst.sev {
			return groups[i].worst.sev < groups[j].worst.sev
		}
		if len(groups[i].services) != len(groups[j].services) {
			return len(groups[i].services) > len(groups[j].services)
		}
		return groups[i].reason < groups[j].reason
	})

	d.note(fmt.Sprintf("%d services have overall grade fail or risk critical / high, grouped by reason (%d reason groups, worst risk first).", len(list), len(groups)))
	cols := []pdfCol{{"Service", 178, "L", 0}, {"Grade", 46, "L", 0}, {"Risk", 66, "L", 0}, {"PQ group result", 122, "L", 0}, {"Provider", pdfContentW - 412, "L", 0}}
	for _, grp := range groups {
		d.font("", 8)
		reasonLines := d.wrap(grp.reason, pdfContentW-16, 4)
		headerH := 16 + float64(len(reasonLines))*10 + 4
		// Keep group banner + table header + initial rows together (newTable ensures 3*rowH=39).
		d.ensure(headerH + 3 + 39)
		y := d.y
		d.fill(colTile)
		d.p.RoundedRect(pdfMargin, y, pdfContentW, headerH, 3, "1234", "F")
		d.fill(riskColor(riskOf(grp.worst.rep)))
		d.p.Rect(pdfMargin, y, 3, headerH, "F")
		d.badge(pdfMargin+8, y+3, 62, riskLabel(grp.worst.rep), riskColor(riskOf(grp.worst.rep)))
		d.font("B", 8.5)
		d.ink(colDark)
		d.text(pdfMargin+76, y+2, pdfContentW-84, 12, servicesN(len(grp.services)), "L")
		d.font("", 8)
		d.ink(colInk)
		ry := y + 16
		for _, l := range reasonLines {
			d.text(pdfMargin+8, ry, pdfContentW-16, 10, l, "L")
			ry += 10
		}
		d.y = y + headerH + 3

		t := d.newTable(cols)
		for _, s := range grp.services {
			g := s.rep.Grade.Overall
			t.row(pdfCell{S: serviceLabel(s)}, pdfCell{S: string(g), Badge: statusColors[g]}, pdfCell{S: riskLabel(s.rep), Badge: riskColor(riskOf(s.rep))}, pdfCell{S: pqResult(s.rep)}, pdfCell{S: providerOf(s)})
		}
		d.y += 8
	}
	d.more(shown, len(list), "services")
}

func (d *pdfDoc) appendixB() {
	d.section("appb", "Appendix B: methodology and definitions")
	block := func(title, body string) {
		d.ensure(48)
		d.font("B", 9.5)
		d.ink(colDark)
		d.text(pdfMargin, d.y, pdfContentW, 13, title, "L")
		d.y += 15
		d.font("", 8.5)
		d.ink(colInk)
		d.para(pdfMargin, pdfContentW, 11.5, body, 12)
		d.y += 7
	}
	block("Units", "An endpoint is a DNS name. A service is a name plus port plus protocol. Every figure in this report counts services; a service served from several IP addresses is graded by its worst IP address. The JSON report keeps the per-IP records.")
	for _, c := range pdfClassOrder {
		block("Class: "+string(c), classMeaning[c])
	}
	block("How to read n/a, partial and unconfirmed", "n/a means the service answered but could not be graded (it speaks something else, or it rejected the handshake); it is not a pass. partial means the scan was cut short, so the grade covers only what was collected and may understate the risk. unconfirmed applies to UDP services (IKE, OpenVPN, QUIC, DTLS) that sent no reply: silence is inconclusive and the service may not exist. None of these three counts as PQC-ready.")
	block("Retries and timeout escalation", "A failing probe is retried with growing timeouts (the base timeout, then twice and four times that), always within the per-target time cap. A probe that recovers is recorded as ok with the retry count. When a CDN edge silently drops an unsupported key-exchange offer, the scanner confirms with a classical control handshake and records the offer as rejected (silent_drop) instead of cutting the scan. Only after the last step fails is a service reported partial.")
	block("Result describes the edge, not the origin", "For services behind a CDN or cloud edge the scan sees the edge's TLS configuration. The origin server behind it may behave differently, and the absence of a provider label does not prove there is no CDN or WAF.")
	block("Risk and compliance dimensions", "Risk levels (critical, high, medium, low) summarise the findings of a service (its worst IP address). KEX / HNDL checks for a post-quantum key exchange that protects recorded traffic against harvest-now-decrypt-later attacks. Auth lifetime checks how long classical certificate signatures stay trusted. Classical hygiene checks protocol versions, cipher suites and certificate hygiene.")
}
