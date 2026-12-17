package report

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func pdfBytes(t *testing.T, rep model.ScanReport) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WritePDF(&buf, rep); err != nil {
		t.Fatalf("WritePDF: %v", err)
	}
	return buf.Bytes()
}

func pdfPageCount(b []byte) int {
	// fpdf writes one "/Type /Page\n" object per page (the page tree is "/Type /Pages").
	return len(regexp.MustCompile(`/Type /Page\n`).FindAll(b, -1))
}

func TestPDFEmptyReportIsValidWithCoverAndSummary(t *testing.T) {
	rep := model.ScanReport{Metadata: model.ScanMetadata{ToolVersion: "v9", PolicyName: "nist", PolicyBase: "nist", ScannedAt: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)}}
	b := pdfBytes(t, rep)
	if !bytes.HasPrefix(b, []byte("%PDF-")) || !bytes.HasSuffix(bytes.TrimSpace(b), []byte("%%EOF")) {
		t.Fatalf("not a PDF: %q ... %q", b[:8], b[len(b)-16:])
	}
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(d.texts, "\n")
	for _, want := range []string{"PQC Perimeter Assessment Report", "Summary", "0 of 0 services PQC-ready", "Contents"} {
		if !strings.Contains(all, want) {
			t.Errorf("empty report PDF lacks %q", want)
		}
	}
	if n := pdfPageCount(b); n < 3 {
		t.Errorf("pages = %d, want >= 3 (cover, contents, summary)", n)
	}
}

func TestSanitizePDFTextReplacesUncoveredRunes(t *testing.T) {
	cases := map[string]string{
		"plain ascii":          "plain ascii",
		"Žluťoučký Київ Ωmega": "Žluťoučký Київ Ωmega",
		"日本語 host":             "??? host",
		"a\tb\r\nc":            "a b c",
		"emoji \U0001F600 ok":  "emoji ? ok",
		"bad\x00ctl\x7f":       "bad?ctl?",
	}
	for in, want := range cases {
		if got := sanitizePDFText(in); got != want {
			t.Errorf("sanitizePDFText(%q) = %q, want %q", in, got, want)
		}
	}
}

// pdfSyntheticReport is the 10,000-service site report plus TLS groups, a pq_intolerant
// probe and a hostname outside the embedded fonts.
func pdfSyntheticReport() model.ScanReport {
	rep := syntheticSiteReport()
	for i := range rep.Endpoints {
		ep := &rep.Endpoints[i]
		if ep.TLS != nil {
			ep.TLS.SupportedGroups = []model.NamedGroupInfo{{Name: "x25519"}, {Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true}}
		}
		if i%200 == 5 {
			ep.Probes = append(ep.Probes, model.ProbeRecord{Stage: "tls_groups", Group: "X25519MLKEM768", Status: model.StatusPQIntolerant, Reason: model.ReasonPQIntolerant})
		}
	}
	rep.Endpoints[0].Target.SNI = "0日本語.example.com" // sorts first among the errored services
	// 1,600 more failing services so that the Appendix A cap (1,500) applies.
	for i := 0; i < 1600; i++ {
		name := fmt.Sprintf("fail%04d.example.org", i)
		rep.Endpoints = append(rep.Endpoints, model.EndpointResult{
			Target: model.Target{Host: "192.0.2.1", Port: 443, Protocol: model.ProtocolTLS, SNI: name},
			Grade: model.GradeVerdict{Overall: model.GradeFail, KEXHNDL: model.DimensionGrade{Status: model.GradeFail},
				Risk: model.RiskAssessment{Score: 80, Level: model.RiskCritical, Summary: "classical key exchange only"}},
		})
	}
	return rep
}

func TestPDFSyntheticReportHasEverySectionOutlineAndLinks(t *testing.T) {
	rep := pdfSyntheticReport()
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(d.texts, "\n")
	for _, want := range []string{"Summary", "Top findings", "Remediation plan", "Inventory", "Diagnostics",
		"Appendix A: failing and high-risk services", "Appendix B: methodology and definitions",
		"result describes the edge, not the origin", "PQ group result", "Why services are not graded"} {
		if !strings.Contains(all, want) {
			t.Errorf("PDF text lacks %q", want)
		}
	}
	marks := strings.Join(d.bookmarks, "\n")
	for _, want := range []string{"Contents", "Summary", "Remediation plan", "Platform 0", "Platform 44", "Appendix B"} {
		if !strings.Contains(marks, want) {
			t.Errorf("outline lacks %q", want)
		}
	}
	var buf bytes.Buffer
	if err := WritePDF(&buf, rep); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if n := pdfPageCount(b); n < 15 || n > 80 || n != d.pageCount {
		t.Errorf("pages = %d (builder says %d), want within 15..80", n, d.pageCount)
	}
	if !bytes.Contains(b, []byte("/Outlines")) {
		t.Error("no /Outlines in PDF")
	}
	if n := bytes.Count(b, []byte("/Subtype /Link")); n < 10 {
		t.Errorf("link annotations = %d, want >= 10 (contents entries + footers)", n)
	}
	if strings.Contains(all, "日") {
		t.Error("rune outside the embedded fonts reached the PDF")
	}
	if !strings.Contains(all, "0???.example.com") {
		t.Error("sanitised hostname not found")
	}
}

func TestPDFIsDeterministic(t *testing.T) {
	rep := pdfSyntheticReport()
	a, b := pdfBytes(t, rep), pdfBytes(t, rep)
	if !bytes.Equal(a, b) {
		t.Fatalf("two renders differ (%d vs %d bytes)", len(a), len(b))
	}
}

func TestPDFCapsListsWithNotesAndRepeatsTableHeader(t *testing.T) {
	d, err := buildPDF(pdfSyntheticReport())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(d.texts, "\n")
	for _, want := range []string{"more services not shown (40 of", "more services not shown (300 of", "more services not shown (1500 of"} {
		if !strings.Contains(all, want) {
			t.Errorf("cap note %q missing", want)
		}
	}
	if n := strings.Count(all, "PQ group result"); n < 5 {
		t.Errorf("Appendix A header drawn %d times, want it repeated on every page of the table", n)
	}
}

// pdfLinkRe matches the inline link annotations fpdf writes into page objects.
var (
	pdfLinkRe = regexp.MustCompile(`/Subtype /Link /Rect \[([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+)\] /Border \[0 0 0\] /Dest \[(\d+) 0 R`)
	pdfPageRe = regexp.MustCompile(`(\d+) 0 obj\n<</Type /Page\n`)
)

// pdfOutlineDests returns the destination page object of every outline item.
func pdfOutlineDests(b []byte) []string {
	var dests []string
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "<</Title (") {
			continue
		}
		for j := i + 1; j < len(lines) && j < i+8; j++ {
			if strings.HasPrefix(lines[j], "/Dest [") {
				f := strings.Fields(strings.TrimPrefix(lines[j], "/Dest ["))
				dests = append(dests, f[0])
				break
			}
		}
	}
	return dests
}

func TestPDFContentsListsEveryGroupWithFullWidthLinks(t *testing.T) {
	rep := pdfSyntheticReport()
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	b := pdfBytes(t, rep)
	if len(d.groups) <= 30 {
		t.Fatalf("fixture has %d groups, want > 30", len(d.groups))
	}
	if strings.Contains(strings.Join(d.texts, "\n"), "more remediation groups follow") {
		t.Error("contents still carries the 'more groups follow' note")
	}
	pages := map[string]bool{}
	for _, m := range pdfPageRe.FindAllSubmatch(b, -1) {
		pages[string(m[1])] = true
	}
	if len(pages) != d.pageCount {
		t.Fatalf("parsed %d page objects, builder says %d", len(pages), d.pageCount)
	}
	tocLinks := 0
	for _, e := range d.toc {
		if e.Link {
			tocLinks++
		}
	}
	if tocLinks != len(d.groups)+7 {
		t.Errorf("TOC entries = %d, want %d (sections + every group)", tocLinks, len(d.groups)+7)
	}
	wide, links := 0, pdfLinkRe.FindAllSubmatch(b, -1)
	for _, m := range links {
		if !pages[string(m[5])] {
			t.Errorf("link destination %s is not a page object", m[5])
		}
		x1, _ := strconv.ParseFloat(string(m[1]), 64)
		y1, _ := strconv.ParseFloat(string(m[2]), 64)
		x2, _ := strconv.ParseFloat(string(m[3]), 64)
		y2, _ := strconv.ParseFloat(string(m[4]), 64)
		w, h := x2-x1, math.Abs(y1-y2)
		if w >= 300 {
			wide++
		} else if w < 30 || h < 8 {
			t.Errorf("link rect %.1f x %.1f is too small to click", w, h)
		}
	}
	if wide != tocLinks {
		t.Errorf("full-width TOC links = %d, want %d (one per row)", wide, tocLinks)
	}
	dests := pdfOutlineDests(b)
	if want := 1 + 7 + len(d.groups); len(dests) != want {
		t.Errorf("outline items = %d, want %d (Contents + sections + groups)", len(dests), want)
	}
	for _, p := range dests {
		if !pages[p] {
			t.Errorf("outline destination %s is not a page object", p)
		}
	}
}

// pdfIntolerantReport adds the given extra failed groups to every pq_intolerant probe of
// the synthetic report; extra(i) adds a per-endpoint group when non-empty.
func pdfIntolerantReport(common []string, extra func(i int) string) model.ScanReport {
	rep := pdfSyntheticReport()
	for i := range rep.Endpoints {
		ep := &rep.Endpoints[i]
		has := false
		for _, pr := range ep.Probes {
			has = has || pr.Status == model.StatusPQIntolerant
		}
		if !has {
			continue
		}
		for _, g := range common {
			ep.Probes = append(ep.Probes, model.ProbeRecord{Stage: "tls_groups", Group: g, Status: model.StatusPQIntolerant, Reason: model.ReasonPQIntolerant})
		}
		if g := extra(i); g != "" {
			ep.Probes = append(ep.Probes, model.ProbeRecord{Stage: "tls_groups", Group: g, Status: model.StatusPQIntolerant, Reason: model.ReasonPQIntolerant})
		}
	}
	return rep
}

func TestPDFIntolerantStatesCommonGroupsOnceAndListsOnlyDifferences(t *testing.T) {
	var common []string
	for i := 0; i < 30; i++ {
		common = append(common, fmt.Sprintf("commongroup%02d", i))
	}
	d, err := buildPDF(pdfIntolerantReport(common, func(int) string { return "" }))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(d.texts, "\n")
	if n := strings.Count(all, "commongroup29"); n != 1 {
		t.Errorf("last common group printed %d times, want exactly once (full list, no ellipsis)", n)
	}
	if strings.Contains(all, "commongroup00 ...") || strings.Contains(all, "\nGroups that failed\n") || strings.Contains(all, "Differs") {
		t.Error("identical rows still carry a per-row group or differs column")
	}

	d, err = buildPDF(pdfIntolerantReport(common, func(i int) string {
		if i == 5 {
			return "zzextra"
		}
		return ""
	}))
	if err != nil {
		t.Fatal(err)
	}
	all = strings.Join(d.texts, "\n")
	if n := strings.Count(all, "zzextra"); n != 1 {
		t.Errorf("differing group printed %d times, want once (in the one differing row)", n)
	}
	if n := strings.Count(all, "commongroup29"); n != 1 {
		t.Errorf("common group printed %d times, want once", n)
	}
	if !strings.Contains(all, "Differs") {
		t.Error("no Differs column for the differing row")
	}
}

func TestPDFTopFindingsWrapsLongFixText(t *testing.T) {
	rep := pdfSyntheticReport()
	long := strings.Repeat("Enable the hybrid X25519MLKEM768 key exchange and disable legacy groups. ", 4) + "ENDMARK"
	n := len(rep.Endpoints) - 1
	rep.Endpoints[n].Target.SNI = "aaa-top.example.org"
	rep.Endpoints[n].Grade.Risk.Score = 100
	rep.Endpoints[n].Remediation = &model.RemediationPlan{Priority: "P0-Critical", Platform: "Nginx", Ownership: "self-managed", Summary: long}
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(d.texts, "\n")
	if !strings.Contains(all, "ENDMARK") {
		t.Error("Fix text was cut before its end")
	}
	for _, s := range d.texts {
		if strings.HasPrefix(s, "Fix: Nginx") && strings.HasSuffix(s, "...") {
			t.Errorf("Fix line ellipsized: %q", s)
		}
	}
}

// pdfUnitEp builds a graded probe target of service host:443/tls.
func pdfUnitEp(host, ip, ca string, risk model.RiskLevel, kex, auth, hyg model.GradeStatus) model.EndpointResult {
	return model.EndpointResult{
		Target:        model.Target{Host: ip, Port: 443, Protocol: model.ProtocolTLS, SNI: host},
		ResolvedIP:    ip,
		EndpointClass: model.ClassGraded,
		TLS:           &model.TLSResult{CAIssuer: ca},
		Grade: model.GradeVerdict{Overall: model.GradeWarn, Risk: model.RiskAssessment{Level: risk, Score: 10},
			KEXHNDL: model.DimensionGrade{Status: kex}, AuthLifetime: model.DimensionGrade{Status: auth}, ClassicalHygiene: model.DimensionGrade{Status: hyg}},
	}
}

// Service a has two probe targets (low/pass and critical/fail), b one (high/pass), c is
// unreachable. Per service: a = critical, fail; b = high, pass; graded = 2 of 3.
func TestPDFUsesServicesAsOneUnitForVerdictRiskAndDimensions(t *testing.T) {
	rep := model.ScanReport{Metadata: model.ScanMetadata{ToolVersion: "t", ScannedAt: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)}}
	rep.Endpoints = []model.EndpointResult{
		pdfUnitEp("a.example.com", "192.0.2.1", "CA One", model.RiskLow, model.GradePass, model.GradePass, model.GradePass),
		pdfUnitEp("a.example.com", "192.0.2.2", "CA One", model.RiskCritical, model.GradeFail, model.GradePass, model.GradeWarn),
		pdfUnitEp("b.example.com", "192.0.2.3", "CA One", model.RiskHigh, model.GradePass, model.GradePass, model.GradePass),
		{Target: model.Target{Host: "192.0.2.4", Port: 443, Protocol: model.ProtocolTLS, SNI: "c.example.com"}, EndpointClass: model.ClassUnreachable},
	}
	rep.Summary = summaryOf(rep)
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	all := "\n" + strings.Join(d.texts, "\n") + "\n"
	for _, want := range []string{
		"1 of 3 services PQC-ready",
		"Risk at a glance (graded services)",
		"2 graded services of 3 services; the rest could not be graded, see Diagnostics",
		"Risk distribution (graded services)",
		"PQC compliance dimensions (graded services)",
		"critical 1, high 1 (services)",
		"1 pass / 0 warn / 1 fail / 0 unknown", // KEX / HNDL
		"2 pass / 0 warn / 0 fail / 0 unknown", // Auth lifetime
		"1 pass / 1 warn / 0 fail / 0 unknown", // Classical hygiene: a = warn (worst), b = pass
		"Certificate authorities (services)",
		"\nCA One\n",
		"A service served from several IP addresses is shown by its worst IP address.",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("PDF text lacks %q", want)
		}
	}
	if strings.Contains(all, "graded probe targets") {
		t.Error("a probe-target figure label is left in the exec summary or cover")
	}
	// CA One is reported by 2 services (3 probe targets): the bar shows 2 and 100.0%.
	if !strings.Contains(all, "\n2\n100.0%\n") {
		t.Errorf("inventory counts services, want 2 / 100.0%% for CA One")
	}
}

var pdfIntRe = regexp.MustCompile(`\b\d+\b`)

// Every count on the cover and in the summary (except the discovery funnel's
// probe-target tile) is a count of names or services, so none exceeds the services total.
func TestPDFCoverAndSummaryCountsNeverExceedServices(t *testing.T) {
	rep := pdfSyntheticReport()
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	services := map[string]bool{}
	for _, ep := range rep.Endpoints {
		services[model.ServiceKey(ep.Target)] = true
	}
	total := len(services)
	first := func(s string, from int) int {
		for i := from; i < len(d.texts); i++ {
			if d.texts[i] == s {
				return i
			}
		}
		t.Fatalf("text %q not found", s)
		return -1
	}
	coverEnd := first("Contents", 0)
	sumStart := first("What was scanned", coverEnd)
	sumEnd := first("Service classes", sumStart)
	var shown []string
	shown = append(shown, d.texts[:coverEnd]...)
	for i := sumStart; i < sumEnd; i++ {
		if i+1 < len(d.texts) && d.texts[i+1] == "probe targets" {
			continue // funnel tile: the one place probe-target totals are shown
		}
		shown = append(shown, d.texts[i])
	}
	checked := 0
	for _, s := range shown {
		if strings.Contains(s, "UTC") {
			continue
		}
		s = regexp.MustCompile(`\d+\.\d+%`).ReplaceAllString(s, "")
		for _, m := range pdfIntRe.FindAllString(s, -1) {
			n, _ := strconv.Atoi(m)
			checked++
			if n > total {
				t.Errorf("%q shows %d > %d services", s, n, total)
			}
		}
	}
	if checked < 20 {
		t.Errorf("only %d counts checked", checked)
	}
	// The risk legend of the cover sums to the graded services.
	var sum, graded, ofTotal int
	legend := regexp.MustCompile(`^(Critical|High|Medium|Low|Unknown) (\d+) \(`)
	for _, s := range d.texts[:coverEnd] {
		if m := legend.FindStringSubmatch(s); m != nil {
			n, _ := strconv.Atoi(m[2])
			sum += n
		}
		if m := regexp.MustCompile(`^(\d+) graded services of (\d+) services`).FindStringSubmatch(s); m != nil {
			graded, _ = strconv.Atoi(m[1])
			ofTotal, _ = strconv.Atoi(m[2])
		}
	}
	if sum != graded || graded > ofTotal || ofTotal != total {
		t.Errorf("risk legend sums to %d, graded %d, services %d (want legend == graded <= %d)", sum, graded, ofTotal, total)
	}
}

func TestPDFAppendixAGroupsByReason(t *testing.T) {
	cfReason := "Supports approved PQC key exchange (X25519MLKEM768), protecting TLS 1.3 sessions against harvest-now-decrypt-later attacks. Immediate defects: cert[2] expires 2037-12-31 after policy fail cutoff 2035-12-31."
	highReason := "Exposed to harvest-now-decrypt-later attacks: no policy-approved PQC TLS key exchange is supported. Enable and prefer X25519MLKEM768 on TLS 1.3."
	rep := model.ScanReport{
		Metadata: model.ScanMetadata{ToolVersion: "t", PolicyName: "nist", PolicyBase: "nist", ScannedAt: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)},
		Endpoints: []model.EndpointResult{
			{
				Target:        model.Target{Host: "192.0.2.10", Port: 443, Protocol: model.ProtocolTLS, SNI: "cf1.example.com"},
				ResolvedIP:    "192.0.2.10",
				CloudProvider: "AWS (CloudFront)",
				EndpointClass: model.ClassGraded,
				TLS:           &model.TLSResult{NegotiatedGroup: "X25519MLKEM768"},
				Grade: model.GradeVerdict{
					Overall:          model.GradeFail,
					KEXHNDL:          model.DimensionGrade{Status: model.GradePass},
					AuthLifetime:     model.DimensionGrade{Status: model.GradeFail},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradePass},
					Risk:             model.RiskAssessment{Score: 30, Level: model.RiskMedium, Summary: cfReason},
				},
			},
			{
				Target:        model.Target{Host: "192.0.2.11", Port: 443, Protocol: model.ProtocolTLS, SNI: "cf2.example.com"},
				ResolvedIP:    "192.0.2.11",
				CloudProvider: "AWS (CloudFront)",
				EndpointClass: model.ClassGraded,
				TLS:           &model.TLSResult{NegotiatedGroup: "X25519MLKEM768"},
				Grade: model.GradeVerdict{
					Overall:          model.GradeFail,
					KEXHNDL:          model.DimensionGrade{Status: model.GradePass},
					AuthLifetime:     model.DimensionGrade{Status: model.GradeFail},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradePass},
					Risk:             model.RiskAssessment{Score: 30, Level: model.RiskMedium, Summary: cfReason},
				},
			},
			{
				Target:        model.Target{Host: "192.0.2.20", Port: 443, Protocol: model.ProtocolTLS, SNI: "legacy.example.com"},
				ResolvedIP:    "192.0.2.20",
				EndpointClass: model.ClassGraded,
				TLS:           &model.TLSResult{NegotiatedGroup: "X25519"},
				Grade: model.GradeVerdict{
					Overall:          model.GradeFail,
					KEXHNDL:          model.DimensionGrade{Status: model.GradeFail},
					AuthLifetime:     model.DimensionGrade{Status: model.GradePass},
					ClassicalHygiene: model.DimensionGrade{Status: model.GradePass},
					Risk:             model.RiskAssessment{Score: 60, Level: model.RiskHigh, Summary: highReason},
				},
			},
		},
	}
	d, err := buildPDF(rep)
	if err != nil {
		t.Fatal(err)
	}
	// Slice to Appendix A texts only.
	appIdx := -1
	for i, s := range d.texts {
		if s == "Appendix A: failing and high-risk services" {
			appIdx = i
		}
	}
	if appIdx < 0 {
		t.Fatal("Appendix A section not found")
	}
	appA := strings.Join(d.texts[appIdx:], " ")
	for _, want := range []string{
		"2 reason groups",
		"2 services",
		"cf1.example.com:443/tls",
		"cf2.example.com:443/tls",
		"legacy.example.com:443/tls",
		"Immediate defects: cert[2] expires 2037-12-31 after policy fail cutoff 2035-12-31.",
		"no policy-approved PQC TLS key exchange is supported.",
	} {
		if !strings.Contains(appA, want) {
			t.Errorf("Appendix A PDF text lacks %q", want)
		}
	}
	// Shared reason appears once (in the group header), not repeated per host.
	if n := strings.Count(appA, "cert[2] expires 2037-12-31"); n != 1 {
		t.Errorf("shared reason printed %d times in Appendix A, want 1 (grouped)", n)
	}
	// Higher-risk group appears before lower-risk group.
	if strings.Index(appA, "legacy.example.com:443/tls") > strings.Index(appA, "cf1.example.com:443/tls") {
		t.Errorf("expected HIGH risk group before MEDIUM risk group in Appendix A")
	}
}
