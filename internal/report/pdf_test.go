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
	for _, want := range []string{"PQC Perimeter Assessment Report", "Executive summary", "0 of 0 services PQC-ready", "Contents"} {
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
	for _, want := range []string{"Executive summary", "Top findings", "Remediation plan", "Inventory", "Diagnostics",
		"Appendix A: failing and high-risk services", "Appendix B: methodology and definitions",
		"result describes the edge, not the origin", "PQ group result", "Why services are not graded"} {
		if !strings.Contains(all, want) {
			t.Errorf("PDF text lacks %q", want)
		}
	}
	marks := strings.Join(d.bookmarks, "\n")
	for _, want := range []string{"Contents", "Executive summary", "Remediation plan", "Platform 0", "Platform 44", "Appendix B"} {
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
