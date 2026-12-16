package report

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/go-pdf/fpdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"

	"github.com/postfix/pqscout/internal/model"
)

// Executive PDF (--pdf-out): A4, pure Go (codeberg.org/go-pdf/fpdf), Go Regular and
// Bold embedded for Latin, Greek and Cyrillic text. The document is built twice so the
// table of contents and the "Page X of Y" footer carry the real page numbers; the
// output is deterministic (fixed dates, sorted catalog, no random id).

const (
	pdfTitle    = "PQC Perimeter Assessment Report"
	pdfMargin   = 36.0
	pdfPageW    = 595.28
	pdfPageH    = 841.89
	pdfBottom   = 52.0 // reserved for the footer
	pdfContentW = pdfPageW - 2*pdfMargin

	// Caps keep the document readable; every capped list prints an "N more" line.
	pdfTopFindingsCap = 40
	pdfStepsCap       = 8
	pdfReasonRowsCap  = 40
	pdfIntolerantCap  = 1000
	pdfNonGradedCap   = 300
	pdfAppendixACap   = 1500
	pdfInventoryTop   = 8
)

// Palette shared with the HTML report (indigo accent, slate text).
const (
	colInk    = "#1e293b"
	colMuted  = "#475569"
	colFaint  = "#94a3b8"
	colLine   = "#e2e8f0"
	colZebra  = "#f8fafc"
	colAccent = "#4f46e5"
	colDark   = "#312e81"
	colTile   = "#eef2ff"
	colGood   = "#16a34a"
)

var classColors = map[model.EndpointClass]string{
	model.ClassGraded: colAccent, model.ClassErrored: "#dc2626", model.ClassPartial: "#d97706",
	model.ClassNA: "#64748b", model.ClassUnconfirmed: "#0ea5e9", model.ClassUnreachable: "#475569",
}

// classMeaning is the plain-language meaning of each service class.
var classMeaning = map[model.EndpointClass]string{
	model.ClassGraded:      "Fully probed and graded. Only graded services count toward the risk and compliance figures.",
	model.ClassErrored:     "Something answered but the scanner failed unexpectedly (parse or internal error). Not graded.",
	model.ClassNA:          "Something answered but there is nothing to grade: unsupported protocol or the handshake was rejected. Not graded.",
	model.ClassPartial:     "The scan was cut short by timeouts or rate limits. Graded from the data collected, if any.",
	model.ClassUnconfirmed: "A UDP service gave no reply. Silence is inconclusive: the service may or may not exist.",
	model.ClassUnreachable: "No connection could be made (port closed, refused or no route). Nothing to assess.",
}

var pdfClassOrder = []model.EndpointClass{model.ClassGraded, model.ClassErrored, model.ClassNA, model.ClassPartial, model.ClassUnconfirmed, model.ClassUnreachable}

var (
	pdfFontOnce       sync.Once
	pdfFontReg, pdfFB *sfnt.Font
)

// sanitizePDFText makes s drawable with the embedded fonts: whitespace controls become
// one space, other control characters and runes missing from either font become '?'.
func sanitizePDFText(s string) string {
	pdfFontOnce.Do(func() {
		pdfFontReg, _ = sfnt.Parse(goregular.TTF)
		pdfFB, _ = sfnt.Parse(gobold.TTF)
	})
	s = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(s)
	var buf sfnt.Buffer
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f || r == 0xFFFD:
			b.WriteByte('?')
		case r < 0x7f:
			b.WriteRune(r)
		default:
			ok := false
			if pdfFontReg != nil && pdfFB != nil {
				gi, e1 := pdfFontReg.GlyphIndex(&buf, r)
				gb, e2 := pdfFB.GlyphIndex(&buf, r)
				ok = e1 == nil && e2 == nil && gi != 0 && gb != 0
			}
			if ok {
				b.WriteRune(r)
			} else {
				b.WriteByte('?')
			}
		}
	}
	return b.String()
}

// tocEntry is one contents line and outline bookmark. Entries with Link false have a
// bookmark only.
type tocEntry struct {
	Key, Title string
	Level      int
	Link       bool
}

type pdfDoc struct {
	p   *fpdf.Fpdf
	rep model.ScanReport
	sum model.Summary
	st  pdfStats

	services []*siteService
	names    []*siteName
	groups   []remediationGroup
	toc      []tocEntry

	prevPages map[string]int // page of each section in the previous pass
	prevTotal int
	pages     map[string]int
	links     map[string]int
	tocLink   int

	y float64

	// Recorded for tests and the build summary.
	texts     []string
	bookmarks []string
	pageCount int
}

func (d *pdfDoc) rec(s string) { d.texts = append(d.texts, s) }

func rgb(hex string) (int, int, int) {
	v, _ := strconv.ParseUint(strings.TrimPrefix(hex, "#"), 16, 32)
	return int(v >> 16 & 255), int(v >> 8 & 255), int(v & 255)
}

func (d *pdfDoc) ink(hex string)  { d.p.SetTextColor(rgb(hex)) }
func (d *pdfDoc) fill(hex string) { d.p.SetFillColor(rgb(hex)) }
func (d *pdfDoc) pen(hex string)  { d.p.SetDrawColor(rgb(hex)) }
func (d *pdfDoc) font(style string, size float64) {
	d.p.SetFont("go", style, size)
}

// fit returns s sanitised and, when wider than w in the current font, cut with "...".
func (d *pdfDoc) fit(s string, w float64) string {
	s = sanitizePDFText(s)
	if d.p.GetStringWidth(s) <= w {
		return s
	}
	r := []rune(s)
	lo, hi := 0, len(r) // largest n with width(r[:n]+"...") <= w
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if d.p.GetStringWidth(string(r[:mid])+"...") <= w {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return strings.TrimRight(string(r[:lo]), " ") + "..."
}

// text draws one line at (x,y) inside a box of width w, ellipsized, never wrapping.
func (d *pdfDoc) text(x, y, w, h float64, s, align string) {
	s = d.fit(s, w)
	d.rec(s)
	d.p.SetXY(x, y)
	d.p.CellFormat(w, h, s, "", 0, align, false, 0, "")
}

// wrap splits s into at most maxLines lines of width w (current font); the last line
// carries "..." when text was cut.
func (d *pdfDoc) wrap(s string, w float64, maxLines int) []string {
	s = sanitizePDFText(strings.TrimSpace(s))
	if s == "" {
		return nil
	}
	lines := d.p.SplitText(s, w)
	if len(lines) <= maxLines {
		return lines
	}
	lines = lines[:maxLines]
	lines[maxLines-1] = d.fit(strings.TrimSpace(lines[maxLines-1])+" ...", w)
	return lines
}

// para draws wrapped text at x with line height lh and moves d.y below it.
func (d *pdfDoc) para(x, w, lh float64, s string, maxLines int) {
	for _, l := range d.wrap(s, w, maxLines) {
		d.ensure(lh)
		d.text(x, d.y, w, lh, l, "L")
		d.y += lh
	}
}

// ensure starts a new page when h points do not fit; it reports whether it did.
func (d *pdfDoc) ensure(h float64) bool {
	if d.y+h <= pdfPageH-pdfBottom {
		return false
	}
	d.newPage()
	return true
}

func (d *pdfDoc) newPage() {
	d.p.AddPage()
	d.y = pdfMargin
}

// mark records the page of a section start, targets its contents link and adds the
// outline bookmark.
func (d *pdfDoc) mark(key, title string, level int) {
	d.pages[key] = d.p.PageNo()
	if l, ok := d.links[key]; ok {
		d.p.SetLink(l, d.y, d.p.PageNo())
	}
	d.p.Bookmark(sanitizePDFText(title), level, d.y)
	d.bookmarks = append(d.bookmarks, title)
}

// section starts a new page with a level-1 heading.
func (d *pdfDoc) section(key, title string) {
	d.newPage()
	d.mark(key, title, 0)
	d.font("B", 17)
	d.ink(colDark)
	d.text(pdfMargin, d.y, pdfContentW, 22, title, "L")
	d.y += 24
	d.fill(colAccent)
	d.p.Rect(pdfMargin, d.y, pdfContentW, 2, "F")
	d.y += 12
}

func (d *pdfDoc) h2(title string) {
	if !d.ensure(40) {
		d.y += 6
	}
	d.font("B", 11.5)
	d.ink(colInk)
	d.text(pdfMargin, d.y, pdfContentW, 15, title, "L")
	d.y += 18
}

func (d *pdfDoc) note(s string) {
	d.font("", 8)
	d.ink(colMuted)
	d.para(pdfMargin, pdfContentW, 11, s, 6)
	d.y += 3
}

func (d *pdfDoc) badge(x, y, w float64, label, color string) {
	d.fill(color)
	d.p.RoundedRect(x, y, w, 11, 3, "1234", "F")
	d.font("B", 6.5)
	d.ink("#ffffff")
	d.text(x, y, w, 11, label, "C")
}

func riskColor(l model.RiskLevel) string {
	if c, ok := riskColors[l]; ok {
		return c
	}
	return riskColors[model.RiskUnknown]
}

// riskLabel is the badge text of a probe target: LEVEL and score, or N/A.
func riskLabel(ep model.EndpointResult) string {
	if riskClass(ep) == "unknown" && !ep.HasData() {
		return "N/A"
	}
	l := strings.ToUpper(string(riskOf(ep)))
	if ep.HasData() && ep.Grade.Risk.Score >= 0 {
		l += " " + strconv.Itoa(ep.Grade.Risk.Score)
	}
	return l
}

// bar draws a rounded track with proportional filled segments.
func (d *pdfDoc) stackedBar(x, y, w, h float64, vals []int, colors []string) {
	d.fill(colLine)
	d.p.RoundedRect(x, y, w, h, 3, "1234", "F")
	total := 0
	for _, v := range vals {
		total += v
	}
	if total == 0 {
		return
	}
	cx := x
	for i, v := range vals {
		if v <= 0 {
			continue
		}
		sw := float64(v) / float64(total) * w
		d.fill(colors[i])
		d.p.Rect(cx, y, sw, h, "F")
		cx += sw
	}
}

// table is a fixed-column table with a header repeated on every page and zebra rows.
type pdfCol struct {
	Title string
	W     float64
	Align string
	Wrap  int // maximum lines of a cell in this column; 0 or 1 = single line, ellipsized
}

type pdfCell struct {
	S     string
	Badge string // fill colour: draws S as a badge instead of plain text
}

type pdfTable struct {
	d     *pdfDoc
	cols  []pdfCol
	rowH  float64
	index int
}

func (d *pdfDoc) newTable(cols []pdfCol) *pdfTable {
	t := &pdfTable{d: d, cols: cols, rowH: 13}
	d.ensure(t.rowH * 3)
	t.header()
	return t
}

func (t *pdfTable) header() {
	d := t.d
	d.fill(colDark)
	d.p.Rect(pdfMargin, d.y, pdfContentW, t.rowH+2, "F")
	d.font("B", 7.5)
	d.ink("#ffffff")
	x := pdfMargin
	for _, c := range t.cols {
		d.text(x+3, d.y+1, c.W-6, t.rowH, c.Title, c.Align)
		x += c.W
	}
	d.y += t.rowH + 2
}

func (t *pdfTable) row(cells ...pdfCell) {
	d := t.d
	// Wrapped columns decide the row height.
	d.font("", 7.5)
	lines := make([][]string, len(t.cols))
	h := t.rowH
	for i, c := range t.cols {
		if c.Wrap > 1 && i < len(cells) {
			lines[i] = d.wrap(cells[i].S, c.W-6, c.Wrap)
			h = max(h, float64(len(lines[i]))*9.5+4)
		}
	}
	if d.ensure(h) {
		t.header()
	}
	if t.index%2 == 1 {
		d.fill(colZebra)
		d.p.Rect(pdfMargin, d.y, pdfContentW, h, "F")
	}
	x := pdfMargin
	for i, c := range t.cols {
		cell := pdfCell{}
		if i < len(cells) {
			cell = cells[i]
		}
		switch {
		case cell.Badge != "":
			d.badge(x+3, d.y+1, min(c.W-6, 58), cell.S, cell.Badge)
		case lines[i] != nil:
			d.font("", 7.5)
			d.ink(colInk)
			for k, l := range lines[i] {
				d.text(x+3, d.y+2+float64(k)*9.5, c.W-6, 9.5, l, c.Align)
			}
		default:
			d.font("", 7.5)
			d.ink(colInk)
			d.text(x+3, d.y+1, c.W-6, t.rowH-2, cell.S, c.Align)
		}
		x += c.W
	}
	t.index++
	d.y += h
}

// more prints the cap note under a capped list.
func (d *pdfDoc) more(shown, total int, what string) {
	if total <= shown {
		return
	}
	d.ensure(14)
	d.font("", 8)
	d.ink(colMuted)
	d.y += 3
	d.text(pdfMargin, d.y, pdfContentW, 11, fmt.Sprintf("%d more %s not shown (%d of %d listed); see the JSON report for the full list.", total-shown, what, shown, total), "L")
	d.y += 14
}

// pdfStats counts GRADED services (class graded), the one unit of the PDF's verdict,
// risk distribution and compliance dimensions. A service's risk and each dimension
// status are the worst among its graded probe targets, as in Top findings.
type pdfStats struct {
	graded int
	ready  int // services whose worst KEX / HNDL status is pass
	risk   map[model.RiskLevel]int
	dims   [3]map[model.GradeStatus]int // KEX / HNDL, auth lifetime, classical hygiene
}

// worseStatus ranks fail > warn > unknown > pass.
func worseStatus(a, b model.GradeStatus) model.GradeStatus {
	rank := func(s model.GradeStatus) int {
		switch s {
		case model.GradeFail:
			return 3
		case model.GradeWarn:
			return 2
		case model.GradePass:
			return 0
		}
		return 1
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func serviceStats(services []*siteService) pdfStats {
	st := pdfStats{risk: map[model.RiskLevel]int{}}
	for i := range st.dims {
		st.dims[i] = map[model.GradeStatus]int{}
	}
	for _, s := range services {
		if s.class != model.ClassGraded {
			continue
		}
		var risk model.RiskLevel
		var dim [3]model.GradeStatus
		first := true
		for _, t := range s.targets {
			if t.EffectiveClass() != model.ClassGraded {
				continue
			}
			g := t.Grade
			cur := [3]model.GradeStatus{g.KEXHNDL.Status, g.AuthLifetime.Status, g.ClassicalHygiene.Status}
			if first || severity(model.ClassGraded, riskOf(t)) < severity(model.ClassGraded, risk) {
				risk = riskOf(t)
			}
			for i := range dim {
				if first {
					dim[i] = cur[i]
				} else {
					dim[i] = worseStatus(dim[i], cur[i])
				}
			}
			first = false
		}
		st.graded++
		st.risk[risk]++
		for i := range dim {
			st.dims[i][dim[i]]++
		}
	}
	st.ready = st.dims[0][model.GradePass]
	return st
}

func pdfDuration(ms int64) string {
	d := time.Duration(ms) * time.Millisecond
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	return d.Round(time.Minute).String()
}

// tocPlan lists the contents entries; it depends only on the report, so both build
// passes lay out identical contents pages.
func (d *pdfDoc) tocPlan() []tocEntry {
	plan := []tocEntry{
		{"summary", "Executive summary", 0, true},
		{"top", "Top findings", 0, true},
		{"rem", "Remediation plan", 0, true},
	}
	for i, g := range d.groups {
		plan = append(plan, tocEntry{"rem" + strconv.Itoa(i), fmt.Sprintf("[%s] %s (%s, %d probe targets)", g.Priority, g.Platform, formatOwnershipLabel(g.Ownership), g.Count), 1, true})
	}
	return append(plan,
		tocEntry{"inv", "Inventory", 0, true},
		tocEntry{"diag", "Diagnostics", 0, true},
		tocEntry{"appa", "Appendix A: failing and high-risk services", 0, true},
		tocEntry{"appb", "Appendix B: methodology and definitions", 0, true})
}

func (d *pdfDoc) footer() {
	n := d.p.PageNo()
	d.pen(colLine)
	d.p.Line(pdfMargin, pdfPageH-34, pdfPageW-pdfMargin, pdfPageH-34)
	d.font("", 7.5)
	d.ink(colMuted)
	d.text(pdfMargin, pdfPageH-31, 260, 10, pdfTitle, "L")
	total := d.prevTotal
	if total < n {
		total = n
	}
	d.text(pdfPageW/2-60, pdfPageH-31, 120, 10, fmt.Sprintf("Page %d of %d", n, total), "C")
	d.ink(colAccent)
	d.p.SetXY(pdfPageW-pdfMargin-60, pdfPageH-31)
	d.p.CellFormat(60, 10, "Contents", "", 0, "R", false, 0, "")
	d.p.Link(pdfPageW-pdfMargin-60, pdfPageH-31, 60, 10, d.tocLink)
	d.rec("Contents")
}

// build lays out the whole document once.
func (d *pdfDoc) build() error {
	p := fpdf.New("P", "pt", "A4", "")
	d.p = p
	d.pages, d.links, d.texts, d.bookmarks = map[string]int{}, map[string]int{}, nil, nil
	t := d.rep.Metadata.ScannedAt
	if t.IsZero() {
		t = time.Unix(0, 0)
	}
	t = t.UTC()
	p.SetCreationDate(t)
	p.SetModificationDate(t)
	p.SetCatalogSort(true)
	p.SetTitle(pdfTitle, true)
	p.SetAuthor("pqscout", true)
	p.SetCreator("pqscout "+sanitizePDFText(d.rep.Metadata.ToolVersion), true)
	p.SetProducer("pqscout", true)
	p.SetSubject(sanitizePDFText(scopeLabel(d.names)), true)
	p.SetMargins(pdfMargin, pdfMargin, pdfMargin)
	p.SetAutoPageBreak(false, 0)
	p.AddUTF8FontFromBytes("go", "", goregular.TTF)
	p.AddUTF8FontFromBytes("go", "B", gobold.TTF)
	p.SetLineWidth(0.5)
	p.SetFooterFunc(d.footer)
	d.tocLink = p.AddLink()
	d.toc = d.tocPlan()
	for _, e := range d.toc {
		if e.Link {
			d.links[e.Key] = p.AddLink()
		}
	}

	d.cover()
	d.contents()
	d.summaryPage()
	d.topFindings()
	d.remediation()
	d.inventory()
	d.diagnostics()
	d.appendixA()
	d.appendixB()
	d.pageCount = p.PageNo()
	return p.Error()
}

func samePages(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// buildPDF runs the passes until the section pages and the page total are stable.
func buildPDF(rep model.ScanReport) (*pdfDoc, error) {
	d := &pdfDoc{rep: rep, sum: summaryOf(rep)}
	d.services, d.names = buildSiteModel(rep.Endpoints)
	d.groups = groupRemediations(rep.Endpoints)
	d.st = serviceStats(d.services)
	for pass := 0; pass < 4; pass++ {
		if err := d.build(); err != nil {
			return nil, err
		}
		if pass > 0 && d.pageCount == d.prevTotal && samePages(d.pages, d.prevPages) {
			return d, nil
		}
		d.prevPages, d.prevTotal = d.pages, d.pageCount
	}
	return nil, fmt.Errorf("pdf layout did not converge")
}

// WritePDF writes the executive PDF report.
func WritePDF(w io.Writer, rep model.ScanReport) error {
	d, err := buildPDF(rep)
	if err != nil {
		return err
	}
	return d.p.Output(w)
}

// scopeLabel names the scanned domains: the most frequent registrable-looking
// suffixes (last two labels) among the endpoint names, or "IP targets".
func scopeLabel(names []*siteName) string {
	count := map[string]int{}
	for _, n := range names {
		parts := strings.Split(strings.Trim(strings.ToLower(n.name), "."), ".")
		if len(parts) < 2 || strings.Contains(n.name, ":") || isAllDigits(parts[len(parts)-1]) {
			count["IP addresses"]++
			continue
		}
		count[strings.Join(parts[len(parts)-2:], ".")]++
	}
	top := sortedCounts(count)
	if len(top) == 0 {
		return "no targets"
	}
	var out []string
	for i, e := range top {
		if i == 3 {
			out = append(out, fmt.Sprintf("and %d more", len(top)-3))
			break
		}
		out = append(out, e.Name)
	}
	return strings.Join(out, ", ")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (d *pdfDoc) cover() {
	p := d.p
	p.AddPage()
	d.y = 0
	d.fill(colDark)
	p.Rect(0, 0, pdfPageW, 230, "F")
	d.fill(colAccent)
	p.Rect(0, 230, pdfPageW, 5, "F")
	d.font("B", 30)
	d.ink("#ffffff")
	d.text(pdfMargin, 90, pdfContentW, 38, "PQC Perimeter", "L")
	d.text(pdfMargin, 128, pdfContentW, 38, "Assessment Report", "L")
	d.font("", 12)
	d.ink("#c7d2fe")
	d.text(pdfMargin, 182, pdfContentW, 16, "Post-quantum readiness of the TLS / SSH / IKE perimeter", "L")

	meta := d.rep.Metadata
	scanned := "-"
	if !meta.ScannedAt.IsZero() {
		scanned = meta.ScannedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	policy := meta.PolicyName
	if meta.PolicyBase != "" && meta.PolicyBase != meta.PolicyName {
		policy += " (base: " + meta.PolicyBase + ")"
	}
	rows := [][2]string{
		{"Scope", scopeLabel(d.names)},
		{"Policy", orDash(policy)},
		{"Tool version", orDash(meta.ToolVersion)},
		{"Scan date", scanned},
		{"Duration", pdfDuration(meta.DurationMS)},
	}
	y := 275.0
	for _, r := range rows {
		d.font("B", 9)
		d.ink(colMuted)
		d.text(pdfMargin, y, 100, 14, r[0], "L")
		d.font("", 11)
		d.ink(colInk)
		d.text(pdfMargin+110, y-1, pdfContentW-110, 16, r[1], "L")
		y += 24
	}
	if n := policyOverrideNote(meta); n != "" {
		d.font("B", 8)
		d.ink(riskColors[model.RiskHigh])
		d.text(pdfMargin, y, pdfContentW, 12, n, "L")
	}

	ready, total := d.st.ready, d.sum.Services
	d.fill(colTile)
	p.RoundedRect(pdfMargin, 470, pdfContentW, 92, 8, "1234", "F")
	d.fill(colAccent)
	p.Rect(pdfMargin, 470, 5, 92, "F")
	d.font("B", 22)
	d.ink(colDark)
	d.text(pdfMargin+22, 486, pdfContentW-40, 30, fmt.Sprintf("%d of %d services PQC-ready", ready, total), "L")
	d.font("", 9)
	d.ink(colMuted)
	d.y = 522
	d.para(pdfMargin+22, pdfContentW-44, 12, "PQC-ready means the service negotiates a post-quantum or hybrid key exchange (KEX / HNDL check passes), which protects recorded traffic against harvest-now-decrypt-later attacks. Services that could not be graded are not ready.", 3)
	d.y = 600
	d.font("B", 10)
	d.ink(colInk)
	d.text(pdfMargin, d.y, pdfContentW, 14, "Risk at a glance (graded services)", "L")
	d.y += 20
	d.riskBar()
}

func (d *pdfDoc) contents() {
	d.newPage()
	d.p.SetLink(d.tocLink, 0, d.p.PageNo())
	d.p.Bookmark("Contents", 0, d.y)
	d.bookmarks = append(d.bookmarks, "Contents")
	d.font("B", 17)
	d.ink(colDark)
	d.text(pdfMargin, d.y, pdfContentW, 22, "Contents", "L")
	d.y += 24
	d.fill(colAccent)
	d.p.Rect(pdfMargin, d.y, pdfContentW, 2, "F")
	d.y += 14
	for _, e := range d.toc {
		if !e.Link {
			continue
		}
		if d.ensure(16) {
			d.font("B", 11)
			d.ink(colMuted)
			d.text(pdfMargin, d.y, pdfContentW, 15, "Contents (continued)", "L")
			d.y += 20
		}
		x := pdfMargin + float64(e.Level)*18
		style, size := "B", 10.0
		if e.Level > 0 {
			style, size = "", 8.5
		}
		d.font(style, size)
		d.ink(colInk)
		pg := ""
		if n := d.prevPages[e.Key]; n > 0 {
			pg = strconv.Itoa(n)
		}
		title := d.fit(e.Title, pdfContentW-(x-pdfMargin)-40)
		d.rec(title)
		d.p.SetXY(x, d.y)
		d.p.CellFormat(pdfContentW-(x-pdfMargin)-40, 14, title, "", 0, "L", false, 0, "")
		d.p.SetXY(pdfPageW-pdfMargin-40, d.y)
		d.p.CellFormat(40, 14, pg, "", 0, "R", false, 0, "")
		d.rec(pg)
		// One link per row, margin to margin, so the whole line is clickable.
		d.p.Link(pdfMargin, d.y, pdfContentW, 14, d.links[e.Key])
		d.y += 15
	}
}

// serviceCounts counts the distinct SERVICES whose probe targets report each item, and
// the number of services that report at least one item (the percentage base).
func serviceCounts(services []*siteService, items func(model.EndpointResult) []string) (map[string]int, int) {
	counts, withItem := map[string]int{}, 0
	for _, s := range services {
		seen := map[string]bool{}
		for _, t := range s.targets {
			for _, it := range items(t) {
				if it != "" {
					seen[it] = true
				}
			}
		}
		for it := range seen {
			counts[it]++
		}
		if len(seen) > 0 {
			withItem++
		}
	}
	return counts, withItem
}

func one(v string) []string { return []string{v} }

func (d *pdfDoc) summaryPage() {
	d.section("summary", "Executive summary")
	s := d.sum

	// Discovery funnel.
	d.h2("What was scanned")
	type step struct {
		n     int
		label string
	}
	var steps []step
	if disc := d.rep.Metadata.Discovery; disc != nil {
		steps = append(steps, step{disc.DNSNames, "DNS names found"}, step{disc.ResolvedNames, "resolved to public IPs"})
	}
	pt := probeTargetCount(d.rep.Metadata, s)
	steps = append(steps, step{s.Names, "endpoints scanned"}, step{s.Services, "services"}, step{pt, "probe targets"})
	gap := 16.0
	bw := (pdfContentW - gap*float64(len(steps)-1)) / float64(len(steps))
	for i, st := range steps {
		x := pdfMargin + float64(i)*(bw+gap)
		d.fill(colTile)
		d.p.RoundedRect(x, d.y, bw, 44, 5, "1234", "F")
		d.font("B", 15)
		d.ink(colDark)
		d.text(x, d.y+6, bw, 20, strconv.Itoa(st.n), "C")
		d.font("", 7.5)
		d.ink(colMuted)
		d.text(x+2, d.y+28, bw-4, 10, st.label, "C")
		if i < len(steps)-1 {
			d.fill(colAccent)
			d.p.Polygon([]fpdf.PointType{{X: x + bw + 3, Y: d.y + 16}, {X: x + bw + 3, Y: d.y + 28}, {X: x + bw + gap - 3, Y: d.y + 22}}, "F")
		}
	}
	d.y += 54
	d.note("Units: an ENDPOINT is one DNS name. A SERVICE is a name plus port plus protocol (TLS and QUIC on one port are two services). A PROBE TARGET is one IP address probed for a service, so a name served from several IPs has several probe targets.")
	d.note("The verdict, the risk distribution and the compliance dimensions all count services.")
	d.note("A service with several IPs is shown by its worst IP; probe-target counts are in the JSON/HTML.")
	d.y += 8

	// KPI tiles.
	ca, _ := serviceCounts(d.services, func(e model.EndpointResult) []string {
		if e.TLS != nil {
			return one(e.TLS.CAIssuer)
		}
		return nil
	})
	prov, _ := serviceCounts(d.services, func(e model.EndpointResult) []string { return one(model.CanonicalCloudProvider(e.CloudProvider)) })
	ready := d.st.ready
	pct := 0.0
	if s.Services > 0 {
		pct = float64(ready) / float64(s.Services) * 100
	}
	critHigh := d.st.risk[model.RiskCritical] + d.st.risk[model.RiskHigh]
	tiles := []struct{ label, value, sub, color string }{
		{"Endpoints", strconv.Itoa(s.Names), fmt.Sprintf("%d reachable", s.NamesReachable), colAccent},
		{"Services", strconv.Itoa(s.Services), fmt.Sprintf("%d reachable", s.ServicesReachable), colAccent},
		{"PQC-ready services", fmt.Sprintf("%.1f%%", pct), fmt.Sprintf("%d of %d services", ready, s.Services), colGood},
		{"Critical + high risk", strconv.Itoa(critHigh), fmt.Sprintf("critical %d, high %d (services)", d.st.risk[model.RiskCritical], d.st.risk[model.RiskHigh]), riskColors[model.RiskCritical]},
		{"Certificate authorities", strconv.Itoa(len(ca)), "distinct issuers", colAccent},
		{"Cloud / CDN providers", strconv.Itoa(len(prov)), "distinct providers", colAccent},
	}
	if critHigh == 0 {
		tiles[3].color = colGood
	}
	tw := (pdfContentW - 2*12) / 3
	for i, t := range tiles {
		x := pdfMargin + float64(i%3)*(tw+12)
		y := d.y + float64(i/3)*58
		d.fill(colTile)
		d.p.RoundedRect(x, y, tw, 50, 6, "1234", "F")
		d.fill(t.color)
		d.p.Rect(x, y+6, 3, 38, "F")
		d.font("", 7.5)
		d.ink(colMuted)
		d.text(x+10, y+5, tw-14, 10, t.label, "L")
		d.font("B", 17)
		d.ink(colInk)
		d.text(x+10, y+16, tw-14, 20, t.value, "L")
		d.font("", 7)
		d.ink(colMuted)
		d.text(x+10, y+37, tw-14, 9, t.sub, "L")
	}
	d.y += 2*58 + 12

	// Risk distribution.
	d.h2("Risk distribution (graded services)")
	d.riskBar()

	// Compliance dimensions.
	d.h2("PQC compliance dimensions (graded services)")
	dims := []struct {
		label string
		c     map[model.GradeStatus]int
	}{{"KEX / HNDL", d.st.dims[0]}, {"Auth lifetime", d.st.dims[1]}, {"Classical hygiene", d.st.dims[2]}}
	for _, dm := range dims {
		vs := make([]int, len(statusOrder))
		cs := make([]string, len(statusOrder))
		for i, st := range statusOrder {
			vs[i], cs[i] = dm.c[st], statusColors[st]
		}
		d.font("B", 8.5)
		d.ink(colInk)
		d.text(pdfMargin, d.y+2, 100, 12, dm.label, "L")
		d.stackedBar(pdfMargin+105, d.y+1, 215, 13, vs, cs)
		d.font("", 7.5)
		d.ink(colMuted)
		d.text(pdfMargin+328, d.y+2, pdfContentW-328, 12, fmt.Sprintf("%d pass / %d warn / %d fail / %d unknown", vs[0], vs[1], vs[2], vs[3]), "L")
		d.y += 22
	}
	d.y += 4

	// Service classes.
	d.h2("Service classes")
	t := d.newTable([]pdfCol{{"Class", 86, "L", 0}, {"Services", 56, "R", 0}, {"What it means", pdfContentW - 142, "L", 3}})
	for _, c := range pdfClassOrder {
		t.row(pdfCell{S: string(c), Badge: classColors[c]}, pdfCell{S: strconv.Itoa(s.ServiceClasses[string(c)])}, pdfCell{S: classMeaning[c]})
	}
}

// riskBar draws the stacked risk-distribution bar and its legend at d.y.
func (d *pdfDoc) riskBar() {
	s := d.st
	levels := []model.RiskLevel{model.RiskCritical, model.RiskHigh, model.RiskMedium, model.RiskLow, model.RiskUnknown}
	vals := make([]int, len(levels))
	cols := make([]string, len(levels))
	total := 0
	for i, l := range levels {
		vals[i], cols[i] = s.risk[l], riskColor(l)
		total += vals[i]
	}
	d.stackedBar(pdfMargin, d.y, pdfContentW, 14, vals, cols)
	d.y += 20
	lw := pdfContentW / float64(len(levels))
	for i, l := range levels {
		x := pdfMargin + float64(i)*lw
		d.fill(cols[i])
		d.p.RoundedRect(x, d.y+1, 8, 8, 2, "1234", "F")
		pc := 0.0
		if total > 0 {
			pc = float64(vals[i]) / float64(total) * 100
		}
		d.font("", 7.5)
		d.ink(colInk)
		d.text(x+12, d.y, lw-14, 10, fmt.Sprintf("%s %d (%.1f%%)", strings.ToUpper(string(l)[:1])+string(l)[1:], vals[i], pc), "L")
	}
	d.y += 14
	d.font("", 8)
	d.ink(colMuted)
	d.text(pdfMargin, d.y, pdfContentW, 11, fmt.Sprintf("%d graded services of %d services; the rest could not be graded, see Diagnostics", d.st.graded, d.sum.Services), "L")
	d.y += 18
}

// probeTargetCount is the probe-target count of the funnel: the discovery figure when present.
func probeTargetCount(m model.ScanMetadata, s model.Summary) int {
	if m.Discovery != nil {
		return m.Discovery.Endpoints
	}
	return s.Total
}
