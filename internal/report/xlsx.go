package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// WriteXLSX writes a pure-Go multi-sheet Excel (.xlsx) cryptographic inventory / CBOM
// workbook with five sheets: Summary, Services (one row per service, worst IP),
// Certificates (X.509 chains and SSH host keys), Algorithms (aggregated CBOM), and
// Remediation. Output is deterministic and formula-injection-safe.
func WriteXLSX(w io.Writer, rep model.ScanReport) error {
	if rep.SchemaVersion == "" {
		rep.SchemaVersion = model.SchemaVersion
	}
	rep.Summary = summaryOf(rep)
	services, _ := buildSiteModel(rep.Endpoints)
	groups := groupRemediations(rep.Endpoints)

	wb := newXLSXWorkbook()
	buildXLSXSummarySheet(wb, rep, services)
	buildXLSXServicesSheet(wb, services)
	buildXLSXCertificatesSheet(wb, services)
	buildXLSXAlgorithmsSheet(wb, services, rep.Summary.ServicesGraded)
	buildXLSXRemediationSheet(wb, groups, services)
	return wb.writeTo(w)
}

// Style indices matching xl/styles.xml <cellXfs>.
const (
	xlsxStyleDefault = 0
	xlsxStyleHeader  = 1
	xlsxStyleWrap    = 2
	xlsxStyleInt     = 3
	xlsxStylePct     = 4
	xlsxStyleSection = 5
	xlsxStyleCrit    = 6
	xlsxStyleHigh    = 7
	xlsxStyleMed     = 8
	xlsxStyleLow     = 9
	xlsxStyleMuted   = 10
)

type xlsxCellKind uint8

const (
	xlsxKindEmpty xlsxCellKind = iota
	xlsxKindString
	xlsxKindNumber
)

type xlsxCell struct {
	kind  xlsxCellKind
	str   string
	num   float64
	style int
}

func xStr(s string, style int) xlsxCell {
	return xlsxCell{kind: xlsxKindString, str: s, style: style}
}

func xNum(v float64, style int) xlsxCell {
	return xlsxCell{kind: xlsxKindNumber, num: v, style: style}
}

func xInt(v int) xlsxCell {
	return xlsxCell{kind: xlsxKindNumber, num: float64(v), style: xlsxStyleInt}
}

func xEmpty(style int) xlsxCell {
	return xlsxCell{kind: xlsxKindEmpty, style: style}
}

type xlsxSheet struct {
	name       string
	freezeTop  bool
	autoFilter bool
	maxCols    int
	colWidths  []float64
	rows       [][]xlsxCell
}

func (s *xlsxSheet) addRow(cells ...xlsxCell) {
	if len(cells) > s.maxCols {
		s.maxCols = len(cells)
	}
	s.rows = append(s.rows, cells)
}

func (s *xlsxSheet) setWidths(widths ...float64) {
	s.colWidths = widths
}

type xlsxWorkbook struct {
	sheets  []*xlsxSheet
	strings []string
	strIdx  map[string]int
}

func newXLSXWorkbook() *xlsxWorkbook {
	return &xlsxWorkbook{
		strIdx: make(map[string]int, 1024),
	}
}

func (wb *xlsxWorkbook) addSheet(name string, freezeTop, autoFilter bool) *xlsxSheet {
	s := &xlsxSheet{name: name, freezeTop: freezeTop, autoFilter: autoFilter}
	wb.sheets = append(wb.sheets, s)
	return s
}

func (wb *xlsxWorkbook) intern(raw string) int {
	s := sanitizeExcelString(raw)
	if idx, ok := wb.strIdx[s]; ok {
		return idx
	}
	idx := len(wb.strings)
	wb.strings = append(wb.strings, s)
	wb.strIdx[s] = idx
	return idx
}

const maxExcelCellRunes = 32767

// sanitizeExcelString strips XML 1.0 illegal control characters, enforces Excel's
// 32,767-character cell limit, and neutralizes spreadsheet formula injection.
func sanitizeExcelString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' || (r >= 0x20 && r <= 0xD7FF) || (r >= 0xE000 && r <= 0xFFFD) || (r >= 0x10000 && r <= 0x10FFFF) {
			b.WriteRune(r)
		}
	}
	out := b.String()
	// Neutralize Excel formula prefixes while leaving the bare "-" placeholder untouched.
	if len(out) > 0 {
		switch out[0] {
		case '=', '+', '@', '\t', '\r':
			out = "'" + out
		case '-':
			if len(out) > 1 {
				out = "'" + out
			}
		}
	}
	if len([]rune(out)) > maxExcelCellRunes {
		r := []rune(out)
		out = string(r[:maxExcelCellRunes-3]) + "..."
	}
	return out
}

func xlsxColName(idx int) string {
	// 0 -> A, 25 -> Z, 26 -> AA
	var buf [8]byte
	pos := len(buf)
	n := idx + 1
	for n > 0 {
		n--
		pos--
		buf[pos] = byte('A' + n%26)
		n /= 26
	}
	return string(buf[pos:])
}

func xlsxXMLText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

var xlsxFixedModTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func (wb *xlsxWorkbook) writeTo(w io.Writer) error {
	// Pre-intern all strings so sharedStrings.xml is complete before writing.
	sheetRefs := make([][][]int, len(wb.sheets))
	for si, sh := range wb.sheets {
		refs := make([][]int, len(sh.rows))
		for ri, row := range sh.rows {
			rref := make([]int, len(row))
			for ci, c := range row {
				if c.kind == xlsxKindString {
					rref[ci] = wb.intern(c.str)
				} else {
					rref[ci] = -1
				}
			}
			refs[ri] = rref
		}
		sheetRefs[si] = refs
	}

	zw := zip.NewWriter(w)
	addEntry := func(name string, data []byte) error {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: xlsxFixedModTime,
		}
		f, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	}

	if err := addEntry("[Content_Types].xml", wb.contentTypesXML()); err != nil {
		return err
	}
	if err := addEntry("_rels/.rels", []byte(xlsxRootRelsXML)); err != nil {
		return err
	}
	if err := addEntry("xl/workbook.xml", wb.workbookXML()); err != nil {
		return err
	}
	if err := addEntry("xl/_rels/workbook.xml.rels", wb.workbookRelsXML()); err != nil {
		return err
	}
	if err := addEntry("xl/styles.xml", []byte(xlsxStylesXML)); err != nil {
		return err
	}
	if err := addEntry("xl/sharedStrings.xml", wb.sharedStringsXML()); err != nil {
		return err
	}
	for si, sh := range wb.sheets {
		path := fmt.Sprintf("xl/worksheets/sheet%d.xml", si+1)
		if err := addEntry(path, renderSheetXML(sh, sheetRefs[si])); err != nil {
			return err
		}
	}
	return zw.Close()
}

func (wb *xlsxWorkbook) contentTypesXML() []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`)
	b.WriteString(`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`)
	b.WriteString(`<Default Extension="xml" ContentType="application/xml"/>`)
	b.WriteString(`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>`)
	b.WriteString(`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>`)
	b.WriteString(`<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>`)
	for i := range wb.sheets {
		fmt.Fprintf(&b, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, i+1)
	}
	b.WriteString(`</Types>`)
	return []byte(b.String())
}

const xlsxRootRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
	`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
	`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
	`</Relationships>`

func (wb *xlsxWorkbook) workbookXML() []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">`)
	b.WriteString(`<sheets>`)
	for i, sh := range wb.sheets {
		fmt.Fprintf(&b, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, xlsxXMLText(sh.name), i+1, i+1)
	}
	b.WriteString(`</sheets></workbook>`)
	return []byte(b.String())
}

func (wb *xlsxWorkbook) workbookRelsXML() []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for i := range wb.sheets {
		fmt.Fprintf(&b, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, i+1, i+1)
	}
	fmt.Fprintf(&b, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`, len(wb.sheets)+1)
	fmt.Fprintf(&b, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>`, len(wb.sheets)+2)
	b.WriteString(`</Relationships>`)
	return []byte(b.String())
}

func (wb *xlsxWorkbook) sharedStringsXML() []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	fmt.Fprintf(&b, `<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="%d" uniqueCount="%d">`, len(wb.strings), len(wb.strings))
	for _, s := range wb.strings {
		preserve := ""
		if len(s) > 0 && (s[0] == ' ' || s[len(s)-1] == ' ' || strings.ContainsAny(s, "\n\r\t")) {
			preserve = ` xml:space="preserve"`
		}
		fmt.Fprintf(&b, `<si><t%s>%s</t></si>`, preserve, xlsxXMLText(s))
	}
	b.WriteString(`</sst>`)
	return []byte(b.String())
}

// xlsxStylesXML defines fonts, fills, borders, number formats, and cellXfs matching the
// xlsxStyle* constants. Fill 0 (none) and Fill 1 (gray125) are required by OOXML.
const xlsxStylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
	`<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
	`<numFmts count="1"><numFmt numFmtId="164" formatCode="0.0%"/></numFmts>` +
	`<fonts count="6">` +
	`<font><sz val="10"/><color rgb="FF1E293B"/><name val="Calibri"/></font>` + // 0 default
	`<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>` + // 1 white bold
	`<font><b/><sz val="10"/><color rgb="FF312E81"/><name val="Calibri"/></font>` + // 2 indigo bold
	`<font><b/><sz val="10"/><color rgb="FF92400E"/><name val="Calibri"/></font>` + // 3 amber bold
	`<font><b/><sz val="10"/><color rgb="FF166534"/><name val="Calibri"/></font>` + // 4 green bold
	`<font><sz val="10"/><color rgb="FF475569"/><name val="Calibri"/></font>` + // 5 muted
	`</fonts>` +
	`<fills count="9">` +
	`<fill><patternFill patternType="none"/></fill>` + // 0 required
	`<fill><patternFill patternType="gray125"/></fill>` + // 1 required
	`<fill><patternFill patternType="solid"><fgColor rgb="FF312E81"/><bgColor indexed="64"/></patternFill></fill>` + // 2 header indigo
	`<fill><patternFill patternType="solid"><fgColor rgb="FFEEF2FF"/><bgColor indexed="64"/></patternFill></fill>` + // 3 section tint
	`<fill><patternFill patternType="solid"><fgColor rgb="FFDC2626"/><bgColor indexed="64"/></patternFill></fill>` + // 4 critical red
	`<fill><patternFill patternType="solid"><fgColor rgb="FFEA580C"/><bgColor indexed="64"/></patternFill></fill>` + // 5 high orange
	`<fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/><bgColor indexed="64"/></patternFill></fill>` + // 6 medium amber
	`<fill><patternFill patternType="solid"><fgColor rgb="FFDCFCE7"/><bgColor indexed="64"/></patternFill></fill>` + // 7 low green
	`<fill><patternFill patternType="solid"><fgColor rgb="FFF1F5F9"/><bgColor indexed="64"/></patternFill></fill>` + // 8 muted slate
	`</fills>` +
	`<borders count="2">` +
	`<border><left/><right/><top/><bottom/><diagonal/></border>` +
	`<border><left/><right/><top/><bottom style="thin"><color rgb="FFE2E8F0"/></bottom><diagonal/></border>` +
	`</borders>` +
	`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
	`<cellXfs count="11">` +
	`<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"><alignment vertical="top"/></xf>` + // 0 default
	`<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>` + // 1 header
	`<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>` + // 2 wrap
	`<xf numFmtId="3" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="top"/></xf>` + // 3 int
	`<xf numFmtId="164" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="top"/></xf>` + // 4 pct
	`<xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>` + // 5 section
	`<xf numFmtId="0" fontId="1" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>` + // 6 critical / fail
	`<xf numFmtId="0" fontId="1" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>` + // 7 high
	`<xf numFmtId="0" fontId="3" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>` + // 8 medium / warn
	`<xf numFmtId="0" fontId="4" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>` + // 9 low / pass
	`<xf numFmtId="0" fontId="5" fillId="8" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>` + // 10 muted
	`</cellXfs>` +
	`<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>` +
	`</styleSheet>`

func renderSheetXML(sh *xlsxSheet, refs [][]int) []byte {
	var b strings.Builder
	b.Grow(len(sh.rows) * 256)
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)

	if sh.freezeTop {
		b.WriteString(`<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`)
	} else {
		b.WriteString(`<sheetViews><sheetView workbookViewId="0"/></sheetViews>`)
	}

	if sh.maxCols > 0 {
		b.WriteString(`<cols>`)
		for ci := 0; ci < sh.maxCols; ci++ {
			w := 16.0
			if ci < len(sh.colWidths) && sh.colWidths[ci] > 0 {
				w = sh.colWidths[ci]
			}
			fmt.Fprintf(&b, `<col min="%d" max="%d" width="%.1f" customWidth="1"/>`, ci+1, ci+1, w)
		}
		b.WriteString(`</cols>`)
	}

	b.WriteString(`<sheetData>`)
	for ri, row := range sh.rows {
		rowNum := ri + 1
		if ri == 0 && sh.freezeTop {
			fmt.Fprintf(&b, `<row r="%d" ht="22" customHeight="1">`, rowNum)
		} else {
			fmt.Fprintf(&b, `<row r="%d">`, rowNum)
		}
		for ci, c := range row {
			ref := xlsxColName(ci) + strconv.Itoa(rowNum)
			switch c.kind {
			case xlsxKindString:
				fmt.Fprintf(&b, `<c r="%s" s="%d" t="s"><v>%d</v></c>`, ref, c.style, refs[ri][ci])
			case xlsxKindNumber:
				if math.IsNaN(c.num) || math.IsInf(c.num, 0) {
					fmt.Fprintf(&b, `<c r="%s" s="%d"/>`, ref, c.style)
				} else {
					fmt.Fprintf(&b, `<c r="%s" s="%d"><v>%s</v></c>`, ref, c.style, strconv.FormatFloat(c.num, 'f', -1, 64))
				}
			default:
				if c.style != 0 {
					fmt.Fprintf(&b, `<c r="%s" s="%d"/>`, ref, c.style)
				}
			}
		}
		b.WriteString(`</row>`)
	}
	b.WriteString(`</sheetData>`)

	if sh.autoFilter && sh.maxCols > 0 && len(sh.rows) > 0 {
		fmt.Fprintf(&b, `<autoFilter ref="A1:%s%d"/>`, xlsxColName(sh.maxCols-1), len(sh.rows))
	}
	b.WriteString(`</worksheet>`)
	return []byte(b.String())
}

func xlsxRiskStyle(ep model.EndpointResult) int {
	if !ep.HasData() {
		return xlsxStyleMuted
	}
	switch riskOf(ep) {
	case model.RiskCritical:
		return xlsxStyleCrit
	case model.RiskHigh:
		return xlsxStyleHigh
	case model.RiskMedium:
		return xlsxStyleMed
	case model.RiskLow:
		return xlsxStyleLow
	default:
		return xlsxStyleMuted
	}
}

func xlsxGradeStyle(st model.GradeStatus) int {
	switch st {
	case model.GradeFail:
		return xlsxStyleCrit
	case model.GradeWarn:
		return xlsxStyleMed
	case model.GradePass:
		return xlsxStyleLow
	default:
		return xlsxStyleMuted
	}
}

func xlsxPriorityStyle(p string) int {
	switch p {
	case "P0-Critical":
		return xlsxStyleCrit
	case "P1-High":
		return xlsxStyleHigh
	case "P2-Medium":
		return xlsxStyleMed
	case "P3-Low":
		return xlsxStyleLow
	default:
		return xlsxStyleMuted
	}
}

func xlsxHeaderRow(sh *xlsxSheet, titles ...string) {
	cells := make([]xlsxCell, len(titles))
	for i, t := range titles {
		cells[i] = xStr(t, xlsxStyleHeader)
	}
	sh.addRow(cells...)
}

func buildXLSXSummarySheet(wb *xlsxWorkbook, rep model.ScanReport, services []*siteService) {
	sh := wb.addSheet("Summary", false, false)
	sh.setWidths(34, 24, 16, 16, 16, 16)

	sh.addRow(xStr("PQC Perimeter Cryptographic Bill of Materials (CBOM)", xlsxStyleHeader), xEmpty(xlsxStyleHeader), xEmpty(xlsxStyleHeader), xEmpty(xlsxStyleHeader), xEmpty(xlsxStyleHeader), xEmpty(xlsxStyleHeader))
	sh.addRow()

	sh.addRow(xStr("Scan Metadata", xlsxStyleSection), xStr("Value", xlsxStyleSection))
	scanned := "-"
	if !rep.Metadata.ScannedAt.IsZero() {
		scanned = rep.Metadata.ScannedAt.UTC().Format(time.RFC3339)
	}
	sh.addRow(xStr("Policy", xlsxStyleDefault), xStr(fmt.Sprintf("%s (base: %s)", rep.Metadata.PolicyName, rep.Metadata.PolicyBase), xlsxStyleDefault))
	sh.addRow(xStr("Tool Version", xlsxStyleDefault), xStr(orDash(rep.Metadata.ToolVersion), xlsxStyleDefault))
	sh.addRow(xStr("Scanned At (UTC)", xlsxStyleDefault), xStr(scanned, xlsxStyleDefault))
	sh.addRow(xStr("Duration (ms)", xlsxStyleDefault), xInt(int(rep.Metadata.DurationMS)))
	sh.addRow(xStr("Endpoints (DNS names)", xlsxStyleDefault), xInt(rep.Summary.Names))
	sh.addRow(xStr("Services (name:port/protocol)", xlsxStyleDefault), xInt(rep.Summary.Services))
	sh.addRow(xStr("Services Graded", xlsxStyleDefault), xInt(rep.Summary.ServicesGraded))
	sh.addRow(xStr("Services PQC-Ready (KEX/HNDL pass)", xlsxStyleDefault), xInt(rep.Summary.ServicesPQCReady))
	sh.addRow(xStr("Probe Targets (IP+port+proto+SNI)", xlsxStyleDefault), xInt(rep.Summary.Total))
	if d := rep.Metadata.Discovery; d != nil {
		sh.addRow(xStr("Discovery DNS Names", xlsxStyleDefault), xInt(d.DNSNames))
		sh.addRow(xStr("Discovery Resolved Names", xlsxStyleDefault), xInt(d.ResolvedNames))
		sh.addRow(xStr("Discovery Unique Public IPs", xlsxStyleDefault), xInt(d.UniqueIPs))
	}
	sh.addRow()

	sh.addRow(xStr("Risk Distribution (Graded Services)", xlsxStyleSection), xStr("Services", xlsxStyleSection), xStr("Share", xlsxStyleSection))
	graded := rep.Summary.ServicesGraded
	for _, r := range []struct {
		label string
		level model.RiskLevel
		style int
	}{
		{"CRITICAL", model.RiskCritical, xlsxStyleCrit},
		{"HIGH", model.RiskHigh, xlsxStyleHigh},
		{"MEDIUM", model.RiskMedium, xlsxStyleMed},
		{"LOW", model.RiskLow, xlsxStyleLow},
		{"UNKNOWN", model.RiskUnknown, xlsxStyleMuted},
	} {
		cnt := rep.Summary.ServiceRisk[r.level]
		pct := 0.0
		if graded > 0 {
			pct = float64(cnt) / float64(graded)
		}
		sh.addRow(xStr(r.label, r.style), xInt(cnt), xNum(pct, xlsxStylePct))
	}
	sh.addRow()

	sh.addRow(xStr("PQC Compliance Dimensions (Graded Services)", xlsxStyleSection), xStr("Pass", xlsxStyleSection), xStr("Warn", xlsxStyleSection), xStr("Fail", xlsxStyleSection), xStr("Unknown", xlsxStyleSection))
	if dims := rep.Summary.ServiceDims; dims != nil {
		for _, row := range []struct {
			name string
			m    map[model.GradeStatus]int
		}{
			{"KEX / HNDL", dims.KEXHNDL},
			{"Auth Lifetime", dims.AuthLifetime},
			{"Classical Hygiene", dims.ClassicalHygiene},
		} {
			sh.addRow(xStr(row.name, xlsxStyleDefault), xInt(row.m[model.GradePass]), xInt(row.m[model.GradeWarn]), xInt(row.m[model.GradeFail]), xInt(row.m[model.GradeUnknown]))
		}
	}
	sh.addRow()

	sh.addRow(xStr("Service Classes", xlsxStyleSection), xStr("Services", xlsxStyleSection))
	for _, cls := range pdfClassOrder {
		sh.addRow(xStr(string(cls), xlsxStyleDefault), xInt(rep.Summary.ServiceClasses[string(cls)]))
	}
	sh.addRow()

	writeTopCounts := func(title string, counts map[string]int) {
		entries := sortedCounts(counts)
		if len(entries) == 0 {
			return
		}
		sh.addRow(xStr(title, xlsxStyleSection), xStr("Services", xlsxStyleSection))
		for _, e := range entries {
			sh.addRow(xStr(e.Name, xlsxStyleDefault), xInt(e.Count))
		}
		sh.addRow()
	}
	writeTopCounts("CA Issuers (Services)", rep.Summary.ServiceCAs)
	writeTopCounts("Cloud / CDN Providers (Services)", rep.Summary.ServiceProviders)
	writeTopCounts("Servers (Services)", rep.Summary.ServiceServers)
	_ = services
}

func buildXLSXServicesSheet(wb *xlsxWorkbook, services []*siteService) {
	sh := wb.addSheet("Services", true, true)
	xlsxHeaderRow(sh,
		"Service",
		"Hostname",
		"Port",
		"Protocol",
		"Class",
		"IP Count",
		"IP Addresses",
		"Cloud / CDN Provider",
		"Server / Banner",
		"Overall Grade",
		"Risk Level",
		"Risk Score",
		"KEX / HNDL",
		"Auth Lifetime",
		"Classical Hygiene",
		"PQC Ready",
		"Negotiated Protocol",
		"Accepted Versions",
		"Negotiated Group / KEX",
		"PQC KEX Supported",
		"All Supported KEX / Groups",
		"Negotiated Cipher",
		"Accepted Ciphers",
		"CA Issuer",
		"Leaf Key",
		"Leaf Signature",
		"Leaf Expires",
		"Leaf Remaining Days",
		"Chain Length",
		"Chain Trusted",
		"Reason / Risk Summary",
		"Auth Lifetime Reasons",
		"Classical Hygiene Reasons",
		"Remediation Priority",
		"Remediation Platform",
		"Remediation Ownership",
		"Remediation Summary",
		"Diagnostic",
	)
	sh.setWidths(
		36, 32, 8, 10, 12, 9, 24, 22, 20, 12,
		12, 10, 12, 12, 14, 10, 18, 20, 22, 24,
		32, 28, 36, 22, 16, 16, 12, 14, 10, 12,
		52, 36, 36, 14, 22, 14, 42, 32,
	)

	for _, s := range services {
		rep := s.rep
		ips := collectServiceIPs(s)
		prov := orDash(model.CanonicalCloudProvider(rep.CloudProvider))
		srv := orDash(rep.Server)
		if srv == "-" && rep.SSH != nil && rep.SSH.Banner != "" {
			srv = rep.SSH.Banner
		}

		overall := string(rep.Grade.Overall)
		if !rep.HasData() && overall == "" {
			overall = string(model.GradeNA)
		}
		riskLbl := strings.ToUpper(string(riskOf(rep)))
		if !rep.HasData() {
			riskLbl = "N/A"
		}
		scoreCell := xEmpty(xlsxStyleMuted)
		if rep.HasData() && rep.Grade.Risk.Score >= 0 {
			scoreCell = xInt(rep.Grade.Risk.Score)
		}

		pqcReady := "N/A"
		pqcStyle := xlsxStyleMuted
		if rep.HasData() {
			if rep.Grade.KEXHNDL.Status == model.GradePass {
				pqcReady = "Yes"
				pqcStyle = xlsxStyleLow
			} else {
				pqcReady = "No"
				pqcStyle = xlsxStyleCrit
			}
		}

		negProto, accVersions, negKEX, pqcKEX, allKEX, negCipher, accCiphers := serviceCryptoSummary(rep)
		caIssuer, leafKey, leafSig, leafExp, leafDaysCell, chainLenCell, chainTrusted := serviceCertSummary(rep)

		remPrio, remPlat, remOwn, remSum := "-", "-", "-", "-"
		remPrioStyle := xlsxStyleMuted
		if r := rep.Remediation; r != nil {
			remPrio = orDash(r.Priority)
			remPrioStyle = xlsxPriorityStyle(r.Priority)
			remPlat = orDash(r.Platform)
			remOwn = formatOwnershipLabel(r.Ownership)
			remSum = orDash(r.Summary)
		}

		diag := "-"
		if rep.Diagnostic != nil {
			diag = model.DiagnosticText(s.class, *rep.Diagnostic)
		} else if rep.Error != nil {
			diag = fmt.Sprintf("%s/%s: %s", rep.Error.Stage, rep.Error.Code, rep.Error.Message)
		}

		sh.addRow(
			xStr(serviceLabel(s), xlsxStyleDefault),
			xStr(s.name, xlsxStyleDefault),
			xInt(s.port),
			xStr(string(s.proto), xlsxStyleDefault),
			xStr(string(s.class), xlsxStyleDefault),
			xInt(len(s.targets)),
			xStr(strings.Join(ips, ", "), xlsxStyleDefault),
			xStr(prov, xlsxStyleDefault),
			xStr(srv, xlsxStyleDefault),
			xStr(overall, xlsxGradeStyle(rep.Grade.Overall)),
			xStr(riskLbl, xlsxRiskStyle(rep)),
			scoreCell,
			xStr(string(rep.Grade.KEXHNDL.Status), xlsxGradeStyle(rep.Grade.KEXHNDL.Status)),
			xStr(string(rep.Grade.AuthLifetime.Status), xlsxGradeStyle(rep.Grade.AuthLifetime.Status)),
			xStr(string(rep.Grade.ClassicalHygiene.Status), xlsxGradeStyle(rep.Grade.ClassicalHygiene.Status)),
			xStr(pqcReady, pqcStyle),
			xStr(negProto, xlsxStyleDefault),
			xStr(accVersions, xlsxStyleDefault),
			xStr(negKEX, xlsxStyleDefault),
			xStr(pqcKEX, xlsxStyleDefault),
			xStr(allKEX, xlsxStyleWrap),
			xStr(negCipher, xlsxStyleDefault),
			xStr(accCiphers, xlsxStyleWrap),
			xStr(caIssuer, xlsxStyleDefault),
			xStr(leafKey, xlsxStyleDefault),
			xStr(leafSig, xlsxStyleDefault),
			xStr(leafExp, xlsxStyleDefault),
			leafDaysCell,
			chainLenCell,
			xStr(chainTrusted, xlsxStyleDefault),
			xStr(formatRiskSummary(rep), xlsxStyleWrap),
			xStr(orDash(strings.Join(rep.Grade.AuthLifetime.Reasons, "; ")), xlsxStyleWrap),
			xStr(orDash(strings.Join(rep.Grade.ClassicalHygiene.Reasons, "; ")), xlsxStyleWrap),
			xStr(remPrio, remPrioStyle),
			xStr(remPlat, xlsxStyleDefault),
			xStr(remOwn, xlsxStyleDefault),
			xStr(remSum, xlsxStyleWrap),
			xStr(diag, xlsxStyleWrap),
		)
	}
}

func buildXLSXCertificatesSheet(wb *xlsxWorkbook, services []*siteService) {
	sh := wb.addSheet("Certificates", true, true)
	xlsxHeaderRow(sh,
		"Service",
		"Hostname",
		"Port",
		"Protocol",
		"Provider",
		"Asset Type",
		"Chain Position",
		"Subject / Key ID",
		"Issuer",
		"CA Issuer",
		"Public Key Algorithm",
		"Key Bits",
		"Key Curve",
		"PQC Public Key",
		"Signature Algorithm",
		"Signature OID",
		"PQC Signature",
		"Not Before",
		"Not After",
		"Remaining Days",
		"Is CA",
		"Self-Signed",
		"Chain Trusted",
		"Hostname Matched",
		"SHA-256 Fingerprint",
		"Serial",
	)
	sh.setWidths(
		36, 30, 8, 10, 22, 20, 12, 42, 42, 22,
		18, 10, 12, 12, 18, 22, 12, 12, 12, 14,
		8, 10, 12, 14, 44, 28,
	)

	for _, s := range services {
		rep := s.rep
		prov := orDash(model.CanonicalCloudProvider(rep.CloudProvider))
		if rep.TLS != nil {
			trusted, matched := "-", "-"
			if rep.TLS.ChainTrust != nil {
				trusted = yesNo(rep.TLS.ChainTrust.Trusted)
				if rep.TLS.ChainTrust.HostnameMatched != nil {
					matched = yesNo(*rep.TLS.ChainTrust.HostnameMatched)
				}
			}
			for _, c := range rep.TLS.CertChain {
				assetType := certAssetRole(c)
				bitsCell := xEmpty(xlsxStyleDefault)
				if c.PublicKeyBits > 0 {
					bitsCell = xInt(c.PublicKeyBits)
				}
				nb, na := "-", "-"
				if !c.NotBefore.IsZero() {
					nb = c.NotBefore.UTC().Format("2006-01-02")
				}
				if !c.NotAfter.IsZero() {
					na = c.NotAfter.UTC().Format("2006-01-02")
				}
				sh.addRow(
					xStr(serviceLabel(s), xlsxStyleDefault),
					xStr(s.name, xlsxStyleDefault),
					xInt(s.port),
					xStr(string(s.proto), xlsxStyleDefault),
					xStr(prov, xlsxStyleDefault),
					xStr(assetType, xlsxStyleDefault),
					xInt(c.Position),
					xStr(orDash(c.Subject), xlsxStyleWrap),
					xStr(orDash(c.Issuer), xlsxStyleWrap),
					xStr(orDash(rep.TLS.CAIssuer), xlsxStyleDefault),
					xStr(orDash(c.PublicKeyAlgorithm), xlsxStyleDefault),
					bitsCell,
					xStr(orDash(c.PublicKeyCurve), xlsxStyleDefault),
					xStr(yesNo(c.IsPQCPublicKey), xlsxBoolPQCStyle(c.IsPQCPublicKey)),
					xStr(orDash(c.SignatureAlgorithm), xlsxStyleDefault),
					xStr(orDash(c.SignatureOID), xlsxStyleDefault),
					xStr(yesNo(c.IsPQCSignature), xlsxBoolPQCStyle(c.IsPQCSignature)),
					xStr(nb, xlsxStyleDefault),
					xStr(na, xlsxStyleDefault),
					xInt(c.RemainingDays),
					xStr(yesNo(c.IsCA), xlsxStyleDefault),
					xStr(yesNo(c.SelfSigned), xlsxStyleDefault),
					xStr(trusted, xlsxStyleDefault),
					xStr(matched, xlsxStyleDefault),
					xStr(orDash(c.SHA256Fingerprint), xlsxStyleDefault),
					xStr(orDash(c.Serial), xlsxStyleDefault),
				)
			}
		}
		if rep.SSH != nil {
			for i, hk := range rep.SSH.HostKeys {
				subj := hk.Algorithm
				sigAlg := hk.Algorithm
				nb, na := "-", "-"
				remCell := xEmpty(xlsxStyleDefault)
				if hk.Certificate != nil {
					if hk.Certificate.KeyID != "" {
						subj = hk.Certificate.KeyID
					}
					if hk.Certificate.SignatureAlgorithm != "" {
						sigAlg = hk.Certificate.SignatureAlgorithm
					}
					if !hk.Certificate.ValidAfter.IsZero() {
						nb = hk.Certificate.ValidAfter.UTC().Format("2006-01-02")
					}
					if hk.Certificate.Forever {
						na = "forever"
					} else if hk.Certificate.ValidBefore != nil {
						na = hk.Certificate.ValidBefore.UTC().Format("2006-01-02")
					}
					if hk.Certificate.RemainingDays != nil {
						remCell = xInt(*hk.Certificate.RemainingDays)
					}
				}
				bitsCell := xEmpty(xlsxStyleDefault)
				if hk.Bits > 0 {
					bitsCell = xInt(hk.Bits)
				}
				sh.addRow(
					xStr(serviceLabel(s), xlsxStyleDefault),
					xStr(s.name, xlsxStyleDefault),
					xInt(s.port),
					xStr(string(s.proto), xlsxStyleDefault),
					xStr(prov, xlsxStyleDefault),
					xStr("SSH Host Key", xlsxStyleDefault),
					xInt(i),
					xStr(orDash(subj), xlsxStyleWrap),
					xStr("-", xlsxStyleDefault),
					xStr("-", xlsxStyleDefault),
					xStr(orDash(hk.KeyType), xlsxStyleDefault),
					bitsCell,
					xStr(orDash(hk.Curve), xlsxStyleDefault),
					xStr(yesNo(hk.IsPQC), xlsxBoolPQCStyle(hk.IsPQC)),
					xStr(orDash(sigAlg), xlsxStyleDefault),
					xStr("-", xlsxStyleDefault),
					xStr(yesNo(hk.IsPQC), xlsxBoolPQCStyle(hk.IsPQC)),
					xStr(nb, xlsxStyleDefault),
					xStr(na, xlsxStyleDefault),
					remCell,
					xStr("No", xlsxStyleDefault),
					xStr("-", xlsxStyleDefault),
					xStr("-", xlsxStyleDefault),
					xStr("-", xlsxStyleDefault),
					xStr(orDash(hk.SHA256Fingerprint), xlsxStyleDefault),
					xStr("-", xlsxStyleDefault),
				)
			}
		}
	}
}

type algAggKey struct {
	category string
	name     string
}

type algAgg struct {
	category  string
	name      string
	pqcLabel  string
	nistLevel int
	services  map[string]bool
	samples   []string
}

func buildXLSXAlgorithmsSheet(wb *xlsxWorkbook, services []*siteService, gradedCount int) {
	sh := wb.addSheet("Algorithms", true, true)
	xlsxHeaderRow(sh,
		"Category",
		"Algorithm / Protocol",
		"Post-Quantum",
		"NIST Level",
		"Services Count",
		"% of Graded Services",
		"Sample Services",
	)
	sh.setWidths(24, 36, 16, 12, 14, 18, 54)

	agg := map[algAggKey]*algAgg{}
	record := func(category, name, pqcLabel string, nistLevel int, svcLabel string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		k := algAggKey{category: category, name: name}
		a, ok := agg[k]
		if !ok {
			a = &algAgg{category: category, name: name, pqcLabel: pqcLabel, nistLevel: nistLevel, services: map[string]bool{}}
			agg[k] = a
		}
		if !a.services[svcLabel] {
			a.services[svcLabel] = true
			if len(a.samples) < 5 {
				a.samples = append(a.samples, svcLabel)
			}
		}
	}

	for _, s := range services {
		lbl := serviceLabel(s)
		rep := s.rep
		if rep.TLS != nil {
			for _, v := range rep.TLS.AcceptedVersions {
				record("TLS/QUIC Protocol", v, "N/A", 0, lbl)
			}
			if rep.TLS.QUICVersion != "" {
				record("TLS/QUIC Protocol", rep.TLS.QUICVersion, "N/A", 0, lbl)
			}
			if rep.TLS.DTLSVersion != "" {
				record("TLS/QUIC Protocol", rep.TLS.DTLSVersion, "N/A", 0, lbl)
			}
			for _, g := range rep.TLS.SupportedGroups {
				pqcLbl := "No (Classical)"
				if g.IsPQC && g.IsHybrid {
					pqcLbl = "Yes (Hybrid)"
				} else if g.IsPQC {
					pqcLbl = "Yes (Pure PQC)"
				}
				record("TLS/QUIC Key Exchange", g.Name, pqcLbl, g.NISTLevel, lbl)
			}
			for _, c := range rep.TLS.AcceptedCiphers {
				record("TLS/QUIC Cipher Suite", c.Name, "Symmetric", 0, lbl)
			}
			if len(rep.TLS.CertChain) > 0 {
				leaf := rep.TLS.CertChain[0]
				pqcPK := "No (Classical)"
				if leaf.IsPQCPublicKey {
					pqcPK = "Yes (PQC)"
				}
				pqcSig := "No (Classical)"
				if leaf.IsPQCSignature {
					pqcSig = "Yes (PQC)"
				}
				record("X.509 Leaf Public Key", formatKeySpec(leaf.PublicKeyAlgorithm, leaf.PublicKeyBits, leaf.PublicKeyCurve), pqcPK, 0, lbl)
				record("X.509 Leaf Signature", leaf.SignatureAlgorithm, pqcSig, 0, lbl)
			}
		}
		if rep.SSH != nil {
			for _, kex := range rep.SSH.KEXAlgorithms {
				pqcLbl, lvl := sshKEXPQCInfo(kex)
				record("SSH Key Exchange", kex, pqcLbl, lvl, lbl)
			}
			for _, c := range unionStringsSlice(rep.SSH.CiphersC2S, rep.SSH.CiphersS2C) {
				record("SSH Cipher", c, "Symmetric", 0, lbl)
			}
			for _, m := range unionStringsSlice(rep.SSH.MACsC2S, rep.SSH.MACsS2C) {
				record("SSH MAC", m, "Symmetric", 0, lbl)
			}
			for _, hk := range rep.SSH.HostKeys {
				pqcLbl := "No (Classical)"
				if hk.IsPQC {
					pqcLbl = "Yes (PQC)"
				}
				record("SSH Host Key", formatKeySpec(hk.KeyType, hk.Bits, hk.Curve), pqcLbl, 0, lbl)
			}
		}
		if rep.IKE != nil {
			for _, v := range rep.IKE.AcceptedVersions {
				record("IKE Protocol", v, "N/A", 0, lbl)
			}
			for _, kex := range rep.IKE.SupportedPQCKeyExchanges {
				record("IKE Key Exchange", kex.Name, "Yes (PQC)", kex.NISTLevel, lbl)
			}
			for _, kex := range rep.IKE.SupportedKeyExchanges {
				pqcLbl := "No (Classical)"
				if kex.IsPQC {
					pqcLbl = "Yes (PQC)"
				}
				record("IKE Key Exchange", kex.Name, pqcLbl, kex.NISTLevel, lbl)
			}
			for _, enc := range rep.IKE.SupportedEncryptions {
				record("IKE Encryption", enc.Name, "Symmetric", 0, lbl)
			}
		}
	}

	rows := make([]*algAgg, 0, len(agg))
	for _, a := range agg {
		rows = append(rows, a)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].category != rows[j].category {
			return rows[i].category < rows[j].category
		}
		if len(rows[i].services) != len(rows[j].services) {
			return len(rows[i].services) > len(rows[j].services)
		}
		return rows[i].name < rows[j].name
	})

	for _, a := range rows {
		cnt := len(a.services)
		pct := 0.0
		if gradedCount > 0 {
			pct = float64(cnt) / float64(gradedCount)
		}
		lvlCell := xEmpty(xlsxStyleDefault)
		if a.nistLevel > 0 {
			lvlCell = xInt(a.nistLevel)
		}
		pqcStyle := xlsxStyleDefault
		if strings.HasPrefix(a.pqcLabel, "Yes") {
			pqcStyle = xlsxStyleLow
		}
		sh.addRow(
			xStr(a.category, xlsxStyleDefault),
			xStr(a.name, xlsxStyleDefault),
			xStr(a.pqcLabel, pqcStyle),
			lvlCell,
			xInt(cnt),
			xNum(pct, xlsxStylePct),
			xStr(strings.Join(a.samples, ", "), xlsxStyleWrap),
		)
	}
}

func buildXLSXRemediationSheet(wb *xlsxWorkbook, groups []remediationGroup, services []*siteService) {
	sh := wb.addSheet("Remediation", true, true)
	xlsxHeaderRow(sh,
		"Priority",
		"Platform",
		"Ownership",
		"Services Count",
		"Summary",
		"Steps",
		"Vendor Contact",
		"CA PQC Notes",
		"Sample Services",
	)
	sh.setWidths(14, 26, 16, 14, 42, 60, 38, 38, 44)

	samples := map[remediationGroupKey][]string{}
	for _, s := range services {
		r := s.rep.Remediation
		if r == nil {
			continue
		}
		k := remediationGroupKey{Platform: r.Platform, Ownership: r.Ownership, Priority: r.Priority}
		if len(samples[k]) < 5 {
			samples[k] = append(samples[k], serviceLabel(s))
		}
	}

	for _, g := range groups {
		k := remediationGroupKey{Platform: g.Platform, Ownership: g.Ownership, Priority: g.Priority}
		numbered := make([]string, len(g.Steps))
		for i, st := range g.Steps {
			numbered[i] = fmt.Sprintf("%d. %s", i+1, st)
		}
		sh.addRow(
			xStr(g.Priority, xlsxPriorityStyle(g.Priority)),
			xStr(g.Platform, xlsxStyleDefault),
			xStr(formatOwnershipLabel(g.Ownership), xlsxStyleDefault),
			xInt(g.Count),
			xStr(orDash(g.Summary), xlsxStyleWrap),
			xStr(orDash(strings.Join(numbered, "\n")), xlsxStyleWrap),
			xStr(orDash(strings.Join(g.VendorContacts, "\n")), xlsxStyleWrap),
			xStr(orDash(strings.Join(g.CANotes, "\n")), xlsxStyleWrap),
			xStr(orDash(strings.Join(samples[k], ", ")), xlsxStyleWrap),
		)
	}
}

func collectServiceIPs(s *siteService) []string {
	seen := map[string]bool{}
	var out []string
	for _, tg := range s.targets {
		ip := tg.ResolvedIP
		if ip == "" {
			ip = tg.Target.Host
		}
		if ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

func serviceCryptoSummary(ep model.EndpointResult) (negProto, accVersions, negKEX, pqcKEX, allKEX, negCipher, accCiphers string) {
	negProto, accVersions, negKEX, pqcKEX, allKEX, negCipher, accCiphers = "-", "-", "-", "-", "-", "-", "-"
	switch {
	case ep.TLS != nil:
		t := ep.TLS
		switch {
		case t.QUICVersion != "" && t.NegotiatedVersion != "":
			negProto = t.QUICVersion + " / " + t.NegotiatedVersion
		case t.DTLSVersion != "":
			negProto = t.DTLSVersion
		case t.NegotiatedVersion != "":
			negProto = t.NegotiatedVersion
		}
		if len(t.AcceptedVersions) > 0 {
			accVersions = strings.Join(t.AcceptedVersions, ", ")
		}
		if t.NegotiatedGroup != "" {
			negKEX = t.NegotiatedGroup
		}
		var pqcList, allList []string
		for _, g := range t.SupportedGroups {
			allList = append(allList, g.Name)
			if g.IsPQC {
				pqcList = append(pqcList, g.Name)
			}
		}
		if len(pqcList) > 0 {
			pqcKEX = strings.Join(pqcList, ", ")
		}
		if len(allList) > 0 {
			allKEX = strings.Join(allList, ", ")
		}
		if t.NegotiatedCipher != "" {
			negCipher = t.NegotiatedCipher
		}
		if len(t.AcceptedCiphers) > 0 {
			seen := map[string]bool{}
			var cs []string
			for _, c := range t.AcceptedCiphers {
				if !seen[c.Name] {
					seen[c.Name] = true
					cs = append(cs, c.Name)
				}
			}
			accCiphers = strings.Join(cs, ", ")
		}
	case ep.SSH != nil:
		s := ep.SSH
		negProto = "SSH-2.0"
		accVersions = "SSH-2.0"
		if len(s.KEXAlgorithms) > 0 {
			negKEX = s.KEXAlgorithms[0]
			allKEX = strings.Join(s.KEXAlgorithms, ", ")
			var pqcList []string
			for _, k := range s.KEXAlgorithms {
				if lbl, _ := sshKEXPQCInfo(k); strings.HasPrefix(lbl, "Yes") {
					pqcList = append(pqcList, k)
				}
			}
			if len(pqcList) > 0 {
				pqcKEX = strings.Join(pqcList, ", ")
			}
		}
		ciphers := unionStringsSlice(s.CiphersC2S, s.CiphersS2C)
		if len(ciphers) > 0 {
			negCipher = ciphers[0]
			accCiphers = strings.Join(ciphers, ", ")
		}
	case ep.IKE != nil:
		ike := ep.IKE
		if len(ike.AcceptedVersions) > 0 {
			negProto = ike.AcceptedVersions[0]
			accVersions = strings.Join(ike.AcceptedVersions, ", ")
		}
		if ike.NegotiatedProposal != nil {
			negKEX = ike.NegotiatedProposal.KeyExchange.Name
			negCipher = ike.NegotiatedProposal.Encryption.Name
		}
		var pqcList, allList []string
		for _, k := range ike.SupportedPQCKeyExchanges {
			pqcList = append(pqcList, k.Name)
			allList = append(allList, k.Name)
		}
		for _, k := range ike.SupportedKeyExchanges {
			allList = append(allList, k.Name)
		}
		if len(pqcList) > 0 {
			pqcKEX = strings.Join(pqcList, ", ")
		}
		if len(allList) > 0 {
			allKEX = strings.Join(allList, ", ")
		}
		if len(ike.SupportedEncryptions) > 0 {
			var es []string
			for _, e := range ike.SupportedEncryptions {
				es = append(es, e.Name)
			}
			accCiphers = strings.Join(es, ", ")
		}
	}
	return
}

func serviceCertSummary(ep model.EndpointResult) (caIssuer, leafKey, leafSig, leafExp string, leafDays, chainLen xlsxCell, trusted string) {
	caIssuer, leafKey, leafSig, leafExp, trusted = "-", "-", "-", "-", "-"
	leafDays = xEmpty(xlsxStyleDefault)
	chainLen = xEmpty(xlsxStyleDefault)
	if ep.TLS != nil {
		if ep.TLS.CAIssuer != "" {
			caIssuer = ep.TLS.CAIssuer
		}
		if len(ep.TLS.CertChain) > 0 {
			leaf := ep.TLS.CertChain[0]
			leafKey = formatKeySpec(leaf.PublicKeyAlgorithm, leaf.PublicKeyBits, leaf.PublicKeyCurve)
			leafSig = orDash(leaf.SignatureAlgorithm)
			if !leaf.NotAfter.IsZero() {
				leafExp = leaf.NotAfter.UTC().Format("2006-01-02")
			}
			leafDays = xInt(leaf.RemainingDays)
			chainLen = xInt(len(ep.TLS.CertChain))
		}
		if ep.TLS.ChainTrust != nil {
			trusted = yesNo(ep.TLS.ChainTrust.Trusted)
		}
	} else if ep.SSH != nil && len(ep.SSH.HostKeys) > 0 {
		hk := ep.SSH.HostKeys[0]
		leafKey = formatKeySpec(hk.KeyType, hk.Bits, hk.Curve)
		leafSig = orDash(hk.Algorithm)
		chainLen = xInt(len(ep.SSH.HostKeys))
	}
	return
}

func formatKeySpec(alg string, bits int, curve string) string {
	alg = strings.TrimSpace(alg)
	if alg == "" {
		return "-"
	}
	if curve != "" {
		return fmt.Sprintf("%s (%s)", alg, curve)
	}
	if bits > 0 {
		return fmt.Sprintf("%s-%d", alg, bits)
	}
	return alg
}

func certAssetRole(c model.CertInfo) string {
	if c.Position == 0 {
		return "X.509 Leaf"
	}
	if c.IsCA && c.SelfSigned {
		return "X.509 Root CA"
	}
	if c.IsCA && strings.Contains(strings.ToLower(c.Subject), "root") {
		return "X.509 Cross-Signed Root"
	}
	if c.IsCA {
		return "X.509 Intermediate CA"
	}
	return "X.509 Chain Cert"
}

func sshKEXPQCInfo(kex string) (string, int) {
	lower := strings.ToLower(kex)
	switch {
	case strings.Contains(lower, "mlkem1024"):
		return "Yes (Hybrid)", 5
	case strings.Contains(lower, "mlkem768"), strings.Contains(lower, "sntrup761"):
		return "Yes (Hybrid)", 3
	case strings.Contains(lower, "mlkem512"):
		return "Yes (Hybrid)", 1
	default:
		return "No (Classical)", 0
	}
}

func unionStringsSlice(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func yesNo(v bool) string {
	if v {
		return "Yes"
	}
	return "No"
}

func xlsxBoolPQCStyle(isPQC bool) int {
	if isPQC {
		return xlsxStyleLow
	}
	return xlsxStyleDefault
}
