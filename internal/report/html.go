package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type htmlTemplateData struct {
	PolicyName   string
	PolicyBase   string
	ToolVersion  string
	ScannedAt    string
	Duration     string
	ReportJSON   template.JS
	OverrideNote string
	FunnelLines  []string
}

var htmlReportTmpl = template.Must(template.New("pqscout-html-report").Parse(htmlReportTemplateSource))

// WriteHTML renders a self-contained single-page HTML5 executive report.
func WriteHTML(w io.Writer, report model.ScanReport) error {
	if report.SchemaVersion == "" {
		report.SchemaVersion = model.SchemaVersion
	}
	report.Summary = summaryOf(report)
	if report.Endpoints == nil {
		report.Endpoints = []model.EndpointResult{}
	}

	rawJSON, err := json.Marshal(slimmed(report))
	if err != nil {
		return fmt.Errorf("marshal report JSON for HTML: %w", err)
	}

	// json.Marshal escapes <, >, and & as \u003c, \u003e, \u0026.
	// Also escape U+2028/U+2029 and </ sequences defensively before embedding in <script>.
	safeJSON := strings.NewReplacer(
		"\u2028", `\u2028`,
		"\u2029", `\u2029`,
		"</", `\u003c/`,
	).Replace(string(rawJSON))

	policyName := strings.TrimSpace(report.Metadata.PolicyName)
	if policyName == "" {
		policyName = "-"
	}
	policyBase := strings.TrimSpace(report.Metadata.PolicyBase)
	if policyBase == "" {
		policyBase = "-"
	}
	toolVersion := strings.TrimSpace(report.Metadata.ToolVersion)
	if toolVersion == "" {
		toolVersion = "-"
	}
	scannedAt := "-"
	if !report.Metadata.ScannedAt.IsZero() {
		scannedAt = report.Metadata.ScannedAt.UTC().Format(time.RFC3339)
	}
	duration := fmt.Sprintf("%d ms", report.Metadata.DurationMS)
	if report.Metadata.DurationMS >= 1000 {
		duration = fmt.Sprintf("%.2f s (%d ms)", float64(report.Metadata.DurationMS)/1000.0, report.Metadata.DurationMS)
	}

	data := htmlTemplateData{
		PolicyName:   policyName,
		PolicyBase:   policyBase,
		ToolVersion:  toolVersion,
		ScannedAt:    scannedAt,
		Duration:     duration,
		ReportJSON:   template.JS(safeJSON),
		OverrideNote: policyOverrideNote(report.Metadata),
		FunnelLines:  funnelLines(report.Metadata, report.Summary),
	}
	return htmlReportTmpl.Execute(w, data)
}

const htmlReportTemplateSource = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PQC Perimeter Assessment Report</title>
<style>
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --surface-subtle: #f1f5f9;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --text: #0f172a;
    --text-muted: #475569;
    --text-soft: #64748b;
    --indigo: #4f46e5;
    --indigo-dark: #3730a3;
    --indigo-soft: #eef2ff;
    --crit: #dc2626;
    --crit-bg: #fef2f2;
    --crit-border: #fecaca;
    --high: #ea580c;
    --high-bg: #fff7ed;
    --high-border: #fed7aa;
    --med: #d97706;
    --med-bg: #fffbeb;
    --med-border: #fde68a;
    --low: #16a34a;
    --low-bg: #f0fdf4;
    --low-border: #bbf7d0;
    --unk: #64748b;
    --unk-bg: #f1f5f9;
    --unk-border: #cbd5e1;
    --shadow: 0 1px 3px rgba(15, 23, 42, 0.08), 0 1px 2px rgba(15, 23, 42, 0.04);
    --radius: 10px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .container {
    max-width: 1440px;
    margin: 0 auto;
    padding: 24px 28px 48px;
  }
  .header-card {
    background: linear-gradient(135deg, #ffffff 0%, #f8fafc 100%);
    border: 1px solid var(--border);
    border-top: 4px solid var(--indigo);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 22px 24px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    margin-bottom: 20px;
  }
  .header-title-group h1 {
    margin: 0 0 8px;
    font-size: 1.55rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--text);
  }
  .meta-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px 14px;
    align-items: center;
    font-size: 0.86rem;
    color: var(--text-muted);
  }
  .policy-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--indigo-soft);
    color: var(--indigo-dark);
    border: 1px solid #c7d2fe;
    border-radius: 999px;
    padding: 3px 11px;
    font-weight: 600;
    font-size: 0.82rem;
  }
  .meta-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 2px 9px;
    font-size: 0.82rem;
  }
  .meta-pill strong { color: var(--text); font-weight: 600; }
  .header-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }
  .btn {
    appearance: none;
    border: 1px solid var(--border-strong);
    background: var(--surface);
    color: var(--text);
    border-radius: 8px;
    padding: 8px 14px;
    font-size: 0.86rem;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.15s, border-color 0.15s, transform 0.05s;
  }
  .btn:hover { background: var(--surface-subtle); border-color: #94a3b8; }
  .btn:active { transform: translateY(1px); }
  .btn-primary {
    background: var(--indigo);
    border-color: var(--indigo);
    color: #ffffff;
  }
  .btn-primary:hover { background: var(--indigo-dark); border-color: var(--indigo-dark); }
  .funnel {
    margin-bottom: 14px;
    padding: 12px 18px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    font-size: 0.86rem;
    color: var(--text-muted);
    line-height: 1.7;
  }
  .policy-override-note {
    margin-bottom: 14px;
    padding: 10px 18px;
    background: var(--med-bg);
    border: 1px solid var(--med-border);
    border-radius: var(--radius);
    color: var(--med);
    font-weight: 600;
    font-size: 0.86rem;
  }
  .view-tabs { display: flex; gap: 6px; margin-bottom: 16px; border-bottom: 1px solid var(--border-strong); }
  .view-tab {
    appearance: none;
    background: transparent;
    border: 1px solid transparent;
    border-bottom: none;
    border-radius: 8px 8px 0 0;
    padding: 9px 18px;
    margin-bottom: -1px;
    font: inherit;
    font-weight: 600;
    color: var(--text-muted);
    cursor: pointer;
  }
  .view-tab:hover { color: var(--text); background: var(--surface-subtle); }
  .view-tab[aria-selected="true"] { background: var(--surface); color: var(--indigo-dark); border-color: var(--border-strong); }
  .diag-block { padding: 16px 20px; border-bottom: 1px solid var(--border); }
  .diag-block h2 { margin: 0 0 6px; font-size: 1rem; }
  .diag-note { margin: 0 0 10px; font-size: 0.82rem; color: var(--text-muted); }
  .diag-table thead th { cursor: default; }
  .diag-table tbody td { padding: 8px 14px; border-bottom: 1px solid var(--border); }
  .diag-trunc { display: inline-block; max-width: 340px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; vertical-align: bottom; }
  .diag-pager { display: flex; gap: 10px; align-items: center; padding: 12px 20px; font-size: 0.84rem; color: var(--text-muted); }
  .diag-sub td { background: var(--surface-subtle); padding: 6px 14px 12px 34px; }
  .diag-sub table { font-size: 0.8rem; }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px;
    margin-bottom: 20px;
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 16px 18px;
  }
  .kpi-label {
    font-size: 0.78rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-soft);
    margin-bottom: 6px;
  }
  .kpi-value {
    font-size: 1.75rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--text);
    line-height: 1.15;
  }
  .kpi-value.accent-indigo { color: var(--indigo-dark); }
  .kpi-value.accent-danger { color: var(--crit); }
  .kpi-value.accent-good { color: var(--low); }
  .kpi-sub {
    margin-top: 6px;
    font-size: 0.8rem;
    color: var(--text-muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .charts-grid {
    display: grid;
    grid-template-columns: repeat(12, 1fr);
    gap: 16px;
    margin-bottom: 20px;
  }
  .chart-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 18px 20px;
    display: flex;
    flex-direction: column;
  }
  .span-5 { grid-column: span 5; }
  .span-7 { grid-column: span 7; }
  .span-4 { grid-column: span 4; }
  @media (max-width: 1080px) {
    .span-5, .span-7, .span-4 { grid-column: span 12; }
  }
  .chart-header {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 10px;
    margin-bottom: 12px;
  }
  .chart-title {
    margin: 0;
    font-size: 1rem;
    font-weight: 700;
    color: var(--text);
  }
  .chart-hint {
    font-size: 0.76rem;
    color: var(--text-soft);
  }
  .donut-wrap {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 18px;
    flex: 1;
  }
  .donut-svg { width: 176px; height: 176px; flex-shrink: 0; }
  .legend-list {
    list-style: none;
    margin: 0;
    padding: 0;
    flex: 1;
    min-width: 170px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .legend-btn {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 4px 8px;
    font-size: 0.84rem;
    color: var(--text);
    cursor: pointer;
    text-align: left;
  }
  .legend-btn:hover { background: var(--surface-subtle); }
  .legend-btn.active {
    background: var(--indigo-soft);
    border-color: #c7d2fe;
    font-weight: 600;
  }
  .legend-left { display: inline-flex; align-items: center; gap: 8px; }
  .swatch {
    width: 11px;
    height: 11px;
    border-radius: 3px;
    display: inline-block;
    flex-shrink: 0;
  }
  .legend-val { font-variant-numeric: tabular-nums; color: var(--text-muted); font-size: 0.82rem; }
  .stacked-legend {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    font-size: 0.8rem;
    color: var(--text-muted);
    margin-bottom: 10px;
  }
  .stacked-legend span { display: inline-flex; align-items: center; gap: 6px; }
  .hbar-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .hbar-btn {
    width: 100%;
    border: 1px solid transparent;
    background: transparent;
    border-radius: 7px;
    padding: 5px 8px;
    cursor: pointer;
    text-align: left;
    display: grid;
    grid-template-columns: minmax(90px, 40%) 1fr auto;
    align-items: center;
    gap: 10px;
    color: var(--text);
    font-size: 0.82rem;
  }
  .hbar-btn:hover { background: var(--surface-subtle); }
  .hbar-btn.active {
    background: var(--indigo-soft);
    border-color: #c7d2fe;
  }
  .hbar-label {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-weight: 500;
  }
  .hbar-svg { width: 100%; height: 14px; display: block; }
  .hbar-count {
    font-variant-numeric: tabular-nums;
    font-weight: 600;
    color: var(--text-muted);
    min-width: 24px;
    text-align: right;
  }
  .empty-state {
    color: var(--text-soft);
    font-size: 0.86rem;
    padding: 18px 0;
    text-align: center;
  }
  .table-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    overflow: hidden;
  }
  .toolbar {
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 12px;
    background: #fcfdff;
  }
  .toolbar-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }
  .search-input {
    flex: 1 1 280px;
    min-width: 220px;
    padding: 8px 12px;
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    font-size: 0.88rem;
    background: var(--surface);
    color: var(--text);
  }
  .search-input:focus, .filter-select:focus {
    outline: 2px solid #c7d2fe;
    border-color: var(--indigo);
  }
  .filter-select {
    padding: 8px 10px;
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    font-size: 0.84rem;
    background: var(--surface);
    color: var(--text);
    max-width: 210px;
  }
  .toolbar-meta {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    font-size: 0.84rem;
    color: var(--text-muted);
  }
  .active-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .filter-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--indigo-soft);
    color: var(--indigo-dark);
    border: 1px solid #c7d2fe;
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 0.78rem;
    font-weight: 600;
  }
  .filter-chip button {
    border: none;
    background: none;
    color: var(--indigo-dark);
    cursor: pointer;
    font-weight: 700;
    padding: 0 2px;
    font-size: 0.85rem;
  }
  .table-scroll {
    width: 100%;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.86rem;
  }
  thead th {
    background: var(--surface-subtle);
    color: var(--text-muted);
    font-weight: 700;
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    text-align: left;
    padding: 11px 14px;
    border-bottom: 1px solid var(--border-strong);
    white-space: nowrap;
    cursor: pointer;
    user-select: none;
  }
  thead th:hover { background: #e2e8f0; color: var(--text); }
  .sort-ind { margin-left: 5px; font-size: 0.72rem; color: var(--text-soft); }
  tbody tr.data-row {
    border-bottom: 1px solid var(--border);
    cursor: pointer;
    transition: background-color 0.1s;
  }
  tbody tr.data-row:hover { background: #f8fafc; }
  tbody tr.data-row.expanded { background: #f5f7ff; }
  tbody td {
    padding: 11px 14px;
    vertical-align: top;
  }
  .mono {
    font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    font-size: 0.82rem;
  }
  .ep-cell { font-weight: 600; color: var(--text); word-break: break-word; }
  .proto-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    font-size: 0.76rem;
    font-weight: 600;
    text-transform: uppercase;
    color: var(--text-muted);
  }
  .risk-badge {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 700;
    white-space: nowrap;
    border: 1px solid transparent;
  }
  .risk-critical { background: var(--crit-bg); color: var(--crit); border-color: var(--crit-border); }
  .risk-high { background: var(--high-bg); color: var(--high); border-color: var(--high-border); }
  .risk-medium { background: var(--med-bg); color: var(--med); border-color: var(--med-border); }
  .risk-low { background: var(--low-bg); color: var(--low); border-color: var(--low-border); }
  .risk-unknown { background: var(--unk-bg); color: var(--unk); border-color: var(--unk-border); }
  .grade-pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 700;
    text-transform: uppercase;
  }
  .grade-pass { background: var(--low-bg); color: var(--low); }
  .grade-warn { background: var(--med-bg); color: var(--med); }
  .grade-fail { background: var(--crit-bg); color: var(--crit); }
  .grade-unknown { background: var(--unk-bg); color: var(--unk); }
  .summary-cell { min-width: 240px; max-width: 440px; color: var(--text-muted); }
  tr.detail-row td {
    background: #f8fafc;
    border-bottom: 1px solid var(--border-strong);
    padding: 16px 20px;
  }
  .detail-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 14px;
  }
  .detail-box {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .detail-box h4 {
    margin: 0 0 8px;
    font-size: 0.82rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--indigo-dark);
  }
  .kv-list {
    margin: 0;
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 4px 12px;
    font-size: 0.81rem;
  }
  .kv-list dt { color: var(--text-soft); font-weight: 600; }
  .kv-list dd { margin: 0; color: var(--text); word-break: break-word; }
  .tag-list {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
    margin-top: 6px;
  }
  .tag {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 5px;
    background: var(--surface-subtle);
    border: 1px solid var(--border);
    font-size: 0.75rem;
  }
  .tag.pqc {
    background: var(--low-bg);
    border-color: var(--low-border);
    color: var(--low);
    font-weight: 600;
  }
  .reason-list {
    margin: 4px 0 8px 18px;
    padding: 0;
    font-size: 0.8rem;
    color: var(--text-muted);
  }
  .remediation-section {
    margin-bottom: 20px;
  }
  .remediation-section-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 8px 16px;
    margin-bottom: 12px;
  }
  .remediation-section-title {
    margin: 0;
    font-size: 1.12rem;
    font-weight: 700;
    color: var(--text);
  }
  .remediation-section-sub {
    font-size: 0.82rem;
    color: var(--text-soft);
  }
  .remediation-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 16px;
  }
  @media (max-width: 520px) {
    .remediation-grid { grid-template-columns: 1fr; }
  }
  .rem-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .rem-card-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 8px 10px;
  }
  .rem-title-group {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .rem-platform {
    font-size: 0.98rem;
    font-weight: 700;
    color: var(--text);
  }
  .ownership-badge {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 700;
    border: 1px solid transparent;
  }
  .ownership-self { background: #f0fdfa; color: #0f766e; border-color: #99f6e4; }
  .ownership-cloud { background: var(--indigo-soft); color: var(--indigo-dark); border-color: #c7d2fe; }
  .ownership-vendor { background: #fffbeb; color: #b45309; border-color: #fcd34d; }
  .btn-filter-rem {
    appearance: none;
    border: 1px solid #c7d2fe;
    background: var(--indigo-soft);
    color: var(--indigo-dark);
    border-radius: 7px;
    padding: 5px 10px;
    font-size: 0.78rem;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  .btn-filter-rem:hover { background: #e0e7ff; }
  .btn-filter-rem.active {
    background: var(--indigo);
    border-color: var(--indigo);
    color: #ffffff;
  }
  .rem-summary {
    margin: 0;
    font-size: 0.85rem;
    color: var(--text-muted);
  }
  .rem-steps {
    margin: 0 0 0 20px;
    padding: 0;
    font-size: 0.83rem;
    color: var(--text);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .vendor-callout {
    background: #fffbeb;
    border: 1px solid #fde68a;
    border-left: 4px solid #d97706;
    border-radius: 7px;
    padding: 9px 12px;
    font-size: 0.82rem;
    color: #78350f;
  }
  .vendor-callout strong {
    display: block;
    margin-bottom: 2px;
    color: #92400e;
    text-transform: uppercase;
    font-size: 0.74rem;
    letter-spacing: 0.03em;
  }
  .ca-note-box {
    background: var(--indigo-soft);
    border: 1px solid #c7d2fe;
    border-left: 4px solid var(--indigo);
    border-radius: 7px;
    padding: 9px 12px;
    font-size: 0.81rem;
    color: #312e81;
  }
  .ca-note-box strong {
    display: block;
    margin-bottom: 2px;
    color: var(--indigo-dark);
    text-transform: uppercase;
    font-size: 0.73rem;
    letter-spacing: 0.03em;
  }
  @media print {
    body { background: #ffffff; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .container { padding: 0; max-width: none; }
    .no-print { display: none !important; }
    .header-card, .kpi-card, .chart-card, .rem-card, .table-card {
      box-shadow: none;
      break-inside: avoid;
    }
    .table-scroll { overflow: visible; }
  }
</style>
</head>
<body>
<div class="container">
  <header class="header-card">
    <div class="header-title-group">
      <h1>PQC Perimeter Assessment Report</h1>
      <div class="meta-row">
        <span class="policy-badge">Policy: {{.PolicyName}} (base: {{.PolicyBase}})</span>
        <span class="meta-pill">Tool: <strong>{{.ToolVersion}}</strong></span>
        <span class="meta-pill">Scanned: <strong>{{.ScannedAt}}</strong></span>
        <span class="meta-pill">Duration: <strong>{{.Duration}}</strong></span>
      </div>
    </div>
    <div class="header-actions no-print">
      <button type="button" class="btn" id="print-report">Print / PDF</button>
      <button type="button" class="btn btn-primary" id="export-all-csv">Export CSV</button>
    </div>
  </header>

  {{if .OverrideNote}}<div class="policy-override-note" role="note">{{.OverrideNote}}</div>
  {{end}}<section class="funnel" id="funnel" aria-label="Discovery funnel">{{range .FunnelLines}}<div>{{.}}</div>{{end}}</section>
  <section class="kpi-grid" id="kpi-grid" aria-label="Key Performance Indicators"></section>

  <nav class="view-tabs no-print" id="view-tabs" role="tablist" aria-label="Report views">
    <button type="button" class="view-tab" role="tab" id="tab-endpoints" aria-selected="true" aria-controls="panel-endpoints">Endpoints</button>
    <button type="button" class="view-tab" role="tab" id="tab-diagnostics" aria-selected="false" aria-controls="panel-diagnostics">Diagnostics</button>
  </nav>

  <div id="panel-endpoints" role="tabpanel" aria-labelledby="tab-endpoints">
  <section class="charts-grid" aria-label="Executive Charts">
    <div class="chart-card span-5">
      <div class="chart-header">
        <h2 class="chart-title">Risk Distribution</h2>
        <span class="chart-hint no-print">Click to filter</span>
      </div>
      <div class="donut-wrap" id="chart-risk"></div>
    </div>

    <div class="chart-card span-7">
      <div class="chart-header">
        <h2 class="chart-title">PQC Compliance Dimensions</h2>
        <span class="chart-hint">Pass / Warn / Fail / Unknown</span>
      </div>
      <div id="chart-dimensions"></div>
    </div>

    <div class="chart-card span-4">
      <div class="chart-header">
        <h2 class="chart-title">Top CA Issuers</h2>
        <span class="chart-hint no-print">Click bar to filter</span>
      </div>
      <div id="chart-ca"></div>
    </div>

    <div class="chart-card span-4">
      <div class="chart-header">
        <h2 class="chart-title">Top Cloud / CDN Providers</h2>
        <span class="chart-hint no-print">Click bar to filter</span>
      </div>
      <div id="chart-providers"></div>
    </div>

    <div class="chart-card span-4">
      <div class="chart-header">
        <h2 class="chart-title">Top Servers</h2>
        <span class="chart-hint no-print">Click bar to filter</span>
      </div>
      <div id="chart-servers"></div>
    </div>
  </section>

  <section class="remediation-section" id="remediation-section" aria-label="Remediation Action Plan">
    <div class="remediation-section-header">
      <div>
        <h2 class="remediation-section-title">Remediation Action Plan</h2>
        <div class="remediation-section-sub">Prioritized guidance grouped by platform, ownership, and priority</div>
      </div>
    </div>
    <div class="remediation-grid" id="remediation-grid"></div>
  </section>

  <section class="table-card" aria-label="Endpoint Assessment Details">
    <div class="toolbar no-print">
      <div class="toolbar-row">
        <input type="search" id="filter-search" class="search-input" placeholder="Search endpoint, SNI, IP, protocol, provider, server, CA issuer, or risk summary..." aria-label="Search endpoints">
        <select id="filter-risk" class="filter-select" aria-label="Filter by risk level">
          <option value="">All Risk Levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="unknown">Unknown</option>
        </select>
        <select id="filter-protocol" class="filter-select" aria-label="Filter by protocol">
          <option value="">All Protocols</option>
        </select>
        <select id="filter-provider" class="filter-select" aria-label="Filter by cloud or CDN provider">
          <option value="">All Providers</option>
        </select>
        <select id="filter-ca" class="filter-select" aria-label="Filter by CA issuer">
          <option value="">All CA Issuers</option>
        </select>
        <button type="button" class="btn" id="reset-filters">Reset Filters</button>
      </div>
      <div class="toolbar-meta">
        <div class="active-chips">
          <span id="filter-count">Showing 0 of 0 endpoints</span>
          <span id="server-chip-wrap"></span>
        </div>
        <button type="button" class="btn" id="export-filtered-csv">Export Filtered CSV</button>
      </div>
    </div>

    <div class="table-scroll">
      <table id="endpoints-table">
        <thead>
          <tr>
            <th data-sort="endpoint">Endpoint<span class="sort-ind"></span></th>
            <th data-sort="protocol">Protocol<span class="sort-ind"></span></th>
            <th data-sort="provider">Provider<span class="sort-ind"></span></th>
            <th data-sort="server">Server<span class="sort-ind"></span></th>
            <th data-sort="ca">CA Issuer<span class="sort-ind"></span></th>
            <th data-sort="risk">Risk<span class="sort-ind"></span></th>
            <th data-sort="summary">Risk Summary<span class="sort-ind"></span></th>
          </tr>
        </thead>
        <tbody id="endpoints-tbody"></tbody>
      </table>
    </div>
  </section>
  </div>

  <div id="panel-diagnostics" role="tabpanel" aria-labelledby="tab-diagnostics" hidden>
    <section class="table-card" id="diagnostics-section" aria-label="Diagnostics">
      <div class="diag-block" id="diag-summary"></div>
      <div class="toolbar no-print">
        <div class="toolbar-row">
          <input type="search" id="diag-filter-text" class="search-input" placeholder="Filter probe targets by name, IP, reason or evidence..." aria-label="Filter diagnostics">
          <select id="diag-filter-class" class="filter-select" aria-label="Filter by probe target class"><option value="">All Classes</option></select>
        </div>
      </div>
      <div class="table-scroll"><table class="diag-table" id="diag-endpoints"></table></div>
      <div class="diag-pager" id="diag-pager"></div>
    </section>
  </div>
</div>

<script id="pqscout-report-data" type="application/json">{{.ReportJSON}}</script>
<script>
(function() {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const rawEl = document.getElementById("pqscout-report-data");
  const report = JSON.parse((rawEl && rawEl.textContent) || "{}");
  // The embedded report stores repeated blocks once in report.tables; an endpoint holds
  // the table index (a number) where the full object belongs. Expand shares the objects.
  function expandEndpoints(rep) {
    const T = rep.tables || {};
    const eps = Array.isArray(rep.endpoints) ? rep.endpoints : [];
    const pick = (obj, key, table) => {
      if (obj && typeof obj[key] === "number") { obj[key] = (T[table] || [])[obj[key]]; }
    };
    for (const ep of eps) {
      pick(ep, "grade", "grades");
      pick(ep, "remediation", "rems");
      if (ep.tls) {
        pick(ep.tls, "cert_chain", "chains");
        pick(ep.tls, "accepted_ciphers", "ciphers");
        pick(ep.tls, "supported_groups", "groups");
      }
    }
    return eps;
  }
  const endpoints = expandEndpoints(report);
  const summary = report.summary || {};

  const RISK_ORDER = ["critical", "high", "medium", "low", "unknown"];
  const RISK_META = {
    critical: { label: "Critical", color: "#dc2626" },
    high:     { label: "High",     color: "#ea580c" },
    medium:   { label: "Medium",   color: "#d97706" },
    low:      { label: "Low",      color: "#16a34a" },
    unknown:  { label: "Unknown",  color: "#64748b" }
  };
  const STATUS_ORDER = ["pass", "warn", "fail", "unknown"];
  const STATUS_COLORS = {
    pass:    "#16a34a",
    warn:    "#d97706",
    fail:    "#dc2626",
    unknown: "#94a3b8"
  };
  const PRIORITY_ORDER = ["P0-Critical", "P1-High", "P2-Medium", "P3-Low", "Info"];
  const PRIORITY_TO_RISK = {
    "P0-Critical": "critical",
    "P1-High":     "high",
    "P2-Medium":   "medium",
    "P3-Low":      "low",
    "Info":        "unknown"
  };
  const OWNERSHIP_META = {
    "self-managed":   { label: "Self-Managed",   cls: "ownership-self" },
    "cloud-managed":  { label: "Cloud-Managed",  cls: "ownership-cloud" },
    "vendor-managed": { label: "Vendor-Managed", cls: "ownership-vendor" }
  };

  function remediationGroupKey(rem) {
    if (!rem) return "";
    return (rem.platform || "") + "\x00" + (rem.ownership || "") + "\x00" + (rem.priority || "");
  }

  function formatOwnershipInfo(ownership) {
    const key = String(ownership || "").toLowerCase();
    return OWNERSHIP_META[key] || { label: ownership || "Unknown", cls: "ownership-self" };
  }

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function formatHostPort(host, port) {
    const clean = String(host || "").replace(/^\[|\]$/g, "");
    if (clean.includes(":")) {
      return "[" + clean + "]:" + port;
    }
    return clean + ":" + port;
  }

  function formatEndpointDisplay(ep) {
    const t = ep.target || {};
    let base = formatHostPort(t.host, t.port);
    if (t.sni && t.sni !== t.host) {
      base += " (" + t.sni + ")";
    }
    return base;
  }

  function getRiskInfo(ep) {
    const grade = ep.grade || {};
    const risk = grade.risk || {};
    let level = (risk.level || "unknown").toLowerCase();
    let score = typeof risk.score === "number" ? risk.score : -1;
    if (grade.overall === "n/a") {
      return { level: "unknown", score: -1, badge: "N/A" };
    }
    if ((ep.error && !ep.endpoint_class) || ep.endpoint_class === "errored" || score < 0 || !RISK_META[level] || level === "unknown") {
      return { level: "unknown", score: -1, badge: "UNKNOWN" };
    }
    return {
      level: level,
      score: score,
      badge: level.toUpperCase() + " (" + score + "/100)"
    };
  }

  function getRiskSummary(ep) {
    const risk = (ep.grade && ep.grade.risk) || {};
    if (risk.summary && String(risk.summary).trim() !== "") {
      return String(risk.summary).trim();
    }
    if (ep.error) {
      return "Scan failed during " + (ep.error.stage || "") + " (" + (ep.error.code || "") + "): " + (ep.error.message || "") + ".";
    }
    return "Risk summary unavailable.";
  }

  const rows = endpoints.map((ep, idx) => {
    const t = ep.target || {};
    const riskInfo = getRiskInfo(ep);
    const caIssuer = (ep.tls && ep.tls.ca_issuer ? String(ep.tls.ca_issuer).trim() : "") || "-";
    const provider = (ep.cloud_provider ? String(ep.cloud_provider).trim() : "") || "-";
    const server = (ep.server ? String(ep.server).trim() : "") || "-";
    const protocol = (t.protocol ? String(t.protocol) : "") || "-";
    const endpoint = formatEndpointDisplay(ep);
    const sni = t.sni ? String(t.sni) : "";
    const resolvedIP = ep.resolved_ip ? String(ep.resolved_ip) : "";
    const riskSummary = getRiskSummary(ep);
    const rem = ep.remediation || null;
    const remKey = remediationGroupKey(rem);
    const remParts = rem ? [
      rem.priority || "", rem.platform || "", rem.ownership || "", rem.summary || "",
      rem.vendor_contact || "", rem.ca_note || "",
      ...(Array.isArray(rem.steps) ? rem.steps : [])
    ] : [];
    const searchBlob = [
      endpoint, sni, resolvedIP, protocol, provider, server, caIssuer, riskSummary, ...remParts
    ].join("\n").toLowerCase();

    return {
      idx,
      raw: ep,
      endpoint,
      sni,
      resolvedIP,
      protocol,
      provider,
      server,
      caIssuer,
      riskLevel: riskInfo.level,
      riskScore: riskInfo.score,
      riskBadge: riskInfo.badge,
      riskSummary,
      remKey,
      searchBlob
    };
  });

  function deriveCounts(summaryMap, extractor) {
    if (summaryMap && typeof summaryMap === "object" && Object.keys(summaryMap).length > 0) {
      return Object.entries(summaryMap)
        .filter(([k, v]) => k && v > 0)
        .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0])));
    }
    const counts = new Map();
    for (const r of rows) {
      const val = extractor(r);
      if (val && val !== "-") {
        counts.set(val, (counts.get(val) || 0) + 1);
      }
    }
    return Array.from(counts.entries()).sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0])));
  }

  const riskCounts = {};
  for (const lvl of RISK_ORDER) {
    riskCounts[lvl] = (summary.risk && typeof summary.risk[lvl] === "number")
      ? summary.risk[lvl]
      : rows.filter(r => r.riskLevel === lvl).length;
  }

  const caCounts = deriveCounts(summary.ca_issuers, r => r.caIssuer);
  const providerCounts = deriveCounts(summary.cloud_providers, r => r.provider);
  const serverCounts = deriveCounts(summary.servers, r => r.server);

  const totalEndpoints = typeof summary.total === "number" && summary.total > 0 ? summary.total : rows.length;
  // "Endpoints" in the user's vocabulary are DNS names; probe targets are the IP-level rows.
  const endpointNames = typeof summary.names === "number" && summary.names > 0 ? summary.names : new Set(rows.map(r => (r.raw.target && (r.raw.target.sni || r.raw.target.host)) || "")).size;
  const serviceCount = typeof summary.services === "number" ? summary.services : 0;
  const erroredCount = typeof summary.errored === "number" ? summary.errored : rows.filter(r => r.raw.endpoint_class === "errored").length;
  const partialCount = typeof summary.partial === "number" ? summary.partial : rows.filter(r => r.raw.endpoint_class === "partial").length;
  const reachableCount = typeof summary.reachable === "number" ? summary.reachable : rows.filter(r => r.raw.reachability === "reachable" || !r.raw.reachability).length;

  const kexPass = (summary.kex_hndl && typeof summary.kex_hndl.pass === "number")
    ? summary.kex_hndl.pass
    : rows.filter(r => r.raw.grade && r.raw.grade.kex_hndl && r.raw.grade.kex_hndl.status === "pass").length;
  const kexPct = totalEndpoints > 0 ? ((kexPass / totalEndpoints) * 100).toFixed(1) : "0.0";
  const critHigh = (riskCounts.critical || 0) + (riskCounts.high || 0);

  // Render KPI Cards
  const kpiGrid = document.getElementById("kpi-grid");
  const kpiDefs = [
    {
      label: "Total Endpoints",
      value: String(endpointNames),
      sub: serviceCount + " services | " + totalEndpoints + " probe targets",
      title: "Probe targets - Reachable: " + reachableCount + " · Partial: " + partialCount + (erroredCount > 0 ? " · Errored: " + erroredCount : ""),
      cls: "accent-indigo"
    },
    {
      label: "PQC-Ready (KEX Pass %)",
      value: kexPct + "%",
      sub: kexPass + " of " + totalEndpoints + " probe targets: KEX / HNDL pass",
      cls: totalEndpoints > 0 && kexPass === totalEndpoints ? "accent-good" : "accent-indigo"
    },
    {
      label: "Critical & High Risk",
      value: String(critHigh),
      sub: "Critical: " + riskCounts.critical + " · High: " + riskCounts.high,
      cls: critHigh > 0 ? "accent-danger" : "accent-good"
    },
    {
      label: "Unique CA Issuers",
      value: String(caCounts.length),
      sub: caCounts.length > 0 ? "Top: " + caCounts[0][0] + " (" + caCounts[0][1] + ")" : "No TLS CA issuers",
      cls: ""
    },
    {
      label: "Unique Cloud / CDN Providers",
      value: String(providerCounts.length),
      sub: providerCounts.length > 0 ? "Top: " + providerCounts[0][0] + " (" + providerCounts[0][1] + ")" : "No providers detected",
      cls: ""
    }
  ];
  for (const k of kpiDefs) {
    const card = el("div", { class: "kpi-card" });
    card.appendChild(el("div", { class: "kpi-label" }, k.label));
    card.appendChild(el("div", { class: "kpi-value" + (k.cls ? " " + k.cls : "") }, k.value));
    card.appendChild(el("div", { class: "kpi-sub", title: k.title || k.sub }, k.sub));
    kpiGrid.appendChild(card);
  }

  const filterState = {
    search: "",
    risk: "",
    protocol: "",
    provider: "",
    ca: "",
    server: "",
    remediationGroup: "",
    remediationLabel: ""
  };
  const sortState = { col: null, dir: "asc" };
  const expandedRows = new Set();

  // Populate filter dropdowns
  function populateSelect(id, values) {
    const sel = document.getElementById(id);
    for (const v of values) {
      sel.appendChild(el("option", { value: v }, v));
    }
  }
  const uniq = (arr) => Array.from(new Set(arr.filter(v => v && v !== "-"))).sort((a, b) => a.localeCompare(b));
  populateSelect("filter-protocol", uniq(rows.map(r => r.protocol)));
  populateSelect("filter-provider", uniq(rows.map(r => r.provider)));
  populateSelect("filter-ca", uniq(rows.map(r => r.caIssuer)));

  // 1. Render Risk Distribution Donut Chart
  function renderRiskDonut() {
    const container = document.getElementById("chart-risk");
    container.textContent = "";

    const total = RISK_ORDER.reduce((acc, lvl) => acc + (riskCounts[lvl] || 0), 0);
    const svg = svgEl("svg", { viewBox: "0 0 200 200", class: "donut-svg", role: "img", "aria-label": "Risk distribution donut chart" });
    const cx = 100, cy = 100, r = 72, strokeWidth = 28;
    const circumference = 2 * Math.PI * r;

    if (total === 0) {
      svg.appendChild(svgEl("circle", {
        cx, cy, r, fill: "none", stroke: "#e2e8f0", "stroke-width": strokeWidth
      }));
    } else {
      let offset = 0;
      for (const lvl of RISK_ORDER) {
        const count = riskCounts[lvl] || 0;
        if (count <= 0) continue;
        const segLen = (count / total) * circumference;
        const seg = svgEl("circle", {
          cx, cy, r,
          fill: "none",
          stroke: RISK_META[lvl].color,
          "stroke-width": strokeWidth,
          "stroke-dasharray": segLen + " " + (circumference - segLen),
          "stroke-dashoffset": -offset,
          transform: "rotate(-90 100 100)",
          style: "cursor:pointer"
        });
        seg.appendChild(svgEl("title", null, RISK_META[lvl].label + ": " + count + " (" + ((count / total) * 100).toFixed(1) + "%)"));
        seg.addEventListener("click", () => toggleRiskFilter(lvl));
        svg.appendChild(seg);
        offset += segLen;
      }
    }

    svg.appendChild(svgEl("text", {
      x: cx, y: cy - 2, "text-anchor": "middle", "font-size": "28", "font-weight": "700", fill: "#0f172a"
    }, String(total)));
    svg.appendChild(svgEl("text", {
      x: cx, y: cy + 18, "text-anchor": "middle", "font-size": "12", "font-weight": "600", fill: "#64748b"
    }, total === 1 ? "Probe target" : "Probe targets"));

    container.appendChild(svg);

    const ul = el("ul", { class: "legend-list" });
    for (const lvl of RISK_ORDER) {
      const count = riskCounts[lvl] || 0;
      const pct = total > 0 ? ((count / total) * 100).toFixed(1) : "0.0";
      const li = el("li");
      const btn = el("button", {
        type: "button",
        class: "legend-btn" + (filterState.risk === lvl ? " active" : ""),
        "data-risk": lvl
      });
      const left = el("span", { class: "legend-left" });
      left.appendChild(el("span", { class: "swatch", style: "background:" + RISK_META[lvl].color }));
      left.appendChild(el("span", null, RISK_META[lvl].label));
      btn.appendChild(left);
      btn.appendChild(el("span", { class: "legend-val" }, count + " (" + pct + "%)"));
      btn.addEventListener("click", () => toggleRiskFilter(lvl));
      li.appendChild(btn);
      ul.appendChild(li);
    }
    container.appendChild(ul);
  }

  function toggleRiskFilter(lvl) {
    filterState.risk = filterState.risk === lvl ? "" : lvl;
    document.getElementById("filter-risk").value = filterState.risk;
    renderRiskDonut();
    applyFiltersAndRender();
  }

  // 2. Render PQC Compliance Dimensions Stacked Horizontal Bar Chart
  function renderDimensionsChart() {
    const container = document.getElementById("chart-dimensions");
    container.textContent = "";

    const legend = el("div", { class: "stacked-legend" });
    for (const st of STATUS_ORDER) {
      const item = el("span");
      item.appendChild(el("span", { class: "swatch", style: "background:" + STATUS_COLORS[st] }));
      item.appendChild(document.createTextNode(st.charAt(0).toUpperCase() + st.slice(1)));
      legend.appendChild(item);
    }
    container.appendChild(legend);

    const dims = [
      { key: "kex_hndl", label: "KEX / HNDL" },
      { key: "auth_lifetime", label: "Auth Lifetime" },
      { key: "classical_hygiene", label: "Classical Hygiene" }
    ];

    const svg = svgEl("svg", { viewBox: "0 0 600 132", style: "width:100%;height:auto;display:block;", role: "img", "aria-label": "PQC compliance dimensions stacked bar chart" });
    const labelW = 140;
    const barW = 310;
    const barH = 22;

    dims.forEach((dim, i) => {
      const y = i * 42 + 8;
      const counts = (summary[dim.key] && typeof summary[dim.key] === "object")
        ? summary[dim.key]
        : rows.reduce((acc, r) => {
            const st = (r.raw.grade && r.raw.grade[dim.key] && r.raw.grade[dim.key].status) || "unknown";
            acc[st] = (acc[st] || 0) + 1;
            return acc;
          }, { pass: 0, warn: 0, fail: 0, unknown: 0 });

      const dimTotal = STATUS_ORDER.reduce((a, s) => a + (counts[s] || 0), 0);

      svg.appendChild(svgEl("text", {
        x: 0, y: y + 15, "font-size": "13", "font-weight": "600", fill: "#1e293b"
      }, dim.label));

      if (dimTotal === 0) {
        svg.appendChild(svgEl("rect", {
          x: labelW, y, width: barW, height: barH, rx: 4, fill: "#e2e8f0"
        }));
      } else {
        let curX = labelW;
        for (const st of STATUS_ORDER) {
          const cnt = counts[st] || 0;
          if (cnt <= 0) continue;
          const w = (cnt / dimTotal) * barW;
          const rect = svgEl("rect", {
            x: curX, y, width: Math.max(w, 1), height: barH, fill: STATUS_COLORS[st]
          });
          rect.appendChild(svgEl("title", null, dim.label + " — " + st + ": " + cnt + " (" + ((cnt / dimTotal) * 100).toFixed(1) + "%)"));
          svg.appendChild(rect);
          curX += w;
        }
      }

      const summaryTxt = (counts.pass || 0) + "P / " + (counts.warn || 0) + "W / " + (counts.fail || 0) + "F / " + (counts.unknown || 0) + "U";
      svg.appendChild(svgEl("text", {
        x: labelW + barW + 12, y: y + 15, "font-size": "12", fill: "#475569"
      }, summaryTxt));
    });

    container.appendChild(svg);
  }

  // 3 & 4. Render Horizontal Clickable Bar Charts (CA Issuers, Cloud/CDN Providers, Servers)
  function renderHorizontalBarChart(containerId, entries, activeValue, barColor, emptyText, onSelect) {
    const container = document.getElementById(containerId);
    container.textContent = "";

    const top = entries.slice(0, 10);
    if (top.length === 0) {
      container.appendChild(el("div", { class: "empty-state" }, emptyText));
      return;
    }

    const maxCount = top[0][1] || 1;
    const list = el("div", { class: "hbar-list" });
    for (const [name, count] of top) {
      const btn = el("button", {
        type: "button",
        class: "hbar-btn" + (activeValue === name ? " active" : ""),
        title: name + ": " + count + " endpoint(s)"
      });
      btn.appendChild(el("span", { class: "hbar-label" }, name));

      const barSvg = svgEl("svg", { viewBox: "0 0 100 12", preserveAspectRatio: "none", class: "hbar-svg", "aria-hidden": "true" });
      barSvg.appendChild(svgEl("rect", { x: 0, y: 1, width: 100, height: 10, rx: 3, fill: "#f1f5f9" }));
      const pct = Math.max(4, (count / maxCount) * 100);
      barSvg.appendChild(svgEl("rect", { x: 0, y: 1, width: pct, height: 10, rx: 3, fill: barColor }));
      btn.appendChild(barSvg);

      btn.appendChild(el("span", { class: "hbar-count" }, String(count)));
      btn.addEventListener("click", () => onSelect(name));
      list.appendChild(btn);
    }
    container.appendChild(list);
  }

  function renderAllBarCharts() {
    renderHorizontalBarChart("chart-ca", caCounts, filterState.ca, "#4f46e5", "No CA issuers recorded.", (val) => {
      filterState.ca = filterState.ca === val ? "" : val;
      document.getElementById("filter-ca").value = filterState.ca;
      renderAllBarCharts();
      applyFiltersAndRender();
    });
    renderHorizontalBarChart("chart-providers", providerCounts, filterState.provider, "#0284c7", "No cloud / CDN providers detected.", (val) => {
      filterState.provider = filterState.provider === val ? "" : val;
      document.getElementById("filter-provider").value = filterState.provider;
      renderAllBarCharts();
      applyFiltersAndRender();
    });
    renderHorizontalBarChart("chart-servers", serverCounts, filterState.server, "#0d9488", "No server banners detected.", (val) => {
      filterState.server = filterState.server === val ? "" : val;
      renderAllBarCharts();
      applyFiltersAndRender();
    });
  }

  function getFilteredAndSortedRows() {
    const q = filterState.search.trim().toLowerCase();
    const filtered = rows.filter(r => {
      if (filterState.risk && r.riskLevel !== filterState.risk) return false;
      if (filterState.protocol && r.protocol !== filterState.protocol) return false;
      if (filterState.provider && r.provider !== filterState.provider) return false;
      if (filterState.ca && r.caIssuer !== filterState.ca) return false;
      if (filterState.server && r.server !== filterState.server) return false;
      if (filterState.remediationGroup && r.remKey !== filterState.remediationGroup) return false;
      if (q && !r.searchBlob.includes(q)) return false;
      return true;
    });

    if (sortState.col) {
      const dir = sortState.dir === "desc" ? -1 : 1;
      filtered.sort((a, b) => {
        if (sortState.col === "risk") {
          const sa = a.riskScore;
          const sb = b.riskScore;
          if (sa !== sb) return (sa - sb) * dir;
          return a.endpoint.localeCompare(b.endpoint);
        }
        const mapCol = {
          endpoint: "endpoint",
          protocol: "protocol",
          provider: "provider",
          server: "server",
          ca: "caIssuer",
          summary: "riskSummary"
        };
        const field = mapCol[sortState.col] || "endpoint";
        const cmp = String(a[field]).localeCompare(String(b[field]));
        return cmp !== 0 ? cmp * dir : a.idx - b.idx;
      });
    }
    return filtered;
  }

  function addKV(dl, key, val) {
    if (val === undefined || val === null || val === "") return;
    dl.appendChild(el("dt", null, key));
    dl.appendChild(el("dd", null, String(val)));
  }

  function buildDetailPanel(r) {
    const ep = r.raw;
    const grid = el("div", { class: "detail-grid" });

    // 1. Network & Target
    const netBox = el("div", { class: "detail-box" });
    netBox.appendChild(el("h4", null, "Target & Network"));
    const netDL = el("dl", { class: "kv-list" });
    const t = ep.target || {};
    addKV(netDL, "Host:Port", formatHostPort(t.host, t.port));
    addKV(netDL, "SNI", t.sni || "-");
    addKV(netDL, "Resolved IP", ep.resolved_ip || "-");
    addKV(netDL, "Source", t.source || "-");
    addKV(netDL, "Duration", (ep.duration_ms || 0) + " ms");
    addKV(netDL, "Probes Sent", String(ep.probes_sent || 0));
    if (ep.probes_truncated) {
      addKV(netDL, "Partial (cut by " + (ep.truncated_reason || "unknown") + ")", ep.truncated_stage || "-");
    }
    if (ep.error) {
      addKV(netDL, "Error", (ep.error.code || "") + " @ " + (ep.error.stage || "") + ": " + (ep.error.message || ""));
    }
    netBox.appendChild(netDL);
    if (Array.isArray(ep.warnings) && ep.warnings.length > 0) {
      const warnWrap = el("div", { class: "tag-list" });
      for (const w of ep.warnings) {
        warnWrap.appendChild(el("span", { class: "tag" }, "Warning: " + w));
      }
      netBox.appendChild(warnWrap);
    }
    grid.appendChild(netBox);

    // 2. Negotiated Protocol & PQC Groups/KEX
    const protoBox = el("div", { class: "detail-box" });
    protoBox.appendChild(el("h4", null, "Negotiated Protocol & PQC KEX"));
    const protoDL = el("dl", { class: "kv-list" });

    if (ep.tls) {
      const tls = ep.tls;
      addKV(protoDL, "Version", tls.negotiated_version || "-");
      addKV(protoDL, "Cipher", tls.negotiated_cipher || "-");
      addKV(protoDL, "Negotiated Group", tls.negotiated_group || "-");
      addKV(protoDL, "PQC KEX Preferred", tls.pqc_kex_preferred === true ? "Yes" : (tls.pqc_kex_preferred === false ? "No" : "N/A"));
      if (tls.alpn) addKV(protoDL, "ALPN", tls.alpn);
      if (tls.quic_version) addKV(protoDL, "QUIC", tls.quic_version);
      if (tls.dtls_version) addKV(protoDL, "DTLS", tls.dtls_version);
      if (tls.vpn_transport) addKV(protoDL, "VPN Transport", tls.vpn_transport);
      if (tls.starttls_used) addKV(protoDL, "STARTTLS", tls.starttls_supported ? "Supported" : "Unsupported");
      if (Array.isArray(tls.accepted_versions) && tls.accepted_versions.length > 0) {
        addKV(protoDL, "Accepted Versions", tls.accepted_versions.join(", "));
      }
      if (Array.isArray(tls.accepted_ciphers)) {
        addKV(protoDL, "Accepted Ciphers", String(tls.accepted_ciphers.length) + " suite(s)");
      }
      protoBox.appendChild(protoDL);

      if (Array.isArray(tls.supported_groups) && tls.supported_groups.length > 0) {
        const gWrap = el("div", { class: "tag-list" });
        for (const g of tls.supported_groups) {
          const suffix = g.is_pqc ? (g.is_hybrid ? " [PQC Hybrid L" + (g.nist_level || "?") + "]" : " [PQC]") : "";
          gWrap.appendChild(el("span", { class: "tag" + (g.is_pqc ? " pqc" : "") }, g.name + suffix));
        }
        protoBox.appendChild(gWrap);
      }
    } else if (ep.ssh) {
      const ssh = ep.ssh;
      addKV(protoDL, "Banner", ssh.banner || "-");
      if (Array.isArray(ssh.kex_algorithms)) addKV(protoDL, "KEX Algorithms", ssh.kex_algorithms.join(", "));
      if (Array.isArray(ssh.host_key_algorithms)) addKV(protoDL, "Host Key Algs", ssh.host_key_algorithms.join(", "));
      if (Array.isArray(ssh.ciphers_c2s)) addKV(protoDL, "Ciphers C2S", ssh.ciphers_c2s.join(", "));
      if (Array.isArray(ssh.macs_c2s)) addKV(protoDL, "MACs C2S", ssh.macs_c2s.join(", "));
      protoBox.appendChild(protoDL);
    } else if (ep.ike) {
      const ike = ep.ike;
      if (Array.isArray(ike.accepted_versions)) addKV(protoDL, "Versions", ike.accepted_versions.join(", "));
      addKV(protoDL, "NAT-T", ike.nat_traversal ? "Yes" : "No");
      addKV(protoDL, "Intermediate Exch", ike.intermediate_exchange_supported ? "Yes" : "No");
      addKV(protoDL, "Use PPK", ike.use_ppk_supported ? "Yes" : "No");
      if (ike.negotiated_proposal) {
        const np = ike.negotiated_proposal;
        addKV(protoDL, "Negotiated Enc", np.encryption ? np.encryption.name : "-");
        addKV(protoDL, "Negotiated KE", np.key_exchange ? np.key_exchange.name : "-");
        if (Array.isArray(np.additional_ke) && np.additional_ke.length > 0) {
          addKV(protoDL, "Additional KE", np.additional_ke.map(x => x.name).join(", "));
        }
      }
      protoBox.appendChild(protoDL);
      if (Array.isArray(ike.supported_pqc_key_exchanges) && ike.supported_pqc_key_exchanges.length > 0) {
        const kWrap = el("div", { class: "tag-list" });
        for (const k of ike.supported_pqc_key_exchanges) {
          kWrap.appendChild(el("span", { class: "tag pqc" }, k.name));
        }
        protoBox.appendChild(kWrap);
      }
    } else {
      addKV(protoDL, "Details", "No protocol handshake observations captured.");
      protoBox.appendChild(protoDL);
    }
    grid.appendChild(protoBox);

    // 3. Certificate Leaf & Chain Trust (or SSH Host Keys)
    const certBox = el("div", { class: "detail-box" });
    if (ep.tls && (Array.isArray(ep.tls.cert_chain) && ep.tls.cert_chain.length > 0 || ep.tls.chain_trust)) {
      certBox.appendChild(el("h4", null, "Leaf Certificate & Trust"));
      const certDL = el("dl", { class: "kv-list" });
      if (Array.isArray(ep.tls.cert_chain) && ep.tls.cert_chain.length > 0) {
        const leaf = ep.tls.cert_chain[0];
        addKV(certDL, "Subject", leaf.subject || "-");
        addKV(certDL, "Issuer", leaf.issuer || "-");
        addKV(certDL, "Expiry", (leaf.not_after || "-") + (typeof leaf.remaining_days === "number" ? " (" + leaf.remaining_days + "d)" : ""));
        addKV(certDL, "Signature Alg", leaf.signature_algorithm || "-");
        const pk = (leaf.public_key_algorithm || "-") + (leaf.public_key_bits ? " " + leaf.public_key_bits + "-bit" : "") + (leaf.public_key_curve ? " " + leaf.public_key_curve : "");
        addKV(certDL, "Public Key", pk);
        addKV(certDL, "PQC Auth", (leaf.is_pqc_signature || leaf.is_pqc_public_key) ? "Yes" : "No (Classical)");
        if (leaf.sha256_fingerprint) addKV(certDL, "SHA-256", leaf.sha256_fingerprint);
      }
      if (ep.tls.chain_trust) {
        const ct = ep.tls.chain_trust;
        addKV(certDL, "Chain Trusted", ct.trusted ? "Yes" : "No");
        if (ct.hostname_matched !== undefined && ct.hostname_matched !== null) {
          addKV(certDL, "Hostname Match", ct.hostname_matched ? "Yes" : "No");
        }
        if (ct.verification_error) addKV(certDL, "Verify Error", ct.verification_error);
      }
      certBox.appendChild(certDL);
      grid.appendChild(certBox);
    } else if (ep.ssh && Array.isArray(ep.ssh.host_keys) && ep.ssh.host_keys.length > 0) {
      certBox.appendChild(el("h4", null, "SSH Host Keys"));
      const hkDL = el("dl", { class: "kv-list" });
      for (const hk of ep.ssh.host_keys) {
        const desc = hk.key_type + (hk.bits ? " " + hk.bits + "-bit" : "") + (hk.curve ? " " + hk.curve : "") + (hk.is_pqc ? " [PQC]" : "") + " (" + hk.sha256_fingerprint + ")";
        addKV(hkDL, hk.algorithm, desc);
      }
      certBox.appendChild(hkDL);
      grid.appendChild(certBox);
    }

    // 4. Policy Grade Reasons
    const gradeBox = el("div", { class: "detail-box" });
    gradeBox.appendChild(el("h4", null, "Policy Grade Breakdown"));
    const grade = ep.grade || {};
    const dims = [
      ["Overall", { status: grade.overall || "unknown", reasons: [] }],
      ["KEX / HNDL", grade.kex_hndl || { status: "unknown" }],
      ["Auth Lifetime", grade.auth_lifetime || { status: "unknown" }],
      ["Classical Hygiene", grade.classical_hygiene || { status: "unknown" }]
    ];
    for (const [label, dim] of dims) {
      const row = el("div", { style: "display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;font-size:0.82rem;" });
      row.appendChild(el("strong", null, label));
      const st = (dim.status || "unknown").toLowerCase();
      row.appendChild(el("span", { class: "grade-pill grade-" + (STATUS_COLORS[st] ? st : "unknown") }, st));
      gradeBox.appendChild(row);
      if (Array.isArray(dim.reasons) && dim.reasons.length > 0) {
        const ul = el("ul", { class: "reason-list" });
        for (const reason of dim.reasons) {
          ul.appendChild(el("li", null, reason));
        }
        gradeBox.appendChild(ul);
      }
    }
    grid.appendChild(gradeBox);

    // 5. Endpoint-specific Remediation Plan
    if (ep.remediation) {
      const rem = ep.remediation;
      const remBox = el("div", { class: "detail-box", style: "grid-column: 1 / -1;" });
      remBox.appendChild(el("h4", null, "Remediation Plan"));

      const head = el("div", { class: "rem-title-group", style: "margin-bottom:8px;" });
      const rLvl = PRIORITY_TO_RISK[rem.priority] || "unknown";
      head.appendChild(el("span", { class: "risk-badge risk-" + rLvl }, rem.priority || "Info"));
      head.appendChild(el("strong", null, rem.platform || "-"));
      const ownInfo = formatOwnershipInfo(rem.ownership);
      head.appendChild(el("span", { class: "ownership-badge " + ownInfo.cls }, ownInfo.label));
      remBox.appendChild(head);

      if (rem.summary) {
        remBox.appendChild(el("p", { class: "rem-summary", style: "margin-bottom:8px;" }, rem.summary));
      }
      if (Array.isArray(rem.steps) && rem.steps.length > 0) {
        const ol = el("ol", { class: "rem-steps", style: "margin-bottom:8px;" });
        for (const step of rem.steps) {
          ol.appendChild(el("li", null, step));
        }
        remBox.appendChild(ol);
      }
      if (rem.vendor_contact) {
        const vc = el("div", { class: "vendor-callout", style: "margin-bottom:8px;" });
        vc.appendChild(el("strong", null, "Contact Vendor"));
        vc.appendChild(document.createTextNode(rem.vendor_contact));
        remBox.appendChild(vc);
      }
      if (rem.ca_note) {
        const ca = el("div", { class: "ca-note-box" });
        ca.appendChild(el("strong", null, "CA PQC Readiness Note"));
        ca.appendChild(document.createTextNode(rem.ca_note));
        remBox.appendChild(ca);
      }
      grid.appendChild(remBox);
    }

    return grid;
  }

  function renderRemediationSection() {
    const section = document.getElementById("remediation-section");
    const grid = document.getElementById("remediation-grid");
    if (!section || !grid) return;
    grid.textContent = "";

    const byKey = new Map();
    for (const r of rows) {
      const rem = r.raw.remediation;
      if (!rem) continue;
      const key = r.remKey;
      let grp = byKey.get(key);
      if (!grp) {
        grp = {
          key,
          platform: rem.platform || "Unknown",
          ownership: rem.ownership || "self-managed",
          priority: rem.priority || "Info",
          summary: rem.summary || "",
          count: 0,
          steps: [],
          stepSet: new Set(),
          vendorContacts: [],
          vcSet: new Set(),
          caNotes: [],
          caSet: new Set()
        };
        byKey.set(key, grp);
      }
      grp.count += 1;
      if (!grp.summary && rem.summary) grp.summary = rem.summary;
      if (Array.isArray(rem.steps)) {
        for (const s of rem.steps) {
          if (s && !grp.stepSet.has(s)) {
            grp.stepSet.add(s);
            grp.steps.push(s);
          }
        }
      }
      if (rem.vendor_contact && !grp.vcSet.has(rem.vendor_contact)) {
        grp.vcSet.add(rem.vendor_contact);
        grp.vendorContacts.push(rem.vendor_contact);
      }
      if (rem.ca_note && !grp.caSet.has(rem.ca_note)) {
        grp.caSet.add(rem.ca_note);
        grp.caNotes.push(rem.ca_note);
      }
    }

    const groups = Array.from(byKey.values());
    if (groups.length === 0) {
      section.style.display = "none";
      return;
    }
    section.style.display = "";

    groups.sort((a, b) => {
      const pa = PRIORITY_ORDER.indexOf(a.priority);
      const pb = PRIORITY_ORDER.indexOf(b.priority);
      const ra = pa >= 0 ? pa : 99;
      const rb = pb >= 0 ? pb : 99;
      if (ra !== rb) return ra - rb;
      if (a.count !== b.count) return b.count - a.count;
      return a.platform.localeCompare(b.platform);
    });

    for (const g of groups) {
      const card = el("article", { class: "rem-card" });

      const head = el("div", { class: "rem-card-head" });
      const titleGroup = el("div", { class: "rem-title-group" });
      const rLvl = PRIORITY_TO_RISK[g.priority] || "unknown";
      titleGroup.appendChild(el("span", { class: "risk-badge risk-" + rLvl }, g.priority));
      titleGroup.appendChild(el("span", { class: "rem-platform" }, g.platform));
      const ownInfo = formatOwnershipInfo(g.ownership);
      titleGroup.appendChild(el("span", { class: "ownership-badge " + ownInfo.cls }, ownInfo.label));
      head.appendChild(titleGroup);

      const isActive = filterState.remediationGroup === g.key;
      const filterLabel = "Filter " + g.count + " affected endpoint" + (g.count === 1 ? "" : "s");
      const filterBtn = el("button", {
        type: "button",
        class: "btn-filter-rem no-print" + (isActive ? " active" : "")
      }, filterLabel);
      filterBtn.addEventListener("click", () => {
        if (filterState.remediationGroup === g.key) {
          filterState.remediationGroup = "";
          filterState.remediationLabel = "";
        } else {
          filterState.remediationGroup = g.key;
          filterState.remediationLabel = g.platform + " (" + g.priority + ")";
          const tbl = document.getElementById("endpoints-table");
          if (tbl && typeof tbl.scrollIntoView === "function") {
            tbl.scrollIntoView({ behavior: "smooth", block: "start" });
          }
        }
        renderRemediationSection();
        applyFiltersAndRender();
      });
      head.appendChild(filterBtn);
      card.appendChild(head);

      if (g.summary) {
        card.appendChild(el("p", { class: "rem-summary" }, g.summary));
      }
      if (g.steps.length > 0) {
        const ol = el("ol", { class: "rem-steps" });
        for (const s of g.steps) {
          ol.appendChild(el("li", null, s));
        }
        card.appendChild(ol);
      }
      for (const vcText of g.vendorContacts) {
        const vc = el("div", { class: "vendor-callout" });
        vc.appendChild(el("strong", null, "Contact Vendor"));
        vc.appendChild(document.createTextNode(vcText));
        card.appendChild(vc);
      }
      if (g.caNotes.length > 0) {
        const ca = el("div", { class: "ca-note-box" });
        ca.appendChild(el("strong", null, "CA PQC Readiness"));
        for (let i = 0; i < g.caNotes.length; i++) {
          if (i > 0) ca.appendChild(el("div", { style: "margin-top:4px;" }, g.caNotes[i]));
          else ca.appendChild(document.createTextNode(g.caNotes[i]));
        }
        card.appendChild(ca);
      }

      grid.appendChild(card);
    }
  }

  function renderTable() {
    const filtered = getFilteredAndSortedRows();
    const tbody = document.getElementById("endpoints-tbody");
    tbody.textContent = "";

    document.getElementById("filter-count").textContent = "Showing " + filtered.length + " of " + rows.length + " endpoints";

    const chipWrap = document.getElementById("server-chip-wrap");
    chipWrap.textContent = "";
    if (filterState.server) {
      const chip = el("span", { class: "filter-chip" });
      chip.appendChild(document.createTextNode("Server: " + filterState.server));
      const clearBtn = el("button", { type: "button", "aria-label": "Clear server filter" }, "×");
      clearBtn.addEventListener("click", () => {
        filterState.server = "";
        renderAllBarCharts();
        applyFiltersAndRender();
      });
      chip.appendChild(clearBtn);
      chipWrap.appendChild(chip);
    }
    if (filterState.remediationGroup) {
      const chip = el("span", { class: "filter-chip" });
      chip.appendChild(document.createTextNode("Plan: " + filterState.remediationLabel));
      const clearBtn = el("button", { type: "button", "aria-label": "Clear remediation plan filter" }, "×");
      clearBtn.addEventListener("click", () => {
        filterState.remediationGroup = "";
        filterState.remediationLabel = "";
        renderRemediationSection();
        applyFiltersAndRender();
      });
      chip.appendChild(clearBtn);
      chipWrap.appendChild(chip);
    }

    // Update sort indicators
    for (const th of document.querySelectorAll("#endpoints-table thead th[data-sort]")) {
      const ind = th.querySelector(".sort-ind");
      if (sortState.col === th.getAttribute("data-sort")) {
        ind.textContent = sortState.dir === "asc" ? "▲" : "▼";
      } else {
        ind.textContent = "⇅";
      }
    }

    if (filtered.length === 0) {
      const emptyTr = el("tr");
      const emptyTd = el("td", { colspan: "7", class: "empty-state" }, "No endpoints match the current filters.");
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
      return;
    }

    for (const r of filtered) {
      const isExpanded = expandedRows.has(r.idx);
      const tr = el("tr", {
        class: "data-row" + (isExpanded ? " expanded" : ""),
        tabindex: "0",
        "aria-expanded": isExpanded ? "true" : "false"
      });
      tr.appendChild(el("td", { class: "ep-cell mono" }, r.endpoint));
      const protoTd = el("td");
      protoTd.appendChild(el("span", { class: "proto-badge" }, r.protocol));
      tr.appendChild(protoTd);
      tr.appendChild(el("td", null, r.provider));
      tr.appendChild(el("td", { class: "mono" }, r.server));
      tr.appendChild(el("td", null, r.caIssuer));
      const riskTd = el("td");
      riskTd.appendChild(el("span", { class: "risk-badge risk-" + r.riskLevel }, r.riskBadge));
      tr.appendChild(riskTd);
      tr.appendChild(el("td", { class: "summary-cell" }, r.riskSummary));

      const toggleRow = () => {
        if (expandedRows.has(r.idx)) {
          expandedRows.delete(r.idx);
        } else {
          expandedRows.add(r.idx);
        }
        renderTable();
      };
      tr.addEventListener("click", toggleRow);
      tr.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggleRow();
        }
      });

      tbody.appendChild(tr);

      if (isExpanded) {
        const dtr = el("tr", { class: "detail-row" });
        const dtd = el("td", { colspan: "7" });
        dtd.appendChild(buildDetailPanel(r));
        dtr.appendChild(dtd);
        tbody.appendChild(dtr);
      }
    }
  }

  function applyFiltersAndRender() {
    renderTable();
  }

  function csvEscape(val) {
    const s = val === undefined || val === null ? "" : String(val);
    if (/[",\r\n]/.test(s)) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function exportCSV(targetRows, filename) {
    const header = [
      "Endpoint", "SNI", "Resolved IP", "Protocol", "Provider", "Server",
      "CA Issuer", "Risk Level", "Risk Score", "Overall Grade",
      "KEX HNDL", "Auth Lifetime", "Classical Hygiene", "Risk Summary"
    ];
    const lines = [header.map(csvEscape).join(",")];
    for (const r of targetRows) {
      const g = (r.raw && r.raw.grade) || {};
      const rowVals = [
        r.endpoint,
        r.sni,
        r.resolvedIP,
        r.protocol,
        r.provider,
        r.server,
        r.caIssuer,
        r.riskLevel,
        r.riskScore,
        g.overall || "unknown",
        (g.kex_hndl && g.kex_hndl.status) || "unknown",
        (g.auth_lifetime && g.auth_lifetime.status) || "unknown",
        (g.classical_hygiene && g.classical_hygiene.status) || "unknown",
        r.riskSummary
      ];
      lines.push(rowVals.map(csvEscape).join(","));
    }
    const blob = new Blob([lines.join("\r\n") + "\r\n"], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // Event listeners
  document.getElementById("print-report").addEventListener("click", () => window.print());
  document.getElementById("export-all-csv").addEventListener("click", () => exportCSV(rows, "pqscout-report.csv"));
  document.getElementById("export-filtered-csv").addEventListener("click", () => exportCSV(getFilteredAndSortedRows(), "pqscout-report-filtered.csv"));

  document.getElementById("filter-search").addEventListener("input", (e) => {
    filterState.search = e.target.value;
    applyFiltersAndRender();
  });
  document.getElementById("filter-risk").addEventListener("change", (e) => {
    filterState.risk = e.target.value;
    renderRiskDonut();
    applyFiltersAndRender();
  });
  document.getElementById("filter-protocol").addEventListener("change", (e) => {
    filterState.protocol = e.target.value;
    applyFiltersAndRender();
  });
  document.getElementById("filter-provider").addEventListener("change", (e) => {
    filterState.provider = e.target.value;
    renderAllBarCharts();
    applyFiltersAndRender();
  });
  document.getElementById("filter-ca").addEventListener("change", (e) => {
    filterState.ca = e.target.value;
    renderAllBarCharts();
    applyFiltersAndRender();
  });
  document.getElementById("reset-filters").addEventListener("click", () => {
    filterState.search = "";
    filterState.risk = "";
    filterState.protocol = "";
    filterState.provider = "";
    filterState.ca = "";
    filterState.server = "";
    filterState.remediationGroup = "";
    filterState.remediationLabel = "";
    document.getElementById("filter-search").value = "";
    document.getElementById("filter-risk").value = "";
    document.getElementById("filter-protocol").value = "";
    document.getElementById("filter-provider").value = "";
    document.getElementById("filter-ca").value = "";
    renderRiskDonut();
    renderAllBarCharts();
    renderRemediationSection();
    applyFiltersAndRender();
  });

  for (const th of document.querySelectorAll("#endpoints-table thead th[data-sort]")) {
    th.addEventListener("click", () => {
      const col = th.getAttribute("data-sort");
      if (sortState.col === col) {
        sortState.dir = sortState.dir === "asc" ? "desc" : "asc";
      } else {
        sortState.col = col;
        sortState.dir = col === "risk" ? "desc" : "asc";
      }
      renderTable();
    });
  }

  // Diagnostics tab. Built lazily on first open from the embedded report; no probe
  // data is rendered server-side. Graded endpoints are not listed: their rejected
  // groups are findings shown in the endpoint detail panel.
  const DIAG_PAGE = 200;
  const EDGE_NOTE = "result describes the edge, not the origin";
  const diagState = { built: false, items: [], page: 0, text: "", cls: "" };

  function epClass(ep) { return ep.endpoint_class || "graded"; }

  function epLabel(ep) {
    const t = ep.target || {};
    const host = String(t.host || "").replace(/^\[|\]$/g, "");
    let s = (host.indexOf(":") >= 0 ? "[" + host + "]" : host) + ":" + (t.port || 0) + "/" + (t.protocol || "");
    if (t.sni && t.sni !== t.host) { s += " (" + t.sni + ")"; }
    if (ep.resolved_ip && ep.resolved_ip !== t.host) { s += " [" + ep.resolved_ip + "]"; }
    return s;
  }

  function withRetries(p) {
    const r = "retries=" + (p.retries || 0);
    const ev = p.evidence || "";
    if (!p.retries || ev.indexOf(r) >= 0) { return ev; }
    return ev ? r + "; " + ev : r;
  }

  function diagEntries(ep) {
    const out = [];
    for (const p of ep.probes || []) {
      if (p.status !== "ok") {
        out.push({ stage: p.stage || "", group: p.group || "", status: p.status || "", reason: p.reason || "", evidence: withRetries(p) });
      }
    }
    if (!out.length && ep.diagnostic) {
      const d = ep.diagnostic;
      out.push({ stage: (ep.error && ep.error.stage) || "", group: "", status: d.status || "", reason: d.reason || "", evidence: d.evidence || "" });
    }
    return out;
  }

  function truncCell(text, max) {
    const full = String(text || "");
    const span = el("span", { class: "diag-trunc", title: full || null }, full.length > max ? full.slice(0, max - 1) + "…" : full);
    return span;
  }

  function diagRow(tbody, cells) {
    const tr = el("tr");
    for (const c of cells) {
      const td = el("td");
      if (c instanceof Node) { td.appendChild(c); } else { td.textContent = String(c); }
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
    return tr;
  }

  function diagHead(table, names) {
    const tr = el("tr");
    for (const n of names) { tr.appendChild(el("th", null, n)); }
    table.appendChild(el("thead")).appendChild(tr);
  }

  function renderDiagSummary() {
    const box = document.getElementById("diag-summary");
    const classCounts = new Map();
    for (const ep of endpoints) { classCounts.set(epClass(ep), (classCounts.get(epClass(ep)) || 0) + 1); }
    const counts = Array.from(classCounts, ([k, v]) => k + "=" + v).join("  ");
    box.appendChild(el("h2", null, "Why probe targets are not graded"));
    box.appendChild(el("p", { class: "diag-note" }, "Probe targets by class: " + counts + " (total " + endpoints.length + ")"));
    if (endpoints.some(ep => ep.cloud_provider)) {
      box.appendChild(el("p", { class: "diag-note" }, "CDN / cloud-fronted endpoints: " + EDGE_NOTE + "."));
    }
    const groups = new Map();
    for (const it of diagState.items) {
      for (const e of it.entries) {
        const key = [it.cls, e.status, e.reason].join("\u0000");
        groups.set(key, (groups.get(key) || 0) + 1);
      }
    }
    const sorted = Array.from(groups).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const wrap = el("div", { class: "table-scroll" });
    const table = el("table", { class: "diag-table", id: "diag-summary-table" });
    diagHead(table, ["Class", "Status", "Reason", "Count"]);
    const tbody = el("tbody");
    for (const [key, n] of sorted) {
      const [cls, status, reason] = key.split("\u0000");
      diagRow(tbody, [cls, status, reason || "-", String(n)]);
    }
    if (!sorted.length) { diagRow(tbody, ["-", "-", "No non-graded endpoints", "0"]); }
    table.appendChild(tbody);
    wrap.appendChild(table);
    box.appendChild(wrap);
  }

  function diagFiltered() {
    const q = diagState.text.trim().toLowerCase();
    return diagState.items.filter(it => (!diagState.cls || it.cls === diagState.cls) && (!q || it.hay.indexOf(q) >= 0));
  }

  function renderDiagList() {
    const list = diagFiltered();
    const pages = Math.max(1, Math.ceil(list.length / DIAG_PAGE));
    diagState.page = Math.min(Math.max(0, diagState.page), pages - 1);
    const table = document.getElementById("diag-endpoints");
    table.textContent = "";
    diagHead(table, ["", "Endpoint", "Class", "Status", "Reason", "Evidence", "Note"]);
    const tbody = el("tbody");
    for (const it of list.slice(diagState.page * DIAG_PAGE, (diagState.page + 1) * DIAG_PAGE)) {
      const d = it.entries[0] || {};
      const btn = el("button", { type: "button", class: "btn", "aria-expanded": "false", title: "Show probes" }, "▸ " + it.entries.length);
      const row = diagRow(tbody, [btn, truncCell(it.label, 60), it.cls, d.status || "-", d.reason || "-", truncCell(d.evidence, 60), it.ep.cloud_provider ? EDGE_NOTE + " (" + it.ep.cloud_provider + ")" : ""]);
      row.firstChild.nextSibling.classList.add("ep-cell");
      let sub = null;
      btn.addEventListener("click", () => {
        if (sub) { sub.remove(); sub = null; btn.setAttribute("aria-expanded", "false"); btn.textContent = "▸ " + it.entries.length; return; }
        const inner = el("table");
        diagHead(inner, ["Stage", "Group", "Status", "Reason", "Evidence"]);
        const ib = el("tbody");
        for (const e of it.entries) { diagRow(ib, [e.stage, e.group, e.status, e.reason, truncCell(e.evidence, 120)]); }
        inner.appendChild(ib);
        sub = el("tr", { class: "diag-sub" });
        const td = el("td", { colspan: 7 });
        td.appendChild(inner);
        sub.appendChild(td);
        row.after(sub);
        btn.setAttribute("aria-expanded", "true");
        btn.textContent = "▾ " + it.entries.length;
      });
    }
    table.appendChild(tbody);
    const pager = document.getElementById("diag-pager");
    pager.textContent = "";
    const prev = el("button", { type: "button", class: "btn", id: "diag-prev" }, "Prev");
    const next = el("button", { type: "button", class: "btn", id: "diag-next" }, "Next");
    prev.disabled = diagState.page === 0;
    next.disabled = diagState.page >= pages - 1;
    prev.addEventListener("click", () => { diagState.page--; renderDiagList(); });
    next.addEventListener("click", () => { diagState.page++; renderDiagList(); });
    pager.append(prev, el("span", null, "Page " + (diagState.page + 1) + " of " + pages + " · " + list.length + " endpoints"), next);
  }

  function buildDiagnostics() {
    if (diagState.built) { return; }
    diagState.built = true;
    const classes = new Set();
    for (const ep of endpoints) {
      const cls = epClass(ep);
      if (cls === "graded") { continue; }
      classes.add(cls);
      const entries = diagEntries(ep);
      const label = epLabel(ep);
      const hay = (label + " " + cls + " " + entries.map(e => e.status + " " + e.reason + " " + e.evidence).join(" ")).toLowerCase();
      diagState.items.push({ ep, cls, label, entries, hay });
    }
    const sel = document.getElementById("diag-filter-class");
    for (const c of Array.from(classes).sort()) { sel.appendChild(el("option", { value: c }, c)); }
    sel.addEventListener("change", (e) => { diagState.cls = e.target.value; diagState.page = 0; renderDiagList(); });
    document.getElementById("diag-filter-text").addEventListener("input", (e) => { diagState.text = e.target.value; diagState.page = 0; renderDiagList(); });
    renderDiagSummary();
    renderDiagList();
  }

  function showTab(name) {
    const diagOn = name === "diagnostics";
    document.getElementById("panel-endpoints").hidden = diagOn;
    document.getElementById("panel-diagnostics").hidden = !diagOn;
    document.getElementById("tab-endpoints").setAttribute("aria-selected", String(!diagOn));
    document.getElementById("tab-diagnostics").setAttribute("aria-selected", String(diagOn));
    if (diagOn) { buildDiagnostics(); }
  }
  document.getElementById("tab-endpoints").addEventListener("click", () => { history.replaceState(null, "", "#endpoints"); showTab("endpoints"); });
  document.getElementById("tab-diagnostics").addEventListener("click", () => { history.replaceState(null, "", "#diagnostics"); showTab("diagnostics"); });
  window.addEventListener("hashchange", () => showTab(location.hash === "#diagnostics" ? "diagnostics" : "endpoints"));

  // Initial render
  renderRiskDonut();
  renderDimensionsChart();
  renderAllBarCharts();
  renderRemediationSection();
  renderTable();
  showTab(location.hash === "#diagnostics" ? "diagnostics" : "endpoints");
})();
</script>
</body>
</html>
`
