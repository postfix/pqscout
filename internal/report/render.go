package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type endpointRow struct {
	Endpoint    string
	Protocol    string
	Risk        string
	RiskSummary string
}

func WriteJSON(w io.Writer, report model.ScanReport) error {
	if report.SchemaVersion == "" {
		report.SchemaVersion = model.SchemaVersion
	}
	report.Summary = normalizeSummary(report.Summary)
	if report.Endpoints == nil {
		report.Endpoints = []model.EndpointResult{}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(report)
}

func ensureStatusCounts(in map[model.GradeStatus]int) map[model.GradeStatus]int {
	out := model.NewStatusCounts()
	maps.Copy(out, in)
	return out
}

func ensureRiskCounts(in map[model.RiskLevel]int) map[model.RiskLevel]int {
	out := model.NewRiskCounts()
	maps.Copy(out, in)
	return out
}

func WriteTable(w io.Writer, report model.ScanReport) error {
	summary := normalizeSummary(report.Summary)
	scanned := ""
	if !report.Metadata.ScannedAt.IsZero() {
		scanned = report.Metadata.ScannedAt.UTC().Format(time.RFC3339)
	}

	if _, err := fmt.Fprintf(w, "PQC Perimeter Assessment Report\n"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Policy: %s (base: %s) | Tool: %s | Scanned: %s | Duration: %dms\n",
		report.Metadata.PolicyName, report.Metadata.PolicyBase, report.Metadata.ToolVersion, scanned, report.Metadata.DurationMS); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Summary: Total=%d Errored=%d Truncated=%d | Risk: critical=%d high=%d medium=%d low=%d unknown=%d\n\n",
		summary.Total, summary.Errored, summary.Truncated,
		summary.Risk[model.RiskCritical],
		summary.Risk[model.RiskHigh],
		summary.Risk[model.RiskMedium],
		summary.Risk[model.RiskLow],
		summary.Risk[model.RiskUnknown],
	); err != nil {
		return err
	}

	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "Endpoint\tProtocol\tRisk\tRisk Summary"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(tw, "--------\t--------\t----\t------------"); err != nil {
		return err
	}
	for _, ep := range report.Endpoints {
		row := projectEndpointRow(ep)
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			sanitizeCell(row.Endpoint, false),
			sanitizeCell(row.Protocol, false),
			sanitizeCell(row.Risk, false),
			sanitizeCell(row.RiskSummary, false),
		); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func WriteMarkdown(w io.Writer, report model.ScanReport) error {
	summary := normalizeSummary(report.Summary)
	scanned := ""
	if !report.Metadata.ScannedAt.IsZero() {
		scanned = report.Metadata.ScannedAt.UTC().Format(time.RFC3339)
	}

	var b strings.Builder
	b.WriteString("# PQC Perimeter Assessment Report\n\n")
	fmt.Fprintf(&b, "- **Policy:** `%s` (base: `%s`)\n", report.Metadata.PolicyName, report.Metadata.PolicyBase)
	fmt.Fprintf(&b, "- **Tool Version:** `%s`\n", report.Metadata.ToolVersion)
	fmt.Fprintf(&b, "- **Scanned At:** `%s`\n", scanned)
	fmt.Fprintf(&b, "- **Duration:** `%d ms`\n", report.Metadata.DurationMS)
	fmt.Fprintf(&b, "- **Totals:** Total: `%d` | Errored: `%d` | Truncated: `%d`\n\n",
		summary.Total, summary.Errored, summary.Truncated)

	b.WriteString("## Risk Summary\n\n")
	b.WriteString("| Critical | High | Medium | Low | Unknown |\n")
	b.WriteString("| ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n",
		summary.Risk[model.RiskCritical],
		summary.Risk[model.RiskHigh],
		summary.Risk[model.RiskMedium],
		summary.Risk[model.RiskLow],
		summary.Risk[model.RiskUnknown],
	)

	b.WriteString("\n## Endpoints\n\n")
	b.WriteString("| Endpoint | Protocol | Risk | Risk Summary |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, ep := range report.Endpoints {
		row := projectEndpointRow(ep)
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
			sanitizeCell(row.Endpoint, true),
			sanitizeCell(row.Protocol, true),
			sanitizeCell(row.Risk, true),
			sanitizeCell(row.RiskSummary, true),
		)
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func normalizeSummary(s model.Summary) model.Summary {
	s.Overall = ensureStatusCounts(s.Overall)
	s.KEXHNDL = ensureStatusCounts(s.KEXHNDL)
	s.AuthLifetime = ensureStatusCounts(s.AuthLifetime)
	s.ClassicalHygiene = ensureStatusCounts(s.ClassicalHygiene)
	s.Risk = ensureRiskCounts(s.Risk)
	return s
}

func projectEndpointRow(ep model.EndpointResult) endpointRow {
	host := strings.Trim(ep.Target.Host, "[]")
	endpoint := net.JoinHostPort(host, strconv.Itoa(ep.Target.Port))
	if ep.Target.SNI != "" && ep.Target.SNI != ep.Target.Host {
		endpoint = fmt.Sprintf("%s (%s)", endpoint, ep.Target.SNI)
	}

	return endpointRow{
		Endpoint:    endpoint,
		Protocol:    string(ep.Target.Protocol),
		Risk:        formatRiskBadge(ep),
		RiskSummary: formatRiskSummary(ep),
	}
}

func formatRiskBadge(ep model.EndpointResult) string {
	risk := ep.Grade.Risk
	if ep.Error != nil || risk.Score < 0 || risk.Level == "" || risk.Level == model.RiskUnknown {
		return "UNKNOWN"
	}
	return fmt.Sprintf("%s (%d/100)", strings.ToUpper(string(risk.Level)), risk.Score)
}

func formatRiskSummary(ep model.EndpointResult) string {
	if s := strings.TrimSpace(ep.Grade.Risk.Summary); s != "" {
		return s
	}
	if ep.Error != nil {
		return fmt.Sprintf("Scan failed during %s (%s): %s.", ep.Error.Stage, ep.Error.Code, ep.Error.Message)
	}
	return "Risk summary unavailable."
}

func sanitizeCell(s string, markdown bool) string {
	s = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s)
	if markdown {
		s = strings.ReplaceAll(s, "|", `\|`)
	}
	return s
}
