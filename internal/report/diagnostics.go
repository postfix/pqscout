package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/postfix/pqscout/internal/model"
)

const edgeNote = "result describes the edge, not the origin"

// diagRow is one non-ok probe (or, for endpoints without recorded probes, the
// endpoint diagnostic) listed in the Diagnostics section.
type diagRow struct {
	Endpoint string
	Class    string
	Stage    string
	Group    string
	Status   string
	Reason   string
	Evidence string
	Note     string
}

func endpointLabel(ep model.EndpointResult) string {
	label := fmt.Sprintf("%s:%d", strings.Trim(ep.Target.Host, "[]"), ep.Target.Port)
	if strings.Contains(label, ":") && strings.Count(label, ":") > 1 {
		label = fmt.Sprintf("[%s]:%d", strings.Trim(ep.Target.Host, "[]"), ep.Target.Port)
	}
	label += "/" + string(ep.Target.Protocol)
	if ep.Target.SNI != "" && ep.Target.SNI != ep.Target.Host {
		label += " (" + ep.Target.SNI + ")"
	}
	return label
}

// diagnosticRows lists every non-ok probe of every endpoint. The CDN note is added
// when CloudProvider is set; its absence does not mean there is no WAF.
func diagnosticRows(endpoints []model.EndpointResult) []diagRow {
	var rows []diagRow
	for _, ep := range endpoints {
		note := ""
		if ep.CloudProvider != "" {
			note = edgeNote + " (" + model.CanonicalCloudProvider(ep.CloudProvider) + ")"
		}
		class := string(ep.EffectiveClass())
		before := len(rows)
		for _, p := range ep.Probes {
			if p.Status == model.StatusOK {
				continue
			}
			rows = append(rows, diagRow{endpointLabel(ep), class, p.Stage, p.Group, string(p.Status), string(p.Reason), withRetries(p), note})
		}
		if len(rows) == before && ep.EffectiveClass() != model.ClassGraded && ep.Diagnostic != nil {
			d := ep.Diagnostic
			stage := ""
			if ep.Error != nil {
				stage = ep.Error.Stage
			}
			rows = append(rows, diagRow{endpointLabel(ep), class, stage, "", string(d.Status), string(d.Reason), d.Evidence, note})
		}
	}
	return rows
}

// classCountsLine reconciles the class counts to the counting identity; these counts
// appear only in Diagnostics, never in the main view.
func classCountsLine(s model.Summary) string {
	return fmt.Sprintf("Classes: graded=%d errored=%d n/a=%d partial=%d unconfirmed=%d unreachable=%d (total=%d, reachable=%d) | Probes: rejected=%d throttled=%d pq_intolerant=%d",
		s.Graded, s.Errored, s.NA, s.Partial, s.Unconfirmed, s.Unreachable, s.Total, s.Reachable, s.Rejected, s.Throttled, s.PQIntolerant)
}

func writeTableDiagnostics(w io.Writer, rep model.ScanReport) error {
	if _, err := fmt.Fprintf(w, "\nDiagnostics\n%s\n", classCountsLine(normalizeSummary(rep.Summary))); err != nil {
		return err
	}
	rows := diagnosticRows(rep.Endpoints)
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "Endpoint\tClass\tStage\tGroup\tStatus\tReason\tEvidence\tNote")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			sanitizeCell(r.Endpoint, false), r.Class, r.Stage, sanitizeCell(r.Group, false), r.Status, r.Reason, sanitizeCell(r.Evidence, false), sanitizeCell(r.Note, false))
	}
	return tw.Flush()
}

func writeMarkdownDiagnostics(b *strings.Builder, rep model.ScanReport) {
	b.WriteString("\n## Diagnostics\n\n")
	fmt.Fprintf(b, "%s\n\n", sanitizeCell(classCountsLine(normalizeSummary(rep.Summary)), true))
	b.WriteString("| Endpoint | Class | Stage | Group | Status | Reason | Evidence | Note |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, r := range diagnosticRows(rep.Endpoints) {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			sanitizeCell(r.Endpoint, true), r.Class, sanitizeCell(r.Stage, true), sanitizeCell(r.Group, true), r.Status, r.Reason, sanitizeCell(r.Evidence, true), sanitizeCell(r.Note, true))
	}
}

// funnelLines is the main-view discovery funnel, shown before the endpoint results.
// The discovery line is omitted when targets did not come from --domain discovery.
func funnelLines(m model.ScanMetadata, s model.Summary) []string {
	var out []string
	if d := m.Discovery; d != nil {
		out = append(out, fmt.Sprintf("Discovery: DNS names found=%d | resolved=%d | not resolving (not scanned)=%d | endpoints scanned (DNS names with at least one open service)=%d | services (name+port+protocol)=%d | probe targets (one IP per service)=%d | unique public IPs=%d | IPs with open ports=%d",
			d.DNSNames, d.ResolvedNames, d.UnresolvedNames, s.Names, s.Services, d.Endpoints, d.UniqueIPs, d.IPsWithOpenPorts))
	}
	return append(out,
		fmt.Sprintf("Endpoints (DNS names): %d | reachable: %d", s.Names, s.NamesReachable),
		fmt.Sprintf("Services (name+port+protocol): %d | reachable: %d | graded=%d errored=%d n/a=%d partial=%d unconfirmed=%d unreachable=%d",
			s.Services, s.ServicesReachable, s.ServiceClasses["graded"], s.ServiceClasses["errored"], s.ServiceClasses["n/a"],
			s.ServiceClasses["partial"], s.ServiceClasses["unconfirmed"], s.ServiceClasses["unreachable"]),
		summaryMainLine(s))
}

// summaryMainLine is the probe-target line of the main view: total, reachable,
// grade counts (graded probe targets), risk counts (probe targets with data),
// partial, and errored only when positive. JSON keeps summary.total/reachable.
func summaryMainLine(s model.Summary) string {
	line := fmt.Sprintf("Probe targets (IP+port+transport per service): Total=%d Reachable=%d | Grade (graded probe targets): pass=%d warn=%d fail=%d unknown=%d | Risk (probe targets with data): critical=%d high=%d medium=%d low=%d unknown=%d | Partial=%d",
		s.Total, s.Reachable,
		s.Overall[model.GradePass], s.Overall[model.GradeWarn], s.Overall[model.GradeFail], s.Overall[model.GradeUnknown],
		s.Risk[model.RiskCritical], s.Risk[model.RiskHigh], s.Risk[model.RiskMedium], s.Risk[model.RiskLow], s.Risk[model.RiskUnknown],
		s.Partial)
	if s.Errored > 0 {
		line += fmt.Sprintf(" | Errored=%d", s.Errored)
	}
	return line
}

// policyOverrideNote is the report header line shown when treat_rejected_pq_group_as
// is not the default.
func policyOverrideNote(m model.ScanMetadata) string {
	switch m.TreatRejectedPQGroupAs {
	case "", "non_pq_finding":
		return ""
	case "ignore":
		return "Policy override: treat_rejected_pq_group_as=ignore (weakens a security finding: rejected PQ groups are not reported)"
	}
	return "Policy override: treat_rejected_pq_group_as=" + m.TreatRejectedPQGroupAs
}

// withRetries returns the probe's evidence, prefixed with the retry count when the
// evidence text does not already carry it.
func withRetries(p model.ProbeRecord) string {
	r := fmt.Sprintf("retries=%d", p.Retries)
	if p.Retries == 0 || strings.Contains(p.Evidence, r) {
		return p.Evidence
	}
	if p.Evidence == "" {
		return r
	}
	return r + "; " + p.Evidence
}
