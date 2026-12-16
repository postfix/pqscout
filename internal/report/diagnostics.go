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

func writeTableDiagnostics(w io.Writer, rep model.ScanReport) error {
	if _, err := fmt.Fprintf(w, "\nDiagnostics\n%s\n", serviceClassLine(summaryOf(rep))); err != nil {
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
	fmt.Fprintf(b, "%s\n\n", sanitizeCell(serviceClassLine(summaryOf(rep)), true))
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
		out = append(out, fmt.Sprintf("Discovery: DNS names found=%d | resolved=%d | not resolving (not scanned)=%d | endpoints scanned (DNS names with at least one open service)=%d | services (name+port+protocol)=%d | unique public IPs=%d | IPs with open ports=%d",
			d.DNSNames, d.ResolvedNames, d.UnresolvedNames, s.Names, s.Services, d.UniqueIPs, d.IPsWithOpenPorts))
	}
	return append(out,
		fmt.Sprintf("Endpoints (DNS names): %d | reachable: %d", s.Names, s.NamesReachable),
		fmt.Sprintf("Services (name+port+protocol): %d | reachable: %d | graded=%d errored=%d n/a=%d partial=%d unconfirmed=%d unreachable=%d",
			s.Services, s.ServicesReachable, s.ServiceClasses["graded"], s.ServiceClasses["errored"], s.ServiceClasses["n/a"],
			s.ServiceClasses["partial"], s.ServiceClasses["unconfirmed"], s.ServiceClasses["unreachable"]),
		summaryMainLine(s))
}

// summaryMainLine is the services line of the main view: the one unit of the verdict.
// A service's risk is the worst among its graded probe targets; JSON keeps the legacy
// probe-target keys summary.total/reachable/risk.
func summaryMainLine(s model.Summary) string {
	return fmt.Sprintf("Services (name+port+protocol): Total=%d Reachable=%d | Graded=%d | Risk (graded services): critical=%d high=%d medium=%d low=%d unknown=%d | PQC-ready (KEX/HNDL pass)=%d",
		s.Services, s.ServicesReachable, s.ServicesGraded,
		s.ServiceRisk[model.RiskCritical], s.ServiceRisk[model.RiskHigh], s.ServiceRisk[model.RiskMedium], s.ServiceRisk[model.RiskLow], s.ServiceRisk[model.RiskUnknown],
		s.ServicesPQCReady)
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
