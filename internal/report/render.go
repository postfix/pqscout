package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type endpointRow struct {
	Endpoint    string
	Protocol    string
	Provider    string
	Server      string
	CAIssuer    string
	Risk        string
	RiskSummary string
}

type countEntry struct {
	Name  string
	Count int
}

func sortedCounts(m map[string]int) []countEntry {
	if len(m) == 0 {
		return nil
	}
	out := make([]countEntry, 0, len(m))
	for k, v := range m {
		if k == "" || v <= 0 {
			continue
		}
		out = append(out, countEntry{Name: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func formatInlineCounts(entries []countEntry) string {
	parts := make([]string, len(entries))
	for i, e := range entries {
		parts[i] = fmt.Sprintf("%s (%d)", e.Name, e.Count)
	}
	return strings.Join(parts, ", ")
}

func WriteJSON(w io.Writer, report model.ScanReport) error {
	if report.SchemaVersion == "" {
		report.SchemaVersion = model.SchemaVersion
	}
	report.Summary = summaryOf(report)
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
	summary := summaryOf(report)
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
	for _, l := range funnelLines(report.Metadata, summary) {
		if _, err := fmt.Fprintln(w, l); err != nil {
			return err
		}
	}
	if note := policyOverrideNote(report.Metadata); note != "" {
		if _, err := fmt.Fprintf(w, "%s\n", note); err != nil {
			return err
		}
	}
	if cas := sortedCounts(summary.ServiceCAs); len(cas) > 0 {
		if _, err := fmt.Fprintf(w, "CA Issuers (services): %s\n", formatInlineCounts(cas)); err != nil {
			return err
		}
	}
	if provs := sortedCounts(summary.ServiceProviders); len(provs) > 0 {
		if _, err := fmt.Fprintf(w, "Cloud / CDN (services): %s\n", formatInlineCounts(provs)); err != nil {
			return err
		}
	}
	if srvs := sortedCounts(summary.ServiceServers); len(srvs) > 0 {
		if _, err := fmt.Fprintf(w, "Servers (services): %s\n", formatInlineCounts(srvs)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}

	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "Endpoint\tProtocol\tProvider\tServer\tCA Issuer\tRisk\tRisk Summary"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(tw, "--------\t--------\t--------\t------\t---------\t----\t------------"); err != nil {
		return err
	}
	for _, ep := range report.Endpoints {
		row := projectEndpointRow(ep)
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			sanitizeCell(row.Endpoint, false),
			sanitizeCell(row.Protocol, false),
			sanitizeCell(row.Provider, false),
			sanitizeCell(row.Server, false),
			sanitizeCell(row.CAIssuer, false),
			sanitizeCell(row.Risk, false),
			sanitizeCell(row.RiskSummary, false),
		); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	return writeTableDiagnostics(w, report)
}

func WriteMarkdown(w io.Writer, report model.ScanReport) error {
	summary := summaryOf(report)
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
	for _, l := range funnelLines(report.Metadata, summary) {
		fmt.Fprintf(&b, "- **%s**\n", l)
	}
	if note := policyOverrideNote(report.Metadata); note != "" {
		fmt.Fprintf(&b, "- **%s**\n", note)
	}
	b.WriteString("\n")

	b.WriteString("## Risk Summary (graded services)\n\n")
	b.WriteString("| Critical | High | Medium | Low | Unknown |\n")
	b.WriteString("| ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d |\n",
		summary.ServiceRisk[model.RiskCritical],
		summary.ServiceRisk[model.RiskHigh],
		summary.ServiceRisk[model.RiskMedium],
		summary.ServiceRisk[model.RiskLow],
		summary.ServiceRisk[model.RiskUnknown],
	)
	fmt.Fprintf(&b, "\n%d graded services of %d; PQC-ready (KEX/HNDL pass)=%d.\n", summary.ServicesGraded, summary.Services, summary.ServicesPQCReady)

	if cas := sortedCounts(summary.ServiceCAs); len(cas) > 0 {
		b.WriteString("\n## CA Issuers\n\n")
		b.WriteString("| CA Issuer | Services |\n")
		b.WriteString("| --- | ---: |\n")
		for _, c := range cas {
			fmt.Fprintf(&b, "| %s | %d |\n", sanitizeCell(c.Name, true), c.Count)
		}
	}

	if provs := sortedCounts(summary.ServiceProviders); len(provs) > 0 {
		b.WriteString("\n## Cloud / CDN Providers\n\n")
		b.WriteString("| Provider | Services |\n")
		b.WriteString("| --- | ---: |\n")
		for _, p := range provs {
			fmt.Fprintf(&b, "| %s | %d |\n", sanitizeCell(p.Name, true), p.Count)
		}
	}

	if srvs := sortedCounts(summary.ServiceServers); len(srvs) > 0 {
		b.WriteString("\n## Servers\n\n")
		b.WriteString("| Server | Services |\n")
		b.WriteString("| --- | ---: |\n")
		for _, s := range srvs {
			fmt.Fprintf(&b, "| %s | %d |\n", sanitizeCell(s.Name, true), s.Count)
		}
	}

	b.WriteString("\n## Endpoints\n\n")
	b.WriteString("| Endpoint | Protocol | Provider | Server | CA Issuer | Risk | Risk Summary |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, ep := range report.Endpoints {
		row := projectEndpointRow(ep)
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
			sanitizeCell(row.Endpoint, true),
			sanitizeCell(row.Protocol, true),
			sanitizeCell(row.Provider, true),
			sanitizeCell(row.Server, true),
			sanitizeCell(row.CAIssuer, true),
			sanitizeCell(row.Risk, true),
			sanitizeCell(row.RiskSummary, true),
		)
	}

	if groups := groupRemediations(report.Endpoints); len(groups) > 0 {
		b.WriteString("\n## Remediation Action Plan\n")
		for _, g := range groups {
			epLabel := "services"
			if g.Count == 1 {
				epLabel = "service"
			}
			fmt.Fprintf(&b, "\n### [%s] %s (%s — %d %s)\n\n",
				sanitizeCell(g.Priority, false),
				sanitizeCell(g.Platform, false),
				formatOwnershipLabel(g.Ownership),
				g.Count,
				epLabel,
			)
			if g.Summary != "" {
				fmt.Fprintf(&b, "**Summary:** %s\n\n", sanitizeCell(g.Summary, false))
			}
			if len(g.Steps) > 0 {
				b.WriteString("**Checklist:**\n")
				for i, step := range g.Steps {
					fmt.Fprintf(&b, "%d. [ ] %s\n", i+1, sanitizeCell(step, false))
				}
				b.WriteString("\n")
			}
			for _, vc := range g.VendorContacts {
				fmt.Fprintf(&b, "> **Contact Vendor:** %s\n\n", sanitizeCell(vc, false))
			}
			if len(g.CANotes) > 0 {
				b.WriteString("**CA PQC Readiness Notes:**\n")
				for _, note := range g.CANotes {
					fmt.Fprintf(&b, "- %s\n", sanitizeCell(note, false))
				}
			}
		}
	}

	writeMarkdownDiagnostics(&b, report)

	_, err := io.WriteString(w, b.String())
	return err
}

type remediationGroupKey struct {
	Platform  string
	Ownership string
	Priority  string
}

type remediationGroup struct {
	Platform       string
	Ownership      string
	Priority       string
	Count          int // distinct services in the group
	Summary        string
	Steps          []string
	VendorContacts []string
	CANotes        []string
}

func groupRemediations(endpoints []model.EndpointResult) []remediationGroup {
	byKey := make(map[remediationGroupKey]*remediationGroup)
	svcSeen := make(map[remediationGroupKey]map[string]bool)
	var order []remediationGroupKey

	appendUnique := func(dst []string, val string) []string {
		val = strings.TrimSpace(val)
		if val == "" {
			return dst
		}
		for _, existing := range dst {
			if existing == val {
				return dst
			}
		}
		return append(dst, val)
	}

	for _, ep := range endpoints {
		if ep.Remediation == nil {
			continue
		}
		r := ep.Remediation
		key := remediationGroupKey{
			Platform:  r.Platform,
			Ownership: r.Ownership,
			Priority:  r.Priority,
		}
		g, ok := byKey[key]
		if !ok {
			g = &remediationGroup{
				Platform:  r.Platform,
				Ownership: r.Ownership,
				Priority:  r.Priority,
				Summary:   strings.TrimSpace(r.Summary),
			}
			byKey[key] = g
			svcSeen[key] = map[string]bool{}
			order = append(order, key)
		}
		if sk := model.ServiceKey(ep.Target); !svcSeen[key][sk] {
			svcSeen[key][sk] = true
			g.Count++
		}
		if g.Summary == "" && strings.TrimSpace(r.Summary) != "" {
			g.Summary = strings.TrimSpace(r.Summary)
		}
		for _, step := range r.Steps {
			g.Steps = appendUnique(g.Steps, step)
		}
		g.VendorContacts = appendUnique(g.VendorContacts, r.VendorContact)
		g.CANotes = appendUnique(g.CANotes, r.CANote)
	}

	if len(order) == 0 {
		return nil
	}

	out := make([]remediationGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := priorityRank(out[i].Priority), priorityRank(out[j].Priority)
		if ri != rj {
			return ri < rj
		}
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Platform != out[j].Platform {
			return out[i].Platform < out[j].Platform
		}
		return out[i].Ownership < out[j].Ownership
	})
	return out
}

func priorityRank(priority string) int {
	switch priority {
	case "P0-Critical":
		return 0
	case "P1-High":
		return 1
	case "P2-Medium":
		return 2
	case "P3-Low":
		return 3
	case "Info":
		return 4
	default:
		return 5
	}
}

func formatOwnershipLabel(ownership string) string {
	switch ownership {
	case "self-managed":
		return "Self-Managed"
	case "cloud-managed":
		return "Cloud-Managed"
	case "vendor-managed":
		return "Vendor-Managed"
	default:
		return ownership
	}
}

// summaryOf is the report summary with count maps initialised and, for reports that
// predate the service counters, the name/service/probe-target counters derived from
// the endpoints. A recorded names_reachable is kept.
func summaryOf(r model.ScanReport) model.Summary {
	s := normalizeSummary(r.Summary)
	if s.Services == 0 && len(r.Endpoints) > 0 {
		keep := s.NamesReachable
		s.ApplyServices(r.Endpoints)
		if keep > 0 {
			s.NamesReachable = keep
		}
	}
	if len(r.Endpoints) > 0 {
		services, _ := buildSiteModel(r.Endpoints)
		applyServiceStats(&s, services)
	}
	return s
}

func normalizeSummary(s model.Summary) model.Summary {
	s.Overall = ensureStatusCounts(s.Overall)
	s.KEXHNDL = ensureStatusCounts(s.KEXHNDL)
	s.AuthLifetime = ensureStatusCounts(s.AuthLifetime)
	s.ClassicalHygiene = ensureStatusCounts(s.ClassicalHygiene)
	s.Risk = ensureRiskCounts(s.Risk)
	if len(s.CloudProviders) > 0 {
		merged := make(map[string]int, len(s.CloudProviders))
		for p, n := range s.CloudProviders {
			merged[model.CanonicalCloudProvider(p)] += n
		}
		s.CloudProviders = merged
	}
	return s
}

func projectEndpointRow(ep model.EndpointResult) endpointRow {
	host := strings.Trim(ep.Target.Host, "[]")
	endpoint := net.JoinHostPort(host, strconv.Itoa(ep.Target.Port))
	if ep.Target.SNI != "" && ep.Target.SNI != ep.Target.Host {
		endpoint = fmt.Sprintf("%s (%s)", endpoint, ep.Target.SNI)
	}

	provider := model.CanonicalCloudProvider(strings.TrimSpace(ep.CloudProvider))
	if provider == "" {
		provider = "-"
	}

	server := strings.TrimSpace(ep.Server)
	if server == "" {
		server = "-"
	}

	caIssuer := ""
	if ep.TLS != nil {
		caIssuer = strings.TrimSpace(ep.TLS.CAIssuer)
	}
	if caIssuer == "" {
		caIssuer = "-"
	}

	return endpointRow{
		Endpoint:    endpoint,
		Protocol:    string(ep.Target.Protocol),
		Provider:    provider,
		Server:      server,
		CAIssuer:    caIssuer,
		Risk:        formatRiskBadge(ep),
		RiskSummary: formatRiskSummary(ep),
	}
}

func formatRiskBadge(ep model.EndpointResult) string {
	risk := ep.Grade.Risk
	switch ep.EffectiveClass() {
	case model.ClassNA, model.ClassUnreachable, model.ClassUnconfirmed:
		return "N/A"
	}
	if !ep.HasData() || risk.Score < 0 || risk.Level == "" || risk.Level == model.RiskUnknown {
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
