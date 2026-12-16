package report

import (
	"encoding/json"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// The HTML embeds a slimmed copy of the report; the JSON/markdown/table outputs and the
// on-disk schema are untouched. Slimming:
//   - repeated blocks (cert chains, cipher lists, group lists, grades, remediation plans)
//     are stored once in `tables`; the endpoint holds the table index in the same key
//     (a number instead of the object) and the page expands it at load
//     (expandEndpoints in the page script);
//   - probes are dropped from graded endpoints (the page renders them only in the
//     Diagnostics tab, which lists non-graded endpoints);
//   - the per-endpoint scanned_at, which the page does not show, is dropped.

type slimTables struct {
	Chains  [][]model.CertInfo        `json:"chains"`
	Ciphers [][]model.CipherSuiteInfo `json:"ciphers"`
	Groups  [][]model.NamedGroupInfo  `json:"groups"`
	Grades  []model.GradeVerdict      `json:"grades"`
	Rems    []*model.RemediationPlan  `json:"rems"`
}

// interner stores each distinct value (by its JSON form) once.
type interner[T any] struct {
	idx   map[string]int
	items []T
}

func (in *interner[T]) ref(v T) int {
	b, _ := json.Marshal(v)
	if i, ok := in.idx[string(b)]; ok {
		return i
	}
	if in.idx == nil {
		in.idx = map[string]int{}
	}
	in.idx[string(b)] = len(in.items)
	in.items = append(in.items, v)
	return len(in.items) - 1
}

// slimTLS and slimEndpoint shadow the embedded fields (shallower JSON names win).
type slimTLS struct {
	model.TLSResult
	CertChain       *int `json:"cert_chain,omitempty"`
	AcceptedCiphers *int `json:"accepted_ciphers,omitempty"`
	SupportedGroups *int `json:"supported_groups,omitempty"`
}

type slimEndpoint struct {
	model.EndpointResult
	ScannedAt   *time.Time `json:"scanned_at,omitempty"` // always nil: dropped
	TLS         *slimTLS   `json:"tls,omitempty"`
	Grade       int        `json:"grade"`
	Remediation *int       `json:"remediation,omitempty"`
}

type slimReport struct {
	SchemaVersion string             `json:"schema_version"`
	Metadata      model.ScanMetadata `json:"scan_metadata"`
	Summary       model.Summary      `json:"summary"`
	Endpoints     []slimEndpoint     `json:"endpoints"`
	Tables        slimTables         `json:"tables"`
}

func slimmed(r model.ScanReport) slimReport {
	var chains interner[[]model.CertInfo]
	var ciphers interner[[]model.CipherSuiteInfo]
	var groups interner[[]model.NamedGroupInfo]
	var grades interner[model.GradeVerdict]
	var rems interner[*model.RemediationPlan]

	out := slimReport{SchemaVersion: r.SchemaVersion, Metadata: r.Metadata, Summary: r.Summary, Endpoints: make([]slimEndpoint, 0, len(r.Endpoints))}
	for _, ep := range r.Endpoints {
		se := slimEndpoint{EndpointResult: ep}
		se.Grade = grades.ref(ep.Grade)
		if ep.Remediation != nil {
			i := rems.ref(ep.Remediation)
			se.Remediation = &i
		}
		if ep.EffectiveClass() == model.ClassGraded {
			se.EndpointResult.Probes = nil
		}
		if t := ep.TLS; t != nil {
			st := &slimTLS{TLSResult: *t}
			if len(t.CertChain) > 0 {
				i := chains.ref(t.CertChain)
				st.CertChain = &i
			}
			if len(t.AcceptedCiphers) > 0 {
				i := ciphers.ref(t.AcceptedCiphers)
				st.AcceptedCiphers = &i
			}
			if len(t.SupportedGroups) > 0 {
				i := groups.ref(t.SupportedGroups)
				st.SupportedGroups = &i
			}
			se.TLS = st
		}
		out.Endpoints = append(out.Endpoints, se)
	}
	out.Tables = slimTables{chains.items, ciphers.items, groups.items, grades.items, rems.items}
	return out
}
