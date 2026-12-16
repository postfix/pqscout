package report

import (
	"fmt"

	"github.com/postfix/pqscout/internal/model"
)

// Service-level statistics shared by every human-readable output (PDF, HTML, site,
// Markdown, table): the unit is the SERVICE (name+port+protocol). Probe targets
// (one IP per service) only feed these figures and the per-service detail rows.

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

// applyServiceStats fills the service-level keys of s from the services.
func applyServiceStats(s *model.Summary, services []*siteService) {
	s.ServicesGraded, s.ServicesPQCReady = 0, 0
	s.ServiceRisk = model.NewRiskCounts()
	dims := &model.ServiceDimensions{KEXHNDL: model.NewStatusCounts(), AuthLifetime: model.NewStatusCounts(), ClassicalHygiene: model.NewStatusCounts()}
	s.ServiceDims = dims
	counts := [3]map[model.GradeStatus]int{dims.KEXHNDL, dims.AuthLifetime, dims.ClassicalHygiene}
	for _, sv := range services {
		if sv.class != model.ClassGraded {
			continue
		}
		var risk model.RiskLevel
		var dim [3]model.GradeStatus
		first := true
		for _, t := range sv.targets {
			if t.EffectiveClass() != model.ClassGraded {
				continue
			}
			g := t.Grade
			cur := [3]model.GradeStatus{g.KEXHNDL.Status, g.AuthLifetime.Status, g.ClassicalHygiene.Status}
			for i := range cur {
				if cur[i] == "" {
					cur[i] = model.GradeUnknown
				}
			}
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
		s.ServicesGraded++
		s.ServiceRisk[risk]++
		for i := range dim {
			counts[i][dim[i]]++
		}
	}
	s.ServicesPQCReady = dims.KEXHNDL[model.GradePass]
	s.ServiceCAs, _ = serviceCounts(services, func(e model.EndpointResult) []string {
		if e.TLS != nil {
			return one(e.TLS.CAIssuer)
		}
		return nil
	})
	s.ServiceProviders, _ = serviceCounts(services, func(e model.EndpointResult) []string { return one(model.CanonicalCloudProvider(e.CloudProvider)) })
	s.ServiceServers, _ = serviceCounts(services, func(e model.EndpointResult) []string { return one(e.Server) })
}

// serviceDims returns the dimension counts with all maps present.
func serviceDims(s model.Summary) model.ServiceDimensions {
	if s.ServiceDims == nil {
		return model.ServiceDimensions{KEXHNDL: model.NewStatusCounts(), AuthLifetime: model.NewStatusCounts(), ClassicalHygiene: model.NewStatusCounts()}
	}
	d := *s.ServiceDims
	d.KEXHNDL, d.AuthLifetime, d.ClassicalHygiene = ensureStatusCounts(d.KEXHNDL), ensureStatusCounts(d.AuthLifetime), ensureStatusCounts(d.ClassicalHygiene)
	return d
}

// servicesN is "N service" or "N services".
func servicesN(n int) string {
	if n == 1 {
		return "1 service"
	}
	return fmt.Sprintf("%d services", n)
}
