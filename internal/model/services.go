package model

import (
	"strconv"
	"strings"
)

// Vocabulary (user-facing):
//   - endpoint      = a DNS name (the scan input; IP literals count as their own name)
//   - service       = DNS name + port + protocol (TLS and QUIC on one port are two services)
//   - probe target  = one IP + port + transport + SNI actually probed (an EndpointResult)
// The JSON list `endpoints` and summary.total/reachable keep their legacy meaning and
// count probe targets.

// NameOf is the DNS name of a probe target: its SNI, else its host.
func NameOf(t Target) string {
	if t.SNI != "" {
		return t.SNI
	}
	return t.Host
}

// ServiceKey identifies the service a probe target belongs to.
func ServiceKey(t Target) string {
	return strings.ToLower(NameOf(t)) + "|" + strconv.Itoa(t.Port) + "|" + string(t.Protocol)
}

// IsReachable reports whether a class means something answered (graded, errored,
// n/a or partial); it matches Summary.Reachable.
func (c EndpointClass) IsReachable() bool {
	switch c {
	case ClassGraded, ClassErrored, ClassNA, ClassPartial:
		return true
	}
	return false
}

// ServiceClass folds the classes of the members of a service (probe targets) or of an
// endpoint (services) into one. A graded member wins unless one is errored or
// partial; otherwise errored > partial > n/a > unconfirmed > unreachable. Empty input
// yields "".
func ServiceClass(classes ...EndpointClass) EndpointClass {
	has := map[EndpointClass]bool{}
	for _, c := range classes {
		has[c] = true
	}
	for _, c := range []EndpointClass{ClassErrored, ClassPartial, ClassGraded, ClassNA, ClassUnconfirmed, ClassUnreachable} {
		if has[c] {
			return c
		}
	}
	return ""
}

func newClassCounts() map[string]int {
	m := map[string]int{}
	for _, c := range []EndpointClass{ClassGraded, ClassErrored, ClassNA, ClassPartial, ClassUnconfirmed, ClassUnreachable} {
		m[string(c)] = 0
	}
	return m
}

// ApplyServices fills the name/service/probe-target counters from the probe targets.
func (s *Summary) ApplyServices(eps []EndpointResult) {
	byService := map[string][]EndpointClass{}
	nameOfService := map[string]string{}
	for _, ep := range eps {
		k := ServiceKey(ep.Target)
		byService[k] = append(byService[k], ep.EffectiveClass())
		nameOfService[k] = strings.ToLower(NameOf(ep.Target))
	}
	byName := map[string][]EndpointClass{}
	s.ProbeTargets = len(eps)
	s.Services, s.ServicesReachable = len(byService), 0
	s.ServiceClasses, s.NameClasses = newClassCounts(), newClassCounts()
	for k, cs := range byService {
		c := ServiceClass(cs...)
		s.ServiceClasses[string(c)]++
		if c.IsReachable() {
			s.ServicesReachable++
		}
		byName[nameOfService[k]] = append(byName[nameOfService[k]], c)
	}
	s.Names, s.NamesReachable = len(byName), 0
	for _, cs := range byName {
		c := ServiceClass(cs...)
		s.NameClasses[string(c)]++
		if c.IsReachable() {
			s.NamesReachable++
		}
	}
}
