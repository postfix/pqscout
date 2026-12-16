package model

import "testing"

func probeTarget(host, sni string, port int, p Protocol, c EndpointClass) EndpointResult {
	return EndpointResult{Target: Target{Host: host, Port: port, Protocol: p, SNI: sni}, EndpointClass: c}
}

func TestServiceClassPrecedence(t *testing.T) {
	g, e, p, na, uc, ur := ClassGraded, ClassErrored, ClassPartial, ClassNA, ClassUnconfirmed, ClassUnreachable
	for _, tc := range []struct {
		in   []EndpointClass
		want EndpointClass
	}{
		{[]EndpointClass{g}, g},
		{[]EndpointClass{g, ur, uc, na}, g}, // graded wins over n/a, unconfirmed, unreachable
		{[]EndpointClass{g, p}, p},          // partial beats graded
		{[]EndpointClass{g, e}, e},          // errored beats graded
		{[]EndpointClass{p, e}, e},
		{[]EndpointClass{na, uc, ur}, na},
		{[]EndpointClass{uc, ur}, uc},
		{[]EndpointClass{ur, ur}, ur},
		{[]EndpointClass{na, p}, p},
		{nil, ""},
	} {
		if got := ServiceClass(tc.in...); got != tc.want {
			t.Errorf("ServiceClass(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestServiceCounting(t *testing.T) {
	eps := []EndpointResult{
		// access.example.com:443/tls on two IPs = 1 service, 2 probe targets
		probeTarget("192.0.2.1", "access.example.com", 443, ProtocolTLS, ClassGraded),
		probeTarget("192.0.2.2", "access.example.com", 443, ProtocolTLS, ClassUnreachable),
		// QUIC on the same port is a separate service
		probeTarget("192.0.2.1", "access.example.com", 443, ProtocolQUIC, ClassUnconfirmed),
		// second name, one service, errored
		probeTarget("192.0.2.3", "b.example.com", 22, ProtocolSSH, ClassErrored),
		// third name, nothing reachable
		probeTarget("192.0.2.4", "c.example.com", 443, ProtocolTLS, ClassUnreachable),
	}
	var s Summary
	s.ApplyServices(eps)
	if s.ProbeTargets != 5 || s.Services != 4 || s.Names != 3 {
		t.Fatalf("probe_targets=%d services=%d names=%d, want 5/4/3", s.ProbeTargets, s.Services, s.Names)
	}
	// reachable services: tls (graded), ssh (errored); quic unconfirmed and c unreachable are not.
	if s.ServicesReachable != 2 {
		t.Errorf("services_reachable = %d, want 2", s.ServicesReachable)
	}
	want := map[string]int{"graded": 1, "errored": 1, "n/a": 0, "partial": 0, "unconfirmed": 1, "unreachable": 1}
	for k, v := range want {
		if s.ServiceClasses[k] != v {
			t.Errorf("service_classes[%s] = %d, want %d", k, s.ServiceClasses[k], v)
		}
	}
	// names: access = graded+unconfirmed services -> graded; b errored; c unreachable
	if s.NamesReachable != 2 {
		t.Errorf("names_reachable = %d, want 2", s.NamesReachable)
	}
	if s.NameClasses["graded"] != 1 || s.NameClasses["errored"] != 1 || s.NameClasses["unreachable"] != 1 {
		t.Errorf("endpoint_classes = %v", s.NameClasses)
	}
}
