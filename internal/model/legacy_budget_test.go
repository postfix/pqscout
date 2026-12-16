package model

import "testing"

// A legacy error with code probe_budget maps to throttled / probe_budget, not error.
func TestLegacyProbeBudgetCode(t *testing.T) {
	ps := legacyProbes(EndpointResult{Error: &EndpointError{Code: "probe_budget", Stage: "tls_handshake"}})
	if len(ps) == 0 || ps[0].Status != StatusThrottled || ps[0].Reason != ReasonProbeBudget {
		t.Fatalf("got %+v, want throttled/probe_budget", ps)
	}
}
