package tlsprobe

import (
	"slices"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// silentEdge is a CDN edge that drops every non-control offer without any answer:
// it ignores the offered group (no alert, no reset) and answers the classical control.
func silentEdge(dropped ...uint16) func(int, parsedWireClientHello) action {
	return func(i int, ch parsedWireClientHello) action {
		if isControl(ch) {
			return reply(serverHello13(0x001d))
		}
		if len(dropped) == 0 || slices.Contains(dropped, ch.NamedGroups[0]) {
			return silence()
		}
		return reply(serverHello13(ch.NamedGroups[0]))
	}
}

// Eight consecutive silent groups on a live edge: one base-timeout retry and a control
// for the first, then one attempt plus control per group. All finish inside the 60 s
// target timeout as rejected/silent_drop, and the endpoint is graded, not partial.
func TestSilentDrop_EightGroupsAliveEdge_RejectedAndGraded(t *testing.T) {
	srv := newClassicalSrv(silentEdge())
	s, ctx, out := testScan(t, srv, 60*time.Second)
	out.Probes = append(out.Probes, model.ProbeRecord{Stage: "tls_groups", Group: "x25519", Status: model.StatusOK, Connected: true})
	for i := range 8 {
		r := s.run(ctx, pqRequest(pqcGroupBatchIDs[i%len(pqcGroupBatchIDs)]))
		if r.kind != kFailed {
			t.Fatalf("group %d: kind=%v cut=%q, want kFailed (never a cut)", i, r.kind, r.cut)
		}
	}
	rej := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusRejected })
	if len(rej) != 8 {
		t.Fatalf("rejected records = %d, want 8: %+v", len(rej), out.Probes)
	}
	for _, p := range rej {
		if p.Reason != model.ReasonSilentDrop || p.Evidence == "" || p.Evidence[len(p.Evidence)-len("no response; control ok"):] != "no response; control ok" {
			t.Errorf("bad silent_drop record: %+v", p)
		}
	}
	if el := srv.clock.elapsed(); el > 60*time.Second {
		t.Errorf("elapsed %v exceeds the 60s target timeout", el)
	}
	if !model.ValidReason(model.ReasonSilentDrop) {
		t.Error("silent_drop is not in the reason enum")
	}
	model.ApplyClassification(out)
	if out.EndpointClass != model.ClassGraded || out.ProbesTruncated {
		t.Errorf("class=%q truncated=%v, want graded and not truncated", out.EndpointClass, out.ProbesTruncated)
	}
}

// First silent group: attempt at 5 s, quiet gap, ONE retry at the same 5 s (no
// escalation), then the control.
func TestSilentDrop_FirstGroup_RetryAtBaseTimeoutThenControl(t *testing.T) {
	srv := newClassicalSrv(silentEdge())
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	s.run(ctx, pqRequest(pqcGroupBatchIDs[0]))
	if want := durations(5, 5); !equalDur(srv.ioTimeouts, want) {
		t.Errorf("I/O timeouts = %v, want %v", srv.ioTimeouts, want)
	}
	if len(srv.clock.sleeps) != 1 {
		t.Errorf("sleeps = %v, want exactly the quiet gap", srv.clock.sleeps)
	}
}

// The control fails too: the edge may be blocking, so the old escalation applies after
// the base retry and one control: 5, 5, control 5, then 10 and 20.
func TestSilentDrop_ControlFails_KeepsEscalation(t *testing.T) {
	srv := newClassicalSrv(func(int, parsedWireClientHello) action { return silence() })
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(pqcGroupBatchIDs[0]))
	if want := durations(5, 5, 5, 10, 20); !equalDur(srv.ioTimeouts, want) {
		t.Errorf("I/O timeouts = %v, want %v", srv.ioTimeouts, want)
	}
	if r.kind != kCut || r.cut != model.ReasonIOTimeout {
		t.Errorf("got kind=%v cut=%q, want kCut io_timeout", r.kind, r.cut)
	}
	if len(recordsWhere(out, func(p model.ProbeRecord) bool { return p.Reason == model.ReasonSilentDrop })) != 0 {
		t.Errorf("no silent_drop when the control fails: %+v", out.Probes)
	}
}

// A silent group followed by a passing group: enumeration continues.
func TestSilentDrop_ThenPassingGroupContinues(t *testing.T) {
	g1, g2 := pqcGroupBatchIDs[0], pqcGroupBatchIDs[1]
	srv := newClassicalSrv(silentEdge(g1))
	s, ctx, out := testScan(t, srv, 60*time.Second)
	if r := s.run(ctx, pqRequest(g1)); r.kind != kFailed {
		t.Fatalf("silent group: kind=%v, want kFailed", r.kind)
	}
	if r := s.run(ctx, pqRequest(g2)); r.kind != kOK {
		t.Fatalf("next group: kind=%v cut=%q, want kOK", r.kind, r.cut)
	}
	if n := len(recordsWhere(out, func(p model.ProbeRecord) bool { return p.Reason == model.ReasonSilentDrop })); n != 1 {
		t.Errorf("silent_drop records = %d, want 1", n)
	}
}
