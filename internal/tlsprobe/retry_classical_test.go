package tlsprobe

import (
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func newClassicalSrv(handler func(i int, ch parsedWireClientHello) action) *scripted {
	c := newFakeClock()
	c.randV = 0.5
	return &scripted{clock: c, handler: handler}
}

func ctrlPass() action { return reply(serverHello13(0x001d)) }

// Classical offer reset: gap, control, repeat once. Control passes and the repeat
// passes -> recovered ok with retries=1 and a throttle note, never rejected.
func TestClassicalReset_ControlAndRepeatPass_RecoveredOK(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		if i == 0 {
			return resetNow()
		}
		return ctrlPass()
	})
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kOK || r.retries != 1 {
		t.Fatalf("got kind=%v retries=%d, want kOK retries=1", r.kind, r.retries)
	}
	if !strings.Contains(r.evidence, "retries=1") || !strings.Contains(r.evidence, "throttle") {
		t.Errorf("evidence = %q, want retries=1 and a throttle note", r.evidence)
	}
	if got := srv.clock.sleeps; len(got) != 1 || got[0] != quietGap {
		t.Errorf("sleeps = %v, want exactly the 2s quiet gap", got)
	}
	if len(srv.hellos) != 3 || isControl(srv.hellos[0]) || !isControl(srv.hellos[1]) || isControl(srv.hellos[2]) {
		t.Errorf("hello order must be offer, control, offer; got %d hellos", len(srv.hellos))
	}
	if srv.retryDials != 2 {
		t.Errorf("retry-marked dials = %d, want 2 (control + repeat)", srv.retryDials)
	}
	if rej := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusRejected }); len(rej) != 0 {
		t.Errorf("recovered probe must not be rejected: %+v", rej)
	}
	if ctl := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Control && p.Status == model.StatusOK }); len(ctl) != 1 {
		t.Errorf("want one passing control record, got %+v", out.Probes)
	}
}

// Control passes, the repeated offer resets again -> rejected.
func TestClassicalReset_RepeatResetsAgain_Rejected(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		if isControl(ch) {
			return ctrlPass()
		}
		return resetNow()
	})
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kFailed {
		t.Fatalf("kind = %v, want kFailed", r.kind)
	}
	rej := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusRejected })
	if len(rej) != 1 || rej[0].Reason != model.ReasonHandshakeRejectedUnknownCause || rej[0].Throttle != model.ThrottleResetAfterControl {
		t.Fatalf("want one rejected record with reset_after_control evidence, got %+v", out.Probes)
	}
	if len(srv.hellos) != 3 {
		t.Errorf("hellos = %d, want offer, control, repeat", len(srv.hellos))
	}
}

// Control fails after the gap and again after one full-jitter sleep -> closed_by_peer.
func TestClassicalReset_ControlFailsTwice_ClosedByPeer(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return resetNow() })
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kCut || r.cut != model.ReasonPeerClosedMidScan {
		t.Fatalf("got kind=%v cut=%q, want kCut peer_closed_mid_scan", r.kind, r.cut)
	}
	cl := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusClosedByPeer && !p.Control })
	if len(cl) != 1 || cl[0].Reason != model.ReasonClosedByPeer {
		t.Fatalf("want one closed_by_peer record, got %+v", out.Probes)
	}
	if want := []time.Duration{quietGap, time.Second}; len(srv.clock.sleeps) != 2 || srv.clock.sleeps[0] != want[0] || srv.clock.sleeps[1] != want[1] {
		t.Errorf("sleeps = %v, want gap 2s then full-jitter(attempt 1, rand .5) = 1s", srv.clock.sleeps)
	}
	if len(srv.hellos) != 3 {
		t.Errorf("hellos = %d, want offer + control twice", len(srv.hellos))
	}
}

// Control fails first, passes after the backoff -> resume, recovered ok.
func TestClassicalReset_ControlFailsThenPasses_Recovered(t *testing.T) {
	controls := 0
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		switch {
		case isControl(ch):
			controls++
			if controls == 1 {
				return resetNow()
			}
			return ctrlPass()
		case i == 0:
			return resetNow()
		}
		return ctrlPass()
	})
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kOK || r.retries != 1 {
		t.Fatalf("got kind=%v retries=%d, want recovered kOK retries=1", r.kind, r.retries)
	}
	if srv.clock.waited() != quietGap+time.Second {
		t.Errorf("waited = %v, want gap + jitter", srv.clock.waited())
	}
}

// A control probe that answers with a fatal alert passes: the peer is a TLS server.
func TestClassicalReset_ControlAlertCountsAsPass(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		switch {
		case isControl(ch):
			return alertRec(40)
		case i == 0:
			return resetNow()
		}
		return ctrlPass()
	})
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kOK {
		t.Fatalf("kind = %v, want kOK (control alert is a pass)", r.kind)
	}
	if ctl := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Control && p.Status == model.StatusOK }); len(ctl) != 1 {
		t.Errorf("want one passing control record, got %+v", out.Probes)
	}
}

// A clean EOF is not retried. One immediate control probe tells a peer that closes
// this offer (rejected) from a peer that closes everything (closed_by_peer).
func TestClassicalEOF_ControlPasses_Rejected(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		if isControl(ch) {
			return ctrlPass()
		}
		return eofNow()
	})
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kFailed || len(srv.hellos) != 2 || len(srv.clock.sleeps) != 0 {
		t.Fatalf("kind=%v hellos=%d sleeps=%v, want kFailed after offer + one control, no sleep", r.kind, len(srv.hellos), srv.clock.sleeps)
	}
	rej := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusRejected })
	if len(rej) != 1 || rej[0].Reason != model.ReasonHandshakeRejectedUnknownCause {
		t.Fatalf("want one rejected record, got %+v", out.Probes)
	}
}

func TestClassicalEOF_ControlFails_ClosedByPeer(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return eofNow() })
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kCut || r.cut != model.ReasonPeerClosedMidScan {
		t.Fatalf("got kind=%v cut=%q, want kCut peer_closed_mid_scan", r.kind, r.cut)
	}
	cl := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusClosedByPeer && !p.Control })
	if len(cl) != 1 || cl[0].Reason != model.ReasonClosedByPeer {
		t.Fatalf("want one closed_by_peer record, got %+v", out.Probes)
	}
}

// close_notify with no data is a clean close like EOF.
func TestClassicalCloseNotify_ControlPasses_Rejected(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return reply(buildWireAlert(1, 0)) })
	s, ctx, out := testScan(t, srv, 60*time.Second)
	// the control also answers close_notify: that is still a TLS peer, so it passes.
	r := s.run(ctx, classicalRequest())
	if r.kind != kFailed {
		t.Fatalf("kind = %v, want kFailed (control passed, offer closed)", r.kind)
	}
	if rej := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusRejected }); len(rej) != 1 {
		t.Fatalf("want one rejected record, got %+v", out.Probes)
	}
}
