package tlsprobe

import (
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// pqLoad resets the first `resets` PQ offers and passes everything else (controls
// included): the peer only throttles under load, it tolerates PQ.
func pqLoad(resets int) func(i int, ch parsedWireClientHello) action {
	seen := 0
	return func(i int, ch parsedWireClientHello) action {
		if isPQOffer(ch) {
			seen++
			if seen <= resets {
				return resetNow()
			}
			return reply(serverHello13(ch.NamedGroups[0]))
		}
		return ctrlPass()
	}
}

func TestPQReset_ControlPasses_RepeatPasses_RecoveredNeverIntolerant(t *testing.T) {
	srv := newClassicalSrv(pqLoad(1))
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(0x11ec))
	if r.kind != kOK || r.retries != 1 {
		t.Fatalf("got kind=%v retries=%d, want recovered kOK retries=1", r.kind, r.retries)
	}
	if got := srv.clock.sleeps; len(got) != 1 || got[0] != quietGap {
		t.Errorf("sleeps = %v, want the 2s quiet gap before the control", got)
	}
	if len(srv.hellos) != 3 || !isPQOffer(srv.hellos[0]) || !isControl(srv.hellos[1]) || !isPQOffer(srv.hellos[2]) {
		t.Errorf("order must be offer, control, offer; got %d hellos", len(srv.hellos))
	}
	if bad := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusPQIntolerant }); len(bad) != 0 {
		t.Errorf("pq_intolerant must not be recorded: %+v", bad)
	}
	if s.pqIntolerant {
		t.Error("pqIntolerant must stay false")
	}
}

func TestPQReset_TwiceThenPass_RecoveredWithSecondControlAndUniformGap(t *testing.T) {
	srv := newClassicalSrv(pqLoad(2))
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(0x11ec))
	if r.kind != kOK || r.retries != 2 {
		t.Fatalf("got kind=%v retries=%d, want kOK retries=2", r.kind, r.retries)
	}
	// gap 2s, then uniform [4s,8s] with rand .5 = 6s.
	if got := srv.clock.sleeps; len(got) != 2 || got[0] != quietGap || got[1] != 6*time.Second {
		t.Errorf("sleeps = %v, want [2s 6s]", got)
	}
	if len(srv.hellos) != 5 {
		t.Fatalf("hellos = %d, want offer, control, offer, control, offer", len(srv.hellos))
	}
	for i, wantCtl := range []bool{false, true, false, true, false} {
		if isControl(srv.hellos[i]) != wantCtl {
			t.Errorf("hello %d control=%v, want %v", i, isControl(srv.hellos[i]), wantCtl)
		}
	}
}

// A third reset with both controls passing: pq_intolerant, one record per group.
func TestPQReset_ThirdResetBothControlsPass_PQIntolerantPerGroup(t *testing.T) {
	srv := newClassicalSrv(pqLoad(99))
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(0x11ec, 0x11eb, 0x11ed))
	if r.kind != kFailed || r.retries != 2 {
		t.Fatalf("got kind=%v retries=%d, want kFailed retries=2", r.kind, r.retries)
	}
	got := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusPQIntolerant })
	if len(got) != 3 {
		t.Fatalf("want 3 pq_intolerant records (one per group), got %+v", out.Probes)
	}
	for _, p := range got {
		if !p.PQ || p.Reason != model.ReasonPQIntolerant || p.Throttle != model.ThrottlePQResetControlPassed || p.Group == "" {
			t.Errorf("bad pq_intolerant record: %+v", p)
		}
	}
	if !s.pqIntolerant {
		t.Error("pqIntolerant must be established")
	}
}

// Once pq_intolerant is established, later PQ offers use one reset check with one
// passing control instead of the full ladder.
func TestPQReset_AfterIntolerantEstablished_SingleCheck(t *testing.T) {
	srv := newClassicalSrv(pqLoad(99))
	s, ctx, out := testScan(t, srv, 60*time.Second)
	s.run(ctx, pqRequest(0x11ec))
	hellos, sleeps := len(srv.hellos), len(srv.clock.sleeps)
	r := s.run(ctx, pqRequest(0x0201))
	if r.kind != kFailed {
		t.Fatalf("kind = %v, want kFailed", r.kind)
	}
	if d := len(srv.hellos) - hellos; d != 2 {
		t.Errorf("second PQ group used %d hellos, want 2 (offer + one control)", d)
	}
	if len(srv.clock.sleeps) != sleeps {
		t.Errorf("single check must not sleep: %v", srv.clock.sleeps)
	}
	if n := len(recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusPQIntolerant })); n != 2 {
		t.Errorf("want 2 pq_intolerant records, got %d", n)
	}
}

// The control fails -> closed_by_peer, never pq_intolerant. PQ controls get the
// same second try as the classical control.
func TestPQReset_ControlFails_ClosedByPeer(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return resetNow() })
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(0x11ec))
	if r.kind != kCut || r.cut != model.ReasonPeerClosedMidScan {
		t.Fatalf("got kind=%v cut=%q, want kCut peer_closed_mid_scan", r.kind, r.cut)
	}
	if len(srv.hellos) != 3 {
		t.Errorf("hellos = %d, want offer + control twice", len(srv.hellos))
	}
	if cl := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusClosedByPeer && !p.Control }); len(cl) != 1 {
		t.Fatalf("want one closed_by_peer record, got %+v", out.Probes)
	}
}

func TestPQReset_SecondControlFails_ClosedByPeer(t *testing.T) {
	controls := 0
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		if isControl(ch) {
			controls++
			if controls <= 1 {
				return ctrlPass()
			}
			return resetNow()
		}
		return resetNow()
	})
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(0x11ec))
	if r.kind != kCut || r.cut != model.ReasonPeerClosedMidScan {
		t.Fatalf("got kind=%v cut=%q, want kCut peer_closed_mid_scan", r.kind, r.cut)
	}
	if bad := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusPQIntolerant }); len(bad) != 0 {
		t.Errorf("pq_intolerant requires both controls to pass: %+v", bad)
	}
}

// Waiting budget shorter than the PQ gap: partial(stage, budget_exhausted).
func TestPQReset_BudgetShorterThanGap_BudgetExhausted(t *testing.T) {
	srv := newClassicalSrv(pqLoad(99))
	// 10s target timeout -> 5s waiting budget: 2s gap leaves 3s < the 4s minimum gap.
	s, ctx, out := testScan(t, srv, 10*time.Second)
	r := s.run(ctx, pqRequest(0x11ec))
	if r.kind != kCut || r.cut != model.ReasonBudgetExhausted {
		t.Fatalf("got kind=%v cut=%q, want kCut budget_exhausted", r.kind, r.cut)
	}
	cut := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Reason == model.ReasonBudgetExhausted })
	if len(cut) != 1 || cut[0].Throttle != model.ThrottlePQResetControlPassed {
		t.Fatalf("cut record must carry the PQ throttle evidence: %+v", out.Probes)
	}
	if c := model.Classify("tcp", out.Probes); c.Class != model.ClassPartial || c.Reason != model.ReasonBudgetExhausted {
		t.Errorf("class = %+v, want partial/budget_exhausted", c)
	}
}
