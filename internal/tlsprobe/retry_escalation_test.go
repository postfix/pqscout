package tlsprobe

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls"
)

func ms(d time.Duration) time.Duration { return d.Round(time.Millisecond) }

// Silent edge whose control also fails (silent-drop rule: base retry + one control, then
// escalation): 5, 5, control 5, then 10 and 20 s; full-jitter sleeps [0,2s), [0,2s), [0,4s).
func TestEscalation_IOTimeout_5_10_20_ThenCut(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return silence() })
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kCut || r.cut != model.ReasonIOTimeout || r.retries != 3 {
		t.Fatalf("got kind=%v cut=%q retries=%d, want kCut io_timeout retries=3 (base retry + 2 escalations)", r.kind, r.cut, r.retries)
	}
	if want := durations(5, 5, 5, 10, 20); !equalDur(srv.ioTimeouts, want) {
		t.Errorf("I/O timeouts = %v, want %v", srv.ioTimeouts, want)
	}
	if want := durations(1, 1, 2); !equalDur(srv.clock.sleeps, want) {
		t.Errorf("sleeps = %v, want [1s 1s 2s] (rand .5 of [0,2s), [0,2s), [0,4s))", srv.clock.sleeps)
	}
	rec := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusTimeout })
	if len(rec) != 1 || rec[0].Reason != model.ReasonIOTimeout || !rec[0].Connected {
		t.Fatalf("want one timeout/io_timeout record, got %+v", out.Probes)
	}
	if srv.retryDials != 4 {
		t.Errorf("retry-marked dials = %d, want 4", srv.retryDials)
	}
}

func equalDur(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestEscalation_TimeoutThenSuccess_RecoveredWithRetryCount(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		if i == 0 {
			return silence()
		}
		return reply(serverHello13(0x001d))
	})
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kOK || r.retries != 1 || r.evidence != "retries=1" {
		t.Fatalf("got kind=%v retries=%d evidence=%q, want kOK retries=1", r.kind, r.retries, r.evidence)
	}
	if want := durations(5, 10); len(srv.ioTimeouts) != 1 || srv.ioTimeouts[0] != want[0] {
		t.Errorf("I/O timeouts = %v, want [5s]", srv.ioTimeouts)
	}
}

// Remaining target timeout under the 5 s base: the retry is skipped and the cut is
// target_timeout; the class table turns it into n/a (ok=0) without throttle evidence.
func TestEscalation_RemainingBelowBase_SkipsRetry(t *testing.T) {
	for _, hard := range []time.Duration{8 * time.Second, 3 * time.Second} {
		t.Run(fmt.Sprint(hard), func(t *testing.T) {
			srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return silence() })
			s, ctx, out := testScan(t, srv, hard)
			r := s.run(ctx, classicalRequest())
			if r.kind != kCut || r.cut != model.ReasonTargetTimeout {
				t.Fatalf("got kind=%v cut=%q, want kCut target_timeout", r.kind, r.cut)
			}
			if len(srv.hellos) != 1 || len(srv.clock.sleeps) != 0 {
				t.Errorf("retry must be skipped: hellos=%d sleeps=%v", len(srv.hellos), srv.clock.sleeps)
			}
			if c := model.Classify("tcp", out.Probes); c.Class != model.ClassNA || c.Reason != model.ReasonTargetTimeout {
				t.Errorf("class = %+v, want n/a with target_timeout", c)
			}
		})
	}
}

// A retry timeout never exceeds the remaining target timeout: 5, 10, then the 5 s left.
func TestEscalation_TimeoutCappedByRemainingTarget(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return silence() })
	srv.clock.randV = 0
	s, ctx, _ := testScan(t, srv, 20*time.Second)
	r := s.run(ctx, classicalRequest())
	if want := durations(5, 5, 5, 5); !equalDur(srv.ioTimeouts, want) { // base, base retry, control, escalation capped to the 5 s left
		t.Fatalf("I/O timeouts = %v, want %v", srv.ioTimeouts, want)
	}
	if r.kind != kCut {
		t.Errorf("kind = %v, want kCut", r.kind)
	}
	if srv.clock.elapsed() > 20*time.Second {
		t.Errorf("elapsed %v exceeds the 20s target timeout", srv.clock.elapsed())
	}
}

// The waiting budget is spent on sleeps only: a drained budget ends the stage.
func TestEscalation_BudgetExhausted(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return silence() })
	srv.clock.randV = 0.999
	s, ctx, out := testScan(t, srv, 60*time.Second)
	s.budget = time.Second // first sleep is capped at 1s, the second finds nothing left
	r := s.run(ctx, classicalRequest())
	if r.kind != kCut || r.cut != model.ReasonBudgetExhausted {
		t.Fatalf("got kind=%v cut=%q, want kCut budget_exhausted", r.kind, r.cut)
	}
	if want := durations(1); !equalDur(srv.clock.sleeps, want) {
		t.Errorf("sleeps = %v, want [1s] (min(draw, remaining budget))", srv.clock.sleeps)
	}
	if rec := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Reason == model.ReasonBudgetExhausted }); len(rec) != 1 {
		t.Errorf("want one budget_exhausted record: %+v", out.Probes)
	}
}

// Probe I/O does not touch the waiting budget (accounting rule).
func TestEscalation_IOTimeDoesNotConsumeWaitingBudget(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return silence() })
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	before := s.budget
	s.run(ctx, classicalRequest())
	if spent := before - s.budget; spent != srv.clock.waited() {
		t.Errorf("budget spent %v, sleeps total %v: only sleeps are charged", spent, srv.clock.waited())
	}
}

func connTimeout(c *fakeClock) error {
	c.advance(5 * time.Second)
	return &net.OpError{Op: "dial", Err: timeoutErr{}}
}

// First-ever connect timeout is retried once at the base timeout: 5 s + jitter <= 1 s + 5 s.
func TestConnectTimeout_FirstEverRetriedOnce(t *testing.T) {
	srv := newClassicalSrv(nil)
	srv.clock.randV = 0.999
	srv.dialErr = func(i int) error { return connTimeout(srv.clock) }
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kCut || r.cut != model.ReasonConnectTimeout {
		t.Fatalf("got kind=%v cut=%q, want kCut connect_timeout", r.kind, r.cut)
	}
	if srv.dials != 2 {
		t.Errorf("dials = %d, want 2 (once retried)", srv.dials)
	}
	if e := srv.clock.elapsed(); e > 11*time.Second || e < 10*time.Second {
		t.Errorf("elapsed = %v, want 5s + jitter(<=1s) + 5s", e)
	}
	if c := model.Classify("tcp", out.Probes); c.Class != model.ClassUnreachable {
		t.Errorf("class = %+v, want unreachable", c)
	}
}

func TestConnectTimeout_FirstEverRetrySucceeds(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return reply(serverHello13(0x001d)) })
	srv.dialErr = func(i int) error {
		if i == 0 {
			return connTimeout(srv.clock)
		}
		return nil
	}
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	if r := s.run(ctx, classicalRequest()); r.kind != kOK {
		t.Fatalf("kind = %v, want kOK", r.kind)
	}
}

// After a connection was established, connect timeouts follow the 2-retry sequence.
func TestConnectTimeout_AfterConnected_TwoRetries(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return reply(serverHello13(0x001d)) })
	srv.dialErr = func(i int) error {
		if i == 0 {
			return nil
		}
		return connTimeout(srv.clock)
	}
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	s.run(ctx, classicalRequest()) // establishes a connection
	srv.mu.Lock()
	srv.dials = 0
	srv.dialErr = func(i int) error { return connTimeout(srv.clock) }
	srv.mu.Unlock()
	r := s.run(ctx, classicalRequest())
	if r.kind != kCut || r.cut != model.ReasonConnectTimeout || srv.dials != 3 {
		t.Fatalf("got kind=%v cut=%q dials=%d, want kCut connect_timeout after 3 dials", r.kind, r.cut, srv.dials)
	}
}

func throttleErr() error {
	return fmt.Errorf("%w: smtp greeting code 421", starttls.ErrTransientThrottle)
}

// 421/BYE is throttle evidence: backoff with escalation, then throttle_exhausted.
func TestThrottle421_BackoffThenExhausted_PartialWithEvidence(t *testing.T) {
	srv := newClassicalSrv(nil)
	srv.dialErr = func(i int) error { return throttleErr() }
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kCut || r.cut != model.ReasonThrottleExhausted || srv.dials != 3 {
		t.Fatalf("got kind=%v cut=%q dials=%d, want kCut throttle_exhausted after 3 dials", r.kind, r.cut, srv.dials)
	}
	if want := durations(1, 2); !equalDur(srv.clock.sleeps, want) {
		t.Errorf("sleeps = %v, want [1s 2s]", srv.clock.sleeps)
	}
	rec := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusThrottled })
	if len(rec) != 1 || rec[0].Throttle != model.ThrottleBye421 || rec[0].Reason != model.ReasonThrottleExhausted {
		t.Fatalf("want one throttled record with 421_bye evidence: %+v", out.Probes)
	}
	if c := model.Classify("tcp", out.Probes); c.Class != model.ClassPartial {
		t.Errorf("class = %+v, want partial (service exists, could not be scanned)", c)
	}
}

func TestThrottle421_RecoversOnLaterRetry(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return reply(serverHello13(0x001d)) })
	srv.dialErr = func(i int) error {
		if i < 2 {
			return throttleErr()
		}
		return nil
	}
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kOK || r.retries != 2 {
		t.Fatalf("got kind=%v retries=%d, want recovered kOK retries=2", r.kind, r.retries)
	}
}

// Never retry unsupported; unsupported STARTTLS and garbage are recorded once.
func TestUnsupportedIsNeverRetried(t *testing.T) {
	srv := newClassicalSrv(nil)
	srv.dialErr = func(i int) error { return fmt.Errorf("%w: no STARTTLS", starttls.ErrSTARTTLSUnsupported) }
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, classicalRequest())
	if r.kind != kFailed || srv.dials != 1 || len(srv.clock.sleeps) != 0 {
		t.Fatalf("got kind=%v dials=%d sleeps=%v, want one dial and no sleep", r.kind, srv.dials, srv.clock.sleeps)
	}
	if rec := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusUnsupported }); len(rec) != 1 {
		t.Errorf("want one unsupported record: %+v", out.Probes)
	}
	srv2 := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return reply([]byte("SSH-2.0-OpenSSH_9.6\r\n")) })
	s2, ctx2, out2 := testScan(t, srv2, 60*time.Second)
	r2 := s2.run(ctx2, classicalRequest())
	if r2.kind != kProto || len(srv2.hellos) != 1 {
		t.Fatalf("garbage: kind=%v hellos=%d, want kProto after one hello", r2.kind, len(srv2.hellos))
	}
	if rec := recordsWhere(out2, func(p model.ProbeRecord) bool {
		return p.Status == model.StatusUnsupported && p.Reason == model.ReasonUnsupportedService
	}); len(rec) != 1 {
		t.Errorf("garbage must be unsupported/unsupported_service: %+v", out2.Probes)
	}
}

// Pinned worked table, classical all-timeout path with a failing control: 5 + 2 + 5
// (base retry) + 5 (control) + 2 + 10 + 4 + 20 = 53 s with waiting at most 8 s.
func TestWorstCase_ClassicalTimeouts_Pinned(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return silence() })
	srv.clock.randV = 0.999
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	s.run(ctx, classicalRequest())
	if e := srv.clock.elapsed(); e > 53*time.Second || e < 52*time.Second {
		t.Errorf("elapsed = %v, want about 53s", ms(e))
	}
	if w := srv.clock.waited(); w > 8*time.Second {
		t.Errorf("waited = %v, want <= 8s", w)
	}
}

// Pinned worked table, PQ ladder with every probe answering just inside its timeout:
// 5 + 2 + 5 + 10 + 5 + 8 + 20 = 55 s <= 60 s hard cap; waiting <= 14 s.
func TestWorstCase_PQLadder_Pinned(t *testing.T) {
	ctrl := 0
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		switch {
		case isControl(ch):
			ctrl++
			return action{kind: actReply, data: serverHello13(0x001d), delay: 4900 * time.Millisecond}
		case i == 0:
			return action{kind: actReset, delay: 4900 * time.Millisecond}
		case i == 2:
			return action{kind: actReset, delay: 9900 * time.Millisecond}
		}
		return action{kind: actReset, delay: 19900 * time.Millisecond}
	})
	srv.clock.randV = 0.999
	s, ctx, out := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(0x11ec))
	if r.kind != kFailed || len(recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusPQIntolerant })) != 1 {
		t.Fatalf("want pq_intolerant, got kind=%v %+v", r.kind, out.Probes)
	}
	if e := srv.clock.elapsed(); e > 55*time.Second || e < 54*time.Second {
		t.Errorf("elapsed = %v, want about 55s", ms(e))
	}
	if w := srv.clock.waited(); w > 10*time.Second {
		t.Errorf("waited = %v, want <= 10s without control retries", w)
	}
}

// Worst case with every control needing its second try: waiting stays <= 14 s and the
// hard cap still wins (the stage is cut instead of running past 60 s).
func TestWorstCase_PQLadderWithControlRetries_HardCapAndWaitingBound(t *testing.T) {
	ctrlTry := 0
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action {
		if isControl(ch) {
			ctrlTry++
			if ctrlTry%2 == 1 {
				return silence() // first try of each control times out after 5 s
			}
			return action{kind: actReply, data: serverHello13(0x001d), delay: 4900 * time.Millisecond}
		}
		return action{kind: actReset, delay: 4900 * time.Millisecond}
	})
	srv.clock.randV = 0.999
	s, ctx, _ := testScan(t, srv, 60*time.Second)
	r := s.run(ctx, pqRequest(0x11ec))
	if e := srv.clock.elapsed(); e > 60*time.Second {
		t.Errorf("elapsed = %v exceeds the 60s hard cap", ms(e))
	}
	if w := srv.clock.waited(); w > 14*time.Second {
		t.Errorf("waited = %v, want <= 14s", w)
	}
	if r.kind == kOK {
		t.Errorf("kind = kOK, want a cut or pq_intolerant")
	}
}

// The waiting budget is 50% of the target timeout (30 s of the default 60 s); without
// a deadline the default 30 s applies. No flag exists for it.
func TestWaitingBudget_HalfOfTargetTimeout(t *testing.T) {
	srv := newClassicalSrv(func(i int, ch parsedWireClientHello) action { return silence() })
	s, _, _ := testScan(t, srv, 60*time.Second)
	if s.budget != 30*time.Second {
		t.Errorf("budget = %v, want 30s", s.budget)
	}
	s2, _, _ := testScan(t, srv, 10*time.Second)
	if s2.budget != 5*time.Second {
		t.Errorf("budget = %v, want 5s", s2.budget)
	}
	p := NewProber(nil, "")
	p.env = srv.clock.env()
	s3 := p.newScan(context.Background(), srv.dial, model.Target{}, &model.EndpointResult{})
	if s3.budget != 30*time.Second {
		t.Errorf("budget without deadline = %v, want 30s", s3.budget)
	}
}
