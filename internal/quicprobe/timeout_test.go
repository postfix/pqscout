package quicprobe

import (
	"context"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// --timeout is the escalation base: the retry runs at 2x the configured timeout, not a fixed 10 s.
func TestSetProbeTimeoutScalesEscalatedRetry(t *testing.T) {
	g := quietGap
	quietGap = 5 * time.Millisecond
	t.Cleanup(func() { quietGap = g })
	addr := startMockQUICServer(t, mockQUICServerCfg{silent: true, stats: &mockQUICStats{}})
	spy := &spyDial{}
	p := NewProber(nil)
	p.SetProbeTimeout(150 * time.Millisecond)
	if p.ProbeTimeout() != 150*time.Millisecond {
		t.Fatalf("ProbeTimeout = %v", p.ProbeTimeout())
	}
	var out model.EndpointResult
	out.Target = quicTarget
	p.Probe(context.Background(), spy.fn(addr, 60*time.Millisecond), quicTarget, &out)
	if spy.dials.Load() < 2 {
		t.Fatalf("dials = %d, want a retry", spy.dials.Load())
	}
	spy.mu.Lock()
	got := spy.last[1]
	spy.mu.Unlock()
	if got < 250*time.Millisecond || got > 320*time.Millisecond {
		t.Fatalf("retry deadline = %v, want about 2x150ms", got)
	}
}

// The quiet gap is charged against the shared waiting budget (half the target deadline).
func TestQuietGapIsCappedByRemainingBudget(t *testing.T) {
	var gaps []time.Duration
	g, s, j := quietGap, gapSleep, gapJitter
	quietGap = 10 * time.Second
	gapJitter = func(max time.Duration) time.Duration { return max }
	gapSleep = func(_ context.Context, d time.Duration) error { gaps = append(gaps, d); return nil }
	t.Cleanup(func() { quietGap, gapSleep, gapJitter = g, s, j })
	addr := startMockQUICServer(t, mockQUICServerCfg{silent: true, stats: &mockQUICStats{}})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	p := NewProber(nil)
	p.SetProbeTimeout(50 * time.Millisecond)
	var out model.EndpointResult
	out.Target = quicTarget
	p.Probe(ctx, makeUDPDial(addr, 50*time.Millisecond), quicTarget, &out)
	if len(gaps) == 0 {
		t.Fatal("no quiet gap slept")
	}
	if len(gaps) != 1 || gaps[0] > 4*time.Second || gaps[0] < 3*time.Second {
		t.Fatalf("gaps = %v, want one gap capped at the 4s budget (half of 8s)", gaps)
	}
}
