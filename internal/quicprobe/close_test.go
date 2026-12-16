package quicprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// spyDial wraps makeUDPDial: it counts dials and records the deadline (relative to
// now) each connection was last given, so tests can see timeout escalation.
type spyDial struct {
	dials atomic.Int32
	mu    sync.Mutex
	last  []time.Duration
}

type spyConn struct {
	net.Conn
	idx int
	spy *spyDial
}

func (c *spyConn) SetDeadline(t time.Time) error {
	c.spy.mu.Lock()
	c.spy.last[c.idx] = time.Until(t)
	c.spy.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (s *spyDial) fn(addr string, base time.Duration) model.DialFunc {
	inner := makeUDPDial(addr, base)
	return func(ctx context.Context) (net.Conn, error) {
		c, err := inner(ctx)
		if err != nil {
			return nil, err
		}
		s.dials.Add(1)
		s.mu.Lock()
		s.last = append(s.last, 0)
		idx := len(s.last) - 1
		s.mu.Unlock()
		return &spyConn{Conn: c, idx: idx, spy: s}, nil
	}
}

// fastRetry shrinks the quiet gap and sets the default escalation base to escalated/2
// (so the retry timeout is escalated) so retry tests stay quick.
func fastRetry(t *testing.T, escalated time.Duration) {
	t.Helper()
	g, e := quietGap, defaultBase
	quietGap, defaultBase = 5*time.Millisecond, escalated/2
	t.Cleanup(func() { quietGap, defaultBase = g, e })
}

var quicTarget = model.Target{Host: "127.0.0.1", Port: 443, Protocol: model.ProtocolQUIC, SNI: "quic.example.test"}

func probeQUIC(t *testing.T, cfg mockQUICServerCfg, base time.Duration) (model.EndpointResult, *mockQUICStats) {
	t.Helper()
	cfg.stats = &mockQUICStats{}
	if cfg.tlsCfg == nil {
		cert, _ := generateTestCert(t, "quic.example.test")
		cfg.tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			NextProtos: []string{"h3"},
		}
	}
	addr := startMockQUICServer(t, cfg)
	var out model.EndpointResult
	out.Target = quicTarget
	NewProber(nil).Probe(context.Background(), makeUDPDial(addr, base), quicTarget, &out)
	return out, cfg.stats
}

func wantSingleProbe(t *testing.T, out model.EndpointResult, st model.ProbeStatus, reason model.Reason) model.ProbeRecord {
	t.Helper()
	if len(out.Probes) != 1 {
		t.Fatalf("want exactly 1 probe record, got %+v", out.Probes)
	}
	p := out.Probes[0]
	if p.Status != st || p.Reason != reason {
		t.Fatalf("probe = %s/%s, want %s/%s (evidence %q)", p.Status, p.Reason, st, reason, p.Evidence)
	}
	if !model.ValidReason(p.Reason) {
		t.Fatalf("reason %q not in the enum", p.Reason)
	}
	return p
}

// QUIC mapping row: close 0x128 / alert 40, 70, 120 -> rejected, cause unknown.
func TestQUICClassify_TLSAlertCloseIsRejectedUnknownCause(t *testing.T) {
	for _, tc := range []struct {
		code  uint64
		alert string
	}{{0x128, "alert 40"}, {0x146, "alert 70"}, {0x178, "alert 120"}} {
		out, stats := probeQUIC(t, mockQUICServerCfg{closeCode: tc.code}, 300*time.Millisecond)
		p := wantSingleProbe(t, out, model.StatusRejected, model.ReasonHandshakeRejectedUnknownCause)
		if !strings.Contains(p.Evidence, hexOf(tc.code)) || !strings.Contains(p.Evidence, tc.alert) {
			t.Fatalf("evidence %q lacks raw code %#x or %q", p.Evidence, tc.code, tc.alert)
		}
		low := strings.ToLower(p.Evidence)
		for _, bad := range []string{"pq rejected", "http/3", "fingerprint"} {
			if strings.Contains(low, bad) {
				t.Fatalf("evidence %q must not claim %q", p.Evidence, bad)
			}
		}
		if stats.attempts.Load() != 1 {
			t.Fatalf("alert close must not be retried, attempts=%d", stats.attempts.Load())
		}
		model.ApplyClassification(&out)
		if out.EndpointClass != model.ClassNA || out.Diagnostic == nil || out.Diagnostic.Reason != model.ReasonHandshakeRejectedUnknownCause {
			t.Fatalf("class=%q diag=%+v, want n/a with handshake_rejected_unknown_cause", out.EndpointClass, out.Diagnostic)
		}
	}
}

func hexOf(v uint64) string { return fmt.Sprintf("0x%x", v) }

// QUIC mapping row: CONNECTION_REFUSED 0x2 and INTERNAL_ERROR 0x1 persist -> one escalation retry, then rejected.
func TestQUICClassify_ThrottleCloseRetriedOnceThenRejected(t *testing.T) {
	for _, code := range []uint64{0x2, 0x1} {
		fastRetry(t, 300*time.Millisecond)
		out, stats := probeQUIC(t, mockQUICServerCfg{closeCode: code}, 300*time.Millisecond)
		p := wantSingleProbe(t, out, model.StatusRejected, model.ReasonHandshakeRejectedUnknownCause)
		if !strings.Contains(p.Evidence, "code="+hexOf(code)) || !strings.Contains(p.Evidence, "retries=1") {
			t.Fatalf("evidence %q lacks raw code %#x or retries=1", p.Evidence, code)
		}
		if stats.attempts.Load() != 2 {
			t.Fatalf("attempts = %d, want 2 (first + one escalation retry)", stats.attempts.Load())
		}
	}
}

// Throttle close that clears on the retry -> ok with the retry count, graded.
func TestQUICClassify_ThrottleCloseRecoversOnRetry(t *testing.T) {
	fastRetry(t, 500*time.Millisecond)
	out, _ := probeQUIC(t, mockQUICServerCfg{closeCode: 0x2, closeFirstN: 1}, 500*time.Millisecond)
	if len(out.Probes) == 0 || out.Probes[0].Status != model.StatusOK || !strings.Contains(out.Probes[0].Evidence, "retries=1") {
		t.Fatalf("first probe must be ok with retries=1, got %+v", out.Probes)
	}
	model.ApplyClassification(&out)
	if out.EndpointClass != model.ClassGraded {
		t.Fatalf("class = %q, want graded", out.EndpointClass)
	}
}

// DEFAULT row: any other CONNECTION_CLOSE -> rejected with the raw code; one test case per code family.
func TestQUICClassify_DefaultRowKeepsRawCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  mockQUICServerCfg
		want string
	}{
		{"protocol_violation", mockQUICServerCfg{closeCode: 0xa}, "code=0xa"},
		{"invalid_token", mockQUICServerCfg{closeCode: 0xb}, "code=0xb"},
		{"other_alert_80", mockQUICServerCfg{closeCode: 0x150}, "alert 80"},
		{"application", mockQUICServerCfg{closeCode: 0x10c, closeApp: true}, "application"},
		// 0x128 in an application close is NOT a TLS alert.
		{"application_0x128", mockQUICServerCfg{closeCode: 0x128, closeApp: true}, "application"},
	} {
		out, _ := probeQUIC(t, tc.cfg, 300*time.Millisecond)
		p := wantSingleProbe(t, out, model.StatusRejected, model.ReasonHandshakeRejectedUnknownCause)
		if !strings.Contains(p.Evidence, tc.want) || !strings.Contains(p.Evidence, hexOf(tc.cfg.closeCode)) {
			t.Fatalf("%s: evidence %q lacks %q and raw code", tc.name, p.Evidence, tc.want)
		}
		if tc.cfg.closeApp && strings.Contains(p.Evidence, "alert") {
			t.Fatalf("%s: application close must not be decoded as a TLS alert: %q", tc.name, p.Evidence)
		}
		model.ApplyClassification(&out)
		if out.EndpointClass != model.ClassNA {
			t.Fatalf("%s: class = %q, want n/a", tc.name, out.EndpointClass)
		}
	}
}

// QUIC mapping row: QUIC reply without completed handshake / VN / Retry loop / stateless reset -> unsupported "QUIC detected".
func TestQUICClassify_QUICDetectedWithoutHandshake(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  mockQUICServerCfg
	}{
		{"version_negotiation", mockQUICServerCfg{versionNeg: true}},
		{"stateless_reset", mockQUICServerCfg{reset: true}},
		{"retry_without_follow_up", mockQUICServerCfg{alwaysRetry: true}},
		{"reply_without_handshake", mockQUICServerCfg{garbage: true}},
	} {
		fastRetry(t, 300*time.Millisecond)
		out, stats := probeQUIC(t, tc.cfg, 150*time.Millisecond)
		wantSingleProbe(t, out, model.StatusUnsupported, model.ReasonQUICDetected)
		if stats.attempts.Load() != 1 {
			t.Fatalf("%s: unsupported must not be retried, attempts=%d", tc.name, stats.attempts.Load())
		}
		model.ApplyClassification(&out)
		if out.EndpointClass != model.ClassNA || out.Error == nil || !strings.Contains(out.Error.Message, "QUIC detected") {
			t.Fatalf("%s: class=%q err=%+v, want n/a with \"QUIC detected\"", tc.name, out.EndpointClass, out.Error)
		}
	}
}

// Silence: timeout(io) retried once at the escalated timeout after the quiet gap, then unconfirmed.
func TestQUICClassify_SilenceRetriedAtEscalatedTimeoutThenUnconfirmed(t *testing.T) {
	fastRetry(t, 400*time.Millisecond)
	cfg := mockQUICServerCfg{silent: true, stats: &mockQUICStats{}}
	addr := startMockQUICServer(t, cfg)
	spy := &spyDial{}
	var out model.EndpointResult
	out.Target = quicTarget
	NewProber(nil).Probe(context.Background(), spy.fn(addr, 60*time.Millisecond), quicTarget, &out)

	p := wantSingleProbe(t, out, model.StatusTimeout, model.ReasonIOTimeout)
	if !strings.Contains(p.Evidence, "retries=1") {
		t.Fatalf("evidence %q lacks retries=1", p.Evidence)
	}
	if spy.dials.Load() != 2 {
		t.Fatalf("dials = %d, want 2 (first + one escalated retry)", spy.dials.Load())
	}
	spy.mu.Lock()
	got := spy.last[1]
	spy.mu.Unlock()
	if got < 300*time.Millisecond {
		t.Fatalf("retry deadline = %v, want about the escalated 400ms", got)
	}
	model.ApplyClassification(&out)
	if out.EndpointClass != model.ClassUnconfirmed || out.Reachability != model.ReachUnconfirmed {
		t.Fatalf("class=%q reach=%q, want unconfirmed", out.EndpointClass, out.Reachability)
	}
	if out.Error == nil || !strings.Contains(out.Error.Message, "inconclusive") {
		t.Fatalf("error = %+v, want inconclusive wording", out.Error)
	}
}

// Silence on the first attempt that answers on the escalated retry -> ok with retries=1.
func TestQUICClassify_SilenceRecoversOnEscalatedRetry(t *testing.T) {
	fastRetry(t, 2*time.Second)
	out, _ := probeQUIC(t, mockQUICServerCfg{silent: true, silentFirstN: 1}, 100*time.Millisecond)
	if len(out.Probes) == 0 || out.Probes[0].Status != model.StatusOK || !strings.Contains(out.Probes[0].Evidence, "retries=1") {
		t.Fatalf("want first probe ok with retries=1, got %+v", out.Probes)
	}
}

// Remaining target timeout shorter than the base probe timeout -> retry skipped.
func TestQUICClassify_RetrySkippedWhenTargetTimeoutTooShort(t *testing.T) {
	fastRetry(t, 400*time.Millisecond)
	cfg := mockQUICServerCfg{silent: true, stats: &mockQUICStats{}}
	addr := startMockQUICServer(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var out model.EndpointResult
	out.Target = quicTarget
	p := NewProber(nil)
	p.SetProbeTimeout(3 * time.Second) // more than the 2s left of the target timeout
	p.Probe(ctx, makeUDPDial(addr, 60*time.Millisecond), quicTarget, &out)
	wantSingleProbe(t, out, model.StatusTimeout, model.ReasonIOTimeout)
	if cfg.stats.attempts.Load() != 1 {
		t.Fatalf("attempts = %d, want 1 (retry skipped: remaining target timeout < base timeout)", cfg.stats.attempts.Load())
	}
}

// ECONNREFUSED on the connected UDP socket -> refused / port_closed -> unreachable. No retry.
func TestQUICClassify_ECONNREFUSEDIsPortClosed(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close() // nothing listens: the kernel answers ICMP port unreachable
	spy := &spyDial{}
	var out model.EndpointResult
	out.Target = quicTarget
	NewProber(nil).Probe(context.Background(), spy.fn(addr, 500*time.Millisecond), quicTarget, &out)
	wantSingleProbe(t, out, model.StatusRefused, model.ReasonPortClosed)
	if spy.dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1 (refused is not retried)", spy.dials.Load())
	}
	model.ApplyClassification(&out)
	if out.EndpointClass != model.ClassUnreachable {
		t.Fatalf("class = %q, want unreachable", out.EndpointClass)
	}
}

// F: a PQ-capable server answers the PQ offers; a classical-only server answers the
// PQ-only offers with alert 40 (0x128). Confirms OUR client's wire behaviour only.
func TestQUICProbe_PQOfferVersusClassicalOfferRecords(t *testing.T) {
	cert, pool := generateTestCert(t, "quic.example.test")
	run := func(curves []tls.CurveID) model.EndpointResult {
		addr := startMockQUICServer(t, mockQUICServerCfg{tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			NextProtos: []string{"h3"}, CurvePreferences: curves,
		}})
		var out model.EndpointResult
		out.Target = quicTarget
		NewProber(pool).Probe(context.Background(), makeUDPDial(addr, 500*time.Millisecond), quicTarget, &out)
		return out
	}

	hybrid := run([]tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519})
	if hybrid.Probes[0].Status != model.StatusOK || !hybrid.Probes[0].PQ || hybrid.Probes[0].Group != "X25519MLKEM768" {
		t.Fatalf("hybrid stage 1 = %+v, want ok PQ X25519MLKEM768", hybrid.Probes[0])
	}
	for _, p := range hybrid.Probes {
		if p.Status == model.StatusPQIntolerant {
			t.Fatalf("hybrid server must never be recorded pq_intolerant: %+v", p)
		}
	}

	classical := run([]tls.CurveID{tls.X25519})
	if classical.Probes[0].Status != model.StatusOK || classical.Probes[0].PQ || classical.Probes[0].Group != "X25519" {
		t.Fatalf("classical stage 1 = %+v, want ok non-PQ X25519", classical.Probes[0])
	}
	rejected := 0
	for _, p := range classical.Probes[1:] {
		if !p.PQ || p.Status != model.StatusRejected || p.Reason != model.ReasonHandshakeRejectedUnknownCause || !strings.Contains(p.Evidence, "alert 40") {
			t.Fatalf("PQ-only offer to classical server = %+v, want rejected/unknown cause with alert 40", p)
		}
		rejected++
	}
	if rejected != len(stage2QUICPQCCurves) {
		t.Fatalf("rejected PQ probes = %d, want %d", rejected, len(stage2QUICPQCCurves))
	}
	model.ApplyClassification(&classical)
	if classical.EndpointClass != model.ClassGraded {
		t.Fatalf("classical class = %q, want graded (a classical success does not claim PQ is absent)", classical.EndpointClass)
	}
}

// Truncation emits the new reason enum, not rate_limited, and the partial:<reason> warning.
func TestQUICProbe_TruncationUsesReasonEnum(t *testing.T) {
	cert, pool := generateTestCert(t, "quic.example.test")
	addr := startMockQUICServer(t, mockQUICServerCfg{tlsCfg: &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"h3"}, CurvePreferences: []tls.CurveID{tls.X25519},
	}})
	cases := map[error]model.Reason{
		model.ErrProbeBudgetExceeded: model.ReasonProbeBudget,
		model.ErrCircuitOpen:         model.ReasonCircuitOpen,
	}
	for dialErr, want := range cases {
		calls := 0
		dial := func(ctx context.Context) (net.Conn, error) {
			calls++
			if calls > 1 {
				return nil, dialErr
			}
			return makeUDPDial(addr, 300*time.Millisecond)(ctx)
		}
		var out model.EndpointResult
		out.Target = quicTarget
		NewProber(pool).Probe(context.Background(), dial, quicTarget, &out)
		if !out.ProbesTruncated || out.TruncatedStage != "quic_groups" || out.TruncatedReason != string(want) {
			t.Fatalf("truncation = %v/%q/%q, want quic_groups/%s", out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason, want)
		}
		hasWarn := false
		for _, w := range out.Warnings {
			if w == "rate_limited_or_truncated" {
				t.Fatalf("legacy warning still emitted: %v", out.Warnings)
			}
			hasWarn = hasWarn || w == "partial:"+string(want)
		}
		if !hasWarn {
			t.Fatalf("warnings %v lack partial:%s", out.Warnings, want)
		}
		var cut, notProbed int
		for _, p := range out.Probes {
			if p.Reason == want {
				cut++
			}
			if p.Status == model.StatusNotProbed {
				notProbed++
			}
		}
		if cut != 1 || notProbed != len(stage2QUICPQCCurves)-1 {
			t.Fatalf("probes %+v: want 1 cut record (%s) and %d not_probed", out.Probes, want, len(stage2QUICPQCCurves)-1)
		}
		model.ApplyClassification(&out)
		if out.EndpointClass != model.ClassPartial {
			t.Fatalf("class = %q, want partial", out.EndpointClass)
		}
	}
}
