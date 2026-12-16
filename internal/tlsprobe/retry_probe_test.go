package tlsprobe

import (
	"context"
	"crypto/tls"
	"net"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// wireHost answers stage 1 with a real TLS 1.3 handshake (first connection) and
// every later connection through handler, which sees the parsed ClientHello.
func wireHost(t *testing.T, handler func(ch parsedWireClientHello) action) (string, model.DialFunc) {
	t.Helper()
	cert, _, _ := generateTestCertChain(t, "retry.example.test")
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	var conns atomic.Int32
	return startLoopbackListener(t, func(c net.Conn) {
		defer c.Close()
		if conns.Add(1) == 1 {
			_ = tls.Server(c, cfg).Handshake()
			return
		}
		ch, err := readAndParseWireClientHello(c)
		if err != nil {
			return
		}
		act := handler(ch)
		switch act.kind {
		case actReset:
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		case actReply:
			_, _ = c.Write(act.data)
		}
	})
}

// classicalTLS13 is a TLS 1.3 server that supports X25519 and secp256r1 with
// TLS_AES_128_GCM_SHA256 only; pq decides the answer to PQ offers.
func classicalTLS13(pq func(ch parsedWireClientHello) action) func(ch parsedWireClientHello) action {
	return func(ch parsedWireClientHello) action {
		switch {
		case isControl(ch):
			return reply(serverHello13(0x001d))
		case isPQOffer(ch):
			return pq(ch)
		case ch.HasSupportedVers && slices.Contains(ch.SupportedVersions, VersionTLS13):
			for _, g := range ch.NamedGroups {
				if (g == 0x001d || g == 0x0017) && slices.Contains(ch.CipherSuites, 0x1301) {
					return reply(serverHello13(g))
				}
			}
			return alertRec(40)
		}
		return alertRec(70)
	}
}

func probeWith(t *testing.T, dial model.DialFunc, clock *fakeClock, hard time.Duration) *model.EndpointResult {
	t.Helper()
	ctx, cancel := context.WithDeadline(context.Background(), clock.now().Add(hard))
	defer cancel()
	p := NewProber(nil, "")
	p.env = clock.env()
	out := &model.EndpointResult{Target: model.Target{Host: "127.0.0.1", Port: 443, Protocol: model.ProtocolTLS, SNI: "retry.example.test"}}
	p.Probe(ctx, dial, out.Target, out)
	return out
}

func assertReasonsInEnum(t *testing.T, out *model.EndpointResult) {
	t.Helper()
	for _, p := range out.Probes {
		if p.Reason != "" && !model.ValidReason(p.Reason) {
			t.Errorf("reason %q of %+v is not in the enum", p.Reason, p)
		}
	}
}

// Every PQ group resets with both controls passing: pq_intolerant per group, the
// waiting budget survives the group count, and the endpoint is graded, not partial.
func TestProbe_AllPQGroupsReset_GradedAsLackingPQ(t *testing.T) {
	_, dial := wireHost(t, classicalTLS13(func(parsedWireClientHello) action { return resetNow() }))
	clock := newFakeClock()
	out := probeWith(t, dial, clock, 60*time.Second)
	assertReasonsInEnum(t, out)

	intolerant := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusPQIntolerant })
	if len(intolerant) != len(pqcGroupBatchIDs) {
		t.Fatalf("pq_intolerant records = %d, want one per PQ group (%d)", len(intolerant), len(pqcGroupBatchIDs))
	}
	if w := clock.waited(); w > 14*time.Second {
		t.Errorf("waited %v, want <= 14s", w)
	}
	model.ApplyClassification(out)
	if out.EndpointClass != model.ClassGraded || out.ProbesTruncated {
		t.Fatalf("class = %q truncated=%v, want graded and not truncated", out.EndpointClass, out.ProbesTruncated)
	}
	for _, g := range []uint16{0x001d, 0x0017} {
		if len(recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusOK && p.Group == groupName(g) })) != 1 {
			t.Errorf("group %s must have an ok record: %+v", groupName(g), out.Probes)
		}
	}
	if !out.TLS.PQCGroupScanComplete {
		t.Error("PQCGroupScanComplete must be true")
	}
}

// The PQ offer resets only under load: recovered ok with the retry count, never
// pq_intolerant.
func TestProbe_PQResetOnlyUnderLoad_RecoveredOK(t *testing.T) {
	var seen atomic.Int32
	_, dial := wireHost(t, classicalTLS13(func(ch parsedWireClientHello) action {
		if seen.Add(1) == 1 {
			return resetNow()
		}
		return reply(serverHello13(ch.NamedGroups[0]))
	}))
	clock := newFakeClock()
	out := probeWith(t, dial, clock, 60*time.Second)
	assertReasonsInEnum(t, out)
	if bad := recordsWhere(out, func(p model.ProbeRecord) bool {
		return p.Status == model.StatusPQIntolerant || p.Status == model.StatusThrottled
	}); len(bad) != 0 {
		t.Fatalf("recovered probe must not be pq_intolerant or throttled: %+v", bad)
	}
	first := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusOK && p.PQ && p.Group != "" })
	if len(first) == 0 || first[0].Evidence == "" || first[0].Evidence[:9] != "retries=1" {
		t.Fatalf("first PQ ok record must carry retries=1, got %+v", first)
	}
	model.ApplyClassification(out)
	if out.EndpointClass != model.ClassGraded {
		t.Errorf("class = %q, want graded", out.EndpointClass)
	}
}

// A classical-only server answers every PQ offer with alert 40: rejected/tls_alert
// per PQ group with the alert code in evidence.
func TestProbe_PQOfferAlertIsRejectedPerGroup(t *testing.T) {
	_, dial := wireHost(t, classicalTLS13(func(parsedWireClientHello) action { return alertRec(40) }))
	out := probeWith(t, dial, newFakeClock(), 60*time.Second)
	rej := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusRejected && p.PQ })
	if len(rej) != len(pqcGroupBatchIDs) {
		t.Fatalf("rejected PQ records = %d, want %d: %+v", len(rej), len(pqcGroupBatchIDs), out.Probes)
	}
	for _, p := range rej {
		if p.Reason != model.ReasonTLSAlert || p.Evidence != "alert=40" {
			t.Errorf("bad rejected record: %+v", p)
		}
	}
}

// A cut ends stage 2: every group not yet probed is not_probed, and the endpoint is
// partial with the cut's reason (ok>=1 from stage 1).
func TestProbe_CutMarksUnprobedGroupsNotProbed(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		reason model.Reason
	}{
		{"probe_budget", model.ErrProbeBudgetExceeded, model.ReasonProbeBudget},
		{"circuit_open", model.ErrCircuitOpen, model.ReasonCircuitOpen},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, real := wireHost(t, classicalTLS13(func(parsedWireClientHello) action { return alertRec(40) }))
			var n atomic.Int32
			dial := func(ctx context.Context) (net.Conn, error) {
				if n.Add(1) > 1 {
					return nil, tc.err
				}
				return real(ctx)
			}
			out := probeWith(t, dial, newFakeClock(), 60*time.Second)
			assertReasonsInEnum(t, out)
			np := recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusNotProbed })
			if want := len(pqcGroupBatchIDs) + len(classicalGroupBatchIDs); len(np) != want {
				t.Fatalf("not_probed = %d, want %d (every group)", len(np), want)
			}
			if !out.ProbesTruncated || out.TruncatedStage != "tls_groups" || out.TruncatedReason != string(tc.reason) {
				t.Fatalf("truncated=%v stage=%q reason=%q, want partial tls_groups/%s", out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason, tc.reason)
			}
			if !slices.Contains(out.Warnings, "partial:"+string(tc.reason)) {
				t.Errorf("warnings = %v, want partial:%s", out.Warnings, tc.reason)
			}
		})
	}
}

// target_timeout after an ok stage 1: partial(stage, target_timeout), groups not_probed.
func TestProbe_TargetTimeoutAfterOK_Partial(t *testing.T) {
	_, real := wireHost(t, classicalTLS13(func(parsedWireClientHello) action { return alertRec(40) }))
	clock := newFakeClock()
	var n atomic.Int32
	dial := func(ctx context.Context) (net.Conn, error) {
		if n.Add(1) > 1 {
			clock.advance(61 * time.Second) // the hard target timeout passes
		}
		return real(ctx)
	}
	out := probeWith(t, dial, clock, 60*time.Second)
	if out.TruncatedReason != string(model.ReasonTargetTimeout) || out.TruncatedStage != "tls_groups" {
		t.Fatalf("stage=%q reason=%q, want tls_groups/target_timeout", out.TruncatedStage, out.TruncatedReason)
	}
	if len(recordsWhere(out, func(p model.ProbeRecord) bool { return p.Status == model.StatusNotProbed })) == 0 {
		t.Error("groups left by the cut must be not_probed")
	}
}

// Unreachable endpoint worst case: first connect times out (5 s), one jitter sleep
// <= 1 s, one retry at the base timeout (5 s); then the scan stops.
func TestProbe_UnreachableEndpoint_WorstCaseDuration(t *testing.T) {
	clock := newFakeClock()
	clock.randV = 0.999
	var dials atomic.Int32
	dial := func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		clock.advance(5 * time.Second)
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	out := probeWith(t, dial, clock, 60*time.Second)
	if e := clock.elapsed(); e > 11*time.Second {
		t.Errorf("elapsed %v, want <= 5s + 1s + 5s", e)
	}
	if dials.Load() != 2 {
		t.Errorf("dials = %d, want 2", dials.Load())
	}
	model.ApplyClassification(out)
	if out.EndpointClass != model.ClassUnreachable || out.Diagnostic == nil || out.Diagnostic.Reason != model.ReasonConnectTimeout {
		t.Fatalf("class=%q diagnostic=%+v, want unreachable/connect_timeout", out.EndpointClass, out.Diagnostic)
	}
	if out.Error == nil || out.Error.Code != "timeout" {
		t.Errorf("legacy error = %+v, want timeout", out.Error)
	}
}

// ENETUNREACH, EHOSTUNREACH and resolve failures are refused (dns_error for resolve):
// the endpoint is unreachable, never errored.
func TestProbe_DialErrorMapping(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		reason model.Reason
	}{
		{"enetunreach", &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, model.ReasonRefused},
		{"ehostunreach", &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, model.ReasonRefused},
		{"econnrefused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, model.ReasonRefused},
		{"resolve", &net.DNSError{Err: "no such host", Name: "x.example.test"}, model.ReasonDNSError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := probeWith(t, func(context.Context) (net.Conn, error) { return nil, tc.err }, newFakeClock(), 60*time.Second)
			if len(out.Probes) != 1 || out.Probes[0].Status != model.StatusRefused || out.Probes[0].Reason != tc.reason {
				t.Fatalf("probes = %+v, want one refused/%s record", out.Probes, tc.reason)
			}
			model.ApplyClassification(out)
			if out.EndpointClass != model.ClassUnreachable {
				t.Errorf("class = %q, want unreachable", out.EndpointClass)
			}
		})
	}
}

// ok>=1 followed by a refused dial: connect_lost cut, not graded.
func TestProbe_RefusedAfterOK_ConnectLost(t *testing.T) {
	_, real := wireHost(t, classicalTLS13(func(parsedWireClientHello) action { return alertRec(40) }))
	var n atomic.Int32
	dial := func(ctx context.Context) (net.Conn, error) {
		if n.Add(1) > 1 {
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		}
		return real(ctx)
	}
	out := probeWith(t, dial, newFakeClock(), 60*time.Second)
	if n.Load() != 2 {
		t.Errorf("dials = %d, want 2: a host that dropped mid-scan ends the stage at once", n.Load())
	}
	model.ApplyClassification(out)
	if out.EndpointClass != model.ClassPartial || out.TruncatedReason != string(model.ReasonConnectLost) {
		t.Fatalf("class=%q reason=%q, want partial/connect_lost", out.EndpointClass, out.TruncatedReason)
	}
}
