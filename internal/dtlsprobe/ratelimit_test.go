package dtlsprobe

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
)

type sleepLog struct{ sleeps []time.Duration }

func fastProber(l *sleepLog) *Prober {
	p := NewProber(nil)
	p.Env = retry.Env{
		Sleep: func(_ context.Context, d time.Duration) error { l.sleeps = append(l.sleeps, d); return nil },
		Rand:  func(max time.Duration) time.Duration { return max },
	}
	return p
}

func dtlsTarget() model.Target {
	return model.Target{Host: "127.0.0.1", Port: 443, Protocol: model.ProtocolDTLS, SNI: "vpn.example.test"}
}

func newOut() model.EndpointResult { return model.EndpointResult{Target: dtlsTarget()} }

func recordsAt(out model.EndpointResult, stage string) []model.ProbeRecord {
	var recs []model.ProbeRecord
	for _, r := range out.Probes {
		if r.Stage == stage {
			recs = append(recs, r)
		}
	}
	return recs
}

func TestDTLSSilenceIsRetriedOnceAtEscalatedTimeoutThenUnconfirmed(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var l sleepLog
	out := newOut()
	fastProber(&l).Probe(context.Background(), makeUDPDial(pc.LocalAddr().String(), 60*time.Millisecond), dtlsTarget(), &out)

	recs := recordsAt(out, model.StageDTLSHandshake)
	if len(recs) != 1 || recs[0].Status != model.StatusTimeout || recs[0].Reason != model.ReasonSilence || !strings.Contains(recs[0].Evidence, "retries=1") {
		t.Fatalf("records = %+v", out.Probes)
	}
	if len(l.sleeps) != 1 || l.sleeps[0] != retry.QuietGap {
		t.Fatalf("sleeps = %v, want one quiet gap", l.sleeps)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassUnconfirmed {
		t.Fatalf("class = %v, want unconfirmed", c.Class)
	}
	if out.Error == nil || out.Error.Code != "timeout" {
		t.Fatalf("legacy Error = %+v", out.Error)
	}
}

func TestDTLSAlertIsRejectedWithTLSAlertReason(t *testing.T) {
	for _, desc := range []byte{40, 70} { // handshake_failure, protocol_version
		t.Run(fmt.Sprintf("alert_%d", desc), func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			go func() {
				buf := make([]byte, maxDTLSDatagramLen)
				for {
					_, addr, err := pc.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = pc.WriteTo(wrapDTLSRecord(recordTypeAlert, VersionDTLS12, 0, 1, []byte{2, desc}), addr)
				}
			}()
			var l sleepLog
			out := newOut()
			fastProber(&l).Probe(context.Background(), makeUDPDial(pc.LocalAddr().String(), 300*time.Millisecond), dtlsTarget(), &out)

			recs := recordsAt(out, model.StageDTLSHandshake)
			if len(recs) != 1 || recs[0].Status != model.StatusRejected || recs[0].Reason != model.ReasonTLSAlert ||
				recs[0].Evidence != fmt.Sprintf("alert %d", desc) || !recs[0].Connected {
				t.Fatalf("records = %+v", out.Probes)
			}
			if c := model.ClassifyEndpoint(out); c.Class != model.ClassNA {
				t.Fatalf("class = %v, want n/a", c.Class)
			}
		})
	}
}

func TestDTLSICMPUnreachableIsRefusedOnConnectedSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	var l sleepLog
	out := newOut()
	fastProber(&l).Probe(context.Background(), makeUDPDial(addr, time.Second), dtlsTarget(), &out)

	recs := recordsAt(out, model.StageDTLSHandshake)
	if len(recs) != 1 || recs[0].Status != model.StatusRefused || recs[0].Reason != model.ReasonPortClosed || len(l.sleeps) != 0 {
		t.Fatalf("records = %+v sleeps=%v", out.Probes, l.sleeps)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassUnreachable {
		t.Fatalf("class = %v, want unreachable", c.Class)
	}
}

func TestDTLSEmitsPartialReasonsInsteadOfRateLimited(t *testing.T) {
	addr := startMockDTLSServer(t, mockDTLSConfig{supportDTLS13: true, supportDTLS12: true, allowedPQCGrps: []uint16{0x11ec}})
	dial := makeUDPDial(addr, 300*time.Millisecond)
	cases := map[string]struct {
		err    error
		cancel bool
		reason string
	}{
		"probe_budget": {err: model.ErrProbeBudgetExceeded, reason: "probe_budget"},
		"circuit_open": {err: model.ErrCircuitOpen, reason: "circuit_open"},
		"canceled":     {err: context.Canceled, cancel: true, reason: "target_timeout"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls atomic.Int32
			var l sleepLog
			out := newOut()
			fastProber(&l).Probe(ctx, func(dctx context.Context) (net.Conn, error) {
				if calls.Add(1) > 1 {
					if c.cancel {
						cancel()
					}
					return nil, c.err
				}
				return dial(dctx)
			}, dtlsTarget(), &out)
			if !out.ProbesTruncated || out.TruncatedStage != "dtls_groups" || out.TruncatedReason != c.reason {
				t.Fatalf("truncation = (%v,%q,%q), want dtls_groups/%s", out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason, c.reason)
			}
			var partial, legacy bool
			for _, w := range out.Warnings {
				partial = partial || w == "partial:"+c.reason
				legacy = legacy || w == "rate_limited_or_truncated"
			}
			if !partial || legacy {
				t.Fatalf("warnings = %v", out.Warnings)
			}
			if ok := recordsAt(out, model.StageDTLSHandshake); len(ok) != 1 || ok[0].Status != model.StatusOK {
				t.Fatalf("stage 1 record = %+v", out.Probes)
			}
			if cut := recordsAt(out, "dtls_groups"); len(cut) != 1 || string(cut[0].Reason) != c.reason {
				t.Fatalf("cut record = %+v", out.Probes)
			}
		})
	}
}
