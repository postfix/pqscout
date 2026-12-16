package ikeprobe

import (
	"context"
	"encoding/binary"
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
	return &Prober{Env: retry.Env{
		Sleep: func(_ context.Context, d time.Duration) error { l.sleeps = append(l.sleeps, d); return nil },
		Rand:  func(max time.Duration) time.Duration { return max },
	}}
}

func ikeTarget() model.Target {
	return model.Target{Host: "127.0.0.1", Port: 500, Protocol: model.ProtocolIKE}
}

func recordsAt(out model.EndpointResult, stage string) []model.ProbeRecord {
	var recs []model.ProbeRecord
	for _, r := range out.Probes {
		if r.Stage == stage {
			recs = append(recs, r)
		}
	}
	return recs
}

// countingDial counts connections to addr and applies the scanner's probe timeout.
func countingDial(addr string, timeout time.Duration, n *atomic.Int32) model.DialFunc {
	d := makeUDPDial(addr, timeout)
	return func(ctx context.Context) (net.Conn, error) {
		n.Add(1)
		return d(ctx)
	}
}

func TestIKESilenceIsRetriedOnceAtEscalatedTimeoutThenUnconfirmed(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var n atomic.Int32
	var l sleepLog
	out := model.EndpointResult{Target: ikeTarget()}
	fastProber(&l).Probe(context.Background(), countingDial(pc.LocalAddr().String(), 60*time.Millisecond, &n), ikeTarget(), &out)

	recs := recordsAt(out, model.StageIKEInit)
	if len(recs) != 1 || recs[0].Status != model.StatusTimeout || recs[0].Reason != model.ReasonSilence || !strings.Contains(recs[0].Evidence, "retries=1") {
		t.Fatalf("records = %+v", out.Probes)
	}
	if len(l.sleeps) != 1 || l.sleeps[0] != retry.QuietGap {
		t.Fatalf("sleeps = %v, want one quiet gap before the single repeat", l.sleeps)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassUnconfirmed {
		t.Fatalf("class = %v, want unconfirmed", c.Class)
	}
	if out.Error == nil || out.Error.Code != "timeout" {
		t.Fatalf("legacy Error = %+v, want timeout", out.Error)
	}
}

func TestIKENoProposalChosenIsRejected(t *testing.T) {
	addr := startMockIKEGateway(t, mockIKEConfig{supportIKEv2: true, allowedEncrs: []encrSpec{{id: 0xfff0, keyBits: 128}}})
	var l sleepLog
	out := model.EndpointResult{Target: ikeTarget()}
	fastProber(&l).Probe(context.Background(), makeUDPDial(addr, 300*time.Millisecond), ikeTarget(), &out)

	recs := recordsAt(out, model.StageIKEInit)
	if len(recs) != 1 || recs[0].Status != model.StatusRejected || recs[0].Reason != model.ReasonHandshakeRejectedUnknownCause ||
		recs[0].Evidence != "NO_PROPOSAL_CHOSEN" || !recs[0].Connected {
		t.Fatalf("records = %+v", out.Probes)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassNA {
		t.Fatalf("class = %v, want n/a", c.Class)
	}
}

func TestIKEInvalidKEPayloadIsRejected(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, maxIKEPacketBytes)
		for {
			_, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var spiI [8]byte
			copy(spiI[:], buf[:8])
			var grp [2]byte
			binary.BigEndian.PutUint16(grp[:], 31) // curve25519: not in our proposals, so no transparent retry
			resp := assembleIKEPacket(spiI, [8]byte{}, ikeVersion2, exchangeIKESAInit, flagResponse, 0, []wirePayload{
				{pType: payloadNotify, body: buildNotifyBody(notifyInvalidKEPayload, grp[:])},
			})
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	var l sleepLog
	out := model.EndpointResult{Target: ikeTarget()}
	fastProber(&l).Probe(context.Background(), makeUDPDial(pc.LocalAddr().String(), 300*time.Millisecond), ikeTarget(), &out)

	recs := recordsAt(out, model.StageIKEInit)
	if len(recs) != 1 || recs[0].Status != model.StatusRejected || recs[0].Evidence != "INVALID_KE_PAYLOAD" {
		t.Fatalf("records = %+v", out.Probes)
	}
}

func TestIKEICMPUnreachableIsRefusedOnConnectedSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close() // nothing listens: the kernel answers ICMP port unreachable
	var n atomic.Int32
	var l sleepLog
	out := model.EndpointResult{Target: ikeTarget()}
	fastProber(&l).Probe(context.Background(), countingDial(addr, time.Second, &n), ikeTarget(), &out)

	recs := recordsAt(out, model.StageIKEInit)
	if len(recs) != 1 || recs[0].Status != model.StatusRefused || recs[0].Reason != model.ReasonPortClosed {
		t.Fatalf("records = %+v", out.Probes)
	}
	if len(l.sleeps) != 0 {
		t.Fatalf("slept %v: a refusal must not be retried", l.sleeps)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassUnreachable {
		t.Fatalf("class = %v, want unreachable", c.Class)
	}
}

func TestIKEEmitsPartialReasonsInsteadOfRateLimited(t *testing.T) {
	addr := startMockIKEGateway(t, mockIKEConfig{
		supportIKEv2: true,
		allowedEncrs: []encrSpec{{id: encrAESGCM16, keyBits: 256, aead: true}},
		allowedPRFs:  []uint16{prfHMACSHA256},
		allowedKEs:   []uint16{keECP256},
	})
	dial := makeUDPDial(addr, 300*time.Millisecond)
	cases := map[string]struct {
		ctx    func() (context.Context, context.CancelFunc)
		err    error
		reason string
	}{
		"probe_budget": {func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }, model.ErrProbeBudgetExceeded, "probe_budget"},
		"circuit_open": {func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }, model.ErrCircuitOpen, "circuit_open"},
		"canceled": {func() (context.Context, context.CancelFunc) {
			c, f := context.WithCancel(context.Background())
			f()
			return c, f
		}, nil, "target_timeout"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := c.ctx()
			defer cancel()
			calls := 0
			out := model.EndpointResult{Target: ikeTarget()}
			var l sleepLog
			fastProber(&l).Probe(ctx, func(ctx context.Context) (net.Conn, error) {
				calls++
				if calls > 1 {
					if c.err == nil {
						return nil, context.Canceled
					}
					return nil, c.err
				}
				return dial(context.Background())
			}, ikeTarget(), &out)
			if !out.ProbesTruncated || out.TruncatedReason != c.reason {
				t.Fatalf("truncated=%v reason=%q, want %q", out.ProbesTruncated, out.TruncatedReason, c.reason)
			}
			var partial, legacy bool
			for _, w := range out.Warnings {
				partial = partial || w == "partial:"+c.reason
				legacy = legacy || w == "rate_limited_or_truncated"
			}
			if !partial || legacy {
				t.Fatalf("warnings = %v", out.Warnings)
			}
			if got := recordsAt(out, out.TruncatedStage); len(got) != 1 || string(got[0].Reason) != c.reason {
				t.Fatalf("cut record = %+v", out.Probes)
			}
		})
	}
}

func TestIKEv1OnlyGatewayDoesNotRecordIKEv2SilenceAsACut(t *testing.T) {
	addr := startMockIKEGateway(t, mockIKEConfig{supportIKEv1: true})
	var l sleepLog
	out := model.EndpointResult{Target: ikeTarget()}
	fastProber(&l).Probe(context.Background(), makeUDPDial(addr, 80*time.Millisecond), ikeTarget(), &out)
	if out.IKE == nil || !out.IKE.IKEv1Supported {
		t.Fatalf("IKE = %+v", out.IKE)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassGraded {
		t.Fatalf("class = %v probes=%+v, want graded", c.Class, out.Probes)
	}
}
