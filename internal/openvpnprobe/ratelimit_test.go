package openvpnprobe

import (
	"context"
	"crypto/tls"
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

func ovpnTarget(p model.Protocol) model.Target {
	return model.Target{Host: "127.0.0.1", Port: 1194, Protocol: p, SNI: "ovpn.example.test"}
}

func resetRecords(out model.EndpointResult) []model.ProbeRecord {
	var recs []model.ProbeRecord
	for _, r := range out.Probes {
		if r.Stage == model.StageOpenVPNReset {
			recs = append(recs, r)
		}
	}
	return recs
}

// droppingTCP accepts and closes at once: a reset/EOF at openvpn_reset.
func droppingTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestOpenVPNUDPSilenceRetriedOnceThenUnconfirmed(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var l sleepLog
	out := model.EndpointResult{Target: ovpnTarget(model.ProtocolOpenVPN)}
	fastProber(&l).Probe(context.Background(), makeDial("udp", pc.LocalAddr().String(), 60*time.Millisecond), out.Target, &out)

	recs := resetRecords(out)
	if len(recs) != 1 || recs[0].Status != model.StatusTimeout || recs[0].Reason != model.ReasonSilence || !strings.Contains(recs[0].Evidence, "retries=1") {
		t.Fatalf("records = %+v", out.Probes)
	}
	if len(l.sleeps) != 1 || l.sleeps[0] != retry.QuietGap {
		t.Fatalf("sleeps = %v, want one quiet gap", l.sleeps)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassUnconfirmed {
		t.Fatalf("class = %v, want unconfirmed (probes %+v)", c.Class, out.Probes)
	}
	if out.Error == nil || out.Error.Stage != "openvpn_reset" || out.Error.Code != "timeout" {
		t.Fatalf("legacy Error = %+v", out.Error)
	}
}

func TestOpenVPNUDPICMPUnreachableIsRefusedOnConnectedSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	var l sleepLog
	out := model.EndpointResult{Target: ovpnTarget(model.ProtocolOpenVPN)}
	fastProber(&l).Probe(context.Background(), makeDial("udp", addr, time.Second), out.Target, &out)

	recs := resetRecords(out)
	if len(recs) != 1 || recs[0].Status != model.StatusRefused || recs[0].Reason != model.ReasonPortClosed || len(l.sleeps) != 0 {
		t.Fatalf("records = %+v sleeps=%v", out.Probes, l.sleeps)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassUnreachable {
		t.Fatalf("class = %v, want unreachable", c.Class)
	}
}

func TestOpenVPNTCPResetThenRepeatSucceeds(t *testing.T) {
	cert, pool := generateOVPNTestPKI(t, "ovpn-tcp.example.test")
	good := startMockOpenVPNTCP(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	bad := droppingTCP(t)
	var n atomic.Int32
	dial := func(ctx context.Context) (net.Conn, error) {
		if n.Add(1) == 1 {
			return makeDial("tcp", bad, time.Second)(ctx)
		}
		return makeDial("tcp", good, 2*time.Second)(ctx)
	}
	var l sleepLog
	p := fastProber(&l)
	p.tlsProber = NewProber(pool).tlsProber
	target := ovpnTarget(model.ProtocolOpenVPNTCP)
	out := model.EndpointResult{Target: target}
	p.Probe(context.Background(), dial, target, &out)

	if out.TLS == nil || out.Error != nil {
		t.Fatalf("tls=%v error=%+v, want the repeat to succeed", out.TLS, out.Error)
	}
	recs := resetRecords(out)
	if len(recs) != 1 || recs[0].Status != model.StatusOK || recs[0].Throttle != model.ThrottleRepeatSucceeded || !strings.Contains(recs[0].Evidence, "retries=1") {
		t.Fatalf("records = %+v", out.Probes)
	}
	if len(l.sleeps) != 1 || l.sleeps[0] != retry.QuietGap {
		t.Fatalf("sleeps = %v", l.sleeps)
	}
}

func TestOpenVPNTCPResetTwiceIsClosedByPeer(t *testing.T) {
	bad := droppingTCP(t)
	var l sleepLog
	target := ovpnTarget(model.ProtocolOpenVPNTCP)
	out := model.EndpointResult{Target: target}
	fastProber(&l).Probe(context.Background(), makeDial("tcp", bad, time.Second), target, &out)

	recs := resetRecords(out)
	if len(recs) != 1 || recs[0].Status != model.StatusClosedByPeer || recs[0].Reason != model.ReasonClosedByPeer || recs[0].Throttle != "" {
		t.Fatalf("records = %+v", out.Probes)
	}
	if out.TLS != nil || out.Error == nil || out.Error.Stage != "openvpn_reset" {
		t.Fatalf("tls=%v error=%+v", out.TLS, out.Error)
	}
	if c := model.ClassifyEndpoint(out); c.Class != model.ClassNA {
		t.Fatalf("class = %v, want n/a", c.Class)
	}
}
