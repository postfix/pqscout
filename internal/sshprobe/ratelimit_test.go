package sshprobe

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
)

type sleepLog struct{ sleeps []time.Duration }

// fastProber never sleeps for real and draws the maximum jitter.
func fastProber(l *sleepLog) *Prober {
	return &Prober{Env: retry.Env{
		Base:  200 * time.Millisecond,
		Sleep: func(_ context.Context, d time.Duration) error { l.sleeps = append(l.sleeps, d); return nil },
		Rand:  func(max time.Duration) time.Duration { return max },
	}}
}

func sshTarget() model.Target {
	return model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}
}

func probeByStage(out model.EndpointResult, stage string) []model.ProbeRecord {
	var recs []model.ProbeRecord
	for _, r := range out.Probes {
		if r.Stage == stage {
			recs = append(recs, r)
		}
	}
	return recs
}

func sendKexInit(conn net.Conn, kex, hostKeys []string) {
	_ = testWritePacket(conn, testBuildKexInitPayload(kex, hostKeys,
		[]string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"},
		[]string{"hmac-sha2-256"}, []string{"hmac-sha2-256"}, []string{"none"}, []string{"none"}))
}

// banner-only then close: the peer reset before KEXINIT.
func dropAfterBanner(conn net.Conn) { _, _ = io.WriteString(conn, "SSH-2.0-Drop\r\n") }

func TestSSHKexinitResetThenRepeatSucceeds(t *testing.T) {
	var n atomic.Int32
	dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
		if n.Add(1) == 1 {
			dropAfterBanner(conn)
			return
		}
		_, _ = io.WriteString(conn, "SSH-2.0-Ok\r\n")
		_, _ = bufio.NewReader(conn).ReadString('\n')
		sendKexInit(conn, []string{"diffie-hellman-group14-sha256"}, []string{"ssh-ed25519"})
	})
	defer cleanup()
	var l sleepLog
	var out model.EndpointResult
	fastProber(&l).Probe(context.Background(), dial, sshTarget(), &out)

	recs := probeByStage(out, model.StageSSHKexinit)
	if out.SSH == nil || len(recs) != 1 {
		t.Fatalf("ssh=%v records=%+v", out.SSH, out.Probes)
	}
	r := recs[0]
	if r.Status != model.StatusOK || r.Throttle != model.ThrottleRepeatSucceeded || !strings.Contains(r.Evidence, "retries=1") {
		t.Fatalf("record = %+v", r)
	}
	if len(l.sleeps) != 1 || l.sleeps[0] != retry.QuietGap {
		t.Fatalf("sleeps = %v, want one 2s quiet gap", l.sleeps)
	}
}

func TestSSHKexinitResetTwiceIsClosedByPeer(t *testing.T) {
	dial, cleanup := startMockSSHServer(t, dropAfterBanner)
	defer cleanup()
	var l sleepLog
	var out model.EndpointResult
	fastProber(&l).Probe(context.Background(), dial, sshTarget(), &out)

	recs := probeByStage(out, model.StageSSHKexinit)
	if out.SSH != nil || len(recs) != 1 || recs[0].Status != model.StatusClosedByPeer ||
		recs[0].Reason != model.ReasonClosedByPeer || recs[0].Throttle != "" {
		t.Fatalf("ssh=%v records=%+v", out.SSH, out.Probes)
	}
}

func TestSSHKexinitSilenceUsesEscalatedTimeouts(t *testing.T) {
	var conns atomic.Int32
	hold := make(chan struct{})
	base, cleanup := startMockSSHServer(t, func(conn net.Conn) {
		conns.Add(1)
		_, _ = io.WriteString(conn, "SSH-2.0-Tarpit\r\n")
		<-hold
	})
	defer func() { close(hold); cleanup() }()
	dial := func(ctx context.Context) (net.Conn, error) {
		c, err := base(ctx)
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(40 * time.Millisecond)) // the scanner's probe timeout
		}
		return c, err
	}
	var l sleepLog
	p := fastProber(&l)
	p.Env.Base = 40 * time.Millisecond
	var out model.EndpointResult
	start := time.Now()
	p.Probe(context.Background(), dial, sshTarget(), &out)

	recs := probeByStage(out, model.StageSSHKexinit)
	if len(recs) != 1 || recs[0].Status != model.StatusTimeout || recs[0].Reason != model.ReasonIOTimeout || !strings.Contains(recs[0].Evidence, "retries=2") {
		t.Fatalf("records = %+v", out.Probes)
	}
	if conns.Load() != 3 {
		t.Fatalf("connections = %d, want 3 (initial, retry 1, retry 2)", conns.Load())
	}
	// 40ms + 80ms + 160ms of escalated I/O, no real sleeping.
	if el := time.Since(start); el < 250*time.Millisecond || el > 3*time.Second {
		t.Fatalf("elapsed = %v, want about 280ms", el)
	}
}

// hostKeyServer serves KEXINIT and one ed25519 host key; drop(n) closes the n-th connection after the banner.
func hostKeyServer(t *testing.T, drop func(n int32) bool) (model.DialFunc, func()) {
	t.Helper()
	blob := testBuildEd25519PubBlob()
	var n atomic.Int32
	return startMockSSHServer(t, func(conn net.Conn) {
		if drop(n.Add(1)) {
			dropAfterBanner(conn)
			return
		}
		_, _ = io.WriteString(conn, "SSH-2.0-HK\r\n")
		br := bufio.NewReader(conn)
		if _, err := br.ReadString('\n'); err != nil {
			return
		}
		sendKexInit(conn, []string{"mlkem768x25519-sha256"}, []string{"ssh-ed25519"})
		if _, err := testReadPacket(br); err != nil {
			return
		}
		if _, err := testReadPacket(br); err != nil {
			return // connection 1 (kexinit stage) ends here
		}
		reply := append([]byte{31}, testAppendString(nil, blob)...)
		reply = testAppendString(reply, []byte("ephem"))
		reply = testAppendString(reply, []byte("sig"))
		_ = testWritePacket(conn, reply)
	})
}

func TestSSHHostkeysResetAfterOKIsThrottledThenRecovers(t *testing.T) {
	dial, cleanup := hostKeyServer(t, func(n int32) bool { return n == 2 })
	defer cleanup()
	var l sleepLog
	var out model.EndpointResult
	fastProber(&l).Probe(context.Background(), dial, sshTarget(), &out)

	if out.ProbesTruncated || out.SSH == nil || len(out.SSH.HostKeys) != 1 {
		t.Fatalf("truncated=%v ssh=%+v, want the key recovered after backoff", out.ProbesTruncated, out.SSH)
	}
	recs := probeByStage(out, model.StageSSHHostkeys)
	if len(recs) != 1 || recs[0].Status != model.StatusOK || !strings.Contains(recs[0].Evidence, "retries=1") {
		t.Fatalf("records = %+v", out.Probes)
	}
	if len(l.sleeps) != 1 {
		t.Fatalf("sleeps = %v, want one backoff", l.sleeps)
	}
}

func TestSSHHostkeysResetExhaustedIsThrottleExhausted(t *testing.T) {
	dial, cleanup := hostKeyServer(t, func(n int32) bool { return n >= 2 })
	defer cleanup()
	var l sleepLog
	var out model.EndpointResult
	fastProber(&l).Probe(context.Background(), dial, sshTarget(), &out)

	recs := probeByStage(out, model.StageSSHHostkeys)
	if len(recs) != 1 || recs[0].Status != model.StatusThrottled || recs[0].Reason != model.ReasonThrottleExhausted ||
		recs[0].Throttle != model.ThrottleResetAfterControl {
		t.Fatalf("records = %+v", out.Probes)
	}
	if !out.ProbesTruncated || out.TruncatedStage != model.StageSSHHostkeys || out.TruncatedReason != "throttle_exhausted" {
		t.Fatalf("truncation = (%v,%q,%q)", out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason)
	}
	var partial, legacy bool
	for _, w := range out.Warnings {
		partial = partial || w == "partial:throttle_exhausted"
		legacy = legacy || w == "rate_limited_or_truncated"
	}
	if !partial || legacy {
		t.Fatalf("warnings = %v, want partial:throttle_exhausted and no rate_limited_or_truncated", out.Warnings)
	}
}

func TestSSHEmitsNoRateLimitedCode(t *testing.T) {
	var out model.EndpointResult
	NewProber().Probe(context.Background(), func(context.Context) (net.Conn, error) { return nil, model.ErrProbeBudgetExceeded }, sshTarget(), &out)
	if out.Error != nil && out.Error.Code == "rate_limited" {
		t.Fatalf("Error = %+v, rate_limited must no longer be emitted", out.Error)
	}
	recs := probeByStage(out, model.StageSSHKexinit)
	if len(recs) != 1 || recs[0].Reason != model.ReasonProbeBudget {
		t.Fatalf("records = %+v", out.Probes)
	}
}
