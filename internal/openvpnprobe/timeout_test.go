package openvpnprobe

import (
	"context"
	"net"

	"github.com/postfix/pqscout/internal/model"
	"testing"
	"time"
)

// The inner TLS prober escalates from the same base as the reset stage.
func TestSetProbeTimeoutReachesInnerTLSProber(t *testing.T) {
	p := NewProber(nil)
	p.SetProbeTimeout(3 * time.Second)
	if p.Env.Base != 3*time.Second || p.tlsProber.ProbeTimeout() != 3*time.Second {
		t.Fatalf("env base %v, inner %v, want 3s both", p.Env.Base, p.tlsProber.ProbeTimeout())
	}
}

// A protocol error from the reset stage is final: the inner TLS prober dials again
// (its own ladder) and must get that error back, never a nil conn with a nil error.
func TestProtocolErrorIsNeverRedialedAsNilConn(t *testing.T) {
	var l sleepLog
	p := fastProber(&l)
	dial := func(context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			buf := make([]byte, 4096)
			_, _ = s.Read(buf)
			_, _ = s.Write([]byte{0x01}) // too short to be an OpenVPN packet
			_ = s.Close()
		}()
		return c, nil
	}
	var out model.EndpointResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("Probe panicked: %v", r)
			}
		}()
		p.Probe(context.Background(), dial, ovpnTarget(model.ProtocolOpenVPN), &out)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Probe did not return")
	}
	if out.Error == nil || out.Error.Code != "protocol_error" {
		t.Fatalf("error = %+v, want protocol_error", out.Error)
	}
}
