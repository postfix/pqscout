package main

import (
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/dtlsprobe"
	"github.com/postfix/pqscout/internal/ikeprobe"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/openvpnprobe"
	"github.com/postfix/pqscout/internal/quicprobe"
	"github.com/postfix/pqscout/internal/sshprobe"
	"github.com/postfix/pqscout/internal/tlsprobe"
)

// --timeout is the base of the 5/10/20 s escalation in every prober that retries.
func TestNewProbers_TimeoutIsEscalationBase(t *testing.T) {
	const d = 3 * time.Second
	probers := newProbers(nil, "", d)
	if got := probers[model.ProtocolTLS].(*tlsprobe.Prober).ProbeTimeout(); got != d {
		t.Errorf("tls base = %v, want %v", got, d)
	}
	if got := probers[model.ProtocolSSH].(*sshprobe.Prober).Env.Base; got != d {
		t.Errorf("ssh base = %v, want %v", got, d)
	}
	if got := probers[model.ProtocolIKE].(*ikeprobe.Prober).Env.Base; got != d {
		t.Errorf("ike base = %v, want %v", got, d)
	}
	if got := probers[model.ProtocolDTLS].(*dtlsprobe.Prober).Env.Base; got != d {
		t.Errorf("dtls base = %v, want %v", got, d)
	}
	if got := probers[model.ProtocolOpenVPN].(*openvpnprobe.Prober).Env.Base; got != d {
		t.Errorf("openvpn base = %v, want %v", got, d)
	}
	if got := probers[model.ProtocolQUIC].(*quicprobe.Prober).ProbeTimeout(); got != d {
		t.Errorf("quic base = %v, want %v", got, d)
	}
}
