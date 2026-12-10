package openvpnprobe

import (
	"context"
	"crypto/x509"
	"net"
	"strings"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/tlsprobe"
)

// Prober probes OpenVPN control channels over UDP (openvpn://) or TCP (openvpn-tcp://)
// by establishing a P_CONTROL_HARD_RESET_CLIENT_V2 session and running the full TLS/PQC/X.509
// pipeline over the inner P_CONTROL_V1 reliable stream.
type Prober struct {
	tlsProber *tlsprobe.Prober
}

func NewProber(rootPool *x509.CertPool) *Prober {
	return &Prober{
		tlsProber: tlsprobe.NewProber(rootPool, ""),
	}
}

func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	isTCP := target.Protocol == model.ProtocolOpenVPNTCP

	var resetFailed bool
	ovpnDial := func(dialCtx context.Context) (net.Conn, error) {
		raw, err := dial(dialCtx)
		if err != nil {
			return nil, err
		}
		wrapped, err := dialOpenVPNControlChannel(raw, isTCP)
		if err != nil {
			_ = raw.Close()
			resetFailed = true
			return nil, err
		}
		return wrapped, nil
	}

	// Pass target as ProtocolTLS to tlsprobe so it executes the direct TLS 1.3–1.0 + PQC pipeline over ovpnDial.
	innerTarget := target
	innerTarget.Protocol = model.ProtocolTLS
	p.tlsProber.Probe(ctx, ovpnDial, innerTarget, out)

	if out.Error != nil {
		if resetFailed {
			out.TLS = nil
			out.Error.Stage = "openvpn_reset"
			if out.Error.Code == "timeout" || strings.Contains(strings.ToLower(out.Error.Message), "timeout") {
				out.Error.Code = "timeout"
				out.Error.Message += " (OpenVPN server may be unreachable or require --tls-auth/--tls-crypt)"
			} else if strings.Contains(out.Error.Message, "invalid OpenVPN") {
				out.Error.Code = "protocol_error"
			}
		}
		return
	}

	if out.TLS != nil {
		if isTCP {
			out.TLS.VPNTransport = "openvpn-tcp"
		} else {
			out.TLS.VPNTransport = "openvpn-udp"
		}
	}
}
