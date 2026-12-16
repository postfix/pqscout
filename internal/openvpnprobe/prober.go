package openvpnprobe

import (
	"context"
	"crypto/x509"
	"net"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
	"github.com/postfix/pqscout/internal/tlsprobe"
)

// Prober probes OpenVPN control channels over UDP (openvpn://) or TCP (openvpn-tcp://)
// by establishing a P_CONTROL_HARD_RESET_CLIENT_V2 session and running the full TLS/PQC/X.509
// pipeline over the inner P_CONTROL_V1 reliable stream.
type Prober struct {
	tlsProber *tlsprobe.Prober
	// Env supplies the clock and jitter of the rate-limit procedure; the zero value is production.
	Env retry.Env
}

func NewProber(rootPool *x509.CertPool) *Prober {
	return &Prober{
		tlsProber: tlsprobe.NewProber(rootPool, ""),
	}
}

// SetProbeTimeout sets the base timeout the retry escalation (x2, x4) starts from; it follows --timeout.
func (p *Prober) SetProbeTimeout(d time.Duration) {
	p.Env.Base = d
	p.tlsProber.SetProbeTimeout(d)
}

func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	isTCP := target.Protocol == model.ProtocolOpenVPNTCP

	// The reset handshake runs under the rate-limit procedure: a reset (TCP) or silence (UDP)
	// is repeated once on a fresh connection after the quiet gap, transparently to the TLS prober.
	var (
		sess        = p.Env.NewSession(ctx)
		resetFailed bool
		resetErr    error
		resetRecs   []model.ProbeRecord
	)
	ovpnDial := func(dialCtx context.Context) (net.Conn, error) {
		if resetFailed {
			// The reset procedure already ran its full ladder; tlsprobe's own retry must not repeat it.
			return nil, resetErr
		}
		var (
			wrapped net.Conn
			dialErr error
			lastErr error
		)
		oc, err := sess.Run(dialCtx, retry.Opts{UDP: !isTCP}, func(actx context.Context, timeout time.Duration) error {
			raw, err := dial(actx)
			if err != nil {
				dialErr = err
				return retry.DialErr{Err: err}
			}
			retry.Arm(actx, raw, timeout)
			w, err := dialOpenVPNControlChannel(raw, isTCP)
			if err != nil {
				_ = raw.Close()
				lastErr = err
				return err
			}
			wrapped = w
			return nil
		})
		switch {
		case dialErr != nil:
			return nil, dialErr
		case err != nil: // not a reset or silence: protocol error
			resetFailed = true
			resetErr = err // a later dial must get this error, never (nil, nil)
			return nil, err
		case oc.Status != model.StatusOK:
			resetFailed = true
			resetRecs = append(resetRecs, oc.Record(model.StageOpenVPNReset))
			resetErr = lastErr
			return nil, lastErr
		}
		if oc.Retries > 0 {
			resetRecs = append(resetRecs, oc.Record(model.StageOpenVPNReset))
		}
		return wrapped, nil
	}

	// Pass target as ProtocolTLS to tlsprobe so it executes the direct TLS 1.3–1.0 + PQC pipeline over ovpnDial.
	innerTarget := target
	innerTarget.Protocol = model.ProtocolTLS
	p.tlsProber.Probe(ctx, ovpnDial, innerTarget, out)

	if out.Error != nil {
		if resetFailed {
			// The TLS pipeline never ran: only the reset outcome describes this endpoint.
			out.TLS = nil
			out.Probes = resetRecs
			out.Error.Stage = "openvpn_reset"
			if out.Error.Code == "timeout" || strings.Contains(strings.ToLower(out.Error.Message), "timeout") {
				out.Error.Code = "timeout"
				out.Error.Message += " (OpenVPN server may be unreachable or require --tls-auth/--tls-crypt)"
			} else if strings.Contains(out.Error.Message, "invalid OpenVPN") {
				out.Error.Code = "protocol_error"
			}
			return
		}
		out.Probes = append(out.Probes, resetRecs...)
		return
	}
	out.Probes = append(out.Probes, resetRecs...)

	if out.TLS != nil {
		if isTCP {
			out.TLS.VPNTransport = "openvpn-tcp"
		} else {
			out.TLS.VPNTransport = "openvpn-udp"
		}
	}
}
