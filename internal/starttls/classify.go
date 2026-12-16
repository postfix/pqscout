package starttls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
)

// Result is the probe status an Upgrade (or post-upgrade handshake) error stands for.
type Result struct {
	Status   model.ProbeStatus
	Reason   model.Reason // empty for ok and for throttled (the caller sets throttle_exhausted when the ladder ends)
	Throttle model.ThrottleEvidence
	Evidence string
}

// Classify maps an Upgrade error to its probe status:
//
//	nil                           -> ok
//	421/BYE, 4xx to STARTTLS      -> throttled (+ evidence)
//	EOF/RST without a reply       -> closed_by_peer
//	STARTTLS absent / 5xx         -> unsupported (reason unsupported)
//	wrong-service or garbage      -> unsupported (reason unsupported_service)
//	deadline                      -> timeout (io_timeout)
//	anything else                 -> error
func Classify(err error) Result {
	var te *throttleError
	switch {
	case err == nil:
		return Result{Status: model.StatusOK}
	case errors.As(err, &te):
		return Result{Status: model.StatusThrottled, Throttle: te.evidence, Evidence: te.msg}
	case errors.Is(err, ErrClosedByPeer):
		return Result{Status: model.StatusClosedByPeer, Reason: model.ReasonClosedByPeer, Evidence: err.Error()}
	case errors.Is(err, ErrSTARTTLSUnsupported):
		return Result{Status: model.StatusUnsupported, Reason: model.ReasonUnsupported, Evidence: err.Error()}
	case errors.Is(err, ErrUnsupportedService):
		return Result{Status: model.StatusUnsupported, Reason: model.ReasonUnsupportedService, Evidence: err.Error()}
	case isTimeout(err):
		return Result{Status: model.StatusTimeout, Reason: model.ReasonIOTimeout, Evidence: err.Error()}
	}
	return Result{Status: model.StatusError, Reason: model.ReasonProbeError, Evidence: err.Error()}
}

// ClassifyHandshake maps the TLS handshake error after an accepted upgrade: a peer
// that closes is closed_by_peer, an alert or any other failure is rejected.
func ClassifyHandshake(err error) Result {
	var alert tls.AlertError
	switch {
	case err == nil:
		return Result{Status: model.StatusOK}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return Result{Status: model.StatusClosedByPeer, Reason: model.ReasonClosedByPeer, Evidence: err.Error()}
	case isTimeout(err):
		return Result{Status: model.StatusTimeout, Reason: model.ReasonIOTimeout, Evidence: err.Error()}
	case errors.As(err, &alert):
		return Result{Status: model.StatusRejected, Reason: model.ReasonTLSAlert, Evidence: fmt.Sprintf("alert %d: %v", uint8(alert), alert)}
	}
	return Result{Status: model.StatusRejected, Reason: model.ReasonHandshakeRejectedUnknownCause, Evidence: err.Error()}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}

// ProbeUpgrade dials and upgrades, applying the non-TLS rate-limit procedure to a
// close at the banner: quiet gap, then a repeat on a fresh connection at an escalated
// timeout. 421/BYE, 4xx, unsupported and wrong-service results are returned at once
// (the TLS-side backoff handles throttling). The connection is returned only on success.
func ProbeUpgrade(ctx context.Context, s *retry.Session, dial model.DialFunc, proto model.Protocol, ehloHost string) (net.Conn, model.ProbeRecord) {
	var conn net.Conn
	out, err := s.Run(ctx, retry.Opts{}, func(ctx context.Context, timeout time.Duration) error {
		c, err := dial(ctx)
		if err != nil {
			return retry.DialErr{Err: err}
		}
		if timeout == 0 {
			timeout = s.Base
		}
		actx := ctx
		if timeout > 0 {
			var cancel context.CancelFunc
			actx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		if err := Upgrade(actx, c, proto, ehloHost); err != nil {
			_ = c.Close()
			if r := Classify(err); r.Status != model.StatusClosedByPeer && r.Status != model.StatusTimeout {
				return retry.DialErr{Err: err} // answered, so never repeated
			}
			return err
		}
		conn = c
		return nil
	})
	if err == nil {
		return conn, out.Record(model.StageStartTLS)
	}
	var de retry.DialErr
	if errors.As(err, &de) {
		err = de.Err
	}
	if rec, ok := retry.CutRecord(ctx, model.StageStartTLS, err); ok {
		return nil, rec
	}
	if r := Classify(err); r.Status != model.StatusError {
		return nil, model.ProbeRecord{Stage: model.StageStartTLS, Status: r.Status, Reason: r.Reason, Throttle: r.Throttle, Evidence: r.Evidence, Connected: true}
	}
	st, rs := model.ClassifyDialError(err)
	return nil, model.ProbeRecord{Stage: model.StageStartTLS, Status: st, Reason: rs, Evidence: err.Error()}
}
