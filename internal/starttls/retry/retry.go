// Package retry implements the rate-limit procedure for services without a TLS
// layer to probe through (SMTP/IMAP/POP3/LDAP/FTP banners, SSH, OpenVPN) and for UDP
// silence: a quiet gap, then a repeat on a fresh connection at an escalated timeout.
// Sleeping goes through an injectable Sleeper so tests never wait.
package retry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

const (
	// QuietGap is the fixed pause before repeating after a reset.
	QuietGap = 2 * time.Second
	// DefaultBase is the probe timeout assumed when none can be measured.
	DefaultBase = 5 * time.Second
	// DefaultBudget is the waiting budget when the context has no deadline.
	DefaultBudget = 30 * time.Second
)

// Sleeper waits for d or until ctx ends.
type Sleeper func(ctx context.Context, d time.Duration) error

// RealSleep is the production Sleeper.
func RealSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Env holds the injectable parts. The zero value is the production configuration.
type Env struct {
	Base   time.Duration                         // probe timeout; 0 = measured from the first timed-out attempt
	Budget time.Duration                         // waiting budget; 0 = half the context deadline, else DefaultBudget
	Sleep  Sleeper                               // nil = RealSleep
	Rand   func(max time.Duration) time.Duration // draw in [0,max]; nil = uniform random
}

// Session is the per-target state: the waiting budget is shared by all runs of one scan.
type Session struct {
	Env
	remaining time.Duration
}

// NewSession starts the waiting budget for one target scan.
func (e Env) NewSession(ctx context.Context) *Session {
	s := &Session{Env: e, remaining: e.Budget}
	if s.remaining <= 0 {
		s.remaining = DefaultBudget
		if rem, ok := ctxRemaining(ctx); ok {
			s.remaining = rem / 2
		}
	}
	return s
}

// Kind is how one attempt ended.
type Kind int

const (
	KindOK Kind = iota
	KindReset
	KindTimeout
	KindRefused
	KindOther
)

// DialErr marks an error from dialling; it is never retried by Run.
type DialErr struct{ Err error }

func (e DialErr) Error() string { return e.Err.Error() }
func (e DialErr) Unwrap() error { return e.Err }

// Classify sorts an attempt error into a Kind.
func Classify(err error) Kind {
	var de DialErr
	switch {
	case err == nil:
		return KindOK
	case errors.As(err, &de):
		return KindOther
	case errors.Is(err, syscall.ECONNREFUSED):
		return KindRefused
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return KindReset
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return KindTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return KindTimeout
	}
	return KindOther
}

// Opts selects the stage's behaviour.
type Opts struct {
	// ResetIsThrottle treats a reset after earlier progress (ssh_hostkeys) as throttling:
	// the full ladder runs and exhaustion is `throttled` instead of `closed_by_peer`.
	ResetIsThrottle bool
	// UDP: only silence is retried, once; ECONNREFUSED ends the run as port closed.
	UDP bool
}

// Outcome is the result of Run.
type Outcome struct {
	Status   model.ProbeStatus
	Reason   model.Reason
	Throttle model.ThrottleEvidence
	Retries  int
}

// Record renders the outcome as a probe record for stage.
func (o Outcome) Record(stage string) model.ProbeRecord {
	r := model.ProbeRecord{Stage: stage, Status: o.Status, Reason: o.Reason, Throttle: o.Throttle, Retries: o.Retries, Connected: o.Status == model.StatusOK}
	if o.Retries > 0 {
		r.Evidence = fmt.Sprintf("retries=%d", o.Retries)
	}
	if o.Status == model.StatusOK && o.Throttle == model.ThrottleRepeatSucceeded {
		r.Evidence += "; repeat succeeded after a reset at the same stage"
	}
	return r
}

// Run calls attempt (one fresh connection each) until it succeeds or the ladder is
// exhausted. attempt receives timeout 0 for the first call (keep the dialled
// connection's own deadline) and the escalated timeout for retries; see Arm. A
// non-retryable error is returned as is, with the Outcome so far.
func (s *Session) Run(ctx context.Context, o Opts, attempt func(ctx context.Context, timeout time.Duration) error) (Outcome, error) {
	var out Outcome
	maxRetries := 2
	if o.UDP {
		maxRetries = 1
	}
	base := s.Base
	sawReset := false
	last := KindOK
	finish := func(reason model.Reason) (Outcome, error) {
		switch {
		case last == KindReset && o.ResetIsThrottle:
			out.Status, out.Throttle = model.StatusThrottled, model.ThrottleResetAfterControl
			out.Reason = model.ReasonThrottleExhausted
		case last == KindReset:
			out.Status, out.Reason = model.StatusClosedByPeer, model.ReasonClosedByPeer
		case o.UDP:
			out.Status, out.Reason = model.StatusTimeout, model.ReasonSilence
		default:
			out.Status, out.Reason = model.StatusTimeout, model.ReasonIOTimeout
		}
		if reason == "" && out.Status == model.StatusTimeout && ctx.Err() != nil {
			reason = model.ReasonTargetTimeout // the target deadline expired during the last attempt
		}
		if reason != "" {
			out.Reason = reason
		}
		return out, nil
	}
	for step := 0; step <= maxRetries; step++ {
		var timeout time.Duration
		if step > 0 {
			b := base
			if b <= 0 {
				b = DefaultBase
			}
			if ctx.Err() != nil {
				return finish(model.ReasonTargetTimeout)
			}
			if rem, ok := ctxRemaining(ctx); ok && rem < b {
				return finish(model.ReasonTargetTimeout)
			}
			if s.remaining <= 0 {
				return finish(model.ReasonBudgetExhausted)
			}
			draw := s.draw(QuietGap << (step - 1))
			if last == KindReset && step == 1 {
				draw = QuietGap // reset: fixed quiet gap
			}
			draw = min(draw, s.remaining)
			if err := s.sleep(ctx, draw); err != nil {
				return finish(model.ReasonTargetTimeout)
			}
			s.remaining -= draw
			timeout = b << step
			if rem, ok := ctxRemaining(ctx); ok {
				timeout = min(timeout, rem)
			}
			out.Retries = step
		}
		start := time.Now()
		err := attempt(ctx, timeout)
		switch Classify(err) {
		case KindOK:
			out.Status = model.StatusOK
			if sawReset {
				out.Throttle = model.ThrottleRepeatSucceeded
			}
			return out, nil
		case KindOther:
			return out, err
		case KindRefused:
			out.Status, out.Reason = model.StatusRefused, model.ReasonRefused
			if o.UDP {
				out.Reason = model.ReasonPortClosed
			}
			return out, nil
		case KindTimeout:
			if step == 0 && base <= 0 {
				base = time.Since(start)
			}
			last = KindTimeout
		case KindReset:
			sawReset, last = true, KindReset
			if step >= 1 && !o.ResetIsThrottle {
				return finish("") // the repeat was reset again
			}
		}
	}
	return finish("")
}

func (s *Session) draw(max time.Duration) time.Duration {
	if s.Rand != nil {
		return s.Rand(max)
	}
	return time.Duration(rand.Int64N(int64(max) + 1))
}

func (s *Session) sleep(ctx context.Context, d time.Duration) error {
	if s.Sleep != nil {
		return s.Sleep(ctx, d)
	}
	return RealSleep(ctx, d)
}

func ctxRemaining(ctx context.Context) (time.Duration, bool) {
	dl, ok := ctx.Deadline()
	if !ok {
		return 0, false
	}
	return time.Until(dl), true
}

// Arm sets conn's deadline to timeout from now, capped by ctx's deadline. A zero
// timeout keeps the deadline the dialler set.
func Arm(ctx context.Context, conn net.Conn, timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	dl := time.Now().Add(timeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
		dl = cd
	}
	_ = conn.SetDeadline(dl)
}

// CutRecord maps a budget, circuit-breaker or context error to the cut that ended the
// stage; ok is false for any other error.
func CutRecord(ctx context.Context, stage string, err error) (model.ProbeRecord, bool) {
	rec := model.ProbeRecord{Stage: stage, Status: model.StatusTimeout}
	switch {
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		rec.Reason = model.ReasonProbeBudget
	case errors.Is(err, model.ErrCircuitOpen):
		rec.Status, rec.Reason = model.StatusThrottled, model.ReasonCircuitOpen
	case ctx.Err() != nil, errors.Is(err, context.DeadlineExceeded):
		rec.Reason = model.ReasonTargetTimeout
	default:
		return rec, false
	}
	if err != nil {
		rec.Evidence = err.Error()
	}
	return rec, true
}

type timeoutKey struct{}

// WithTimeout carries an escalated per-attempt timeout down call chains that dial for
// themselves; ArmCtx applies it.
func WithTimeout(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, timeoutKey{}, d)
}

// ArmCtx is Arm with the timeout taken from the context (none = leave the deadline alone).
func ArmCtx(ctx context.Context, conn net.Conn) {
	d, _ := ctx.Value(timeoutKey{}).(time.Duration)
	Arm(ctx, conn, d)
}
