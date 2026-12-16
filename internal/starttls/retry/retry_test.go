package retry

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type fakeClock struct{ sleeps []time.Duration }

func (f *fakeClock) sleep(_ context.Context, d time.Duration) error {
	f.sleeps = append(f.sleeps, d)
	return nil
}

func newEnv(f *fakeClock) Env {
	return Env{Base: 5 * time.Second, Sleep: f.sleep, Rand: func(max time.Duration) time.Duration { return max }}
}

// script returns an attempt that yields errs in order and records the timeouts it was given.
func script(errs []error, timeouts *[]time.Duration) func(context.Context, time.Duration) error {
	i := 0
	return func(_ context.Context, to time.Duration) error {
		*timeouts = append(*timeouts, to)
		e := errs[i]
		if i < len(errs)-1 {
			i++
		}
		return e
	}
}

var errTimeout error = &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}

func TestClassifyKinds(t *testing.T) {
	cases := []struct {
		err  error
		want Kind
	}{
		{nil, KindOK},
		{io.EOF, KindReset},
		{io.ErrUnexpectedEOF, KindReset},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, KindReset},
		{syscall.EPIPE, KindReset},
		{errTimeout, KindTimeout},
		{context.DeadlineExceeded, KindTimeout},
		{&net.OpError{Op: "read", Err: syscall.ECONNREFUSED}, KindRefused},
		{DialErr{Err: io.EOF}, KindOther},
		{errors.New("garbage"), KindOther},
	}
	for _, c := range cases {
		if got := Classify(c.err); got != c.want {
			t.Errorf("Classify(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestRunResetThenRepeatSucceeds(t *testing.T) {
	clk := &fakeClock{}
	var to []time.Duration
	s := newEnv(clk).NewSession(context.Background())
	out, err := s.Run(context.Background(), Opts{}, script([]error{io.EOF, nil}, &to))
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != model.StatusOK || out.Retries != 1 || out.Throttle != model.ThrottleRepeatSucceeded {
		t.Fatalf("outcome = %+v", out)
	}
	if len(clk.sleeps) != 1 || clk.sleeps[0] != 2*time.Second {
		t.Fatalf("sleeps = %v, want [2s] quiet gap", clk.sleeps)
	}
	if len(to) != 2 || to[0] != 0 || to[1] != 10*time.Second {
		t.Fatalf("timeouts = %v, want [0 10s]", to)
	}
	rec := out.Record("ssh_kexinit")
	if rec.Status != model.StatusOK || rec.Throttle != model.ThrottleRepeatSucceeded ||
		rec.Evidence != "retries=1; repeat succeeded after a reset at the same stage" {
		t.Fatalf("record = %+v", rec)
	}
}

func TestRunResetTwiceIsClosedByPeer(t *testing.T) {
	clk := &fakeClock{}
	var to []time.Duration
	out, err := newEnv(clk).NewSession(context.Background()).Run(context.Background(), Opts{}, script([]error{io.EOF}, &to))
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != model.StatusClosedByPeer || out.Reason != model.ReasonClosedByPeer || out.Retries != 1 || out.Throttle != "" {
		t.Fatalf("outcome = %+v", out)
	}
	if len(to) != 2 {
		t.Fatalf("attempts = %d, want 2", len(to))
	}
}

func TestRunTimeoutEscalationLadder(t *testing.T) {
	clk := &fakeClock{}
	var to []time.Duration
	out, err := newEnv(clk).NewSession(context.Background()).Run(context.Background(), Opts{}, script([]error{errTimeout}, &to))
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != model.StatusTimeout || out.Reason != model.ReasonIOTimeout || out.Retries != 2 {
		t.Fatalf("outcome = %+v", out)
	}
	if len(to) != 3 || to[1] != 10*time.Second || to[2] != 20*time.Second {
		t.Fatalf("timeouts = %v, want [0 10s 20s]", to)
	}
	// Rand returns the maximum of the full-jitter range: [0,2s] then [0,4s].
	if len(clk.sleeps) != 2 || clk.sleeps[0] != 2*time.Second || clk.sleeps[1] != 4*time.Second {
		t.Fatalf("sleeps = %v", clk.sleeps)
	}
}

func TestRunMeasuresBaseFromFirstTimeout(t *testing.T) {
	clk := &fakeClock{}
	env := newEnv(clk)
	env.Base = 0
	var to []time.Duration
	slow := func(_ context.Context, d time.Duration) error {
		to = append(to, d)
		if d == 0 {
			time.Sleep(30 * time.Millisecond)
		}
		return errTimeout
	}
	if _, err := env.NewSession(context.Background()).Run(context.Background(), Opts{}, slow); err != nil {
		t.Fatal(err)
	}
	if len(to) != 3 || to[1] < 60*time.Millisecond || to[1] > 200*time.Millisecond {
		t.Fatalf("retry 1 timeout = %v, want about 2x the 30ms first attempt", to)
	}
}

func TestRunRetrySkippedWhenTargetTimeIsShort(t *testing.T) {
	clk := &fakeClock{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var to []time.Duration
	out, err := newEnv(clk).NewSession(ctx).Run(ctx, Opts{}, script([]error{io.EOF}, &to))
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != model.StatusClosedByPeer || out.Reason != model.ReasonTargetTimeout || len(to) != 1 {
		t.Fatalf("outcome = %+v attempts=%d", out, len(to))
	}
	if len(clk.sleeps) != 0 {
		t.Fatalf("slept %v although the retry was skipped", clk.sleeps)
	}
}

func TestRunBudgetExhausted(t *testing.T) {
	clk := &fakeClock{}
	env := newEnv(clk)
	env.Budget = time.Second // the 2s quiet gap is cut to 1s, nothing left for the next sleep
	var to []time.Duration
	out, err := env.NewSession(context.Background()).Run(context.Background(), Opts{}, script([]error{errTimeout}, &to))
	if err != nil {
		t.Fatal(err)
	}
	if out.Reason != model.ReasonBudgetExhausted || out.Status != model.StatusTimeout {
		t.Fatalf("outcome = %+v", out)
	}
	if len(clk.sleeps) != 1 || clk.sleeps[0] != time.Second {
		t.Fatalf("sleeps = %v, want [1s]", clk.sleeps)
	}
}

func TestRunDefaultBudgetIsHalfTheTargetTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	s := Env{}.NewSession(ctx)
	if s.remaining < 19*time.Second || s.remaining > 20*time.Second {
		t.Fatalf("budget = %v, want about 20s", s.remaining)
	}
	if got := (Env{}).NewSession(context.Background()).remaining; got != 30*time.Second {
		t.Fatalf("budget without deadline = %v, want 30s", got)
	}
}

func TestRunHostkeyResetIsThrottle(t *testing.T) {
	clk := &fakeClock{}
	var to []time.Duration
	s := newEnv(clk).NewSession(context.Background())
	out, err := s.Run(context.Background(), Opts{ResetIsThrottle: true}, script([]error{io.EOF}, &to))
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != model.StatusThrottled || out.Reason != model.ReasonThrottleExhausted || out.Retries != 2 ||
		out.Throttle != model.ThrottleResetAfterControl || len(to) != 3 {
		t.Fatalf("outcome = %+v attempts=%d", out, len(to))
	}

	to = nil
	out, err = newEnv(clk).NewSession(context.Background()).Run(context.Background(), Opts{ResetIsThrottle: true}, script([]error{io.EOF, io.EOF, nil}, &to))
	if err != nil || out.Status != model.StatusOK || out.Retries != 2 {
		t.Fatalf("recovered outcome = %+v err=%v", out, err)
	}
}

func TestRunUDPSilenceRetriedOnceThenSilence(t *testing.T) {
	clk := &fakeClock{}
	var to []time.Duration
	out, err := newEnv(clk).NewSession(context.Background()).Run(context.Background(), Opts{UDP: true}, script([]error{errTimeout}, &to))
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != model.StatusTimeout || out.Reason != model.ReasonSilence || out.Retries != 1 {
		t.Fatalf("outcome = %+v", out)
	}
	if len(to) != 2 || to[1] != 10*time.Second || len(clk.sleeps) != 1 || clk.sleeps[0] != 2*time.Second {
		t.Fatalf("timeouts=%v sleeps=%v", to, clk.sleeps)
	}
}

func TestRunUDPRefusedIsPortClosed(t *testing.T) {
	clk := &fakeClock{}
	var to []time.Duration
	refused := &net.OpError{Op: "read", Err: syscall.ECONNREFUSED}
	out, err := newEnv(clk).NewSession(context.Background()).Run(context.Background(), Opts{UDP: true}, script([]error{refused}, &to))
	if err != nil || out.Status != model.StatusRefused || out.Reason != model.ReasonPortClosed || len(to) != 1 {
		t.Fatalf("outcome = %+v err=%v attempts=%d", out, err, len(to))
	}
}

func TestRunOtherErrorIsReturned(t *testing.T) {
	boom := errors.New("garbage banner")
	var to []time.Duration
	out, err := newEnv(&fakeClock{}).NewSession(context.Background()).Run(context.Background(), Opts{}, script([]error{boom}, &to))
	if !errors.Is(err, boom) || len(to) != 1 || out.Retries != 0 {
		t.Fatalf("out=%+v err=%v attempts=%d", out, err, len(to))
	}
}

func TestCutRecordMapsCutCauses(t *testing.T) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel2 := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel2()
	cases := []struct {
		ctx    context.Context
		err    error
		reason model.Reason
		ok     bool
	}{
		{context.Background(), model.ErrProbeBudgetExceeded, model.ReasonProbeBudget, true},
		{context.Background(), model.ErrCircuitOpen, model.ReasonCircuitOpen, true},
		{expired, io.EOF, model.ReasonTargetTimeout, true},
		{done, io.EOF, model.ReasonTargetTimeout, true},
		{context.Background(), context.DeadlineExceeded, model.ReasonTargetTimeout, true},
		{context.Background(), io.EOF, "", false},
	}
	for _, c := range cases {
		rec, ok := CutRecord(c.ctx, "ike_pqc", c.err)
		if ok != c.ok || rec.Reason != c.reason || (ok && (rec.Stage != "ike_pqc" || !model.IsCutReason(rec.Reason))) {
			t.Errorf("CutRecord(%v) = %+v, %v", c.err, rec, ok)
		}
	}
}

func TestArmCtxAppliesTheEscalatedTimeoutFromTheContext(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx := WithTimeout(context.Background(), 60*time.Millisecond)
	ArmCtx(ctx, a)
	start := time.Now()
	_, err := a.Read(make([]byte, 1))
	if Classify(err) != KindTimeout || time.Since(start) > 2*time.Second {
		t.Fatalf("read err = %v after %v, want a timeout near 60ms", err, time.Since(start))
	}
	// Without a timeout in the context the dialler's deadline stays untouched.
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Millisecond))
	ArmCtx(context.Background(), c)
	if _, err := c.Read(make([]byte, 1)); Classify(err) != KindTimeout {
		t.Fatalf("read err = %v, want the original 30ms deadline", err)
	}
}

func TestEveryEmittedReasonIsInTheEnum(t *testing.T) {
	refused := &net.OpError{Op: "read", Err: syscall.ECONNREFUSED}
	short, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	budget := newEnv(&fakeClock{})
	budget.Budget = time.Millisecond
	runs := []struct {
		ctx  context.Context
		env  Env
		o    Opts
		errs []error
	}{
		{context.Background(), newEnv(&fakeClock{}), Opts{}, []error{io.EOF}},
		{context.Background(), newEnv(&fakeClock{}), Opts{}, []error{errTimeout}},
		{context.Background(), newEnv(&fakeClock{}), Opts{ResetIsThrottle: true}, []error{io.EOF}},
		{context.Background(), newEnv(&fakeClock{}), Opts{UDP: true}, []error{errTimeout}},
		{context.Background(), newEnv(&fakeClock{}), Opts{UDP: true}, []error{refused}},
		{short, newEnv(&fakeClock{}), Opts{}, []error{io.EOF}},
		{context.Background(), budget, Opts{}, []error{errTimeout}},
	}
	for i, r := range runs {
		var to []time.Duration
		out, err := r.env.NewSession(r.ctx).Run(r.ctx, r.o, script(r.errs, &to))
		if err != nil || !model.ValidReason(out.Reason) || out.Reason == "" {
			t.Errorf("run %d: outcome %+v err=%v, reason must be in the enum", i, out, err)
		}
	}
}

// A target deadline that expires during the last attempt is a target_timeout, not io_timeout/silence.
func TestRunTargetDeadlineDuringLastAttemptIsTargetTimeout(t *testing.T) {
	for _, udp := range []bool{false, true} {
		clk := &fakeClock{}
		ctx, cancel := context.WithCancel(context.Background())
		s := newEnv(clk).NewSession(ctx)
		calls, last := 0, 2
		if udp {
			last = 1
		}
		attempt := func(context.Context, time.Duration) error {
			if calls == last {
				cancel() // the target deadline fires while the final attempt waits
			}
			calls++
			return errTimeout
		}
		out, err := s.Run(ctx, Opts{UDP: udp}, attempt)
		if err != nil {
			t.Fatal(err)
		}
		if out.Status != model.StatusTimeout || out.Reason != model.ReasonTargetTimeout {
			t.Fatalf("udp=%v outcome = %+v, want timeout/target_timeout", udp, out)
		}
	}
}
