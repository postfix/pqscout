package tlsprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/scanner"
	"github.com/postfix/pqscout/internal/starttls"
)

// Timing constants of the retry procedure (checklist task D).
const (
	defaultProbeTimeout  = 5 * time.Second
	defaultWaitingBudget = 30 * time.Second // used when the context has no deadline
	quietGap             = 2 * time.Second  // fixed gap before the first control probe
	pqGapMin             = 4 * time.Second  // uniform [pqGapMin, pqGapMax] gap before the third PQ offer
	pqGapMax             = 8 * time.Second
	jitterBase           = time.Second // full-jitter base: attempt n draws from [0, jitterBase<<n)
	maxRetries           = 2           // escalation retries per failing probe: x2 then x4 timeout
)

// env makes time injectable so tests never sleep for real.
type env struct {
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
	rand  func() float64 // uniform in [0,1)
}

// realEnv is the production clock, sleeper and randomness source.
func realEnv() env {
	return env{
		now: time.Now,
		sleep: func(ctx context.Context, d time.Duration) error {
			if d <= 0 {
				return ctx.Err()
			}
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		rand: rand.Float64,
	}
}

type phase int

const (
	phaseDial phase = iota // TCP connect or STARTTLS upgrade
	phaseIO                // hello write / response read
)

type failKind int

const (
	fNone        failKind = iota
	fCut                  // stage ended early: reason in failure.reason
	fProto                // garbage bytes: unsupported, stop the stage
	fClosed               // EOF or close_notify
	fRefused              // dial refused / unreachable / resolve failure
	fAlert                // fatal TLS alert
	fError                // internal failure
	fUnsupported          // STARTTLS unsupported mid-scan
	fDialTimeout          // connect timeout
	fIOTimeout            // read timeout after connect
	fThrottle             // 421/BYE or 4xx at STARTTLS
	fReset                // RST / EPIPE / unexpected EOF
	fRecord               // STARTTLS upgrade already classified and retried: record rec as is
)

// failure is a classified probe failure.
type failure struct {
	kind     failKind
	status   model.ProbeStatus
	reason   model.Reason
	evidence string
	throttle model.ThrottleEvidence
	rec      model.ProbeRecord // fRecord: the finished record
}

// classifyProbeFailure maps a dial or I/O error to a failure. It never yields a
// throttle verdict by itself: a bare reset or EOF is not throttle evidence.
func classifyProbeFailure(ctx context.Context, ph phase, err error) failure {
	cut := func(st model.ProbeStatus, r model.Reason) failure {
		return failure{kind: fCut, status: st, reason: r, evidence: err.Error()}
	}
	switch {
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		return cut(model.StatusTimeout, model.ReasonProbeBudget)
	case errors.Is(err, model.ErrCircuitOpen):
		return cut(model.StatusThrottled, model.ReasonCircuitOpen)
	case ctx.Err() != nil:
		return cut(model.StatusTimeout, model.ReasonTargetTimeout)
	case isUpgradeFailure(err):
		return upgradeFailureOf(err)
	case errors.Is(err, starttls.ErrTransientThrottle):
		ev := model.ThrottleStartTLS4xx
		if msg := strings.ToUpper(err.Error()); strings.Contains(msg, "421") || strings.Contains(msg, "BYE") {
			ev = model.ThrottleBye421
		}
		return failure{kind: fThrottle, evidence: err.Error(), throttle: ev}
	case errors.Is(err, starttls.ErrSTARTTLSUnsupported):
		return failure{kind: fUnsupported, status: model.StatusUnsupported, reason: model.ReasonUnsupportedService, evidence: err.Error()}
	case isWireProtocolErr(err):
		return failure{kind: fProto, status: model.StatusUnsupported, reason: model.ReasonUnsupportedService, evidence: err.Error()}
	case ph == phaseDial:
		st, r := model.ClassifyDialError(err)
		switch st {
		case model.StatusRefused:
			return failure{kind: fRefused, status: st, reason: r, evidence: err.Error()}
		case model.StatusTimeout:
			return failure{kind: fDialTimeout, status: st, reason: r, evidence: err.Error()}
		}
		return failure{kind: fError, status: model.StatusError, reason: model.ReasonProbeError, evidence: err.Error()}
	case isNetTimeout(err):
		return failure{kind: fIOTimeout, status: model.StatusTimeout, reason: model.ReasonIOTimeout, evidence: err.Error()}
	case errors.Is(err, io.EOF):
		return failure{kind: fClosed, status: model.StatusClosedByPeer, reason: model.ReasonClosedByPeer, evidence: "eof"}
	case isResetOrPipe(err):
		return failure{kind: fReset, evidence: err.Error()}
	}
	return failure{kind: fError, status: model.StatusError, reason: model.ReasonProbeError, evidence: err.Error()}
}

// classifyAlert maps a received alert record to a failure: close_notify is a clean
// close (closed_by_peer), any other alert is a rejection with the code in evidence.
func classifyAlert(resp ServerResponse) (failure, bool) {
	switch {
	case resp.AlertLevel == 0:
		return failure{}, false
	case resp.AlertLevel == 1 && resp.AlertDesc == 0:
		return failure{kind: fClosed, status: model.StatusClosedByPeer, reason: model.ReasonClosedByPeer, evidence: "close_notify"}, true
	}
	return failure{kind: fAlert, status: model.StatusRejected, reason: model.ReasonTLSAlert, evidence: fmt.Sprintf("alert=%d", resp.AlertDesc)}, true
}

type kind int

const (
	kOK     kind = iota // resp is usable (it may still be an alert)
	kFailed             // non-cut failure, already recorded: move on to the next probe
	kCut                // stage ended early, already recorded
	kProto              // garbage bytes, already recorded: stop the stage
)

// request describes one offer. groups lists the named groups the offer covers
// (one probe record per group); pq marks a post-quantum offer.
type request struct {
	stage     string
	groups    []uint16
	pq        bool
	opts      HelloOptions
	needCerts bool
	// do, when set, replaces the default hello exchange (stage 1 dials, upgrades and
	// runs crypto/tls instead). n is the escalation step, retry marks retry dials.
	do func(ctx context.Context, n int, retry bool) (ServerResponse, phase, error)
}

// result is the outcome of run.
type result struct {
	resp    ServerResponse
	kind    kind
	retries int          // escalation retries used before the outcome
	cut     model.Reason // set when kind == kCut
	// evidence is the note for the ok or rejected record the caller writes, e.g.
	// "retries=1; throttle: transient reset" after a recovered probe.
	evidence string
}

// scan is the per-target state of one Probe call. A Prober is shared by concurrent
// targets, so everything that changes during a scan lives here.
type scan struct {
	*Prober
	env      env
	dialFn   model.DialFunc
	target   model.Target
	out      *model.EndpointResult
	base     time.Duration // base per-probe I/O timeout
	hard     time.Time     // target-timeout deadline
	hasHard  bool
	budget   time.Duration // remaining waiting budget: sleeps and quiet gaps only
	everConn bool          // a connection was ever established
	connTry  bool          // the first-ever connect timeout was already retried
	// pqIntolerant: pq_intolerant was established for one PQ group; the other groups
	// then use a single reset check.
	pqIntolerant bool
	// silentDrop: the edge was shown alive (control passed) while ignoring an offer; later
	// silent offers skip the base-timeout retry and go straight to the control.
	silentDrop bool
}

func (p *Prober) newScan(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) *scan {
	s := &scan{Prober: p, env: p.env, dialFn: dial, target: target, out: out, base: p.probeTimeout, budget: defaultWaitingBudget}
	if s.env.now == nil {
		s.env = realEnv()
	}
	if s.base <= 0 {
		s.base = defaultProbeTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		s.hard, s.hasHard = dl, true
		s.budget = dl.Sub(s.env.now()) / 2 // waiting budget: 50% of the target timeout
	}
	return s
}

func (s *scan) remainingHard() time.Duration {
	if !s.hasHard {
		return time.Duration(1<<62 - 1)
	}
	return s.hard.Sub(s.env.now())
}

// jitter draws a full-jitter backoff for the given attempt: uniform in [0, base<<attempt).
func (s *scan) jitter(attempt int) time.Duration {
	return time.Duration(s.env.rand() * float64(jitterBase<<attempt))
}

type waitMode int

const (
	waitFixed   waitMode = iota // quiet gap: needs its full length in the budget
	waitUniform                 // PQ gap: min(draw, budget), at least pqGapMin of budget
	waitJitter                  // full jitter: min(draw, budget)
)

// pause sleeps d charged to the waiting budget. It returns a cut reason instead of
// sleeping when the retry cannot run: the remaining target timeout would be under
// one base timeout, or the budget is too short.
func (s *scan) pause(ctx context.Context, d time.Duration, mode waitMode) model.Reason {
	switch mode {
	case waitFixed:
		if s.budget < d {
			return model.ReasonBudgetExhausted
		}
	case waitUniform:
		if s.budget < pqGapMin {
			return model.ReasonBudgetExhausted
		}
		d = min(d, s.budget)
	default:
		if s.budget <= 0 && d > 0 {
			return model.ReasonBudgetExhausted
		}
		d = min(d, s.budget)
	}
	if s.remainingHard()-d < s.base {
		return model.ReasonTargetTimeout
	}
	if err := s.env.sleep(ctx, d); err != nil {
		return model.ReasonTargetTimeout
	}
	s.budget -= d
	return ""
}

func (s *scan) dial(ctx context.Context) (net.Conn, error) {
	c, err := s.dialFn(ctx)
	if err == nil {
		s.everConn = true
	}
	return c, err
}

// attempt sends one hello on a fresh connection. n > 0 escalates the I/O timeout to
// base<<n (capped by the remaining target timeout); retry marks the dial so the
// scanner does not count it against MaxProbesPerHost.
func (s *scan) attempt(ctx context.Context, opts HelloOptions, needCerts bool, n int, retry bool) (ServerResponse, phase, error) {
	hello, err := BuildClientHello(opts)
	if err != nil {
		return ServerResponse{}, phaseIO, err
	}
	dctx := ctx
	if retry {
		dctx = scanner.WithRetry(ctx)
	}
	conn, errStage, err := s.dialAndUpgrade(dctx, s.dial, s.target)
	if err != nil {
		ph := phaseDial
		if errStage == "starttls" && isNetTimeout(err) {
			ph = phaseIO
		}
		return ServerResponse{}, ph, err
	}
	defer conn.Close()
	if n > 0 {
		dl := s.env.now().Add(s.base << n)
		if s.hasHard && s.hard.Before(dl) {
			dl = s.hard
		}
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if err := writeAll(conn, hello); err != nil {
		return ServerResponse{}, phaseIO, err
	}
	resp, err := ReadServerResponse(&tlsSniffer{r: conn}, opts.Version, needCerts)
	return resp, phaseIO, err
}

// tlsSniffer fails with errMalformedTLS as soon as the first bytes cannot be a TLS
// record header, so a banner of another protocol is unsupported at once instead of
// looking like a short read (a reset) while the record parser waits for more bytes.
type tlsSniffer struct {
	r       io.Reader
	checked bool
}

func (t *tlsSniffer) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if !t.checked && n > 0 {
		t.checked = true
		if p[0] < tlsRecordChangeCipherSpec || p[0] > 23 || (n > 1 && p[1] != 3) {
			return 0, fmt.Errorf("%w: not a TLS record (first byte 0x%02x)", errMalformedTLS, p[0])
		}
	}
	return n, err
}

func groupName(g uint16) string { return NamedGroupName(g) }

func isPQGroup(g uint16) bool { return slices.Contains(pqcGroupBatchIDs, g) }

// record appends one probe record per group of rq (or one group-less record).
func (s *scan) record(rq request, base model.ProbeRecord) {
	if len(rq.groups) == 0 {
		base.Stage, base.PQ = rq.stage, rq.pq
		s.out.Probes = append(s.out.Probes, base)
		return
	}
	for _, g := range rq.groups {
		r := base
		r.Stage, r.Group, r.PQ = rq.stage, groupName(g), isPQGroup(g)
		s.out.Probes = append(s.out.Probes, r)
	}
}

func evidenceWith(retries int, ev string) string {
	if retries > 0 {
		r := fmt.Sprintf("retries=%d", retries)
		if ev == "" {
			return r
		}
		return r + "; " + ev
	}
	return ev
}

func connectedKind(k failKind) bool {
	switch k {
	case fIOTimeout, fClosed, fReset, fAlert, fProto:
		return true
	}
	return false
}

// recordFail records failure f (final for this probe) after the given retries.
func (s *scan) recordFail(rq request, f failure, retries int) {
	s.record(rq, model.ProbeRecord{
		Status: f.status, Reason: f.reason, Evidence: evidenceWith(retries, f.evidence), Retries: retries,
		Throttle: f.throttle, Connected: connectedKind(f.kind),
	})
}

// cutAfter ends the stage with reason after prior failed: the record keeps the
// prior failure's throttle evidence so the class table can see it.
func (s *scan) cutAfter(rq request, reason model.Reason, prior failure, retries int) result {
	st := model.StatusTimeout
	switch reason {
	case model.ReasonThrottleExhausted, model.ReasonCircuitOpen, model.ReasonBudgetExhausted:
		st = model.StatusThrottled
	}
	s.out.Probes = append(s.out.Probes, model.ProbeRecord{
		Stage: rq.stage, PQ: rq.pq, Status: st, Reason: reason, Evidence: evidenceWith(retries, prior.evidence), Retries: retries,
		Throttle: prior.throttle, Connected: connectedKind(prior.kind),
	})
	return result{kind: kCut, cut: reason, retries: retries}
}

// control sends the classical control hello: up to tries times, each retry after one
// full-jitter sleep. An alert answer passes (the peer is a TLS server). A non-nil
// result means the stage was cut while controlling.
func (s *scan) control(ctx context.Context, rq request, prior failure, retries, tries int) (bool, *result) {
	opts := baselineControlHello(s.target.SNI, s.out.TLS)
	for try := range tries {
		if try == 1 {
			if cr := s.pause(ctx, s.jitter(1), waitJitter); cr != "" {
				r := s.cutAfter(rq, cr, prior, retries)
				return false, &r
			}
		}
		resp, ph, err := s.attempt(ctx, opts, false, 0, true)
		if err == nil && (resp.HandshakeVersion != 0 || resp.AlertLevel != 0) {
			s.out.Probes = append(s.out.Probes, model.ProbeRecord{
				Stage: rq.stage, Status: model.StatusOK, Control: true, Connected: true, Evidence: "control",
			})
			return true, nil
		}
		if err != nil {
			if f := classifyProbeFailure(ctx, ph, err); f.kind == fCut {
				r := s.cutAfter(rq, f.reason, prior, retries)
				return false, &r
			}
		}
	}
	return false, nil
}

// markPQIntolerant records pq_intolerant for every group of rq and remembers it so
// the other PQ groups of this endpoint use a single reset check.
func (s *scan) markPQIntolerant(rq request, retries int) {
	s.record(rq, model.ProbeRecord{
		Status: model.StatusPQIntolerant, Reason: model.ReasonPQIntolerant,
		Evidence: evidenceWith(retries, "reset with passing control probe"), Retries: retries, Throttle: model.ThrottlePQResetControlPassed, Connected: true,
	})
	s.pqIntolerant = true
}

// run sends rq and applies the retry procedure to a failure: reset ladder (control
// probe, repeat), timeout escalation, throttle backoff. Every outcome that is not a
// usable response is recorded before run returns.
func (s *scan) run(ctx context.Context, rq request) result {
	var (
		n                          int // escalation retries used (max maxRetries)
		extra                      int // base-timeout silent-drop retry (not an escalation step)
		silentTried, silentChecked bool
		ctrlOK                     int                    // passing control probes of this offer
		thr                        model.ThrottleEvidence // evidence gathered so far, kept on any later cut
		closedBy                   = failure{kind: fClosed, status: model.StatusClosedByPeer, reason: model.ReasonClosedByPeer, evidence: "reset; control probe failed"}
	)
	cut := func(reason model.Reason, prior failure) result {
		if prior.throttle == "" {
			prior.throttle = thr
		}
		return s.cutAfter(rq, reason, prior, n+extra)
	}
	// control runs one control step; a non-nil result ends run.
	control := func(prior failure) (bool, *result) {
		pass, cres := s.control(ctx, rq, prior, n+extra, 2)
		if cres != nil {
			return false, cres
		}
		if !pass {
			s.recordFail(rq, closedBy, n+extra)
			return false, &result{kind: kCut, cut: model.ReasonPeerClosedMidScan, retries: n + extra}
		}
		ctrlOK++
		thr = model.ThrottleResetAfterControl
		if rq.pq {
			thr = model.ThrottlePQResetControlPassed
		}
		return true, nil
	}
	again := false // the next attempt is a retry (escalated, or the first-connect retry)
	for {
		if s.remainingHard() <= 0 {
			return cut(model.ReasonTargetTimeout, failure{})
		}
		var (
			resp ServerResponse
			ph   phase
			err  error
		)
		if rq.do != nil {
			resp, ph, err = rq.do(ctx, n, again || n > 0)
		} else {
			resp, ph, err = s.attempt(ctx, rq.opts, rq.needCerts, n, again || n > 0)
		}
		var f failure
		if err != nil {
			f = classifyProbeFailure(ctx, ph, err)
		} else if af, isAlert := classifyAlert(resp); isAlert && af.kind == fClosed {
			f = af // close_notify with no data is a clean close, like EOF
		} else {
			ev := ""
			if n > 0 && ctrlOK > 0 {
				ev = "throttle: transient reset"
			}
			return result{resp: resp, kind: kOK, retries: n + extra, evidence: evidenceWith(n+extra, ev)}
		}
		switch f.kind {
		case fCut:
			return cut(f.reason, failure{evidence: f.evidence})
		case fRefused:
			// Refused, unreachable or unresolvable: not retried. A host that dropped
			// after answering ends the stage; one that never answered ends the scan.
			s.recordFail(rq, f, n+extra)
			if s.everConn {
				return result{kind: kCut, cut: model.ReasonConnectLost, retries: n + extra}
			}
			return result{kind: kFailed, retries: n + extra}
		case fRecord:
			s.out.Probes = append(s.out.Probes, f.rec)
			return result{kind: kFailed, retries: n + extra}
		case fClosed:
			// A clean close is not retried. One immediate control tells a peer that
			// closes this offer (rejected) from one that closes everything.
			if ok, cres := control(f); !ok {
				return *cres
			}
			s.record(rq, model.ProbeRecord{
				Status: model.StatusRejected, Reason: model.ReasonHandshakeRejectedUnknownCause,
				Evidence: evidenceWith(n+extra, f.evidence+"; control passed"), Retries: n, Connected: true,
			})
			return result{kind: kFailed, retries: n + extra}
		case fReset:
			if !rq.pq {
				if ctrlOK > 0 {
					// The control passed and the repeated offer reset again: the peer
					// rejects this offer.
					s.record(rq, model.ProbeRecord{
						Status: model.StatusRejected, Reason: model.ReasonHandshakeRejectedUnknownCause,
						Evidence: evidenceWith(n+extra, "reset after passing control"), Retries: n, Throttle: model.ThrottleResetAfterControl, Connected: true,
					})
					return result{kind: kFailed, retries: n + extra}
				}
				if n >= maxRetries {
					s.recordFail(rq, closedBy, n+extra)
					return result{kind: kCut, cut: model.ReasonPeerClosedMidScan, retries: n + extra}
				}
				if cr := s.pause(ctx, quietGap, waitFixed); cr != "" {
					return cut(cr, f)
				}
				if ok, cres := control(f); !ok {
					return *cres
				}
				n++
				continue
			}
			switch {
			case s.pqIntolerant:
				// Single reset check: one passing control is enough.
				if ok, cres := control(f); !ok {
					return *cres
				}
				s.markPQIntolerant(rq, n+extra)
				return result{kind: kFailed, retries: n + extra}
			case n == 0:
				if cr := s.pause(ctx, quietGap, waitFixed); cr != "" {
					return cut(cr, f)
				}
				if ok, cres := control(f); !ok {
					return *cres
				}
				n++
				continue
			case n == 1 && ctrlOK == 1:
				if ok, cres := control(f); !ok {
					return *cres
				}
				if cr := s.pause(ctx, pqGapMin+time.Duration(s.env.rand()*float64(pqGapMax-pqGapMin)), waitUniform); cr != "" {
					return cut(cr, f)
				}
				n++
				continue
			case n >= maxRetries && ctrlOK >= 2:
				s.markPQIntolerant(rq, n+extra)
				return result{kind: kFailed, retries: n + extra}
			}
			// Resets mixed with timeouts: no clean verdict, the retries are exhausted.
			return cut(model.ReasonThrottleExhausted, f)
		case fDialTimeout, fIOTimeout, fThrottle:
			if f.kind == fDialTimeout && !s.everConn {
				// First-ever connect timeout: one retry at the base timeout, no escalation.
				if s.connTry {
					return cut(f.reason, f)
				}
				s.connTry, again = true, true
				if cr := s.pause(ctx, s.jitter(0), waitJitter); cr != "" {
					return cut(cr, f)
				}
				continue
			}
			// Silent drop vs rate limiting: a TCP read timeout on a group offer is retried
			// once at the SAME base timeout, then a control probe tells a live edge that
			// ignores this offer (rejected/silent_drop, the stage goes on) from one that may
			// be blocking us (the escalation below applies).
			if f.kind == fIOTimeout && rq.do == nil && n == 0 {
				if !s.silentDrop && !silentTried {
					silentTried = true
					if cr := s.pause(ctx, s.jitter(1), waitJitter); cr != "" {
						return cut(cr, f)
					}
					extra, again = 1, true
					continue
				}
				if !silentChecked {
					silentChecked = true
					pass, cres := s.control(ctx, rq, f, n+extra, 1)
					if cres != nil {
						return *cres
					}
					if pass {
						s.silentDrop = true
						s.record(rq, model.ProbeRecord{
							Status: model.StatusRejected, Reason: model.ReasonSilentDrop,
							Evidence: evidenceWith(n+extra, "no response; control ok"), Retries: n + extra, Connected: true,
						})
						return result{kind: kFailed, retries: n + extra}
					}
				}
			}
			if n >= maxRetries {
				reason := f.reason
				if f.kind == fThrottle {
					reason = model.ReasonThrottleExhausted
				}
				return cut(reason, f)
			}
			if cr := s.pause(ctx, s.jitter(n+1), waitJitter); cr != "" {
				return cut(cr, f)
			}
			n++
			again = true
			continue
		}
		// Outcomes without a retry procedure: record and move on.
		s.recordFail(rq, f, n+extra)
		if f.kind == fProto {
			return result{kind: kProto, retries: n + extra}
		}
		return result{kind: kFailed, retries: n + extra}
	}
}

func isUpgradeFailure(err error) bool {
	var uf *upgradeFailure
	return errors.As(err, &uf)
}

// upgradeFailureOf maps a classified STARTTLS upgrade failure to a failure kind: cuts
// end the stage, throttling enters the TLS backoff, unsupported stops the stage, and a
// close or timeout is final (ProbeUpgrade already ran the repeat).
func upgradeFailureOf(err error) failure {
	var uf *upgradeFailure
	errors.As(err, &uf)
	rec := uf.rec
	switch {
	case rec.Reason == model.ReasonProbeBudget, rec.Reason == model.ReasonCircuitOpen,
		rec.Reason == model.ReasonTargetTimeout, rec.Reason == model.ReasonBudgetExhausted:
		return failure{kind: fCut, status: rec.Status, reason: rec.Reason, evidence: rec.Evidence}
	case rec.Status == model.StatusThrottled:
		return failure{kind: fThrottle, evidence: rec.Evidence, throttle: rec.Throttle}
	case rec.Status == model.StatusClosedByPeer, rec.Status == model.StatusTimeout:
		return failure{kind: fRecord, rec: rec}
	case rec.Status == model.StatusUnsupported && rec.Reason == model.ReasonUnsupported:
		return failure{kind: fUnsupported, status: rec.Status, reason: model.ReasonUnsupportedService, evidence: rec.Evidence}
	case rec.Status == model.StatusUnsupported:
		return failure{kind: fProto, status: rec.Status, reason: model.ReasonUnsupportedService, evidence: rec.Evidence}
	case rec.Status == model.StatusRefused:
		return failure{kind: fRefused, status: rec.Status, reason: rec.Reason, evidence: rec.Evidence}
	}
	return failure{kind: fError, status: model.StatusError, reason: model.ReasonProbeError, evidence: rec.Evidence}
}
