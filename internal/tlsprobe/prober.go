package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/certinspect"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/scanner"
	"github.com/postfix/pqscout/internal/starttls"
	"github.com/postfix/pqscout/internal/starttls/retry"
)

var _ model.Prober = (*Prober)(nil)

// Prober implements model.Prober using a linear 3-stage hybrid TLS pipeline.
type Prober struct {
	rootPool *x509.CertPool
	ehloHost string
	// probeTimeout is the scanner's base per-probe I/O timeout; retries escalate from it.
	probeTimeout time.Duration
	env          env
}

// NewProber creates a new hybrid TLS/STARTTLS Prober.
func NewProber(rootPool *x509.CertPool, ehloHost string) *Prober {
	return &Prober{
		rootPool:     rootPool,
		ehloHost:     ehloHost,
		probeTimeout: defaultProbeTimeout,
		env:          realEnv(),
	}
}

// SetProbeTimeout sets the base per-probe I/O timeout that retries escalate from
// (x2, then x4). It must match the scanner's --timeout; the default is 5 s.
func (p *Prober) SetProbeTimeout(d time.Duration) {
	if d > 0 {
		p.probeTimeout = d
	}
}

// ProbeTimeout returns the base per-probe I/O timeout retries escalate from.
func (p *Prober) ProbeTimeout() time.Duration { return p.probeTimeout }

// Probe executes Stage 1 (crypto/tls handshake + cert capture), Stage 2 (TLS 1.3 NamedGroup enumeration),
// and Stage 3 (TLS 1.3-1.0 cipher suite enumeration) against target. Every probe outcome is
// recorded in out.Probes; a failing probe goes through the retry procedure (see retry.go).
func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	if out == nil {
		return
	}
	out.TLS = &model.TLSResult{
		StartTLSUsed: target.Protocol.IsSTARTTLS(),
	}
	s := p.newScan(ctx, dial, target, out)
	defer s.finish()

	if ok := s.runStage1(ctx); !ok {
		return
	}

	needNonEmptyKeyShare, ok := s.runStage2(ctx)
	if !ok {
		return
	}

	s.runStage3(ctx, needNonEmptyKeyShare)
}

// finish publishes the truncation fields when the probe set classifies as partial.
func (s *scan) finish() {
	c := model.Classify(s.target.Protocol.TransportNetwork(), s.out.Probes)
	if c.Class != model.ClassPartial {
		return
	}
	s.out.ProbesTruncated = true
	if s.out.TruncatedStage == "" {
		s.out.TruncatedStage = c.Stage
	}
	s.out.TruncatedReason = string(c.Reason)
	s.out.AppendWarning("partial:" + string(c.Reason))
}

// notProbed records groups left unprobed by a cut.
func (s *scan) notProbed(stage string, groups ...[]uint16) {
	for _, gs := range groups {
		for _, g := range gs {
			s.out.Probes = append(s.out.Probes, model.ProbeRecord{
				Stage: stage, Group: groupName(g), Status: model.StatusNotProbed, PQ: isPQGroup(g),
			})
		}
	}
}

func (s *scan) recordOK(stage string, group uint16, evidence string, retries int) {
	rec := model.ProbeRecord{Stage: stage, Status: model.StatusOK, Evidence: evidence, Retries: retries, Connected: true}
	if group != 0 {
		rec.Group, rec.PQ = groupName(group), isPQGroup(group)
	}
	s.out.Probes = append(s.out.Probes, rec)
}

// recordAlert records a fatal alert answer as rejected with the alert code in evidence.
func (s *scan) recordAlert(rq request, resp ServerResponse, retries int) {
	if f, ok := classifyAlert(resp); ok {
		s.recordFail(rq, f, retries)
	}
}

// dialAndUpgrade dials target and, for STARTTLS protocols, upgrades the connection
// through starttls.ProbeUpgrade: a close at the banner is repeated once on a fresh
// connection after the quiet gap, charged to the waiting budget. A failed upgrade is
// returned as *upgradeFailure carrying the finished probe record.
func (s *scan) dialAndUpgrade(ctx context.Context, dial model.DialFunc, target model.Target) (net.Conn, string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, "tls_handshake", err
	}
	if !target.Protocol.IsSTARTTLS() {
		return conn, "", nil
	}
	first := conn // ProbeUpgrade's first attempt reuses the connection just dialled
	next := func(c context.Context) (net.Conn, error) {
		if first != nil {
			c0 := first
			first = nil
			return c0, nil
		}
		return dial(scanner.WithRetry(c))
	}
	renv := retry.Env{
		Base: s.base,
		// ponytail: a spent budget becomes 1ns, i.e. the repeat sleeps ~0 instead of being skipped.
		Budget: max(s.budget, time.Nanosecond),
		Sleep: func(ctx context.Context, d time.Duration) error {
			err := s.env.sleep(ctx, d)
			if err == nil {
				s.budget -= d // quiet gaps are charged to the waiting budget
			}
			return err
		},
		Rand: func(m time.Duration) time.Duration { return time.Duration(s.env.rand() * float64(m)) },
	}
	up, rec := starttls.ProbeUpgrade(ctx, renv.NewSession(ctx), next, target.Protocol, s.ehloHost)
	if up == nil {
		return nil, "starttls", &upgradeFailure{rec: rec}
	}
	retry.Arm(ctx, up, s.base) // post-upgrade I/O gets a fresh base timeout
	if rec.Retries > 0 {
		s.out.Probes = append(s.out.Probes, rec) // recovered: keeps the repeat-succeeded throttle evidence
	}
	return up, "", nil
}

// upgradeFailure is a STARTTLS upgrade that ProbeUpgrade already classified.
type upgradeFailure struct{ rec model.ProbeRecord }

func (e *upgradeFailure) Error() string {
	if e.rec.Evidence != "" {
		return e.rec.Evidence
	}
	return "starttls upgrade failed: " + string(e.rec.Status)
}

// Unwrap exposes the starttls sentinel the record stands for, so errors.Is checks on
// the stage-1 error keep working.
func (e *upgradeFailure) Unwrap() error {
	switch {
	case e.rec.Status == model.StatusThrottled && e.rec.Reason == model.ReasonCircuitOpen:
		return model.ErrCircuitOpen
	case e.rec.Reason == model.ReasonProbeBudget:
		return model.ErrProbeBudgetExceeded
	case e.rec.Status == model.StatusThrottled:
		return starttls.ErrTransientThrottle
	case e.rec.Status == model.StatusClosedByPeer:
		return starttls.ErrClosedByPeer
	case e.rec.Status == model.StatusUnsupported && e.rec.Reason == model.ReasonUnsupported:
		return starttls.ErrSTARTTLSUnsupported
	case e.rec.Status == model.StatusUnsupported:
		return starttls.ErrUnsupportedService
	case e.rec.Status == model.StatusTimeout:
		return os.ErrDeadlineExceeded
	}
	return nil
}

// stage1State carries what one stage 1 attempt learned out of the retry callback.
type stage1State struct {
	state      tls.ConnectionState
	haveState  bool
	certs      [][]byte
	finalErr   error // handshake failure that is an answer, not a transport failure
	lastErr    error // last dial / transport error, for the legacy endpoint error
	lastStage  string
	unsupFound bool
}

// escalate raises the I/O deadline of conn to base<<n, capped by the target timeout.
func (s *scan) escalate(conn net.Conn, n int) {
	if n == 0 {
		return
	}
	dl := s.env.now().Add(s.base << n)
	if s.hasHard && s.hard.Before(dl) {
		dl = s.hard
	}
	_ = conn.SetDeadline(dl)
}

// classifyGoTLSError turns a crypto/tls handshake failure that carries no certificate
// into a probe failure. It never yields error: the peer answered or closed.
func classifyGoTLSError(err error) failure {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "remote error: tls:"):
		return failure{kind: fAlert, status: model.StatusRejected, reason: model.ReasonTLSAlert, evidence: msg}
	case errors.Is(err, io.EOF) || isResetOrPipe(err):
		return failure{kind: fClosed, status: model.StatusClosedByPeer, reason: model.ReasonClosedByPeer, evidence: msg}
	case strings.Contains(msg, "tls:"):
		return failure{kind: fProto, status: model.StatusUnsupported, reason: model.ReasonUnsupportedService, evidence: msg}
	}
	return failure{kind: fAlert, status: model.StatusRejected, reason: model.ReasonHandshakeRejectedUnknownCause, evidence: msg}
}

func (s *scan) runStage1(ctx context.Context) bool {
	target, out := s.target, s.out
	var st stage1State
	attempt := func(ctx context.Context, n int, retry bool) (ServerResponse, phase, error) {
		st = stage1State{}
		return s.stage1Attempt(ctx, n, retry, &st)
	}
	rq := request{stage: model.StageTLSHandshake, do: attempt}
	r := s.run(ctx, rq)
	if r.kind != kOK {
		if errors.Is(st.lastErr, starttls.ErrSTARTTLSUnsupported) {
			supported := false
			out.TLS.StartTLSSupported = &supported
		} else {
			out.Error = legacyStage1Error(ctx, st.lastErr, st.lastStage)
		}
		return false
	}

	if target.Protocol.IsSTARTTLS() {
		supported := true
		out.TLS.StartTLSSupported = &supported
	}
	if st.haveState {
		recordStage1State(out.TLS, st.state)
	}
	switch {
	case st.finalErr == nil || len(st.certs) > 0:
		ev := r.evidence
		if st.finalErr != nil {
			ev = evidenceWith(r.retries, "certificate captured, handshake incomplete: "+st.finalErr.Error())
		}
		s.recordOK(model.StageTLSHandshake, 0, ev, r.retries)
	default:
		s.recordFail(request{stage: model.StageTLSHandshake}, classifyGoTLSError(st.finalErr), r.retries)
	}

	if len(st.certs) > 0 {
		populateCerts(out, st.certs, target.SNI, s.rootPool)
	} else {
		out.AppendWarning("tls_stage1_cert_unavailable")
	}
	return true
}

// stage1Attempt is one stage 1 try: dial (+ STARTTLS), crypto/tls handshake with the
// modern config, and a legacy TLS 1.0-1.3 retry when no certificate was captured. It
// returns an error only for failures the retry procedure handles (dial, throttle,
// timeouts); a handshake that fails with an answer is left in st.
func (s *scan) stage1Attempt(ctx context.Context, n int, retry bool, st *stage1State) (ServerResponse, phase, error) {
	target := s.target
	dctx := ctx
	if retry {
		dctx = scanner.WithRetry(ctx)
	}
	conn, errStage, err := s.dialAndUpgrade(dctx, s.dial, target)
	if err != nil {
		st.lastErr, st.lastStage = err, errStage
		ph := phaseDial
		if errStage == "starttls" && isNetTimeout(err) {
			ph = phaseIO
		}
		return ServerResponse{}, ph, err
	}
	s.escalate(conn, n)

	modernState, capturedCerts, modernErr := s.doGoTLSHandshake(ctx, conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         target.SNI,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
	})
	st.certs = capturedCerts

	if modernErr == nil {
		st.state, st.haveState = modernState, true
		return ServerResponse{}, phaseIO, nil
	}
	if len(capturedCerts) == 0 && ctx.Err() == nil {
		// Retry once with TLS 1.0-1.3 and union of standard + insecure cipher suites.
		conn2, errStage2, dialErr2 := s.dialAndUpgrade(scanner.WithRetry(ctx), s.dial, target)
		if dialErr2 != nil {
			st.lastErr, st.lastStage = dialErr2, errStage2
			if errors.Is(dialErr2, starttls.ErrTransientThrottle) ||
				errors.Is(dialErr2, model.ErrCircuitOpen) || errors.Is(dialErr2, model.ErrProbeBudgetExceeded) ||
				(isTransportTimeoutOrCancel(modernErr, ctx) && isTransportTimeoutOrCancel(dialErr2, ctx)) {
				return ServerResponse{}, phaseDial, dialErr2
			}
			st.finalErr = modernErr
			return ServerResponse{}, phaseIO, nil
		}
		s.escalate(conn2, n)
		legacyState, legacyCerts, legacyErr := s.doGoTLSHandshake(ctx, conn2, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         target.SNI,
			MinVersion:         tls.VersionTLS10,
			CipherSuites:       allGoCipherSuites(),
		})
		if len(legacyCerts) > 0 {
			st.certs = legacyCerts
		}
		if legacyErr == nil {
			st.state, st.haveState = legacyState, true
			return ServerResponse{}, phaseIO, nil
		}
		st.finalErr = legacyErr
		if len(st.certs) == 0 && isTransportTimeoutOrCancel(modernErr, ctx) && isTransportTimeoutOrCancel(legacyErr, ctx) {
			st.lastErr, st.lastStage = legacyErr, "tls_handshake"
			return ServerResponse{}, phaseIO, legacyErr
		}
		return ServerResponse{}, phaseIO, nil
	}
	st.finalErr = modernErr
	if len(capturedCerts) == 0 && ctx.Err() != nil {
		st.lastErr, st.lastStage = modernErr, "tls_handshake"
		return ServerResponse{}, phaseIO, modernErr
	}
	return ServerResponse{}, phaseIO, nil
}

// legacyStage1Error keeps the pre-1.1 endpoint error codes for stage 1 failures that
// had one; answers such as throttling or a closed connection carry none (the class
// table derives the diagnostic).
func legacyStage1Error(ctx context.Context, err error, stage string) *model.EndpointError {
	if err == nil ||
		errors.Is(err, starttls.ErrSTARTTLSUnsupported) || errors.Is(err, starttls.ErrTransientThrottle) ||
		errors.Is(err, model.ErrProbeBudgetExceeded) {
		return nil
	}
	if f := classifyProbeFailure(ctx, phaseDial, err); f.kind == fClosed || f.kind == fReset || f.kind == fRecord {
		return nil
	}
	return classifyStage1Error(err, stage, ctx)
}

func (p *Prober) doGoTLSHandshake(ctx context.Context, conn net.Conn, cfg *tls.Config) (tls.ConnectionState, [][]byte, error) {
	var captured [][]byte
	clonedCfg := cfg.Clone()
	clonedCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		captured = cloneRawCerts(rawCerts)
		return nil
	}
	tlsConn := tls.Client(conn, clonedCfg)
	defer tlsConn.Close()

	err := tlsConn.HandshakeContext(ctx)
	state := tlsConn.ConnectionState()
	return state, captured, err
}

func recordStage1State(res *model.TLSResult, state tls.ConnectionState) {
	verName := VersionName(state.Version)
	res.NegotiatedVersion = verName
	res.NegotiatedCipher = CipherSuiteName(state.CipherSuite)
	if state.CurveID != 0 {
		res.NegotiatedGroup = NamedGroupName(uint16(state.CurveID))
	}
	if state.Version == tls.VersionTLS13 {
		pref := isStage1HybridCurve(uint16(state.CurveID))
		res.PQCKEXPreferred = &pref
		if state.CurveID != 0 {
			appendSupportedGroup(res, ToNamedGroupInfo(uint16(state.CurveID), verName, "handshake"))
		}
	}
	appendAcceptedVersion(res, verName)
	appendAcceptedCipher(res, ToCipherSuiteInfo(state.CipherSuite, verName))
}

func allGoCipherSuites() []uint16 {
	std := tls.CipherSuites()
	insec := tls.InsecureCipherSuites()
	seen := make(map[uint16]struct{}, len(std)+len(insec))
	out := make([]uint16, 0, len(std)+len(insec))
	for _, s := range std {
		if _, ok := seen[s.ID]; !ok {
			seen[s.ID] = struct{}{}
			out = append(out, s.ID)
		}
	}
	for _, s := range insec {
		if _, ok := seen[s.ID]; !ok {
			seen[s.ID] = struct{}{}
			out = append(out, s.ID)
		}
	}
	return out
}

func (s *scan) runStage2(ctx context.Context) (bool, bool) {
	const stage = model.StageTLSGroups
	if s.out.TLS.NegotiatedVersion != "TLS 1.3" {
		// 1-probe TLS 1.3 check before enumerating groups.
		supported, ok := s.checkTLS13Supported(ctx)
		if !ok {
			return false, false
		}
		if !supported {
			s.out.TLS.PQCGroupScanComplete = true
			return false, true
		}
	}

	needNonEmptyKeyShare := false
	batches := [][]uint16{pqcGroupBatchIDs, classicalGroupBatchIDs}
	for bi, batch := range batches {
		later := batches[bi+1:]
		if needNonEmptyKeyShare {
			if ok := s.probeGroupsNonEmptySingle(ctx, batch, later); !ok {
				return true, false
			}
			continue
		}

		remaining := slices.Clone(batch)
	probing:
		for len(remaining) > 0 {
			rq := request{
				stage:  stage,
				groups: remaining,
				pq:     bi == 0,
				opts: HelloOptions{
					Version:           VersionTLS13,
					SNI:               s.target.SNI,
					CipherSuites:      tls13SuiteIDs,
					NamedGroups:       remaining,
					EmptyKeyShare:     true,
					IncludePQCSigAlgs: true,
				},
			}
			r := s.run(ctx, rq)
			switch r.kind {
			case kCut:
				s.notProbed(stage, remaining)
				s.notProbed(stage, later...)
				return needNonEmptyKeyShare, false
			case kProto:
				s.out.AppendWarning("tls_protocol_error")
				return needNonEmptyKeyShare, true
			case kFailed:
				break probing
			}
			resp := r.resp

			if resp.AlertLevel != 0 {
				// (1) On batched decode_error (50) or illegal_parameter (47) (or missing_extension 109),
				// retry with single-group empty key_share probes.
				if resp.AlertDesc == 50 || resp.AlertDesc == 47 || resp.AlertDesc == 109 {
					switched, ok := s.probeGroupsEmptySingle(ctx, remaining, later)
					if switched {
						needNonEmptyKeyShare = true
					}
					if !ok {
						return needNonEmptyKeyShare, false
					}
				} else {
					s.recordAlert(rq, resp, r.retries)
				}
				break
			}

			if resp.HandshakeVersion != VersionTLS13 || resp.SelectedGroup == 0 {
				break
			}
			idx := slices.Index(remaining, resp.SelectedGroup)
			if idx < 0 {
				break
			}
			appendSupportedGroup(s.out.TLS, ToNamedGroupInfo(resp.SelectedGroup, "TLS 1.3", groupDetectionMode(resp)))
			s.recordOK(stage, resp.SelectedGroup, r.evidence, r.retries)
			remaining = slices.Delete(remaining, idx, idx+1)
		}
	}

	s.out.TLS.PQCGroupScanComplete = true
	return needNonEmptyKeyShare, true
}

func (s *scan) checkTLS13Supported(ctx context.Context) (supported bool, ok bool) {
	attempts := [][]uint16{
		allTLS13GroupIDs(),
		{0x001d, 0x0017},
	}
	for i, groups := range attempts {
		rq := request{stage: model.StageTLSGroups, opts: HelloOptions{
			Version:           VersionTLS13,
			SNI:               s.target.SNI,
			CipherSuites:      tls13SuiteIDs,
			NamedGroups:       groups,
			KeyShareGroup:     0x001d,
			IncludePQCSigAlgs: true,
		}}
		r := s.run(ctx, rq)
		switch r.kind {
		case kCut:
			s.notProbed(model.StageTLSGroups, allTLS13GroupIDs())
			return false, false
		case kProto:
			s.out.AppendWarning("tls_protocol_error")
			return false, false
		case kFailed:
			return false, true
		}
		resp := r.resp
		if resp.AlertLevel != 0 {
			if i == 0 && (resp.AlertDesc == 47 || resp.AlertDesc == 50) {
				continue
			}
			s.recordAlert(rq, resp, r.retries)
			return false, true
		}
		return resp.HandshakeVersion == VersionTLS13, true
	}
	return false, true
}

// probeGroupsEmptySingle probes groups one by one with an empty key_share. later are
// the groups of the following batches, recorded as not_probed when a cut ends the stage.
func (s *scan) probeGroupsEmptySingle(ctx context.Context, groups []uint16, later [][]uint16) (bool, bool) {
	const stage = model.StageTLSGroups
	for i, g := range groups {
		rq := request{
			stage:  stage,
			groups: []uint16{g},
			pq:     isPQGroup(g),
			opts: HelloOptions{
				Version:           VersionTLS13,
				SNI:               s.target.SNI,
				CipherSuites:      tls13SuiteIDs,
				NamedGroups:       []uint16{g},
				EmptyKeyShare:     true,
				IncludePQCSigAlgs: true,
			},
		}
		r := s.run(ctx, rq)
		switch r.kind {
		case kCut:
			s.notProbed(stage, groups[i+1:])
			s.notProbed(stage, later...)
			return false, false
		case kProto:
			s.out.AppendWarning("tls_protocol_error")
			return false, true
		case kFailed:
			continue
		}
		resp := r.resp

		if resp.AlertLevel != 0 {
			// (2) Only if a single-group empty key_share probe returns illegal_parameter (47) or
			// missing_extension (109), switch to single-group non-empty ephemeral key_share probes.
			if resp.AlertDesc == 47 || resp.AlertDesc == 109 {
				ok := s.probeGroupsNonEmptySingle(ctx, groups[i:], later)
				return true, ok
			}
			s.recordAlert(rq, resp, r.retries)
			continue
		}

		if resp.HandshakeVersion == VersionTLS13 && resp.SelectedGroup == g {
			appendSupportedGroup(s.out.TLS, ToNamedGroupInfo(g, "TLS 1.3", groupDetectionMode(resp)))
			s.recordOK(stage, g, r.evidence, r.retries)
		}
	}
	return false, true
}

func (s *scan) probeGroupsNonEmptySingle(ctx context.Context, groups []uint16, later [][]uint16) bool {
	const stage = model.StageTLSGroups
	for i, g := range groups {
		if !SupportsNonEmptyKeyShare(g) {
			s.out.AppendWarning("tls13_nonempty_keyshare_skipped_groups")
			continue
		}
		rq := request{
			stage:  stage,
			groups: []uint16{g},
			pq:     isPQGroup(g),
			opts: HelloOptions{
				Version:           VersionTLS13,
				SNI:               s.target.SNI,
				CipherSuites:      tls13SuiteIDs,
				NamedGroups:       []uint16{g},
				KeyShareGroup:     g,
				IncludePQCSigAlgs: true,
			},
		}
		r := s.run(ctx, rq)
		switch r.kind {
		case kCut:
			s.notProbed(stage, groups[i+1:])
			s.notProbed(stage, later...)
			return false
		case kProto:
			s.out.AppendWarning("tls_protocol_error")
			return true
		case kFailed:
			continue
		}
		resp := r.resp
		if resp.AlertLevel != 0 {
			s.recordAlert(rq, resp, r.retries)
			continue
		}
		if resp.HandshakeVersion == VersionTLS13 && resp.SelectedGroup == g {
			appendSupportedGroup(s.out.TLS, ToNamedGroupInfo(g, "TLS 1.3", groupDetectionMode(resp)))
			s.recordOK(stage, g, r.evidence, r.retries)
		}
	}
	return true
}

func (s *scan) runStage3(ctx context.Context, needNonEmptyKeyShare bool) {
	versions := []uint16{VersionTLS13, VersionTLS12, VersionTLS11, VersionTLS10}

	tls13Groups := discoveredTLS13GroupIDs(s.out.TLS)
	if len(tls13Groups) == 0 {
		tls13Groups = allTLS13GroupIDs()
	}

	for _, ver := range versions {
		verName := VersionName(ver)
		batches := CipherBatchesForVersion(ver)
		downgraded := false

		for _, batch := range batches {
			if downgraded {
				break
			}
			remaining := slices.Clone(batch)
			for len(remaining) > 0 {
				opts := HelloOptions{
					Version:      ver,
					SNI:          s.target.SNI,
					CipherSuites: remaining,
				}
				switch ver {
				case VersionTLS13:
					opts.NamedGroups = tls13Groups
					opts.IncludePQCSigAlgs = true
					if needNonEmptyKeyShare {
						if ks := firstKeyShareGroup(tls13Groups); ks != 0 {
							opts.KeyShareGroup = ks
						} else {
							opts.EmptyKeyShare = true
						}
					} else {
						opts.EmptyKeyShare = true
					}
				case VersionTLS12, VersionTLS11, VersionTLS10:
					opts.NamedGroups = classicalTLS1012CurveIDs
				}

				needCerts := ver <= VersionTLS12 && len(s.out.TLS.CertChain) == 0
				r := s.run(ctx, request{stage: model.StageTLSCiphers, opts: opts, needCerts: needCerts})
				switch r.kind {
				case kCut:
					return
				case kProto:
					s.out.AppendWarning("tls_protocol_error")
					return
				case kFailed:
					remaining = nil
					continue
				}
				resp := r.resp

				if resp.AlertLevel != 0 {
					break
				}
				// RFC 5246 §E.1 downgrade guard: negotiated version must match probed version.
				if resp.HandshakeVersion != ver {
					downgraded = true
					break
				}

				idx := slices.Index(remaining, resp.CipherSuite)
				if idx < 0 {
					break
				}

				if !slices.Contains(s.out.TLS.AcceptedVersions, verName) {
					s.recordOK(model.StageTLSCiphers, 0, evidenceWith(r.retries, verName+" accepted"), r.retries)
				}
				appendAcceptedVersion(s.out.TLS, verName)
				appendAcceptedCipher(s.out.TLS, ToCipherSuiteInfo(resp.CipherSuite, verName))

				if needCerts && len(resp.RawCerts) > 0 && len(s.out.TLS.CertChain) == 0 {
					populateCerts(s.out, resp.RawCerts, s.target.SNI, s.rootPool)
				}

				remaining = slices.Delete(remaining, idx, idx+1)
			}
		}
	}

	s.out.TLS.CipherScanComplete = true
}

func baselineControlHello(sni string, tlsRes *model.TLSResult) HelloOptions {
	if tlsRes != nil && (tlsRes.NegotiatedVersion == "TLS 1.3" || slices.Contains(tlsRes.AcceptedVersions, "TLS 1.3") || len(tlsRes.SupportedGroups) > 0) {
		return HelloOptions{
			Version:           VersionTLS13,
			SNI:               sni,
			CipherSuites:      []uint16{0x1301, 0x1302, 0x1303},
			NamedGroups:       []uint16{0x11ec, 0x001d, 0x0017, 0x0018},
			KeyShareGroup:     0x001d,
			IncludePQCSigAlgs: true,
		}
	}
	return HelloOptions{
		Version:      VersionTLS12,
		SNI:          sni,
		CipherSuites: []uint16{0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0x009c, 0x002f},
		NamedGroups:  classicalTLS1012CurveIDs,
	}
}

func classifyStage1Error(err error, stage string, ctx context.Context) *model.EndpointError {
	if stage == "" {
		stage = "tls_handshake"
	}
	code := "protocol_error"
	switch {
	case errors.Is(err, model.ErrCircuitOpen):
		code = "circuit_open"
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		code = "probe_budget"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) || isNetTimeout(err):
		code = "timeout"
	default:
		var opErr *net.OpError
		if errors.As(err, &opErr) {
			code = "dial_error"
		}
	}
	return &model.EndpointError{
		Code:    code,
		Stage:   stage,
		Message: err.Error(),
	}
}

func populateCerts(out *model.EndpointResult, rawCerts [][]byte, serverName string, rootPool *x509.CertPool) {
	now := time.Now().UTC()
	chain := make([]model.CertInfo, 0, len(rawCerts))
	for i, der := range rawCerts {
		ci, err := certinspect.InspectDER(der, i, now)
		if err != nil {
			out.AppendWarning("tls_cert_parse_error")
			continue
		}
		chain = append(chain, ci)
	}
	out.TLS.CertChain = chain
	trust := certinspect.VerifyChain(rawCerts, serverName, rootPool, now)
	out.TLS.ChainTrust = &trust
}

func cloneRawCerts(rawCerts [][]byte) [][]byte {
	if len(rawCerts) == 0 {
		return nil
	}
	out := make([][]byte, len(rawCerts))
	for i, c := range rawCerts {
		out[i] = slices.Clone(c)
	}
	return out
}

func groupDetectionMode(resp ServerResponse) string {
	if resp.IsHRR {
		return "hrr"
	}
	return "server_hello"
}

func appendAcceptedVersion(res *model.TLSResult, version string) {
	if version == "" || slices.Contains(res.AcceptedVersions, version) {
		return
	}
	res.AcceptedVersions = append(res.AcceptedVersions, version)
}

func appendAcceptedCipher(res *model.TLSResult, info model.CipherSuiteInfo) {
	for _, existing := range res.AcceptedCiphers {
		if existing.ID == info.ID && existing.TLSVersion == info.TLSVersion {
			return
		}
	}
	res.AcceptedCiphers = append(res.AcceptedCiphers, info)
}

func appendSupportedGroup(res *model.TLSResult, info model.NamedGroupInfo) {
	for i, existing := range res.SupportedGroups {
		if existing.ID == info.ID && existing.TLSVersion == info.TLSVersion {
			if existing.DetectionMode != "handshake" && info.DetectionMode == "handshake" {
				res.SupportedGroups[i] = info
			}
			return
		}
	}
	res.SupportedGroups = append(res.SupportedGroups, info)
}

func discoveredTLS13GroupIDs(res *model.TLSResult) []uint16 {
	var out []uint16
	for _, g := range res.SupportedGroups {
		if g.TLSVersion == "TLS 1.3" && !slices.Contains(out, g.ID) {
			out = append(out, g.ID)
		}
	}
	return out
}

func firstKeyShareGroup(groups []uint16) uint16 {
	for _, g := range groups {
		if SupportsNonEmptyKeyShare(g) {
			return g
		}
	}
	return 0
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		data = data[n:]
		if err != nil {
			return err
		}
	}
	return nil
}

func isNetTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isTransportTimeoutOrCancel(err error, ctx context.Context) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || isNetTimeout(err) {
		return true
	}
	// Distinguish dial errors from TLS handshake alerts/EOF.
	msg := err.Error()
	if strings.Contains(msg, "tls:") || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func isResetOrPipe(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrUnexpectedEOF)
}

func isWireProtocolErr(err error) bool {
	return errors.Is(err, errRecordTooLarge) ||
		errors.Is(err, errHandshakeTooLarge) ||
		errors.Is(err, errMalformedTLS) ||
		errors.Is(err, errUnsupportedKeyShare)
}
