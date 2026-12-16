package model

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// Classification is the result of classifying an endpoint over its whole probe set.
type Classification struct {
	Class        EndpointClass
	Reachability Reachability
	Reason       Reason // partial: the cut / row reason; others: the diagnostic reason
	Stage        string
	Diagnostic   *Diagnostic // nil for graded
	OKReal       int
}

// OKReal counts non-control ok probes: the "ok" of the class table.
func OKReal(probes []ProbeRecord) int {
	n := 0
	for _, p := range probes {
		if p.Status == StatusOK && !p.Control {
			n++
		}
	}
	return n
}

// established reports whether the peer answered at transport level during p.
// For UDP only an actual reply counts, never the socket connect.
func established(p ProbeRecord, transport string) bool {
	if p.Connected {
		return true
	}
	switch p.Status {
	case StatusOK, StatusRejected, StatusUnsupported, StatusPQIntolerant, StatusThrottled, StatusClosedByPeer:
		return true
	case StatusTimeout:
		return transport == "tcp" && p.Reason == ReasonIOTimeout
	}
	return false
}

func isConnectFailure(p ProbeRecord) bool {
	return p.Status == StatusRefused || (p.Status == StatusTimeout && p.Reason == ReasonConnectTimeout)
}

// cutReason returns p's cut reason when p ended a stage early. With ok>=1 a
// timeout or TCP refusal is itself a cut.
func cutReason(p ProbeRecord, okReal int) (Reason, bool) {
	if p.Status == StatusNotTested || p.Status == StatusNotProbed || p.Status == StatusOK {
		return "", false
	}
	if IsCutReason(p.Reason) {
		return p.Reason, true
	}
	if p.Status == StatusThrottled {
		return ReasonThrottleExhausted, true
	}
	if okReal >= 1 {
		switch p.Status {
		case StatusTimeout:
			if p.Reason == ReasonConnectTimeout {
				return ReasonConnectTimeout, true
			}
			return ReasonIOTimeout, true
		case StatusRefused:
			return ReasonConnectLost, true
		}
	}
	return "", false
}

func diag(p ProbeRecord, reason Reason) *Diagnostic {
	if reason == "" {
		reason = p.Reason
	}
	if reason == "" {
		reason = DefaultReason(p.Status)
	}
	return &Diagnostic{Status: p.Status, Reason: reason, Evidence: p.Evidence}
}

func reachabilityFor(c EndpointClass) Reachability {
	switch c {
	case ClassUnconfirmed:
		return ReachUnconfirmed
	case ClassUnreachable:
		return ReachUnreachable
	}
	return ReachReachable
}

// Classify applies the numbered class table (first match wins) to an endpoint's whole
// probe set. transport is "tcp" or "udp".
func Classify(transport string, probes []ProbeRecord) Classification {
	ok := OKReal(probes)
	res := func(c EndpointClass, p ProbeRecord, reason Reason) Classification {
		cl := Classification{Class: c, Reachability: reachabilityFor(c), Stage: p.Stage, OKReal: ok}
		if c != ClassGraded {
			cl.Diagnostic = diag(p, reason)
			cl.Reason = cl.Diagnostic.Reason
		}
		return cl
	}
	firstIdx := func(pred func(i int, p ProbeRecord) bool) int {
		for i, p := range probes {
			if pred(i, p) {
				return i
			}
		}
		return -1
	}
	firstOK := firstIdx(func(_ int, p ProbeRecord) bool { return p.Status == StatusOK && !p.Control })

	// 1 and 2: error probes.
	if i := firstIdx(func(_ int, p ProbeRecord) bool { return p.Status == StatusError }); i >= 0 {
		if ok == 0 {
			return res(ClassErrored, probes[i], "")
		}
		return res(ClassPartial, probes[i], ReasonProbeError)
	}
	// 3: ok=0, throttle evidence and a cut that ended the retries.
	if ok == 0 {
		hasEvidence := firstIdx(func(_ int, p ProbeRecord) bool { return p.Throttle != "" }) >= 0
		if hasEvidence {
			if i := firstIdx(func(_ int, p ProbeRecord) bool {
				return IsCutReason(p.Reason) || p.Status == StatusThrottled && p.Throttle == ""
			}); i >= 0 {
				r, _ := cutReason(probes[i], ok)
				return res(ClassPartial, probes[i], r)
			}
		}
	}
	// 4: ok>=1 and a later closed_by_peer / unexpected reset.
	if ok >= 1 {
		if i := firstIdx(func(i int, p ProbeRecord) bool {
			return i > firstOK && (p.Status == StatusClosedByPeer || p.Reason == ReasonPeerClosedMidScan)
		}); i >= 0 {
			return res(ClassPartial, probes[i], ReasonPeerClosedMidScan)
		}
		// 5: any other cut.
		for _, p := range probes {
			if r, cut := cutReason(p, ok); cut {
				return res(ClassPartial, p, r)
			}
		}
	}
	// 6 and 7: connect failures.
	if ok == 0 {
		if i := firstIdx(func(_ int, p ProbeRecord) bool { return isConnectFailure(p) }); i >= 0 {
			if firstIdx(func(j int, p ProbeRecord) bool { return j < i && established(p, transport) }) >= 0 {
				return res(ClassPartial, probes[i], ReasonConnectLost)
			}
			if firstIdx(func(_ int, p ProbeRecord) bool { return established(p, transport) }) < 0 {
				return res(ClassUnreachable, probes[i], "")
			}
		}
		// 8: UDP silence on every probe.
		if transport == "udp" && firstIdx(func(_ int, p ProbeRecord) bool { return established(p, transport) }) < 0 {
			if i := firstIdx(func(_ int, p ProbeRecord) bool {
				return p.Status == StatusTimeout && (p.Reason == ReasonIOTimeout || p.Reason == ReasonSilence || p.Reason == "")
			}); i >= 0 {
				return res(ClassUnconfirmed, probes[i], ReasonSilence)
			}
		}
		// 9: unsupported.
		if i := firstIdx(func(_ int, p ProbeRecord) bool { return p.Status == StatusUnsupported }); i >= 0 {
			return res(ClassNA, probes[i], "")
		}
		// 10: handshake rejected / pq_intolerant without any ok_real.
		if i := firstIdx(func(_ int, p ProbeRecord) bool { return p.Status == StatusRejected || p.Status == StatusPQIntolerant }); i >= 0 {
			return res(ClassNA, probes[i], "")
		}
		// 11: TCP close or silence (after the retry procedure or a skipped retry).
		if transport == "tcp" {
			match := func(_ int, p ProbeRecord) bool { return p.Status == StatusClosedByPeer || p.Status == StatusTimeout }
			i := firstIdx(func(i int, p ProbeRecord) bool { return match(i, p) && IsCutReason(p.Reason) })
			if i < 0 {
				i = firstIdx(match)
			}
			if i >= 0 {
				return res(ClassNA, probes[i], "")
			}
		}
		// 12: any other non-ok status or cut.
		if i := firstIdx(func(_ int, p ProbeRecord) bool {
			return p.Status != StatusOK && p.Status != StatusNotTested && p.Status != StatusNotProbed
		}); i >= 0 {
			return res(ClassNA, probes[i], "")
		}
		return res(ClassNA, ProbeRecord{Status: StatusUnsupported, Reason: ReasonUnsupportedService, Evidence: "no probes recorded"}, "")
	}
	// 13: ok>=1, no cut, no error.
	return Classification{Class: ClassGraded, Reachability: ReachReachable, OKReal: ok}
}

// ClassifyEndpoint classifies ep from its probes, deriving them from the legacy
// fields (error, probes_truncated) when the prober recorded none.
func ClassifyEndpoint(ep EndpointResult) Classification {
	probes := ep.Probes
	if len(probes) == 0 {
		probes = legacyProbes(ep)
	}
	return Classify(ep.Target.Protocol.TransportNetwork(), probes)
}

// legacyProbes synthesizes a probe set from pre-1.1 fields so probers that do not
// record probes yet are still classified.
func legacyProbes(ep EndpointResult) []ProbeRecord {
	tcp := ep.Target.Protocol.TransportNetwork() == "tcp"
	var out []ProbeRecord
	if ep.Error != nil {
		p := ProbeRecord{Stage: ep.Error.Stage, Evidence: ep.Error.Message}
		switch ep.Error.Code {
		case "dns_error":
			p.Status, p.Reason = StatusRefused, ReasonDNSError
		case "dial_error":
			p.Status, p.Reason = StatusRefused, ReasonRefused
		case "timeout":
			p.Status = StatusTimeout
			if tcp && (ep.Error.Stage == StageResolve || ep.Error.Stage == StageTLSHandshake || ep.Error.Stage == "") {
				p.Reason = ReasonConnectTimeout
			} else {
				p.Reason = ReasonIOTimeout
			}
		case "rate_limited":
			p.Status, p.Reason = StatusThrottled, ReasonThrottleExhausted
		case "probe_budget":
			p.Status, p.Reason = StatusThrottled, ReasonProbeBudget
		case "circuit_open":
			p.Status, p.Reason = StatusThrottled, ReasonCircuitOpen
		default:
			p.Status, p.Reason = StatusError, ReasonProbeError
		}
		out = append(out, p)
	} else {
		out = append(out, ProbeRecord{Stage: "scan", Status: StatusOK})
	}
	if ep.ProbesTruncated {
		r := Reason(ep.TruncatedReason)
		if r == "rate_limited" {
			r = ReasonThrottleExhausted
		}
		if !IsCutReason(r) {
			r = ReasonTargetTimeout
		}
		st := StatusTimeout
		if r == ReasonThrottleExhausted || r == ReasonCircuitOpen {
			st = StatusThrottled
		}
		out = append(out, ProbeRecord{Stage: ep.TruncatedStage, Status: st, Reason: r})
	}
	return out
}

// ApplyClassification records the class, reachability, diagnostic and probe list on
// ep, keeps legacy fields consistent (error populated except for graded and ok>=1
// partial endpoints; truncated_* for partial). It runs once per endpoint.
func ApplyClassification(ep *EndpointResult) {
	if ep.EndpointClass != "" {
		return
	}
	if len(ep.Probes) == 0 {
		ep.Probes = legacyProbes(*ep)
	}
	c := Classify(ep.Target.Protocol.TransportNetwork(), ep.Probes)
	ep.EndpointClass, ep.Reachability, ep.Diagnostic = c.Class, c.Reachability, c.Diagnostic
	if c.Class == ClassPartial {
		ep.ProbesTruncated = true
		ep.TruncatedReason = string(c.Reason)
		if ep.TruncatedStage == "" {
			ep.TruncatedStage = c.Stage
		}
	}
	if ep.Error != nil || c.Class == ClassGraded {
		return
	}
	needsError := c.Class != ClassPartial || c.OKReal == 0 || c.Diagnostic.Status == StatusError
	if needsError {
		ep.Error = errorFromDiagnostic(c)
	}
}

func errorFromDiagnostic(c Classification) *EndpointError {
	d := c.Diagnostic
	code := string(d.Status)
	switch {
	case d.Reason == ReasonCircuitOpen:
		code = "circuit_open"
	case d.Status == StatusRefused && d.Reason == ReasonDNSError:
		code = "dns_error"
	case d.Status == StatusRefused:
		code = "dial_error"
	case d.Status == StatusError:
		code = "protocol_error"
	}
	return &EndpointError{Code: code, Stage: c.Stage, Message: DiagnosticText(c.Class, *d)}
}

// DiagnosticText is the human wording for a diagnostic.
func DiagnosticText(class EndpointClass, d Diagnostic) string {
	var s string
	switch {
	case class == ClassUnconfirmed:
		s = "no UDP reply (inconclusive)"
	case d.Reason == ReasonPortClosed:
		s = "port closed"
	case d.Reason == ReasonQUICDetected:
		s = "QUIC detected"
	case d.Status == StatusRejected || d.Status == StatusPQIntolerant:
		s = "handshake rejected"
	case class == ClassPartial:
		s = "scan incomplete"
	default:
		s = string(d.Status)
	}
	s = fmt.Sprintf("%s (%s)", s, d.Reason)
	if d.Evidence != "" {
		s += ": " + d.Evidence
	}
	return s
}

// ClassifyDialError maps a dial or syscall error to a probe status and reason.
// Network and resolve failures are "refused", so a down VPN yields unreachable
// endpoints rather than errored ones; only unclassified failures yield error.
func ClassifyDialError(err error) (ProbeStatus, Reason) {
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return StatusRefused, ReasonDNSError
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return StatusRefused, ReasonRefused
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return StatusTimeout, ReasonConnectTimeout
	}
	return StatusError, ReasonProbeError
}

// EffectiveClass returns the recorded class, or for endpoints not yet classified
// (hand-built or pre-1.1) errored when a legacy error is set, else graded.
func (e EndpointResult) EffectiveClass() EndpointClass {
	switch {
	case e.EndpointClass != "":
		return e.EndpointClass
	case e.Error != nil:
		return ClassErrored
	}
	return ClassGraded
}

// HasData reports whether the endpoint carries probed data that can be graded:
// graded endpoints, and partial endpoints with at least one non-control ok probe.
func (e EndpointResult) HasData() bool {
	switch e.EffectiveClass() {
	case ClassGraded:
		return true
	case ClassPartial:
		return OKReal(e.Probes) > 0
	}
	return false
}
