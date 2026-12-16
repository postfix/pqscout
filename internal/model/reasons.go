package model

// Reason is the diagnostic / truncated_reason enum.
type Reason string

const (
	ReasonThrottleExhausted             Reason = "throttle_exhausted"
	ReasonIOTimeout                     Reason = "io_timeout"
	ReasonConnectTimeout                Reason = "connect_timeout"
	ReasonConnectLost                   Reason = "connect_lost"
	ReasonPeerClosedMidScan             Reason = "peer_closed_mid_scan"
	ReasonTargetTimeout                 Reason = "target_timeout"
	ReasonBudgetExhausted               Reason = "budget_exhausted"
	ReasonProbeBudget                   Reason = "probe_budget"
	ReasonCircuitOpen                   Reason = "circuit_open"
	ReasonProbeError                    Reason = "probe_error"
	ReasonHandshakeRejectedUnknownCause Reason = "handshake_rejected_unknown_cause"
	ReasonDNSError                      Reason = "dns_error"
	ReasonUnsupportedService            Reason = "unsupported_service"
	ReasonQUICDetected                  Reason = "quic_detected"
	ReasonPortClosed                    Reason = "port_closed"
	ReasonSilence                       Reason = "silence"
	ReasonClosedByPeer                  Reason = "closed_by_peer"
	ReasonPQIntolerant                  Reason = "pq_intolerant"
	ReasonTLSAlert                      Reason = "tls_alert"
	ReasonRefused                       Reason = "refused"
	ReasonUnsupported                   Reason = "unsupported"
	ReasonSilentDrop                    Reason = "silent_drop"
)

var allReasons = []Reason{
	ReasonThrottleExhausted, ReasonIOTimeout, ReasonConnectTimeout, ReasonConnectLost, ReasonPeerClosedMidScan,
	ReasonTargetTimeout, ReasonBudgetExhausted, ReasonProbeBudget, ReasonCircuitOpen, ReasonProbeError,
	ReasonHandshakeRejectedUnknownCause, ReasonDNSError, ReasonUnsupportedService, ReasonQUICDetected,
	ReasonPortClosed, ReasonSilence, ReasonClosedByPeer, ReasonPQIntolerant, ReasonTLSAlert, ReasonRefused,
	ReasonUnsupported, ReasonSilentDrop,
}

// AllReasons returns the full reason enum.
func AllReasons() []Reason { return append([]Reason(nil), allReasons...) }

// ValidReason reports whether r is in the enum.
func ValidReason(r Reason) bool {
	for _, v := range allReasons {
		if v == r {
			return true
		}
	}
	return false
}

// DefaultReason is the status-to-reason table used when no more specific reason applies.
func DefaultReason(s ProbeStatus) Reason {
	switch s {
	case StatusRejected:
		return ReasonHandshakeRejectedUnknownCause
	case StatusUnsupported:
		return ReasonUnsupportedService
	case StatusRefused:
		return ReasonRefused
	case StatusClosedByPeer:
		return ReasonClosedByPeer
	case StatusPQIntolerant:
		return ReasonPQIntolerant
	case StatusThrottled:
		return ReasonThrottleExhausted
	case StatusTimeout:
		return ReasonIOTimeout
	case StatusError:
		return ReasonProbeError
	default:
		return ""
	}
}

// IsCutReason reports whether r marks a stage ended early (a "cut").
func IsCutReason(r Reason) bool {
	switch r {
	case ReasonThrottleExhausted, ReasonBudgetExhausted, ReasonProbeBudget, ReasonCircuitOpen, ReasonTargetTimeout:
		return true
	}
	return false
}
