package model

import "fmt"

// ProbeStatus is the final outcome of one probe. "partial" is an endpoint class
// and a reason, never a probe status.
type ProbeStatus string

const (
	StatusOK           ProbeStatus = "ok"
	StatusUnsupported  ProbeStatus = "unsupported"
	StatusRejected     ProbeStatus = "rejected"
	StatusThrottled    ProbeStatus = "throttled" // final status means retries were exhausted
	StatusClosedByPeer ProbeStatus = "closed_by_peer"
	StatusRefused      ProbeStatus = "refused" // RST at connect, ECONNREFUSED, ICMP unreachable, resolve failure
	StatusTimeout      ProbeStatus = "timeout" // reason connect_timeout | io_timeout
	StatusPQIntolerant ProbeStatus = "pq_intolerant"
	StatusError        ProbeStatus = "error"
	// Per-group markers, not probe outcomes: both contribute no findings.
	StatusNotTested ProbeStatus = "not_tested" // skipped by a flag; not a cut
	StatusNotProbed ProbeStatus = "not_probed" // left unprobed by a cut
)

// Reachability is the transport-level view of an endpoint.
type Reachability string

const (
	ReachReachable   Reachability = "reachable"
	ReachUnconfirmed Reachability = "unconfirmed"
	ReachUnreachable Reachability = "unreachable"
)

// EndpointClass is the single mutually exclusive class every endpoint falls in.
type EndpointClass string

const (
	ClassGraded      EndpointClass = "graded"
	ClassErrored     EndpointClass = "errored"
	ClassNA          EndpointClass = "n/a"
	ClassPartial     EndpointClass = "partial"
	ClassUnconfirmed EndpointClass = "unconfirmed"
	ClassUnreachable EndpointClass = "unreachable"
)

// Stage names used by ProbeRecord.Stage (the stage enum).
const (
	StageResolve       = "resolve"
	StageStartTLS      = "starttls"
	StageBanner        = "banner"
	StageTLSHandshake  = "tls_handshake"
	StageTLSGroups     = "tls_groups"
	StageTLSCiphers    = "tls_ciphers"
	StageSSHKexinit    = "ssh_kexinit"
	StageSSHHostkeys   = "ssh_hostkeys"
	StageOpenVPNReset  = "openvpn_reset"
	StageQUICHandshake = "quic_handshake"
	StageIKEInit       = "ike_init"
	StageDTLSHandshake = "dtls_handshake"
)

// ThrottleEvidence is the CLOSED list of observations that mark a failure as
// throttling. A bare first reset or EOF is not evidence.
type ThrottleEvidence string

const (
	ThrottleBye421               ThrottleEvidence = "421_bye"
	ThrottleStartTLS4xx          ThrottleEvidence = "starttls_4xx"
	ThrottleResetAfterControl    ThrottleEvidence = "reset_after_control"
	ThrottleRepeatSucceeded      ThrottleEvidence = "repeat_succeeded"
	ThrottlePQResetControlPassed ThrottleEvidence = "pq_reset_control_passed"
)

// ProbeRecord is one probe's outcome. A cut (stage ended early) is a record whose
// Reason is one of the cut reasons (see IsCutReason).
type ProbeRecord struct {
	Stage    string      `json:"stage"`
	Group    string      `json:"group,omitempty"`
	Status   ProbeStatus `json:"status"`
	Reason   Reason      `json:"reason,omitempty"`
	Evidence string      `json:"evidence,omitempty"` // raw close code, TLS alert, banner line, retry count
	Retries  int         `json:"retries,omitempty"`  // escalation retries used before this outcome; also in Evidence as "retries=N"
	Control  bool        `json:"control,omitempty"`  // control probe: never counts as ok_real
	PQ       bool        `json:"pq,omitempty"`       // probe of a post-quantum group
	// Connected: the peer answered at transport level during this probe (TCP connect
	// succeeded, any UDP reply arrived). Implied by most statuses; see established().
	Connected bool             `json:"connected,omitempty"`
	Throttle  ThrottleEvidence `json:"throttle_evidence,omitempty"`
}

// Diagnostic is supplied by the probe that determined the endpoint class.
type Diagnostic struct {
	Status   ProbeStatus `json:"status"`
	Reason   Reason      `json:"reason,omitempty"`
	Evidence string      `json:"evidence,omitempty"`
}

// Key identifies an endpoint: host, port, transport and SNI.
func (e EndpointResult) Key() string {
	return fmt.Sprintf("%s|%d|%s|%s", e.Target.Host, e.Target.Port, e.Target.Protocol.TransportNetwork()+"/"+string(e.Target.Protocol), e.Target.SNI)
}
