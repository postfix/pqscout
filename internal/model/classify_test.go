package model

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func okP(stage string) ProbeRecord { return ProbeRecord{Stage: stage, Status: StatusOK} }
func pr(stage string, st ProbeStatus, reason Reason) ProbeRecord {
	return ProbeRecord{Stage: stage, Status: st, Reason: reason}
}
func ev(p ProbeRecord, t ThrottleEvidence) ProbeRecord { p.Throttle = t; return p }

type classCase struct {
	name      string
	transport string
	probes    []ProbeRecord
	wantClass EndpointClass
	wantReach Reachability
	wantReas  Reason // "" = unchecked
}

func runCases(t *testing.T, cases []classCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.transport, tc.probes)
			if got.Class != tc.wantClass {
				t.Fatalf("class = %q, want %q (%+v)", got.Class, tc.wantClass, got)
			}
			if tc.wantReach != "" && got.Reachability != tc.wantReach {
				t.Fatalf("reachability = %q, want %q", got.Reachability, tc.wantReach)
			}
			if tc.wantReas != "" && got.Reason != tc.wantReas {
				t.Fatalf("reason = %q, want %q", got.Reason, tc.wantReas)
			}
			if got.Class == ClassGraded && got.Diagnostic != nil {
				t.Fatalf("graded endpoint must carry no diagnostic, got %+v", got.Diagnostic)
			}
			if got.Class != ClassGraded && got.Diagnostic == nil {
				t.Fatalf("class %q must carry a diagnostic", got.Class)
			}
		})
	}
}

func TestClassifyRow1_ErrorWithNoOKIsErrored(t *testing.T) {
	runCases(t, []classCase{
		{"error_only", "tcp", []ProbeRecord{pr("tls_handshake", StatusError, ReasonProbeError)}, ClassErrored, ReachReachable, ReasonProbeError},
		{"error_plus_throttled_exhausted", "tcp", []ProbeRecord{pr("tls_groups", StatusError, ReasonProbeError), pr("tls_groups", StatusThrottled, ReasonThrottleExhausted)}, ClassErrored, ReachReachable, ""},
		{"error_plus_closed_by_peer", "tcp", []ProbeRecord{pr("tls_groups", StatusError, ReasonProbeError), pr("tls_groups", StatusClosedByPeer, ReasonClosedByPeer)}, ClassErrored, ReachReachable, ""},
	})
}

func TestClassifyRow1_NoOtherStatusYieldsErrored(t *testing.T) {
	for _, st := range []ProbeStatus{StatusUnsupported, StatusRejected, StatusThrottled, StatusClosedByPeer, StatusRefused, StatusTimeout, StatusPQIntolerant} {
		got := Classify("tcp", []ProbeRecord{pr("tls_handshake", st, "")})
		if got.Class == ClassErrored {
			t.Fatalf("status %q yielded errored", st)
		}
	}
}

func TestClassifyRow2_OKWithErrorIsPartialProbeError(t *testing.T) {
	runCases(t, []classCase{
		{"ok_plus_error", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_ciphers", StatusError, ReasonProbeError)}, ClassPartial, ReachReachable, ReasonProbeError},
	})
}

func TestClassifyRow3_ThrottleEvidenceWithCutIsPartial(t *testing.T) {
	cuts := []Reason{ReasonThrottleExhausted, ReasonBudgetExhausted, ReasonProbeBudget, ReasonCircuitOpen, ReasonTargetTimeout}
	for _, cut := range cuts {
		runCases(t, []classCase{
			{"cut_" + string(cut), "tcp", []ProbeRecord{
				ev(pr("starttls", StatusClosedByPeer, ReasonClosedByPeer), ThrottleBye421),
				pr("starttls", StatusTimeout, cut),
			}, ClassPartial, ReachReachable, cut},
		})
	}
}

func TestClassifyRow3_EachThrottleEvidenceItem(t *testing.T) {
	for _, e := range []ThrottleEvidence{ThrottleBye421, ThrottleStartTLS4xx, ThrottleResetAfterControl, ThrottleRepeatSucceeded, ThrottlePQResetControlPassed} {
		runCases(t, []classCase{
			{"evidence_" + string(e), "tcp", []ProbeRecord{
				ev(pr("tls_groups", StatusClosedByPeer, ReasonClosedByPeer), e),
				pr("tls_groups", StatusThrottled, ReasonThrottleExhausted),
			}, ClassPartial, ReachReachable, ReasonThrottleExhausted},
		})
	}
}

func TestClassifyRow3_BareResetWithTargetTimeoutSkipIsNA(t *testing.T) {
	runCases(t, []classCase{
		{"bare_reset_target_timeout", "tcp", []ProbeRecord{
			pr("ssh_kexinit", StatusClosedByPeer, ReasonClosedByPeer),
			pr("ssh_kexinit", StatusTimeout, ReasonTargetTimeout),
		}, ClassNA, ReachReachable, ReasonTargetTimeout},
	})
}

func TestClassifyRow4_LaterClosedByPeerIsPartial(t *testing.T) {
	runCases(t, []classCase{
		{"ok_then_closed", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_groups", StatusClosedByPeer, ReasonClosedByPeer)}, ClassPartial, ReachReachable, ReasonPeerClosedMidScan},
		{"closed_before_ok_is_not_later", "tcp", []ProbeRecord{pr("tls_groups", StatusClosedByPeer, ReasonClosedByPeer), okP("tls_handshake")}, ClassGraded, ReachReachable, ""},
	})
}

func TestClassifyRow5_OKWithOtherCutIsPartial(t *testing.T) {
	var cases []classCase
	for _, cut := range []Reason{ReasonTargetTimeout, ReasonBudgetExhausted, ReasonProbeBudget, ReasonCircuitOpen, ReasonThrottleExhausted} {
		cases = append(cases, classCase{"ok_cut_" + string(cut), "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_groups", StatusTimeout, cut)}, ClassPartial, ReachReachable, cut})
	}
	cases = append(cases,
		classCase{"ok_throttled_exhausted", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_groups", StatusThrottled, ReasonThrottleExhausted)}, ClassPartial, ReachReachable, ReasonThrottleExhausted},
		classCase{"ok_refused_is_connect_lost", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_groups", StatusRefused, ReasonRefused)}, ClassPartial, ReachReachable, ReasonConnectLost},
		classCase{"ok_io_timeout", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_ciphers", StatusTimeout, ReasonIOTimeout)}, ClassPartial, ReachReachable, ReasonIOTimeout},
		classCase{"ok_connect_timeout", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_ciphers", StatusTimeout, ReasonConnectTimeout)}, ClassPartial, ReachReachable, ReasonConnectTimeout},
	)
	runCases(t, cases)
}

func TestClassifyRow6_ConnectLostAfterEarlierContact(t *testing.T) {
	runCases(t, []classCase{
		{"tcp_refused_after_connect", "tcp", []ProbeRecord{pr("tls_handshake", StatusClosedByPeer, ReasonClosedByPeer), pr("tls_handshake", StatusRefused, ReasonRefused)}, ClassPartial, ReachReachable, ReasonConnectLost},
		{"tcp_connect_timeout_after_connect", "tcp", []ProbeRecord{pr("tls_handshake", StatusUnsupported, ReasonUnsupportedService), pr("tls_groups", StatusTimeout, ReasonConnectTimeout)}, ClassPartial, ReachReachable, ReasonConnectLost},
		{"udp_refused_after_reply", "udp", []ProbeRecord{{Stage: "ike_init", Status: StatusRejected, Reason: ReasonHandshakeRejectedUnknownCause, Connected: true}, pr("ike_init", StatusRefused, ReasonRefused)}, ClassPartial, ReachReachable, ReasonConnectLost},
		{"udp_refused_without_reply", "udp", []ProbeRecord{pr("ike_init", StatusRefused, ReasonRefused)}, ClassUnreachable, ReachUnreachable, ""},
	})
}

func TestClassifyRow7_UnreachableWithoutContact(t *testing.T) {
	runCases(t, []classCase{
		{"refused", "tcp", []ProbeRecord{pr("tls_handshake", StatusRefused, ReasonRefused)}, ClassUnreachable, ReachUnreachable, ReasonRefused},
		{"dns_error", "tcp", []ProbeRecord{pr("resolve", StatusRefused, ReasonDNSError)}, ClassUnreachable, ReachUnreachable, ReasonDNSError},
		{"connect_timeout", "tcp", []ProbeRecord{pr("tls_handshake", StatusTimeout, ReasonConnectTimeout)}, ClassUnreachable, ReachUnreachable, ReasonConnectTimeout},
	})
}

func TestClassifyRow8_UDPSilenceIsUnconfirmed(t *testing.T) {
	for _, proto := range []Protocol{ProtocolQUIC, ProtocolIKE, ProtocolDTLS, ProtocolOpenVPN} {
		ep := EndpointResult{Target: Target{Host: "h", Port: 1, Protocol: proto}, Probes: []ProbeRecord{pr("x", StatusTimeout, ReasonIOTimeout)}}
		got := ClassifyEndpoint(ep)
		if got.Class != ClassUnconfirmed || got.Reachability != ReachUnconfirmed {
			t.Fatalf("%s: got %+v, want unconfirmed", proto, got)
		}
	}
	runCases(t, []classCase{
		{"mixed_reply_and_silence", "udp", []ProbeRecord{
			{Stage: "ike_init", Status: StatusRejected, Reason: ReasonHandshakeRejectedUnknownCause, Connected: true},
			pr("ike_init", StatusTimeout, ReasonIOTimeout)}, ClassNA, ReachReachable, ""},
	})
}

// Row 8 mixed: a reply/notify on one probe plus silence on another is n/a and reachable, per UDP protocol.
func TestClassifyRow8_MixedReplyAndSilenceIsNAReachable(t *testing.T) {
	for _, proto := range []Protocol{ProtocolQUIC, ProtocolIKE, ProtocolDTLS, ProtocolOpenVPN} {
		ep := EndpointResult{Target: Target{Host: "h", Port: 1, Protocol: proto}, Probes: []ProbeRecord{
			{Stage: "x", Status: StatusRejected, Reason: ReasonHandshakeRejectedUnknownCause, Connected: true},
			pr("y", StatusTimeout, ReasonIOTimeout)}}
		got := ClassifyEndpoint(ep)
		if got.Class != ClassNA || got.Reachability != ReachReachable {
			t.Fatalf("%s: got %+v, want n/a reachable", proto, got)
		}
	}
}

func TestClassifyRow9_UnsupportedIsNA(t *testing.T) {
	runCases(t, []classCase{{"unsupported", "tcp", []ProbeRecord{pr("starttls", StatusUnsupported, ReasonUnsupportedService)}, ClassNA, ReachReachable, ReasonUnsupportedService}})
}

func TestClassifyRow10_HandshakeRejectedAndPQIntolerant(t *testing.T) {
	ctl := ProbeRecord{Stage: "tls_handshake", Status: StatusOK, Control: true}
	runCases(t, []classCase{
		{"rejected", "tcp", []ProbeRecord{pr("tls_handshake", StatusRejected, ReasonTLSAlert)}, ClassNA, ReachReachable, ReasonTLSAlert},
		{"pq_intolerant_ok_real_0", "tcp", []ProbeRecord{pr("tls_groups", StatusPQIntolerant, ReasonPQIntolerant)}, ClassNA, ReachReachable, ReasonPQIntolerant},
		{"pq_intolerant_control_ok_is_not_ok_real", "tcp", []ProbeRecord{ctl, pr("tls_groups", StatusPQIntolerant, ReasonPQIntolerant)}, ClassNA, ReachReachable, ""},
		{"pq_intolerant_ok_real_1_is_graded", "tcp", []ProbeRecord{okP("tls_groups"), pr("tls_groups", StatusPQIntolerant, ReasonPQIntolerant)}, ClassGraded, ReachReachable, ""},
	})
}

func TestOKRealIgnoresControlProbes(t *testing.T) {
	ps := []ProbeRecord{{Stage: "a", Status: StatusOK, Control: true}, okP("b"), pr("c", StatusRejected, "")}
	if got := OKReal(ps); got != 1 {
		t.Fatalf("OKReal = %d, want 1", got)
	}
}

func TestClassifyRow11_TCPSilenceOrCloseIsNA(t *testing.T) {
	var cases []classCase
	for _, stage := range []string{"starttls", "banner", "ssh_kexinit", "ssh_hostkeys", "openvpn_reset", "tls_handshake", "tls_groups", "tls_ciphers"} {
		cases = append(cases,
			classCase{"closed_" + stage, "tcp", []ProbeRecord{pr(stage, StatusClosedByPeer, ReasonClosedByPeer)}, ClassNA, ReachReachable, ReasonClosedByPeer},
			classCase{"io_timeout_" + stage, "tcp", []ProbeRecord{pr(stage, StatusTimeout, ReasonIOTimeout)}, ClassNA, ReachReachable, ReasonIOTimeout},
		)
	}
	runCases(t, cases)
}

func TestClassifyRow12_OtherNonOKIsNA(t *testing.T) {
	runCases(t, []classCase{
		{"throttled_without_evidence", "tcp", []ProbeRecord{pr("tls_groups", StatusThrottled, ReasonThrottleExhausted)}, ClassNA, ReachReachable, ReasonThrottleExhausted},
		{"no_probes", "tcp", nil, ClassNA, ReachReachable, ""},
	})
}

func TestClassifyRow13_GradedAndGroupMarkersAreNotCuts(t *testing.T) {
	runCases(t, []classCase{
		{"ok", "tcp", []ProbeRecord{okP("tls_handshake")}, ClassGraded, ReachReachable, ""},
		{"not_tested_is_not_a_cut", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_groups", StatusNotTested, "")}, ClassGraded, ReachReachable, ""},
		{"not_probed_with_cut_is_partial", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_groups", StatusNotProbed, ""), pr("tls_groups", StatusTimeout, ReasonTargetTimeout)}, ClassPartial, ReachReachable, ReasonTargetTimeout},
		{"rejected_after_ok_is_a_finding", "tcp", []ProbeRecord{okP("tls_handshake"), pr("tls_groups", StatusRejected, ReasonTLSAlert)}, ClassGraded, ReachReachable, ""},
	})
}

func TestStatusDefaultReasonTable(t *testing.T) {
	want := map[ProbeStatus]Reason{
		StatusUnsupported: ReasonUnsupportedService, StatusRefused: ReasonRefused, StatusClosedByPeer: ReasonClosedByPeer,
		StatusPQIntolerant: ReasonPQIntolerant, StatusThrottled: ReasonThrottleExhausted, StatusError: ReasonProbeError,
		StatusRejected: ReasonHandshakeRejectedUnknownCause, StatusTimeout: ReasonIOTimeout, StatusOK: "",
	}
	for st, r := range want {
		if got := DefaultReason(st); got != r {
			t.Errorf("DefaultReason(%q) = %q, want %q", st, got, r)
		}
		if r != "" && !ValidReason(r) {
			t.Errorf("default reason %q not in enum", r)
		}
	}
	if ValidReason("rate_limited") {
		t.Fatal("rate_limited must not be a valid reason")
	}
	if len(AllReasons()) != 21 {
		t.Fatalf("reason enum has %d entries, want 21", len(AllReasons()))
	}
}

func TestClassifyDialError(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status ProbeStatus
		reason Reason
	}{
		{"ENETUNREACH", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}, StatusRefused, ReasonRefused},
		{"EHOSTUNREACH", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}, StatusRefused, ReasonRefused},
		{"ECONNREFUSED", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, StatusRefused, ReasonRefused},
		{"resolve_failure", &net.DNSError{Err: "no such host", Name: "x.invalid", IsNotFound: true}, StatusRefused, ReasonDNSError},
		{"connect_timeout", &net.OpError{Op: "dial", Err: timeoutErr{}}, StatusTimeout, ReasonConnectTimeout},
		{"internal", errors.New("boom"), StatusError, ReasonProbeError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, r := ClassifyDialError(tc.err)
			if st != tc.status || r != tc.reason {
				t.Fatalf("got (%q,%q), want (%q,%q)", st, r, tc.status, tc.reason)
			}
		})
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestApplyClassification_PopulatesLegacyErrorPerClass(t *testing.T) {
	mk := func(proto Protocol, ps ...ProbeRecord) EndpointResult {
		return EndpointResult{Target: Target{Host: "h", Port: 443, Protocol: proto}, Probes: ps}
	}
	tests := []struct {
		name      string
		ep        EndpointResult
		wantClass EndpointClass
		wantErr   bool
	}{
		{"graded", mk(ProtocolTLS, okP("tls_handshake")), ClassGraded, false},
		{"partial_ok1_no_error_probe", mk(ProtocolTLS, okP("tls_handshake"), pr("tls_groups", StatusTimeout, ReasonTargetTimeout)), ClassPartial, false},
		{"partial_ok0_row3", mk(ProtocolTLS, ev(pr("starttls", StatusThrottled, ReasonThrottleExhausted), ThrottleBye421), pr("starttls", StatusTimeout, ReasonBudgetExhausted)), ClassPartial, true},
		{"na", mk(ProtocolTLS, pr("tls_handshake", StatusUnsupported, ReasonUnsupportedService)), ClassNA, true},
		{"unreachable", mk(ProtocolTLS, pr("tls_handshake", StatusRefused, ReasonRefused)), ClassUnreachable, true},
		{"unconfirmed", mk(ProtocolQUIC, pr("quic_handshake", StatusTimeout, ReasonIOTimeout)), ClassUnconfirmed, true},
		{"errored", mk(ProtocolTLS, pr("tls_handshake", StatusError, ReasonProbeError)), ClassErrored, true},
		{"partial_probe_error_ok1", mk(ProtocolTLS, okP("tls_handshake"), pr("tls_ciphers", StatusError, ReasonProbeError)), ClassPartial, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep := tc.ep
			ApplyClassification(&ep)
			if ep.EndpointClass != tc.wantClass {
				t.Fatalf("class = %q, want %q", ep.EndpointClass, tc.wantClass)
			}
			if (ep.Error != nil) != tc.wantErr {
				t.Fatalf("Error = %+v, wantErr %v", ep.Error, tc.wantErr)
			}
			if tc.wantClass == ClassPartial && (!ep.ProbesTruncated || ep.TruncatedReason == "") {
				t.Fatalf("partial must populate truncated_*: %+v", ep)
			}
			if tc.wantClass != ClassGraded && ep.Diagnostic == nil {
				t.Fatal("missing diagnostic")
			}
		})
	}
}

func TestApplyClassification_LegacyFieldsDeriveProbes(t *testing.T) {
	tests := []struct {
		name  string
		ep    EndpointResult
		class EndpointClass
	}{
		{"dial_error_unreachable", EndpointResult{Target: Target{Protocol: ProtocolTLS}, Error: &EndpointError{Code: "dial_error", Stage: "tls_handshake", Message: "connection refused"}}, ClassUnreachable},
		{"dns_error_unreachable", EndpointResult{Target: Target{Protocol: ProtocolTLS}, Error: &EndpointError{Code: "dns_error", Stage: "resolve", Message: "no such host"}}, ClassUnreachable},
		{"protocol_error_errored", EndpointResult{Target: Target{Protocol: ProtocolTLS}, Error: &EndpointError{Code: "protocol_error", Stage: "tls_handshake", Message: "bad"}}, ClassErrored},
		{"udp_timeout_unconfirmed", EndpointResult{Target: Target{Protocol: ProtocolQUIC}, Error: &EndpointError{Code: "timeout", Stage: "quic_handshake", Message: "t"}}, ClassUnconfirmed},
		{"truncated_partial", EndpointResult{Target: Target{Protocol: ProtocolTLS}, ProbesTruncated: true, TruncatedStage: "tls_groups", TruncatedReason: "probe_budget"}, ClassPartial},
		{"clean_graded", EndpointResult{Target: Target{Protocol: ProtocolTLS}}, ClassGraded},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep := tc.ep
			ApplyClassification(&ep)
			if ep.EndpointClass != tc.class {
				t.Fatalf("class = %q, want %q (%+v)", ep.EndpointClass, tc.class, ep.Diagnostic)
			}
		})
	}
}

func TestSchema11_JSONFieldNamesPinned(t *testing.T) {
	ep := EndpointResult{
		Target: Target{Host: "h", Port: 1, Protocol: ProtocolTLS},
		Probes: []ProbeRecord{{Stage: "tls_groups", Group: "X25519MLKEM768", Status: StatusRejected, Reason: ReasonTLSAlert, Evidence: "alert 40"}},
	}
	ApplyClassification(&ep)
	b, _ := json.Marshal(ep)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"endpoint_class", "reachability", "diagnostic", "probes"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing JSON key %q in %s", k, b)
		}
	}
	d := m["diagnostic"].(map[string]any)
	for _, k := range []string{"status", "reason", "evidence"} {
		if _, ok := d[k]; !ok {
			t.Errorf("diagnostic missing %q", k)
		}
	}
	p := m["probes"].([]any)[0].(map[string]any)
	for _, k := range []string{"stage", "group", "status", "reason", "evidence"} {
		if _, ok := p[k]; !ok {
			t.Errorf("probe missing %q", k)
		}
	}
	sb, _ := json.Marshal(Summary{})
	var sm map[string]any
	_ = json.Unmarshal(sb, &sm)
	for _, k := range []string{"total", "reachable", "graded", "errored", "n_a", "partial", "unconfirmed", "unreachable", "rejected", "throttled", "pq_intolerant", "truncated"} {
		if _, ok := sm[k]; !ok {
			t.Errorf("summary missing %q", k)
		}
	}
	if SchemaVersion != "1.1" {
		t.Fatalf("SchemaVersion = %q", SchemaVersion)
	}
}

func TestSchema10GoldenFixtureStillParses(t *testing.T) {
	raw, err := os.ReadFile("testdata/report_1_0.json")
	if err != nil {
		t.Fatal(err)
	}
	var rep ScanReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("1.0 fixture no longer parses: %v", err)
	}
	if rep.SchemaVersion != "1.0" || len(rep.Endpoints) != 3 || rep.Endpoints[1].Error == nil || !rep.Endpoints[2].ProbesTruncated {
		t.Fatalf("unexpected parse: %+v", rep)
	}
	if rep.Endpoints[0].EndpointClass != "" || rep.Endpoints[0].Probes != nil {
		t.Fatal("1.0 fixture must not carry 1.1 fields")
	}
}

func TestEndpointKeyIncludesSNIAndTransport(t *testing.T) {
	a := EndpointResult{Target: Target{Host: "1.2.3.4", Port: 443, Protocol: ProtocolTLS, SNI: "a.example"}}
	b := EndpointResult{Target: Target{Host: "1.2.3.4", Port: 443, Protocol: ProtocolTLS, SNI: "b.example"}}
	q := EndpointResult{Target: Target{Host: "1.2.3.4", Port: 443, Protocol: ProtocolQUIC, SNI: "a.example"}}
	if a.Key() == b.Key() {
		t.Fatal("two SNIs on one IP:port must be distinct endpoints")
	}
	if a.Key() == q.Key() {
		t.Fatal("TCP 443 and UDP 443 must be distinct endpoints")
	}
}

func TestApplyClassification_LegacyRateLimitedTruncationBecomesThrottleExhausted(t *testing.T) {
	ep := EndpointResult{Target: Target{Protocol: ProtocolSSH}, ProbesTruncated: true, TruncatedStage: "ssh_hostkeys", TruncatedReason: "rate_limited"}
	ApplyClassification(&ep)
	if ep.TruncatedReason != string(ReasonThrottleExhausted) || !ValidReason(Reason(ep.TruncatedReason)) {
		t.Fatalf("truncated_reason = %q", ep.TruncatedReason)
	}
	if ep.TruncatedStage != "ssh_hostkeys" {
		t.Fatalf("truncated_stage = %q", ep.TruncatedStage)
	}
}

func TestEveryClassifiedReasonIsInEnum(t *testing.T) {
	statuses := []ProbeStatus{StatusUnsupported, StatusRejected, StatusThrottled, StatusClosedByPeer, StatusRefused, StatusTimeout, StatusPQIntolerant, StatusError}
	for _, tr := range []string{"tcp", "udp"} {
		for _, st := range statuses {
			for _, ok := range []bool{false, true} {
				ps := []ProbeRecord{{Stage: "s", Status: st}}
				if ok {
					ps = append([]ProbeRecord{{Stage: "s", Status: StatusOK}}, ps...)
				}
				c := Classify(tr, ps)
				if c.Diagnostic != nil && c.Diagnostic.Reason != "" && !ValidReason(c.Diagnostic.Reason) {
					t.Errorf("%s/%s/ok=%v emitted reason %q outside the enum", tr, st, ok, c.Diagnostic.Reason)
				}
			}
		}
	}
}

// Confirms the Linux behaviour the `refused` mapping relies on: a connected UDP socket
// that sent to a closed local port gets ECONNREFUSED on the next read.
func TestLoopbackConnectedUDPReadReturnsECONNREFUSED(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close() // the port is now closed
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Read(make([]byte, 16))
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Skipf("platform did not surface ICMP as ECONNREFUSED (err=%v); Linux behaviour [UNVERIFIED] elsewhere", err)
	}
	if st, r := ClassifyDialError(err); st != StatusRefused || r != ReasonRefused {
		t.Fatalf("mapping = (%q,%q)", st, r)
	}
}
