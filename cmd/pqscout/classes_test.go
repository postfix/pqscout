package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/discover"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/policy"
)

func ok(stage string) model.ProbeRecord {
	return model.ProbeRecord{Stage: stage, Status: model.StatusOK}
}

func mkEP(host string, port int, proto model.Protocol, sni string, probes ...model.ProbeRecord) model.EndpointResult {
	return model.EndpointResult{Target: model.Target{Host: host, Port: port, Protocol: proto, SNI: sni, Source: "cli"}, Probes: probes}
}

// goldenEndpoints covers every class, two SNIs on one IP:port, TCP 443 + UDP 443 on one host,
// a recovered throttle probe and probe-level rejected/throttled/pq_intolerant statuses.
func goldenEndpoints() []model.EndpointResult {
	hybrid := &model.TLSResult{PQCGroupScanComplete: true, PQCKEXPreferred: func() *bool { b := true; return &b }(),
		SupportedGroups: []model.NamedGroupInfo{{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true}}}
	g1 := mkEP("10.0.0.1", 443, model.ProtocolTLS, "a.example", ok("tls_handshake"))
	g1.TLS = hybrid
	g2 := mkEP("10.0.0.1", 443, model.ProtocolTLS, "b.example", ok("tls_handshake"),
		model.ProbeRecord{Stage: "tls_groups", Group: "X25519MLKEM768", Status: model.StatusPQIntolerant, Reason: model.ReasonPQIntolerant, PQ: true},
		model.ProbeRecord{Stage: "tls_groups", Group: "X25519", Status: model.StatusOK, Evidence: "retries=2; throttle note"})
	g2.TLS = &model.TLSResult{PQCGroupScanComplete: true}
	quic := mkEP("10.0.0.1", 443, model.ProtocolQUIC, "a.example",
		model.ProbeRecord{Stage: "quic_handshake", Status: model.StatusRejected, Reason: model.ReasonHandshakeRejectedUnknownCause, Evidence: "close 0x128"})
	errored := mkEP("10.0.0.2", 443, model.ProtocolTLS, "", model.ProbeRecord{Stage: "tls_handshake", Status: model.StatusError, Reason: model.ReasonProbeError})
	na := mkEP("10.0.0.3", 25, model.ProtocolSMTP, "", model.ProbeRecord{Stage: "starttls", Status: model.StatusUnsupported, Reason: model.ReasonUnsupportedService})
	partialOK := mkEP("10.0.0.4", 443, model.ProtocolTLS, "", ok("tls_handshake"),
		model.ProbeRecord{Stage: "tls_groups", Status: model.StatusThrottled, Reason: model.ReasonThrottleExhausted})
	partialOK.TLS = hybrid
	partial0 := mkEP("10.0.0.5", 25, model.ProtocolSMTP, "",
		model.ProbeRecord{Stage: "starttls", Status: model.StatusClosedByPeer, Reason: model.ReasonClosedByPeer, Throttle: model.ThrottleBye421},
		model.ProbeRecord{Stage: "starttls", Status: model.StatusTimeout, Reason: model.ReasonBudgetExhausted})
	unconfirmed := mkEP("10.0.0.6", 443, model.ProtocolDTLS, "", model.ProbeRecord{Stage: "dtls_handshake", Status: model.StatusTimeout, Reason: model.ReasonIOTimeout})
	unreachable := mkEP("10.0.0.7", 443, model.ProtocolTLS, "", model.ProbeRecord{Stage: "tls_handshake", Status: model.StatusRefused, Reason: model.ReasonRefused})
	return []model.EndpointResult{g1, g2, quic, errored, na, partialOK, partial0, unconfirmed, unreachable}
}

func TestBuildReport_CountingIdentityAndBuckets(t *testing.T) {
	pol, _ := policy.Load("nist", "")
	eps := goldenEndpoints()
	rep := buildReport(time.Now().UTC(), 0, len(eps), pol, eps)
	s := rep.Summary
	if s.Total != 9 || s.Graded != 2 || s.Errored != 1 || s.NA != 2 || s.Partial != 2 || s.Unconfirmed != 1 || s.Unreachable != 1 {
		t.Fatalf("summary = %+v", s)
	}
	if s.Total != s.Graded+s.Errored+s.NA+s.Partial+s.Unconfirmed+s.Unreachable {
		t.Fatalf("identity total broken: %+v", s)
	}
	if s.Reachable != s.Graded+s.Errored+s.NA+s.Partial || s.Reachable != 7 {
		t.Fatalf("identity reachable broken: %+v", s)
	}
	sum := func(m map[model.GradeStatus]int) int {
		n := 0
		for _, v := range m {
			n += v
		}
		return n
	}
	if got := sum(s.Overall); got != s.Graded {
		t.Fatalf("Overall sums to %d, want graded %d (errored and partial(ok=0) must not enter)", got, s.Graded)
	}
	for name, m := range map[string]map[model.GradeStatus]int{"kex": s.KEXHNDL, "auth": s.AuthLifetime, "hygiene": s.ClassicalHygiene} {
		if sum(m) != s.Graded {
			t.Fatalf("%s dimension sums to %d, want %d", name, sum(m), s.Graded)
		}
	}
	risk := 0
	for _, v := range s.Risk {
		risk += v
	}
	if risk != s.Graded+1 { // graded + partial(ok>=1)
		t.Fatalf("risk counts sum to %d, want graded + partial(ok>=1) = %d", risk, s.Graded+1)
	}
	// probe-level counters sit outside the identity and count final statuses only.
	if s.Rejected != 1 || s.Throttled != 1 || s.PQIntolerant != 1 {
		t.Fatalf("probe counters rejected=%d throttled=%d pq_intolerant=%d, want 1/1/1 (recovered probe not counted)", s.Rejected, s.Throttled, s.PQIntolerant)
	}
	keys := map[string]bool{}
	for _, ep := range rep.Endpoints {
		keys[ep.Key()] = true
	}
	if len(keys) != s.Total {
		t.Fatalf("endpoint keys collapse: %d unique of %d", len(keys), s.Total)
	}
	if rep.SchemaVersion != "1.1" {
		t.Fatalf("schema = %q", rep.SchemaVersion)
	}
	b, _ := json.Marshal(rep)
	var back model.ScanReport
	if err := json.Unmarshal(b, &back); err != nil || back.Summary.NA != 2 {
		t.Fatalf("round trip: %v %+v", err, back.Summary)
	}
}

func TestBuildReport_ProbeErrorPartialIsNotCountedErrored(t *testing.T) {
	pol, _ := policy.Load("nist", "")
	eps := []model.EndpointResult{mkEP("h", 443, model.ProtocolTLS, "", ok("tls_handshake"), model.ProbeRecord{Stage: "tls_ciphers", Status: model.StatusError, Reason: model.ReasonProbeError})}
	rep := buildReport(time.Now().UTC(), 0, 1, pol, eps)
	if rep.Summary.Errored != 0 || rep.Summary.Partial != 1 {
		t.Fatalf("summary = %+v", rep.Summary)
	}
}

func TestBuildReport_RecordsActiveRejectedPQOverride(t *testing.T) {
	pol, _ := policy.Load("nist", "")
	if rep := buildReport(time.Now().UTC(), 0, 0, pol, nil); rep.Metadata.TreatRejectedPQGroupAs != "" {
		t.Fatalf("default must not be recorded: %q", rep.Metadata.TreatRejectedPQGroupAs)
	}
	pol.TreatRejectedPQGroupAs = "ignore"
	if rep := buildReport(time.Now().UTC(), 0, 0, pol, nil); rep.Metadata.TreatRejectedPQGroupAs != "ignore" {
		t.Fatalf("override not recorded: %q", rep.Metadata.TreatRejectedPQGroupAs)
	}
}

func epClass(class model.EndpointClass, grade model.GradeStatus, probes ...model.ProbeRecord) model.EndpointResult {
	ep := model.EndpointResult{EndpointClass: class, Probes: probes, Grade: model.GradeVerdict{Overall: grade}}
	ep.Reachability = map[model.EndpointClass]model.Reachability{model.ClassUnreachable: model.ReachUnreachable, model.ClassUnconfirmed: model.ReachUnconfirmed}[class]
	if ep.Reachability == "" {
		ep.Reachability = model.ReachReachable
	}
	return ep
}

func TestExitCodeTruthTable(t *testing.T) {
	g := func(grade model.GradeStatus) model.EndpointResult { return epClass(model.ClassGraded, grade, ok("x")) }
	pOK := func(grade model.GradeStatus) model.EndpointResult { return epClass(model.ClassPartial, grade, ok("x")) }
	p0 := epClass(model.ClassPartial, model.GradeUnknown)
	p0.Diagnostic = &model.Diagnostic{Status: model.StatusTimeout, Reason: model.ReasonBudgetExhausted}
	errored := epClass(model.ClassErrored, model.GradeUnknown, model.ProbeRecord{Status: model.StatusError})
	pErr := epClass(model.ClassPartial, model.GradePass, ok("x"), model.ProbeRecord{Status: model.StatusError, Reason: model.ReasonProbeError})
	pErr.Diagnostic = &model.Diagnostic{Status: model.StatusError, Reason: model.ReasonProbeError}
	unreach := epClass(model.ClassUnreachable, model.GradeNA)
	unreach.Error = &model.EndpointError{Code: "dial_error", Stage: "tls_handshake", Message: "refused"}
	unconf := epClass(model.ClassUnconfirmed, model.GradeNA)
	na := epClass(model.ClassNA, model.GradeNA)

	tests := []struct {
		name       string
		eps        []model.EndpointResult
		failOnWarn bool
		want       int
	}{
		{"empty", nil, false, 0},
		{"graded_pass", []model.EndpointResult{g(model.GradePass)}, false, 0},
		{"graded_fail", []model.EndpointResult{g(model.GradeFail)}, false, 1},
		{"graded_unknown", []model.EndpointResult{g(model.GradeUnknown)}, false, 1},
		{"warn_no_flag", []model.EndpointResult{g(model.GradeWarn)}, false, 0},
		{"warn_flag", []model.EndpointResult{g(model.GradeWarn)}, true, 1},
		{"errored", []model.EndpointResult{errored}, false, 2},
		{"errored_wins_over_fail", []model.EndpointResult{g(model.GradeFail), errored}, false, 2},
		{"errored_wins_over_unknown", []model.EndpointResult{errored, g(model.GradeUnknown)}, false, 2},
		{"partial_plus_errored", []model.EndpointResult{pOK(model.GradePass), errored}, false, 2},
		{"single_partial_probe_error", []model.EndpointResult{pErr}, false, 2},
		{"fail_plus_partial", []model.EndpointResult{g(model.GradeFail), pOK(model.GradePass)}, false, 1},
		{"partial_with_known_fail", []model.EndpointResult{pOK(model.GradeFail)}, false, 1},
		{"warn_flag_plus_partial", []model.EndpointResult{g(model.GradeWarn), pOK(model.GradePass)}, true, 1},
		{"warn_noflag_plus_partial", []model.EndpointResult{g(model.GradeWarn), pOK(model.GradePass)}, false, 4},
		{"partial_ok", []model.EndpointResult{pOK(model.GradePass)}, false, 4},
		{"partial_ok0_alone", []model.EndpointResult{g(model.GradePass), p0}, false, 4},
		{"partial_ok0_never_takes_unknown_branch", []model.EndpointResult{p0}, false, 4},
		{"na_unconfirmed_unreachable_with_pass", []model.EndpointResult{g(model.GradePass), na, unconf, unreach}, false, 0},
		{"unreachable_with_error_populated_exits_0", []model.EndpointResult{g(model.GradePass), unreach}, false, 0},
		{"all_unreachable", []model.EndpointResult{unreach}, false, 2},
		{"all_unconfirmed", []model.EndpointResult{unconf, unconf}, false, 2},
		{"unreachable_and_unconfirmed_only", []model.EndpointResult{unreach, unconf}, false, 2},
		{"only_na_is_reachable", []model.EndpointResult{na}, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCodeForEndpoints(tc.eps, tc.failOnWarn); got != tc.want {
				t.Fatalf("exit = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRun_ZeroReachablePrintsMessageAndExits2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--per-host-delay", "0s", "--format", "json", fmt.Sprintf("tls://127.0.0.1:%d", port)}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "no reachable endpoints") {
		t.Fatalf("stderr = %q, want 'no reachable endpoints'", stderr.String())
	}
	var rep model.ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Unreachable != 1 || rep.Summary.Errored != 0 || rep.Summary.Reachable != 0 {
		t.Fatalf("summary = %+v", rep.Summary)
	}
	if rep.Endpoints[0].Error == nil {
		t.Fatal("legacy error must stay populated for unreachable endpoints")
	}
}

func TestBuildReport_NamesReachable(t *testing.T) {
	pol, _ := policy.Load("nist", "")
	a := mkEP("10.0.0.1", 443, model.ProtocolTLS, "a.example", ok("tls_handshake"))
	a2 := mkEP("10.0.0.1", 443, model.ProtocolQUIC, "a.example", ok("quic_handshake")) // same name again
	b := mkEP("10.0.0.2", 22, model.ProtocolSSH, "", ok("ssh_kexinit"))                // no SNI: host counts
	down := mkEP("10.0.0.3", 443, model.ProtocolTLS, "c.example",
		model.ProbeRecord{Stage: "tls_handshake", Status: model.StatusRefused, Reason: model.ReasonRefused})
	rep := buildReport(time.Now().UTC(), 0, 4, pol, []model.EndpointResult{a, a2, b, down})
	if rep.Summary.NamesReachable != 2 {
		t.Fatalf("names_reachable = %d, want 2 (a.example, 10.0.0.2); summary=%+v", rep.Summary.NamesReachable, rep.Summary)
	}
}

func TestRun_FunnelOnlyWhenDiscoveryRan(t *testing.T) {
	orig := discoverFunc
	t.Cleanup(func() { discoverFunc = orig })
	discoverFunc = func(_ context.Context, _ discover.Options) ([]model.Target, discover.Stats, error) {
		return nil, discover.Stats{SubdomainsFound: 9822, ResolvedNames: 1751, UniquePublicIPs: 1142, IPsWithOpenPorts: 431, OpenEndpoints: 10153}, nil
	}
	var out, errb bytes.Buffer
	run(context.Background(), []string{"--domain", "example.com", "--format", "json"}, &out, &errb)
	var rep model.ScanReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	want := model.Discovery{DNSNames: 9822, ResolvedNames: 1751, UnresolvedNames: 8071, UniqueIPs: 1142, IPsWithOpenPorts: 431, Endpoints: 10153}
	if rep.Metadata.Discovery == nil || *rep.Metadata.Discovery != want {
		t.Fatalf("discovery = %+v, want %+v", rep.Metadata.Discovery, want)
	}

	f := filepath.Join(t.TempDir(), "t.txt")
	_ = os.WriteFile(f, []byte(""), 0o600)
	out.Reset()
	run(context.Background(), []string{"--targets", f, "--format", "json"}, &out, &errb)
	if strings.Contains(out.String(), `"discovery"`) {
		t.Fatalf("funnel must be omitted without discovery: %s", out.String())
	}
}
