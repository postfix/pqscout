package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

var classesNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// strongClassicalTLS13 is a TLS 1.3-only endpoint with a good classical cert and no PQ group.
func strongClassicalTLS13() *model.TLSResult {
	return &model.TLSResult{
		PQCGroupScanComplete: false,
		CipherScanComplete:   true,
		AcceptedVersions:     []string{"TLS 1.3"},
		AcceptedCiphers: []model.CipherSuiteInfo{
			{Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", KeyExchange: "TLS13", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
		},
		SupportedGroups: []model.NamedGroupInfo{{Name: "X25519"}},
		CertChain: []model.CertInfo{{
			Position: 0, SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA", PublicKeyBits: 256,
			NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 2, 21, 0, 0, 0, 0, time.UTC),
		}},
		ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
	}
}

func classified(ep model.EndpointResult) model.EndpointResult {
	model.ApplyClassification(&ep)
	return ep
}

func TestEvaluate_NotGradedClassesGetNAGrade(t *testing.T) {
	nist, _ := Load("nist", "")
	cases := map[string][]model.ProbeRecord{
		"n/a":         {{Stage: "tls_handshake", Status: model.StatusUnsupported, Reason: model.ReasonUnsupportedService}},
		"unreachable": {{Stage: "tls_handshake", Status: model.StatusRefused, Reason: model.ReasonRefused}},
	}
	for name, probes := range cases {
		ep := classified(model.EndpointResult{Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolTLS}, Probes: probes})
		v := Evaluate(ep, nist, classesNow)
		if v.Overall != model.GradeNA || v.KEXHNDL.Status != model.GradeNA || v.AuthLifetime.Status != model.GradeNA || v.ClassicalHygiene.Status != model.GradeNA {
			t.Fatalf("%s: verdict = %+v, want n/a everywhere", name, v)
		}
		if v.Risk.Score != -1 || v.Risk.Level != model.RiskUnknown {
			t.Fatalf("%s: risk = %+v", name, v.Risk)
		}
	}
	q := classified(model.EndpointResult{Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolQUIC}, Probes: []model.ProbeRecord{{Stage: "quic_handshake", Status: model.StatusTimeout, Reason: model.ReasonIOTimeout}}})
	if v := Evaluate(q, nist, classesNow); v.Overall != model.GradeNA {
		t.Fatalf("unconfirmed verdict = %+v", v)
	}
}

func TestEvaluate_ErroredStaysUnknown(t *testing.T) {
	nist, _ := Load("nist", "")
	ep := classified(model.EndpointResult{Target: model.Target{Protocol: model.ProtocolTLS}, Probes: []model.ProbeRecord{{Stage: "tls_handshake", Status: model.StatusError, Reason: model.ReasonProbeError}}})
	if v := Evaluate(ep, nist, classesNow); v.Overall != model.GradeUnknown {
		t.Fatalf("errored verdict = %+v", v)
	}
}

func TestEvaluate_PartialWithoutOKIsUnknownIncomplete(t *testing.T) {
	nist, _ := Load("nist", "")
	ep := classified(model.EndpointResult{Target: model.Target{Host: "h", Port: 25, Protocol: model.ProtocolSMTP}, Probes: []model.ProbeRecord{
		{Stage: "starttls", Status: model.StatusClosedByPeer, Reason: model.ReasonClosedByPeer, Throttle: model.ThrottleBye421},
		{Stage: "starttls", Status: model.StatusTimeout, Reason: model.ReasonBudgetExhausted},
	}})
	if ep.EndpointClass != model.ClassPartial {
		t.Fatalf("class = %q", ep.EndpointClass)
	}
	v := Evaluate(ep, nist, classesNow)
	if v.Overall != model.GradeUnknown || !v.Incomplete || !strings.Contains(strings.ToLower(v.Risk.Summary), "incomplete") {
		t.Fatalf("verdict = %+v", v)
	}
}

func partialClassicalProbes(pqStatus model.ProbeStatus, withCut bool) []model.ProbeRecord {
	ps := []model.ProbeRecord{
		{Stage: "tls_handshake", Status: model.StatusOK},
		{Stage: "tls_groups", Group: "X25519", Status: model.StatusOK},
		{Stage: "tls_groups", Group: "X25519MLKEM768", Status: pqStatus, PQ: true},
	}
	if withCut {
		ps = append(ps, model.ProbeRecord{Stage: "tls_groups", Status: model.StatusTimeout, Reason: model.ReasonTargetTimeout})
	}
	return ps
}

func TestEvaluate_NotProbedPQGroupsContributeNoFindings(t *testing.T) {
	nist, _ := Load("nist", "")
	ep := classified(model.EndpointResult{
		Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolTLS},
		TLS:    strongClassicalTLS13(),
		Probes: partialClassicalProbes(model.StatusNotProbed, true),
	})
	if ep.EndpointClass != model.ClassPartial {
		t.Fatalf("class = %q, want partial", ep.EndpointClass)
	}
	v := Evaluate(ep, nist, classesNow)
	if v.Overall != model.GradePass || !v.Incomplete {
		t.Fatalf("verdict = %+v, want pass flagged incomplete", v)
	}
	if v.KEXHNDL.Status != model.GradeNA {
		t.Fatalf("kex = %+v, want n/a (no PQ finding from unprobed data)", v.KEXHNDL)
	}
}

func TestEvaluate_NotTestedPQGroupsByFlagContributeNoFindings(t *testing.T) {
	nist, _ := Load("nist", "")
	ep := classified(model.EndpointResult{
		Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolTLS},
		TLS:    strongClassicalTLS13(),
		Probes: partialClassicalProbes(model.StatusNotTested, false),
	})
	v := Evaluate(ep, nist, classesNow)
	if ep.EndpointClass != model.ClassGraded || v.Overall != model.GradePass || v.Incomplete {
		t.Fatalf("class=%q verdict = %+v", ep.EndpointClass, v)
	}
}

func TestEvaluate_NoCutPQNeverOfferedIsGradedNormally(t *testing.T) {
	nist, _ := Load("nist", "")
	tlsRes := strongClassicalTLS13()
	tlsRes.PQCGroupScanComplete = true
	ep := classified(model.EndpointResult{
		Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolTLS}, TLS: tlsRes,
		Probes: []model.ProbeRecord{{Stage: "tls_handshake", Status: model.StatusOK}, {Stage: "tls_groups", Group: "X25519", Status: model.StatusOK}},
	})
	v := Evaluate(ep, nist, classesNow)
	if ep.EndpointClass != model.ClassGraded || v.KEXHNDL.Status != model.GradeFail || v.Overall != model.GradeFail {
		t.Fatalf("class=%q verdict = %+v", ep.EndpointClass, v)
	}
}

func TestTreatRejectedPQGroupAs(t *testing.T) {
	rejected := func() model.EndpointResult {
		tlsRes := strongClassicalTLS13()
		tlsRes.PQCGroupScanComplete = true
		return classified(model.EndpointResult{
			Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolTLS}, TLS: tlsRes,
			Probes: partialClassicalProbes(model.StatusRejected, false),
		})
	}
	load := func(val string) (Policy, error) {
		p := filepath.Join(t.TempDir(), "p.yaml")
		body := "base: nist\n"
		if val != "" {
			body += "treat_rejected_pq_group_as: " + val + "\n"
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load("nist", p)
	}
	for val, want := range map[string]model.GradeStatus{"": model.GradeFail, "non_pq_finding": model.GradeFail, "warn": model.GradeWarn, "ignore": model.GradeNA} {
		pol, err := load(val)
		if err != nil {
			t.Fatalf("%q: %v", val, err)
		}
		if got := Evaluate(rejected(), pol, classesNow).KEXHNDL.Status; got != want {
			t.Errorf("treat_rejected_pq_group_as=%q: kex = %q, want %q", val, got, want)
		}
	}
	if _, err := load("bogus"); err == nil || !strings.Contains(err.Error(), "treat_rejected_pq_group_as") {
		t.Fatalf("invalid value error = %v", err)
	}
	if pol, _ := Load("nist", ""); pol.TreatRejectedPQGroupAs != "non_pq_finding" {
		t.Fatalf("builtin default = %q", pol.TreatRejectedPQGroupAs)
	}
}

func TestPQIntolerantIsLackingPQNotNA(t *testing.T) {
	nist, _ := Load("nist", "")
	tlsRes := strongClassicalTLS13()
	tlsRes.PQCGroupScanComplete = true
	ep := classified(model.EndpointResult{
		Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolTLS}, TLS: tlsRes,
		Probes: partialClassicalProbes(model.StatusPQIntolerant, false),
	})
	ign, _ := Load("nist", "")
	ign.TreatRejectedPQGroupAs = "ignore"
	if v := Evaluate(ep, ign, classesNow); v.KEXHNDL.Status != model.GradeFail || ep.EndpointClass != model.ClassGraded {
		t.Fatalf("pq_intolerant with ok_real>=1: class=%q kex=%+v, want graded fail even under ignore", ep.EndpointClass, v.KEXHNDL)
	}
	_ = nist
}

func TestGradeNAHasNeutralRank(t *testing.T) {
	if got := worstStatus(model.GradeNA, model.GradeNA); got != model.GradePass {
		t.Fatalf("worstStatus(n/a,n/a) = %q", got)
	}
	if got := worstStatus(model.GradeNA, model.GradeWarn); got != model.GradeWarn {
		t.Fatalf("worstStatus(n/a,warn) = %q", got)
	}
	if _, ok := model.NewStatusCounts()[model.GradeNA]; ok {
		t.Fatal("NewStatusCounts must not contain n/a")
	}
}

func TestBuildRemediation_NotGradedClassGetsTroubleshootingPlan(t *testing.T) {
	nist, _ := Load("nist", "")
	ep := classified(model.EndpointResult{Target: model.Target{Host: "h", Port: 443, Protocol: model.ProtocolTLS}, Probes: []model.ProbeRecord{{Stage: "tls_handshake", Status: model.StatusRefused, Reason: model.ReasonRefused}}})
	ep.Grade = Evaluate(ep, nist, classesNow)
	rem := BuildRemediation(ep, nist)
	if rem.Priority != "Info" || len(rem.Steps) == 0 {
		t.Fatalf("remediation = %+v", rem)
	}
}
