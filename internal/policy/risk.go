package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// assessRisk computes a 0-100 PQC risk score, categorical risk level, and a concise
// 1-2 sentence plain-English risk summary from raw endpoint observations and split grades.
func assessRisk(res model.EndpointResult, verdict model.GradeVerdict, pol Policy) model.RiskAssessment {
	if !res.HasData() {
		return notGradedRisk(res)
	}

	if res.TLS == nil && res.SSH == nil && res.IKE == nil {
		return model.RiskAssessment{
			Score:   -1,
			Level:   model.RiskUnknown,
			Summary: "No TLS, SSH, or IKE observations were collected; PQC readiness could not be assessed.",
		}
	}

	if res.TLS != nil && res.TLS.StartTLSUsed && res.TLS.StartTLSSupported != nil && !*res.TLS.StartTLSSupported {
		return model.RiskAssessment{
			Score:   95,
			Level:   model.RiskCritical,
			Summary: "Plaintext service does not support STARTTLS, leaving traffic unencrypted and exposed to interception and harvest-now-decrypt-later attacks. Enable STARTTLS with TLS 1.3 and hybrid PQC key exchange (X25519MLKEM768).",
		}
	}

	score := 0

	// 1. Key exchange / HNDL exposure (max 50 pts).
	switch verdict.KEXHNDL.Status {
	case model.GradeFail:
		score += 50
	case model.GradeUnknown:
		score += 35
	case model.GradeWarn:
		score += 25
	case model.GradePass:
		if res.TLS != nil && slices.Contains(res.TLS.AcceptedVersions, "TLS 1.2") {
			score += 5
		}
	}

	// 2. Authentication & lifetimes (max 25 pts).
	switch verdict.AuthLifetime.Status {
	case model.GradeFail:
		score += 25
	case model.GradeUnknown:
		score += 15
	case model.GradeWarn:
		score += 10
	case model.GradePass:
		if hasOnlyClassicalAuth(res) || res.IKE != nil {
			score += 5
		}
	}

	// 3. Classical cryptographic hygiene (max 25 pts).
	switch verdict.ClassicalHygiene.Status {
	case model.GradeFail:
		score += 25
	case model.GradeUnknown:
		score += 15
	case model.GradeWarn:
		score += 10
	}

	if res.ProbesTruncated && score < 35 {
		score = 35
	}
	if score > 100 {
		score = 100
	}

	level := riskLevelFromScore(score)
	summary := buildRiskSummary(res, verdict, pol)

	if res.EffectiveClass() == model.ClassPartial {
		summary = "Incomplete scan: " + summary
	}

	return model.RiskAssessment{
		Score:   score,
		Level:   level,
		Summary: summary,
	}
}

// notGradedRisk is the risk of an endpoint without gradable data: errored, n/a,
// unreachable, unconfirmed, or partial with no ok probe.
func notGradedRisk(res model.EndpointResult) model.RiskAssessment {
	class := res.EffectiveClass()
	detail := ""
	switch {
	case res.Error != nil && class == model.ClassErrored:
		return model.RiskAssessment{
			Score: -1,
			Level: model.RiskUnknown,
			Summary: fmt.Sprintf(
				"Scan failed during %s (%s): %s. Verify reachability or target settings and re-scan.",
				res.Error.Stage, res.Error.Code, res.Error.Message,
			),
		}
	case res.Diagnostic != nil:
		detail = ": " + model.DiagnosticText(class, *res.Diagnostic)
	case res.Error != nil:
		detail = ": " + res.Error.Message
	}
	summary := fmt.Sprintf("Not graded (%s)%s. PQC readiness was not assessed.", class, detail)
	if class == model.ClassPartial {
		summary = fmt.Sprintf("Incomplete scan: risk incomplete%s. Re-scan to obtain probed data.", detail)
	}
	return model.RiskAssessment{Score: -1, Level: model.RiskUnknown, Summary: summary}
}

func riskLevelFromScore(score int) model.RiskLevel {
	switch {
	case score < 0:
		return model.RiskUnknown
	case score <= 20:
		return model.RiskLow
	case score <= 45:
		return model.RiskMedium
	case score <= 74:
		return model.RiskHigh
	default:
		return model.RiskCritical
	}
}

func hasOnlyClassicalAuth(res model.EndpointResult) bool {
	if res.TLS != nil && len(res.TLS.CertChain) > 0 {
		leaf := res.TLS.CertChain[0]
		return !(leaf.IsPQCSignature && leaf.IsPQCPublicKey)
	}
	if res.SSH != nil && len(res.SSH.HostKeys) > 0 {
		for _, hk := range res.SSH.HostKeys {
			if hk.IsPQC {
				return false
			}
		}
		return true
	}
	return false
}

func buildRiskSummary(res model.EndpointResult, verdict model.GradeVerdict, pol Policy) string {
	s1 := primaryKEXSentence(res, verdict, pol)
	s2 := secondaryActionSentence(res, verdict, pol)
	if s2 == "" {
		return s1
	}
	return s1 + " " + s2
}

func primaryKEXSentence(res model.EndpointResult, verdict model.GradeVerdict, pol Policy) string {
	switch verdict.KEXHNDL.Status {
	case model.GradePass:
		if res.TLS != nil {
			transport := "TLS 1.3"
			switch {
			case res.TLS.QUICVersion != "":
				transport = "QUIC/TLS 1.3"
			case res.TLS.DTLSVersion != "":
				transport = res.TLS.DTLSVersion
			case res.TLS.VPNTransport != "":
				transport = "OpenVPN TLS 1.3"
			}
			group := bestApprovedTLSGroup(res.TLS, pol.KEX)
			if group != "" {
				return fmt.Sprintf("Supports approved PQC key exchange (%s), protecting %s sessions against harvest-now-decrypt-later attacks.", group, transport)
			}
			return fmt.Sprintf("Supports approved PQC key exchange, protecting %s sessions against harvest-now-decrypt-later attacks.", transport)
		}
		if res.SSH != nil {
			kex := bestApprovedSSHKEX(res.SSH, pol.KEX)
			if kex != "" {
				return fmt.Sprintf("Supports approved PQC SSH key exchange (%s), protecting sessions against harvest-now-decrypt-later attacks.", kex)
			}
			return "Supports approved PQC SSH key exchange, protecting sessions against harvest-now-decrypt-later attacks."
		}
		if res.IKE != nil {
			kex := bestApprovedIKEPQC(res.IKE, pol.KEX)
			if kex != "" {
				return fmt.Sprintf("Supports approved PQC IPsec/IKEv2 key exchange (%s via RFC 9370), protecting VPN tunnels against harvest-now-decrypt-later attacks.", kex)
			}
			return "Supports approved PQC IPsec/IKEv2 key exchange, protecting VPN tunnels against harvest-now-decrypt-later attacks."
		}
	case model.GradeWarn:
		if len(verdict.KEXHNDL.Reasons) > 0 {
			return fmt.Sprintf("Partial PQC key-exchange protection: %s.", verdict.KEXHNDL.Reasons[0])
		}
		return "Partial PQC key-exchange protection; tighten PQC group preference."
	case model.GradeFail:
		if res.SSH != nil {
			return "Exposed to harvest-now-decrypt-later attacks: no policy-approved PQC SSH key exchange is offered."
		}
		if res.IKE != nil {
			if !res.IKE.IKEv2Supported && res.IKE.IKEv1Supported {
				return "Exposed to harvest-now-decrypt-later attacks: VPN gateway supports legacy IKEv1 only and lacks IKEv2 PQC key exchange."
			}
			return "Exposed to harvest-now-decrypt-later attacks: no policy-approved PQC IPsec/IKEv2 key exchange is supported."
		}
		return "Exposed to harvest-now-decrypt-later attacks: no policy-approved PQC TLS key exchange is supported."
	case model.GradeUnknown:
		return "PQC key-exchange check was incomplete; harvest-now-decrypt-later exposure could not be verified."
	}
	return "PQC key-exchange status is unknown."
}

func secondaryActionSentence(res model.EndpointResult, verdict model.GradeVerdict, pol Policy) string {
	var issues []string
	if verdict.ClassicalHygiene.Status == model.GradeFail && len(verdict.ClassicalHygiene.Reasons) > 0 {
		issues = append(issues, verdict.ClassicalHygiene.Reasons[0])
	}
	if verdict.AuthLifetime.Status == model.GradeFail && len(verdict.AuthLifetime.Reasons) > 0 {
		issues = append(issues, verdict.AuthLifetime.Reasons[0])
	}
	if len(issues) > 0 {
		action := recommendedKEXAction(res, verdict, pol)
		if action != "" {
			return fmt.Sprintf("Immediate defects: %s; %s.", strings.Join(issues, "; "), action)
		}
		return fmt.Sprintf("Immediate defects: %s.", strings.Join(issues, "; "))
	}

	var warns []string
	if res.ProbesTruncated {
		warns = append(warns, fmt.Sprintf("scan truncated during %s (%s)", res.TruncatedStage, res.TruncatedReason))
	}
	if verdict.ClassicalHygiene.Status == model.GradeWarn && len(verdict.ClassicalHygiene.Reasons) > 0 {
		warns = append(warns, verdict.ClassicalHygiene.Reasons[0])
	}
	if verdict.AuthLifetime.Status == model.GradeWarn && len(verdict.AuthLifetime.Reasons) > 0 {
		warns = append(warns, verdict.AuthLifetime.Reasons[0])
	}
	if verdict.AuthLifetime.Status == model.GradeUnknown && len(verdict.AuthLifetime.Reasons) > 0 {
		warns = append(warns, verdict.AuthLifetime.Reasons[0])
	}
	if len(warns) > 0 {
		action := recommendedKEXAction(res, verdict, pol)
		if action != "" {
			return fmt.Sprintf("Follow-up needed: %s; %s.", strings.Join(warns, "; "), action)
		}
		return fmt.Sprintf("Follow-up needed: %s.", strings.Join(warns, "; "))
	}

	if verdict.KEXHNDL.Status == model.GradeFail {
		action := recommendedKEXAction(res, verdict, pol)
		if action != "" {
			return strings.ToUpper(action[:1]) + action[1:] + "."
		}
	}

	// Passing endpoint: concisely note remaining migration posture (classical auth & TLS 1.2 legacy fallback).
	if res.TLS != nil {
		expiry := soonestNonRootCertExpiry(res.TLS)
		hasTLS12 := slices.Contains(res.TLS.AcceptedVersions, "TLS 1.2")
		classicalLeaf := hasOnlyClassicalAuth(res)
		switch {
		case classicalLeaf && hasTLS12 && expiry != "":
			return fmt.Sprintf("Certificates are valid through %s using classical authentication, and TLS 1.2 remains enabled for legacy clients without PQC protection.", expiry)
		case classicalLeaf && expiry != "":
			return fmt.Sprintf("Certificates are valid through %s using classical authentication; keep short lifetimes ready for future PQC CAs.", expiry)
		case hasTLS12:
			return "TLS 1.2 remains enabled for legacy clients without PQC protection."
		}
		return "No policy violations detected."
	}

	if res.SSH != nil {
		if hasOnlyClassicalAuth(res) {
			return "Host keys pass current policy using classical signatures; maintain key-rotation readiness for PQC SSH host keys."
		}
		return "No policy violations detected."
	}
	if res.IKE != nil {
		return "IKE_AUTH gateway certificates are encrypted during unauthenticated probing and should be verified out-of-band."
	}
	return ""
}

func recommendedKEXAction(res model.EndpointResult, verdict model.GradeVerdict, pol Policy) string {
	if verdict.KEXHNDL.Status != model.GradeFail {
		return ""
	}
	if res.SSH != nil {
		if pol.Base == "cnsa2" {
			return "enable mlkem1024nistp384-sha384 on SSH"
		}
		return "enable mlkem768x25519-sha256 on SSH"
	}
	if res.IKE != nil {
		if pol.Base == "cnsa2" {
			return "enable IKEv2 with RFC 9370 ML-KEM-1024"
		}
		return "enable IKEv2 with RFC 9370 ML-KEM-768"
	}
	if pol.Base == "cnsa2" {
		return "enable TLS 1.3 with SecP384r1MLKEM1024"
	}
	return "enable and prefer X25519MLKEM768 on TLS 1.3"
}

func bestApprovedTLSGroup(t *model.TLSResult, kex KEXPolicy) string {
	if t.NegotiatedGroup != "" && slices.Contains(kex.ApprovedTLSGroups, t.NegotiatedGroup) {
		return t.NegotiatedGroup
	}
	for _, g := range t.SupportedGroups {
		if slices.Contains(kex.ApprovedTLSGroups, g.Name) {
			return g.Name
		}
	}
	return ""
}

func bestApprovedSSHKEX(s *model.SSHResult, kex KEXPolicy) string {
	for _, alg := range s.KEXAlgorithms {
		if slices.Contains(kex.ApprovedSSHKEX, alg) {
			return alg
		}
	}
	return ""
}

func bestApprovedIKEPQC(ike *model.IKEResult, kex KEXPolicy) string {
	for _, alg := range ike.SupportedPQCKeyExchanges {
		if slices.Contains(kex.ApprovedIKEPQC, alg.Name) {
			return alg.Name
		}
	}
	return ""
}

func soonestNonRootCertExpiry(t *model.TLSResult) string {
	var soonest time.Time
	found := false
	for _, c := range t.CertChain {
		if c.Position > 0 && c.IsCA && c.SelfSigned {
			continue
		}
		if !found || c.NotAfter.Before(soonest) {
			soonest = c.NotAfter
			found = true
		}
	}
	if !found {
		return ""
	}
	return soonest.UTC().Format("2006-01-02")
}
