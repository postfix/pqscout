package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

func evaluateIKEKEX(ike *model.IKEResult, pol KEXPolicy) model.DimensionGrade {
	if !ike.IKEv2Supported {
		if ike.IKEv1Supported {
			return model.DimensionGrade{
				Status:  model.GradeFail,
				Reasons: []string{"IKEv1 only; IKEv2 with RFC 9370 ML-KEM is not supported"},
			}
		}
		return model.DimensionGrade{
			Status:  model.GradeUnknown,
			Reasons: []string{"no IKEv2 or IKEv1 handshake completed"},
		}
	}

	approved := make(map[string]struct{}, len(pol.ApprovedIKEPQC))
	for _, name := range pol.ApprovedIKEPQC {
		approved[name] = struct{}{}
	}
	warnOnly := make(map[string]struct{}, len(pol.WarnOnlyIKEPQC))
	for _, name := range pol.WarnOnlyIKEPQC {
		warnOnly[name] = struct{}{}
	}

	var approvedMatched []string
	var warnMatched []string
	for _, k := range ike.SupportedPQCKeyExchanges {
		if _, ok := approved[k.Name]; ok {
			approvedMatched = append(approvedMatched, k.Name)
		} else if _, ok := warnOnly[k.Name]; ok {
			warnMatched = append(warnMatched, k.Name)
		}
	}

	if len(approvedMatched) > 0 {
		return model.DimensionGrade{Status: model.GradePass}
	}

	if len(warnMatched) > 0 {
		return model.DimensionGrade{
			Status:  model.GradeWarn,
			Reasons: []string{fmt.Sprintf("only warn-level IKEv2 PQC key exchange supported: %s", strings.Join(warnMatched, ", "))},
		}
	}

	if !ike.PQCScanComplete {
		return model.DimensionGrade{
			Status:  model.GradeUnknown,
			Reasons: []string{"IKEv2 PQC key-exchange scan incomplete"},
		}
	}

	if ike.UsePPK && pol.AllowIKEPPKWarn {
		return model.DimensionGrade{
			Status:  model.GradeWarn,
			Reasons: []string{"no RFC 9370 ML-KEM key exchange; RFC 8784 PPK advertised as interim mitigation"},
		}
	}

	return model.DimensionGrade{
		Status:  model.GradeFail,
		Reasons: []string{"no policy-approved IKEv2 PQC key exchange (RFC 9370 ML-KEM) supported"},
	}
}

func evaluateIKEAuthLifetime(ike *model.IKEResult) model.DimensionGrade {
	if !ike.IKEv2Supported && !ike.IKEv1Supported {
		return model.DimensionGrade{
			Status:  model.GradeUnknown,
			Reasons: []string{"no IKE session established"},
		}
	}
	// IKE_SA_INIT never transmits gateway X.509 certificates (encrypted inside IKE_AUTH).
	return model.DimensionGrade{
		Status:  model.GradePass,
		Reasons: []string{"unauthenticated IKE_SA_INIT does not expose IKE_AUTH certificates; verify IPsec gateway PKI out-of-band"},
	}
}

func evaluateIKEClassicalHygiene(ike *model.IKEResult, pol ClassicalHygienePolicy) model.DimensionGrade {
	var failReasons []string
	var warnReasons []string

	if !ike.IKEv2Supported && ike.IKEv1Supported {
		failReasons = append(failReasons, "legacy IKEv1 only; IKEv2 not supported")
	} else if ike.IKEv1Supported {
		if pol.FailIKEv1 {
			failReasons = append(failReasons, "legacy IKEv1 enabled (prohibited by policy)")
		} else {
			warnReasons = append(warnReasons, "legacy IKEv1 enabled alongside IKEv2")
		}
	}

	hasAEAD := false
	hasCBC := false
	for _, enc := range ike.SupportedEncryptions {
		if enc.AEAD {
			hasAEAD = true
		}
		if strings.Contains(enc.Name, "CBC") {
			hasCBC = true
		}
		if isWeakIKEEncryption(enc.Name) {
			failReasons = append(failReasons, fmt.Sprintf("weak IKEv2 encryption accepted: %s", enc.Name))
			continue
		}
		if len(pol.AllowedIKEEncryptions) > 0 && !slices.Contains(pol.AllowedIKEEncryptions, enc.Name) {
			failReasons = append(failReasons, fmt.Sprintf("IKEv2 encryption %s not in policy allowlist", enc.Name))
		}
	}

	for _, ke := range ike.SupportedKeyExchanges {
		if isWeakIKEKE(ke.Name) {
			failReasons = append(failReasons, fmt.Sprintf("weak IKEv2 DH group accepted: %s", ke.Name))
		}
	}

	for _, prf := range ike.SupportedPRFs {
		if isWeakIKEHash(prf.Name) {
			failReasons = append(failReasons, fmt.Sprintf("weak IKEv2 PRF accepted: %s", prf.Name))
		}
	}

	for _, integ := range ike.SupportedIntegrities {
		if isWeakIKEHash(integ.Name) {
			failReasons = append(failReasons, fmt.Sprintf("weak IKEv2 integrity algorithm accepted: %s", integ.Name))
		}
	}

	if hasCBC && !hasAEAD && len(pol.AllowedIKEEncryptions) == 0 {
		warnReasons = append(warnReasons, "IKEv2 accepts CBC encryption without AEAD (AES-GCM / ChaCha20-Poly1305)")
	} else if hasCBC && pol.TLS12CBCPolicy == "any" && len(pol.AllowedIKEEncryptions) == 0 {
		warnReasons = append(warnReasons, "IKEv2 CBC encryption accepted")
	}

	if len(failReasons) > 0 {
		return model.DimensionGrade{Status: model.GradeFail, Reasons: unionStrings(failReasons, nil)}
	}
	if !ike.ClassicalScanComplete {
		return model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{"IKEv2 classical hygiene scan incomplete"}}
	}
	if len(warnReasons) > 0 {
		return model.DimensionGrade{Status: model.GradeWarn, Reasons: unionStrings(warnReasons, nil)}
	}
	return model.DimensionGrade{Status: model.GradePass}
}

func isWeakIKEEncryption(name string) bool {
	switch name {
	case "DES", "DES-IV64", "3DES", "NULL":
		return true
	default:
		return false
	}
}

func isWeakIKEKE(name string) bool {
	switch name {
	case "MODP_768", "MODP_1024", "MODP_1536":
		return true
	default:
		return false
	}
}

func isWeakIKEHash(name string) bool {
	return strings.Contains(name, "MD5") || strings.Contains(name, "SHA1")
}
