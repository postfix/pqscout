package policy

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/postfix/pqscout/internal/model"
)

const maxPolicyFileBytes = 1 << 20 // 1 MiB

type KEXPolicy struct {
	ApprovedTLSGroups         []string
	ApprovedSSHKEX            []string
	ApprovedIKEPQC            []string
	WarnOnlyTLSGroups         []string
	WarnOnlyIKEPQC            []string
	AllowIKEPPKWarn           bool
	RequireHybrid             bool
	WarnOnClassicalPreference bool
}

type AuthLifetimePolicy struct {
	MinRSABits           int
	WarnRSABits          int
	MinECCBits           int
	AllowEdDSA           bool
	WarnExpiryAfter      string
	FailExpiryAfter      string
	FailOnUntrustedChain bool

	warnExpiryCutoff time.Time
	failExpiryCutoff time.Time
}

type ClassicalHygienePolicy struct {
	MinTLSVersion         string
	AllowedTLS13Ciphers   []string
	WarnMissingTLS13      bool
	FailMissingTLS13      bool
	TLS12CBCPolicy        string
	WarnTLSRSAKEX         bool
	FailSSHKEX            []string
	AllowedSSHCiphers     []string
	FailSSHCiphers        []string
	WarnSSHCiphers        []string
	AllowedSSHMACs        []string
	FailSSHMACs           []string
	FailIKEv1             bool
	AllowedIKEEncryptions []string
}

type Policy struct {
	Name             string
	Base             string
	KEX              KEXPolicy
	AuthLifetime     AuthLifetimePolicy
	ClassicalHygiene ClassicalHygienePolicy
	// TreatRejectedPQGroupAs decides how a PQ group the server rejected is graded:
	// non_pq_finding (default), warn, or ignore (weakens a security finding).
	TreatRejectedPQGroupAs string
}

// Allowed values of Policy.TreatRejectedPQGroupAs.
const (
	RejectedPQNonPQFinding = "non_pq_finding"
	RejectedPQWarn         = "warn"
	RejectedPQIgnore       = "ignore"
)

type KEXOverride struct {
	ApprovedTLSGroups         []string `yaml:"approved_tls_groups"`
	ApprovedSSHKEX            []string `yaml:"approved_ssh_kex"`
	ApprovedIKEPQC            []string `yaml:"approved_ike_pqc"`
	WarnOnlyTLSGroups         []string `yaml:"warn_only_tls_groups"`
	WarnOnlyIKEPQC            []string `yaml:"warn_only_ike_pqc"`
	AllowIKEPPKWarn           *bool    `yaml:"allow_ike_ppk_warn"`
	RequireHybrid             *bool    `yaml:"require_hybrid"`
	WarnOnClassicalPreference *bool    `yaml:"warn_on_classical_preference"`
}

type AuthLifetimeOverride struct {
	MinRSABits           *int    `yaml:"min_rsa_bits"`
	WarnRSABits          *int    `yaml:"warn_rsa_bits"`
	MinECCBits           *int    `yaml:"min_ecc_bits"`
	AllowEdDSA           *bool   `yaml:"allow_eddsa"`
	WarnExpiryAfter      *string `yaml:"warn_expiry_after"`
	FailExpiryAfter      *string `yaml:"fail_expiry_after"`
	FailOnUntrustedChain *bool   `yaml:"fail_on_untrusted_chain"`
}

type ClassicalHygieneOverride struct {
	MinTLSVersion         *string  `yaml:"min_tls_version"`
	AllowedTLS13Ciphers   []string `yaml:"allowed_tls13_ciphers"`
	WarnMissingTLS13      *bool    `yaml:"warn_missing_tls13"`
	FailMissingTLS13      *bool    `yaml:"fail_missing_tls13"`
	TLS12CBCPolicy        *string  `yaml:"tls12_cbc_policy"`
	WarnTLSRSAKEX         *bool    `yaml:"warn_tls_rsa_kex"`
	FailSSHKEX            []string `yaml:"fail_ssh_kex"`
	AllowedSSHCiphers     []string `yaml:"allowed_ssh_ciphers"`
	FailSSHCiphers        []string `yaml:"fail_ssh_ciphers"`
	WarnSSHCiphers        []string `yaml:"warn_ssh_ciphers"`
	AllowedSSHMACs        []string `yaml:"allowed_ssh_macs"`
	FailSSHMACs           []string `yaml:"fail_ssh_macs"`
	FailIKEv1             *bool    `yaml:"fail_ikev1"`
	AllowedIKEEncryptions []string `yaml:"allowed_ike_encryptions"`
}

type PolicyOverride struct {
	Name                   string                    `yaml:"name"`
	Base                   string                    `yaml:"base"`
	KEX                    *KEXOverride              `yaml:"kex"`
	AuthLifetime           *AuthLifetimeOverride     `yaml:"auth_lifetime"`
	ClassicalHygiene       *ClassicalHygieneOverride `yaml:"classical_hygiene"`
	TreatRejectedPQGroupAs *string                   `yaml:"treat_rejected_pq_group_as"`
}

var commonFailSSHKEX = []string{"*-sha1*", "diffie-hellman-group1-*"}
var commonFailSSHCiphers = []string{"arcfour*", "3des-cbc", "blowfish-cbc", "cast128-cbc", "none"}
var commonFailSSHMACs = []string{"hmac-md5*", "hmac-sha1*", "umac-64*", "none"}

func builtinProfile(name string) (Policy, error) {
	switch name {
	case "", "nist":
		return Policy{
			Name: "nist",
			Base: "nist",
			KEX: KEXPolicy{
				ApprovedTLSGroups:         []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"},
				ApprovedSSHKEX:            []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"},
				ApprovedIKEPQC:            []string{"ML-KEM-768", "ML-KEM-1024"},
				WarnOnlyTLSGroups:         []string{"X25519Kyber768Draft00", "MLKEM512"},
				WarnOnlyIKEPQC:            []string{"ML-KEM-512"},
				AllowIKEPPKWarn:           true,
				RequireHybrid:             false,
				WarnOnClassicalPreference: true,
			},
			AuthLifetime: AuthLifetimePolicy{
				MinRSABits:      2048,
				MinECCBits:      256,
				AllowEdDSA:      true,
				WarnExpiryAfter: "2030-12-31",
				FailExpiryAfter: "2035-12-31",
			},
			ClassicalHygiene: ClassicalHygienePolicy{
				MinTLSVersion:    "TLS 1.2",
				WarnMissingTLS13: true,
				TLS12CBCPolicy:   "cbc_only",
				FailSSHKEX:       slices.Clone(commonFailSSHKEX),
				FailSSHCiphers:   slices.Clone(commonFailSSHCiphers),
				WarnSSHCiphers:   []string{"aes*-cbc"},
				FailSSHMACs:      slices.Clone(commonFailSSHMACs),
			},
		}, nil
	case "nist-hva":
		// Accelerated IR 8547 §4 / OMB M-26-15 readiness profile for HVA,
		// high-impact, and other high-sensitivity systems. Same approved PQC
		// KEX as nist (HNDL). Differs by: classical cert fail cutoff 2031-12-31
		// (signature-migration planning proxy for the 2031 PQC-signature
		// deadline) and fail when TLS 1.3 is absent (OMB requires support by
		// 2030-01-02; TLS 1.2 may remain alongside).
		pol, err := builtinProfile("nist")
		if err != nil {
			return Policy{}, err
		}
		pol.Name = "nist-hva"
		pol.Base = "nist-hva"
		pol.AuthLifetime.FailExpiryAfter = "2031-12-31"
		pol.ClassicalHygiene.WarnMissingTLS13 = false
		pol.ClassicalHygiene.FailMissingTLS13 = true
		return pol, nil
	case "cnsa2":
		return Policy{
			Name: "cnsa2",
			Base: "cnsa2",
			KEX: KEXPolicy{
				ApprovedTLSGroups:         []string{"SecP384r1MLKEM1024", "MLKEM1024"},
				ApprovedSSHKEX:            []string{"mlkem1024nistp384-sha384"},
				ApprovedIKEPQC:            []string{"ML-KEM-1024"},
				AllowIKEPPKWarn:           false,
				RequireHybrid:             false,
				WarnOnClassicalPreference: true,
			},
			AuthLifetime: AuthLifetimePolicy{
				MinRSABits:      3072,
				MinECCBits:      384,
				AllowEdDSA:      false,
				WarnExpiryAfter: "2028-12-31",
				FailExpiryAfter: "2030-12-31",
			},
			ClassicalHygiene: ClassicalHygienePolicy{
				MinTLSVersion:         "TLS 1.3",
				AllowedTLS13Ciphers:   []string{"TLS_AES_256_GCM_SHA384"},
				WarnMissingTLS13:      false,
				TLS12CBCPolicy:        "ignore",
				FailSSHKEX:            slices.Clone(commonFailSSHKEX),
				AllowedSSHCiphers:     []string{"aes256-gcm@openssh.com", "aes256-ctr"},
				FailSSHCiphers:        slices.Clone(commonFailSSHCiphers),
				AllowedSSHMACs:        []string{"hmac-sha2-384*", "hmac-sha2-512*"},
				FailSSHMACs:           slices.Clone(commonFailSSHMACs),
				FailIKEv1:             true,
				AllowedIKEEncryptions: []string{"AES-256-GCM-16"},
			},
		}, nil
	case "bsi-anssi":
		return Policy{
			Name: "bsi-anssi",
			Base: "bsi-anssi",
			KEX: KEXPolicy{
				ApprovedTLSGroups:         []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"},
				ApprovedSSHKEX:            []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"},
				ApprovedIKEPQC:            []string{"ML-KEM-768", "ML-KEM-1024"},
				AllowIKEPPKWarn:           true,
				RequireHybrid:             true,
				WarnOnClassicalPreference: true,
			},
			AuthLifetime: AuthLifetimePolicy{
				MinRSABits:      2048,
				WarnRSABits:     3072,
				MinECCBits:      256,
				AllowEdDSA:      true,
				WarnExpiryAfter: "2030-12-31",
				FailExpiryAfter: "2035-12-31",
			},
			ClassicalHygiene: ClassicalHygienePolicy{
				MinTLSVersion:    "TLS 1.2",
				WarnMissingTLS13: false,
				TLS12CBCPolicy:   "any",
				WarnTLSRSAKEX:    true,
				FailSSHKEX:       slices.Clone(commonFailSSHKEX),
				FailSSHCiphers:   slices.Clone(commonFailSSHCiphers),
				WarnSSHCiphers:   []string{"aes*-cbc"},
				FailSSHMACs:      slices.Clone(commonFailSSHMACs),
			},
		}, nil
	default:
		return Policy{}, fmt.Errorf("unknown policy profile %q", name)
	}
}

// Load returns a built-in profile optionally overlaid with a custom YAML/JSON policy file.
func Load(profileName string, policyFile string) (Policy, error) {
	baseName := profileName
	if baseName == "" {
		baseName = "nist"
	}

	if policyFile == "" {
		pol, err := builtinProfile(baseName)
		if err != nil {
			return Policy{}, err
		}
		if err := compilePolicy(&pol); err != nil {
			return Policy{}, err
		}
		return pol, nil
	}

	data, err := readCappedPolicyFile(policyFile)
	if err != nil {
		return Policy{}, err
	}

	var ov PolicyOverride
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&ov); err != nil {
		return Policy{}, fmt.Errorf("parse policy file %q: %w", policyFile, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Policy{}, fmt.Errorf("parse policy file %q: unexpected trailing document", policyFile)
	}

	if ov.Base != "" {
		baseName = ov.Base
	}
	pol, err := builtinProfile(baseName)
	if err != nil {
		return Policy{}, err
	}
	if ov.Name != "" {
		pol.Name = ov.Name
	}

	applyOverrides(&pol, ov)

	if err := compilePolicy(&pol); err != nil {
		return Policy{}, err
	}
	return pol, nil
}

func readCappedPolicyFile(policyFile string) ([]byte, error) {
	f, err := os.Open(policyFile)
	if err != nil {
		return nil, fmt.Errorf("open policy file %q: %w", policyFile, err)
	}
	defer f.Close()

	if info, statErr := f.Stat(); statErr == nil && info.Size() > maxPolicyFileBytes {
		return nil, fmt.Errorf("policy file %q exceeds %d bytes", policyFile, maxPolicyFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", policyFile, err)
	}
	if int64(len(data)) > maxPolicyFileBytes {
		return nil, fmt.Errorf("policy file %q exceeds %d bytes", policyFile, maxPolicyFileBytes)
	}
	return data, nil
}

func applyOverrides(pol *Policy, ov PolicyOverride) {
	if ov.TreatRejectedPQGroupAs != nil {
		pol.TreatRejectedPQGroupAs = *ov.TreatRejectedPQGroupAs
	}
	if ov.KEX != nil {
		if ov.KEX.ApprovedTLSGroups != nil {
			pol.KEX.ApprovedTLSGroups = slices.Clone(ov.KEX.ApprovedTLSGroups)
		}
		if ov.KEX.ApprovedSSHKEX != nil {
			pol.KEX.ApprovedSSHKEX = slices.Clone(ov.KEX.ApprovedSSHKEX)
		}
		if ov.KEX.ApprovedIKEPQC != nil {
			pol.KEX.ApprovedIKEPQC = slices.Clone(ov.KEX.ApprovedIKEPQC)
		}
		if ov.KEX.WarnOnlyTLSGroups != nil {
			pol.KEX.WarnOnlyTLSGroups = slices.Clone(ov.KEX.WarnOnlyTLSGroups)
		}
		if ov.KEX.WarnOnlyIKEPQC != nil {
			pol.KEX.WarnOnlyIKEPQC = slices.Clone(ov.KEX.WarnOnlyIKEPQC)
		}
		if ov.KEX.AllowIKEPPKWarn != nil {
			pol.KEX.AllowIKEPPKWarn = *ov.KEX.AllowIKEPPKWarn
		}
		if ov.KEX.RequireHybrid != nil {
			pol.KEX.RequireHybrid = *ov.KEX.RequireHybrid
		}
		if ov.KEX.WarnOnClassicalPreference != nil {
			pol.KEX.WarnOnClassicalPreference = *ov.KEX.WarnOnClassicalPreference
		}
	}
	if ov.AuthLifetime != nil {
		if ov.AuthLifetime.MinRSABits != nil {
			pol.AuthLifetime.MinRSABits = *ov.AuthLifetime.MinRSABits
		}
		if ov.AuthLifetime.WarnRSABits != nil {
			pol.AuthLifetime.WarnRSABits = *ov.AuthLifetime.WarnRSABits
		}
		if ov.AuthLifetime.MinECCBits != nil {
			pol.AuthLifetime.MinECCBits = *ov.AuthLifetime.MinECCBits
		}
		if ov.AuthLifetime.AllowEdDSA != nil {
			pol.AuthLifetime.AllowEdDSA = *ov.AuthLifetime.AllowEdDSA
		}
		if ov.AuthLifetime.WarnExpiryAfter != nil {
			pol.AuthLifetime.WarnExpiryAfter = *ov.AuthLifetime.WarnExpiryAfter
		}
		if ov.AuthLifetime.FailExpiryAfter != nil {
			pol.AuthLifetime.FailExpiryAfter = *ov.AuthLifetime.FailExpiryAfter
		}
		if ov.AuthLifetime.FailOnUntrustedChain != nil {
			pol.AuthLifetime.FailOnUntrustedChain = *ov.AuthLifetime.FailOnUntrustedChain
		}
	}
	if ov.ClassicalHygiene != nil {
		if ov.ClassicalHygiene.MinTLSVersion != nil {
			pol.ClassicalHygiene.MinTLSVersion = *ov.ClassicalHygiene.MinTLSVersion
		}
		if ov.ClassicalHygiene.AllowedTLS13Ciphers != nil {
			pol.ClassicalHygiene.AllowedTLS13Ciphers = slices.Clone(ov.ClassicalHygiene.AllowedTLS13Ciphers)
		}
		if ov.ClassicalHygiene.WarnMissingTLS13 != nil {
			pol.ClassicalHygiene.WarnMissingTLS13 = *ov.ClassicalHygiene.WarnMissingTLS13
		}
		if ov.ClassicalHygiene.FailMissingTLS13 != nil {
			pol.ClassicalHygiene.FailMissingTLS13 = *ov.ClassicalHygiene.FailMissingTLS13
		}
		if ov.ClassicalHygiene.TLS12CBCPolicy != nil {
			pol.ClassicalHygiene.TLS12CBCPolicy = *ov.ClassicalHygiene.TLS12CBCPolicy
		}
		if ov.ClassicalHygiene.WarnTLSRSAKEX != nil {
			pol.ClassicalHygiene.WarnTLSRSAKEX = *ov.ClassicalHygiene.WarnTLSRSAKEX
		}
		if ov.ClassicalHygiene.FailSSHKEX != nil {
			pol.ClassicalHygiene.FailSSHKEX = slices.Clone(ov.ClassicalHygiene.FailSSHKEX)
		}
		if ov.ClassicalHygiene.AllowedSSHCiphers != nil {
			pol.ClassicalHygiene.AllowedSSHCiphers = slices.Clone(ov.ClassicalHygiene.AllowedSSHCiphers)
		}
		if ov.ClassicalHygiene.FailSSHCiphers != nil {
			pol.ClassicalHygiene.FailSSHCiphers = slices.Clone(ov.ClassicalHygiene.FailSSHCiphers)
		}
		if ov.ClassicalHygiene.WarnSSHCiphers != nil {
			pol.ClassicalHygiene.WarnSSHCiphers = slices.Clone(ov.ClassicalHygiene.WarnSSHCiphers)
		}
		if ov.ClassicalHygiene.AllowedSSHMACs != nil {
			pol.ClassicalHygiene.AllowedSSHMACs = slices.Clone(ov.ClassicalHygiene.AllowedSSHMACs)
		}
		if ov.ClassicalHygiene.FailSSHMACs != nil {
			pol.ClassicalHygiene.FailSSHMACs = slices.Clone(ov.ClassicalHygiene.FailSSHMACs)
		}
		if ov.ClassicalHygiene.FailIKEv1 != nil {
			pol.ClassicalHygiene.FailIKEv1 = *ov.ClassicalHygiene.FailIKEv1
		}
		if ov.ClassicalHygiene.AllowedIKEEncryptions != nil {
			pol.ClassicalHygiene.AllowedIKEEncryptions = slices.Clone(ov.ClassicalHygiene.AllowedIKEEncryptions)
		}
	}
}

func compilePolicy(pol *Policy) error {
	switch pol.TreatRejectedPQGroupAs {
	case "":
		pol.TreatRejectedPQGroupAs = RejectedPQNonPQFinding
	case RejectedPQNonPQFinding, RejectedPQWarn, RejectedPQIgnore:
	default:
		return fmt.Errorf("invalid treat_rejected_pq_group_as %q: must be %q, %q, or %q", pol.TreatRejectedPQGroupAs, RejectedPQNonPQFinding, RejectedPQWarn, RejectedPQIgnore)
	}
	if pol.AuthLifetime.MinRSABits < 0 || pol.AuthLifetime.WarnRSABits < 0 || pol.AuthLifetime.MinECCBits < 0 {
		return fmt.Errorf("key size minimums must be non-negative")
	}
	var err error
	if pol.AuthLifetime.WarnExpiryAfter != "" {
		pol.AuthLifetime.warnExpiryCutoff, err = parseExpiryEndOfDayUTC(pol.AuthLifetime.WarnExpiryAfter)
		if err != nil {
			return fmt.Errorf("invalid warn_expiry_after: %w", err)
		}
	}
	if pol.AuthLifetime.FailExpiryAfter != "" {
		pol.AuthLifetime.failExpiryCutoff, err = parseExpiryEndOfDayUTC(pol.AuthLifetime.FailExpiryAfter)
		if err != nil {
			return fmt.Errorf("invalid fail_expiry_after: %w", err)
		}
	}
	switch pol.ClassicalHygiene.MinTLSVersion {
	case "TLS 1.2", "TLS 1.3":
	default:
		return fmt.Errorf("invalid min_tls_version %q: must be \"TLS 1.2\" or \"TLS 1.3\"", pol.ClassicalHygiene.MinTLSVersion)
	}
	switch pol.ClassicalHygiene.TLS12CBCPolicy {
	case "ignore", "cbc_only", "any":
	default:
		return fmt.Errorf("invalid tls12_cbc_policy %q: must be \"ignore\", \"cbc_only\", or \"any\"", pol.ClassicalHygiene.TLS12CBCPolicy)
	}
	// Fail wins over warn when both are set in a custom overlay.
	if pol.ClassicalHygiene.FailMissingTLS13 {
		pol.ClassicalHygiene.WarnMissingTLS13 = false
	}
	for _, patterns := range [][]string{
		pol.ClassicalHygiene.FailSSHKEX,
		pol.ClassicalHygiene.AllowedSSHCiphers,
		pol.ClassicalHygiene.FailSSHCiphers,
		pol.ClassicalHygiene.WarnSSHCiphers,
		pol.ClassicalHygiene.AllowedSSHMACs,
		pol.ClassicalHygiene.FailSSHMACs,
	} {
		for _, pat := range patterns {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("invalid glob pattern %q: %w", pat, err)
			}
		}
	}
	return nil
}

func parseExpiryEndOfDayUTC(dateStr string) (time.Time, error) {
	if len(dateStr) != 10 {
		return time.Time{}, fmt.Errorf("expected YYYY-MM-DD, got %q", dateStr)
	}
	t, err := time.Parse("2006-01-02", dateStr)
	if err != nil {
		return time.Time{}, fmt.Errorf("expected YYYY-MM-DD, got %q: %w", dateStr, err)
	}
	return time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, time.UTC), nil
}

// stage1OfferedHybridGroups are the hybrid KEMs offered ahead of classical curves in Stage 1 crypto/tls.
var stage1OfferedHybridGroups = map[string]struct{}{
	"X25519MLKEM768":     {},
	"SecP256r1MLKEM768":  {},
	"SecP384r1MLKEM1024": {},
}

// Evaluate grades an endpoint result against pol across kex_hndl, auth_lifetime, and classical_hygiene.
func Evaluate(res model.EndpointResult, pol Policy, now time.Time) model.GradeVerdict {
	var verdict model.GradeVerdict
	class := res.EffectiveClass()
	switch {
	case class == model.ClassNA || class == model.ClassUnreachable || class == model.ClassUnconfirmed:
		msg := fmt.Sprintf("not graded (%s)", class)
		if res.Diagnostic != nil {
			msg = fmt.Sprintf("not graded (%s): %s", class, model.DiagnosticText(class, *res.Diagnostic))
		}
		na := model.DimensionGrade{Status: model.GradeNA, Reasons: []string{msg}}
		verdict = model.GradeVerdict{Overall: model.GradeNA, KEXHNDL: na, AuthLifetime: na, ClassicalHygiene: na}
	case class == model.ClassPartial && !res.HasData():
		msg := "incomplete scan: no probe completed"
		if res.Diagnostic != nil {
			msg = "incomplete scan: " + model.DiagnosticText(class, *res.Diagnostic)
		}
		verdict = model.GradeVerdict{
			Overall:          model.GradeUnknown,
			KEXHNDL:          model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
			AuthLifetime:     model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
			ClassicalHygiene: model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
		}
	case res.Error != nil && class == model.ClassErrored:
		msg := fmt.Sprintf("transport error (%s/%s): %s", res.Error.Stage, res.Error.Code, res.Error.Message)
		verdict = model.GradeVerdict{
			Overall:          model.GradeUnknown,
			KEXHNDL:          model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
			AuthLifetime:     model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
			ClassicalHygiene: model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
		}
	case res.TLS != nil:
		if res.TLS.StartTLSUsed && res.TLS.StartTLSSupported != nil && !*res.TLS.StartTLSSupported {
			verdict = model.GradeVerdict{
				KEXHNDL:          model.DimensionGrade{Status: model.GradeFail, Reasons: []string{"STARTTLS not supported"}},
				AuthLifetime:     model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{"STARTTLS not supported; certificate unavailable"}},
				ClassicalHygiene: model.DimensionGrade{Status: model.GradeFail, Reasons: []string{"STARTTLS not supported"}},
			}
			verdict.Overall = worstOverall(verdict)
		} else {
			verdict = model.GradeVerdict{
				KEXHNDL:          evaluateTLSKEX(res.TLS, pol.KEX),
				AuthLifetime:     evaluateTLSAuthLifetime(res.TLS, pol.AuthLifetime, now),
				ClassicalHygiene: evaluateTLSClassicalHygiene(res.TLS, pol.ClassicalHygiene),
			}
			verdict.Overall = worstOverall(verdict)
		}
	case res.SSH != nil:
		verdict = model.GradeVerdict{
			KEXHNDL:          evaluateSSHKEX(res.SSH, pol.KEX),
			AuthLifetime:     evaluateSSHAuthLifetime(res.SSH, res.TruncatedStage, pol.AuthLifetime, now),
			ClassicalHygiene: evaluateSSHClassicalHygiene(res.SSH, pol.ClassicalHygiene),
		}
		verdict.Overall = worstOverall(verdict)
	case res.IKE != nil:
		verdict = model.GradeVerdict{
			KEXHNDL:          evaluateIKEKEX(res.IKE, pol.KEX),
			AuthLifetime:     evaluateIKEAuthLifetime(res.IKE),
			ClassicalHygiene: evaluateIKEClassicalHygiene(res.IKE, pol.ClassicalHygiene),
		}
		verdict.Overall = worstOverall(verdict)
	default:
		msg := "no protocol observations collected"
		verdict = model.GradeVerdict{
			Overall:          model.GradeUnknown,
			KEXHNDL:          model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
			AuthLifetime:     model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
			ClassicalHygiene: model.DimensionGrade{Status: model.GradeUnknown, Reasons: []string{msg}},
		}
	}
	if res.HasData() {
		verdict.KEXHNDL = adjustKEXForProbes(res, verdict.KEXHNDL, pol)
		verdict.Overall = worstOverall(verdict)
	}
	verdict.Incomplete = class == model.ClassPartial
	verdict.Risk = assessRisk(res, verdict, pol)
	return verdict
}

// hasPQFinding reports whether probed data already shows PQ key exchange support.
func hasPQFinding(res model.EndpointResult) bool {
	switch {
	case res.TLS != nil:
		for _, g := range res.TLS.SupportedGroups {
			if g.IsPQC {
				return true
			}
		}
	case res.IKE != nil:
		return len(res.IKE.SupportedPQCKeyExchanges) > 0
	}
	return false
}

// adjustKEXForProbes applies the probe-level rules to an absence-driven KEX verdict:
// not_probed / not_tested PQ groups contribute no finding (n/a), and a rejected PQ
// group is graded per treat_rejected_pq_group_as. Findings from probed data are kept.
func adjustKEXForProbes(res model.EndpointResult, kex model.DimensionGrade, pol Policy) model.DimensionGrade {
	if kex.Status != model.GradeFail && kex.Status != model.GradeUnknown {
		return kex
	}
	if res.TLS != nil && res.TLS.StartTLSUsed && res.TLS.StartTLSSupported != nil && !*res.TLS.StartTLSSupported {
		return kex
	}
	if hasPQFinding(res) {
		return kex
	}
	var unprobed, rejected bool
	for _, p := range res.Probes {
		if !p.PQ {
			continue
		}
		switch p.Status {
		case model.StatusNotProbed, model.StatusNotTested:
			unprobed = true
		case model.StatusRejected:
			rejected = true
		}
	}
	switch {
	case rejected && kex.Status == model.GradeFail:
		switch pol.TreatRejectedPQGroupAs {
		case RejectedPQWarn:
			return model.DimensionGrade{Status: model.GradeWarn, Reasons: []string{"PQ group rejected by server; treated as warn (treat_rejected_pq_group_as=warn)"}}
		case RejectedPQIgnore:
			return model.DimensionGrade{Status: model.GradeNA, Reasons: []string{"PQ group rejected by server; ignored (treat_rejected_pq_group_as=ignore)"}}
		}
		return kex
	case unprobed:
		return model.DimensionGrade{Status: model.GradeNA, Reasons: []string{"PQ key-exchange groups not probed or not tested; no PQ finding"}}
	}
	return kex
}

func worstOverall(v model.GradeVerdict) model.GradeStatus {
	return worstStatus(v.KEXHNDL.Status, v.AuthLifetime.Status, v.ClassicalHygiene.Status)
}

func statusRank(s model.GradeStatus) int {
	switch s {
	case model.GradeFail:
		return 4
	case model.GradeUnknown:
		return 3
	case model.GradeWarn:
		return 2
	case model.GradePass:
		return 1
	default:
		return 0
	}
}

func worstStatus(statuses ...model.GradeStatus) model.GradeStatus {
	best := model.GradePass
	for _, s := range statuses {
		if statusRank(s) > statusRank(best) {
			best = s
		}
	}
	return best
}

func evaluateTLSKEX(tlsRes *model.TLSResult, pol KEXPolicy) model.DimensionGrade {
	if !tlsRes.PQCGroupScanComplete {
		return model.DimensionGrade{
			Status:  model.GradeUnknown,
			Reasons: []string{"TLS 1.3 PQC group scan incomplete"},
		}
	}

	approvedSet := make(map[string]struct{}, len(pol.ApprovedTLSGroups))
	for _, g := range pol.ApprovedTLSGroups {
		approvedSet[g] = struct{}{}
	}
	warnOnlySet := make(map[string]struct{}, len(pol.WarnOnlyTLSGroups))
	for _, g := range pol.WarnOnlyTLSGroups {
		warnOnlySet[g] = struct{}{}
	}

	var approvedFound []string
	var stage1HybridOverlap bool
	var warnOnlyFound []string
	var rejectedPurePQC []string

	for _, g := range tlsRes.SupportedGroups {
		if _, ok := approvedSet[g.Name]; ok {
			if pol.RequireHybrid && !g.IsHybrid {
				rejectedPurePQC = append(rejectedPurePQC, g.Name)
				continue
			}
			approvedFound = append(approvedFound, g.Name)
			if _, isStage1Hybrid := stage1OfferedHybridGroups[g.Name]; isStage1Hybrid {
				stage1HybridOverlap = true
			}
			continue
		}
		if pol.RequireHybrid && g.IsPQC && !g.IsHybrid {
			rejectedPurePQC = append(rejectedPurePQC, g.Name)
		}
		if _, ok := warnOnlySet[g.Name]; ok {
			warnOnlyFound = append(warnOnlyFound, g.Name)
		}
	}

	if len(approvedFound) > 0 {
		if pol.WarnOnClassicalPreference && tlsRes.PQCKEXPreferred != nil && !*tlsRes.PQCKEXPreferred && stage1HybridOverlap {
			return model.DimensionGrade{
				Status:  model.GradeWarn,
				Reasons: []string{fmt.Sprintf("server preferred classical KEX over Stage 1-offered hybrid group (supported: %s)", strings.Join(approvedFound, ", "))},
			}
		}
		return model.DimensionGrade{
			Status:  model.GradePass,
			Reasons: []string{fmt.Sprintf("approved PQC KEX supported: %s", strings.Join(approvedFound, ", "))},
		}
	}

	if len(warnOnlyFound) > 0 {
		return model.DimensionGrade{
			Status:  model.GradeWarn,
			Reasons: []string{fmt.Sprintf("only draft/level-1 PQC group supported: %s", strings.Join(warnOnlyFound, ", "))},
		}
	}

	if len(rejectedPurePQC) > 0 {
		return model.DimensionGrade{
			Status:  model.GradeFail,
			Reasons: []string{fmt.Sprintf("policy requires hybrid PQC KEX; non-hybrid groups rejected: %s", strings.Join(rejectedPurePQC, ", "))},
		}
	}

	return model.DimensionGrade{
		Status:  model.GradeFail,
		Reasons: []string{"no approved PQC key-exchange group supported"},
	}
}

func evaluateSSHKEX(sshRes *model.SSHResult, pol KEXPolicy) model.DimensionGrade {
	if len(sshRes.KEXAlgorithms) == 0 {
		return model.DimensionGrade{
			Status:  model.GradeUnknown,
			Reasons: []string{"no SSH KEX algorithms captured"},
		}
	}
	approvedSet := make(map[string]struct{}, len(pol.ApprovedSSHKEX))
	for _, k := range pol.ApprovedSSHKEX {
		approvedSet[k] = struct{}{}
	}
	var approved []string
	for _, k := range sshRes.KEXAlgorithms {
		if _, ok := approvedSet[k]; ok {
			approved = append(approved, k)
		}
	}
	if len(approved) > 0 {
		return model.DimensionGrade{
			Status:  model.GradePass,
			Reasons: []string{fmt.Sprintf("approved PQC SSH KEX advertised: %s", strings.Join(approved, ", "))},
		}
	}
	return model.DimensionGrade{
		Status:  model.GradeFail,
		Reasons: []string{"no approved PQC SSH KEX algorithm advertised"},
	}
}

type gradeAccumulator struct {
	status      model.GradeStatus
	reasons     []string
	reasonRanks []int
}

func newGradeAccumulator() *gradeAccumulator {
	return &gradeAccumulator{status: model.GradePass}
}

func (g *gradeAccumulator) add(status model.GradeStatus, reason string) {
	rank := statusRank(status)
	if rank > statusRank(g.status) {
		g.status = status
	}
	if reason != "" {
		for i, existing := range g.reasons {
			if existing == reason {
				if rank > g.reasonRanks[i] {
					g.reasonRanks[i] = rank
				}
				return
			}
		}
		g.reasons = append(g.reasons, reason)
		g.reasonRanks = append(g.reasonRanks, rank)
	}
}

func (g *gradeAccumulator) finish(passReason string) model.DimensionGrade {
	if g.status == model.GradePass && len(g.reasons) == 0 && passReason != "" {
		g.reasons = []string{passReason}
	} else if len(g.reasons) > 1 {
		// Emit higher-severity reasons first (fail > unknown > warn > pass),
		// preserving insertion order within the same severity, so Reasons[0]
		// always reflects the decisive defect for Risk.Summary.
		ordered := make([]string, 0, len(g.reasons))
		for _, wantRank := range []int{4, 3, 2, 1, 0} {
			for i, r := range g.reasons {
				if g.reasonRanks[i] == wantRank {
					ordered = append(ordered, r)
				}
			}
		}
		g.reasons = ordered
	}
	return model.DimensionGrade{
		Status:  g.status,
		Reasons: g.reasons,
	}
}

func resolveCutoffs(pol AuthLifetimePolicy) (warnCutoff, failCutoff time.Time) {
	warnCutoff = pol.warnExpiryCutoff
	if warnCutoff.IsZero() && pol.WarnExpiryAfter != "" {
		if t, err := parseExpiryEndOfDayUTC(pol.WarnExpiryAfter); err == nil {
			warnCutoff = t
		}
	}
	failCutoff = pol.failExpiryCutoff
	if failCutoff.IsZero() && pol.FailExpiryAfter != "" {
		if t, err := parseExpiryEndOfDayUTC(pol.FailExpiryAfter); err == nil {
			failCutoff = t
		}
	}
	return warnCutoff, failCutoff
}

func evaluateTLSAuthLifetime(tlsRes *model.TLSResult, pol AuthLifetimePolicy, now time.Time) model.DimensionGrade {
	if len(tlsRes.CertChain) == 0 {
		return model.DimensionGrade{
			Status:  model.GradeUnknown,
			Reasons: []string{"no certificate chain captured"},
		}
	}

	acc := newGradeAccumulator()
	warnCutoff, failCutoff := resolveCutoffs(pol)

	for _, c := range tlsRes.CertChain {
		isNonLeafRootCA := c.Position > 0 && c.IsCA && c.SelfSigned
		if isWeakCertSignature(c.SignatureAlgorithm, c.SignatureOID) {
			acc.add(model.GradeFail, fmt.Sprintf("cert[%d] uses weak signature algorithm %q", c.Position, c.SignatureAlgorithm))
		}
		if isNonLeafRootCA {
			continue
		}

		if !c.NotAfter.IsZero() && now.After(c.NotAfter) {
			acc.add(model.GradeFail, fmt.Sprintf("cert[%d] expired on %s", c.Position, c.NotAfter.UTC().Format("2006-01-02")))
		}
		if !c.NotBefore.IsZero() && now.Before(c.NotBefore) {
			acc.add(model.GradeFail, fmt.Sprintf("cert[%d] not yet valid until %s", c.Position, c.NotBefore.UTC().Format("2006-01-02")))
		}

		if isUnrecognizedAlg(c.SignatureAlgorithm) {
			acc.add(model.GradeWarn, fmt.Sprintf("cert[%d] has unrecognized signature OID %q", c.Position, c.SignatureAlgorithm))
		}
		if isUnrecognizedAlg(c.PublicKeyAlgorithm) {
			acc.add(model.GradeWarn, fmt.Sprintf("cert[%d] has unrecognized public key OID %q", c.Position, c.PublicKeyAlgorithm))
		}

		if !c.IsPQCPublicKey {
			checkClassicalKeyParams(acc, fmt.Sprintf("cert[%d]", c.Position), c.PublicKeyAlgorithm, c.PublicKeyBits, c.PublicKeyCurve, pol)
		}

		isPurePQC := c.IsPQCSignature && c.IsPQCPublicKey
		if !isPurePQC && !c.NotAfter.IsZero() {
			if !failCutoff.IsZero() && !c.NotAfter.UTC().Before(failCutoff) {
				acc.add(model.GradeFail, fmt.Sprintf("cert[%d] expires %s after policy fail cutoff %s", c.Position, c.NotAfter.UTC().Format("2006-01-02"), pol.FailExpiryAfter))
			} else if !warnCutoff.IsZero() && !c.NotAfter.UTC().Before(warnCutoff) {
				acc.add(model.GradeWarn, fmt.Sprintf("cert[%d] expires %s after policy warn cutoff %s", c.Position, c.NotAfter.UTC().Format("2006-01-02"), pol.WarnExpiryAfter))
			}
		}
	}

	if tlsRes.ChainTrust != nil {
		if tlsRes.ChainTrust.Expired {
			acc.add(model.GradeFail, "certificate chain has expired certificate")
		}
		if tlsRes.ChainTrust.NotYetValid {
			acc.add(model.GradeFail, "certificate chain has not-yet-valid certificate")
		}
		untrustedGrade := model.GradeWarn
		if pol.FailOnUntrustedChain {
			untrustedGrade = model.GradeFail
		}
		if !tlsRes.ChainTrust.Trusted {
			if tlsRes.ChainTrust.SelfSigned {
				acc.add(untrustedGrade, "leaf certificate is self-signed and untrusted")
			} else if tlsRes.ChainTrust.VerificationError != "" {
				acc.add(untrustedGrade, fmt.Sprintf("untrusted certificate chain: %s", tlsRes.ChainTrust.VerificationError))
			} else {
				acc.add(untrustedGrade, "untrusted certificate chain")
			}
		}
		if tlsRes.ChainTrust.HostnameMatched != nil && !*tlsRes.ChainTrust.HostnameMatched {
			acc.add(untrustedGrade, "certificate hostname does not match target SNI")
		}
	}

	return acc.finish("certificate chain meets key strength, signature, trust, and lifetime requirements")
}

func evaluateSSHAuthLifetime(sshRes *model.SSHResult, truncatedStage string, pol AuthLifetimePolicy, now time.Time) model.DimensionGrade {
	acc := newGradeAccumulator()
	warnCutoff, failCutoff := resolveCutoffs(pol)

	for _, alg := range sshRes.HostKeyAlgorithms {
		if isWeakSSHSigAlg(alg) {
			acc.add(model.GradeFail, fmt.Sprintf("advertised SHA-1/legacy SSH host key algorithm %q", alg))
		}
	}

	for i, hk := range sshRes.HostKeys {
		label := fmt.Sprintf("host_key[%d](%s)", i, hk.Algorithm)
		if !hk.IsPQC {
			checkClassicalKeyParams(acc, label, hk.KeyType, hk.Bits, hk.Curve, pol)
		}
		if hk.Certificate != nil {
			if isWeakSSHSigAlg(hk.Certificate.SignatureAlgorithm) {
				acc.add(model.GradeFail, fmt.Sprintf("%s cert uses SHA-1/legacy signature %q", label, hk.Certificate.SignatureAlgorithm))
			}
			if !hk.Certificate.ValidAfter.IsZero() && now.Before(hk.Certificate.ValidAfter) {
				acc.add(model.GradeFail, fmt.Sprintf("%s cert not yet valid until %s", label, hk.Certificate.ValidAfter.UTC().Format("2006-01-02")))
			}
			if hk.Certificate.Forever {
				if !hk.IsPQC {
					acc.add(model.GradeFail, fmt.Sprintf("%s classical SSH certificate has unbounded lifetime (forever)", label))
				}
			} else if hk.Certificate.ValidBefore != nil {
				vb := *hk.Certificate.ValidBefore
				if now.After(vb) {
					acc.add(model.GradeFail, fmt.Sprintf("%s cert expired on %s", label, vb.UTC().Format("2006-01-02")))
				} else if !hk.IsPQC {
					if !failCutoff.IsZero() && !vb.UTC().Before(failCutoff) {
						acc.add(model.GradeFail, fmt.Sprintf("%s cert expires %s after policy fail cutoff %s", label, vb.UTC().Format("2006-01-02"), pol.FailExpiryAfter))
					} else if !warnCutoff.IsZero() && !vb.UTC().Before(warnCutoff) {
						acc.add(model.GradeWarn, fmt.Sprintf("%s cert expires %s after policy warn cutoff %s", label, vb.UTC().Format("2006-01-02"), pol.WarnExpiryAfter))
					}
				}
			}
		}
	}

	if len(sshRes.HostKeys) == 0 || truncatedStage == "ssh_hostkeys" {
		if acc.status != model.GradeFail {
			reason := "no SSH host keys captured"
			if truncatedStage == "ssh_hostkeys" {
				reason = "SSH host key enumeration truncated before completion"
			}
			reasons := append([]string{reason}, acc.reasons...)
			return model.DimensionGrade{
				Status:  model.GradeUnknown,
				Reasons: reasons,
			}
		}
	}

	return acc.finish("SSH host keys meet signature, key strength, and lifetime requirements")
}

func checkClassicalKeyParams(acc *gradeAccumulator, subject, keyAlg string, bits int, curve string, pol AuthLifetimePolicy) {
	switch strings.ToUpper(keyAlg) {
	case "RSA":
		if bits > 0 && bits < pol.MinRSABits {
			acc.add(model.GradeFail, fmt.Sprintf("%s RSA key %d bits < minimum %d", subject, bits, pol.MinRSABits))
		} else if pol.WarnRSABits > 0 && bits > 0 && bits < pol.WarnRSABits {
			acc.add(model.GradeWarn, fmt.Sprintf("%s RSA key %d bits < recommended %d", subject, bits, pol.WarnRSABits))
		}
	case "ECDSA":
		b := bits
		if b == 0 {
			b = curveBits(curve)
		}
		if b > 0 && b < pol.MinECCBits {
			acc.add(model.GradeFail, fmt.Sprintf("%s ECDSA key %d bits < minimum %d", subject, b, pol.MinECCBits))
		}
	case "ED25519", "PUREED25519", "ED448":
		if !pol.AllowEdDSA {
			acc.add(model.GradeFail, fmt.Sprintf("%s EdDSA key (%s) not permitted by policy", subject, keyAlg))
		}
	case "DSA":
		acc.add(model.GradeFail, fmt.Sprintf("%s uses deprecated DSA key", subject))
	default:
		if keyAlg != "" {
			acc.add(model.GradeWarn, fmt.Sprintf("%s uses unrecognized key type %q", subject, keyAlg))
		}
	}
}

func curveBits(curve string) int {
	switch strings.ToUpper(curve) {
	case "P-224":
		return 224
	case "P-256":
		return 256
	case "P-384":
		return 384
	case "P-521":
		return 521
	default:
		return 0
	}
}

func isWeakCertSignature(alg, oid string) bool {
	upper := strings.ToUpper(alg)
	if strings.Contains(upper, "MD5") || strings.Contains(upper, "MD2") || strings.Contains(upper, "SHA1") || strings.Contains(upper, "SHA-1") {
		return true
	}
	switch oid {
	case "1.2.840.113549.1.1.2", // MD2-RSA
		"1.2.840.113549.1.1.4", // MD5-RSA
		"1.2.840.113549.1.1.5", // SHA1-RSA
		"1.3.14.3.2.29",        // SHA1-RSA alt
		"1.2.840.10040.4.3",    // DSA-SHA1
		"1.2.840.10045.4.1":    // ECDSA-SHA1
		return true
	default:
		return false
	}
}

func isWeakSSHSigAlg(alg string) bool {
	switch strings.ToLower(alg) {
	case "ssh-rsa", "ssh-rsa-cert-v01@openssh.com", "ssh-dss", "ssh-dss-cert-v01@openssh.com":
		return true
	default:
		return false
	}
}

func isUnrecognizedAlg(s string) bool {
	if s == "" {
		return false
	}
	if strings.EqualFold(s, "unknown") {
		return true
	}
	// Dotted OID string e.g. "1.2.3.4"
	hasDot := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			hasDot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return hasDot
}

func evaluateTLSClassicalHygiene(tlsRes *model.TLSResult, pol ClassicalHygienePolicy) model.DimensionGrade {
	acc := newGradeAccumulator()

	versions := tlsRes.AcceptedVersions
	if len(versions) == 0 && tlsRes.NegotiatedVersion != "" {
		versions = []string{tlsRes.NegotiatedVersion}
	}
	hasTLS13 := false
	for _, v := range versions {
		if v == "TLS 1.3" {
			hasTLS13 = true
			continue
		}
		if pol.MinTLSVersion == "TLS 1.3" {
			acc.add(model.GradeFail, fmt.Sprintf("accepted %s below required minimum TLS 1.3", v))
		} else if v == "SSL 3.0" || v == "TLS 1.0" || v == "TLS 1.1" {
			acc.add(model.GradeFail, fmt.Sprintf("accepted deprecated protocol version %s", v))
		}
	}

	allowedTLS13 := make(map[string]struct{}, len(pol.AllowedTLS13Ciphers))
	for _, name := range pol.AllowedTLS13Ciphers {
		allowedTLS13[name] = struct{}{}
	}

	hasTLS12AEAD := false
	hasTLS12CBC := false

	for _, c := range tlsRes.AcceptedCiphers {
		if isWeakTLSCipher(c) {
			acc.add(model.GradeFail, fmt.Sprintf("accepted weak cipher suite %s (%s)", c.Name, c.TLSVersion))
		}
		if c.TLSVersion == "TLS 1.3" && len(allowedTLS13) > 0 {
			if _, ok := allowedTLS13[c.Name]; !ok {
				acc.add(model.GradeFail, fmt.Sprintf("TLS 1.3 suite %s not in policy allowlist", c.Name))
			}
		}
		if pol.WarnTLSRSAKEX && (c.KeyExchange == "RSA" || strings.HasPrefix(c.Name, "TLS_RSA_")) {
			acc.add(model.GradeWarn, fmt.Sprintf("accepted static RSA key transport suite %s", c.Name))
		}
		if c.TLSVersion == "TLS 1.2" {
			if c.AEAD {
				hasTLS12AEAD = true
			} else if !isWeakTLSCipher(c) {
				hasTLS12CBC = true
			}
		}
	}

	switch pol.TLS12CBCPolicy {
	case "any":
		if hasTLS12CBC {
			acc.add(model.GradeWarn, "accepted TLS 1.2 CBC cipher suite(s)")
		}
	case "cbc_only":
		if hasTLS12CBC && !hasTLS12AEAD {
			acc.add(model.GradeWarn, "TLS 1.2 supports CBC suites only without AEAD")
		}
	}

	if !tlsRes.CipherScanComplete {
		if acc.status != model.GradeFail {
			reasons := append([]string{"TLS cipher enumeration truncated before completion"}, acc.reasons...)
			return model.DimensionGrade{
				Status:  model.GradeUnknown,
				Reasons: reasons,
			}
		}
		return acc.finish("")
	}

	if !hasTLS13 {
		switch {
		case pol.FailMissingTLS13:
			acc.add(model.GradeFail, "TLS 1.3 is not supported")
		case pol.WarnMissingTLS13:
			acc.add(model.GradeWarn, "TLS 1.3 is not supported")
		}
	}

	return acc.finish("TLS versions and cipher suites meet policy hygiene requirements")
}

func isWeakTLSCipher(c model.CipherSuiteInfo) bool {
	switch strings.ToUpper(c.Cipher) {
	case "RC4", "3DES", "NULL", "EXPORT":
		return true
	}
	switch strings.ToUpper(c.KeyExchange) {
	case "NULL", "EXPORT":
		return true
	}
	return false
}

func evaluateSSHClassicalHygiene(sshRes *model.SSHResult, pol ClassicalHygienePolicy) model.DimensionGrade {
	ciphers := unionStrings(sshRes.CiphersC2S, sshRes.CiphersS2C)
	macs := unionStrings(sshRes.MACsC2S, sshRes.MACsS2C)

	if len(sshRes.KEXAlgorithms) == 0 && len(ciphers) == 0 && len(macs) == 0 {
		return model.DimensionGrade{
			Status:  model.GradeUnknown,
			Reasons: []string{"no SSH KEX, cipher, or MAC algorithms captured"},
		}
	}

	acc := newGradeAccumulator()

	for _, kex := range sshRes.KEXAlgorithms {
		if matchAnyGlob(pol.FailSSHKEX, kex) {
			acc.add(model.GradeFail, fmt.Sprintf("weak SSH KEX algorithm %q", kex))
		}
	}

	for _, c := range ciphers {
		if matchAnyGlob(pol.FailSSHCiphers, c) {
			acc.add(model.GradeFail, fmt.Sprintf("weak SSH cipher %q", c))
			continue
		}
		if len(pol.AllowedSSHCiphers) > 0 {
			if !matchAnyGlob(pol.AllowedSSHCiphers, c) {
				acc.add(model.GradeFail, fmt.Sprintf("SSH cipher %q not in policy allowlist", c))
			}
		} else if matchAnyGlob(pol.WarnSSHCiphers, c) {
			acc.add(model.GradeWarn, fmt.Sprintf("legacy CBC SSH cipher %q", c))
		}
	}

	for _, m := range macs {
		if matchAnyGlob(pol.FailSSHMACs, m) {
			acc.add(model.GradeFail, fmt.Sprintf("weak SSH MAC %q", m))
			continue
		}
		if len(pol.AllowedSSHMACs) > 0 && !matchAnyGlob(pol.AllowedSSHMACs, m) {
			acc.add(model.GradeFail, fmt.Sprintf("SSH MAC %q not in policy allowlist", m))
		}
	}

	return acc.finish("SSH KEX, cipher, and MAC algorithms meet policy hygiene requirements")
}

func unionStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func matchAnyGlob(patterns []string, value string) bool {
	for _, pat := range patterns {
		if matched, err := path.Match(pat, value); err == nil && matched {
			return true
		}
	}
	return false
}
