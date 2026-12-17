package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func TestLoadBuiltinProfiles(t *testing.T) {
	defPol, err := Load("", "")
	if err != nil {
		t.Fatalf("Load(\"\", \"\") error = %v", err)
	}
	if defPol.Name != "nist" || defPol.Base != "nist" {
		t.Fatalf("default policy = (%q, %q), want (nist, nist)", defPol.Name, defPol.Base)
	}
	if defPol.AuthLifetime.MinRSABits != 2048 || defPol.AuthLifetime.FailExpiryAfter != "2035-12-31" {
		t.Fatalf("unexpected nist auth_lifetime: %+v", defPol.AuthLifetime)
	}
	if !defPol.ClassicalHygiene.WarnMissingTLS13 || defPol.ClassicalHygiene.TLS12CBCPolicy != "cbc_only" {
		t.Fatalf("unexpected nist classical_hygiene: %+v", defPol.ClassicalHygiene)
	}

	hva, err := Load("nist-hva", "")
	if err != nil {
		t.Fatalf("Load(\"nist-hva\", \"\") error = %v", err)
	}
	if hva.Name != "nist-hva" || hva.Base != "nist-hva" {
		t.Fatalf("nist-hva policy = (%q, %q)", hva.Name, hva.Base)
	}
	if hva.AuthLifetime.WarnExpiryAfter != "2030-12-31" || hva.AuthLifetime.FailExpiryAfter != "2031-12-31" {
		t.Fatalf("unexpected nist-hva auth_lifetime: %+v", hva.AuthLifetime)
	}
	if hva.ClassicalHygiene.MinTLSVersion != "TLS 1.2" || hva.ClassicalHygiene.WarnMissingTLS13 || !hva.ClassicalHygiene.FailMissingTLS13 {
		t.Fatalf("unexpected nist-hva classical_hygiene: %+v", hva.ClassicalHygiene)
	}
	if len(hva.KEX.ApprovedTLSGroups) != len(defPol.KEX.ApprovedTLSGroups) {
		t.Fatalf("nist-hva KEX groups should match nist: got %v want %v", hva.KEX.ApprovedTLSGroups, defPol.KEX.ApprovedTLSGroups)
	}

	cnsa, err := Load("cnsa2", "")
	if err != nil {
		t.Fatalf("Load(\"cnsa2\", \"\") error = %v", err)
	}
	if cnsa.Name != "cnsa2" || cnsa.Base != "cnsa2" {
		t.Fatalf("cnsa2 policy = (%q, %q)", cnsa.Name, cnsa.Base)
	}
	if cnsa.AuthLifetime.MinRSABits != 3072 || cnsa.AuthLifetime.MinECCBits != 384 || cnsa.AuthLifetime.AllowEdDSA {
		t.Fatalf("unexpected cnsa2 auth_lifetime: %+v", cnsa.AuthLifetime)
	}
	if cnsa.ClassicalHygiene.MinTLSVersion != "TLS 1.3" || len(cnsa.ClassicalHygiene.AllowedTLS13Ciphers) != 1 || cnsa.ClassicalHygiene.AllowedTLS13Ciphers[0] != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("unexpected cnsa2 classical_hygiene: %+v", cnsa.ClassicalHygiene)
	}

	bsi, err := Load("bsi-anssi", "")
	if err != nil {
		t.Fatalf("Load(\"bsi-anssi\", \"\") error = %v", err)
	}
	if bsi.Name != "bsi-anssi" || bsi.Base != "bsi-anssi" {
		t.Fatalf("bsi-anssi policy = (%q, %q)", bsi.Name, bsi.Base)
	}
	if !bsi.KEX.RequireHybrid || bsi.AuthLifetime.WarnRSABits != 3072 || bsi.ClassicalHygiene.WarnMissingTLS13 || bsi.ClassicalHygiene.TLS12CBCPolicy != "any" || !bsi.ClassicalHygiene.WarnTLSRSAKEX {
		t.Fatalf("unexpected bsi-anssi settings: %+v", bsi)
	}

	if _, err := Load("unknown-profile", ""); err == nil {
		t.Fatal("expected error for unknown profile name")
	}
}

func TestLoadCustomYAMLAndJSONOverrides(t *testing.T) {
	dir := t.TempDir()

	// YAML override: base takes precedence over profileName; name defaults to base when omitted; list replaces base list.
	yamlPath := filepath.Join(dir, "custom.yaml")
	yamlContent := `
base: cnsa2
kex:
  approved_tls_groups:
    - SecP384r1MLKEM1024
  warn_on_classical_preference: false
auth_lifetime:
  fail_expiry_after: "2032-06-15"
  fail_on_untrusted_chain: true
classical_hygiene:
  allowed_ssh_macs: []
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	pol, err := Load("nist", yamlPath)
	if err != nil {
		t.Fatalf("Load(yaml) error = %v", err)
	}
	if pol.Base != "cnsa2" || pol.Name != "cnsa2" {
		t.Fatalf("got (Name=%q, Base=%q), want (cnsa2, cnsa2)", pol.Name, pol.Base)
	}
	if len(pol.KEX.ApprovedTLSGroups) != 1 || pol.KEX.ApprovedTLSGroups[0] != "SecP384r1MLKEM1024" {
		t.Fatalf("ApprovedTLSGroups = %v, want [SecP384r1MLKEM1024]", pol.KEX.ApprovedTLSGroups)
	}
	if pol.KEX.WarnOnClassicalPreference {
		t.Fatal("expected WarnOnClassicalPreference overridden to false")
	}
	if pol.AuthLifetime.FailExpiryAfter != "2032-06-15" || !pol.AuthLifetime.FailOnUntrustedChain {
		t.Fatalf("AuthLifetime override failed: %+v", pol.AuthLifetime)
	}
	if len(pol.ClassicalHygiene.AllowedSSHMACs) != 0 {
		t.Fatalf("expected explicit empty AllowedSSHMACs to clear cnsa2 list, got %v", pol.ClassicalHygiene.AllowedSSHMACs)
	}

	// JSON override parsed via single yaml.NewDecoder; base defaults to profileName, custom name preserved.
	jsonPath := filepath.Join(dir, "custom.json")
	jsonContent := `{
  "name": "corp-2030",
  "auth_lifetime": {
    "min_rsa_bits": 3072,
    "allow_eddsa": false
  },
  "classical_hygiene": {
    "tls12_cbc_policy": "ignore"
  }
}`
	if err := os.WriteFile(jsonPath, []byte(jsonContent), 0o600); err != nil {
		t.Fatal(err)
	}
	jpol, err := Load("bsi-anssi", jsonPath)
	if err != nil {
		t.Fatalf("Load(json) error = %v", err)
	}
	if jpol.Base != "bsi-anssi" || jpol.Name != "corp-2030" {
		t.Fatalf("got (Name=%q, Base=%q), want (corp-2030, bsi-anssi)", jpol.Name, jpol.Base)
	}
	if jpol.AuthLifetime.MinRSABits != 3072 || jpol.AuthLifetime.AllowEdDSA {
		t.Fatalf("AuthLifetime JSON override failed: %+v", jpol.AuthLifetime)
	}
	if jpol.ClassicalHygiene.TLS12CBCPolicy != "ignore" {
		t.Fatalf("TLS12CBCPolicy = %q, want ignore", jpol.ClassicalHygiene.TLS12CBCPolicy)
	}

	// Reject unknown fields, invalid dates, invalid enums, and oversized files.
	badCases := map[string]string{
		"unknown_field.yaml":  "unknown_key: true\n",
		"bad_date.yaml":       "auth_lifetime:\n  fail_expiry_after: \"2030/12/31\"\n",
		"invalid_cal.yaml":    "auth_lifetime:\n  warn_expiry_after: \"2026-02-30\"\n",
		"bad_base.yaml":       "base: invalid\n",
		"bad_tls_ver.yaml":    "classical_hygiene:\n  min_tls_version: \"TLS 1.1\"\n",
		"bad_cbc_policy.yaml": "classical_hygiene:\n  tls12_cbc_policy: \"strict\"\n",
		"bad_glob.yaml":       "classical_hygiene:\n  fail_ssh_kex: [\"[\"]\n",
	}
	for fname, body := range badCases {
		p := filepath.Join(dir, fname)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load("nist", p); err == nil {
			t.Errorf("expected error for %s, got nil", fname)
		}
	}

	bigPath := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(bigPath, make([]byte, maxPolicyFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("nist", bigPath); err == nil {
		t.Fatal("expected error for oversized policy file")
	}
}

func boolPtr(b bool) *bool { return &b }

func TestEvaluateKEXHNDL(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nist, _ := Load("nist", "")
	cnsa2, _ := Load("cnsa2", "")
	bsi, _ := Load("bsi-anssi", "")

	// 1. Pre-observation transport error -> all unknown.
	errRes := model.EndpointResult{
		Target: model.Target{Host: "down.example.com", Port: 443, Protocol: model.ProtocolTLS},
		Error:  &model.EndpointError{Code: "timeout", Stage: "tls_handshake", Message: "i/o timeout"},
	}
	v := Evaluate(errRes, nist, now)
	if v.Overall != model.GradeUnknown || v.KEXHNDL.Status != model.GradeUnknown || v.AuthLifetime.Status != model.GradeUnknown || v.ClassicalHygiene.Status != model.GradeUnknown {
		t.Fatalf("transport error verdict = %+v, want all unknown", v)
	}

	// 2. STARTTLS unsupported -> kex fail, auth unknown, hygiene fail.
	starttlsUnsupported := model.EndpointResult{
		Target: model.Target{Host: "mx.example.com", Port: 25, Protocol: model.ProtocolSMTP},
		TLS:    &model.TLSResult{StartTLSUsed: true, StartTLSSupported: boolPtr(false)},
	}
	v = Evaluate(starttlsUnsupported, nist, now)
	if v.Overall != model.GradeFail || v.KEXHNDL.Status != model.GradeFail || v.AuthLifetime.Status != model.GradeUnknown || v.ClassicalHygiene.Status != model.GradeFail {
		t.Fatalf("STARTTLS unsupported verdict = %+v", v)
	}

	// 3. TLS incomplete PQC group scan -> kex unknown.
	incompleteTLS := model.EndpointResult{
		Target: model.Target{Host: "trunc.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS:    &model.TLSResult{PQCGroupScanComplete: false},
	}
	if got := Evaluate(incompleteTLS, nist, now).KEXHNDL.Status; got != model.GradeUnknown {
		t.Fatalf("incomplete group scan kex_hndl = %q, want unknown", got)
	}

	// 4. ML-KEM-768: pass under nist & bsi-anssi (hybrid), fail under cnsa2.
	mlkem768 := model.EndpointResult{
		Target: model.Target{Host: "kex768.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			PQCKEXPreferred:      boolPtr(true),
			SupportedGroups: []model.NamedGroupInfo{
				{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true, NISTLevel: 3},
			},
		},
	}
	if got := Evaluate(mlkem768, nist, now).KEXHNDL.Status; got != model.GradePass {
		t.Fatalf("X25519MLKEM768 under nist = %q, want pass", got)
	}
	if got := Evaluate(mlkem768, bsi, now).KEXHNDL.Status; got != model.GradePass {
		t.Fatalf("X25519MLKEM768 under bsi = %q, want pass", got)
	}
	if got := Evaluate(mlkem768, cnsa2, now).KEXHNDL.Status; got != model.GradeFail {
		t.Fatalf("X25519MLKEM768 under cnsa2 = %q, want fail", got)
	}

	// 5. Pure-PQC MLKEM1024 with PQCKEXPreferred=false:
	// - Under cnsa2: PASS (does NOT warn on classical preference because MLKEM1024 is not a Stage 1-offered hybrid group!).
	// - Under bsi-anssi: FAIL (require_hybrid = true rejects non-hybrid MLKEM1024).
	pure1024 := model.EndpointResult{
		Target: model.Target{Host: "pure1024.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			PQCKEXPreferred:      boolPtr(false),
			SupportedGroups: []model.NamedGroupInfo{
				{Name: "MLKEM1024", IsPQC: true, IsHybrid: false, NISTLevel: 5},
				{Name: "secp384r1", IsPQC: false, IsHybrid: false},
			},
		},
	}
	if got := Evaluate(pure1024, cnsa2, now).KEXHNDL.Status; got != model.GradePass {
		t.Fatalf("pure MLKEM1024 under cnsa2 = %q, want pass (no false classical-preference warning)", got)
	}
	if got := Evaluate(pure1024, bsi, now).KEXHNDL.Status; got != model.GradeFail {
		t.Fatalf("pure MLKEM1024 under bsi-anssi = %q, want fail", got)
	}

	// 6. Stage 1 hybrid supported (SecP384r1MLKEM1024) but classical preferred -> warn under cnsa2 and nist.
	classicalPreferred := model.EndpointResult{
		Target: model.Target{Host: "pref.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			PQCKEXPreferred:      boolPtr(false),
			SupportedGroups: []model.NamedGroupInfo{
				{Name: "SecP384r1MLKEM1024", IsPQC: true, IsHybrid: true, NISTLevel: 5},
			},
		},
	}
	if got := Evaluate(classicalPreferred, cnsa2, now).KEXHNDL.Status; got != model.GradeWarn {
		t.Fatalf("classical-preferred hybrid under cnsa2 = %q, want warn", got)
	}

	// 7. Draft/level-1 PQC -> warn under nist, fail under cnsa2 & bsi-anssi.
	draftOnly := model.EndpointResult{
		Target: model.Target{Host: "draft.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			SupportedGroups: []model.NamedGroupInfo{
				{Name: "X25519Kyber768Draft00", IsPQC: true, IsHybrid: true},
			},
		},
	}
	if got := Evaluate(draftOnly, nist, now).KEXHNDL.Status; got != model.GradeWarn {
		t.Fatalf("draft Kyber under nist = %q, want warn", got)
	}
	if got := Evaluate(draftOnly, bsi, now).KEXHNDL.Status; got != model.GradeFail {
		t.Fatalf("draft Kyber under bsi = %q, want fail", got)
	}

	// 8. SSH KEX: sntrup761x25519-sha512 passes nist/bsi, fails cnsa2; mlkem1024nistp384-sha384 passes cnsa2.
	sshSntrup := model.EndpointResult{
		Target: model.Target{Host: "ssh.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			KEXAlgorithms: []string{"curve25519-sha256", "sntrup761x25519-sha512"},
		},
	}
	if got := Evaluate(sshSntrup, nist, now).KEXHNDL.Status; got != model.GradePass {
		t.Fatalf("SSH sntrup under nist = %q, want pass", got)
	}
	if got := Evaluate(sshSntrup, cnsa2, now).KEXHNDL.Status; got != model.GradeFail {
		t.Fatalf("SSH sntrup under cnsa2 = %q, want fail", got)
	}
	sshCNSA := model.EndpointResult{
		Target: model.Target{Host: "ssh-cnsa.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			KEXAlgorithms: []string{"ecdh-sha2-nistp384", "mlkem1024nistp384-sha384"},
		},
	}
	if got := Evaluate(sshCNSA, cnsa2, now).KEXHNDL.Status; got != model.GradePass {
		t.Fatalf("SSH mlkem1024 under cnsa2 = %q, want pass", got)
	}
}

func TestEvaluateAuthLifetime(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nist, _ := Load("nist", "")
	cnsa2, _ := Load("cnsa2", "")
	bsi, _ := Load("bsi-anssi", "")

	// 1. Reachable TLS endpoint with zero captured certs -> unknown.
	noCerts := model.EndpointResult{
		Target: model.Target{Host: "nocert.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS:    &model.TLSResult{PQCGroupScanComplete: true, CipherScanComplete: true},
	}
	if got := Evaluate(noCerts, nist, now).AuthLifetime.Status; got != model.GradeUnknown {
		t.Fatalf("zero certs auth_lifetime = %q, want unknown", got)
	}

	// 2. UTC end-of-day cutoffs: 2035-12-31 23:59:59Z -> warn (exceeds 2030-12-31, not > 2035-12-31);
	//    2036-01-01 00:00:00Z -> fail under nist.
	leafJustBeforeCutoff := model.EndpointResult{
		Target: model.Target{Host: "eod.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			CertChain: []model.CertInfo{{
				Position:           0,
				SignatureAlgorithm: "SHA256-RSA",
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      2048,
				NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:           time.Date(2035, 12, 31, 23, 59, 59, 0, time.UTC),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	if got := Evaluate(leafJustBeforeCutoff, nist, now).AuthLifetime.Status; got != model.GradeWarn {
		t.Fatalf("2035-12-31 23:59:59Z under nist = %q, want warn (not fail)", got)
	}
	// Under bsi-anssi, RSA 2048 also warns (< 3072).
	if got := Evaluate(leafJustBeforeCutoff, bsi, now).AuthLifetime.Status; got != model.GradeWarn {
		t.Fatalf("RSA 2048 under bsi-anssi = %q, want warn", got)
	}

	leafAtCutoffNextDay := leafJustBeforeCutoff
	leafAtCutoffNextDay.TLS = &model.TLSResult{
		CertChain: []model.CertInfo{{
			Position:           0,
			SignatureAlgorithm: "SHA256-RSA",
			PublicKeyAlgorithm: "RSA",
			PublicKeyBits:      2048,
			NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:           time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		}},
		ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
	}
	if got := Evaluate(leafAtCutoffNextDay, nist, now).AuthLifetime.Status; got != model.GradeFail {
		t.Fatalf("2036-01-01 00:00:00Z under nist = %q, want fail", got)
	}

	// 3. Pure-PQC cert (IsPQCSignature && IsPQCPublicKey) exempt from classical cutoffs; hybrid cert is NOT exempt.
	purePQC := model.EndpointResult{
		Target: model.Target{Host: "mldsa.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			CertChain: []model.CertInfo{{
				Position:           0,
				SignatureAlgorithm: "ML-DSA-65",
				PublicKeyAlgorithm: "ML-DSA-65",
				IsPQCSignature:     true,
				IsPQCPublicKey:     true,
				NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:           time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	if got := Evaluate(purePQC, nist, now).AuthLifetime.Status; got != model.GradePass {
		t.Fatalf("pure-PQC cert expiring 2045 = %q, want pass", got)
	}
	hybridNotExempt := purePQC
	hybridNotExempt.TLS = &model.TLSResult{
		CertChain: []model.CertInfo{{
			Position:           0,
			SignatureAlgorithm: "ML-DSA-65",
			PublicKeyAlgorithm: "ECDSA",
			PublicKeyCurve:     "P-384",
			PublicKeyBits:      384,
			IsPQCSignature:     true,
			IsPQCPublicKey:     false,
			NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:           time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC),
		}},
		ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
	}
	if got := Evaluate(hybridNotExempt, nist, now).AuthLifetime.Status; got != model.GradeFail {
		t.Fatalf("hybrid cert (PQC sig + classical key) expiring 2045 = %q, want fail", got)
	}

	// 4. Non-leaf self-signed root CA: excluded from expiry cutoffs/Expired/key-size, checked strictly for MD5/SHA-1.
	rootExpiredSHA256 := model.EndpointResult{
		Target: model.Target{Host: "root-ok.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			CertChain: []model.CertInfo{
				{
					Position:           0,
					SignatureAlgorithm: "ECDSA-SHA256",
					PublicKeyAlgorithm: "ECDSA",
					PublicKeyBits:      256,
					NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
					NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
				},
				{
					Position:           1,
					IsCA:               true,
					SelfSigned:         true,
					SignatureAlgorithm: "SHA256-RSA",
					PublicKeyAlgorithm: "RSA",
					PublicKeyBits:      1024, // excluded for non-leaf self-signed root CA
					NotBefore:          time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
					NotAfter:           time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC), // excluded from 2035 cutoff
				},
			},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	if got := Evaluate(rootExpiredSHA256, nist, now).AuthLifetime.Status; got != model.GradePass {
		t.Fatalf("valid leaf + non-leaf self-signed root CA = %q, want pass", got)
	}
	rootSHA1 := rootExpiredSHA256
	rootSHA1.TLS = &model.TLSResult{
		CertChain: []model.CertInfo{
			rootExpiredSHA256.TLS.CertChain[0],
			{
				Position:           1,
				IsCA:               true,
				SelfSigned:         true,
				SignatureAlgorithm: "SHA1-RSA",
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      2048,
				NotBefore:          time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:           time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
			},
		},
		ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
	}
	if got := Evaluate(rootSHA1, nist, now).AuthLifetime.Status; got != model.GradeFail {
		t.Fatalf("non-leaf root CA with SHA1-RSA = %q, want fail", got)
	}

	// 5. SelfSigned && Trusted does NOT warn; SelfSigned && !Trusted warns (or fails when fail_on_untrusted_chain=true).
	selfSignedTrusted := model.EndpointResult{
		Target: model.Target{Host: "cabundle.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			CertChain: []model.CertInfo{{
				Position:           0,
				SelfSigned:         true,
				SignatureAlgorithm: "ECDSA-SHA256",
				PublicKeyAlgorithm: "ECDSA",
				PublicKeyBits:      256,
				NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, SelfSigned: true, HostnameMatched: boolPtr(true)},
		},
	}
	if got := Evaluate(selfSignedTrusted, nist, now).AuthLifetime.Status; got != model.GradePass {
		t.Fatalf("SelfSigned && Trusted = %q, want pass", got)
	}
	selfSignedUntrusted := selfSignedTrusted
	selfSignedUntrusted.TLS = &model.TLSResult{
		CertChain:  selfSignedTrusted.TLS.CertChain,
		ChainTrust: &model.ChainTrustInfo{Trusted: false, SelfSigned: true, HostnameMatched: boolPtr(true)},
	}
	if got := Evaluate(selfSignedUntrusted, nist, now).AuthLifetime.Status; got != model.GradeWarn {
		t.Fatalf("SelfSigned && !Trusted = %q, want warn", got)
	}
	strictUntrusted := nist
	strictUntrusted.AuthLifetime.FailOnUntrustedChain = true
	if got := Evaluate(selfSignedUntrusted, strictUntrusted, now).AuthLifetime.Status; got != model.GradeFail {
		t.Fatalf("SelfSigned && !Trusted with FailOnUntrustedChain = %q, want fail", got)
	}

	// 6. Ed25519 under cnsa2 fails; under nist passes.
	ed25519Cert := model.EndpointResult{
		Target: model.Target{Host: "ed.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			CertChain: []model.CertInfo{{
				Position:           0,
				SignatureAlgorithm: "Ed25519",
				PublicKeyAlgorithm: "Ed25519",
				NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	if got := Evaluate(ed25519Cert, nist, now).AuthLifetime.Status; got != model.GradePass {
		t.Fatalf("Ed25519 under nist = %q, want pass", got)
	}
	if got := Evaluate(ed25519Cert, cnsa2, now).AuthLifetime.Status; got != model.GradeFail {
		t.Fatalf("Ed25519 under cnsa2 = %q, want fail", got)
	}

	// 7. SSH HostKeyAlgorithms ssh-rsa SHA-1 precedence over empty/truncated HostKeys; Forever=true classical SSH cert fails.
	sshRSAEmptyKeys := model.EndpointResult{
		Target:         model.Target{Host: "ssh-legacy.example.com", Port: 22, Protocol: model.ProtocolSSH},
		TruncatedStage: "ssh_hostkeys",
		SSH: &model.SSHResult{
			HostKeyAlgorithms: []string{"ssh-rsa", "ssh-ed25519"},
			HostKeys:          nil,
		},
	}
	if got := Evaluate(sshRSAEmptyKeys, nist, now).AuthLifetime.Status; got != model.GradeFail {
		t.Fatalf("ssh-rsa with empty/truncated HostKeys = %q, want fail", got)
	}
	sshTruncatedNoFail := model.EndpointResult{
		Target:         model.Target{Host: "ssh-trunc.example.com", Port: 22, Protocol: model.ProtocolSSH},
		TruncatedStage: "ssh_hostkeys",
		SSH: &model.SSHResult{
			HostKeyAlgorithms: []string{"ssh-ed25519"},
			HostKeys:          []model.SSHHostKeyInfo{{Algorithm: "ssh-ed25519", KeyType: "Ed25519"}},
		},
	}
	if got := Evaluate(sshTruncatedNoFail, nist, now).AuthLifetime.Status; got != model.GradeUnknown {
		t.Fatalf("truncated ssh_hostkeys with no fail = %q, want unknown", got)
	}
	sshForeverCert := model.EndpointResult{
		Target: model.Target{Host: "ssh-forever.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			HostKeyAlgorithms: []string{"ssh-ed25519-cert-v01@openssh.com"},
			HostKeys: []model.SSHHostKeyInfo{{
				Algorithm: "ssh-ed25519-cert-v01@openssh.com",
				KeyType:   "Ed25519",
				Certificate: &model.SSHCertInfo{
					KeyID:              "host1",
					CertType:           "host",
					SignatureAlgorithm: "ssh-ed25519",
					ValidAfter:         time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
					Forever:            true,
				},
			}},
		},
	}
	if got := Evaluate(sshForeverCert, nist, now).AuthLifetime.Status; got != model.GradeFail {
		t.Fatalf("classical Forever=true SSH cert = %q, want fail", got)
	}
}

func TestEvaluateClassicalHygieneAndOverallPrecedence(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nist, _ := Load("nist", "")
	cnsa2, _ := Load("cnsa2", "")
	bsi, _ := Load("bsi-anssi", "")

	// 1. TLS 1.2 + AEAD + CBC:
	// - nist: warns (missing TLS 1.3; if TLS 1.3 present + TLS 1.2 AEAD + TLS 1.2 CBC -> pass under cbc_only)
	// - bsi-anssi: warns on any TLS 1.2 CBC or TLS_RSA_* even when TLS 1.3 is present
	// - cnsa2: fails on TLS 1.2 (< TLS 1.3) and on TLS_AES_128_GCM_SHA256
	tlsMixed := model.EndpointResult{
		Target: model.Target{Host: "tls.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			PQCKEXPreferred:      boolPtr(true),
			SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true}},
			AcceptedVersions:     []string{"TLS 1.3", "TLS 1.2"},
			AcceptedCiphers: []model.CipherSuiteInfo{
				{Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", KeyExchange: "TLS13", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
				{Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", TLSVersion: "TLS 1.2", KeyExchange: "ECDHE", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
				{Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", TLSVersion: "TLS 1.2", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
			},
			CertChain: []model.CertInfo{{
				Position: 0, SignatureAlgorithm: "SHA256-RSA", PublicKeyAlgorithm: "RSA", PublicKeyBits: 3072,
				NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	if v := Evaluate(tlsMixed, nist, now); v.ClassicalHygiene.Status != model.GradePass || v.Overall != model.GradePass {
		t.Fatalf("TLS 1.3 + 1.2 AEAD + 1.2 CBC under nist = %+v, want pass", v)
	}
	if v := Evaluate(tlsMixed, bsi, now); v.ClassicalHygiene.Status != model.GradeWarn || v.Overall != model.GradeWarn {
		t.Fatalf("TLS 1.2 CBC under bsi = %+v, want warn", v)
	}
	if v := Evaluate(tlsMixed, cnsa2, now); v.ClassicalHygiene.Status != model.GradeFail || v.Overall != model.GradeFail {
		t.Fatalf("TLS 1.2 under cnsa2 = %+v, want fail", v)
	}

	// 2. TLS 1.3 with TLS_AES_128_GCM_SHA256 fails cnsa2; TLS_RSA_* warns bsi-anssi; TLS 1.2 missing 1.3 warns nist, passes bsi-anssi (no CBC/RSA).
	tls13_128 := model.EndpointResult{
		Target: model.Target{Host: "cnsa-fail.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			AcceptedVersions:     []string{"TLS 1.3"},
			AcceptedCiphers: []model.CipherSuiteInfo{
				{Name: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS 1.3", KeyExchange: "TLS13", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
			},
		},
	}
	if got := Evaluate(tls13_128, cnsa2, now).ClassicalHygiene.Status; got != model.GradeFail {
		t.Fatalf("TLS_AES_128_GCM_SHA256 under cnsa2 = %q, want fail", got)
	}

	tls12AEADOnly := model.EndpointResult{
		Target: model.Target{Host: "tls12.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			AcceptedVersions:     []string{"TLS 1.2"},
			AcceptedCiphers: []model.CipherSuiteInfo{
				{Name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", TLSVersion: "TLS 1.2", KeyExchange: "ECDHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
			},
		},
	}
	if got := Evaluate(tls12AEADOnly, nist, now).ClassicalHygiene.Status; got != model.GradeWarn {
		t.Fatalf("TLS 1.2 missing TLS 1.3 under nist = %q, want warn", got)
	}
	if got := Evaluate(tls12AEADOnly, bsi, now).ClassicalHygiene.Status; got != model.GradePass {
		t.Fatalf("TLS 1.2 AEAD under bsi-anssi = %q, want pass", got)
	}

	tlsRSAKEX := model.EndpointResult{
		Target: model.Target{Host: "rsakex.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			AcceptedVersions:     []string{"TLS 1.3", "TLS 1.2"},
			AcceptedCiphers: []model.CipherSuiteInfo{
				{Name: "TLS_RSA_WITH_AES_128_GCM_SHA256", TLSVersion: "TLS 1.2", KeyExchange: "RSA", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
			},
		},
	}
	if got := Evaluate(tlsRSAKEX, bsi, now).ClassicalHygiene.Status; got != model.GradeWarn {
		t.Fatalf("TLS_RSA_* under bsi = %q, want warn", got)
	}

	// 3. Truncated CipherScanComplete=false: unknown unless confirmed fail already observed.
	truncNoFail := model.EndpointResult{
		Target: model.Target{Host: "trunc1.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			CipherScanComplete:   false,
			AcceptedVersions:     []string{"TLS 1.2"},
			AcceptedCiphers:      []model.CipherSuiteInfo{{Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", TLSVersion: "TLS 1.2", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128}},
		},
	}
	if got := Evaluate(truncNoFail, nist, now).ClassicalHygiene.Status; got != model.GradeUnknown {
		t.Fatalf("truncated CipherScanComplete=false without fail = %q, want unknown", got)
	}
	truncWithFail := truncNoFail
	truncWithFail.TLS = &model.TLSResult{
		PQCGroupScanComplete: true,
		CipherScanComplete:   false,
		AcceptedVersions:     []string{"TLS 1.0"},
		AcceptedCiphers:      []model.CipherSuiteInfo{{Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", TLSVersion: "TLS 1.0", KeyExchange: "RSA", Cipher: "3DES", AEAD: false, CipherBits: 112}},
	}
	if got := Evaluate(truncWithFail, nist, now).ClassicalHygiene.Status; got != model.GradeFail {
		t.Fatalf("truncated CipherScanComplete=false with confirmed fail = %q, want fail", got)
	}

	// 4. SSH hygiene: weak KEX (diffie-hellman-group1-sha1), C2S/S2C cipher/MAC union, and cnsa2 MAC allowlist.
	sshWeakKEX := model.EndpointResult{
		Target: model.Target{Host: "ssh-weak.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			KEXAlgorithms: []string{"mlkem768x25519-sha256", "diffie-hellman-group1-sha1"},
			CiphersC2S:    []string{"aes256-gcm@openssh.com"},
			CiphersS2C:    []string{"aes128-cbc"},
			MACsC2S:       []string{"hmac-sha2-256"},
			MACsS2C:       []string{"hmac-sha2-512"},
		},
	}
	if got := Evaluate(sshWeakKEX, nist, now).ClassicalHygiene.Status; got != model.GradeFail {
		t.Fatalf("SSH diffie-hellman-group1-sha1 = %q, want fail", got)
	}

	sshCNSAMACFail := model.EndpointResult{
		Target: model.Target{Host: "ssh-cnsa-mac.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			KEXAlgorithms:     []string{"mlkem1024nistp384-sha384"},
			HostKeyAlgorithms: []string{"ecdsa-sha2-nistp384"},
			HostKeys:          []model.SSHHostKeyInfo{{Algorithm: "ecdsa-sha2-nistp384", KeyType: "ECDSA", Curve: "P-384"}},
			CiphersC2S:        []string{"aes256-gcm@openssh.com"},
			CiphersS2C:        []string{"aes256-ctr"},
			MACsC2S:           []string{"hmac-sha2-512-etm@openssh.com"},
			MACsS2C:           []string{"hmac-sha2-256"}, // disallowed in cnsa2!
		},
	}
	if v := Evaluate(sshCNSAMACFail, cnsa2, now); v.ClassicalHygiene.Status != model.GradeFail || v.Overall != model.GradeFail {
		t.Fatalf("SSH S2C hmac-sha2-256 under cnsa2 = %+v, want fail", v)
	}

	// Clean CNSA2 SSH endpoint passes all 3 dimensions!
	sshCNSAPass := sshCNSAMACFail
	sshCNSAPass.SSH = &model.SSHResult{
		KEXAlgorithms:     []string{"mlkem1024nistp384-sha384"},
		HostKeyAlgorithms: []string{"ecdsa-sha2-nistp384"},
		HostKeys:          []model.SSHHostKeyInfo{{Algorithm: "ecdsa-sha2-nistp384", KeyType: "ECDSA", Curve: "P-384"}},
		CiphersC2S:        []string{"aes256-gcm@openssh.com"},
		CiphersS2C:        []string{"aes256-ctr"},
		MACsC2S:           []string{"hmac-sha2-384"},
		MACsS2C:           []string{"hmac-sha2-512-etm@openssh.com"},
	}
	if v := Evaluate(sshCNSAPass, cnsa2, now); v.Overall != model.GradePass || v.KEXHNDL.Status != model.GradePass || v.AuthLifetime.Status != model.GradePass || v.ClassicalHygiene.Status != model.GradePass {
		t.Fatalf("clean CNSA2 SSH verdict = %+v, want all pass", v)
	}

	// Overall precedence: fail > unknown > warn > pass.
	if got := worstStatus(model.GradePass, model.GradeWarn, model.GradeUnknown); got != model.GradeUnknown {
		t.Fatalf("worst(pass, warn, unknown) = %q, want unknown", got)
	}
	if got := worstStatus(model.GradeUnknown, model.GradeFail, model.GradeWarn); got != model.GradeFail {
		t.Fatalf("worst(unknown, fail, warn) = %q, want fail", got)
	}
}

func TestEvaluateAdditionalBranchesAndAllOverrides(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Exercise remaining PolicyOverride fields in one YAML override.
	ovPath := filepath.Join(dir, "full_override.yaml")
	ovYAML := `
name: full-custom
base: nist
kex:
  approved_ssh_kex: ["mlkem768x25519-sha256"]
  warn_only_tls_groups: ["MLKEM512"]
  require_hybrid: true
auth_lifetime:
  warn_rsa_bits: 4096
  min_ecc_bits: 384
  warn_expiry_after: "2029-12-31"
classical_hygiene:
  min_tls_version: "TLS 1.3"
  allowed_tls13_ciphers: ["TLS_AES_256_GCM_SHA384"]
  warn_missing_tls13: false
  warn_tls_rsa_kex: true
  fail_ssh_kex: ["*-sha1*"]
  allowed_ssh_ciphers: ["aes256-gcm@openssh.com"]
  fail_ssh_ciphers: ["none"]
  warn_ssh_ciphers: ["aes128-cbc"]
  fail_ssh_macs: ["hmac-md5*"]
`
	if err := os.WriteFile(ovPath, []byte(ovYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := Load("", ovPath)
	if err != nil {
		t.Fatalf("Load(full_override) error = %v", err)
	}
	if pol.Name != "full-custom" || !pol.KEX.RequireHybrid || pol.AuthLifetime.WarnRSABits != 4096 {
		t.Fatalf("unexpected override result: %+v", pol)
	}

	nist, _ := Load("nist", "")

	// Cert edge cases: not yet valid, expired, unrecognized OID, DSA key, ECDSA P-224 (< 256), ChainTrust hostname mismatch & VerificationError.
	past := now.Add(-24 * time.Hour)
	future := now.Add(48 * time.Hour)
	certFails := model.EndpointResult{
		Target: model.Target{Host: "badcert.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			CertChain: []model.CertInfo{
				{
					Position:           0,
					SignatureAlgorithm: "1.2.3.4.5",
					PublicKeyAlgorithm: "DSA",
					NotBefore:          future,
					NotAfter:           past,
				},
				{
					Position:           1,
					SignatureAlgorithm: "ECDSA-SHA256",
					PublicKeyAlgorithm: "ECDSA",
					PublicKeyCurve:     "P-224",
					NotBefore:          now.Add(-time.Hour),
					NotAfter:           now.Add(24 * time.Hour),
				},
			},
			ChainTrust: &model.ChainTrustInfo{
				Trusted:           false,
				Expired:           true,
				NotYetValid:       true,
				HostnameMatched:   boolPtr(false),
				VerificationError: "x509: certificate signed by unknown authority",
			},
		},
	}
	v := Evaluate(certFails, nist, now)
	if v.AuthLifetime.Status != model.GradeFail || len(v.AuthLifetime.Reasons) < 5 {
		t.Fatalf("expected multiple auth failures, got %+v", v.AuthLifetime)
	}

	// Unrecognized OID alone -> warn.
	oidWarn := model.EndpointResult{
		Target: model.Target{Host: "oid.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			CertChain: []model.CertInfo{{
				Position:           0,
				SignatureAlgorithm: "1.3.6.1.4.1.99999.1",
				PublicKeyAlgorithm: "1.3.6.1.4.1.99999.2",
				NotBefore:          now.Add(-time.Hour),
				NotAfter:           now.Add(24 * time.Hour),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	if got := Evaluate(oidWarn, nist, now).AuthLifetime.Status; got != model.GradeWarn {
		t.Fatalf("unrecognized OID cert = %q, want warn", got)
	}

	// SSH edge cases: zero host keys with no fail -> unknown; SSH cert expired / not yet valid / cutoff warn / SHA-1 cert sig;
	// SSH weak ciphers/MACs and empty SSH result.
	sshEmptyKeys := model.EndpointResult{
		Target: model.Target{Host: "ssh-empty.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			KEXAlgorithms:     []string{"mlkem768x25519-sha256"},
			HostKeyAlgorithms: []string{"ssh-ed25519"},
			CiphersC2S:        []string{"aes256-gcm@openssh.com"},
			CiphersS2C:        []string{"aes128-cbc"},
			MACsC2S:           []string{"hmac-sha2-256"},
		},
	}
	vEmpty := Evaluate(sshEmptyKeys, nist, now)
	if vEmpty.AuthLifetime.Status != model.GradeUnknown || vEmpty.ClassicalHygiene.Status != model.GradeWarn {
		t.Fatalf("sshEmptyKeys verdict = %+v", vEmpty)
	}

	vbWarn := time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)
	vbExpired := now.Add(-time.Hour)
	sshCertCases := model.EndpointResult{
		Target: model.Target{Host: "ssh-certs.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			HostKeys: []model.SSHHostKeyInfo{
				{
					Algorithm: "ssh-ed25519-cert-v01@openssh.com",
					KeyType:   "Ed25519",
					Certificate: &model.SSHCertInfo{
						SignatureAlgorithm: "ssh-rsa",
						ValidAfter:         future,
						ValidBefore:        &vbExpired,
					},
				},
				{
					Algorithm: "rsa-sha2-256-cert-v01@openssh.com",
					KeyType:   "RSA",
					Bits:      1024,
					Certificate: &model.SSHCertInfo{
						SignatureAlgorithm: "rsa-sha2-256",
						ValidAfter:         past,
						ValidBefore:        &vbWarn,
					},
				},
			},
			CiphersC2S: []string{"arcfour"},
			MACsC2S:    []string{"hmac-md5"},
		},
	}
	vSSHCert := Evaluate(sshCertCases, nist, now)
	if vSSHCert.AuthLifetime.Status != model.GradeFail || vSSHCert.ClassicalHygiene.Status != model.GradeFail {
		t.Fatalf("sshCertCases verdict = %+v, want fail", vSSHCert)
	}

	// Empty EndpointResult with no TLS/SSH and no Error -> all unknown.
	emptyRes := model.EndpointResult{Target: model.Target{Host: "empty.example.com", Port: 443, Protocol: model.ProtocolTLS}}
	vNone := Evaluate(emptyRes, nist, now)
	if vNone.Overall != model.GradeUnknown || vNone.Risk.Score != -1 || vNone.Risk.Level != model.RiskUnknown {
		t.Fatalf("empty EndpointResult verdict = %+v, want unknown risk", vNone)
	}
}

func TestAssessRisk(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nist, err := Load("nist", "")
	if err != nil {
		t.Fatalf("Load nist: %v", err)
	}
	cnsa2, err := Load("cnsa2", "")
	if err != nil {
		t.Fatalf("Load cnsa2: %v", err)
	}

	// 1. Transport error -> score -1, level unknown.
	errRes := model.EndpointResult{
		Target: model.Target{Host: "down.example.com", Port: 443, Protocol: model.ProtocolTLS},
		Error:  &model.EndpointError{Code: "dial_error", Stage: "tls_handshake", Message: "connection refused"},
	}
	vErr := Evaluate(errRes, nist, now)
	if vErr.Risk.Score != -1 || vErr.Risk.Level != model.RiskUnknown || !strings.Contains(vErr.Risk.Summary, "dial_error") {
		t.Fatalf("error risk = %+v", vErr.Risk)
	}

	// 2. STARTTLS unsupported -> score 95, level critical.
	noStartTLS := model.EndpointResult{
		Target: model.Target{Host: "mail.example.com", Port: 25, Protocol: model.ProtocolSMTP},
		TLS: &model.TLSResult{
			StartTLSUsed:      true,
			StartTLSSupported: boolPtr(false),
		},
	}
	vNoStartTLS := Evaluate(noStartTLS, nist, now)
	if vNoStartTLS.Risk.Score != 95 || vNoStartTLS.Risk.Level != model.RiskCritical || !strings.Contains(vNoStartTLS.Risk.Summary, "STARTTLS") {
		t.Fatalf("no-STARTTLS risk = %+v", vNoStartTLS.Risk)
	}

	// 3. TLS 1.3 + X25519MLKEM768 preferred + TLS 1.2 + classical leaf cert -> score 10, level low.
	hybridWithTLS12 := model.EndpointResult{
		Target: model.Target{Host: "edge.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			NegotiatedGroup:      "X25519MLKEM768",
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			PQCKEXPreferred:      boolPtr(true),
			SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true}},
			AcceptedVersions:     []string{"TLS 1.3", "TLS 1.2"},
			AcceptedCiphers: []model.CipherSuiteInfo{
				{Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", KeyExchange: "TLS13", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
				{Name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", TLSVersion: "TLS 1.2", KeyExchange: "ECDHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
			},
			CertChain: []model.CertInfo{
				{
					Position:           0,
					SignatureAlgorithm: "ECDSA-SHA256",
					PublicKeyAlgorithm: "ECDSA",
					PublicKeyBits:      256,
					NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
					NotAfter:           time.Date(2027, 2, 21, 0, 0, 0, 0, time.UTC),
				},
				{
					Position:   1,
					IsCA:       true,
					SelfSigned: true,
					NotBefore:  time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
					NotAfter:   time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC),
				},
			},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	vHybrid := Evaluate(hybridWithTLS12, nist, now)
	if vHybrid.Risk.Score != 10 || vHybrid.Risk.Level != model.RiskLow {
		t.Fatalf("hybridWithTLS12 risk = %+v, want score=10 level=low", vHybrid.Risk)
	}
	for _, want := range []string{"X25519MLKEM768", "2027-02-21", "TLS 1.2"} {
		if !strings.Contains(vHybrid.Risk.Summary, want) {
			t.Fatalf("hybridWithTLS12 summary %q missing %q", vHybrid.Risk.Summary, want)
		}
	}

	// 4. TLS 1.3-only + hybrid PQC + pure PQC leaf -> score 0, level low.
	purePQCTLS := model.EndpointResult{
		Target: model.Target{Host: "pqc.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			PQCKEXPreferred:      boolPtr(true),
			SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true}},
			AcceptedVersions:     []string{"TLS 1.3"},
			AcceptedCiphers: []model.CipherSuiteInfo{
				{Name: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLS 1.3", KeyExchange: "TLS13", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
			},
			CertChain: []model.CertInfo{{
				Position:           0,
				SignatureAlgorithm: "ML-DSA-65",
				PublicKeyAlgorithm: "ML-DSA-65",
				IsPQCSignature:     true,
				IsPQCPublicKey:     true,
				NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	vPure := Evaluate(purePQCTLS, nist, now)
	if vPure.Risk.Score != 0 || vPure.Risk.Level != model.RiskLow || !strings.Contains(vPure.Risk.Summary, "No policy violations detected.") {
		t.Fatalf("purePQCTLS risk = %+v, want score=0 level=low", vPure.Risk)
	}

	// 5. Classical TLS 1.2 only (no PQC KEX, valid cert, TLS 1.3 absent warn) -> score 65 (high).
	classicalTLS12 := model.EndpointResult{
		Target: model.Target{Host: "legacy.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519"}},
			AcceptedVersions:     []string{"TLS 1.2"},
			AcceptedCiphers: []model.CipherSuiteInfo{
				{Name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", TLSVersion: "TLS 1.2", KeyExchange: "ECDHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
			},
			CertChain: []model.CertInfo{{
				Position:           0,
				SignatureAlgorithm: "SHA256-RSA",
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      2048,
				NotBefore:          time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:           time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			}},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	vClassical := Evaluate(classicalTLS12, nist, now)
	if vClassical.Risk.Score != 65 || vClassical.Risk.Level != model.RiskHigh || !strings.Contains(vClassical.Risk.Summary, "X25519MLKEM768") {
		t.Fatalf("classicalTLS12 risk = %+v, want score=65 level=high", vClassical.Risk)
	}

	// Under CNSA 2.0, same endpoint has KEX fail (50) + auth fail (RSA 2048 < 3072 -> 25) + hygiene fail (TLS 1.2 -> 25) = 100 (critical).
	vCNSACrit := Evaluate(classicalTLS12, cnsa2, now)
	if vCNSACrit.Risk.Score != 100 || vCNSACrit.Risk.Level != model.RiskCritical || !strings.Contains(vCNSACrit.Risk.Summary, "SecP384r1MLKEM1024") {
		t.Fatalf("classicalTLS12 under cnsa2 risk = %+v, want score=100 level=critical", vCNSACrit.Risk)
	}

	// 6. KEX warn (hybrid supported but not preferred) + truncated floor -> medium.
	kexWarn := hybridWithTLS12
	kexWarn.TLS = &model.TLSResult{
		PQCGroupScanComplete: true,
		CipherScanComplete:   true,
		PQCKEXPreferred:      boolPtr(false),
		NegotiatedGroup:      "X25519",
		SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true}},
		AcceptedVersions:     []string{"TLS 1.3"},
		AcceptedCiphers:      hybridWithTLS12.TLS.AcceptedCiphers[:1],
		CertChain:            hybridWithTLS12.TLS.CertChain[:1],
		ChainTrust:           hybridWithTLS12.TLS.ChainTrust,
	}
	vWarn := Evaluate(kexWarn, nist, now)
	if vWarn.Risk.Score != 30 || vWarn.Risk.Level != model.RiskMedium || !strings.Contains(vWarn.Risk.Summary, "Partial PQC") {
		t.Fatalf("kexWarn risk = %+v, want score=30 level=medium", vWarn.Risk)
	}

	truncTLS := purePQCTLS
	truncTLS.ProbesTruncated = true
	truncTLS.TruncatedStage = "tls_ciphers"
	truncTLS.TruncatedReason = "budget_exceeded"
	vTrunc := Evaluate(truncTLS, nist, now)
	if vTrunc.Risk.Score < 35 || vTrunc.Risk.Level != model.RiskMedium || !strings.Contains(vTrunc.Risk.Summary, "truncated") {
		t.Fatalf("truncated risk = %+v, want score>=35 level=medium", vTrunc.Risk)
	}

	// 7. SSH pass (hybrid PQC + classical Ed25519) -> score 5 (low); SSH classical KEX fail -> score 55 (high).
	sshPass := model.EndpointResult{
		Target: model.Target{Host: "ssh.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH: &model.SSHResult{
			KEXAlgorithms:     []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			HostKeyAlgorithms: []string{"ssh-ed25519"},
			HostKeys:          []model.SSHHostKeyInfo{{Algorithm: "ssh-ed25519", KeyType: "Ed25519"}},
			CiphersC2S:        []string{"aes256-gcm@openssh.com"},
			CiphersS2C:        []string{"aes256-gcm@openssh.com"},
			MACsC2S:           []string{"hmac-sha2-256-etm@openssh.com"},
			MACsS2C:           []string{"hmac-sha2-256-etm@openssh.com"},
		},
	}
	vSSHPass := Evaluate(sshPass, nist, now)
	if vSSHPass.Risk.Score != 5 || vSSHPass.Risk.Level != model.RiskLow || !strings.Contains(vSSHPass.Risk.Summary, "mlkem768x25519-sha256") {
		t.Fatalf("sshPass risk = %+v, want score=5 level=low", vSSHPass.Risk)
	}

	sshFail := sshPass
	sshFail.SSH = &model.SSHResult{
		KEXAlgorithms:     []string{"curve25519-sha256"},
		HostKeyAlgorithms: []string{"ssh-ed25519"},
		HostKeys:          []model.SSHHostKeyInfo{{Algorithm: "ssh-ed25519", KeyType: "Ed25519"}},
		CiphersC2S:        []string{"aes256-gcm@openssh.com"},
		CiphersS2C:        []string{"aes256-gcm@openssh.com"},
		MACsC2S:           []string{"hmac-sha2-256-etm@openssh.com"},
		MACsS2C:           []string{"hmac-sha2-256-etm@openssh.com"},
	}
	vSSHFail := Evaluate(sshFail, nist, now)
	if vSSHFail.Risk.Score != 55 || vSSHFail.Risk.Level != model.RiskHigh || !strings.Contains(vSSHFail.Risk.Summary, "mlkem768x25519-sha256") {
		t.Fatalf("sshFail risk = %+v, want score=55 level=high", vSSHFail.Risk)
	}
	vSSHFailCNSA := Evaluate(sshFail, cnsa2, now)
	if !strings.Contains(vSSHFailCNSA.Risk.Summary, "mlkem1024nistp384-sha384") {
		t.Fatalf("sshFail under cnsa2 summary = %q, want mlkem1024nistp384-sha384", vSSHFailCNSA.Risk.Summary)
	}
}

func TestEvaluateIKEAndRisk(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nist, _ := Load("nist", "")
	cnsa2, _ := Load("cnsa2", "")
	bsi, _ := Load("bsi-anssi", "")

	// 1. Modern IKEv2 + ML-KEM-768 + AES-256-GCM-16 + ECP_384 -> passes nist/bsi, fails cnsa2 (requires ML-KEM-1024).
	ikePass := model.EndpointResult{
		Target: model.Target{Host: "vpn.example.com", Port: 500, Protocol: model.ProtocolIKE},
		IKE: &model.IKEResult{
			IKEv2Supported:           true,
			IntermediateExchange:     true,
			AcceptedVersions:         []string{"IKEv2"},
			SupportedPQCKeyExchanges: []model.IKETransformInfo{{ID: 36, Name: "ML-KEM-768", IsPQC: true, NISTLevel: 3}},
			SupportedKeyExchanges:    []model.IKETransformInfo{{ID: 20, Name: "ECP_384", KeyBits: 384}},
			SupportedEncryptions:     []model.IKETransformInfo{{ID: 20, Name: "AES-256-GCM-16", KeyBits: 256, AEAD: true}},
			SupportedPRFs:            []model.IKETransformInfo{{ID: 6, Name: "PRF_HMAC_SHA2_384"}},
			PQCScanComplete:          true,
			ClassicalScanComplete:    true,
		},
	}
	vNIST := Evaluate(ikePass, nist, now)
	if vNIST.Overall != model.GradePass || vNIST.Risk.Level != model.RiskLow || vNIST.Risk.Score != 5 || !strings.Contains(vNIST.Risk.Summary, "ML-KEM-768") {
		t.Fatalf("ikePass under nist = %+v", vNIST)
	}
	vBSI := Evaluate(ikePass, bsi, now)
	if vBSI.Overall != model.GradePass {
		t.Fatalf("ikePass under bsi = %+v, want pass", vBSI)
	}
	vCNSA := Evaluate(ikePass, cnsa2, now)
	if vCNSA.KEXHNDL.Status != model.GradeFail || vCNSA.Risk.Level != model.RiskHigh || !strings.Contains(vCNSA.Risk.Summary, "ML-KEM-1024") {
		t.Fatalf("ikePass under cnsa2 = %+v, want fail/high", vCNSA)
	}

	// 2. ML-KEM-512 only -> warn under nist, fail under bsi/cnsa2.
	ikeMLKEM512 := ikePass
	ikeMLKEM512.IKE = &model.IKEResult{
		IKEv2Supported:           true,
		SupportedPQCKeyExchanges: []model.IKETransformInfo{{ID: 35, Name: "ML-KEM-512", IsPQC: true, NISTLevel: 1}},
		SupportedEncryptions:     []model.IKETransformInfo{{ID: 20, Name: "AES-256-GCM-16", KeyBits: 256, AEAD: true}},
		PQCScanComplete:          true,
		ClassicalScanComplete:    true,
	}
	if v := Evaluate(ikeMLKEM512, nist, now); v.KEXHNDL.Status != model.GradeWarn || v.Risk.Level != model.RiskMedium {
		t.Fatalf("ML-KEM-512 under nist = %+v, want warn/medium", v)
	}

	// 3. No ML-KEM but RFC 8784 USE_PPK advertised -> warn under nist, fail under cnsa2.
	ikePPK := model.EndpointResult{
		Target: model.Target{Host: "ppk.example.com", Port: 500, Protocol: model.ProtocolIKE},
		IKE: &model.IKEResult{
			IKEv2Supported:        true,
			UsePPK:                true,
			SupportedEncryptions:  []model.IKETransformInfo{{ID: 20, Name: "AES-256-GCM-16", KeyBits: 256, AEAD: true}},
			PQCScanComplete:       true,
			ClassicalScanComplete: true,
		},
	}
	if v := Evaluate(ikePPK, nist, now); v.KEXHNDL.Status != model.GradeWarn || v.Risk.Level != model.RiskMedium {
		t.Fatalf("USE_PPK under nist = %+v, want warn/medium", v)
	}
	if v := Evaluate(ikePPK, cnsa2, now); v.KEXHNDL.Status != model.GradeFail {
		t.Fatalf("USE_PPK under cnsa2 = %+v, want fail", v)
	}

	// 4. IKEv1-only gateway -> fail KEX + fail hygiene -> critical (80/100).
	ikeV1Only := model.EndpointResult{
		Target: model.Target{Host: "legacy-vpn.example.com", Port: 500, Protocol: model.ProtocolIKE},
		IKE: &model.IKEResult{
			IKEv2Supported:        false,
			IKEv1Supported:        true,
			AcceptedVersions:      []string{"IKEv1"},
			PQCScanComplete:       true,
			ClassicalScanComplete: true,
		},
	}
	vV1 := Evaluate(ikeV1Only, nist, now)
	if vV1.KEXHNDL.Status != model.GradeFail || vV1.ClassicalHygiene.Status != model.GradeFail || vV1.Risk.Level != model.RiskCritical {
		t.Fatalf("IKEv1-only under nist = %+v, want critical", vV1)
	}

	// 5. Dual IKEv2 + IKEv1 + weak 3DES / MODP_1024 / SHA1 -> hygiene fail.
	ikeWeak := model.EndpointResult{
		Target: model.Target{Host: "weak-vpn.example.com", Port: 4500, Protocol: model.ProtocolIKENATT},
		IKE: &model.IKEResult{
			NATTraversal:          true,
			IKEv2Supported:        true,
			IKEv1Supported:        true,
			SupportedEncryptions:  []model.IKETransformInfo{{ID: 3, Name: "3DES", KeyBits: 168}},
			SupportedKeyExchanges: []model.IKETransformInfo{{ID: 2, Name: "MODP_1024", KeyBits: 1024}},
			SupportedPRFs:         []model.IKETransformInfo{{ID: 2, Name: "PRF_HMAC_SHA1"}},
			SupportedIntegrities:  []model.IKETransformInfo{{ID: 2, Name: "AUTH_HMAC_SHA1_96"}},
			PQCScanComplete:       true,
			ClassicalScanComplete: true,
		},
	}
	vWeak := Evaluate(ikeWeak, nist, now)
	if vWeak.ClassicalHygiene.Status != model.GradeFail || vWeak.KEXHNDL.Status != model.GradeFail || vWeak.Risk.Level != model.RiskCritical {
		t.Fatalf("ikeWeak under nist = %+v, want fail/critical", vWeak)
	}

	// 6. Dual IKEv2 (with ML-KEM-1024) + IKEv1 + CBC-only -> warn under nist, fail under cnsa2.
	ikeDualCBC := model.EndpointResult{
		Target: model.Target{Host: "cbc-vpn.example.com", Port: 500, Protocol: model.ProtocolIKE},
		IKE: &model.IKEResult{
			IKEv2Supported:           true,
			IKEv1Supported:           true,
			SupportedPQCKeyExchanges: []model.IKETransformInfo{{ID: 37, Name: "ML-KEM-1024", IsPQC: true, NISTLevel: 5}},
			SupportedEncryptions:     []model.IKETransformInfo{{ID: 12, Name: "AES-256-CBC", KeyBits: 256}},
			PQCScanComplete:          true,
			ClassicalScanComplete:    true,
		},
	}
	if v := Evaluate(ikeDualCBC, nist, now); v.ClassicalHygiene.Status != model.GradeWarn {
		t.Fatalf("ikeDualCBC under nist hygiene = %+v, want warn", v.ClassicalHygiene)
	}
	if v := Evaluate(ikeDualCBC, cnsa2, now); v.ClassicalHygiene.Status != model.GradeFail {
		t.Fatalf("ikeDualCBC under cnsa2 hygiene = %+v, want fail", v.ClassicalHygiene)
	}

	// 7. Incomplete PQC/classical scans -> unknown.
	ikeIncomplete := model.EndpointResult{
		Target: model.Target{Host: "inc-vpn.example.com", Port: 500, Protocol: model.ProtocolIKE},
		IKE: &model.IKEResult{
			IKEv2Supported: true,
		},
	}
	if v := Evaluate(ikeIncomplete, nist, now); v.KEXHNDL.Status != model.GradeUnknown || v.ClassicalHygiene.Status != model.GradeUnknown {
		t.Fatalf("ikeIncomplete = %+v, want unknown", v)
	}

	// 8. Custom YAML policy override for IKE fields.
	dir := t.TempDir()
	pFile := filepath.Join(dir, "ike-policy.yaml")
	yamlBody := `
name: corp-ike
base: nist
kex:
  approved_ike_pqc: ["ML-KEM-1024"]
  allow_ike_ppk_warn: false
classical_hygiene:
  fail_ikev1: true
  allowed_ike_encryptions: ["AES-256-GCM-16"]
`
	if err := os.WriteFile(pFile, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	customPol, err := Load("nist", pFile)
	if err != nil {
		t.Fatalf("Load custom IKE policy: %v", err)
	}
	if v := Evaluate(ikePass, customPol, now); v.KEXHNDL.Status != model.GradeFail {
		t.Fatalf("ML-KEM-768 under custom ML-KEM-1024-only policy = %+v, want fail", v.KEXHNDL)
	}
}

func TestFailMissingTLS13ClearsWarnInCompile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "both-tls13.yaml")
	body := `
base: nist
classical_hygiene:
  warn_missing_tls13: true
  fail_missing_tls13: true
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := Load("nist", path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !pol.ClassicalHygiene.FailMissingTLS13 || pol.ClassicalHygiene.WarnMissingTLS13 {
		t.Fatalf("expected fail_missing_tls13 to clear warn, got fail=%v warn=%v",
			pol.ClassicalHygiene.FailMissingTLS13, pol.ClassicalHygiene.WarnMissingTLS13)
	}
}

func TestNISTHVAAcceleratedCutoffs(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nist, err := Load("nist", "")
	if err != nil {
		t.Fatalf("Load nist: %v", err)
	}
	hva, err := Load("nist-hva", "")
	if err != nil {
		t.Fatalf("Load nist-hva: %v", err)
	}

	// TLS 1.2-only + classical leaf lasting into 2034: soft under nist, hard under nist-hva.
	ep := model.EndpointResult{
		Target: model.Target{Host: "hva.example.com", Port: 443, Protocol: model.ProtocolTLS},
		TLS: &model.TLSResult{
			NegotiatedVersion:    "TLS 1.2",
			AcceptedVersions:     []string{"TLS 1.2"},
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			SupportedGroups: []model.NamedGroupInfo{
				{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true, NISTLevel: 3},
			},
			PQCKEXPreferred: boolPtr(true),
			CertChain: []model.CertInfo{
				{
					Position:           0,
					SignatureAlgorithm: "SHA256-RSA",
					PublicKeyAlgorithm: "RSA",
					PublicKeyBits:      2048,
					NotAfter:           time.Date(2034, 6, 1, 0, 0, 0, 0, time.UTC),
				},
			},
			ChainTrust: &model.ChainTrustInfo{Trusted: true},
		},
	}

	nistGrade := Evaluate(ep, nist, now)
	if nistGrade.ClassicalHygiene.Status != model.GradeWarn {
		t.Fatalf("nist hygiene = %q, want warn (missing TLS 1.3)", nistGrade.ClassicalHygiene.Status)
	}
	if nistGrade.AuthLifetime.Status != model.GradeWarn {
		t.Fatalf("nist auth = %q, want warn (expires after 2030, before 2035)", nistGrade.AuthLifetime.Status)
	}

	hvaGrade := Evaluate(ep, hva, now)
	if hvaGrade.ClassicalHygiene.Status != model.GradeFail {
		t.Fatalf("nist-hva hygiene = %q (%v), want fail (TLS 1.3 required)", hvaGrade.ClassicalHygiene.Status, hvaGrade.ClassicalHygiene.Reasons)
	}
	if hvaGrade.AuthLifetime.Status != model.GradeFail {
		t.Fatalf("nist-hva auth = %q (%v), want fail (expires after 2031)", hvaGrade.AuthLifetime.Status, hvaGrade.AuthLifetime.Reasons)
	}
	if hvaGrade.KEXHNDL.Status != model.GradePass {
		t.Fatalf("nist-hva kex = %q, want pass (approved hybrid present)", hvaGrade.KEXHNDL.Status)
	}

	// TLS 1.2+1.3 still OK under nist-hva: OMB requires support for 1.3, not removal of 1.2.
	with13 := ep
	with13TLS := *ep.TLS
	with13TLS.AcceptedVersions = []string{"TLS 1.3", "TLS 1.2"}
	with13TLS.NegotiatedVersion = "TLS 1.3"
	with13.TLS = &with13TLS
	if got := Evaluate(with13, hva, now).ClassicalHygiene.Status; got != model.GradePass {
		t.Fatalf("nist-hva hygiene with TLS 1.2+1.3 = %q, want pass", got)
	}
}

func TestEvaluatePrioritizesFailReasonOverWarnInRiskSummary(t *testing.T) {
	pol, err := Load("nist", "")
	if err != nil {
		t.Fatalf("Load(nist): %v", err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	ep := model.EndpointResult{
		Target: model.Target{Host: "example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "example.com"},
		TLS: &model.TLSResult{
			NegotiatedVersion:    "TLS 1.3",
			NegotiatedGroup:      "X25519MLKEM768",
			PQCKEXPreferred:      boolPtr(true),
			AcceptedVersions:     []string{"TLS 1.3", "TLS 1.2"},
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true}},
			CertChain: []model.CertInfo{
				{Position: 0, PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256-RSA", NotAfter: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)},
				{Position: 1, IsCA: true, SelfSigned: false, PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256-RSA", NotAfter: time.Date(2035, 9, 23, 0, 0, 0, 0, time.UTC)},
				{Position: 2, IsCA: true, SelfSigned: false, PublicKeyAlgorithm: "RSA", PublicKeyBits: 4096, SignatureAlgorithm: "SHA256-RSA", NotAfter: time.Date(2038, 1, 18, 0, 0, 0, 0, time.UTC)},
			},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	got := Evaluate(ep, pol, now)
	if got.AuthLifetime.Status != model.GradeFail {
		t.Fatalf("AuthLifetime.Status = %q, want fail", got.AuthLifetime.Status)
	}
	if len(got.AuthLifetime.Reasons) < 2 || !strings.Contains(got.AuthLifetime.Reasons[0], "fail cutoff") {
		t.Fatalf("AuthLifetime.Reasons[0] = %v, want fail cutoff reason first", got.AuthLifetime.Reasons)
	}
	if !strings.Contains(got.Risk.Summary, "cert[2] expires 2038-01-18 after policy fail cutoff 2035-12-31") {
		t.Errorf("Risk.Summary = %q, want fail cutoff defect cited", got.Risk.Summary)
	}
}
