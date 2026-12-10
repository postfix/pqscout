package certinspect

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mustSelfSignedCert(t *testing.T, pub, priv any, tmpl *x509.Certificate) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

func TestInspectDERClassicalAndMalformed(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("rsa_2048_self_signed_leaf", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey: %v", err)
		}
		serial := big.NewInt(0x1a2b3c4d)
		notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		notAfter := time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC) // 8.5 days -> floor 8 days
		der := mustSelfSignedCert(t, &key.PublicKey, key, &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: "rsa.example.test"},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			DNSNames:     []string{"rsa.example.test", "www.rsa.example.test"},
			IPAddresses:  []net.IP{net.ParseIP("192.0.2.10")},
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		})

		info, err := InspectDER(der, 0, now)
		if err != nil {
			t.Fatalf("InspectDER failed: %v", err)
		}
		if info.Position != 0 {
			t.Fatalf("Position = %d, want 0", info.Position)
		}
		if info.Serial != "1a2b3c4d" {
			t.Fatalf("Serial = %q, want %q", info.Serial, "1a2b3c4d")
		}
		if info.Subject != "CN=rsa.example.test" || info.Issuer != "CN=rsa.example.test" {
			t.Fatalf("Subject/Issuer = %q / %q", info.Subject, info.Issuer)
		}
		if info.IsCA || !info.SelfSigned {
			t.Fatalf("IsCA=%v SelfSigned=%v, want false/true", info.IsCA, info.SelfSigned)
		}
		if info.SignatureAlgorithm != "SHA256-RSA" || info.SignatureOID != "1.2.840.113549.1.1.11" {
			t.Fatalf("Signature = %q (%q)", info.SignatureAlgorithm, info.SignatureOID)
		}
		if info.PublicKeyAlgorithm != "RSA" || info.PublicKeyBits != 2048 || info.PublicKeyOID != "1.2.840.113549.1.1.1" {
			t.Fatalf("PublicKey = %q bits=%d oid=%q", info.PublicKeyAlgorithm, info.PublicKeyBits, info.PublicKeyOID)
		}
		if info.IsPQCSignature || info.IsPQCPublicKey {
			t.Fatalf("expected non-PQC flags for RSA")
		}
		if info.RemainingDays != 8 {
			t.Fatalf("RemainingDays = %d, want 8 (floor of 8.5 days)", info.RemainingDays)
		}
		if len(info.SANDNS) != 2 || len(info.SANIPs) != 1 || info.SANIPs[0] != "192.0.2.10" {
			t.Fatalf("SANs = %v / %v", info.SANDNS, info.SANIPs)
		}
		wantFP := sha256.Sum256(der)
		if info.SHA256Fingerprint != hex.EncodeToString(wantFP[:]) {
			t.Fatalf("SHA256Fingerprint = %q, want %q", info.SHA256Fingerprint, hex.EncodeToString(wantFP[:]))
		}
		if info.ParseMode != "x509" {
			t.Fatalf("ParseMode = %q, want x509", info.ParseMode)
		}
	})

	t.Run("ecdsa_p384_and_expired_floor_negative", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		// Expired 1 hour ago -> floor(-1h / 24h) == -1
		der := mustSelfSignedCert(t, &key.PublicKey, key, &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "ec.example.test"},
			NotBefore:    now.Add(-48 * time.Hour),
			NotAfter:     now.Add(-1 * time.Hour),
		})
		info, err := InspectDER(der, 1, now)
		if err != nil {
			t.Fatalf("InspectDER failed: %v", err)
		}
		if info.Position != 1 {
			t.Fatalf("Position = %d, want 1", info.Position)
		}
		if info.PublicKeyAlgorithm != "ECDSA" || info.PublicKeyBits != 384 || info.PublicKeyCurve != "P-384" {
			t.Fatalf("ECDSA info = %+v", info)
		}
		if info.SignatureAlgorithm != "ECDSA-SHA384" {
			t.Fatalf("SignatureAlgorithm = %q, want ECDSA-SHA384", info.SignatureAlgorithm)
		}
		if info.RemainingDays != -1 {
			t.Fatalf("RemainingDays = %d, want -1", info.RemainingDays)
		}
	})

	t.Run("ed25519_normalized_from_PureEd25519", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		der := mustSelfSignedCert(t, pub, priv, &x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "ed25519.example.test"},
			NotBefore:    now.Add(-24 * time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
		})
		info, err := InspectDER(der, 0, now)
		if err != nil {
			t.Fatalf("InspectDER failed: %v", err)
		}
		if info.SignatureAlgorithm != "Ed25519" {
			t.Fatalf("SignatureAlgorithm = %q, want normalized Ed25519", info.SignatureAlgorithm)
		}
		if info.PublicKeyAlgorithm != "Ed25519" || info.PublicKeyCurve != "Ed25519" || info.PublicKeyBits != 256 {
			t.Fatalf("Ed25519 PublicKey = %q curve=%q bits=%d", info.PublicKeyAlgorithm, info.PublicKeyCurve, info.PublicKeyBits)
		}
		if info.ParseMode != "x509" {
			t.Fatalf("ParseMode = %q, want x509", info.ParseMode)
		}
	})

	t.Run("malformed_der_rejected", func(t *testing.T) {
		if _, err := InspectDER([]byte{0x30, 0x05, 0x01, 0x02}, 0, now); err == nil {
			t.Fatalf("expected error for malformed DER")
		}
	})
}

func buildSyntheticX509DER(t *testing.T, cn string, sigOID, pubOID asn1.ObjectIdentifier, pubBytes []byte, notBefore, notAfter time.Time, signer *rsa.PrivateKey) []byte {
	t.Helper()
	type algID struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	type validity struct {
		NotBefore time.Time
		NotAfter  time.Time
	}
	type spki struct {
		Algorithm        algID
		SubjectPublicKey asn1.BitString
	}
	type tbsCert struct {
		Version      int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber *big.Int
		Signature    algID
		Issuer       pkix.RDNSequence
		Validity     validity
		Subject      pkix.RDNSequence
		SPKI         spki
	}
	type fullCert struct {
		TBS        asn1.RawValue
		SigAlg     algID
		SigValue   asn1.BitString
	}

	name := pkix.Name{CommonName: cn}.ToRDNSequence()
	var spkiVal spki
	if signer != nil {
		spkiDER, err := x509.MarshalPKIXPublicKey(&signer.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		if _, err := asn1.Unmarshal(spkiDER, &spkiVal); err != nil {
			t.Fatalf("unmarshal spki: %v", err)
		}
	} else {
		spkiVal = spki{
			Algorithm: algID{Algorithm: pubOID},
			SubjectPublicKey: asn1.BitString{
				Bytes:     pubBytes,
				BitLength: len(pubBytes) * 8,
			},
		}
	}

	sigAlg := algID{Algorithm: sigOID}
	if signer != nil {
		sigAlg.Parameters = asn1.NullRawValue
	}
	tbs := tbsCert{
		Version:      2,
		SerialNumber: big.NewInt(99),
		Signature:    sigAlg,
		Issuer:       name,
		Validity:     validity{NotBefore: notBefore, NotAfter: notAfter},
		Subject:      name,
		SPKI:         spkiVal,
	}
	tbsBytes, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatalf("marshal tbs: %v", err)
	}

	sigBytes := []byte{0x01, 0x02, 0x03, 0x04}
	if signer != nil {
		sum := md5.Sum(tbsBytes)
		sigBytes, err = rsa.SignPKCS1v15(rand.Reader, signer, crypto.MD5, sum[:])
		if err != nil {
			t.Fatalf("SignPKCS1v15 MD5: %v", err)
		}
	}

	der, err := asn1.Marshal(fullCert{
		TBS:      asn1.RawValue{FullBytes: tbsBytes},
		SigAlg:   sigAlg,
		SigValue: asn1.BitString{Bytes: sigBytes, BitLength: len(sigBytes) * 8},
	})
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return der
}

func TestInspectDEROIDLookupAndMLDSA65Fixture(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	t.Run("static_mldsa65_fixture", func(t *testing.T) {
		der, err := os.ReadFile(filepath.Join("testdata", "mldsa65_cert.der"))
		if err != nil {
			t.Fatalf("ReadFile mldsa65_cert.der: %v", err)
		}
		info, err := InspectDER(der, 0, now)
		if err != nil {
			t.Fatalf("InspectDER(mldsa65_cert.der): %v", err)
		}
		if info.Subject != "CN=mldsa65.example.test" {
			t.Fatalf("Subject = %q, want CN=mldsa65.example.test", info.Subject)
		}
		wantStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		wantEnd := time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
		if !info.NotBefore.Equal(wantStart) || !info.NotAfter.Equal(wantEnd) {
			t.Fatalf("validity = [%v, %v], want [%v, %v]", info.NotBefore, info.NotAfter, wantStart, wantEnd)
		}
		if info.SignatureAlgorithm != "ML-DSA-65" || info.SignatureOID != "2.16.840.1.101.3.4.3.18" {
			t.Fatalf("Signature = %q (%q)", info.SignatureAlgorithm, info.SignatureOID)
		}
		if info.PublicKeyAlgorithm != "ML-DSA-65" || info.PublicKeyOID != "2.16.840.1.101.3.4.3.18" {
			t.Fatalf("PublicKey = %q (%q)", info.PublicKeyAlgorithm, info.PublicKeyOID)
		}
		if !info.IsPQCSignature || !info.IsPQCPublicKey {
			t.Fatalf("IsPQCSignature=%v IsPQCPublicKey=%v, want true/true", info.IsPQCSignature, info.IsPQCPublicKey)
		}
		if !info.SelfSigned {
			t.Fatalf("SelfSigned = false, want true via ErrUnsupportedAlgorithm fallback")
		}
		if info.ParseMode != "x509+asn1_oid" {
			t.Fatalf("ParseMode = %q, want x509+asn1_oid", info.ParseMode)
		}
	})

	t.Run("ed448_non_pqc", func(t *testing.T) {
		ed448OID := asn1.ObjectIdentifier{1, 3, 101, 113}
		der := buildSyntheticX509DER(t, "ed448.example.test", ed448OID, ed448OID, make([]byte, 57), now.Add(-time.Hour), now.Add(24*time.Hour), nil)
		info, err := InspectDER(der, 0, now)
		if err != nil {
			t.Fatalf("InspectDER(Ed448): %v", err)
		}
		if info.SignatureAlgorithm != "Ed448" || info.PublicKeyAlgorithm != "Ed448" {
			t.Fatalf("Ed448 names = sig:%q pub:%q", info.SignatureAlgorithm, info.PublicKeyAlgorithm)
		}
		if info.PublicKeyCurve != "Ed448" || info.PublicKeyBits != 448 {
			t.Fatalf("Ed448 curve=%q bits=%d, want Ed448/448", info.PublicKeyCurve, info.PublicKeyBits)
		}
		if info.IsPQCSignature || info.IsPQCPublicKey {
			t.Fatalf("Ed448 must have IsPQC* = false")
		}
		if info.ParseMode != "x509+asn1_oid" {
			t.Fatalf("ParseMode = %q, want x509+asn1_oid", info.ParseMode)
		}
	})

	t.Run("fips204_mldsa_and_fips205_slhdsa_oids", func(t *testing.T) {
		cases := []struct {
			oid  asn1.ObjectIdentifier
			name string
		}{
			{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, "ML-DSA-44"},
			{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, "ML-DSA-87"},
			{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, "SLH-DSA-SHA2-128s"},
			{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}, "SLH-DSA-SHA2-256f"},
			{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, "SLH-DSA-SHAKE-256f"},
		}
		for _, tc := range cases {
			der := buildSyntheticX509DER(t, tc.name+".example.test", tc.oid, tc.oid, make([]byte, 32), now.Add(-time.Hour), now.Add(24*time.Hour), nil)
			info, err := InspectDER(der, 0, now)
			if err != nil {
				t.Fatalf("InspectDER(%s): %v", tc.name, err)
			}
			if info.SignatureAlgorithm != tc.name || info.PublicKeyAlgorithm != tc.name {
				t.Fatalf("%s: got sig=%q pub=%q", tc.name, info.SignatureAlgorithm, info.PublicKeyAlgorithm)
			}
			if !info.IsPQCSignature || !info.IsPQCPublicKey {
				t.Fatalf("%s: expected IsPQC* true", tc.name)
			}
		}
	})

	t.Run("unrecognized_oid_reported_verbatim", func(t *testing.T) {
		unknownOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 42}
		der := buildSyntheticX509DER(t, "unknown.example.test", unknownOID, unknownOID, make([]byte, 32), now.Add(-time.Hour), now.Add(24*time.Hour), nil)
		info, err := InspectDER(der, 0, now)
		if err != nil {
			t.Fatalf("InspectDER(unknown): %v", err)
		}
		if info.SignatureAlgorithm != "1.3.6.1.4.1.99999.42" || info.PublicKeyAlgorithm != "1.3.6.1.4.1.99999.42" {
			t.Fatalf("got sig=%q pub=%q", info.SignatureAlgorithm, info.PublicKeyAlgorithm)
		}
		if info.IsPQCSignature || info.IsPQCPublicKey {
			t.Fatalf("unknown OID should not mark IsPQC* true")
		}
		if info.ParseMode != "x509+asn1_oid" {
			t.Fatalf("ParseMode = %q, want x509+asn1_oid", info.ParseMode)
		}
	})
}

func TestInspectDERMD5SelfSigned(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	md5RSAOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}
	der := buildSyntheticX509DER(t, "md5.example.test", md5RSAOID, nil, nil, now.Add(-time.Hour), now.Add(24*time.Hour), key)
	info, err := InspectDER(der, 0, now)
	if err != nil {
		t.Fatalf("InspectDER(MD5-RSA): %v", err)
	}
	if info.SignatureAlgorithm != "MD5-RSA" {
		t.Fatalf("SignatureAlgorithm = %q, want MD5-RSA", info.SignatureAlgorithm)
	}
	if !info.SelfSigned {
		t.Fatalf("SelfSigned = false, want true via InsecureAlgorithmError fallback")
	}
}

func TestVerifyChain(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-365 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER := mustSelfSignedCert(t, &rootKey.PublicKey, rootKey, rootTmpl)
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	customPool := x509.NewCertPool()
	customPool.AddCert(rootCert)

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("inter key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             now.Add(-30 * 24 * time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create inter: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse inter: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "svc.example.test"},
		DNSNames:     []string{"svc.example.test"},
		IPAddresses:  []net.IP{net.ParseIP("198.51.100.5")},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}

	t.Run("valid_chain_with_wire_sent_self_signed_root_at_position_gt_0", func(t *testing.T) {
		leafInfo, err := InspectDER(leafDER, 0, now)
		if err != nil {
			t.Fatalf("InspectDER(leaf): %v", err)
		}
		if leafInfo.SelfSigned {
			t.Fatalf("CA-issued leaf should have SelfSigned=false")
		}

		// Server sends [leaf, intermediate, root] on the wire.
		trust := VerifyChain([][]byte{leafDER, interDER, rootDER}, "svc.example.test", customPool, now)
		if !trust.Trusted {
			t.Fatalf("Trusted = false (err=%q), want true", trust.VerificationError)
		}
		if trust.SelfSigned {
			t.Fatalf("ChainTrustInfo.SelfSigned = true, want false (wire-sent root at pos 2 must not taint leaf)")
		}
		if trust.HostnameMatched == nil || !*trust.HostnameMatched {
			t.Fatalf("HostnameMatched = %v, want true", trust.HostnameMatched)
		}
		if trust.Expired || trust.NotYetValid {
			t.Fatalf("Expired=%v NotYetValid=%v, want false/false", trust.Expired, trust.NotYetValid)
		}
		if trust.VerificationError != "" {
			t.Fatalf("VerificationError = %q, want empty", trust.VerificationError)
		}
	})

	t.Run("ip_only_empty_server_name_omits_hostname_matched", func(t *testing.T) {
		trust := VerifyChain([][]byte{leafDER, interDER}, "", customPool, now)
		if !trust.Trusted {
			t.Fatalf("Trusted = false (err=%q), want true", trust.VerificationError)
		}
		if trust.HostnameMatched != nil {
			t.Fatalf("HostnameMatched = %v, want nil when serverName == \"\"", *trust.HostnameMatched)
		}
	})

	t.Run("multi_fault_expired_self_signed_wrong_host", func(t *testing.T) {
		badKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("bad key: %v", err)
		}
		badDER := mustSelfSignedCert(t, &badKey.PublicKey, badKey, &x509.Certificate{
			SerialNumber: big.NewInt(10),
			Subject:      pkix.Name{CommonName: "wrong.example.test"},
			DNSNames:     []string{"wrong.example.test"},
			NotBefore:    now.Add(-60 * 24 * time.Hour),
			NotAfter:     now.Add(-24 * time.Hour),
		})
		trust := VerifyChain([][]byte{badDER}, "expected.example.test", customPool, now)
		if trust.Trusted {
			t.Fatalf("expected Trusted=false")
		}
		if !trust.SelfSigned {
			t.Fatalf("expected SelfSigned=true")
		}
		if !trust.Expired {
			t.Fatalf("expected Expired=true")
		}
		if trust.NotYetValid {
			t.Fatalf("expected NotYetValid=false")
		}
		if trust.HostnameMatched == nil || *trust.HostnameMatched {
			t.Fatalf("expected HostnameMatched=false, got %v", trust.HostnameMatched)
		}
		if trust.VerificationError == "" {
			t.Fatalf("expected non-empty VerificationError")
		}
	})

	t.Run("not_yet_valid_intermediate_and_wire_expired_root_excluded", func(t *testing.T) {
		// Wire-sent self-signed root that appears expired at `now` is excluded from Expired check,
		// while a not-yet-valid intermediate IS flagged.
		expiredRootTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(20),
			Subject:               pkix.Name{CommonName: "Old Root"},
			NotBefore:             now.Add(-720 * 24 * time.Hour),
			NotAfter:              now.Add(-24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		expiredRootDER := mustSelfSignedCert(t, &rootKey.PublicKey, rootKey, expiredRootTmpl)

		futureInterTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(21),
			Subject:               pkix.Name{CommonName: "Future Inter"},
			NotBefore:             now.Add(10 * 24 * time.Hour),
			NotAfter:              now.Add(90 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		futureInterDER, err := x509.CreateCertificate(rand.Reader, futureInterTmpl, rootCert, &interKey.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("create future inter: %v", err)
		}
		trust := VerifyChain([][]byte{leafDER, futureInterDER, expiredRootDER}, "svc.example.test", customPool, now)
		if trust.Trusted {
			t.Fatalf("expected Trusted=false")
		}
		if !trust.NotYetValid {
			t.Fatalf("expected NotYetValid=true from future intermediate")
		}
		if trust.Expired {
			t.Fatalf("expected Expired=false (expired wire-sent self-signed root CA must be excluded)")
		}
	})

	t.Run("empty_and_malformed_chain", func(t *testing.T) {
		empty := VerifyChain(nil, "svc.example.test", customPool, now)
		if empty.Trusted || empty.VerificationError == "" {
			t.Fatalf("expected untrusted error for empty chain, got %+v", empty)
		}
		malformed := VerifyChain([][]byte{{0x01, 0x02}}, "svc.example.test", customPool, now)
		if malformed.Trusted || malformed.VerificationError == "" {
			t.Fatalf("expected untrusted error for malformed leaf, got %+v", malformed)
		}
	})
}
