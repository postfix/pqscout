package certinspect

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type oidMeta struct {
	Name  string
	Bits  int
	Curve string
	IsPQC bool
}

var oidLookup = map[string]oidMeta{
	// RFC 8410 Ed448
	"1.3.101.113": {Name: "Ed448", Bits: 448, Curve: "Ed448", IsPQC: false},
	// NIST FIPS 204 ML-DSA
	"2.16.840.1.101.3.4.3.17": {Name: "ML-DSA-44", IsPQC: true},
	"2.16.840.1.101.3.4.3.18": {Name: "ML-DSA-65", IsPQC: true},
	"2.16.840.1.101.3.4.3.19": {Name: "ML-DSA-87", IsPQC: true},
	// NIST FIPS 205 SLH-DSA
	"2.16.840.1.101.3.4.3.20": {Name: "SLH-DSA-SHA2-128s", IsPQC: true},
	"2.16.840.1.101.3.4.3.21": {Name: "SLH-DSA-SHA2-128f", IsPQC: true},
	"2.16.840.1.101.3.4.3.22": {Name: "SLH-DSA-SHA2-192s", IsPQC: true},
	"2.16.840.1.101.3.4.3.23": {Name: "SLH-DSA-SHA2-192f", IsPQC: true},
	"2.16.840.1.101.3.4.3.24": {Name: "SLH-DSA-SHA2-256s", IsPQC: true},
	"2.16.840.1.101.3.4.3.25": {Name: "SLH-DSA-SHA2-256f", IsPQC: true},
	"2.16.840.1.101.3.4.3.26": {Name: "SLH-DSA-SHAKE-128s", IsPQC: true},
	"2.16.840.1.101.3.4.3.27": {Name: "SLH-DSA-SHAKE-128f", IsPQC: true},
	"2.16.840.1.101.3.4.3.28": {Name: "SLH-DSA-SHAKE-192s", IsPQC: true},
	"2.16.840.1.101.3.4.3.29": {Name: "SLH-DSA-SHAKE-192f", IsPQC: true},
	"2.16.840.1.101.3.4.3.30": {Name: "SLH-DSA-SHAKE-256s", IsPQC: true},
	"2.16.840.1.101.3.4.3.31": {Name: "SLH-DSA-SHAKE-256f", IsPQC: true},
}

type rawCertificate struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm rawAlgorithmIdentifier
	SignatureValue     asn1.BitString
}

type rawAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type rawSPKI struct {
	Algorithm        rawAlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// InspectDER parses a single DER-encoded X.509 certificate and extracts its metadata.
func InspectDER(der []byte, position int, now time.Time) (model.CertInfo, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return model.CertInfo{}, err
	}

	sigOID, pubOID := extractAlgorithmOIDs(cert)
	parseMode := "x509"

	var sigAlg string
	var isPQCSig bool
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		sigAlg = formatSignatureAlgorithm(cert.SignatureAlgorithm)
	} else {
		parseMode = "x509+asn1_oid"
		if meta, ok := oidLookup[sigOID]; ok {
			sigAlg = meta.Name
			isPQCSig = meta.IsPQC
		} else {
			sigAlg = sigOID
		}
	}

	var pubAlg string
	var pubBits int
	var pubCurve string
	var isPQCPub bool
	if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm && cert.PublicKey != nil {
		pubAlg, pubBits, pubCurve = extractClassicalPublicKey(cert)
	} else {
		parseMode = "x509+asn1_oid"
		if meta, ok := oidLookup[pubOID]; ok {
			pubAlg = meta.Name
			pubBits = meta.Bits
			pubCurve = meta.Curve
			isPQCPub = meta.IsPQC
		} else {
			pubAlg = pubOID
		}
	}

	serial := ""
	if cert.SerialNumber != nil {
		serial = cert.SerialNumber.Text(16)
	}

	var sanDNS []string
	if len(cert.DNSNames) > 0 {
		sanDNS = append([]string(nil), cert.DNSNames...)
	}
	var sanIPs []string
	for _, ip := range cert.IPAddresses {
		sanIPs = append(sanIPs, ip.String())
	}

	fp := sha256.Sum256(cert.Raw)
	remDays := int(math.Floor(cert.NotAfter.Sub(now).Seconds() / 86400.0))

	return model.CertInfo{
		Position:           position,
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		Serial:             serial,
		IsCA:               cert.IsCA,
		SelfSigned:         isCertSelfSigned(cert),
		SignatureAlgorithm: sigAlg,
		SignatureOID:       sigOID,
		PublicKeyAlgorithm: pubAlg,
		PublicKeyOID:       pubOID,
		PublicKeyBits:      pubBits,
		PublicKeyCurve:     pubCurve,
		IsPQCSignature:     isPQCSig,
		IsPQCPublicKey:     isPQCPub,
		NotBefore:          cert.NotBefore.UTC(),
		NotAfter:           cert.NotAfter.UTC(),
		RemainingDays:      remDays,
		SANDNS:             sanDNS,
		SANIPs:             sanIPs,
		SHA256Fingerprint:  hex.EncodeToString(fp[:]),
		ParseMode:          parseMode,
	}, nil
}

func isCertSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
	if err == nil {
		return true
	}
	if errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return true
	}
	var insecure x509.InsecureAlgorithmError
	return errors.As(err, &insecure)
}

// VerifyChain evaluates chain trust, hostname match, validity, and leaf self-signed status independently.
func VerifyChain(rawCerts [][]byte, serverName string, rootPool *x509.CertPool, now time.Time) model.ChainTrustInfo {
	if len(rawCerts) == 0 {
		return model.ChainTrustInfo{
			Trusted:           false,
			VerificationError: "empty certificate chain",
		}
	}

	certs := make([]*x509.Certificate, 0, len(rawCerts))
	var nonLeafParseErr error
	for i, der := range rawCerts {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			if i == 0 {
				return model.ChainTrustInfo{
					Trusted:           false,
					VerificationError: err.Error(),
				}
			}
			if nonLeafParseErr == nil {
				nonLeafParseErr = err
			}
			continue
		}
		certs = append(certs, c)
	}

	leaf := certs[0]
	info := model.ChainTrustInfo{
		SelfSigned: isCertSelfSigned(leaf),
	}

	if serverName != "" {
		matched := leaf.VerifyHostname(serverName) == nil
		info.HostnameMatched = &matched
	}

	for i, c := range certs {
		if i > 0 && c.IsCA && isCertSelfSigned(c) {
			continue
		}
		if now.After(c.NotAfter) {
			info.Expired = true
		}
		if now.Before(c.NotBefore) {
			info.NotYetValid = true
		}
	}

	if nonLeafParseErr != nil {
		info.Trusted = false
		info.VerificationError = nonLeafParseErr.Error()
		return info
	}

	interPool := x509.NewCertPool()
	for _, c := range certs[1:] {
		interPool.AddCert(c)
	}

	_, verifyErr := leaf.Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         rootPool,
		Intermediates: interPool,
		CurrentTime:   now,
	})
	if verifyErr == nil {
		info.Trusted = true
	} else {
		info.Trusted = false
		info.VerificationError = verifyErr.Error()
	}
	return info
}

func extractAlgorithmOIDs(cert *x509.Certificate) (sigOID string, pubOID string) {
	var rawCert rawCertificate
	if _, err := asn1.Unmarshal(cert.Raw, &rawCert); err == nil {
		sigOID = rawCert.SignatureAlgorithm.Algorithm.String()
	}
	var spki rawSPKI
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil {
		pubOID = spki.Algorithm.Algorithm.String()
	}
	return sigOID, pubOID
}

func formatSignatureAlgorithm(alg x509.SignatureAlgorithm) string {
	if alg == x509.PureEd25519 {
		return "Ed25519"
	}
	return alg.String()
}

func extractClassicalPublicKey(cert *x509.Certificate) (alg string, bits int, curve string) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize, curveName(pub.Curve)
	case ed25519.PublicKey:
		return "Ed25519", 256, "Ed25519"
	case *dsa.PublicKey:
		return "DSA", pub.P.BitLen(), ""
	default:
		return cert.PublicKeyAlgorithm.String(), 0, ""
	}
}

func curveName(c elliptic.Curve) string {
	switch c {
	case elliptic.P256():
		return "P-256"
	case elliptic.P384():
		return "P-384"
	case elliptic.P521():
		return "P-521"
	default:
		if c != nil && c.Params() != nil {
			return c.Params().Name
		}
		return ""
	}
}
