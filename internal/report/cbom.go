package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// CycloneDX 1.6 CBOM (Cryptography Bill of Materials) JSON structures.
// Schema: http://cyclonedx.org/schema/bom-1.6.schema.json

type cdxBOM struct {
	Schema       string          `json:"$schema"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Services     []cdxService    `json:"services"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp  string        `json:"timestamp,omitempty"`
	Tools      *cdxTools     `json:"tools,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxTools struct {
	Components []cdxToolComponent `json:"components"`
}

type cdxToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type             string               `json:"type"`
	BOMRef           string               `json:"bom-ref"`
	Name             string               `json:"name"`
	Version          string               `json:"version,omitempty"`
	CryptoProperties *cdxCryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []cdxProperty        `json:"properties,omitempty"`
}

type cdxCryptoProperties struct {
	AssetType                     string                      `json:"assetType"`
	AlgorithmProperties           *cdxAlgorithmProperties     `json:"algorithmProperties,omitempty"`
	CertificateProperties         *cdxCertificateProperties   `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProps    *cdxRelatedMaterialProps    `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties            *cdxProtocolProperties      `json:"protocolProperties,omitempty"`
	OID                           string                      `json:"oid,omitempty"`
}

type cdxAlgorithmProperties struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	Curve                    string   `json:"curve,omitempty"`
	Mode                     string   `json:"mode,omitempty"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
}

type cdxCertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
	CertificateExtension  string `json:"certificateExtension,omitempty"`
}

type cdxRelatedMaterialProps struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	Size         int    `json:"size,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
}

type cdxProtocolProperties struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

type cdxService struct {
	BOMRef     string        `json:"bom-ref"`
	Name       string        `json:"name"`
	Provider   *cdxOrg       `json:"provider,omitempty"`
	Endpoints  []string      `json:"endpoints,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxOrg struct {
	Name string `json:"name"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// WriteCBOM writes a deterministic CycloneDX 1.6 Cryptography Bill of Materials (CBOM)
// JSON document describing all observed services, protocols, algorithms, certificates,
// and SSH host keys, along with dependency links from services to their crypto assets.
func WriteCBOM(w io.Writer, rep model.ScanReport) error {
	if rep.SchemaVersion == "" {
		rep.SchemaVersion = model.SchemaVersion
	}
	rep.Summary = summaryOf(rep)
	services, _ := buildSiteModel(rep.Endpoints)

	compMap := make(map[string]cdxComponent, 128)
	addComp := func(c cdxComponent) string {
		if _, exists := compMap[c.BOMRef]; !exists {
			compMap[c.BOMRef] = c
		}
		return c.BOMRef
	}

	cdxServices := make([]cdxService, 0, len(services))
	deps := make([]cdxDependency, 0, len(services))

	for _, s := range services {
		ep := s.rep
		svcRef := fmt.Sprintf("service:%s:%d:%s", s.name, s.port, s.proto)
		depSet := make(map[string]bool)
		addDep := func(ref string) {
			if ref != "" {
				depSet[ref] = true
			}
		}

		if ep.TLS != nil {
			t := ep.TLS
			for _, ver := range t.AcceptedVersions {
				addDep(addComp(cbomProtocolComp("tls", ver)))
			}
			if t.QUICVersion != "" {
				addDep(addComp(cbomProtocolComp("quic", t.QUICVersion)))
			}
			if t.DTLSVersion != "" {
				addDep(addComp(cbomProtocolComp("dtls", t.DTLSVersion)))
			}
			for _, g := range t.SupportedGroups {
				addDep(addComp(cbomTLSGroupComp(g)))
			}
			for _, cs := range t.AcceptedCiphers {
				addDep(addComp(cbomTLSCipherComp(cs)))
			}
			for _, cert := range t.CertChain {
				sigRef := ""
				if cert.SignatureAlgorithm != "" {
					sigRef = addComp(cbomCertSigAlgComp(cert.SignatureAlgorithm, cert.SignatureOID, cert.IsPQCSignature))
					addDep(sigRef)
				}
				pkRef := ""
				if cert.PublicKeyAlgorithm != "" {
					pkRef = addComp(cbomCertPKAlgComp(cert.PublicKeyAlgorithm, cert.PublicKeyOID, cert.PublicKeyBits, cert.PublicKeyCurve, cert.IsPQCPublicKey))
					addDep(pkRef)
				}
				addDep(addComp(cbomCertComp(cert, sigRef, pkRef)))
			}
		}

		if ep.SSH != nil {
			addDep(addComp(cbomProtocolComp("ssh", "2.0")))
			for _, kex := range ep.SSH.KEXAlgorithms {
				addDep(addComp(cbomSSHKEXComp(kex)))
			}
			for _, c := range unionStringsSlice(ep.SSH.CiphersC2S, ep.SSH.CiphersS2C) {
				addDep(addComp(cbomSSHCipherComp(c)))
			}
			for _, m := range unionStringsSlice(ep.SSH.MACsC2S, ep.SSH.MACsS2C) {
				addDep(addComp(cbomSSHMACComp(m)))
			}
			for _, hk := range ep.SSH.HostKeys {
				algRef := addComp(cbomCertPKAlgComp(hk.KeyType, "", hk.Bits, hk.Curve, hk.IsPQC))
				addDep(algRef)
				addDep(addComp(cbomSSHHostKeyComp(hk, algRef)))
			}
		}

		if ep.IKE != nil {
			for _, v := range ep.IKE.AcceptedVersions {
				addDep(addComp(cbomProtocolComp("ike", v)))
			}
			for _, kex := range ep.IKE.SupportedPQCKeyExchanges {
				kex.IsPQC = true
				addDep(addComp(cbomIKEKEXComp(kex)))
			}
			for _, kex := range ep.IKE.SupportedKeyExchanges {
				addDep(addComp(cbomIKEKEXComp(kex)))
			}
			for _, enc := range ep.IKE.SupportedEncryptions {
				addDep(addComp(cbomIKEEncComp(enc)))
			}
		}

		var prov *cdxOrg
		if p := model.CanonicalCloudProvider(ep.CloudProvider); p != "" {
			prov = &cdxOrg{Name: p}
		}
		pqcReady := "n/a"
		if ep.HasData() {
			if ep.Grade.KEXHNDL.Status == model.GradePass {
				pqcReady = "true"
			} else {
				pqcReady = "false"
			}
		}
		props := []cdxProperty{
			{Name: "pqscout:class", Value: string(s.class)},
			{Name: "pqscout:overall_grade", Value: string(ep.Grade.Overall)},
			{Name: "pqscout:risk_level", Value: string(riskOf(ep))},
			{Name: "pqscout:risk_score", Value: strconv.Itoa(ep.Grade.Risk.Score)},
			{Name: "pqscout:risk_summary", Value: formatRiskSummary(ep)},
			{Name: "pqscout:kex_hndl", Value: string(ep.Grade.KEXHNDL.Status)},
			{Name: "pqscout:auth_lifetime", Value: string(ep.Grade.AuthLifetime.Status)},
			{Name: "pqscout:classical_hygiene", Value: string(ep.Grade.ClassicalHygiene.Status)},
			{Name: "pqscout:pqc_ready", Value: pqcReady},
		}
		if ips := collectServiceIPs(s); len(ips) > 0 {
			props = append(props, cdxProperty{Name: "pqscout:ip_addresses", Value: strings.Join(ips, ",")})
		}

		cdxServices = append(cdxServices, cdxService{
			BOMRef:     svcRef,
			Name:       serviceLabel(s),
			Provider:   prov,
			Endpoints:  []string{fmt.Sprintf("%s://%s:%d", s.proto, s.name, s.port)},
			Properties: props,
		})

		depList := make([]string, 0, len(depSet))
		for r := range depSet {
			depList = append(depList, r)
		}
		sort.Strings(depList)
		deps = append(deps, cdxDependency{Ref: svcRef, DependsOn: depList})
	}

	components := make([]cdxComponent, 0, len(compMap))
	for _, c := range compMap {
		components = append(components, c)
	}
	sort.Slice(components, func(i, j int) bool {
		return components[i].BOMRef < components[j].BOMRef
	})

	ts := ""
	if !rep.Metadata.ScannedAt.IsZero() {
		ts = rep.Metadata.ScannedAt.UTC().Format(time.RFC3339)
	}
	bom := cdxBOM{
		Schema:       "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: cbomSerialNumber(rep, services),
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: ts,
			Tools: &cdxTools{
				Components: []cdxToolComponent{{
					Type:    "application",
					Name:    "pqscout",
					Version: rep.Metadata.ToolVersion,
				}},
			},
			Properties: []cdxProperty{
				{Name: "pqscout:policy_name", Value: rep.Metadata.PolicyName},
				{Name: "pqscout:policy_base", Value: rep.Metadata.PolicyBase},
				{Name: "pqscout:services_total", Value: strconv.Itoa(rep.Summary.Services)},
				{Name: "pqscout:services_graded", Value: strconv.Itoa(rep.Summary.ServicesGraded)},
				{Name: "pqscout:services_pqc_ready", Value: strconv.Itoa(rep.Summary.ServicesPQCReady)},
			},
		},
		Components:   components,
		Services:     cdxServices,
		Dependencies: deps,
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(bom)
}

func cbomSerialNumber(rep model.ScanReport, services []*siteService) string {
	h := sha256.New()
	_, _ = io.WriteString(h, rep.Metadata.PolicyName)
	_, _ = io.WriteString(h, "|")
	_, _ = io.WriteString(h, rep.Metadata.ScannedAt.UTC().Format(time.RFC3339Nano))
	for _, s := range services {
		_, _ = io.WriteString(h, "|")
		_, _ = io.WriteString(h, serviceLabel(s))
	}
	sum := h.Sum(nil)
	// Format first 16 bytes as RFC 4122 UUID v5.
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func intPtr(v int) *int { return &v }

func cbomProtocolComp(protoType, version string) cdxComponent {
	cleanVer := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(version, "TLS "), "DTLS "), "QUIC "))
	cdxType := protoType
	if protoType == "quic" || protoType == "dtls" {
		cdxType = "tls"
	}
	ref := fmt.Sprintf("crypto:protocol:%s:%s", protoType, strings.ReplaceAll(strings.ToLower(version), " ", "-"))
	return cdxComponent{
		Type:    "cryptographic-asset",
		BOMRef:  ref,
		Name:    version,
		Version: cleanVer,
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &cdxProtocolProperties{
				Type:    cdxType,
				Version: cleanVer,
			},
		},
	}
}

func cbomTLSGroupComp(g model.NamedGroupInfo) cdxComponent {
	prim := "key-agree"
	funcs := []string{"keygen", "keyderive"}
	qLvl := 0
	if g.IsPQC {
		prim = "kem"
		funcs = []string{"keygen", "encapsulate", "decapsulate"}
		qLvl = g.NISTLevel
		if qLvl == 0 {
			qLvl = inferNISTLevel(g.Name)
		}
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:tls-kex:" + g.Name,
		Name:   g.Name,
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &cdxAlgorithmProperties{
				Primitive:                prim,
				NISTQuantumSecurityLevel: intPtr(qLvl),
				CryptoFunctions:          funcs,
			},
		},
		Properties: []cdxProperty{
			{Name: "pqscout:is_pqc", Value: strconv.FormatBool(g.IsPQC)},
			{Name: "pqscout:is_hybrid", Value: strconv.FormatBool(g.IsHybrid)},
		},
	}
}

func cbomTLSCipherComp(cs model.CipherSuiteInfo) cdxComponent {
	prim := "block-cipher"
	if cs.AEAD {
		prim = "ae"
	} else if strings.EqualFold(cs.Cipher, "RC4") || strings.Contains(strings.ToUpper(cs.Cipher), "CHACHA") {
		prim = "stream-cipher"
	}
	mode := inferCipherMode(cs.Name)
	qLvl := 0
	if cs.CipherBits >= 256 {
		qLvl = 5
	} else if cs.CipherBits >= 128 && !strings.EqualFold(cs.Cipher, "3DES") && !strings.EqualFold(cs.Cipher, "RC4") {
		qLvl = 1
	}
	props := &cdxAlgorithmProperties{
		Primitive:                prim,
		Mode:                     mode,
		NISTQuantumSecurityLevel: intPtr(qLvl),
		CryptoFunctions:          []string{"encrypt", "decrypt"},
	}
	if cs.CipherBits > 0 {
		props.ParameterSetIdentifier = strconv.Itoa(cs.CipherBits)
		props.ClassicalSecurityLevel = intPtr(cs.CipherBits)
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:tls-cipher:" + cs.Name,
		Name:   cs.Name,
		CryptoProperties: &cdxCryptoProperties{
			AssetType:           "algorithm",
			AlgorithmProperties: props,
		},
	}
}

func cbomCertSigAlgComp(alg, oid string, isPQC bool) cdxComponent {
	qLvl := 0
	if isPQC {
		qLvl = inferNISTLevel(alg)
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:sig:" + alg,
		Name:   alg,
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "algorithm",
			OID:       oid,
			AlgorithmProperties: &cdxAlgorithmProperties{
				Primitive:                "signature",
				NISTQuantumSecurityLevel: intPtr(qLvl),
				CryptoFunctions:          []string{"sign", "verify"},
			},
		},
	}
}

func cbomCertPKAlgComp(alg, oid string, bits int, curve string, isPQC bool) cdxComponent {
	name := formatKeySpec(alg, bits, curve)
	qLvl := 0
	if isPQC {
		qLvl = inferNISTLevel(alg)
	}
	prim := "pke"
	if strings.Contains(strings.ToUpper(alg), "ECDSA") || strings.Contains(strings.ToUpper(alg), "ED") || strings.Contains(strings.ToUpper(alg), "DSA") || isPQC {
		prim = "signature"
	}
	ap := &cdxAlgorithmProperties{
		Primitive:                prim,
		Curve:                    curve,
		NISTQuantumSecurityLevel: intPtr(qLvl),
	}
	if bits > 0 {
		ap.ParameterSetIdentifier = strconv.Itoa(bits)
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:pk:" + strings.ReplaceAll(name, " ", "_"),
		Name:   name,
		CryptoProperties: &cdxCryptoProperties{
			AssetType:           "algorithm",
			OID:                 oid,
			AlgorithmProperties: ap,
		},
	}
}

func cbomCertComp(c model.CertInfo, sigRef, pkRef string) cdxComponent {
	fp := c.SHA256Fingerprint
	if fp == "" {
		h := sha256.Sum256([]byte(c.Subject + "|" + c.Issuer + "|" + c.Serial))
		fp = fmt.Sprintf("%x", h[:16])
	}
	cp := &cdxCertificateProperties{
		SubjectName:           c.Subject,
		IssuerName:            c.Issuer,
		SignatureAlgorithmRef: sigRef,
		SubjectPublicKeyRef:   pkRef,
		CertificateFormat:     "X.509",
		CertificateExtension:  "der",
	}
	if !c.NotBefore.IsZero() {
		cp.NotValidBefore = c.NotBefore.UTC().Format(time.RFC3339)
	}
	if !c.NotAfter.IsZero() {
		cp.NotValidAfter = c.NotAfter.UTC().Format(time.RFC3339)
	}
	name := c.Subject
	if name == "" {
		name = "X.509 Certificate " + fp[:min(12, len(fp))]
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:cert:" + fp,
		Name:   name,
		CryptoProperties: &cdxCryptoProperties{
			AssetType:             "certificate",
			CertificateProperties: cp,
		},
		Properties: []cdxProperty{
			{Name: "pqscout:sha256_fingerprint", Value: c.SHA256Fingerprint},
			{Name: "pqscout:serial", Value: c.Serial},
			{Name: "pqscout:is_ca", Value: strconv.FormatBool(c.IsCA)},
			{Name: "pqscout:self_signed", Value: strconv.FormatBool(c.SelfSigned)},
			{Name: "pqscout:remaining_days", Value: strconv.Itoa(c.RemainingDays)},
		},
	}
}

func cbomSSHKEXComp(kex string) cdxComponent {
	pqcLbl, lvl := sshKEXPQCInfo(kex)
	prim := "key-agree"
	if strings.HasPrefix(pqcLbl, "Yes") {
		prim = "kem"
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:ssh-kex:" + kex,
		Name:   kex,
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &cdxAlgorithmProperties{
				Primitive:                prim,
				NISTQuantumSecurityLevel: intPtr(lvl),
				CryptoFunctions:          []string{"keygen", "keyderive"},
			},
		},
	}
}

func cbomSSHCipherComp(cipher string) cdxComponent {
	prim := "block-cipher"
	if strings.Contains(cipher, "gcm") || strings.Contains(cipher, "poly1305") {
		prim = "ae"
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:ssh-cipher:" + cipher,
		Name:   cipher,
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &cdxAlgorithmProperties{
				Primitive:       prim,
				Mode:            inferCipherMode(cipher),
				CryptoFunctions: []string{"encrypt", "decrypt"},
			},
		},
	}
}

func cbomSSHMACComp(mac string) cdxComponent {
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:ssh-mac:" + mac,
		Name:   mac,
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &cdxAlgorithmProperties{
				Primitive:       "mac",
				CryptoFunctions: []string{"tag"},
			},
		},
	}
}

func cbomSSHHostKeyComp(hk model.SSHHostKeyInfo, algRef string) cdxComponent {
	fp := hk.SHA256Fingerprint
	if fp == "" {
		fp = hk.Algorithm
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:ssh-hostkey:" + fp,
		Name:   fmt.Sprintf("SSH Host Key (%s)", hk.Algorithm),
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "related-crypto-material",
			RelatedCryptoMaterialProps: &cdxRelatedMaterialProps{
				Type:         "public-key",
				ID:           fp,
				Size:         hk.Bits,
				AlgorithmRef: algRef,
			},
		},
	}
}

func cbomIKEKEXComp(tr model.IKETransformInfo) cdxComponent {
	prim := "key-agree"
	qLvl := 0
	if tr.IsPQC {
		prim = "kem"
		qLvl = tr.NISTLevel
		if qLvl == 0 {
			qLvl = inferNISTLevel(tr.Name)
		}
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:ike-kex:" + tr.Name,
		Name:   tr.Name,
		CryptoProperties: &cdxCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &cdxAlgorithmProperties{
				Primitive:                prim,
				NISTQuantumSecurityLevel: intPtr(qLvl),
				CryptoFunctions:          []string{"keygen", "keyderive"},
			},
		},
	}
}

func cbomIKEEncComp(tr model.IKETransformInfo) cdxComponent {
	prim := "block-cipher"
	if tr.AEAD {
		prim = "ae"
	}
	ap := &cdxAlgorithmProperties{
		Primitive:       prim,
		Mode:            inferCipherMode(tr.Name),
		CryptoFunctions: []string{"encrypt", "decrypt"},
	}
	if tr.KeyBits > 0 {
		ap.ParameterSetIdentifier = strconv.Itoa(tr.KeyBits)
	}
	return cdxComponent{
		Type:   "cryptographic-asset",
		BOMRef: "crypto:alg:ike-enc:" + tr.Name,
		Name:   tr.Name,
		CryptoProperties: &cdxCryptoProperties{
			AssetType:           "algorithm",
			AlgorithmProperties: ap,
		},
	}
}

func inferNISTLevel(name string) int {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "1024"), strings.Contains(upper, "ML-DSA-87"), strings.Contains(upper, "256"):
		return 5
	case strings.Contains(upper, "768"), strings.Contains(upper, "ML-DSA-65"), strings.Contains(upper, "SNTRUP761"):
		return 3
	case strings.Contains(upper, "512"), strings.Contains(upper, "ML-DSA-44"):
		return 1
	default:
		return 0
	}
}

func inferCipherMode(name string) string {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "GCM"):
		return "gcm"
	case strings.Contains(upper, "CCM"):
		return "ccm"
	case strings.Contains(upper, "CBC"):
		return "cbc"
	case strings.Contains(upper, "CTR"):
		return "ctr"
	default:
		return ""
	}
}
