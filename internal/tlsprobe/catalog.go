package tlsprobe

import (
	"crypto/tls"
	"fmt"
	"slices"

	"github.com/postfix/pqscout/internal/model"
)

const (
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304

	maxCipherBatchSize = 64
)

// VersionName returns the canonical display name for a TLS protocol version.
func VersionName(v uint16) string {
	switch v {
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	case 0x0300:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// CipherSuiteSpec holds factual IANA cryptographic metadata for a TLS cipher suite.
type CipherSuiteSpec struct {
	ID          uint16
	Name        string
	KeyExchange string // "TLS13" | "ECDHE" | "DHE" | "RSA" | "EXPORT" | "NULL"
	Cipher      string // "AES-256-GCM" | "AES-128-GCM" | "AES-128-CCM" | "AES-128-CCM-8" | "CHACHA20" | "AES-CBC" | "3DES" | "RC4" | "CAMELLIA" | "ARIA" | "NULL" | "EXPORT"
	AEAD        bool
	CipherBits  int
}

// NamedGroupSpec holds factual metadata for a TLS NamedGroup / CurveID.
type NamedGroupSpec struct {
	ID        uint16
	Name      string
	IsPQC     bool
	IsHybrid  bool
	NISTLevel int
}

var cipherSuiteCatalog = []CipherSuiteSpec{
	// TLS 1.3 (RFC 8446)
	{ID: 0x1301, Name: "TLS_AES_128_GCM_SHA256", KeyExchange: "TLS13", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
	{ID: 0x1302, Name: "TLS_AES_256_GCM_SHA384", KeyExchange: "TLS13", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
	{ID: 0x1303, Name: "TLS_CHACHA20_POLY1305_SHA256", KeyExchange: "TLS13", Cipher: "CHACHA20", AEAD: true, CipherBits: 256},
	{ID: 0x1304, Name: "TLS_AES_128_CCM_SHA256", KeyExchange: "TLS13", Cipher: "AES-128-CCM", AEAD: true, CipherBits: 128},
	{ID: 0x1305, Name: "TLS_AES_128_CCM_8_SHA256", KeyExchange: "TLS13", Cipher: "AES-128-CCM-8", AEAD: true, CipherBits: 128},

	// Modern TLS 1.2 AEAD (ECDHE + DHE)
	{ID: 0xc02f, Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "ECDHE", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
	{ID: 0xc030, Name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", KeyExchange: "ECDHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
	{ID: 0xc02b, Name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", KeyExchange: "ECDHE", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
	{ID: 0xc02c, Name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", KeyExchange: "ECDHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
	{ID: 0xcca8, Name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", KeyExchange: "ECDHE", Cipher: "CHACHA20", AEAD: true, CipherBits: 256},
	{ID: 0xcca9, Name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", KeyExchange: "ECDHE", Cipher: "CHACHA20", AEAD: true, CipherBits: 256},
	{ID: 0xc0ac, Name: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", KeyExchange: "ECDHE", Cipher: "AES-128-CCM", AEAD: true, CipherBits: 128},
	{ID: 0xc0ae, Name: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", KeyExchange: "ECDHE", Cipher: "AES-128-CCM-8", AEAD: true, CipherBits: 128},
	{ID: 0x009e, Name: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "DHE", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
	{ID: 0x009f, Name: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", KeyExchange: "DHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
	{ID: 0xccaa, Name: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", KeyExchange: "DHE", Cipher: "CHACHA20", AEAD: true, CipherBits: 256},
	{ID: 0x00a2, Name: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", KeyExchange: "DHE", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
	{ID: 0x00a3, Name: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", KeyExchange: "DHE", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},

	// TLS 1.0–1.2 ECDHE-CBC
	{ID: 0xc013, Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0xc014, Name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},
	{ID: 0xc009, Name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0xc00a, Name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},
	{ID: 0xc027, Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0xc028, Name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},
	{ID: 0xc023, Name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0xc024, Name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", KeyExchange: "ECDHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},

	// TLS 1.0–1.2 DHE-RSA / DHE-DSS CBC
	{ID: 0x0033, Name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0x0039, Name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},
	{ID: 0x0067, Name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0x006b, Name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},
	{ID: 0x0032, Name: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0x0038, Name: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},
	{ID: 0x0040, Name: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0x006a, Name: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", KeyExchange: "DHE", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},

	// Static RSA KEX (GCM + CBC)
	{ID: 0x009c, Name: "TLS_RSA_WITH_AES_128_GCM_SHA256", KeyExchange: "RSA", Cipher: "AES-128-GCM", AEAD: true, CipherBits: 128},
	{ID: 0x009d, Name: "TLS_RSA_WITH_AES_256_GCM_SHA384", KeyExchange: "RSA", Cipher: "AES-256-GCM", AEAD: true, CipherBits: 256},
	{ID: 0x002f, Name: "TLS_RSA_WITH_AES_128_CBC_SHA", KeyExchange: "RSA", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0x0035, Name: "TLS_RSA_WITH_AES_256_CBC_SHA", KeyExchange: "RSA", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},
	{ID: 0x003c, Name: "TLS_RSA_WITH_AES_128_CBC_SHA256", KeyExchange: "RSA", Cipher: "AES-CBC", AEAD: false, CipherBits: 128},
	{ID: 0x003d, Name: "TLS_RSA_WITH_AES_256_CBC_SHA256", KeyExchange: "RSA", Cipher: "AES-CBC", AEAD: false, CipherBits: 256},

	// Camellia
	{ID: 0xc08a, Name: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: true, CipherBits: 128},
	{ID: 0xc08b, Name: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: true, CipherBits: 256},
	{ID: 0xc086, Name: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: true, CipherBits: 128},
	{ID: 0xc087, Name: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: true, CipherBits: 256},
	{ID: 0xc076, Name: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: false, CipherBits: 128},
	{ID: 0xc077, Name: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: false, CipherBits: 256},
	{ID: 0xc072, Name: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: false, CipherBits: 128},
	{ID: 0xc073, Name: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", KeyExchange: "ECDHE", Cipher: "CAMELLIA", AEAD: false, CipherBits: 256},
	{ID: 0x0045, Name: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", KeyExchange: "DHE", Cipher: "CAMELLIA", AEAD: false, CipherBits: 128},
	{ID: 0x0088, Name: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", KeyExchange: "DHE", Cipher: "CAMELLIA", AEAD: false, CipherBits: 256},
	{ID: 0x0041, Name: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", KeyExchange: "RSA", Cipher: "CAMELLIA", AEAD: false, CipherBits: 128},
	{ID: 0x0084, Name: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", KeyExchange: "RSA", Cipher: "CAMELLIA", AEAD: false, CipherBits: 256},

	// ARIA
	{ID: 0xc060, Name: "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: true, CipherBits: 128},
	{ID: 0xc061, Name: "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: true, CipherBits: 256},
	{ID: 0xc05c, Name: "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: true, CipherBits: 128},
	{ID: 0xc05d, Name: "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: true, CipherBits: 256},
	{ID: 0xc052, Name: "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", KeyExchange: "DHE", Cipher: "ARIA", AEAD: true, CipherBits: 128},
	{ID: 0xc053, Name: "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", KeyExchange: "DHE", Cipher: "ARIA", AEAD: true, CipherBits: 256},
	{ID: 0xc050, Name: "TLS_RSA_WITH_ARIA_128_GCM_SHA256", KeyExchange: "RSA", Cipher: "ARIA", AEAD: true, CipherBits: 128},
	{ID: 0xc051, Name: "TLS_RSA_WITH_ARIA_256_GCM_SHA384", KeyExchange: "RSA", Cipher: "ARIA", AEAD: true, CipherBits: 256},
	{ID: 0xc04c, Name: "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: false, CipherBits: 128},
	{ID: 0xc04d, Name: "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: false, CipherBits: 256},
	{ID: 0xc048, Name: "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: false, CipherBits: 128},
	{ID: 0xc049, Name: "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384", KeyExchange: "ECDHE", Cipher: "ARIA", AEAD: false, CipherBits: 256},
	{ID: 0xc044, Name: "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256", KeyExchange: "DHE", Cipher: "ARIA", AEAD: false, CipherBits: 128},
	{ID: 0xc045, Name: "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384", KeyExchange: "DHE", Cipher: "ARIA", AEAD: false, CipherBits: 256},
	{ID: 0xc03c, Name: "TLS_RSA_WITH_ARIA_128_CBC_SHA256", KeyExchange: "RSA", Cipher: "ARIA", AEAD: false, CipherBits: 128},
	{ID: 0xc03d, Name: "TLS_RSA_WITH_ARIA_256_CBC_SHA384", KeyExchange: "RSA", Cipher: "ARIA", AEAD: false, CipherBits: 256},

	// 3DES
	{ID: 0xc012, Name: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", KeyExchange: "ECDHE", Cipher: "3DES", AEAD: false, CipherBits: 112},
	{ID: 0xc008, Name: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", KeyExchange: "ECDHE", Cipher: "3DES", AEAD: false, CipherBits: 112},
	{ID: 0x0016, Name: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", KeyExchange: "DHE", Cipher: "3DES", AEAD: false, CipherBits: 112},
	{ID: 0x0013, Name: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", KeyExchange: "DHE", Cipher: "3DES", AEAD: false, CipherBits: 112},
	{ID: 0x000a, Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", KeyExchange: "RSA", Cipher: "3DES", AEAD: false, CipherBits: 112},

	// RC4
	{ID: 0xc011, Name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", KeyExchange: "ECDHE", Cipher: "RC4", AEAD: false, CipherBits: 128},
	{ID: 0xc007, Name: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", KeyExchange: "ECDHE", Cipher: "RC4", AEAD: false, CipherBits: 128},
	{ID: 0x0005, Name: "TLS_RSA_WITH_RC4_128_SHA", KeyExchange: "RSA", Cipher: "RC4", AEAD: false, CipherBits: 128},
	{ID: 0x0004, Name: "TLS_RSA_WITH_RC4_128_MD5", KeyExchange: "RSA", Cipher: "RC4", AEAD: false, CipherBits: 128},

	// NULL
	{ID: 0xc010, Name: "TLS_ECDHE_RSA_WITH_NULL_SHA", KeyExchange: "NULL", Cipher: "NULL", AEAD: false, CipherBits: 0},
	{ID: 0xc006, Name: "TLS_ECDHE_ECDSA_WITH_NULL_SHA", KeyExchange: "NULL", Cipher: "NULL", AEAD: false, CipherBits: 0},
	{ID: 0x003b, Name: "TLS_RSA_WITH_NULL_SHA256", KeyExchange: "NULL", Cipher: "NULL", AEAD: false, CipherBits: 0},
	{ID: 0x0002, Name: "TLS_RSA_WITH_NULL_SHA", KeyExchange: "NULL", Cipher: "NULL", AEAD: false, CipherBits: 0},
	{ID: 0x0001, Name: "TLS_RSA_WITH_NULL_MD5", KeyExchange: "NULL", Cipher: "NULL", AEAD: false, CipherBits: 0},

	// EXPORT
	{ID: 0x0064, Name: "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA", KeyExchange: "EXPORT", Cipher: "EXPORT", AEAD: false, CipherBits: 56},
	{ID: 0x0062, Name: "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA", KeyExchange: "EXPORT", Cipher: "EXPORT", AEAD: false, CipherBits: 56},
	{ID: 0x0014, Name: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", KeyExchange: "EXPORT", Cipher: "EXPORT", AEAD: false, CipherBits: 40},
	{ID: 0x0011, Name: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", KeyExchange: "EXPORT", Cipher: "EXPORT", AEAD: false, CipherBits: 40},
	{ID: 0x0008, Name: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", KeyExchange: "EXPORT", Cipher: "EXPORT", AEAD: false, CipherBits: 40},
	{ID: 0x0006, Name: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", KeyExchange: "EXPORT", Cipher: "EXPORT", AEAD: false, CipherBits: 40},
	{ID: 0x0003, Name: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", KeyExchange: "EXPORT", Cipher: "EXPORT", AEAD: false, CipherBits: 40},
}

var cipherSuiteByID = func() map[uint16]CipherSuiteSpec {
	m := make(map[uint16]CipherSuiteSpec, len(cipherSuiteCatalog))
	for _, s := range cipherSuiteCatalog {
		m[s.ID] = s
	}
	return m
}()

var tls13SuiteIDs = []uint16{
	0x1301, 0x1302, 0x1303, 0x1304, 0x1305,
}

var tls12ModernAEADSuiteIDs = []uint16{
	0xc02f, 0xc030, 0xc02b, 0xc02c,
	0xcca8, 0xcca9,
	0xc0ac, 0xc0ae,
	0x009e, 0x009f, 0xccaa, 0x00a2, 0x00a3,
}

var tls12LegacyCBCSuiteIDs = []uint16{
	0xc013, 0xc014, 0xc009, 0xc00a,
	0xc027, 0xc028, 0xc023, 0xc024,
	0x0033, 0x0039, 0x0067, 0x006b,
	0x0032, 0x0038, 0x0040, 0x006a,
	0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d,
	0xc08a, 0xc08b, 0xc086, 0xc087, 0xc076, 0xc077, 0xc072, 0xc073, 0x0045, 0x0088, 0x0041, 0x0084,
	0xc060, 0xc061, 0xc05c, 0xc05d, 0xc052, 0xc053, 0xc050, 0xc051, 0xc04c, 0xc04d, 0xc048, 0xc049, 0xc044, 0xc045, 0xc03c, 0xc03d,
}

var tlsLegacyObsoleteSuiteIDs = []uint16{
	0xc012, 0xc008, 0x0016, 0x0013, 0x000a,
	0xc011, 0xc007, 0x0005, 0x0004,
	0xc010, 0xc006, 0x003b, 0x0002, 0x0001,
	0x0064, 0x0062, 0x0014, 0x0011, 0x0008, 0x0006, 0x0003,
}

var tls1011SuiteIDs = []uint16{
	0xc013, 0xc014, 0xc009, 0xc00a,
	0x0033, 0x0039, 0x0032, 0x0038,
	0x002f, 0x0035,
	0x0045, 0x0088, 0x0041, 0x0084,
	0xc012, 0xc008, 0x0016, 0x0013, 0x000a,
	0xc011, 0xc007, 0x0005, 0x0004,
	0xc010, 0xc006, 0x0002, 0x0001,
	0x0064, 0x0062, 0x0014, 0x0011, 0x0008, 0x0006, 0x0003,
}

// LookupCipherSuite returns curated IANA metadata for a cipher suite ID.
func LookupCipherSuite(id uint16) (CipherSuiteSpec, bool) {
	spec, ok := cipherSuiteByID[id]
	return spec, ok
}

// CipherSuiteName returns the IANA cipher suite name or a hex fallback.
func CipherSuiteName(id uint16) string {
	if spec, ok := cipherSuiteByID[id]; ok {
		return spec.Name
	}
	if name := tls.CipherSuiteName(id); name != "" && name[:2] != "0x" {
		return name
	}
	return fmt.Sprintf("0x%04x", id)
}

// ToCipherSuiteInfo builds a model.CipherSuiteInfo for id and tlsVersion.
func ToCipherSuiteInfo(id uint16, tlsVersion string) model.CipherSuiteInfo {
	if spec, ok := cipherSuiteByID[id]; ok {
		return model.CipherSuiteInfo{
			ID:          spec.ID,
			Name:        spec.Name,
			TLSVersion:  tlsVersion,
			KeyExchange: spec.KeyExchange,
			Cipher:      spec.Cipher,
			AEAD:        spec.AEAD,
			CipherBits:  spec.CipherBits,
		}
	}
	return model.CipherSuiteInfo{
		ID:         id,
		Name:       CipherSuiteName(id),
		TLSVersion: tlsVersion,
	}
}

// CipherBatchesForVersion returns ordered probe batches (<= 64 suites each) for a TLS version.
func CipherBatchesForVersion(version uint16) [][]uint16 {
	switch version {
	case VersionTLS13:
		return chunkSuites(tls13SuiteIDs, maxCipherBatchSize)
	case VersionTLS12:
		var batches [][]uint16
		batches = append(batches, chunkSuites(tls12ModernAEADSuiteIDs, maxCipherBatchSize)...)
		batches = append(batches, chunkSuites(tls12LegacyCBCSuiteIDs, maxCipherBatchSize)...)
		batches = append(batches, chunkSuites(tlsLegacyObsoleteSuiteIDs, maxCipherBatchSize)...)
		return batches
	case VersionTLS11, VersionTLS10:
		return chunkSuites(tls1011SuiteIDs, maxCipherBatchSize)
	default:
		return nil
	}
}

func chunkSuites(ids []uint16, size int) [][]uint16 {
	var out [][]uint16
	for i := 0; i < len(ids); i += size {
		end := min(i+size, len(ids))
		out = append(out, slices.Clone(ids[i:end]))
	}
	return out
}

var namedGroupCatalog = []NamedGroupSpec{
	// Standard hybrid KEMs
	{ID: 0x11ec, Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true, NISTLevel: 3},
	{ID: 0x11eb, Name: "SecP256r1MLKEM768", IsPQC: true, IsHybrid: true, NISTLevel: 3},
	{ID: 0x11ed, Name: "SecP384r1MLKEM1024", IsPQC: true, IsHybrid: true, NISTLevel: 5},

	// Draft and pure-PQC KEMs
	{ID: 0x6399, Name: "X25519Kyber768Draft00", IsPQC: true, IsHybrid: true, NISTLevel: 3},
	{ID: 0x0200, Name: "MLKEM512", IsPQC: true, IsHybrid: false, NISTLevel: 1},
	{ID: 0x0201, Name: "MLKEM768", IsPQC: true, IsHybrid: false, NISTLevel: 3},
	{ID: 0x0202, Name: "MLKEM1024", IsPQC: true, IsHybrid: false, NISTLevel: 5},

	// Classical ECDHE & FFDHE groups
	{ID: 0x001d, Name: "X25519"},
	{ID: 0x001e, Name: "X448"},
	{ID: 0x0017, Name: "secp256r1"},
	{ID: 0x0018, Name: "secp384r1"},
	{ID: 0x0019, Name: "secp521r1"},
	{ID: 0x0100, Name: "ffdhe2048"},
	{ID: 0x0101, Name: "ffdhe3072"},
	{ID: 0x0102, Name: "ffdhe4096"},
	{ID: 0x0103, Name: "ffdhe6144"},
	{ID: 0x0104, Name: "ffdhe8192"},
}

var namedGroupByID = func() map[uint16]NamedGroupSpec {
	m := make(map[uint16]NamedGroupSpec, len(namedGroupCatalog))
	for _, g := range namedGroupCatalog {
		m[g.ID] = g
	}
	return m
}()

var pqcGroupBatchIDs = []uint16{
	0x11ec, // X25519MLKEM768
	0x11eb, // SecP256r1MLKEM768
	0x11ed, // SecP384r1MLKEM1024
	0x0201, // MLKEM768
	0x0202, // MLKEM1024
	0x6399, // X25519Kyber768Draft00
	0x0200, // MLKEM512
}

var classicalGroupBatchIDs = []uint16{
	0x001d, // X25519
	0x0017, // secp256r1
	0x0018, // secp384r1
	0x0019, // secp521r1
	0x001e, // X448
	0x0100, // ffdhe2048
	0x0101, // ffdhe3072
	0x0102, // ffdhe4096
	0x0103, // ffdhe6144
	0x0104, // ffdhe8192
}

var classicalTLS1012CurveIDs = []uint16{
	0x001d, 0x0017, 0x0018, 0x0019,
}

// LookupNamedGroup returns curated metadata for a NamedGroup codepoint.
func LookupNamedGroup(id uint16) (NamedGroupSpec, bool) {
	spec, ok := namedGroupByID[id]
	return spec, ok
}

// NamedGroupName returns the canonical group name or a hex fallback.
func NamedGroupName(id uint16) string {
	if spec, ok := namedGroupByID[id]; ok {
		return spec.Name
	}
	return fmt.Sprintf("0x%04x", id)
}

// ToNamedGroupInfo converts a NamedGroup ID into model.NamedGroupInfo.
func ToNamedGroupInfo(id uint16, tlsVersion, detectionMode string) model.NamedGroupInfo {
	if spec, ok := namedGroupByID[id]; ok {
		return model.NamedGroupInfo{
			ID:            spec.ID,
			Name:          spec.Name,
			TLSVersion:    tlsVersion,
			IsPQC:         spec.IsPQC,
			IsHybrid:      spec.IsHybrid,
			NISTLevel:     spec.NISTLevel,
			DetectionMode: detectionMode,
		}
	}
	return model.NamedGroupInfo{
		ID:            id,
		Name:          NamedGroupName(id),
		TLSVersion:    tlsVersion,
		DetectionMode: detectionMode,
	}
}

func isStage1HybridCurve(id uint16) bool {
	switch id {
	case uint16(tls.X25519MLKEM768), uint16(tls.SecP256r1MLKEM768), uint16(tls.SecP384r1MLKEM1024):
		return true
	default:
		return false
	}
}

func allTLS13GroupIDs() []uint16 {
	out := make([]uint16, 0, len(pqcGroupBatchIDs)+len(classicalGroupBatchIDs))
	out = append(out, pqcGroupBatchIDs...)
	out = append(out, classicalGroupBatchIDs...)
	return out
}
