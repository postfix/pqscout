package ikeprobe

import (
	"fmt"

	"github.com/postfix/pqscout/internal/model"
)

// IKEv2 protocol constants (RFC 7296, RFC 9242, RFC 9370, RFC 8784).
const (
	ikeHeaderLen = 28
	nattMarkerLen = 4
	maxIKEPacketBytes = 65536

	ikeVersion2 byte = 0x20
	ikeVersion1 byte = 0x10

	exchangeIKESAInit      byte = 34
	exchangeIKEv1MainMode  byte = 2

	flagInitiator byte = 0x08
	flagResponse  byte = 0x20

	// IKEv2 payload types
	payloadNone     byte = 0
	payloadSA       byte = 33
	payloadKE       byte = 34
	payloadNonce    byte = 40
	payloadNotify   byte = 41
	payloadVendorID byte = 43

	// IKEv1 payload types
	ikev1PayloadSA byte = 1

	// IKEv2 transform types (RFC 7296 & RFC 9370)
	transformTypeEncr   byte = 1
	transformTypePRF    byte = 2
	transformTypeInteg  byte = 3
	transformTypeKE     byte = 4
	transformTypeADDKE1 byte = 6
	transformTypeADDKE7 byte = 12

	// Attribute types (TV format has MSB 0x8000 set)
	attrKeyLength uint16 = 14

	// IKEv2 Notify Message Types
	notifyNoProposalChosen             uint16 = 14
	notifyInvalidKEPayload             uint16 = 17
	notifyInvalidMajorVersion          uint16 = 5
	notifyCookie                       uint16 = 16390
	notifyUsePPK                       uint16 = 16435 // RFC 8784
	notifyIntermediateExchangeSupport  uint16 = 16438 // RFC 9242
	notifyUsePPKInt                    uint16 = 16441 // PPK in IKE_INTERMEDIATE
)

// IANA IKEv2 Encryption Transform IDs (Type 1)
const (
	encrDESIV64          uint16 = 1
	encrDES              uint16 = 2
	encr3DES             uint16 = 3
	encrNULL             uint16 = 11
	encrAESCBC           uint16 = 12
	encrAESGCM8          uint16 = 18
	encrAESGCM12         uint16 = 19
	encrAESGCM16         uint16 = 20
	encrChaCha20Poly1305 uint16 = 28
)

// IANA IKEv2 PRF Transform IDs (Type 2)
const (
	prfHMACMD5    uint16 = 1
	prfHMACSHA1   uint16 = 2
	prfHMACSHA256 uint16 = 5
	prfHMACSHA384 uint16 = 6
	prfHMACSHA512 uint16 = 7
)

// IANA IKEv2 Integrity Transform IDs (Type 3)
const (
	integNone         uint16 = 0
	integHMACMD596    uint16 = 1
	integHMACSHA196   uint16 = 2
	integHMACSHA256   uint16 = 12
	integHMACSHA384   uint16 = 13
	integHMACSHA512   uint16 = 14
)

// IANA IKEv2 Key Exchange Method IDs (Type 4 & Type 6..12 ADDKE)
const (
	keNone       uint16 = 0
	keMODP768    uint16 = 1
	keMODP1024   uint16 = 2
	keMODP1536   uint16 = 5
	keMODP2048   uint16 = 14
	keMODP3072   uint16 = 15
	keMODP4096   uint16 = 16
	keECP256     uint16 = 19
	keECP384     uint16 = 20
	keECP521     uint16 = 21
	keCurve25519 uint16 = 31
	keCurve448   uint16 = 32
	keMLKEM512   uint16 = 35
	keMLKEM768   uint16 = 36
	keMLKEM1024  uint16 = 37
)

// LookupEncryption returns normalized transform metadata for an IKEv2 Encryption transform ID and optional key length.
func LookupEncryption(id uint16, keyBits int) model.IKETransformInfo {
	switch id {
	case encrDESIV64:
		return model.IKETransformInfo{ID: id, Name: "DES-IV64", KeyBits: 64}
	case encrDES:
		return model.IKETransformInfo{ID: id, Name: "DES", KeyBits: 64}
	case encr3DES:
		return model.IKETransformInfo{ID: id, Name: "3DES", KeyBits: 168}
	case encrNULL:
		return model.IKETransformInfo{ID: id, Name: "NULL", KeyBits: 0}
	case encrAESCBC:
		if keyBits == 0 {
			keyBits = 128
		}
		return model.IKETransformInfo{ID: id, Name: fmt.Sprintf("AES-%d-CBC", keyBits), KeyBits: keyBits}
	case encrAESGCM8:
		if keyBits == 0 {
			keyBits = 128
		}
		return model.IKETransformInfo{ID: id, Name: fmt.Sprintf("AES-%d-GCM-8", keyBits), KeyBits: keyBits, AEAD: true}
	case encrAESGCM12:
		if keyBits == 0 {
			keyBits = 128
		}
		return model.IKETransformInfo{ID: id, Name: fmt.Sprintf("AES-%d-GCM-12", keyBits), KeyBits: keyBits, AEAD: true}
	case encrAESGCM16:
		if keyBits == 0 {
			keyBits = 128
		}
		return model.IKETransformInfo{ID: id, Name: fmt.Sprintf("AES-%d-GCM-16", keyBits), KeyBits: keyBits, AEAD: true}
	case encrChaCha20Poly1305:
		return model.IKETransformInfo{ID: id, Name: "CHACHA20-POLY1305", KeyBits: 256, AEAD: true}
	default:
		name := fmt.Sprintf("ENCR_%d", id)
		if keyBits > 0 {
			name = fmt.Sprintf("ENCR_%d_%d", id, keyBits)
		}
		return model.IKETransformInfo{ID: id, Name: name, KeyBits: keyBits}
	}
}

// LookupPRF returns normalized transform metadata for an IKEv2 PRF transform ID.
func LookupPRF(id uint16) model.IKETransformInfo {
	switch id {
	case prfHMACMD5:
		return model.IKETransformInfo{ID: id, Name: "PRF_HMAC_MD5"}
	case prfHMACSHA1:
		return model.IKETransformInfo{ID: id, Name: "PRF_HMAC_SHA1"}
	case prfHMACSHA256:
		return model.IKETransformInfo{ID: id, Name: "PRF_HMAC_SHA2_256"}
	case prfHMACSHA384:
		return model.IKETransformInfo{ID: id, Name: "PRF_HMAC_SHA2_384"}
	case prfHMACSHA512:
		return model.IKETransformInfo{ID: id, Name: "PRF_HMAC_SHA2_512"}
	default:
		return model.IKETransformInfo{ID: id, Name: fmt.Sprintf("PRF_%d", id)}
	}
}

// LookupIntegrity returns normalized transform metadata for an IKEv2 Integrity transform ID.
func LookupIntegrity(id uint16) model.IKETransformInfo {
	switch id {
	case integNone:
		return model.IKETransformInfo{ID: id, Name: "NONE"}
	case integHMACMD596:
		return model.IKETransformInfo{ID: id, Name: "AUTH_HMAC_MD5_96"}
	case integHMACSHA196:
		return model.IKETransformInfo{ID: id, Name: "AUTH_HMAC_SHA1_96"}
	case integHMACSHA256:
		return model.IKETransformInfo{ID: id, Name: "AUTH_HMAC_SHA2_256_128"}
	case integHMACSHA384:
		return model.IKETransformInfo{ID: id, Name: "AUTH_HMAC_SHA2_384_192"}
	case integHMACSHA512:
		return model.IKETransformInfo{ID: id, Name: "AUTH_HMAC_SHA2_512_256"}
	default:
		return model.IKETransformInfo{ID: id, Name: fmt.Sprintf("INTEG_%d", id)}
	}
}

// LookupKeyExchange returns normalized transform metadata for an IKEv2 Key Exchange (or ADDKE) method ID.
func LookupKeyExchange(id uint16) model.IKETransformInfo {
	switch id {
	case keNone:
		return model.IKETransformInfo{ID: id, Name: "NONE"}
	case keMODP768:
		return model.IKETransformInfo{ID: id, Name: "MODP_768", KeyBits: 768}
	case keMODP1024:
		return model.IKETransformInfo{ID: id, Name: "MODP_1024", KeyBits: 1024}
	case keMODP1536:
		return model.IKETransformInfo{ID: id, Name: "MODP_1536", KeyBits: 1536}
	case keMODP2048:
		return model.IKETransformInfo{ID: id, Name: "MODP_2048", KeyBits: 2048}
	case keMODP3072:
		return model.IKETransformInfo{ID: id, Name: "MODP_3072", KeyBits: 3072}
	case keMODP4096:
		return model.IKETransformInfo{ID: id, Name: "MODP_4096", KeyBits: 4096}
	case keECP256:
		return model.IKETransformInfo{ID: id, Name: "ECP_256", KeyBits: 256}
	case keECP384:
		return model.IKETransformInfo{ID: id, Name: "ECP_384", KeyBits: 384}
	case keECP521:
		return model.IKETransformInfo{ID: id, Name: "ECP_521", KeyBits: 521}
	case keCurve25519:
		return model.IKETransformInfo{ID: id, Name: "Curve25519", KeyBits: 256}
	case keCurve448:
		return model.IKETransformInfo{ID: id, Name: "Curve448", KeyBits: 448}
	case keMLKEM512:
		return model.IKETransformInfo{ID: id, Name: "ML-KEM-512", IsPQC: true, NISTLevel: 1}
	case keMLKEM768:
		return model.IKETransformInfo{ID: id, Name: "ML-KEM-768", IsPQC: true, NISTLevel: 3}
	case keMLKEM1024:
		return model.IKETransformInfo{ID: id, Name: "ML-KEM-1024", IsPQC: true, NISTLevel: 5}
	default:
		return model.IKETransformInfo{ID: id, Name: fmt.Sprintf("KE_%d", id)}
	}
}

// pqcKECandidates are the RFC 9370 / IANA ML-KEM key exchange transforms probed in Stage 2.
var pqcKECandidates = []uint16{
	keMLKEM1024,
	keMLKEM768,
	keMLKEM512,
}

type encrSpec struct {
	id      uint16
	keyBits int
	aead    bool
}

var baselineAEADEncrs = []encrSpec{
	{id: encrAESGCM16, keyBits: 256, aead: true},
	{id: encrAESGCM16, keyBits: 128, aead: true},
	{id: encrChaCha20Poly1305, keyBits: 0, aead: true},
}

var baselineCBCEncrs = []encrSpec{
	{id: encrAESCBC, keyBits: 256},
	{id: encrAESCBC, keyBits: 128},
}

var classicalEncrProbes = []encrSpec{
	{id: encrAESGCM16, keyBits: 256, aead: true},
	{id: encrAESGCM16, keyBits: 128, aead: true},
	{id: encrChaCha20Poly1305, keyBits: 0, aead: true},
	{id: encrAESCBC, keyBits: 256},
	{id: encrAESCBC, keyBits: 128},
	{id: encr3DES},
	{id: encrDES},
	{id: encrNULL},
}

var baselinePRFs = []uint16{
	prfHMACSHA384,
	prfHMACSHA256,
	prfHMACSHA512,
	prfHMACSHA1,
}

var baselineIntegs = []uint16{
	integHMACSHA384,
	integHMACSHA256,
	integHMACSHA512,
	integHMACSHA196,
}

var baselineClassicalKEs = []uint16{
	keECP384,
	keECP256,
	keCurve25519,
	keMODP2048,
	keMODP3072,
	keMODP4096,
	keECP521,
}

var weakClassicalKEs = []uint16{
	keMODP1024,
	keMODP1536,
	keMODP768,
}

var weakPRFs = []uint16{
	prfHMACSHA1,
	prfHMACMD5,
}

var weakIntegs = []uint16{
	integHMACSHA196,
	integHMACMD596,
}
