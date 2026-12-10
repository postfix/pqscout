package tlsprobe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const (
	tlsRecordHandshake        uint8 = 22
	tlsRecordAlert            uint8 = 21
	tlsRecordChangeCipherSpec uint8 = 20

	tlsHSClientHello       uint8 = 1
	tlsHSServerHello       uint8 = 2
	tlsHSCertificate       uint8 = 11
	tlsHSServerKeyExchange uint8 = 12
	tlsHSCertificateReq    uint8 = 13
	tlsHSServerHelloDone   uint8 = 14

	extServerName          uint16 = 0x0000
	extSupportedGroups     uint16 = 0x000a
	extECPointFormats      uint16 = 0x000b
	extSignatureAlgorithms uint16 = 0x000d
	extSupportedVersions   uint16 = 0x002b
	extKeyShare            uint16 = 0x0033

	maxTLSRecordBytes = 18432
	maxHandshakeBytes = 65536
)

var (
	errRecordTooLarge          = errors.New("tls: record exceeds max size")
	errHandshakeTooLarge       = errors.New("tls: handshake message exceeds max size")
	errMalformedTLS            = errors.New("tls: malformed handshake record")
	errUnsupportedKeyShare     = errors.New("tls: unsupported key_share group")
)

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
var hrrMagicRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// HelloOptions configures a wire-level TLS ClientHello frame.
type HelloOptions struct {
	Version           uint16
	SNI               string
	CipherSuites      []uint16
	NamedGroups       []uint16
	KeyShareGroup     uint16
	EmptyKeyShare     bool
	IncludePQCSigAlgs bool
}

// ServerResponse captures parsed fields from a server's initial TLS response.
type ServerResponse struct {
	HandshakeVersion uint16
	CipherSuite      uint16
	SelectedGroup    uint16
	IsHRR            bool
	AlertLevel       uint8
	AlertDesc        uint8
	RawCerts         [][]byte
}

// SupportsNonEmptyKeyShare reports whether BuildClientHello can synthesize an ephemeral key_share for groupID.
func SupportsNonEmptyKeyShare(groupID uint16) bool {
	switch groupID {
	case 0x11ec, 0x11eb, 0x11ed, // X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
		0x0201, 0x0202, // MLKEM768, MLKEM1024
		0x001d, 0x0017, 0x0018, 0x0019, // X25519, secp256r1, secp384r1, secp521r1
		0x0100, 0x0101, 0x0102, 0x0103, 0x0104: // ffdhe2048..8192
		return true
	default:
		return false
	}
}

// BuildClientHello encodes a single TLS record containing a ClientHello handshake message.
func BuildClientHello(opts HelloOptions) ([]byte, error) {
	if opts.Version < VersionTLS10 || opts.Version > VersionTLS13 {
		return nil, fmt.Errorf("unsupported TLS version 0x%04x", opts.Version)
	}
	if len(opts.CipherSuites) == 0 {
		return nil, errors.New("at least one cipher suite is required")
	}

	legacyVersion := opts.Version
	if opts.Version == VersionTLS13 {
		legacyVersion = VersionTLS12
	}

	var helloBody bytes.Buffer
	writeUint16(&helloBody, legacyVersion)

	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	helloBody.Write(random[:])

	if opts.Version == VersionTLS13 {
		// RFC 8446 Appendix D.4 middlebox compatibility session ID.
		var sessID [32]byte
		if _, err := rand.Read(sessID[:]); err != nil {
			return nil, err
		}
		helloBody.WriteByte(byte(len(sessID)))
		helloBody.Write(sessID[:])
	} else {
		helloBody.WriteByte(0)
	}

	writeUint16(&helloBody, uint16(len(opts.CipherSuites)*2))
	for _, cs := range opts.CipherSuites {
		writeUint16(&helloBody, cs)
	}

	// legacy_compression_methods: [null]
	helloBody.WriteByte(1)
	helloBody.WriteByte(0)

	var exts bytes.Buffer
	if opts.SNI != "" {
		writeSNIExtension(&exts, opts.SNI)
	}
	if len(opts.NamedGroups) > 0 {
		writeSupportedGroupsExtension(&exts, opts.NamedGroups)
	}
	if opts.Version == VersionTLS12 && len(opts.NamedGroups) > 0 {
		// RFC 8422 uncompressed point format.
		writeExtension(&exts, extECPointFormats, []byte{1, 0})
	}
	if opts.Version >= VersionTLS12 {
		writeSignatureAlgorithmsExtension(&exts, opts.Version, opts.IncludePQCSigAlgs)
	}
	if opts.Version == VersionTLS13 {
		writeExtension(&exts, extSupportedVersions, []byte{2, 0x03, 0x04})
		if err := writeKeyShareExtension(&exts, opts.KeyShareGroup, opts.EmptyKeyShare); err != nil {
			return nil, err
		}
	}

	if exts.Len() > 0 {
		writeUint16(&helloBody, uint16(exts.Len()))
		helloBody.Write(exts.Bytes())
	}

	hsLen := helloBody.Len()
	hsMsg := make([]byte, 4+hsLen)
	hsMsg[0] = tlsHSClientHello
	hsMsg[1] = byte(hsLen >> 16)
	hsMsg[2] = byte(hsLen >> 8)
	hsMsg[3] = byte(hsLen)
	copy(hsMsg[4:], helloBody.Bytes())

	// TLSPlaintext record header uses legacy record version 0x0301 for ClientHello compatibility.
	rec := make([]byte, 5+len(hsMsg))
	rec[0] = tlsRecordHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hsMsg)))
	copy(rec[5:], hsMsg)
	return rec, nil
}

func writeUint16(buf *bytes.Buffer, v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	buf.Write(b[:])
}

func writeExtension(buf *bytes.Buffer, extType uint16, payload []byte) {
	writeUint16(buf, extType)
	writeUint16(buf, uint16(len(payload)))
	buf.Write(payload)
}

func writeSNIExtension(buf *bytes.Buffer, sni string) {
	var p bytes.Buffer
	listLen := 1 + 2 + len(sni)
	writeUint16(&p, uint16(listLen))
	p.WriteByte(0x00) // host_name
	writeUint16(&p, uint16(len(sni)))
	p.WriteString(sni)
	writeExtension(buf, extServerName, p.Bytes())
}

func writeSupportedGroupsExtension(buf *bytes.Buffer, groups []uint16) {
	var p bytes.Buffer
	writeUint16(&p, uint16(len(groups)*2))
	for _, g := range groups {
		writeUint16(&p, g)
	}
	writeExtension(buf, extSupportedGroups, p.Bytes())
}

func writeSignatureAlgorithmsExtension(buf *bytes.Buffer, version uint16, includePQC bool) {
	algs := []uint16{
		0x0403, // ecdsa_secp256r1_sha256
		0x0503, // ecdsa_secp384r1_sha384
		0x0603, // ecdsa_secp521r1_sha512
		0x0807, // ed25519
		0x0808, // ed448
		0x0804, // rsa_pss_rsae_sha256
		0x0805, // rsa_pss_rsae_sha384
		0x0806, // rsa_pss_rsae_sha512
		0x0401, // rsa_pkcs1_sha256
		0x0501, // rsa_pkcs1_sha384
		0x0601, // rsa_pkcs1_sha512
	}
	if version == VersionTLS12 {
		algs = append(algs, 0x0201, 0x0203) // rsa_pkcs1_sha1, ecdsa_sha1 for legacy TLS 1.2 servers
	}
	if includePQC {
		algs = append(algs, 0x0904, 0x0905, 0x0906) // FIPS 204 ML-DSA-44/65/87
	}
	var p bytes.Buffer
	writeUint16(&p, uint16(len(algs)*2))
	for _, a := range algs {
		writeUint16(&p, a)
	}
	writeExtension(buf, extSignatureAlgorithms, p.Bytes())
}

func writeKeyShareExtension(buf *bytes.Buffer, keyShareGroup uint16, emptyKeyShare bool) error {
	if keyShareGroup == 0 {
		// Empty client_shares list (RFC 8446 Section 4.2.8).
		writeExtension(buf, extKeyShare, []byte{0x00, 0x00})
		return nil
	}
	_ = emptyKeyShare
	share, err := generateKeyShare(keyShareGroup)
	if err != nil {
		return err
	}
	var p bytes.Buffer
	entryLen := 2 + 2 + len(share)
	writeUint16(&p, uint16(entryLen))
	writeUint16(&p, keyShareGroup)
	writeUint16(&p, uint16(len(share)))
	p.Write(share)
	writeExtension(buf, extKeyShare, p.Bytes())
	return nil
}

func generateKeyShare(groupID uint16) ([]byte, error) {
	switch groupID {
	case 0x11ec: // X25519MLKEM768: MLKEM768_ek || X25519_pub
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		ek := dk.EncapsulationKey().Bytes()
		xPub := xPriv.PublicKey().Bytes()
		out := make([]byte, 0, len(ek)+len(xPub))
		out = append(out, ek...)
		out = append(out, xPub...)
		return out, nil

	case 0x11eb: // SecP256r1MLKEM768: P256_uncompressed || MLKEM768_ek
		pPriv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		pPub := pPriv.PublicKey().Bytes()
		ek := dk.EncapsulationKey().Bytes()
		out := make([]byte, 0, len(pPub)+len(ek))
		out = append(out, pPub...)
		out = append(out, ek...)
		return out, nil

	case 0x11ed: // SecP384r1MLKEM1024: P384_uncompressed || MLKEM1024_ek
		pPriv, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		pPub := pPriv.PublicKey().Bytes()
		ek := dk.EncapsulationKey().Bytes()
		out := make([]byte, 0, len(pPub)+len(ek))
		out = append(out, pPub...)
		out = append(out, ek...)
		return out, nil

	case 0x0201: // MLKEM768
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil

	case 0x0202: // MLKEM1024
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil

	case 0x001d: // X25519
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil

	case 0x0017: // secp256r1
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil

	case 0x0018: // secp384r1
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil

	case 0x0019: // secp521r1
		k, err := ecdh.P521().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil

	case 0x0100, 0x0101, 0x0102, 0x0103, 0x0104:
		return generateFFDHEKeyShare(groupID)

	default:
		return nil, fmt.Errorf("%w: 0x%04x", errUnsupportedKeyShare, groupID)
	}
}

type ffdheParams struct {
	prime     *big.Int
	byteLen   int
	expBitLen int
}

var ffdheGroups = map[uint16]ffdheParams{
	0x0100: {prime: mustHexBigInt(ffdhe2048Hex), byteLen: 256, expBitLen: 256},
	0x0101: {prime: mustHexBigInt(ffdhe3072Hex), byteLen: 384, expBitLen: 256},
	0x0102: {prime: mustHexBigInt(ffdhe4096Hex), byteLen: 512, expBitLen: 256},
	0x0103: {prime: mustHexBigInt(ffdhe6144Hex), byteLen: 768, expBitLen: 384},
	0x0104: {prime: mustHexBigInt(ffdhe8192Hex), byteLen: 1024, expBitLen: 512},
}

func generateFFDHEKeyShare(groupID uint16) ([]byte, error) {
	params, ok := ffdheGroups[groupID]
	if !ok {
		return nil, fmt.Errorf("%w: 0x%04x", errUnsupportedKeyShare, groupID)
	}
	// RFC 7919 exponent in [2, 2^expBitLen).
	limit := new(big.Int).Lsh(big.NewInt(1), uint(params.expBitLen))
	r, err := rand.Int(rand.Reader, new(big.Int).Sub(limit, big.NewInt(2)))
	if err != nil {
		return nil, err
	}
	priv := r.Add(r, big.NewInt(2))
	pub := new(big.Int).Exp(big.NewInt(2), priv, params.prime)
	out := make([]byte, params.byteLen)
	pub.FillBytes(out)
	return out, nil
}

func mustHexBigInt(h string) *big.Int {
	v, ok := new(big.Int).SetString(h, 16)
	if !ok {
		panic("invalid hex prime")
	}
	return v
}

// ReadServerResponse reads bounded TLS records, reassembles fragmented handshake messages,
// and stops immediately after TLS 1.3 ServerHello/HRR or after TLS 1.0-1.2 ServerHello
// (unless needCerts is true, in which case it reads through Certificate and ServerHelloDone).
func ReadServerResponse(r io.Reader, expectedVersion uint16, needCerts bool) (ServerResponse, error) {
	_ = expectedVersion
	var resp ServerResponse
	var hsBuf []byte
	seenServerHello := false
	totalHSRead := 0

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return ServerResponse{}, err
		}
		recType := hdr[0]
		recLen := int(hdr[3])<<8 | int(hdr[4])
		if recLen > maxTLSRecordBytes {
			return ServerResponse{}, fmt.Errorf("%w: %d > %d", errRecordTooLarge, recLen, maxTLSRecordBytes)
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return ServerResponse{}, err
		}

		switch recType {
		case tlsRecordAlert:
			if recLen < 2 {
				return ServerResponse{}, fmt.Errorf("%w: short alert record (%d bytes)", errMalformedTLS, recLen)
			}
			resp.AlertLevel = payload[0]
			resp.AlertDesc = payload[1]
			return resp, nil

		case tlsRecordChangeCipherSpec:
			continue

		case tlsRecordHandshake:
			totalHSRead += len(payload)
			if totalHSRead > maxHandshakeBytes || len(hsBuf)+len(payload) > maxHandshakeBytes {
				return ServerResponse{}, fmt.Errorf("%w: exceeds %d bytes", errHandshakeTooLarge, maxHandshakeBytes)
			}
			hsBuf = append(hsBuf, payload...)

		default:
			return ServerResponse{}, fmt.Errorf("%w: unexpected record type %d", errMalformedTLS, recType)
		}

		for len(hsBuf) >= 4 {
			msgType := hsBuf[0]
			msgLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if 4+msgLen > maxHandshakeBytes {
				return ServerResponse{}, fmt.Errorf("%w: message length %d exceeds %d bytes", errHandshakeTooLarge, 4+msgLen, maxHandshakeBytes)
			}
			if len(hsBuf) < 4+msgLen {
				break
			}
			body := hsBuf[4 : 4+msgLen]
			hsBuf = hsBuf[4+msgLen:]

			switch msgType {
			case tlsHSServerHello:
				if err := parseServerHello(body, &resp); err != nil {
					return ServerResponse{}, err
				}
				seenServerHello = true
				if resp.HandshakeVersion == VersionTLS13 || resp.IsHRR || !needCerts {
					return resp, nil
				}

			case tlsHSCertificate:
				if !seenServerHello {
					return ServerResponse{}, fmt.Errorf("%w: Certificate before ServerHello", errMalformedTLS)
				}
				certs, err := parseCertificateMessage(body)
				if err != nil {
					return ServerResponse{}, err
				}
				resp.RawCerts = certs

			case tlsHSServerKeyExchange, tlsHSCertificateReq:
				if !seenServerHello {
					return ServerResponse{}, fmt.Errorf("%w: handshake message %d before ServerHello", errMalformedTLS, msgType)
				}

			case tlsHSServerHelloDone:
				if !seenServerHello {
					return ServerResponse{}, fmt.Errorf("%w: ServerHelloDone before ServerHello", errMalformedTLS)
				}
				return resp, nil

			default:
				return ServerResponse{}, fmt.Errorf("%w: unexpected handshake message type %d", errMalformedTLS, msgType)
			}
		}
	}
}

func parseServerHello(body []byte, resp *ServerResponse) error {
	// legacy_version(2) + random(32) + session_id_len(1)
	if len(body) < 35 {
		return fmt.Errorf("%w: short ServerHello", errMalformedTLS)
	}
	legacyVersion := binary.BigEndian.Uint16(body[0:2])
	random := body[2:34]
	resp.IsHRR = bytes.Equal(random, hrrMagicRandom)

	pos := 34
	sessLen := int(body[pos])
	pos++
	if pos+sessLen+3 > len(body) {
		return fmt.Errorf("%w: truncated ServerHello session_id", errMalformedTLS)
	}
	pos += sessLen

	resp.CipherSuite = binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2
	// legacy_compression_method
	pos++

	resp.HandshakeVersion = legacyVersion

	if pos == len(body) {
		return nil
	}
	if pos+2 > len(body) {
		return fmt.Errorf("%w: truncated ServerHello extensions length", errMalformedTLS)
	}
	extsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extsLen > len(body) {
		return fmt.Errorf("%w: truncated ServerHello extensions", errMalformedTLS)
	}
	exts := body[pos : pos+extsLen]
	for len(exts) > 0 {
		if len(exts) < 4 {
			return fmt.Errorf("%w: truncated extension header", errMalformedTLS)
		}
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return fmt.Errorf("%w: truncated extension data", errMalformedTLS)
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		switch extType {
		case extSupportedVersions:
			if len(extData) != 2 {
				return fmt.Errorf("%w: invalid supported_versions length %d", errMalformedTLS, len(extData))
			}
			resp.HandshakeVersion = binary.BigEndian.Uint16(extData)

		case extKeyShare:
			if resp.IsHRR {
				if len(extData) != 2 {
					return fmt.Errorf("%w: invalid HRR key_share length %d", errMalformedTLS, len(extData))
				}
				resp.SelectedGroup = binary.BigEndian.Uint16(extData)
			} else {
				if len(extData) < 4 {
					return fmt.Errorf("%w: invalid ServerHello key_share length %d", errMalformedTLS, len(extData))
				}
				resp.SelectedGroup = binary.BigEndian.Uint16(extData[0:2])
			}
		}
	}
	return nil
}

func parseCertificateMessage(body []byte) ([][]byte, error) {
	if len(body) < 3 {
		return nil, fmt.Errorf("%w: short Certificate message", errMalformedTLS)
	}
	totalLen := int(body[0])<<16 | int(body[1])<<8 | int(body[2])
	pos := 3
	if pos+totalLen > len(body) {
		return nil, fmt.Errorf("%w: truncated certificate_list", errMalformedTLS)
	}
	list := body[pos : pos+totalLen]
	var certs [][]byte
	for len(list) > 0 {
		if len(list) < 3 {
			return nil, fmt.Errorf("%w: truncated certificate entry length", errMalformedTLS)
		}
		certLen := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
		list = list[3:]
		if certLen > len(list) {
			return nil, fmt.Errorf("%w: truncated certificate entry", errMalformedTLS)
		}
		der := make([]byte, certLen)
		copy(der, list[:certLen])
		certs = append(certs, der)
		list = list[certLen:]
	}
	return certs, nil
}

// Verified RFC 7919 Appendix A FFDHE primes.
const (
	ffdhe2048Hex = "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695" +
		"a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a" +
		"d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935" +
		"984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a" +
		"bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4" +
		"ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61" +
		"9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005" +
		"c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff"

	ffdhe3072Hex = "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695" +
		"a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a" +
		"d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935" +
		"984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a" +
		"bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4" +
		"ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61" +
		"9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005" +
		"c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b" +
		"bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c" +
		"aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff" +
		"5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e" +
		"0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b66c62e37ffffffffffffffff"

	ffdhe4096Hex = "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695" +
		"a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a" +
		"d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935" +
		"984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a" +
		"bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4" +
		"ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61" +
		"9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005" +
		"c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b" +
		"bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c" +
		"aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff" +
		"5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e" +
		"0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb" +
		"7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a" +
		"7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038" +
		"092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf" +
		"8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e655f6affffffffffffffff"

	ffdhe6144Hex = "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695" +
		"a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a" +
		"d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935" +
		"984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a" +
		"bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4" +
		"ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61" +
		"9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005" +
		"c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b" +
		"bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c" +
		"aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff" +
		"5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e" +
		"0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb" +
		"7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a" +
		"7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038" +
		"092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf" +
		"8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a" +
		"4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c" +
		"b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477" +
		"a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e" +
		"7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992" +
		"eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c" +
		"d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117" +
		"8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69" +
		"62a69526d43161c1a41d570d7938dad4a40e329cd0e40e65ffffffffffffffff"

	ffdhe8192Hex = "ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695" +
		"a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a" +
		"d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935" +
		"984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a" +
		"bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4" +
		"ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61" +
		"9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005" +
		"c58ef1837d1683b2c6f34a26c1b2effa886b4238611fcfdcde355b3b6519035b" +
		"bc34f4def99c023861b46fc9d6e6c9077ad91d2691f7f7ee598cb0fac186d91c" +
		"aefe130985139270b4130c93bc437944f4fd4452e2d74dd364f2e21e71f54bff" +
		"5cae82ab9c9df69ee86d2bc522363a0dabc521979b0deada1dbf9a42d5c4484e" +
		"0abcd06bfa53ddef3c1b20ee3fd59d7c25e41d2b669e1ef16e6f52c3164df4fb" +
		"7930e9e4e58857b6ac7d5f42d69f6d187763cf1d5503400487f55ba57e31cc7a" +
		"7135c886efb4318aed6a1e012d9e6832a907600a918130c46dc778f971ad0038" +
		"092999a333cb8b7a1a1db93d7140003c2a4ecea9f98d0acc0a8291cdcec97dcf" +
		"8ec9b55a7f88a46b4db5a851f44182e1c68a007e5e0dd9020bfd64b645036c7a" +
		"4e677d2c38532a3a23ba4442caf53ea63bb454329b7624c8917bdd64b1c0fd4c" +
		"b38e8c334c701c3acdad0657fccfec719b1f5c3e4e46041f388147fb4cfdb477" +
		"a52471f7a9a96910b855322edb6340d8a00ef092350511e30abec1fff9e3a26e" +
		"7fb29f8c183023c3587e38da0077d9b4763e4e4b94b2bbc194c6651e77caf992" +
		"eeaac0232a281bf6b3a739c1226116820ae8db5847a67cbef9c9091b462d538c" +
		"d72b03746ae77f5e62292c311562a846505dc82db854338ae49f5235c95b9117" +
		"8ccf2dd5cacef403ec9d1810c6272b045b3b71f9dc6b80d63fdd4a8e9adb1e69" +
		"62a69526d43161c1a41d570d7938dad4a40e329ccff46aaa36ad004cf600c838" +
		"1e425a31d951ae64fdb23fcec9509d43687feb69edd1cc5e0b8cc3bdf64b10e" +
		"f86b63142a3ab8829555b2f747c932665cb2c0f1cc01bd70229388839d2af05e" +
		"454504ac78b7582822846c0ba35c35f5c59160cc046fd8251541fc68c9c86b02" +
		"2bb7099876a460e7451a8a93109703fee1c217e6c3826e52c51aa691e0e423cf" +
		"c99e9e31650c1217b624816cdad9a95f9d5b8019488d9c0a0a1fe3075a577e23" +
		"183f81d4a3f2fa4571efc8ce0ba8a4fe8b6855dfe72b0a66eded2fbabfbe58a" +
		"30fafabe1c5d71a87e2f741ef8c1fe86fea6bbfde530677f0d97d11d49f7a84" +
		"43d0822e506a9f4614e011e2a94838ff88cd68c8bb7c5c6424cfffffffffffff" +
		"fff"
)
