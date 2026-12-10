package dtlsprobe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	VersionDTLS10 uint16 = 0xFEFF
	VersionDTLS12 uint16 = 0xFEFD
	VersionDTLS13 uint16 = 0xFEFC

	recordTypeAlert     byte = 21
	recordTypeHandshake byte = 22

	hsClientHello        byte = 1
	hsServerHello        byte = 2
	hsHelloVerifyRequest byte = 3
	hsCertificate        byte = 11
	hsServerHelloDone    byte = 14

	dtlsRecordHdrLen    = 13
	dtlsHandshakeHdrLen = 12
	maxDTLSFragmentLen  = 1050
	maxDTLSDatagramLen  = 65536
)

// RFC 8446 / RFC 9147 HelloRetryRequest special random value.
var hrrMagicRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

var errInvalidDTLSPacket = errors.New("invalid DTLS packet")

type clientHelloOpts struct {
	recordVersion     uint16
	clientVersion     uint16
	supportedVersions []uint16 // if non-empty, adds supported_versions extension (0x002b)
	sni               string
	cookie            []byte
	ciphers           []uint16
	groups            []uint16
	keyShareGroups    []uint16 // if non-empty, adds key_share extension (0x0033)
}

func buildClientHelloBody(opts clientHelloOpts) []byte {
	var body []byte
	body = appendUint16(body, opts.clientVersion)

	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	body = append(body, rnd[:]...)

	body = append(body, 0) // session_id length = 0
	body = append(body, byte(len(opts.cookie)))
	body = append(body, opts.cookie...)

	body = appendUint16(body, uint16(len(opts.ciphers)*2))
	for _, c := range opts.ciphers {
		body = appendUint16(body, c)
	}

	body = append(body, 1, 0) // compression_methods: null

	var exts []byte
	if opts.sni != "" {
		var sniList []byte
		sniList = append(sniList, 0) // host_name
		sniList = appendUint16(sniList, uint16(len(opts.sni)))
		sniList = append(sniList, opts.sni...)
		var sniExt []byte
		sniExt = appendUint16(sniExt, uint16(len(sniList)))
		sniExt = append(sniExt, sniList...)
		exts = appendExt(exts, 0x0000, sniExt)
	}

	if len(opts.groups) > 0 {
		var gExt []byte
		gExt = appendUint16(gExt, uint16(len(opts.groups)*2))
		for _, g := range opts.groups {
			gExt = appendUint16(gExt, g)
		}
		exts = appendExt(exts, 0x000a, gExt)
	}

	// ec_point_formats: uncompressed
	exts = appendExt(exts, 0x000b, []byte{1, 0})

	// signature_algorithms (RFC 8446 / DTLS 1.2 + 1.3 modern + RSA fallback)
	sigAlgs := []uint16{
		0x0403, 0x0503, 0x0603, // ECDSA P-256/384/521
		0x0807, 0x0808,         // Ed25519, Ed448
		0x0804, 0x0805, 0x0806, // RSA-PSS
		0x0401, 0x0501, 0x0601, // RSA PKCS1 SHA2
		0x0201,                 // RSA SHA1 (legacy compat)
	}
	var sigExt []byte
	sigExt = appendUint16(sigExt, uint16(len(sigAlgs)*2))
	for _, sa := range sigAlgs {
		sigExt = appendUint16(sigExt, sa)
	}
	exts = appendExt(exts, 0x000d, sigExt)

	if len(opts.supportedVersions) > 0 {
		var svExt []byte
		svExt = append(svExt, byte(len(opts.supportedVersions)*2))
		for _, v := range opts.supportedVersions {
			svExt = appendUint16(svExt, v)
		}
		exts = appendExt(exts, 0x002b, svExt)
	}

	if len(opts.keyShareGroups) > 0 {
		var shares []byte
		for _, g := range opts.keyShareGroups {
			pub := generateKeyShare(g)
			shares = appendUint16(shares, g)
			shares = appendUint16(shares, uint16(len(pub)))
			shares = append(shares, pub...)
		}
		var ksExt []byte
		ksExt = appendUint16(ksExt, uint16(len(shares)))
		ksExt = append(ksExt, shares...)
		exts = appendExt(exts, 0x0033, ksExt)
	}

	body = appendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	return body
}

// buildDTLSClientHelloRecords fragments a DTLS ClientHello into 1 or more RFC 6347 DTLS records.
func buildDTLSClientHelloRecords(opts clientHelloOpts, msgSeq uint16, startRecSeq uint64) ([][]byte, uint64) {
	body := buildClientHelloBody(opts)
	totalLen := len(body)
	var records [][]byte
	seq := startRecSeq

	for off := 0; off < totalLen; off += maxDTLSFragmentLen {
		end := min(off+maxDTLSFragmentLen, totalLen)
		frag := body[off:end]

		hs := make([]byte, dtlsHandshakeHdrLen+len(frag))
		hs[0] = hsClientHello
		putUint24(hs[1:4], totalLen)
		binary.BigEndian.PutUint16(hs[4:6], msgSeq)
		putUint24(hs[6:9], off)
		putUint24(hs[9:12], len(frag))
		copy(hs[12:], frag)

		rec := wrapDTLSRecord(recordTypeHandshake, opts.recordVersion, 0, seq, hs)
		seq++
		records = append(records, rec)
	}
	return records, seq
}

func wrapDTLSRecord(contentType byte, version, epoch uint16, seq uint64, payload []byte) []byte {
	rec := make([]byte, dtlsRecordHdrLen+len(payload))
	rec[0] = contentType
	binary.BigEndian.PutUint16(rec[1:3], version)
	binary.BigEndian.PutUint16(rec[3:5], epoch)
	rec[5] = byte(seq >> 40)
	rec[6] = byte(seq >> 32)
	rec[7] = byte(seq >> 24)
	rec[8] = byte(seq >> 16)
	rec[9] = byte(seq >> 8)
	rec[10] = byte(seq)
	binary.BigEndian.PutUint16(rec[11:13], uint16(len(payload)))
	copy(rec[13:], payload)
	return rec
}

func generateKeyShare(groupID uint16) []byte {
	switch groupID {
	case 0x001d: // X25519
		if k, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
			return k.PublicKey().Bytes()
		}
		return randBytes(32)
	case 0x0017: // secp256r1
		if k, err := ecdh.P256().GenerateKey(rand.Reader); err == nil {
			return k.PublicKey().Bytes()
		}
		return randBytes(65)
	case 0x0018: // secp384r1
		if k, err := ecdh.P384().GenerateKey(rand.Reader); err == nil {
			return k.PublicKey().Bytes()
		}
		return randBytes(97)
	case 0x11ec: // X25519MLKEM768 = MLKEM768_ek || X25519_pub
		var mlPub []byte
		if dk, err := mlkem.GenerateKey768(); err == nil {
			mlPub = dk.EncapsulationKey().Bytes()
		} else {
			mlPub = randBytes(1184)
		}
		return append(mlPub, generateKeyShare(0x001d)...)
	case 0x11eb: // SecP256r1MLKEM768 = P256_pub || MLKEM768_ek
		var mlPub []byte
		if dk, err := mlkem.GenerateKey768(); err == nil {
			mlPub = dk.EncapsulationKey().Bytes()
		} else {
			mlPub = randBytes(1184)
		}
		return append(generateKeyShare(0x0017), mlPub...)
	case 0x11ed: // SecP384r1MLKEM1024 = P384_pub || MLKEM1024_ek
		var mlPub []byte
		if dk, err := mlkem.GenerateKey1024(); err == nil {
			mlPub = dk.EncapsulationKey().Bytes()
		} else {
			mlPub = randBytes(1568)
		}
		return append(generateKeyShare(0x0018), mlPub...)
	case 0x0201: // MLKEM768
		if dk, err := mlkem.GenerateKey768(); err == nil {
			return dk.EncapsulationKey().Bytes()
		}
		return randBytes(1184)
	case 0x0202: // MLKEM1024
		if dk, err := mlkem.GenerateKey1024(); err == nil {
			return dk.EncapsulationKey().Bytes()
		}
		return randBytes(1568)
	case 0x0200: // MLKEM512
		return randBytes(800)
	default:
		return randBytes(32)
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func appendUint16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func appendExt(dst []byte, extType uint16, data []byte) []byte {
	dst = appendUint16(dst, extType)
	dst = appendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

func putUint24(dst []byte, v int) {
	dst[0] = byte(v >> 16)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v)
}

func getUint24(b []byte) int {
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

type dtlsServerHello struct {
	version     uint16 // negotiated DTLS version (0xFEFC / 0xFEFD / 0xFEFF)
	cipherSuite uint16
	selectedGrp uint16
	isHRR       bool
}

type dtlsMessage struct {
	msgType byte
	seq     uint16
	body    []byte
}

// dtlsReassembler reassembles fragmented plaintext DTLS handshake messages (epoch 0).
type dtlsReassembler struct {
	frags map[uint32]*fragBuf
	done  map[uint32]bool
}

type fragBuf struct {
	msgType  byte
	seq      uint16
	totalLen int
	data     []byte
	filled   []bool
	count    int
}

func newDTLSReassembler() *dtlsReassembler {
	return &dtlsReassembler{
		frags: make(map[uint32]*fragBuf),
		done:  make(map[uint32]bool),
	}
}

// feedDatagram parses all DTLS records in datagram and returns any newly completed handshake messages,
// plus alert code if a fatal alert was seen.
func (r *dtlsReassembler) feedDatagram(datagram []byte) (msgs []dtlsMessage, gotAlert bool, alertDesc byte, sawEncrypted bool, err error) {
	off := 0
	for off < len(datagram) {
		if off+dtlsRecordHdrLen > len(datagram) {
			return msgs, gotAlert, alertDesc, sawEncrypted, fmt.Errorf("%w: truncated record header", errInvalidDTLSPacket)
		}
		contentType := datagram[off]
		// DTLS 1.3 unified short header (0x20..0x3F) indicates encrypted application/handshake record.
		if contentType&0xE0 == 0x20 {
			sawEncrypted = true
			break
		}
		epoch := binary.BigEndian.Uint16(datagram[off+3 : off+5])
		recLen := int(binary.BigEndian.Uint16(datagram[off+11 : off+13]))
		off += dtlsRecordHdrLen
		if off+recLen > len(datagram) {
			return msgs, gotAlert, alertDesc, sawEncrypted, fmt.Errorf("%w: record length exceeds datagram", errInvalidDTLSPacket)
		}
		payload := datagram[off : off+recLen]
		off += recLen

		if epoch > 0 {
			sawEncrypted = true
			continue
		}

		switch contentType {
		case recordTypeAlert:
			if len(payload) >= 2 {
				gotAlert = true
				alertDesc = payload[1]
			}
		case recordTypeHandshake:
			hOff := 0
			for hOff+dtlsHandshakeHdrLen <= len(payload) {
				mType := payload[hOff]
				totalLen := getUint24(payload[hOff+1 : hOff+4])
				seq := binary.BigEndian.Uint16(payload[hOff+4 : hOff+6])
				fragOff := getUint24(payload[hOff+6 : hOff+9])
				fragLen := getUint24(payload[hOff+9 : hOff+12])
				hOff += dtlsHandshakeHdrLen
				if hOff+fragLen > len(payload) || fragOff+fragLen > totalLen || totalLen > maxDTLSDatagramLen {
					return msgs, gotAlert, alertDesc, sawEncrypted, fmt.Errorf("%w: invalid handshake fragment bounds", errInvalidDTLSPacket)
				}
				fragData := payload[hOff : hOff+fragLen]
				hOff += fragLen

				key := uint32(mType)<<16 | uint32(seq)
				if r.done[key] {
					continue
				}
				if totalLen == 0 {
					r.done[key] = true
					msgs = append(msgs, dtlsMessage{msgType: mType, seq: seq})
					continue
				}
				fb, ok := r.frags[key]
				if !ok {
					fb = &fragBuf{
						msgType:  mType,
						seq:      seq,
						totalLen: totalLen,
						data:     make([]byte, totalLen),
						filled:   make([]bool, totalLen),
					}
					r.frags[key] = fb
				}
				for i := 0; i < fragLen; i++ {
					idx := fragOff + i
					if idx < fb.totalLen && !fb.filled[idx] {
						fb.data[idx] = fragData[i]
						fb.filled[idx] = true
						fb.count++
					}
				}
				if fb.count == fb.totalLen {
					r.done[key] = true
					delete(r.frags, key)
					msgs = append(msgs, dtlsMessage{msgType: fb.msgType, seq: fb.seq, body: fb.data})
				}
			}
		}
	}
	return msgs, gotAlert, alertDesc, sawEncrypted, nil
}

func parseHelloVerifyRequest(body []byte) ([]byte, error) {
	if len(body) < 3 {
		return nil, fmt.Errorf("%w: short HelloVerifyRequest", errInvalidDTLSPacket)
	}
	cLen := int(body[2])
	if 3+cLen > len(body) {
		return nil, fmt.Errorf("%w: truncated HelloVerifyRequest cookie", errInvalidDTLSPacket)
	}
	return append([]byte(nil), body[3:3+cLen]...), nil
}

func parseServerHello(body []byte) (dtlsServerHello, error) {
	if len(body) < 38 {
		return dtlsServerHello{}, fmt.Errorf("%w: short ServerHello", errInvalidDTLSPacket)
	}
	sh := dtlsServerHello{
		version: binary.BigEndian.Uint16(body[0:2]),
		isHRR:   bytes.Equal(body[2:34], hrrMagicRandom[:]),
	}
	sidLen := int(body[34])
	off := 35 + sidLen
	if off+3 > len(body) {
		return dtlsServerHello{}, fmt.Errorf("%w: truncated ServerHello cipher", errInvalidDTLSPacket)
	}
	sh.cipherSuite = binary.BigEndian.Uint16(body[off : off+2])
	off += 3 // cipher (2) + compression (1)
	if off+2 <= len(body) {
		extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		end := min(off+extTotal, len(body))
		for off+4 <= end {
			extType := binary.BigEndian.Uint16(body[off : off+2])
			extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
			off += 4
			if off+extLen > end {
				break
			}
			extData := body[off : off+extLen]
			off += extLen
			switch extType {
			case 0x002b: // supported_versions
				if len(extData) >= 2 {
					sh.version = binary.BigEndian.Uint16(extData[0:2])
				}
			case 0x0033: // key_share
				if len(extData) >= 2 {
					sh.selectedGrp = binary.BigEndian.Uint16(extData[0:2])
				}
			}
		}
	}
	return sh, nil
}

func parseCertificateList(body []byte) ([][]byte, error) {
	if len(body) < 3 {
		return nil, fmt.Errorf("%w: short Certificate message", errInvalidDTLSPacket)
	}
	listLen := getUint24(body[0:3])
	if 3+listLen > len(body) {
		return nil, fmt.Errorf("%w: truncated Certificate list", errInvalidDTLSPacket)
	}
	off := 3
	end := 3 + listLen
	var certs [][]byte
	for off+3 <= end {
		cLen := getUint24(body[off : off+3])
		off += 3
		if cLen == 0 || off+cLen > end {
			return nil, fmt.Errorf("%w: invalid certificate entry length", errInvalidDTLSPacket)
		}
		certs = append(certs, append([]byte(nil), body[off:off+cLen]...))
		off += cLen
	}
	return certs, nil
}

func dtlsVersionName(v uint16) string {
	switch v {
	case VersionDTLS13:
		return "DTLS 1.3"
	case VersionDTLS12:
		return "DTLS 1.2"
	case VersionDTLS10:
		return "DTLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func dtlsToTLSEquivalentVersion(v uint16) string {
	switch v {
	case VersionDTLS13:
		return "TLS 1.3"
	case VersionDTLS12:
		return "TLS 1.2"
	case VersionDTLS10:
		return "TLS 1.1"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
