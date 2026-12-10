package ikeprobe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

type proposalSpec struct {
	encrs    []encrSpec
	prfs     []uint16
	integs   []uint16 // omitted automatically for AEAD proposals
	kes      []uint16
	addke1   []uint16 // optional RFC 9370 ADDKE1 transforms
	isAEAD   bool
}

type ikev2InitOpts struct {
	spiI            [8]byte
	proposals       []proposalSpec
	keGroup         uint16
	cookie          []byte
	includeIntExch  bool
	includeUsePPK   bool
}

type parsedNotify struct {
	msgType uint16
	data    []byte
}

type ikev2Response struct {
	spiI             [8]byte
	spiR             [8]byte
	version          byte
	exchangeType     byte
	flags            byte
	proposal         *model.IKEProposalInfo
	notifies         []parsedNotify
	vendorIDs        []string
	hasSA            bool
	cookie           []byte
	invalidKEGroup   uint16
	hasInvalidKE     bool
	noProposalChosen bool
	intermediateExch bool
	usePPK           bool
}

var errInvalidIKEPacket = errors.New("invalid IKE packet")

func randomSPI() [8]byte {
	var spi [8]byte
	_, _ = rand.Read(spi[:])
	// Ensure non-zero SPI per RFC 7296 §3.1.
	if spi == ([8]byte{}) {
		spi[0] = 0x01
	}
	return spi
}

// buildKEPublicData returns valid-sized public key material for the offered IKEv2 KE group.
func buildKEPublicData(groupID uint16) []byte {
	switch groupID {
	case keCurve25519:
		if k, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
			return k.PublicKey().Bytes()
		}
		return randomNonZeroBytes(32)
	case keECP256:
		if k, err := ecdh.P256().GenerateKey(rand.Reader); err == nil {
			b := k.PublicKey().Bytes() // 0x04 || X (32) || Y (32)
			if len(b) == 65 && b[0] == 0x04 {
				return b[1:]
			}
		}
		return randomNonZeroBytes(64)
	case keECP384:
		if k, err := ecdh.P384().GenerateKey(rand.Reader); err == nil {
			b := k.PublicKey().Bytes()
			if len(b) == 97 && b[0] == 0x04 {
				return b[1:]
			}
		}
		return randomNonZeroBytes(96)
	case keECP521:
		if k, err := ecdh.P521().GenerateKey(rand.Reader); err == nil {
			b := k.PublicKey().Bytes()
			if len(b) == 133 && b[0] == 0x04 {
				return b[1:]
			}
		}
		return randomNonZeroBytes(132)
	case keCurve448:
		return randomNonZeroBytes(56)
	case keMODP768:
		return randomNonZeroBytes(96)
	case keMODP1024:
		return randomNonZeroBytes(128)
	case keMODP1536:
		return randomNonZeroBytes(192)
	case keMODP2048:
		return randomNonZeroBytes(256)
	case keMODP3072:
		return randomNonZeroBytes(384)
	case keMODP4096:
		return randomNonZeroBytes(512)
	case keMLKEM512:
		return randomNonZeroBytes(800)
	case keMLKEM768:
		if dk, err := mlkem.GenerateKey768(); err == nil {
			return dk.EncapsulationKey().Bytes()
		}
		return randomNonZeroBytes(1184)
	case keMLKEM1024:
		if dk, err := mlkem.GenerateKey1024(); err == nil {
			return dk.EncapsulationKey().Bytes()
		}
		return randomNonZeroBytes(1568)
	default:
		return randomNonZeroBytes(64)
	}
}

func randomNonZeroBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	if n > 0 {
		// Ensure MSB is 0 (strictly < prime modulus p for MODP groups) and LSB is non-zero.
		b[0] &= 0x7F
		b[0] |= 0x40
		b[n-1] |= 0x01
	}
	return b
}

type wirePayload struct {
	pType byte
	body  []byte
}

// BuildIKEv2SAInit constructs a valid RFC 7296 / RFC 9370 IKE_SA_INIT request packet.
func buildIKEv2SAInit(opts ikev2InitOpts) []byte {
	var payloads []wirePayload

	if len(opts.cookie) > 0 {
		payloads = append(payloads, wirePayload{
			pType: payloadNotify,
			body:  buildNotifyBody(notifyCookie, opts.cookie),
		})
	}

	payloads = append(payloads, wirePayload{
		pType: payloadSA,
		body:  buildSABody(opts.proposals),
	})

	keData := buildKEPublicData(opts.keGroup)
	keBody := make([]byte, 4+len(keData))
	binary.BigEndian.PutUint16(keBody[0:2], opts.keGroup)
	copy(keBody[4:], keData)
	payloads = append(payloads, wirePayload{
		pType: payloadKE,
		body:  keBody,
	})

	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	payloads = append(payloads, wirePayload{
		pType: payloadNonce,
		body:  nonce,
	})

	if opts.includeIntExch {
		payloads = append(payloads, wirePayload{
			pType: payloadNotify,
			body:  buildNotifyBody(notifyIntermediateExchangeSupport, nil),
		})
	}
	if opts.includeUsePPK {
		payloads = append(payloads, wirePayload{
			pType: payloadNotify,
			body:  buildNotifyBody(notifyUsePPK, nil),
		})
	}

	return assembleIKEPacket(opts.spiI, [8]byte{}, ikeVersion2, exchangeIKESAInit, flagInitiator, 0, payloads)
}

func buildNotifyBody(msgType uint16, data []byte) []byte {
	buf := make([]byte, 4+len(data))
	buf[0] = 0 // Protocol ID = 0
	buf[1] = 0 // SPI size = 0
	binary.BigEndian.PutUint16(buf[2:4], msgType)
	copy(buf[4:], data)
	return buf
}

func buildSABody(proposals []proposalSpec) []byte {
	var out []byte
	for i, prop := range proposals {
		isLast := i == len(proposals)-1
		propBytes := buildProposal(byte(i+1), prop, isLast)
		out = append(out, propBytes...)
	}
	return out
}

func buildProposal(num byte, prop proposalSpec, isLast bool) []byte {
	type rawTransform struct {
		tType   byte
		tID     uint16
		keyBits int
	}
	var transforms []rawTransform
	for _, e := range prop.encrs {
		transforms = append(transforms, rawTransform{tType: transformTypeEncr, tID: e.id, keyBits: e.keyBits})
	}
	for _, p := range prop.prfs {
		transforms = append(transforms, rawTransform{tType: transformTypePRF, tID: p})
	}
	if !prop.isAEAD {
		for _, ig := range prop.integs {
			transforms = append(transforms, rawTransform{tType: transformTypeInteg, tID: ig})
		}
	}
	for _, ke := range prop.kes {
		transforms = append(transforms, rawTransform{tType: transformTypeKE, tID: ke})
	}
	for _, ake := range prop.addke1 {
		transforms = append(transforms, rawTransform{tType: transformTypeADDKE1, tID: ake})
	}

	var tBytes []byte
	for i, tr := range transforms {
		lastFlag := byte(3) // more transforms
		if i == len(transforms)-1 {
			lastFlag = 0
		}
		tLen := 8
		if tr.keyBits > 0 {
			tLen += 4
		}
		tb := make([]byte, tLen)
		tb[0] = lastFlag
		tb[1] = 0
		binary.BigEndian.PutUint16(tb[2:4], uint16(tLen))
		tb[4] = tr.tType
		tb[5] = 0
		binary.BigEndian.PutUint16(tb[6:8], tr.tID)
		if tr.keyBits > 0 {
			binary.BigEndian.PutUint16(tb[8:10], 0x8000|attrKeyLength)
			binary.BigEndian.PutUint16(tb[10:12], uint16(tr.keyBits))
		}
		tBytes = append(tBytes, tb...)
	}

	propLen := 8 + len(tBytes)
	pb := make([]byte, propLen)
	if !isLast {
		pb[0] = 2 // more proposals
	}
	pb[1] = 0
	binary.BigEndian.PutUint16(pb[2:4], uint16(propLen))
	pb[4] = num
	pb[5] = 1 // Protocol ID = IKE
	pb[6] = 0 // SPI Size = 0
	pb[7] = byte(len(transforms))
	copy(pb[8:], tBytes)
	return pb
}

func assembleIKEPacket(spiI, spiR [8]byte, version, exchange, flags byte, msgID uint32, payloads []wirePayload) []byte {
	totalLen := ikeHeaderLen
	for _, p := range payloads {
		totalLen += 4 + len(p.body)
	}
	pkt := make([]byte, totalLen)
	copy(pkt[0:8], spiI[:])
	copy(pkt[8:16], spiR[:])
	if len(payloads) > 0 {
		pkt[16] = payloads[0].pType
	}
	pkt[17] = version
	pkt[18] = exchange
	pkt[19] = flags
	binary.BigEndian.PutUint32(pkt[20:24], msgID)
	binary.BigEndian.PutUint32(pkt[24:28], uint32(totalLen))

	off := ikeHeaderLen
	for i, p := range payloads {
		var next byte
		if i+1 < len(payloads) {
			next = payloads[i+1].pType
		}
		pLen := 4 + len(p.body)
		pkt[off] = next
		pkt[off+1] = 0
		binary.BigEndian.PutUint16(pkt[off+2:off+4], uint16(pLen))
		copy(pkt[off+4:off+pLen], p.body)
		off += pLen
	}
	return pkt
}

// buildIKEv1MainMode constructs a minimal RFC 2409 IKEv1 Main Mode SA request to detect legacy IKEv1 support.
func buildIKEv1MainMode(spiI [8]byte) []byte {
	type v1Transform struct {
		encr    uint16
		keyBits uint16
		hash    uint16
		group   uint16
	}
	// Cover modern and legacy IKEv1 VPN gateway policies (Cisco, Palo Alto, Fortinet, strongSwan).
	transforms := []v1Transform{
		{encr: 7, keyBits: 256, hash: 4, group: 14}, // AES-256-CBC / SHA2-256 / MODP-2048
		{encr: 7, keyBits: 128, hash: 2, group: 14}, // AES-128-CBC / SHA1 / MODP-2048
		{encr: 7, keyBits: 128, hash: 2, group: 2},  // AES-128-CBC / SHA1 / MODP-1024
		{encr: 5, keyBits: 0, hash: 2, group: 2},    // 3DES-CBC / SHA1 / MODP-1024
	}

	var tBuf []byte
	for i, tr := range transforms {
		var attrs []byte
		appendTV := func(aType, val uint16) {
			var b [4]byte
			binary.BigEndian.PutUint16(b[0:2], 0x8000|aType)
			binary.BigEndian.PutUint16(b[2:4], val)
			attrs = append(attrs, b[:]...)
		}
		appendTV(1, tr.encr) // Encryption
		if tr.keyBits > 0 {
			appendTV(14, tr.keyBits) // Key Length
		}
		appendTV(2, tr.hash)  // Hash
		appendTV(3, 1)        // Auth: Pre-Shared Key
		appendTV(4, tr.group) // Group Description
		appendTV(11, 1)       // Life Type: Seconds
		appendTV(12, 28800)   // Life Duration

		tLen := 8 + len(attrs)
		tb := make([]byte, tLen)
		if i < len(transforms)-1 {
			tb[0] = 3 // next payload: transform
		}
		binary.BigEndian.PutUint16(tb[2:4], uint16(tLen))
		tb[4] = byte(i + 1) // Transform Number
		tb[5] = 1           // Transform ID = KEY_IKE
		copy(tb[8:], attrs)
		tBuf = append(tBuf, tb...)
	}

	// Proposal payload (8-byte header + transforms)
	propLen := 8 + len(tBuf)
	prop := make([]byte, propLen)
	prop[0] = 0 // last proposal
	binary.BigEndian.PutUint16(prop[2:4], uint16(propLen))
	prop[4] = 1 // Proposal #1
	prop[5] = 1 // Protocol ID = PROTO_ISAKMP
	prop[6] = 0 // SPI Size = 0
	prop[7] = byte(len(transforms))
	copy(prop[8:], tBuf)

	// SA body = DOI (4 bytes = 1) + Situation (4 bytes = 1) + Proposal
	saBody := make([]byte, 8+len(prop))
	binary.BigEndian.PutUint32(saBody[0:4], 1) // IPsec DOI
	binary.BigEndian.PutUint32(saBody[4:8], 1) // SIT_IDENTITY_ONLY
	copy(saBody[8:], prop)

	return assembleIKEPacket(spiI, [8]byte{}, ikeVersion1, exchangeIKEv1MainMode, 0, 0, []wirePayload{
		{pType: ikev1PayloadSA, body: saBody},
	})
}

// wrapNATTPacket prepends the 4-byte Non-ESP marker required on UDP/4500 (RFC 3948).
func wrapNATTPacket(pkt []byte, natT bool) []byte {
	if !natT {
		return pkt
	}
	out := make([]byte, nattMarkerLen+len(pkt))
	copy(out[nattMarkerLen:], pkt)
	return out
}

// unwrapNATTPacket strips the 4-byte Non-ESP marker when NAT-T is active.
func unwrapNATTPacket(raw []byte, natT bool) ([]byte, error) {
	if !natT {
		return raw, nil
	}
	if len(raw) < nattMarkerLen+ikeHeaderLen {
		return nil, fmt.Errorf("%w: short NAT-T packet (%d bytes)", errInvalidIKEPacket, len(raw))
	}
	if raw[0] != 0 || raw[1] != 0 || raw[2] != 0 || raw[3] != 0 {
		return nil, fmt.Errorf("%w: non-zero NAT-T non-ESP marker", errInvalidIKEPacket)
	}
	return raw[nattMarkerLen:], nil
}

// parseIKEv2Response parses an IKEv2 response datagram and verifies the initiator SPI matches expectedSPI.
func parseIKEv2Response(pkt []byte, expectedSPI [8]byte) (*ikev2Response, error) {
	if len(pkt) < ikeHeaderLen {
		return nil, fmt.Errorf("%w: packet shorter than 28-byte IKE header", errInvalidIKEPacket)
	}
	if !bytes.Equal(pkt[0:8], expectedSPI[:]) {
		return nil, fmt.Errorf("%w: initiator SPI mismatch", errInvalidIKEPacket)
	}

	declaredLen := int(binary.BigEndian.Uint32(pkt[24:28]))
	if declaredLen < ikeHeaderLen || declaredLen > len(pkt) {
		return nil, fmt.Errorf("%w: invalid declared length %d (packet %d bytes)", errInvalidIKEPacket, declaredLen, len(pkt))
	}
	pkt = pkt[:declaredLen]

	resp := &ikev2Response{
		version:      pkt[17],
		exchangeType: pkt[18],
		flags:        pkt[19],
	}
	copy(resp.spiI[:], pkt[0:8])
	copy(resp.spiR[:], pkt[8:16])

	if resp.version != ikeVersion2 {
		return resp, fmt.Errorf("%w: unexpected IKE version 0x%02x", errInvalidIKEPacket, resp.version)
	}

	nextPayload := pkt[16]
	off := ikeHeaderLen
	for nextPayload != payloadNone && off < len(pkt) {
		if off+4 > len(pkt) {
			return nil, fmt.Errorf("%w: truncated payload header", errInvalidIKEPacket)
		}
		curType := nextPayload
		nextPayload = pkt[off]
		pLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if pLen < 4 || off+pLen > len(pkt) {
			return nil, fmt.Errorf("%w: invalid payload length %d", errInvalidIKEPacket, pLen)
		}
		body := pkt[off+4 : off+pLen]
		off += pLen

		switch curType {
		case payloadSA:
			resp.hasSA = true
			if prop, err := parseChosenProposal(body); err == nil {
				resp.proposal = prop
			}
		case payloadNotify:
			if len(body) >= 4 {
				spiSize := int(body[1])
				msgType := binary.BigEndian.Uint16(body[2:4])
				dataOff := 4 + spiSize
				var data []byte
				if dataOff <= len(body) {
					data = append([]byte(nil), body[dataOff:]...)
				}
				resp.notifies = append(resp.notifies, parsedNotify{msgType: msgType, data: data})
				switch msgType {
				case notifyNoProposalChosen:
					resp.noProposalChosen = true
				case notifyInvalidKEPayload:
					if len(data) >= 2 {
						resp.invalidKEGroup = binary.BigEndian.Uint16(data[0:2])
						resp.hasInvalidKE = true
					}
				case notifyCookie:
					if len(data) > 0 {
						resp.cookie = data
					}
				case notifyIntermediateExchangeSupport:
					resp.intermediateExch = true
				case notifyUsePPK, notifyUsePPKInt:
					resp.usePPK = true
				}
			}
		case payloadVendorID:
			if len(body) > 0 {
				resp.vendorIDs = append(resp.vendorIDs, formatVendorID(body))
			}
		}
	}

	return resp, nil
}

// isValidIKEv1Response returns true if pkt is a syntactically valid IKEv1 (major=1) reply with matching initiator cookie.
func isValidIKEv1Response(pkt []byte, expectedSPI [8]byte) bool {
	if len(pkt) < ikeHeaderLen {
		return false
	}
	if !bytes.Equal(pkt[0:8], expectedSPI[:]) {
		return false
	}
	// Major version (upper nibble) must be 1 (IKEv1). An IKEv2 responder sending INVALID_MAJOR_VERSION uses 0x20.
	if pkt[17]>>4 != 1 {
		return false
	}
	declaredLen := int(binary.BigEndian.Uint32(pkt[24:28]))
	return declaredLen >= ikeHeaderLen && declaredLen <= len(pkt)
}

func parseChosenProposal(saBody []byte) (*model.IKEProposalInfo, error) {
	if len(saBody) < 8 {
		return nil, fmt.Errorf("%w: truncated SA proposal", errInvalidIKEPacket)
	}
	propLen := int(binary.BigEndian.Uint16(saBody[2:4]))
	if propLen < 8 || propLen > len(saBody) {
		return nil, fmt.Errorf("%w: invalid proposal length %d", errInvalidIKEPacket, propLen)
	}
	spiSize := int(saBody[6])
	numTransforms := int(saBody[7])
	off := 8 + spiSize
	if off > propLen {
		return nil, fmt.Errorf("%w: proposal SPI exceeds length", errInvalidIKEPacket)
	}

	prop := &model.IKEProposalInfo{}
	for i := 0; i < numTransforms && off < propLen; i++ {
		if off+8 > propLen {
			return nil, fmt.Errorf("%w: truncated transform header", errInvalidIKEPacket)
		}
		tLen := int(binary.BigEndian.Uint16(saBody[off+2 : off+4]))
		if tLen < 8 || off+tLen > propLen {
			return nil, fmt.Errorf("%w: invalid transform length %d", errInvalidIKEPacket, tLen)
		}
		tType := saBody[off+4]
		tID := binary.BigEndian.Uint16(saBody[off+6 : off+8])
		keyBits := parseTransformKeyBits(saBody[off+8 : off+tLen])
		off += tLen

		switch {
		case tType == transformTypeEncr:
			prop.Encryption = LookupEncryption(tID, keyBits)
		case tType == transformTypePRF:
			info := LookupPRF(tID)
			prop.PRF = &info
		case tType == transformTypeInteg:
			if tID != integNone {
				info := LookupIntegrity(tID)
				prop.Integrity = &info
			}
		case tType == transformTypeKE:
			prop.KeyExchange = LookupKeyExchange(tID)
		case tType >= transformTypeADDKE1 && tType <= transformTypeADDKE7:
			if tID != keNone {
				prop.AdditionalKE = append(prop.AdditionalKE, LookupKeyExchange(tID))
			}
		}
	}
	return prop, nil
}

func parseTransformKeyBits(attrs []byte) int {
	off := 0
	for off+4 <= len(attrs) {
		rawType := binary.BigEndian.Uint16(attrs[off : off+2])
		isTV := (rawType & 0x8000) != 0
		aType := rawType & 0x7FFF
		if isTV {
			val := binary.BigEndian.Uint16(attrs[off+2 : off+4])
			if aType == attrKeyLength {
				return int(val)
			}
			off += 4
		} else {
			aLen := int(binary.BigEndian.Uint16(attrs[off+2 : off+4]))
			if off+4+aLen > len(attrs) {
				break
			}
			off += 4 + aLen
		}
	}
	return 0
}

var knownVendorIDPrefixes = []struct {
	prefix []byte
	label  string
}{
	{[]byte{0x88, 0x2f, 0xe5, 0x6d, 0x6f, 0xd2, 0x0d, 0xbc}, "strongSwan"},
	{[]byte{0x12, 0xf5, 0xf2, 0x8c, 0x45, 0x71, 0x68, 0xa9}, "Cisco Unity"},
	{[]byte{0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9}, "DPD (RFC 3706)"},
	{[]byte{0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45}, "NAT-T (RFC 3947)"},
	{[]byte{0x82, 0x99, 0x03, 0x17, 0x57, 0xa3, 0x60, 0x82}, "Fortinet"},
}

func formatVendorID(raw []byte) string {
	for _, kv := range knownVendorIDPrefixes {
		if bytes.HasPrefix(raw, kv.prefix) {
			return kv.label
		}
	}
	// Print printable ASCII vendor strings directly if short and safe.
	if len(raw) >= 4 && len(raw) <= 48 {
		printable := true
		for _, b := range raw {
			if b < 0x20 || b > 0x7e {
				printable = false
				break
			}
		}
		if printable {
			return strings.TrimSpace(string(raw))
		}
	}
	if len(raw) > 16 {
		return hex.EncodeToString(raw[:16]) + "..."
	}
	return hex.EncodeToString(raw)
}
