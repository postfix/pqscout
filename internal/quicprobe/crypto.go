package quicprobe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"math/bits"
)

const (
	quicVersion1 uint32 = 0x00000001
	aeadTagLen          = 16
)

// RFC 9001 Section 5.2 QUIC v1 Initial Salt.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

type packetProtector struct {
	aead    cipher.AEAD
	iv      [12]byte
	hpMask  func(sample []byte) ([5]byte, error)
	largest uint64
	hasRecv bool
}

func hkdfExpandLabel[H hash.Hash](h func() H, secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 2+1+len(fullLabel)+1)
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	info[3+len(fullLabel)] = 0 // empty context
	return hkdf.Expand(h, secret, string(info), length)
}

func deriveInitialProtectors(dcid []byte) (clientProt, serverProt *packetProtector, err error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		return nil, nil, err
	}
	clientSecret, err := hkdfExpandLabel(sha256.New, initialSecret, "client in", 32)
	if err != nil {
		return nil, nil, err
	}
	serverSecret, err := hkdfExpandLabel(sha256.New, initialSecret, "server in", 32)
	if err != nil {
		return nil, nil, err
	}
	clientProt, err = newPacketProtector(tls.TLS_AES_128_GCM_SHA256, clientSecret)
	if err != nil {
		return nil, nil, err
	}
	serverProt, err = newPacketProtector(tls.TLS_AES_128_GCM_SHA256, serverSecret)
	if err != nil {
		return nil, nil, err
	}
	return clientProt, serverProt, nil
}

func newPacketProtector(suite uint16, secret []byte) (*packetProtector, error) {
	var (
		key   []byte
		iv    []byte
		hpKey []byte
		aead  cipher.AEAD
		err   error
	)

	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		key, err = hkdfExpandLabel(sha256.New, secret, "quic key", 16)
		if err != nil {
			return nil, err
		}
		iv, err = hkdfExpandLabel(sha256.New, secret, "quic iv", 12)
		if err != nil {
			return nil, err
		}
		hpKey, err = hkdfExpandLabel(sha256.New, secret, "quic hp", 16)
		if err != nil {
			return nil, err
		}
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err = cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
	case tls.TLS_AES_256_GCM_SHA384:
		key, err = hkdfExpandLabel(sha512.New384, secret, "quic key", 32)
		if err != nil {
			return nil, err
		}
		iv, err = hkdfExpandLabel(sha512.New384, secret, "quic iv", 12)
		if err != nil {
			return nil, err
		}
		hpKey, err = hkdfExpandLabel(sha512.New384, secret, "quic hp", 32)
		if err != nil {
			return nil, err
		}
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err = cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		key, err = hkdfExpandLabel(sha256.New, secret, "quic key", 32)
		if err != nil {
			return nil, err
		}
		iv, err = hkdfExpandLabel(sha256.New, secret, "quic iv", 12)
		if err != nil {
			return nil, err
		}
		hpKey, err = hkdfExpandLabel(sha256.New, secret, "quic hp", 32)
		if err != nil {
			return nil, err
		}
		aead, err = newChaCha20Poly1305(key)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported QUIC TLS 1.3 cipher suite 0x%04x", suite)
	}

	p := &packetProtector{aead: aead}
	copy(p.iv[:], iv)

	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		var k [32]byte
		copy(k[:], hpKey)
		p.hpMask = func(sample []byte) ([5]byte, error) {
			var out [5]byte
			if len(sample) < 16 {
				return out, errors.New("short header protection sample")
			}
			counter := binary.LittleEndian.Uint32(sample[0:4])
			block := chacha20Block(k, counter, sample[4:16])
			copy(out[:], block[:5])
			return out, nil
		}
	} else {
		hpBlock, err := aes.NewCipher(hpKey)
		if err != nil {
			return nil, err
		}
		p.hpMask = func(sample []byte) ([5]byte, error) {
			var out [5]byte
			if len(sample) < 16 {
				return out, errors.New("short header protection sample")
			}
			var enc [16]byte
			hpBlock.Encrypt(enc[:], sample[:16])
			copy(out[:], enc[:5])
			return out, nil
		}
	}

	return p, nil
}

func (p *packetProtector) makeNonce(pn uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], p.iv[:])
	var pnBytes [8]byte
	binary.BigEndian.PutUint64(pnBytes[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBytes[i]
	}
	return nonce
}

// protectLongHeader seals plaintext into a complete QUIC long-header packet and applies header protection.
// headerPrefix must end immediately before the packet number bytes (length field already includes pnLen + len(plaintext) + 16).
func (p *packetProtector) protectLongHeader(headerPrefix []byte, pn uint64, pnLen int, plaintext []byte) ([]byte, error) {
	pnOffset := len(headerPrefix)
	header := make([]byte, pnOffset+pnLen)
	copy(header, headerPrefix)
	header[0] = (header[0] & 0xFC) | byte(pnLen-1)
	for i := 0; i < pnLen; i++ {
		shift := uint((pnLen - 1 - i) * 8)
		header[pnOffset+i] = byte(pn >> shift)
	}

	nonce := p.makeNonce(pn)
	ciphertext := p.aead.Seal(nil, nonce[:], plaintext, header)

	pkt := make([]byte, len(header)+len(ciphertext))
	copy(pkt, header)
	copy(pkt[len(header):], ciphertext)

	sampleOffset := pnOffset + 4
	if sampleOffset+16 > len(pkt) {
		return nil, errors.New("QUIC packet too short for header protection sample")
	}
	mask, err := p.hpMask(pkt[sampleOffset : sampleOffset+16])
	if err != nil {
		return nil, err
	}
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt, nil
}

// unprotectLongHeader removes header protection and decrypts a QUIC long-header packet.
func (p *packetProtector) unprotectLongHeader(raw []byte, pnOffset int) (pn uint64, plaintext []byte, err error) {
	sampleOffset := pnOffset + 4
	if sampleOffset+16 > len(raw) {
		return 0, nil, errors.New("QUIC packet too short for header protection sample")
	}
	pkt := append([]byte(nil), raw...)
	mask, err := p.hpMask(pkt[sampleOffset : sampleOffset+16])
	if err != nil {
		return 0, nil, err
	}
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x03) + 1
	if pnOffset+pnLen+aeadTagLen > len(pkt) {
		return 0, nil, errors.New("QUIC packet truncated inside packet number or tag")
	}
	var truncPN uint64
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
		truncPN = (truncPN << 8) | uint64(pkt[pnOffset+i])
	}

	expected := uint64(0)
	if p.hasRecv {
		expected = p.largest + 1
	}
	fullPN := decodePacketNumber(expected, truncPN, pnLen*8)

	nonce := p.makeNonce(fullPN)
	aad := pkt[:pnOffset+pnLen]
	ciphertext := pkt[pnOffset+pnLen:]
	plaintext, err = p.aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return 0, nil, err
	}
	if !p.hasRecv || fullPN > p.largest {
		p.largest = fullPN
		p.hasRecv = true
	}
	return fullPN, plaintext, nil
}

// RFC 9000 Appendix A.3 packet number reconstruction.
func decodePacketNumber(largestPN, truncatedPN uint64, pnBits int) uint64 {
	expectedPN := largestPN
	pnWin := uint64(1) << uint(pnBits)
	pnHwin := pnWin / 2
	pnMask := pnWin - 1
	candidatePN := (expectedPN &^ pnMask) | truncatedPN
	if candidatePN+pnHwin <= expectedPN && candidatePN < (1<<62)-pnWin {
		return candidatePN + pnWin
	}
	if candidatePN > expectedPN+pnHwin && candidatePN >= pnWin {
		return candidatePN - pnWin
	}
	return candidatePN
}

// --- Pure-Go RFC 8439 ChaCha20-Poly1305 AEAD (zero external dependencies) ---

type chacha20Poly1305AEAD struct {
	key [32]byte
}

func newChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("chacha20poly1305: bad key length")
	}
	a := &chacha20Poly1305AEAD{}
	copy(a.key[:], key)
	return a, nil
}

func (a *chacha20Poly1305AEAD) NonceSize() int { return 12 }
func (a *chacha20Poly1305AEAD) Overhead() int  { return 16 }

func (a *chacha20Poly1305AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 12 {
		panic("chacha20poly1305: bad nonce length")
	}
	otk := chacha20Block(a.key, 0, nonce)
	ciphertext := chacha20XOR(a.key, 1, nonce, plaintext)
	tag := poly1305AEADTag(otk[:32], additionalData, ciphertext)
	ret := append(dst, ciphertext...)
	ret = append(ret, tag[:]...)
	return ret
}

func (a *chacha20Poly1305AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 12 {
		return nil, errors.New("chacha20poly1305: bad nonce length")
	}
	if len(ciphertext) < 16 {
		return nil, errors.New("chacha20poly1305: message authentication failed")
	}
	ct := ciphertext[:len(ciphertext)-16]
	gotTag := ciphertext[len(ciphertext)-16:]
	otk := chacha20Block(a.key, 0, nonce)
	wantTag := poly1305AEADTag(otk[:32], additionalData, ct)
	if subtle.ConstantTimeCompare(gotTag, wantTag[:]) != 1 {
		return nil, errors.New("chacha20poly1305: message authentication failed")
	}
	pt := chacha20XOR(a.key, 1, nonce, ct)
	return append(dst, pt...), nil
}

func quarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key [32]byte, counter uint32, nonce []byte) [64]byte {
	var init [16]uint32
	init[0] = 0x61707865
	init[1] = 0x3320646e
	init[2] = 0x79622d32
	init[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		init[4+i] = binary.LittleEndian.Uint32(key[4*i : 4*i+4])
	}
	init[12] = counter
	init[13] = binary.LittleEndian.Uint32(nonce[0:4])
	init[14] = binary.LittleEndian.Uint32(nonce[4:8])
	init[15] = binary.LittleEndian.Uint32(nonce[8:12])

	work := init
	for i := 0; i < 10; i++ {
		quarterRound(&work, 0, 4, 8, 12)
		quarterRound(&work, 1, 5, 9, 13)
		quarterRound(&work, 2, 6, 10, 14)
		quarterRound(&work, 3, 7, 11, 15)
		quarterRound(&work, 0, 5, 10, 15)
		quarterRound(&work, 1, 6, 11, 12)
		quarterRound(&work, 2, 7, 8, 13)
		quarterRound(&work, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[4*i:4*i+4], work[i]+init[i])
	}
	return out
}

func chacha20XOR(key [32]byte, counter uint32, nonce, in []byte) []byte {
	out := make([]byte, len(in))
	for off := 0; off < len(in); off += 64 {
		blk := chacha20Block(key, counter, nonce)
		counter++
		n := min(64, len(in)-off)
		for i := 0; i < n; i++ {
			out[off+i] = in[off+i] ^ blk[i]
		}
	}
	return out
}

var poly1305P = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 130)
	p.Sub(p, big.NewInt(5))
	return p
}()

func littleEndianBigInt(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}

func poly1305AEADTag(otk, aad, ct []byte) [16]byte {
	var msg []byte
	msg = append(msg, aad...)
	if rem := len(aad) % 16; rem != 0 {
		msg = append(msg, make([]byte, 16-rem)...)
	}
	msg = append(msg, ct...)
	if rem := len(ct) % 16; rem != 0 {
		msg = append(msg, make([]byte, 16-rem)...)
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	msg = append(msg, lens[:]...)

	var rBytes [16]byte
	copy(rBytes[:], otk[0:16])
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252

	r := littleEndianBigInt(rBytes[:])
	s := littleEndianBigInt(otk[16:32])
	acc := new(big.Int)

	for off := 0; off < len(msg); off += 16 {
		end := min(off+16, len(msg))
		chunk := make([]byte, end-off+1)
		copy(chunk, msg[off:end])
		chunk[len(chunk)-1] = 0x01
		acc.Add(acc, littleEndianBigInt(chunk))
		acc.Mul(acc, r)
		acc.Mod(acc, poly1305P)
	}
	acc.Add(acc, s)

	var tag [16]byte
	b := acc.Bytes() // big-endian
	for i := 0; i < 16 && i < len(b); i++ {
		tag[i] = b[len(b)-1-i]
	}
	return tag
}
