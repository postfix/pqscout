package sshprobe

import (
	"bufio"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

const (
	clientBanner       = "SSH-2.0-pqscout_1.0\r\n"
	maxPreBannerLines  = 32
	maxBannerLineBytes = 4096
	maxSSHPacketBytes  = 262144
	maxSkippedPackets  = 64

	sshMsgDisconnect    byte = 1
	sshMsgIgnore        byte = 2
	sshMsgUnimplemented byte = 3
	sshMsgDebug         byte = 4
	sshMsgKexInit       byte = 20
	sshMsgKexECDHInit   byte = 30
	sshMsgKexReply      byte = 31
)

var (
	errBannerTooManyLines = errors.New("ssh: too many pre-banner lines")
	errBannerLineTooLong  = errors.New("ssh: banner line exceeds max length")
	errInvalidBanner      = errors.New("ssh: invalid identification banner")
	errPacketTooLarge     = errors.New("ssh: packet exceeds max size")
	errInvalidPacket      = errors.New("ssh: malformed binary packet")
	errTooManyIgnored     = errors.New("ssh: too many consecutive ignore/debug packets")
	errKexRejected        = errors.New("ssh: key exchange rejected by server")
)

var phase2KEXOrder = []string{
	"mlkem1024nistp384-sha384",
	"mlkem768x25519-sha256",
	"mlkem768nistp256-sha256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"diffie-hellman-group16-sha512",
	"diffie-hellman-group14-sha256",
	"diffie-hellman-group14-sha1",
}

var (
	dhGroup14Prime = mustBigIntHex(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
			"15728E5A8AACAA68FFFFFFFFFFFFFFFF",
	)
	dhGroup16Prime = mustBigIntHex(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
			"15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64" +
			"ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
			"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B" +
			"F12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
			"BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31" +
			"43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7" +
			"88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA" +
			"2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6" +
			"287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED" +
			"1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9" +
			"93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199" +
			"FFFFFFFFFFFFFFFF",
	)
)

func mustBigIntHex(h string) *big.Int {
	v, ok := new(big.Int).SetString(h, 16)
	if !ok {
		panic("invalid hex prime")
	}
	return v
}

type kexInitMsg struct {
	Cookie         [16]byte
	KexAlgorithms  []string
	HostKeyAlgs    []string
	CiphersC2S     []string
	CiphersS2C     []string
	MACsC2S        []string
	MACsS2C        []string
	CompressionC2S []string
	CompressionS2C []string
	LanguagesC2S   []string
	LanguagesS2C   []string
	FirstKexFollow bool
	Reserved       uint32
}

// exchangeBanner sends the client SSH-2.0 identification string and reads
// up to maxPreBannerLines pre-banner lines until the server's "SSH-" line.
// The same *bufio.Reader must be used for subsequent binary packet reads so no
// buffered bytes after the banner newline are lost.
func exchangeBanner(rw io.ReadWriter) (string, *bufio.Reader, error) {
	if _, err := io.WriteString(rw, clientBanner); err != nil {
		return "", nil, err
	}
	br := bufio.NewReaderSize(rw, maxBannerLineBytes)
	for i := 0; i <= maxPreBannerLines; i++ {
		line, err := readBoundedLine(br, maxBannerLineBytes)
		if err != nil {
			return "", nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			return line, br, nil
		}
		if i == maxPreBannerLines {
			return "", nil, errBannerTooManyLines
		}
	}
	return "", nil, errBannerTooManyLines
}

func readBoundedLine(br *bufio.Reader, maxBytes int) (string, error) {
	buf := make([]byte, 0, 128)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if len(buf)+1 > maxBytes {
			return "", errBannerLineTooLong
		}
		if b == '\n' {
			if len(buf) > 0 && buf[len(buf)-1] == '\r' {
				buf = buf[:len(buf)-1]
			}
			return string(buf), nil
		}
		buf = append(buf, b)
	}
}

func readPacket(r io.Reader) ([]byte, error) {
	skipped := 0
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		pktLen := binary.BigEndian.Uint32(hdr[:])
		if pktLen > maxSSHPacketBytes {
			return nil, fmt.Errorf("%w: %d > %d", errPacketTooLarge, pktLen, maxSSHPacketBytes)
		}
		if pktLen < 2 {
			return nil, fmt.Errorf("%w: packet length %d", errInvalidPacket, pktLen)
		}
		body := make([]byte, pktLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		padLen := int(body[0])
		if 1+padLen >= int(pktLen) {
			return nil, fmt.Errorf("%w: invalid padding length %d for packet %d", errInvalidPacket, padLen, pktLen)
		}
		payload := body[1 : int(pktLen)-padLen]
		if len(payload) == 0 {
			return nil, fmt.Errorf("%w: empty payload", errInvalidPacket)
		}
		if payload[0] == sshMsgIgnore || payload[0] == sshMsgDebug {
			skipped++
			if skipped > maxSkippedPackets {
				return nil, errTooManyIgnored
			}
			continue
		}
		return payload, nil
	}
}

func writePacket(w io.Writer, payload []byte) error {
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	if 5+len(payload)+padLen < 16 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	if pktLen > maxSSHPacketBytes {
		return fmt.Errorf("%w: %d > %d", errPacketTooLarge, pktLen, maxSSHPacketBytes)
	}
	buf := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(buf[0:4], pktLen)
	buf[4] = byte(padLen)
	copy(buf[5:], payload)
	if _, err := rand.Read(buf[5+len(payload):]); err != nil {
		return err
	}
	_, err := w.Write(buf)
	return err
}

func isPseudoKEXAlgorithm(name string) bool {
	switch name {
	case "ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com":
		return true
	default:
		return false
	}
}

func filterPseudoKEX(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if item == "" || isPseudoKEXAlgorithm(item) {
			continue
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseKexInit(payload []byte) (kexInitMsg, error) {
	var msg kexInitMsg
	if len(payload) < 1+16+10*4+1+4 || payload[0] != sshMsgKexInit {
		return msg, fmt.Errorf("%w: invalid SSH_MSG_KEXINIT", errInvalidPacket)
	}
	copy(msg.Cookie[:], payload[1:17])
	cur := payload[17:]

	readList := func(filterPseudo bool) ([]string, error) {
		raw, rest, err := readSSHString(cur)
		if err != nil {
			return nil, err
		}
		cur = rest
		if len(raw) == 0 {
			return nil, nil
		}
		parts := strings.Split(string(raw), ",")
		if filterPseudo {
			return filterPseudoKEX(parts), nil
		}
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p != "" {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return nil, nil
		}
		return out, nil
	}

	var err error
	if msg.KexAlgorithms, err = readList(true); err != nil {
		return msg, err
	}
	if msg.HostKeyAlgs, err = readList(false); err != nil {
		return msg, err
	}
	if msg.CiphersC2S, err = readList(false); err != nil {
		return msg, err
	}
	if msg.CiphersS2C, err = readList(false); err != nil {
		return msg, err
	}
	if msg.MACsC2S, err = readList(false); err != nil {
		return msg, err
	}
	if msg.MACsS2C, err = readList(false); err != nil {
		return msg, err
	}
	if msg.CompressionC2S, err = readList(false); err != nil {
		return msg, err
	}
	if msg.CompressionS2C, err = readList(false); err != nil {
		return msg, err
	}
	if msg.LanguagesC2S, err = readList(false); err != nil {
		return msg, err
	}
	if msg.LanguagesS2C, err = readList(false); err != nil {
		return msg, err
	}
	if len(cur) < 5 {
		return msg, fmt.Errorf("%w: truncated KEXINIT trailer", errInvalidPacket)
	}
	msg.FirstKexFollow = cur[0] != 0
	msg.Reserved = binary.BigEndian.Uint32(cur[1:5])
	return msg, nil
}

func marshalKexInit(msg kexInitMsg) []byte {
	var buf []byte
	buf = append(buf, sshMsgKexInit)
	cookie := msg.Cookie
	var zero [16]byte
	if cookie == zero {
		_, _ = rand.Read(cookie[:])
	}
	buf = append(buf, cookie[:]...)
	for _, list := range [][]string{
		msg.KexAlgorithms,
		msg.HostKeyAlgs,
		msg.CiphersC2S,
		msg.CiphersS2C,
		msg.MACsC2S,
		msg.MACsS2C,
		msg.CompressionC2S,
		msg.CompressionS2C,
		msg.LanguagesC2S,
		msg.LanguagesS2C,
	} {
		buf = appendSSHString(buf, []byte(strings.Join(list, ",")))
	}
	if msg.FirstKexFollow {
		buf = append(buf, 1)
	} else {
		buf = append(buf, 0)
	}
	var res [4]byte
	binary.BigEndian.PutUint32(res[:], msg.Reserved)
	buf = append(buf, res[:]...)
	return buf
}

func buildPhase2KexInitPayload(kexAlg string) ([]byte, error) {
	switch kexAlg {
	case "mlkem1024nistp384-sha384":
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		ecKey, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		// draft-ietf-sshm-mlkem-hybrid-kex: MLKEM_ek || classical_pub
		qc := append(dk.EncapsulationKey().Bytes(), ecKey.PublicKey().Bytes()...)
		return appendSSHString([]byte{sshMsgKexECDHInit}, qc), nil

	case "mlkem768x25519-sha256":
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		ecKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		qc := append(dk.EncapsulationKey().Bytes(), ecKey.PublicKey().Bytes()...)
		return appendSSHString([]byte{sshMsgKexECDHInit}, qc), nil

	case "mlkem768nistp256-sha256":
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		ecKey, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		qc := append(dk.EncapsulationKey().Bytes(), ecKey.PublicKey().Bytes()...)
		return appendSSHString([]byte{sshMsgKexECDHInit}, qc), nil

	case "ecdh-sha2-nistp384":
		return buildECDHInitPayload(ecdh.P384())
	case "ecdh-sha2-nistp521":
		return buildECDHInitPayload(ecdh.P521())
	case "curve25519-sha256", "curve25519-sha256@libssh.org":
		return buildECDHInitPayload(ecdh.X25519())
	case "ecdh-sha2-nistp256":
		return buildECDHInitPayload(ecdh.P256())

	case "diffie-hellman-group16-sha512":
		return buildDHInitPayload(dhGroup16Prime, 384)
	case "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1":
		return buildDHInitPayload(dhGroup14Prime, 256)

	default:
		return nil, fmt.Errorf("ssh: unsupported phase 2 KEX %q", kexAlg)
	}
}

func buildECDHInitPayload(curve ecdh.Curve) ([]byte, error) {
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return appendSSHString([]byte{sshMsgKexECDHInit}, key.PublicKey().Bytes()), nil
}

func buildDHInitPayload(p *big.Int, expBits int) ([]byte, error) {
	maxExp := new(big.Int).Lsh(big.NewInt(1), uint(expBits))
	x, err := rand.Int(rand.Reader, maxExp)
	if err != nil {
		return nil, err
	}
	two := big.NewInt(2)
	if x.Cmp(two) < 0 {
		x.Set(two)
	}
	e := new(big.Int).Exp(two, x, p)
	return appendSSHMPInt([]byte{sshMsgKexECDHInit}, e), nil
}

func parseKexReplyKS(payload []byte) ([]byte, error) {
	if len(payload) < 5 {
		return nil, fmt.Errorf("%w: short reply payload", errInvalidPacket)
	}
	if payload[0] == sshMsgDisconnect || payload[0] == sshMsgUnimplemented {
		return nil, errKexRejected
	}
	if payload[0] != sshMsgKexReply {
		return nil, fmt.Errorf("%w: expected KEX reply (31), got %d", errInvalidPacket, payload[0])
	}
	ksBlob, _, err := readSSHString(payload[1:])
	if err != nil {
		return nil, err
	}
	if len(ksBlob) == 0 {
		return nil, fmt.Errorf("%w: empty K_S blob", errInvalidPacket)
	}
	return ksBlob, nil
}

func formatSSHSHA256Fingerprint(ksBlob []byte) string {
	sum := sha256.Sum256(ksBlob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

const certSuffixV01 = "-cert-v01@openssh.com"

func parseSSHHostKey(negotiatedAlg string, ksBlob []byte, now time.Time) (model.SSHHostKeyInfo, []string, error) {
	wireTypeBytes, rest, err := readSSHString(ksBlob)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	wireType := string(wireTypeBytes)
	info := model.SSHHostKeyInfo{
		Algorithm:         negotiatedAlg,
		SHA256Fingerprint: formatSSHSHA256Fingerprint(ksBlob),
		IsPQC:             isPQCSSHKeyType(wireType),
	}

	if strings.HasSuffix(wireType, certSuffixV01) {
		return parseOpenSSHCert(info, wireType, rest, now)
	}

	switch wireType {
	case "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512":
		bits, _, err := parseRSAKeyFields(rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "RSA"
		info.Bits = bits

	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curve, bits, _, err := parseECDSAKeyFields(wireType, rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "ECDSA"
		info.Curve = curve
		info.Bits = bits

	case "ssh-ed25519":
		if _, err := parseEd25519KeyFields(rest); err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "Ed25519"
		info.Bits = 256

	case "ssh-dss":
		bits, _, err := parseDSAKeyFields(rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "DSA"
		info.Bits = bits

	default:
		info.KeyType = wireType
	}
	return info, nil, nil
}

func parseOpenSSHCert(info model.SSHHostKeyInfo, wireType string, rest []byte, now time.Time) (model.SSHHostKeyInfo, []string, error) {
	// 1. nonce
	_, rest, err := readSSHString(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}

	// 2. embedded public key fields
	baseType := strings.TrimSuffix(wireType, certSuffixV01)
	switch baseType {
	case "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512":
		bits, next, err := parseRSAKeyFields(rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "RSA"
		info.Bits = bits
		rest = next
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curve, bits, next, err := parseECDSAKeyFields(baseType, rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "ECDSA"
		info.Curve = curve
		info.Bits = bits
		rest = next
	case "ssh-ed25519":
		next, err := parseEd25519KeyFields(rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "Ed25519"
		info.Bits = 256
		rest = next
	case "ssh-dss":
		bits, next, err := parseDSAKeyFields(rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
		info.KeyType = "DSA"
		info.Bits = bits
		rest = next
	default:
		info.KeyType = wireType
		return info, nil, nil
	}

	// 3. serial (uint64) + cert_type (uint32)
	_, rest, err = readSSHUint64(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	certTypeCode, rest, err := readSSHUint32(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	var certType string
	switch certTypeCode {
	case 1:
		certType = "user"
	case 2:
		certType = "host"
	default:
		certType = fmt.Sprintf("unknown(%d)", certTypeCode)
	}

	// 4. key_id
	keyIDBytes, rest, err := readSSHString(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}

	// 5. valid_principals
	principalsRaw, rest, err := readSSHString(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	principals, err := parseSSHStringList(principalsRaw)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}

	// 6. valid_after & valid_before (uint64 epoch seconds)
	validAfterRaw, rest, err := readSSHUint64(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	validBeforeRaw, rest, err := readSSHUint64(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}

	var warnings []string
	if validAfterRaw > uint64(math.MaxInt64) {
		warnings = append(warnings, "ssh_cert_valid_after_overflow")
		validAfterRaw = uint64(math.MaxInt64)
	}
	validAfter := time.Unix(int64(validAfterRaw), 0).UTC()

	cert := &model.SSHCertInfo{
		KeyID:      string(keyIDBytes),
		CertType:   certType,
		ValidAfter: validAfter,
		Principals: principals,
	}
	if validBeforeRaw >= uint64(math.MaxInt64) {
		cert.Forever = true
	} else {
		vb := time.Unix(int64(validBeforeRaw), 0).UTC()
		cert.ValidBefore = &vb
		days := int(math.Floor(vb.Sub(now).Seconds() / 86400))
		cert.RemainingDays = &days
	}

	// 7. critical_options, extensions, reserved
	for i := 0; i < 3; i++ {
		_, rest, err = readSSHString(rest)
		if err != nil {
			return model.SSHHostKeyInfo{}, nil, err
		}
	}

	// 8. signature_key (CA public key blob) + optional signature blob
	sigKeyBlob, rest, err := readSSHString(rest)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	sigKeyAlgBytes, _, err := readSSHString(sigKeyBlob)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	sigAlg := string(sigKeyAlgBytes)

	if len(rest) >= 4 {
		if sigBlob, _, sigErr := readSSHString(rest); sigErr == nil && len(sigBlob) > 0 {
			if parsedAlg, rem, algErr := readSSHString(sigBlob); algErr == nil && len(parsedAlg) > 0 {
				if _, rem2, blobErr := readSSHString(rem); blobErr == nil && len(rem2) == 0 {
					sigAlg = string(parsedAlg)
				}
			}
		}
	}
	cert.SignatureAlgorithm = sigAlg
	info.Certificate = cert
	return info, warnings, nil
}

func parseSSHStringList(b []byte) ([]string, error) {
	var out []string
	cur := b
	for len(cur) > 0 {
		item, rest, err := readSSHString(cur)
		if err != nil {
			return nil, err
		}
		out = append(out, string(item))
		cur = rest
	}
	return out, nil
}

func readSSHUint32(b []byte) (uint32, []byte, error) {
	if len(b) < 4 {
		return 0, nil, fmt.Errorf("%w: short uint32", errInvalidPacket)
	}
	return binary.BigEndian.Uint32(b[:4]), b[4:], nil
}

func readSSHUint64(b []byte) (uint64, []byte, error) {
	if len(b) < 8 {
		return 0, nil, fmt.Errorf("%w: short uint64", errInvalidPacket)
	}
	return binary.BigEndian.Uint64(b[:8]), b[8:], nil
}

func parseRSAKeyFields(b []byte) (int, []byte, error) {
	_, rest, err := readSSHMPInt(b) // e
	if err != nil {
		return 0, nil, err
	}
	n, rest, err := readSSHMPInt(rest) // n
	if err != nil {
		return 0, nil, err
	}
	return n.BitLen(), rest, nil
}

func parseECDSAKeyFields(wireType string, b []byte) (string, int, []byte, error) {
	curveBytes, rest, err := readSSHString(b)
	if err != nil {
		return "", 0, nil, err
	}
	_, rest, err = readSSHString(rest) // Q point
	if err != nil {
		return "", 0, nil, err
	}
	curveToken := string(curveBytes)
	switch {
	case curveToken == "nistp256" || strings.Contains(wireType, "nistp256"):
		return "P-256", 256, rest, nil
	case curveToken == "nistp384" || strings.Contains(wireType, "nistp384"):
		return "P-384", 384, rest, nil
	case curveToken == "nistp521" || strings.Contains(wireType, "nistp521"):
		return "P-521", 521, rest, nil
	default:
		return curveToken, 0, rest, nil
	}
}

func parseEd25519KeyFields(b []byte) ([]byte, error) {
	pk, rest, err := readSSHString(b)
	if err != nil {
		return nil, err
	}
	if len(pk) != 32 {
		return nil, fmt.Errorf("%w: invalid Ed25519 public key length %d", errInvalidPacket, len(pk))
	}
	return rest, nil
}

func parseDSAKeyFields(b []byte) (int, []byte, error) {
	p, rest, err := readSSHMPInt(b)
	if err != nil {
		return 0, nil, err
	}
	for i := 0; i < 3; i++ { // q, g, y
		if _, rest, err = readSSHMPInt(rest); err != nil {
			return 0, nil, err
		}
	}
	return p.BitLen(), rest, nil
}

func isPQCSSHKeyType(wireType string) bool {
	norm := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(wireType))
	return strings.Contains(norm, "mldsa") ||
		strings.Contains(norm, "slhdsa") ||
		strings.Contains(norm, "sphincs") ||
		strings.Contains(norm, "dilithium")
}

func readSSHString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, fmt.Errorf("%w: short string length", errInvalidPacket)
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, fmt.Errorf("%w: string length %d exceeds remaining %d", errInvalidPacket, n, len(b)-4)
	}
	return b[4 : 4+n], b[4+n:], nil
}

func appendSSHString(dst []byte, s []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, s...)
}

func readSSHMPInt(b []byte) (*big.Int, []byte, error) {
	raw, rest, err := readSSHString(b)
	if err != nil {
		return nil, nil, err
	}
	v := new(big.Int).SetBytes(raw)
	return v, rest, nil
}

func appendSSHMPInt(dst []byte, v *big.Int) []byte {
	if v == nil || v.Sign() == 0 {
		return appendSSHString(dst, nil)
	}
	b := v.Bytes()
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return appendSSHString(dst, b)
}
