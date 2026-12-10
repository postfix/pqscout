package starttls

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

const (
	defaultEHLOHost = "pqscout.local"
	maxLineBytes    = 4096
	maxBannerLines  = 64
	maxLDAPBERBytes = 65536
)

var (
	// ErrSTARTTLSUnsupported indicates the server permanently lacks or refuses STARTTLS.
	ErrSTARTTLSUnsupported = errors.New("starttls unsupported")
	// ErrTransientThrottle indicates temporary rate-limiting, 4xx deferral, or mid-exchange reset.
	ErrTransientThrottle = errors.New("starttls transient throttle")
)

// Upgrade negotiates a plaintext STARTTLS upgrade on conn for the given protocol.
func Upgrade(ctx context.Context, conn net.Conn, proto model.Protocol, ehloHost string) error {
	if conn == nil {
		return errors.New("nil connection")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if ehloHost == "" {
		ehloHost = defaultEHLOHost
	}

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	switch proto {
	case model.ProtocolSMTP:
		return upgradeSMTP(ctx, conn, ehloHost)
	case model.ProtocolIMAP:
		return upgradeIMAP(ctx, conn)
	case model.ProtocolPOP3:
		return upgradePOP3(ctx, conn)
	case model.ProtocolLDAP:
		return upgradeLDAP(ctx, conn)
	case model.ProtocolFTP:
		return upgradeFTP(ctx, conn)
	default:
		return fmt.Errorf("unsupported starttls protocol %q", proto)
	}
}

func upgradeSMTP(ctx context.Context, conn net.Conn, ehloHost string) error {
	code, _, err := readCodeReply(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if code == "421" || code == "454" {
		return fmt.Errorf("%w: smtp greeting code %s", ErrTransientThrottle, code)
	}
	if code != "220" {
		return fmt.Errorf("unexpected smtp greeting code %s", code)
	}

	if err := writeAll(ctx, conn, "EHLO "+ehloHost+"\r\n"); err != nil {
		return mapIOError(ctx, err)
	}

	code, lines, err := readCodeReply(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if code == "421" || code == "454" {
		return fmt.Errorf("%w: smtp ehlo code %s", ErrTransientThrottle, code)
	}
	if code != "250" {
		return fmt.Errorf("%w: smtp ehlo code %s", ErrSTARTTLSUnsupported, code)
	}

	hasSTARTTLS := false
	for _, line := range lines {
		if len(line) < 4 {
			continue
		}
		rest := strings.TrimSpace(line[4:])
		fields := strings.Fields(rest)
		if len(fields) > 0 && strings.EqualFold(fields[0], "STARTTLS") {
			hasSTARTTLS = true
			break
		}
	}
	if !hasSTARTTLS {
		return fmt.Errorf("%w: smtp server does not advertise STARTTLS", ErrSTARTTLSUnsupported)
	}

	if err := writeAll(ctx, conn, "STARTTLS\r\n"); err != nil {
		return mapIOError(ctx, err)
	}

	code, _, err = readCodeReply(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if code == "421" || code == "454" {
		return fmt.Errorf("%w: smtp starttls code %s", ErrTransientThrottle, code)
	}
	if code != "220" {
		return fmt.Errorf("%w: smtp starttls rejected with %s", ErrSTARTTLSUnsupported, code)
	}
	return nil
}

func upgradeIMAP(ctx context.Context, conn net.Conn) error {
	greeting, err := readLine(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if !strings.HasPrefix(greeting, "* ") {
		return fmt.Errorf("malformed imap greeting %q", greeting)
	}
	fields := strings.Fields(greeting[2:])
	if len(fields) == 0 {
		return fmt.Errorf("malformed imap greeting %q", greeting)
	}
	if strings.EqualFold(fields[0], "BYE") {
		return fmt.Errorf("%w: imap greeting BYE", ErrTransientThrottle)
	}
	if !strings.EqualFold(fields[0], "OK") {
		return fmt.Errorf("unexpected imap greeting status %s", fields[0])
	}

	if err := writeAll(ctx, conn, "a001 STARTTLS\r\n"); err != nil {
		return mapIOError(ctx, err)
	}

	for lines := 0; lines < maxBannerLines; lines++ {
		line, err := readLine(ctx, conn)
		if err != nil {
			return mapIOError(ctx, err)
		}
		if strings.HasPrefix(line, "* ") {
			uf := strings.Fields(line[2:])
			if len(uf) > 0 && strings.EqualFold(uf[0], "BYE") {
				return fmt.Errorf("%w: imap untagged BYE", ErrTransientThrottle)
			}
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 && strings.EqualFold(parts[0], "a001") {
			switch strings.ToUpper(parts[1]) {
			case "OK":
				return nil
			case "NO", "BAD":
				return fmt.Errorf("%w: imap starttls rejected (%s)", ErrSTARTTLSUnsupported, parts[1])
			default:
				return fmt.Errorf("unexpected imap tagged response %q", line)
			}
		}
		return fmt.Errorf("malformed imap response %q", line)
	}
	return fmt.Errorf("imap response exceeds %d-line limit", maxBannerLines)
}

func upgradePOP3(ctx context.Context, conn net.Conn) error {
	greeting, err := readLine(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if !hasPOP3Prefix(greeting, "+OK") {
		return fmt.Errorf("unexpected pop3 greeting %q", greeting)
	}

	if err := writeAll(ctx, conn, "STLS\r\n"); err != nil {
		return mapIOError(ctx, err)
	}

	resp, err := readLine(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if hasPOP3Prefix(resp, "+OK") {
		return nil
	}
	if hasPOP3Prefix(resp, "-ERR") {
		return fmt.Errorf("%w: pop3 stls rejected: %s", ErrSTARTTLSUnsupported, resp)
	}
	return fmt.Errorf("unexpected pop3 stls response %q", resp)
}

func hasPOP3Prefix(line, prefix string) bool {
	if len(line) < len(prefix) || !strings.EqualFold(line[:len(prefix)], prefix) {
		return false
	}
	return len(line) == len(prefix) || line[len(prefix)] == ' '
}

func upgradeFTP(ctx context.Context, conn net.Conn) error {
	code, _, err := readCodeReply(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if code == "421" || code == "431" {
		return fmt.Errorf("%w: ftp greeting code %s", ErrTransientThrottle, code)
	}
	if code != "220" {
		return fmt.Errorf("unexpected ftp greeting code %s", code)
	}

	if err := writeAll(ctx, conn, "AUTH TLS\r\n"); err != nil {
		return mapIOError(ctx, err)
	}

	code, _, err = readCodeReply(ctx, conn)
	if err != nil {
		return mapIOError(ctx, err)
	}
	if code == "234" {
		return nil
	}
	if code == "421" || code == "431" {
		return fmt.Errorf("%w: ftp auth tls code %s", ErrTransientThrottle, code)
	}
	if strings.HasPrefix(code, "5") {
		return fmt.Errorf("%w: ftp auth tls rejected with %s", ErrSTARTTLSUnsupported, code)
	}
	return fmt.Errorf("unexpected ftp auth tls response code %s", code)
}

var ldapStartTLSReq = func() []byte {
	const oid = "1.3.6.1.4.1.1466.20037"
	reqName := append([]byte{0x80, byte(len(oid))}, oid...)
	extReq := append([]byte{0x77, byte(len(reqName))}, reqName...)
	msgBody := append([]byte{0x02, 0x01, 0x01}, extReq...)
	return append([]byte{0x30, byte(len(msgBody))}, msgBody...)
}()

func upgradeLDAP(ctx context.Context, conn net.Conn) error {
	if err := writeAllBytes(ctx, conn, ldapStartTLSReq); err != nil {
		return mapIOError(ctx, err)
	}

	msgBody, err := readBoundedBERMessage(conn, maxLDAPBERBytes)
	if err != nil {
		return mapIOError(ctx, err)
	}

	msgIDVal, rest, err := readBERElement(msgBody, 0x02)
	if err != nil {
		return fmt.Errorf("malformed ldap messageID: %w", err)
	}
	msgID, err := decodeBERInt(msgIDVal)
	if err != nil {
		return fmt.Errorf("malformed ldap messageID value: %w", err)
	}
	if msgID != 1 {
		return fmt.Errorf("unexpected ldap messageID %d", msgID)
	}

	extRespBody, _, err := readBERElement(rest, 0x78)
	if err != nil {
		return fmt.Errorf("malformed ldap ExtendedResponse: %w", err)
	}

	resCodeVal, rem, err := readBERElement(extRespBody, 0x0a)
	if err != nil {
		return fmt.Errorf("malformed ldap resultCode: %w", err)
	}
	resCode, err := decodeBERInt(resCodeVal)
	if err != nil {
		return fmt.Errorf("malformed ldap resultCode value: %w", err)
	}

	// RFC 4511 ExtendedResponse requires matchedDN (OCTET STRING) and diagnosticMessage (OCTET STRING).
	_, rem, err = readBERElement(rem, 0x04)
	if err != nil {
		return fmt.Errorf("malformed ldap matchedDN: %w", err)
	}
	diagBytes, _, err := readBERElement(rem, 0x04)
	if err != nil {
		return fmt.Errorf("malformed ldap diagnosticMessage: %w", err)
	}

	if resCode == 0 {
		return nil
	}
	return fmt.Errorf("%w: ldap resultCode=%d (%s)", ErrSTARTTLSUnsupported, resCode, string(diagBytes))
}

// readBoundedBERMessage reads one complete BER SEQUENCE (tag 0x30) bounded by maxBytes.
func readBoundedBERMessage(r io.Reader, maxBytes int) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 0x30 {
		return nil, fmt.Errorf("malformed ldap outer tag 0x%02x, want 0x30", header[0])
	}

	totalHeader := 2
	var payloadLen int
	lenByte := header[1]
	if lenByte < 0x80 {
		payloadLen = int(lenByte)
	} else {
		if lenByte == 0x80 {
			return nil, errors.New("malformed ldap ber: indefinite length not permitted")
		}
		numLenBytes := int(lenByte & 0x7f)
		if numLenBytes > 4 {
			return nil, fmt.Errorf("ldap ber length exceeds %d-byte cap", maxBytes)
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:numLenBytes]); err != nil {
			return nil, err
		}
		totalHeader += numLenBytes
		for i := 0; i < numLenBytes; i++ {
			payloadLen = (payloadLen << 8) | int(lenBuf[i])
			if totalHeader+payloadLen > maxBytes {
				return nil, fmt.Errorf("ldap ber message exceeds %d-byte cap", maxBytes)
			}
		}
	}

	if totalHeader+payloadLen > maxBytes {
		return nil, fmt.Errorf("ldap ber message exceeds %d-byte cap", maxBytes)
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func readBERElement(data []byte, wantTag byte) ([]byte, []byte, error) {
	if len(data) < 2 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	if data[0] != wantTag {
		return nil, nil, fmt.Errorf("unexpected tag 0x%02x, want 0x%02x", data[0], wantTag)
	}
	pos := 1
	lenByte := data[pos]
	pos++
	var length int
	if lenByte < 0x80 {
		length = int(lenByte)
	} else {
		if lenByte == 0x80 {
			return nil, nil, errors.New("indefinite BER length not permitted")
		}
		numLenBytes := int(lenByte & 0x7f)
		if numLenBytes > 4 || pos+numLenBytes > len(data) {
			return nil, nil, io.ErrUnexpectedEOF
		}
		for i := 0; i < numLenBytes; i++ {
			length = (length << 8) | int(data[pos+i])
			if length > len(data)-pos-numLenBytes {
				return nil, nil, io.ErrUnexpectedEOF
			}
		}
		pos += numLenBytes
	}
	if length < 0 || pos+length > len(data) {
		return nil, nil, io.ErrUnexpectedEOF
	}
	return data[pos : pos+length], data[pos+length:], nil
}

func decodeBERInt(b []byte) (int64, error) {
	if len(b) == 0 || len(b) > 8 {
		return 0, fmt.Errorf("invalid BER integer length %d", len(b))
	}
	var val int64
	if b[0]&0x80 != 0 {
		val = -1
	}
	for _, x := range b {
		val = (val << 8) | int64(x)
	}
	return val, nil
}

func mapIOError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return fmt.Errorf("%w: %v", ErrTransientThrottle, err)
	}
	return err
}

func readCodeReply(ctx context.Context, conn net.Conn) (string, []string, error) {
	first, err := readLine(ctx, conn)
	if err != nil {
		return "", nil, err
	}
	if len(first) < 3 || !isThreeDigits(first[:3]) {
		return "", nil, fmt.Errorf("malformed status line %q", first)
	}
	code := first[:3]
	lines := []string{first}
	if len(first) == 3 || first[3] == ' ' {
		return code, lines, nil
	}
	if first[3] != '-' {
		return "", nil, fmt.Errorf("malformed status separator in %q", first)
	}
	for len(lines) < maxBannerLines {
		line, err := readLine(ctx, conn)
		if err != nil {
			return "", nil, err
		}
		lines = append(lines, line)
		if len(line) >= 3 && line[:3] == code && (len(line) == 3 || line[3] == ' ') {
			return code, lines, nil
		}
	}
	return "", nil, fmt.Errorf("response exceeds %d-line limit", maxBannerLines)
}

func isThreeDigits(s string) bool {
	return len(s) == 3 &&
		s[0] >= '0' && s[0] <= '9' &&
		s[1] >= '0' && s[1] <= '9' &&
		s[2] >= '0' && s[2] <= '9'
}

// readLine reads one LF-terminated line up to maxLineBytes without buffering past '\n'.
func readLine(ctx context.Context, r io.Reader) (string, error) {
	var buf [1]byte
	line := make([]byte, 0, 128)
	for {
		n, err := r.Read(buf[:])
		if n > 0 {
			b := buf[0]
			if len(line)+1 > maxLineBytes {
				return "", fmt.Errorf("line exceeds %d-byte limit", maxLineBytes)
			}
			line = append(line, b)
			if b == '\n' {
				return strings.TrimRight(string(line), "\r\n"), nil
			}
		}
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
			return "", err
		}
	}
}

func writeAll(ctx context.Context, w io.Writer, msg string) error {
	return writeAllBytes(ctx, w, []byte(msg))
}

func writeAllBytes(ctx context.Context, w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		data = data[n:]
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return err
		}
	}
	return nil
}
