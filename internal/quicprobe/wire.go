package quicprobe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	longTypeInitial   byte = 0x00
	longTypeZeroRTT   byte = 0x01
	longTypeHandshake byte = 0x02
	longTypeRetry     byte = 0x03

	minInitialDatagramBytes = 1200
	maxCryptoChunkBytes     = 1050
	maxQUICDatagramBytes    = 65536
)

var (
	errInvalidQUICPacket = errors.New("invalid QUIC packet")
	errQUICClose         = errors.New("peer sent CONNECTION_CLOSE")
	// Peer answered at the QUIC level but no handshake completed: all map to "QUIC detected".
	errQUICVersionNeg     = errors.New("version negotiation without QUIC v1")
	errQUICStatelessReset = errors.New("stateless reset")
	errQUICNoHandshake    = errors.New("QUIC reply without a completed handshake")
)

// quicCloseError is a received CONNECTION_CLOSE frame. app is true for the
// application variant (0x1d), whose code space is not the transport/TLS one.
type quicCloseError struct {
	code   uint64
	app    bool
	reason string
}

func (e *quicCloseError) Unwrap() error { return errQUICClose }

func (e *quicCloseError) Error() string { return errQUICClose.Error() + ": " + e.evidence() }

// throttle reports the transport codes that rate-limiting servers use:
// INTERNAL_ERROR (0x1) and CONNECTION_REFUSED (0x2).
func (e *quicCloseError) throttle() bool { return !e.app && (e.code == 0x1 || e.code == 0x2) }

// evidence is the raw code, decoded only as far as RFC 9000/9001 allow: transport
// codes 0x100-0x1ff are TLS alerts (code-0x100). Alert 40 is low-information
// (RFC 9001 sec 4.8), so no cause is inferred from it.
func (e *quicCloseError) evidence() string {
	s := fmt.Sprintf("CONNECTION_CLOSE code=0x%x", e.code)
	switch {
	case e.app:
		s = fmt.Sprintf("CONNECTION_CLOSE application code=0x%x", e.code)
	case e.code >= 0x100 && e.code <= 0x1ff:
		s += fmt.Sprintf(" (TLS alert %d)", e.code-0x100)
	default:
		if n, ok := map[uint64]string{0x1: "INTERNAL_ERROR", 0x2: "CONNECTION_REFUSED", 0xa: "PROTOCOL_VIOLATION", 0xb: "INVALID_TOKEN"}[e.code]; ok {
			s += " (" + n + ")"
		}
	}
	if e.reason != "" {
		r := e.reason
		if len(r) > 80 {
			r = r[:80]
		}
		s += fmt.Sprintf(" reason=%q", r)
	}
	return s
}

func appendVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v)|0x4000)
		return append(dst, b[:]...)
	case v < 1<<30:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v)|0x80000000)
		return append(dst, b[:]...)
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v|0xC000000000000000)
		return append(dst, b[:]...)
	}
}

func readVarint(b []byte) (val uint64, n int, err error) {
	if len(b) == 0 {
		return 0, 0, errors.New("unexpected EOF reading QUIC varint")
	}
	prefix := b[0] >> 6
	n = 1 << prefix
	if len(b) < n {
		return 0, 0, errors.New("truncated QUIC varint")
	}
	val = uint64(b[0] & 0x3F)
	for i := 1; i < n; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, n, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// buildClientTransportParams encodes minimal RFC 9000 §18.2 client transport parameters.
func buildClientTransportParams(scid []byte) []byte {
	var out []byte
	addVarParam := func(id, val uint64) {
		v := appendVarint(nil, val)
		out = appendVarint(out, id)
		out = appendVarint(out, uint64(len(v)))
		out = append(out, v...)
	}
	addBytesParam := func(id uint64, data []byte) {
		out = appendVarint(out, id)
		out = appendVarint(out, uint64(len(data)))
		out = append(out, data...)
	}

	addVarParam(0x01, 5000)     // max_idle_timeout (5s)
	addVarParam(0x04, 1048576)  // initial_max_data (1 MiB)
	addVarParam(0x05, 262144)   // initial_max_stream_data_bidi_local
	addVarParam(0x06, 262144)   // initial_max_stream_data_bidi_remote
	addVarParam(0x07, 262144)   // initial_max_stream_data_uni
	addVarParam(0x08, 4)        // initial_max_streams_bidi
	addVarParam(0x09, 4)        // initial_max_streams_uni
	addBytesParam(0x0f, scid)   // initial_source_connection_id (mandatory per RFC 9000 §7.3)
	return out
}

func encodeCryptoFrame(offset uint64, data []byte) []byte {
	out := []byte{0x06}
	out = appendVarint(out, offset)
	out = appendVarint(out, uint64(len(data)))
	return append(out, data...)
}

func encodeAckFrame(largest uint64, firstRange uint64) []byte {
	out := []byte{0x02}
	out = appendVarint(out, largest)    // Largest Acknowledged
	out = appendVarint(out, 0)          // ACK Delay
	out = appendVarint(out, 0)          // ACK Range Count
	out = appendVarint(out, firstRange) // First ACK Range
	return out
}

func encodeConnectionCloseFrame(errCode uint64) []byte {
	out := []byte{0x1c}
	out = appendVarint(out, errCode)
	out = appendVarint(out, 0) // frame type
	out = appendVarint(out, 0) // reason phrase length
	return out
}

// buildInitialPacket builds and protects a QUIC v1 Initial packet. If padTo >= minInitialDatagramBytes,
// it pads the plaintext with 0x00 PADDING frames so the total packet reaches padTo bytes.
func buildInitialPacket(prot *packetProtector, dcid, scid, token []byte, pn uint64, frames []byte, padTo int) ([]byte, error) {
	const pnLen = 2
	var hdrBase []byte
	hdrBase = append(hdrBase, 0xC0|(longTypeInitial<<4)|byte(pnLen-1))
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], quicVersion1)
	hdrBase = append(hdrBase, ver[:]...)
	hdrBase = append(hdrBase, byte(len(dcid)))
	hdrBase = append(hdrBase, dcid...)
	hdrBase = append(hdrBase, byte(len(scid)))
	hdrBase = append(hdrBase, scid...)
	hdrBase = appendVarint(hdrBase, uint64(len(token)))
	hdrBase = append(hdrBase, token...)

	payload := append([]byte(nil), frames...)
	// Ensure sampleOffset + 16 fits inside packet even for tiny ACK-only packets.
	if len(payload) < 4-pnLen+1 {
		payload = append(payload, make([]byte, 4)...)
	}

	if padTo > 0 {
		// Estimate 2-byte varint length field (supports payloads up to 16383 bytes).
		estLenField := len(appendVarint(nil, uint64(pnLen+len(payload)+aeadTagLen)))
		curTotal := len(hdrBase) + estLenField + pnLen + len(payload) + aeadTagLen
		if curTotal < padTo {
			need := padTo - curTotal
			payload = append(payload, make([]byte, need)...)
			// If crossing 63->64 or 16383 boundary bumped varint length, it's still >= padTo.
		}
	}

	totalProtectedLen := uint64(pnLen + len(payload) + aeadTagLen)
	hdr := appendVarint(hdrBase, totalProtectedLen)
	return prot.protectLongHeader(hdr, pn, pnLen, payload)
}

func buildHandshakePacket(prot *packetProtector, dcid, scid []byte, pn uint64, frames []byte) ([]byte, error) {
	const pnLen = 2
	var hdrBase []byte
	hdrBase = append(hdrBase, 0xC0|(longTypeHandshake<<4)|byte(pnLen-1))
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], quicVersion1)
	hdrBase = append(hdrBase, ver[:]...)
	hdrBase = append(hdrBase, byte(len(dcid)))
	hdrBase = append(hdrBase, dcid...)
	hdrBase = append(hdrBase, byte(len(scid)))
	hdrBase = append(hdrBase, scid...)

	payload := append([]byte(nil), frames...)
	if len(payload) < 4 {
		payload = append(payload, make([]byte, 4)...)
	}
	totalProtectedLen := uint64(pnLen + len(payload) + aeadTagLen)
	hdr := appendVarint(hdrBase, totalProtectedLen)
	return prot.protectLongHeader(hdr, pn, pnLen, payload)
}

type parsedLongPacket struct {
	pktType       byte
	version       uint32
	dcid          []byte
	scid          []byte
	token         []byte // Initial token or Retry token
	rawPacket     []byte
	pnOffset      int
	isVersionNeg  bool
	versions      []uint32
}

// splitCoalescedPackets splits a UDP datagram containing one or more coalesced QUIC Long Header packets
// (stopping cleanly if a trailing Short Header 1-RTT packet is encountered).
func splitCoalescedPackets(datagram []byte) ([]parsedLongPacket, error) {
	var out []parsedLongPacket
	off := 0
	for off < len(datagram) {
		first := datagram[off]
		if first&0x80 == 0 {
			// Short header (1-RTT) packet extends to end of UDP datagram; stop here.
			break
		}
		if off+7 > len(datagram) {
			return out, fmt.Errorf("%w: truncated long header", errInvalidQUICPacket)
		}
		version := binary.BigEndian.Uint32(datagram[off+1 : off+5])
		dcidLen := int(datagram[off+5])
		pos := off + 6
		if pos+dcidLen+1 > len(datagram) {
			return out, fmt.Errorf("%w: truncated DCID", errInvalidQUICPacket)
		}
		dcid := append([]byte(nil), datagram[pos:pos+dcidLen]...)
		pos += dcidLen
		scidLen := int(datagram[pos])
		pos++
		if pos+scidLen > len(datagram) {
			return out, fmt.Errorf("%w: truncated SCID", errInvalidQUICPacket)
		}
		scid := append([]byte(nil), datagram[pos:pos+scidLen]...)
		pos += scidLen

		if version == 0 {
			// Version Negotiation packet spans remainder of datagram.
			var versions []uint32
			for pos+4 <= len(datagram) {
				versions = append(versions, binary.BigEndian.Uint32(datagram[pos:pos+4]))
				pos += 4
			}
			out = append(out, parsedLongPacket{
				version:      0,
				dcid:         dcid,
				scid:         scid,
				isVersionNeg: true,
				versions:     versions,
			})
			break
		}

		pktType := (first & 0x30) >> 4
		if pktType == longTypeRetry {
			// Retry packet spans remainder of datagram; last 16 bytes are integrity tag.
			if pos+16 > len(datagram) {
				return out, fmt.Errorf("%w: truncated Retry packet", errInvalidQUICPacket)
			}
			token := append([]byte(nil), datagram[pos:len(datagram)-16]...)
			out = append(out, parsedLongPacket{
				pktType:   longTypeRetry,
				version:   version,
				dcid:      dcid,
				scid:      scid,
				token:     token,
				rawPacket: datagram[off:],
			})
			break
		}

		var token []byte
		if pktType == longTypeInitial {
			tokLen, n, err := readVarint(datagram[pos:])
			if err != nil {
				return out, fmt.Errorf("%w: initial token length: %v", errInvalidQUICPacket, err)
			}
			pos += n
			if pos+int(tokLen) > len(datagram) {
				return out, fmt.Errorf("%w: truncated initial token", errInvalidQUICPacket)
			}
			token = append([]byte(nil), datagram[pos:pos+int(tokLen)]...)
			pos += int(tokLen)
		}

		pktLen, n, err := readVarint(datagram[pos:])
		if err != nil {
			return out, fmt.Errorf("%w: payload length: %v", errInvalidQUICPacket, err)
		}
		pos += n
		pnOffset := pos - off
		end := pos + int(pktLen)
		if end > len(datagram) || pktLen < aeadTagLen {
			return out, fmt.Errorf("%w: packet length %d exceeds datagram", errInvalidQUICPacket, pktLen)
		}

		out = append(out, parsedLongPacket{
			pktType:   pktType,
			version:   version,
			dcid:      dcid,
			scid:      scid,
			token:     token,
			rawPacket: datagram[off:end],
			pnOffset:  pnOffset,
		})
		off = end
	}
	return out, nil
}

type cryptoChunk struct {
	offset uint64
	data   []byte
}

type parsedFrames struct {
	crypto        []cryptoChunk
	ackEliciting  bool
	closed        bool
	closeCode     uint64
	closeApp      bool // CONNECTION_CLOSE type 0x1d (application error code)
	closeReason   string
	handshakeDone bool
}

// parseQUICFrames parses RFC 9000 frames from a decrypted Initial or Handshake payload.
func parseQUICFrames(payload []byte) (parsedFrames, error) {
	var res parsedFrames
	off := 0
	for off < len(payload) {
		ft, n, err := readVarint(payload[off:])
		if err != nil {
			return res, err
		}
		off += n

		switch ft {
		case 0x00: // PADDING
			continue
		case 0x01: // PING
			res.ackEliciting = true
		case 0x02, 0x03: // ACK / ACK_ECN
			// LargestAck, AckDelay, AckRangeCount, FirstAckRange
			for i := 0; i < 2; i++ {
				_, m, err := readVarint(payload[off:])
				if err != nil {
					return res, err
				}
				off += m
			}
			rangeCount, m, err := readVarint(payload[off:])
			if err != nil {
				return res, err
			}
			off += m
			_, m, err = readVarint(payload[off:])
			if err != nil {
				return res, err
			}
			off += m
			for i := uint64(0); i < rangeCount; i++ {
				for j := 0; j < 2; j++ {
					_, m, err := readVarint(payload[off:])
					if err != nil {
						return res, err
					}
					off += m
				}
			}
			if ft == 0x03 {
				for i := 0; i < 3; i++ {
					_, m, err := readVarint(payload[off:])
					if err != nil {
						return res, err
					}
					off += m
				}
			}
		case 0x06: // CRYPTO
			res.ackEliciting = true
			cOff, m, err := readVarint(payload[off:])
			if err != nil {
				return res, err
			}
			off += m
			cLen, m, err := readVarint(payload[off:])
			if err != nil {
				return res, err
			}
			off += m
			if off+int(cLen) > len(payload) {
				return res, errors.New("truncated CRYPTO frame")
			}
			res.crypto = append(res.crypto, cryptoChunk{
				offset: cOff,
				data:   append([]byte(nil), payload[off:off+int(cLen)]...),
			})
			off += int(cLen)
		case 0x07: // NEW_TOKEN
			res.ackEliciting = true
			tLen, m, err := readVarint(payload[off:])
			if err != nil {
				return res, err
			}
			off += m
			if off+int(tLen) > len(payload) {
				return res, errors.New("truncated NEW_TOKEN frame")
			}
			off += int(tLen)
		case 0x1c, 0x1d: // CONNECTION_CLOSE
			errCode, m, err := readVarint(payload[off:])
			if err != nil {
				return res, err
			}
			off += m
			if ft == 0x1c {
				_, m, err := readVarint(payload[off:])
				if err != nil {
					return res, err
				}
				off += m
			}
			rLen, m, err := readVarint(payload[off:])
			if err != nil {
				return res, err
			}
			off += m
			if off+int(rLen) > len(payload) {
				return res, errors.New("truncated CONNECTION_CLOSE reason")
			}
			res.closed = true
			res.closeCode = errCode
			res.closeApp = ft == 0x1d
			res.closeReason = string(payload[off : off+int(rLen)])
			off += int(rLen)
		case 0x1e: // HANDSHAKE_DONE
			res.ackEliciting = true
			res.handshakeDone = true
		default:
			// Unknown or application-level frame inside handshake packet; stop parsing remaining bytes safely.
			return res, nil
		}
	}
	return res, nil
}

// cryptoReassembler reassembles potentially out-of-order or overlapping QUIC CRYPTO stream chunks.
type cryptoReassembler struct {
	nextOffset uint64
	pending    map[uint64][]byte
}

func newCryptoReassembler() *cryptoReassembler {
	return &cryptoReassembler{pending: make(map[uint64][]byte)}
}

func (r *cryptoReassembler) add(offset uint64, data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	if offset+uint64(len(data)) <= r.nextOffset {
		return nil
	}
	if offset < r.nextOffset {
		trim := r.nextOffset - offset
		data = data[trim:]
		offset = r.nextOffset
	}
	if existing, ok := r.pending[offset]; !ok || len(data) > len(existing) {
		r.pending[offset] = append([]byte(nil), data...)
	}

	var ready []byte
	for {
		chunk, ok := r.pending[r.nextOffset]
		if !ok {
			// Check for any chunk starting earlier that overlaps nextOffset.
			found := false
			for off, c := range r.pending {
				if off < r.nextOffset && off+uint64(len(c)) > r.nextOffset {
					trim := r.nextOffset - off
					ready = append(ready, c[trim:]...)
					r.nextOffset += uint64(len(c)) - trim
					delete(r.pending, off)
					found = true
					break
				}
			}
			if !found {
				break
			}
			continue
		}
		ready = append(ready, chunk...)
		delete(r.pending, r.nextOffset)
		r.nextOffset += uint64(len(chunk))
	}
	return ready
}
