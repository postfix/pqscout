package openvpnprobe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	opControlV1         byte = 4 // P_CONTROL_V1
	opAckV1             byte = 5 // P_ACK_V1
	opHardResetClientV2 byte = 7 // P_CONTROL_HARD_RESET_CLIENT_V2
	opHardResetServerV2 byte = 8 // P_CONTROL_HARD_RESET_SERVER_V2

	maxOpenVPNControlChunk = 1000
	maxOpenVPNPacketLen    = 65535
)

var errInvalidOpenVPNPacket = errors.New("invalid OpenVPN control packet")

type ovpnPacket struct {
	opcode          byte
	sessionID       [8]byte
	acks            []uint32
	remoteSessionID [8]byte
	hasPacketID     bool
	packetID        uint32
	payload         []byte
}

func encodeOpenVPNPacket(p ovpnPacket) []byte {
	size := 1 + 8 + 1 + len(p.acks)*4
	if len(p.acks) > 0 {
		size += 8
	}
	if p.hasPacketID {
		size += 4 + len(p.payload)
	}
	buf := make([]byte, size)
	buf[0] = p.opcode << 3 // key_id = 0
	copy(buf[1:9], p.sessionID[:])
	buf[9] = byte(len(p.acks))
	off := 10
	for _, a := range p.acks {
		binary.BigEndian.PutUint32(buf[off:off+4], a)
		off += 4
	}
	if len(p.acks) > 0 {
		copy(buf[off:off+8], p.remoteSessionID[:])
		off += 8
	}
	if p.hasPacketID {
		binary.BigEndian.PutUint32(buf[off:off+4], p.packetID)
		off += 4
		copy(buf[off:], p.payload)
	}
	return buf
}

func decodeOpenVPNPacket(raw []byte) (ovpnPacket, error) {
	if len(raw) < 10 {
		return ovpnPacket{}, fmt.Errorf("%w: short packet (%d bytes)", errInvalidOpenVPNPacket, len(raw))
	}
	p := ovpnPacket{
		opcode: raw[0] >> 3,
	}
	copy(p.sessionID[:], raw[1:9])
	ackCount := int(raw[9])
	off := 10
	if ackCount > 0 {
		if off+ackCount*4+8 > len(raw) {
			return ovpnPacket{}, fmt.Errorf("%w: truncated ACK array", errInvalidOpenVPNPacket)
		}
		p.acks = make([]uint32, ackCount)
		for i := 0; i < ackCount; i++ {
			p.acks[i] = binary.BigEndian.Uint32(raw[off : off+4])
			off += 4
		}
		copy(p.remoteSessionID[:], raw[off:off+8])
		off += 8
	}
	if p.opcode != opAckV1 {
		if off+4 > len(raw) {
			return ovpnPacket{}, fmt.Errorf("%w: missing message packet ID", errInvalidOpenVPNPacket)
		}
		p.hasPacketID = true
		p.packetID = binary.BigEndian.Uint32(raw[off : off+4])
		off += 4
		p.payload = append([]byte(nil), raw[off:]...)
	}
	return p, nil
}

func writeFramedPacket(conn net.Conn, isTCP bool, pkt []byte) error {
	if !isTCP {
		_, err := conn.Write(pkt)
		return err
	}
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(pkt)))
	copy(framed[2:], pkt)
	_, err := conn.Write(framed)
	return err
}

func readFramedPacket(conn net.Conn, isTCP bool) ([]byte, error) {
	if !isTCP {
		buf := make([]byte, maxOpenVPNPacketLen)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 || n > maxOpenVPNPacketLen {
		return nil, fmt.Errorf("%w: invalid TCP packet length %d", errInvalidOpenVPNPacket, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// openVPNTLSConn adapts an OpenVPN reliable control channel (UDP or TCP) into a standard
// net.Conn carrying the inner TLS 1.3 / TLS 1.2 byte stream.
type openVPNTLSConn struct {
	raw           net.Conn
	isTCP         bool
	clientSession [8]byte
	serverSession [8]byte
	nextSendPID   uint32
	nextRecvPID   uint32
	pendingRecv   map[uint32][]byte
	readBuf       []byte
}

func dialOpenVPNControlChannel(raw net.Conn, isTCP bool) (*openVPNTLSConn, error) {
	var clientSID [8]byte
	_, _ = rand.Read(clientSID[:])

	resetPkt := encodeOpenVPNPacket(ovpnPacket{
		opcode:      opHardResetClientV2,
		sessionID:   clientSID,
		hasPacketID: true,
		packetID:    0,
	})
	if err := writeFramedPacket(raw, isTCP, resetPkt); err != nil {
		return nil, err
	}

	// Read until we receive P_CONTROL_HARD_RESET_SERVER_V2.
	for i := 0; i < 8; i++ {
		frame, err := readFramedPacket(raw, isTCP)
		if err != nil {
			return nil, err
		}
		pkt, err := decodeOpenVPNPacket(frame)
		if err != nil {
			return nil, err
		}
		if pkt.opcode == opHardResetServerV2 {
			// Acknowledge server's HARD_RESET (packet ID 0).
			ack := encodeOpenVPNPacket(ovpnPacket{
				opcode:          opAckV1,
				sessionID:       clientSID,
				acks:            []uint32{pkt.packetID},
				remoteSessionID: pkt.sessionID,
			})
			if err := writeFramedPacket(raw, isTCP, ack); err != nil {
				return nil, err
			}
			return &openVPNTLSConn{
				raw:           raw,
				isTCP:         isTCP,
				clientSession: clientSID,
				serverSession: pkt.sessionID,
				nextSendPID:   1,
				nextRecvPID:   pkt.packetID + 1,
				pendingRecv:   make(map[uint32][]byte),
			}, nil
		}
	}
	return nil, fmt.Errorf("%w: did not receive P_CONTROL_HARD_RESET_SERVER_V2", errInvalidOpenVPNPacket)
}

func (c *openVPNTLSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for off := 0; off < len(p); off += maxOpenVPNControlChunk {
		end := min(off+maxOpenVPNControlChunk, len(p))
		pkt := encodeOpenVPNPacket(ovpnPacket{
			opcode:      opControlV1,
			sessionID:   c.clientSession,
			hasPacketID: true,
			packetID:    c.nextSendPID,
			payload:     p[off:end],
		})
		c.nextSendPID++
		if err := writeFramedPacket(c.raw, c.isTCP, pkt); err != nil {
			return off, err
		}
	}
	return len(p), nil
}

func (c *openVPNTLSConn) Read(p []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	for {
		frame, err := readFramedPacket(c.raw, c.isTCP)
		if err != nil {
			return 0, err
		}
		pkt, err := decodeOpenVPNPacket(frame)
		if err != nil {
			continue
		}

		switch pkt.opcode {
		case opAckV1:
			continue
		case opHardResetServerV2:
			// Server retransmitted HARD_RESET; re-ACK it.
			ack := encodeOpenVPNPacket(ovpnPacket{
				opcode:          opAckV1,
				sessionID:       c.clientSession,
				acks:            []uint32{pkt.packetID},
				remoteSessionID: c.serverSession,
			})
			_ = writeFramedPacket(c.raw, c.isTCP, ack)
			continue
		case opControlV1:
			ack := encodeOpenVPNPacket(ovpnPacket{
				opcode:          opAckV1,
				sessionID:       c.clientSession,
				acks:            []uint32{pkt.packetID},
				remoteSessionID: c.serverSession,
			})
			_ = writeFramedPacket(c.raw, c.isTCP, ack)

			if pkt.packetID < c.nextRecvPID {
				continue // duplicate retransmission
			}
			if _, exists := c.pendingRecv[pkt.packetID]; !exists {
				c.pendingRecv[pkt.packetID] = pkt.payload
			}
			for {
				data, ok := c.pendingRecv[c.nextRecvPID]
				if !ok {
					break
				}
				delete(c.pendingRecv, c.nextRecvPID)
				c.nextRecvPID++
				c.readBuf = append(c.readBuf, data...)
			}
			if len(c.readBuf) > 0 {
				n := copy(p, c.readBuf)
				c.readBuf = c.readBuf[n:]
				return n, nil
			}
		}
	}
}

func (c *openVPNTLSConn) Close() error                       { return c.raw.Close() }
func (c *openVPNTLSConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *openVPNTLSConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *openVPNTLSConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *openVPNTLSConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *openVPNTLSConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
