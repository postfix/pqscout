package openvpnprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func generateOVPNTestPKI(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OpenVPN Test Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(180 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	return tls.Certificate{
		Certificate: [][]byte{leafDER, rootDER},
		PrivateKey:  leafKey,
	}, pool
}

// startMockOpenVPNTCP starts a real loopback TCP OpenVPN control-channel server wrapping crypto/tls.Server.
func startMockOpenVPNTCP(t *testing.T, tlsCfg *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				raw, err := readFramedPacket(conn, true)
				if err != nil {
					return
				}
				pkt, err := decodeOpenVPNPacket(raw)
				if err != nil || pkt.opcode != opHardResetClientV2 {
					return
				}
				var srvSID [8]byte
				_, _ = rand.Read(srvSID[:])
				resp := encodeOpenVPNPacket(ovpnPacket{
					opcode:          opHardResetServerV2,
					sessionID:       srvSID,
					acks:            []uint32{pkt.packetID},
					remoteSessionID: pkt.sessionID,
					hasPacketID:     true,
					packetID:        0,
				})
				if err := writeFramedPacket(conn, true, resp); err != nil {
					return
				}
				// Wrap remaining control channel as server-side net.Conn and run real crypto/tls.Server!
				srvConn := &openVPNTLSConn{
					raw:           conn,
					isTCP:         true,
					clientSession: srvSID,
					serverSession: pkt.sessionID,
					nextSendPID:   1,
					nextRecvPID:   1,
					pendingRecv:   make(map[uint32][]byte),
				}
				sc := tls.Server(srvConn, tlsCfg)
				_ = sc.Handshake()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return ln.Addr().String()
}

// startMockOpenVPNUDP starts a real loopback UDP OpenVPN control-channel server wrapping crypto/tls.Server via net.Pipe.
func startMockOpenVPNUDP(t *testing.T, tlsCfg *tls.Config) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	type udpSession struct {
		srvSID      [8]byte
		cliSID      [8]byte
		pipeIn      net.Conn
		nextSendPID uint32
		nextRecvPID uint32
		pending     map[uint32][]byte
		mu          sync.Mutex
	}
	sessions := make(map[string]*udpSession)

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxOpenVPNPacketLen)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt, err := decodeOpenVPNPacket(buf[:n])
			if err != nil {
				continue
			}
			key := addr.String()

			if pkt.opcode == opHardResetClientV2 {
				var srvSID [8]byte
				_, _ = rand.Read(srvSID[:])
				resp := encodeOpenVPNPacket(ovpnPacket{
					opcode:          opHardResetServerV2,
					sessionID:       srvSID,
					acks:            []uint32{pkt.packetID},
					remoteSessionID: pkt.sessionID,
					hasPacketID:     true,
					packetID:        0,
				})
				_, _ = pc.WriteTo(resp, addr)

				p1, p2 := net.Pipe()
				s := &udpSession{
					srvSID:      srvSID,
					cliSID:      pkt.sessionID,
					pipeIn:      p1,
					nextSendPID: 1,
					nextRecvPID: 1,
					pending:     make(map[uint32][]byte),
				}
				sessions[key] = s

				// Forward tls.Server writes -> UDP P_CONTROL_V1 packets.
				go func(sess *udpSession, remote net.Addr, peer net.Conn) {
					defer peer.Close()
					rb := make([]byte, maxOpenVPNControlChunk)
					for {
						rn, rErr := peer.Read(rb)
						if rn > 0 {
							sess.mu.Lock()
							pid := sess.nextSendPID
							sess.nextSendPID++
							sess.mu.Unlock()
							out := encodeOpenVPNPacket(ovpnPacket{
								opcode:      opControlV1,
								sessionID:   sess.srvSID,
								hasPacketID: true,
								packetID:    pid,
								payload:     rb[:rn],
							})
							_, _ = pc.WriteTo(out, remote)
						}
						if rErr != nil {
							return
						}
					}
				}(s, addr, p1)

				go func(tlsSide net.Conn) {
					defer tlsSide.Close()
					sc := tls.Server(tlsSide, tlsCfg)
					_ = sc.Handshake()
				}(p2)
				continue
			}

			s := sessions[key]
			if s == nil || pkt.opcode != opControlV1 {
				continue
			}
			ack := encodeOpenVPNPacket(ovpnPacket{
				opcode:          opAckV1,
				sessionID:       s.srvSID,
				acks:            []uint32{pkt.packetID},
				remoteSessionID: s.cliSID,
			})
			_, _ = pc.WriteTo(ack, addr)

			s.mu.Lock()
			s.pending[pkt.packetID] = pkt.payload
			var toWrite []byte
			for {
				d, ok := s.pending[s.nextRecvPID]
				if !ok {
					break
				}
				delete(s.pending, s.nextRecvPID)
				s.nextRecvPID++
				toWrite = append(toWrite, d...)
			}
			s.mu.Unlock()
			if len(toWrite) > 0 {
				_, _ = s.pipeIn.Write(toWrite)
			}
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

func makeDial(network, addr string, timeout time.Duration) model.DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		return conn, nil
	}
}

func TestProbe_OpenVPNUDP_HybridPQCTLS13(t *testing.T) {
	cert, pool := generateOVPNTestPKI(t, "ovpn-udp.example.test")
	addr := startMockOpenVPNUDP(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})

	var out model.EndpointResult
	NewProber(pool).Probe(context.Background(), makeDial("udp", addr, 500*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     1194,
		Protocol: model.ProtocolOpenVPN,
		SNI:      "ovpn-udp.example.test",
	}, &out)

	if out.Error != nil || out.TLS == nil {
		t.Fatalf("unexpected error=%+v tls=%+v", out.Error, out.TLS)
	}
	if out.TLS.VPNTransport != "openvpn-udp" || out.TLS.NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("unexpected OpenVPN UDP result: %+v", out.TLS)
	}
	if out.TLS.ChainTrust == nil || !out.TLS.ChainTrust.Trusted || len(out.TLS.CertChain) != 2 {
		t.Fatalf("expected trusted 2-cert chain, got len=%d trust=%+v", len(out.TLS.CertChain), out.TLS.ChainTrust)
	}
}

func TestProbe_OpenVPNTCP_HybridPQCTLS13(t *testing.T) {
	cert, pool := generateOVPNTestPKI(t, "ovpn-tcp.example.test")
	addr := startMockOpenVPNTCP(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})

	var out model.EndpointResult
	NewProber(pool).Probe(context.Background(), makeDial("tcp", addr, 500*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     1194,
		Protocol: model.ProtocolOpenVPNTCP,
		SNI:      "ovpn-tcp.example.test",
	}, &out)

	if out.Error != nil || out.TLS == nil {
		t.Fatalf("unexpected error=%+v tls=%+v", out.Error, out.TLS)
	}
	if out.TLS.VPNTransport != "openvpn-tcp" || out.TLS.NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("unexpected OpenVPN TCP result: %+v", out.TLS)
	}
	if out.TLS.ChainTrust == nil || !out.TLS.ChainTrust.Trusted {
		t.Fatalf("expected trusted chain, got %+v", out.TLS.ChainTrust)
	}
}

func TestProbe_OpenVPNTimeoutMentionsTLSAuth(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var out model.EndpointResult
	fastProber(&sleepLog{}).Probe(context.Background(), makeDial("udp", pc.LocalAddr().String(), 80*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     1194,
		Protocol: model.ProtocolOpenVPN,
		SNI:      "silent.example.test",
	}, &out)
	if out.Error == nil || out.Error.Stage != "openvpn_reset" || out.Error.Code != "timeout" || !strings.Contains(out.Error.Message, "tls-auth") {
		t.Fatalf("expected timeout at openvpn_reset mentioning tls-auth, got %+v", out.Error)
	}
}
