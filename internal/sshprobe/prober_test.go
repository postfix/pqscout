package sshprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math"
	"math/big"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// Test helper: write an RFC 4253 unencrypted binary packet.
func testWritePacket(w io.Writer, payload []byte) error {
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	if 5+len(payload)+padLen < 16 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	buf := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(buf[0:4], pktLen)
	buf[4] = byte(padLen)
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

func testReadPacket(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[:])
	body := make([]byte, pktLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	padLen := int(body[0])
	return body[1 : int(pktLen)-padLen], nil
}

func testAppendString(dst []byte, s []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, s...)
}

func testBuildKexInitPayload(kex, hostKeys, c2s, s2c, macC2S, macS2C, compC2S, compS2C []string) []byte {
	var buf []byte
	buf = append(buf, 20) // SSH_MSG_KEXINIT
	var cookie [16]byte
	_, _ = rand.Read(cookie[:])
	buf = append(buf, cookie[:]...)
	for _, nl := range [][]string{
		kex, hostKeys, c2s, s2c, macC2S, macS2C, compC2S, compS2C, nil, nil,
	} {
		buf = testAppendString(buf, []byte(strings.Join(nl, ",")))
	}
	buf = append(buf, 0)          // first_kex_packet_follows = false
	buf = append(buf, 0, 0, 0, 0) // reserved
	return buf
}

func startMockSSHServer(t *testing.T, handler func(conn net.Conn)) (model.DialFunc, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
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
				handler(conn)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
					_ = tc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
					_, _ = io.Copy(io.Discard, tc)
				}
			}(c)
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	cleanup := func() {
		_ = ln.Close()
		<-done
	}
	return dial, cleanup
}

func TestBannerAndKexInitCapture(t *testing.T) {
	var gotClientBanner string
	dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
		// Send 2 pre-banner comment lines, then the SSH-2.0 banner.
		_, _ = io.WriteString(conn, "Welcome to test SSH\r\n")
		_, _ = io.WriteString(conn, "Authorized access only\r\n")
		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")

		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		gotClientBanner = line

		// Send SSH_MSG_IGNORE (2) and SSH_MSG_DEBUG (4) before SSH_MSG_KEXINIT (20).
		_ = testWritePacket(conn, append([]byte{2}, testAppendString(nil, []byte("ignore-me"))...))
		debugPayload := []byte{4, 1}
		debugPayload = testAppendString(debugPayload, []byte("debug-msg"))
		debugPayload = testAppendString(debugPayload, []byte("en"))
		_ = testWritePacket(conn, debugPayload)

		// Advertise hybrid PQC + pseudo-algorithms + sntrup (no mutual Phase 2 KEX when testing Phase 1 only? Let's include sntrup only so Phase 2 warns ssh_no_mutual_kex cleanly or include no host keys).
		kexInit := testBuildKexInitPayload(
			[]string{"sntrup761x25519-sha512@openssh.com", "ext-info-s", "kex-strict-s-v00@openssh.com"},
			[]string{"ssh-ed25519"},
			[]string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
			[]string{"aes256-gcm@openssh.com"},
			[]string{"hmac-sha2-256-etm@openssh.com"},
			[]string{"hmac-sha2-512-etm@openssh.com"},
			[]string{"none", "zlib@openssh.com"},
			[]string{"none"},
		)
		_ = testWritePacket(conn, kexInit)
	})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var out model.EndpointResult
	NewProber().Probe(ctx, dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)

	if out.Error != nil {
		t.Fatalf("unexpected error: %+v", out.Error)
	}
	if gotClientBanner != "SSH-2.0-pqscout_1.0\r\n" {
		t.Fatalf("client banner = %q, want %q", gotClientBanner, "SSH-2.0-pqscout_1.0\r\n")
	}
	if out.SSH == nil {
		t.Fatalf("out.SSH is nil")
	}
	if out.SSH.Banner != "SSH-2.0-OpenSSH_9.9" {
		t.Fatalf("Banner = %q, want %q", out.SSH.Banner, "SSH-2.0-OpenSSH_9.9")
	}
	wantKEX := []string{"sntrup761x25519-sha512@openssh.com"}
	if !reflect.DeepEqual(out.SSH.KEXAlgorithms, wantKEX) {
		t.Fatalf("KEXAlgorithms = %v, want %v", out.SSH.KEXAlgorithms, wantKEX)
	}
	if !reflect.DeepEqual(out.SSH.HostKeyAlgorithms, []string{"ssh-ed25519"}) {
		t.Fatalf("HostKeyAlgorithms = %v", out.SSH.HostKeyAlgorithms)
	}
	if !reflect.DeepEqual(out.SSH.CiphersC2S, []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"}) {
		t.Fatalf("CiphersC2S = %v", out.SSH.CiphersC2S)
	}
	if !reflect.DeepEqual(out.SSH.CiphersS2C, []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("CiphersS2C = %v", out.SSH.CiphersS2C)
	}
	if !reflect.DeepEqual(out.SSH.MACsC2S, []string{"hmac-sha2-256-etm@openssh.com"}) {
		t.Fatalf("MACsC2S = %v", out.SSH.MACsC2S)
	}
	if !reflect.DeepEqual(out.SSH.MACsS2C, []string{"hmac-sha2-512-etm@openssh.com"}) {
		t.Fatalf("MACsS2C = %v", out.SSH.MACsS2C)
	}
	if !reflect.DeepEqual(out.SSH.CompressionC2S, []string{"none", "zlib@openssh.com"}) {
		t.Fatalf("CompressionC2S = %v", out.SSH.CompressionC2S)
	}
	if !reflect.DeepEqual(out.SSH.CompressionS2C, []string{"none"}) {
		t.Fatalf("CompressionS2C = %v", out.SSH.CompressionS2C)
	}
	_ = bytes.Equal // keep bytes imported if needed later
}

func TestPhase1BoundsAndErrors(t *testing.T) {
	t.Run("exact_32_pre_banner_lines_allowed", func(t *testing.T) {
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			for i := 0; i < 32; i++ {
				_, _ = io.WriteString(conn, "pre-banner line\r\n")
			}
			_, _ = io.WriteString(conn, "SSH-2.0-BoundaryOK\r\n")
			kexInit := testBuildKexInitPayload(
				[]string{"sntrup761x25519-sha512"},
				[]string{"ssh-ed25519"},
				[]string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"},
				[]string{"hmac-sha2-256"}, []string{"hmac-sha2-256"},
				[]string{"none"}, []string{"none"},
			)
			_ = testWritePacket(conn, kexInit)
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil {
			t.Fatalf("unexpected error: %+v", out.Error)
		}
		if out.SSH == nil || out.SSH.Banner != "SSH-2.0-BoundaryOK" {
			t.Fatalf("got SSH=%+v, want Banner=SSH-2.0-BoundaryOK", out.SSH)
		}
	})

	t.Run("too_many_pre_banner_lines", func(t *testing.T) {
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			for i := 0; i < 33; i++ {
				_, _ = io.WriteString(conn, "spam line\r\n")
			}
			_, _ = io.WriteString(conn, "SSH-2.0-TooLate\r\n")
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_, _ = io.Copy(io.Discard, conn)
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error == nil || out.Error.Code != "protocol_error" || out.Error.Stage != "ssh_kexinit" {
			t.Fatalf("Error = %+v, want protocol_error at ssh_kexinit", out.Error)
		}
		if out.SSH != nil {
			t.Fatalf("expected out.SSH == nil on pre-observation error")
		}
	})

	t.Run("oversized_banner_line", func(t *testing.T) {
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-"+strings.Repeat("A", 4100)+"\r\n")
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error == nil || out.Error.Code != "protocol_error" || out.Error.Stage != "ssh_kexinit" {
			t.Fatalf("Error = %+v, want protocol_error at ssh_kexinit", out.Error)
		}
		if out.SSH != nil {
			t.Fatalf("expected out.SSH == nil")
		}
	})

	t.Run("oversized_binary_packet", func(t *testing.T) {
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-BigPkt\r\n")
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], maxSSHPacketBytes+1)
			_, _ = conn.Write(hdr[:])
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error == nil || out.Error.Code != "protocol_error" || out.Error.Stage != "ssh_kexinit" {
			t.Fatalf("Error = %+v, want protocol_error at ssh_kexinit", out.Error)
		}
		if out.SSH != nil {
			t.Fatalf("expected out.SSH == nil")
		}
	})

	t.Run("dial_errors", func(t *testing.T) {
		cases := []struct {
			name     string
			err      error
			wantCode string
		}{
			{"circuit_open", model.ErrCircuitOpen, "circuit_open"},
			{"budget_exceeded", model.ErrProbeBudgetExceeded, ""}, // a cut: no legacy error, a probe_budget record instead
			{"timeout", context.DeadlineExceeded, "timeout"},
			{"op_error", &net.OpError{Op: "dial", Net: "tcp", Err: io.EOF}, "dial_error"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out model.EndpointResult
				NewProber().Probe(context.Background(), func(ctx context.Context) (net.Conn, error) {
					return nil, tc.err
				}, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
				if tc.wantCode == "" {
					if out.Error != nil || len(out.Probes) != 1 || out.Probes[0].Reason != model.ReasonProbeBudget {
						t.Fatalf("Error = %+v probes = %+v, want probe_budget record only", out.Error, out.Probes)
					}
					return
				}
				if out.Error == nil || out.Error.Code != tc.wantCode || out.Error.Stage != "ssh_kexinit" {
					t.Fatalf("Error = %+v, want Code=%q Stage=ssh_kexinit", out.Error, tc.wantCode)
				}
			})
		}
	})
}

func testAppendMPInt(dst []byte, n *big.Int) []byte {
	if n == nil || n.Sign() == 0 {
		return testAppendString(dst, nil)
	}
	b := n.Bytes()
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return testAppendString(dst, b)
}

func testBuildRSAPubBlob(bits int) []byte {
	k, _ := rsa.GenerateKey(rand.Reader, bits)
	var out []byte
	out = testAppendString(out, []byte("ssh-rsa"))
	out = testAppendMPInt(out, big.NewInt(int64(k.E)))
	out = testAppendMPInt(out, k.N)
	return out
}

func testBuildECDSAPubBlob(curve elliptic.Curve, sshCurve string) []byte {
	k, _ := ecdsa.GenerateKey(curve, rand.Reader)
	q := elliptic.Marshal(curve, k.X, k.Y)
	var out []byte
	out = testAppendString(out, []byte("ecdsa-sha2-"+sshCurve))
	out = testAppendString(out, []byte(sshCurve))
	out = testAppendString(out, q)
	return out
}

func testBuildEd25519PubBlob() []byte {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var out []byte
	out = testAppendString(out, []byte("ssh-ed25519"))
	out = testAppendString(out, pub)
	return out
}

func testBuildDSAPubBlob(pBits int) []byte {
	p := new(big.Int).SetBit(new(big.Int), pBits-1, 1)
	p.SetBit(p, 0, 1)
	q := big.NewInt(7)
	g := big.NewInt(2)
	y := big.NewInt(5)
	var out []byte
	out = testAppendString(out, []byte("ssh-dss"))
	out = testAppendMPInt(out, p)
	out = testAppendMPInt(out, q)
	out = testAppendMPInt(out, g)
	out = testAppendMPInt(out, y)
	return out
}

func testFingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func TestPhase2KEXAndMultiHostKeys(t *testing.T) {
	rsaBlob := testBuildRSAPubBlob(2048)
	p256Blob := testBuildECDSAPubBlob(elliptic.P256(), "nistp256")
	p384Blob := testBuildECDSAPubBlob(elliptic.P384(), "nistp384")
	p521Blob := testBuildECDSAPubBlob(elliptic.P521(), "nistp521")
	edBlob := testBuildEd25519PubBlob()
	dsaBlob := testBuildDSAPubBlob(1024)

	t.Run("all_phase2_kex_encoders_and_multi_host_keys", func(t *testing.T) {
		kexCases := []struct {
			kexName string
			checkQC func(t *testing.T, qc []byte)
		}{
			{
				"mlkem1024nistp384-sha384",
				func(t *testing.T, qc []byte) {
					if len(qc) != 1568+97 {
						t.Fatalf("mlkem1024nistp384 Q_C len = %d, want %d", len(qc), 1568+97)
					}
					if _, err := mlkem.NewEncapsulationKey1024(qc[:1568]); err != nil {
						t.Fatalf("invalid MLKEM1024 ek prefix: %v", err)
					}
					if _, err := ecdh.P384().NewPublicKey(qc[1568:]); err != nil {
						t.Fatalf("invalid P384 suffix: %v", err)
					}
				},
			},
			{
				"mlkem768x25519-sha256",
				func(t *testing.T, qc []byte) {
					if len(qc) != 1184+32 {
						t.Fatalf("mlkem768x25519 Q_C len = %d, want %d", len(qc), 1184+32)
					}
					if _, err := mlkem.NewEncapsulationKey768(qc[:1184]); err != nil {
						t.Fatalf("invalid MLKEM768 ek prefix: %v", err)
					}
					if _, err := ecdh.X25519().NewPublicKey(qc[1184:]); err != nil {
						t.Fatalf("invalid X25519 suffix: %v", err)
					}
				},
			},
			{
				"mlkem768nistp256-sha256",
				func(t *testing.T, qc []byte) {
					if len(qc) != 1184+65 {
						t.Fatalf("mlkem768nistp256 Q_C len = %d, want %d", len(qc), 1184+65)
					}
					if _, err := mlkem.NewEncapsulationKey768(qc[:1184]); err != nil {
						t.Fatalf("invalid MLKEM768 ek prefix: %v", err)
					}
					if _, err := ecdh.P256().NewPublicKey(qc[1184:]); err != nil {
						t.Fatalf("invalid P256 suffix: %v", err)
					}
				},
			},
			{"ecdh-sha2-nistp384", func(t *testing.T, qc []byte) {
				if _, err := ecdh.P384().NewPublicKey(qc); err != nil {
					t.Fatalf("invalid P384: %v", err)
				}
			}},
			{"ecdh-sha2-nistp521", func(t *testing.T, qc []byte) {
				if _, err := ecdh.P521().NewPublicKey(qc); err != nil {
					t.Fatalf("invalid P521: %v", err)
				}
			}},
			{"curve25519-sha256", func(t *testing.T, qc []byte) {
				if _, err := ecdh.X25519().NewPublicKey(qc); err != nil {
					t.Fatalf("invalid X25519: %v", err)
				}
			}},
			{"curve25519-sha256@libssh.org", func(t *testing.T, qc []byte) {
				if _, err := ecdh.X25519().NewPublicKey(qc); err != nil {
					t.Fatalf("invalid X25519: %v", err)
				}
			}},
			{"ecdh-sha2-nistp256", func(t *testing.T, qc []byte) {
				if _, err := ecdh.P256().NewPublicKey(qc); err != nil {
					t.Fatalf("invalid P256: %v", err)
				}
			}},
			{"diffie-hellman-group16-sha512", func(t *testing.T, qc []byte) {
				if len(qc) == 0 || (qc[0]&0x80) != 0 {
					t.Fatalf("invalid mpint sign bit or empty DH16 e")
				}
				e := new(big.Int).SetBytes(qc)
				if e.Cmp(big.NewInt(1)) <= 0 {
					t.Fatalf("DH16 e <= 1")
				}
			}},
			{"diffie-hellman-group14-sha256", func(t *testing.T, qc []byte) {
				if len(qc) == 0 || (qc[0]&0x80) != 0 {
					t.Fatalf("invalid mpint sign bit or empty DH14 e")
				}
				e := new(big.Int).SetBytes(qc)
				if e.Cmp(big.NewInt(1)) <= 0 {
					t.Fatalf("DH14 e <= 1")
				}
			}},
			{"diffie-hellman-group14-sha1", func(t *testing.T, qc []byte) {
				if len(qc) == 0 || (qc[0]&0x80) != 0 {
					t.Fatalf("invalid mpint sign bit or empty DH14 e")
				}
				e := new(big.Int).SetBytes(qc)
				if e.Cmp(big.NewInt(1)) <= 0 {
					t.Fatalf("DH14 e <= 1")
				}
			}},
		}

		for _, kc := range kexCases {
			t.Run(kc.kexName, func(t *testing.T) {
				var conns atomic.Int32
				var sawNewKeys atomic.Bool
				keyMap := map[string][]byte{
					"rsa-sha2-512":        rsaBlob,
					"rsa-sha2-256":        rsaBlob,
					"ssh-rsa":             rsaBlob,
					"ecdsa-sha2-nistp256": p256Blob,
					"ecdsa-sha2-nistp384": p384Blob,
					"ecdsa-sha2-nistp521": p521Blob,
					"ssh-ed25519":         edBlob,
					"ssh-dss":             dsaBlob,
				}
				dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
					conns.Add(1)
					_, _ = io.WriteString(conn, "SSH-2.0-MockPQC\r\n")
					br := bufio.NewReader(conn)
					if _, err := br.ReadString('\n'); err != nil {
						return
					}
					srvKex := testBuildKexInitPayload(
						[]string{kc.kexName, "ext-info-s"},
						[]string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed25519", "ssh-dss"},
						[]string{"aes256-gcm@openssh.com", "aes128-ctr"},
						[]string{"chacha20-poly1305@openssh.com", "aes128-ctr"},
						[]string{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256"},
						[]string{"hmac-sha2-384", "hmac-sha2-256"},
						[]string{"none", "zlib@openssh.com"},
						[]string{"none"},
					)
					_ = testWritePacket(conn, srvKex)

					pkt, err := testReadPacket(br)
					if err != nil {
						return
					}
					cliKex, err := parseKexInit(pkt)
					if err != nil {
						return
					}
					// If Phase 2, verify echoed cipher/mac/comp and read KEX_*_INIT
					if len(cliKex.KexAlgorithms) == 1 && cliKex.KexAlgorithms[0] == kc.kexName {
						if !reflect.DeepEqual(cliKex.CiphersC2S, []string{"aes256-gcm@openssh.com"}) ||
							!reflect.DeepEqual(cliKex.CiphersS2C, []string{"chacha20-poly1305@openssh.com"}) ||
							!reflect.DeepEqual(cliKex.MACsC2S, []string{"hmac-sha2-512-etm@openssh.com"}) ||
							!reflect.DeepEqual(cliKex.MACsS2C, []string{"hmac-sha2-384"}) ||
							!reflect.DeepEqual(cliKex.CompressionC2S, []string{"none"}) ||
							!reflect.DeepEqual(cliKex.CompressionS2C, []string{"none"}) {
							t.Errorf("client KEXINIT did not echo server first cipher/mac/comp: %+v", cliKex)
							return
						}
						initPkt, err := testReadPacket(br)
						if err != nil || len(initPkt) < 5 || initPkt[0] != 30 {
							t.Errorf("expected msg 30, got err=%v pkt=%v", err, initPkt)
							return
						}
						qc, _, err := readSSHString(initPkt[1:])
						if err != nil {
							t.Errorf("bad Q_C string: %v", err)
							return
						}
						kc.checkQC(t, qc)
						var chosenHK string
						for _, hk := range cliKex.HostKeyAlgs {
							if _, ok := keyMap[hk]; ok {
								chosenHK = hk
								break
							}
						}
						if chosenHK == "" {
							_ = testWritePacket(conn, []byte{sshMsgDisconnect, 0, 0, 0, 3})
							return
						}
						var reply []byte
						reply = append(reply, 31)
						reply = testAppendString(reply, keyMap[chosenHK])
						reply = testAppendString(reply, []byte("server-ephem"))
						reply = testAppendString(reply, []byte("sig"))
						_ = testWritePacket(conn, reply)

						// Ensure client closes immediately without sending NEWKEYS (21)
						next, err := testReadPacket(br)
						if err == nil && len(next) > 0 {
							sawNewKeys.Store(true)
						}
					}
				})
				defer cleanup()

				var out model.EndpointResult
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				NewProber().Probe(ctx, dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)

				if out.Error != nil {
					t.Fatalf("unexpected error: %+v", out.Error)
				}
				if sawNewKeys.Load() {
					t.Fatalf("client sent packet after KEX_*_REPLY")
				}
				// 1 Phase 1 + 1 grouped RSA + 5 remaining host keys = 7 connections
				if got := conns.Load(); got != 7 {
					t.Fatalf("total connections = %d, want 7 (RSA grouped)", got)
				}
				if len(out.SSH.HostKeys) != 6 {
					t.Fatalf("got %d host keys, want 6: %+v", len(out.SSH.HostKeys), out.SSH.HostKeys)
				}
				byFP := map[string]model.SSHHostKeyInfo{}
				for _, hk := range out.SSH.HostKeys {
					byFP[hk.SHA256Fingerprint] = hk
				}
				if got := byFP[testFingerprint(rsaBlob)]; got.KeyType != "RSA" || got.Bits != 2048 || got.Algorithm != "rsa-sha2-512" {
					t.Fatalf("RSA entry mismatch: %+v", got)
				}
				if got := byFP[testFingerprint(p256Blob)]; got.KeyType != "ECDSA" || got.Curve != "P-256" || got.Bits != 256 {
					t.Fatalf("P256 entry mismatch: %+v", got)
				}
				if got := byFP[testFingerprint(p384Blob)]; got.KeyType != "ECDSA" || got.Curve != "P-384" || got.Bits != 384 {
					t.Fatalf("P384 entry mismatch: %+v", got)
				}
				if got := byFP[testFingerprint(p521Blob)]; got.KeyType != "ECDSA" || got.Curve != "P-521" || got.Bits != 521 {
					t.Fatalf("P521 entry mismatch: %+v", got)
				}
				if got := byFP[testFingerprint(edBlob)]; got.KeyType != "Ed25519" || got.Bits != 256 {
					t.Fatalf("Ed25519 entry mismatch: %+v", got)
				}
				if got := byFP[testFingerprint(dsaBlob)]; got.KeyType != "DSA" || got.Bits != 1024 {
					t.Fatalf("DSA entry mismatch: %+v", got)
				}
			})
		}
	})

	t.Run("rsa_fallback_and_fingerprint_dedup", func(t *testing.T) {
		var mu sync.Mutex
		var offered [][]string
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-RSAFallback\r\n")
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			srvKex := testBuildKexInitPayload(
				[]string{"mlkem1024nistp384-sha384"},
				[]string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519", "ssh-ed25519-dup"},
				[]string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"},
				[]string{"hmac-sha2-384"}, []string{"hmac-sha2-384"},
				[]string{"none"}, []string{"none"},
			)
			_ = testWritePacket(conn, srvKex)
			pkt, err := testReadPacket(br)
			if err != nil {
				return
			}
			cliKex, err := parseKexInit(pkt)
			if err != nil {
				return
			}
			if len(cliKex.KexAlgorithms) != 1 || cliKex.KexAlgorithms[0] != "mlkem1024nistp384-sha384" {
				return
			}
			mu.Lock()
			offered = append(offered, cliKex.HostKeyAlgs)
			mu.Unlock()

			// Read KEX_HYBRID_INIT
			if _, err := testReadPacket(br); err != nil {
				return
			}
			// Reject when rsa-sha2-512 is first; accept rsa-sha2-256 and ed25519
			if cliKex.HostKeyAlgs[0] == "rsa-sha2-512" {
				_ = testWritePacket(conn, []byte{sshMsgDisconnect, 0, 0, 0, 3})
				return
			}
			var blob []byte
			switch cliKex.HostKeyAlgs[0] {
			case "rsa-sha2-256":
				blob = rsaBlob
			case "ssh-ed25519", "ssh-ed25519-dup":
				blob = edBlob
			default:
				_ = testWritePacket(conn, []byte{sshMsgDisconnect, 0, 0, 0, 3})
				return
			}
			var reply []byte
			reply = append(reply, 31)
			reply = testAppendString(reply, blob)
			reply = testAppendString(reply, []byte("ephem"))
			reply = testAppendString(reply, []byte("sig"))
			_ = testWritePacket(conn, reply)
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil {
			t.Fatalf("unexpected error: %+v", out.Error)
		}
		if len(out.SSH.HostKeys) != 2 {
			t.Fatalf("got %d deduplicated keys, want 2: %+v", len(out.SSH.HostKeys), out.SSH.HostKeys)
		}
		if out.SSH.HostKeys[0].Algorithm != "rsa-sha2-256" {
			t.Fatalf("RSA fallback algorithm = %q, want rsa-sha2-256", out.SSH.HostKeys[0].Algorithm)
		}
		// Ensure ssh-rsa was NOT probed separately after rsa-sha2-256 succeeded
		if len(offered) != 4 {
			t.Fatalf("expected 4 Phase 2 probes (rsa-512 fail, rsa-256 ok, ed25519, ed25519-dup), got %v", offered)
		}
	})
}

func TestNoMutualKEXAndPQCHostKeys(t *testing.T) {
	t.Run("no_mutual_kex_warning", func(t *testing.T) {
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-NoMutual\r\n")
			srvKex := testBuildKexInitPayload(
				[]string{"sntrup761x25519-sha512", "diffie-hellman-group1-sha1"},
				[]string{"ssh-ed25519"},
				[]string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"},
				[]string{"hmac-sha2-256"}, []string{"hmac-sha2-256"},
				[]string{"none"}, []string{"none"},
			)
			_ = testWritePacket(conn, srvKex)
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil {
			t.Fatalf("unexpected error: %+v", out.Error)
		}
		if len(out.SSH.HostKeys) != 0 {
			t.Fatalf("expected empty HostKeys, got %+v", out.SSH.HostKeys)
		}
		foundWarn := false
		for _, w := range out.Warnings {
			if w == "ssh_no_mutual_kex" {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("expected ssh_no_mutual_kex in Warnings, got %v", out.Warnings)
		}
	})

	t.Run("pqc_and_unknown_wire_host_keys", func(t *testing.T) {
		keyNames := []string{"ssh-mldsa65", "SLHDSA-SHA2-128s", "ssh-dilithium3", "sphincs-sha256", "custom-classical-sig"}
		blobs := map[string][]byte{}
		for _, name := range keyNames {
			var b []byte
			b = testAppendString(b, []byte(name))
			b = testAppendString(b, []byte("opaque-pk-"+name))
			blobs[name] = b
		}
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-PQCHostKeys\r\n")
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			_ = testWritePacket(conn, testBuildKexInitPayload(
				[]string{"mlkem1024nistp384-sha384"},
				keyNames,
				[]string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"},
				[]string{"hmac-sha2-384"}, []string{"hmac-sha2-384"},
				[]string{"none"}, []string{"none"},
			))
			pkt, err := testReadPacket(br)
			if err != nil {
				return
			}
			cliKex, err := parseKexInit(pkt)
			if err != nil || len(cliKex.HostKeyAlgs) == 0 {
				return
			}
			if _, err := testReadPacket(br); err != nil {
				return
			}
			var reply []byte
			reply = append(reply, 31)
			reply = testAppendString(reply, blobs[cliKex.HostKeyAlgs[0]])
			reply = testAppendString(reply, []byte("ephem"))
			reply = testAppendString(reply, []byte("sig"))
			_ = testWritePacket(conn, reply)
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil {
			t.Fatalf("unexpected error: %+v", out.Error)
		}
		if len(out.SSH.HostKeys) != len(keyNames) {
			t.Fatalf("got %d host keys, want %d", len(out.SSH.HostKeys), len(keyNames))
		}
		for i, name := range keyNames {
			hk := out.SSH.HostKeys[i]
			wantPQC := name != "custom-classical-sig"
			if hk.KeyType != name || hk.IsPQC != wantPQC {
				t.Fatalf("entry %d = %+v, want KeyType=%q IsPQC=%v", i, hk, name, wantPQC)
			}
		}
	})

	t.Run("rfc3526_primes_valid", func(t *testing.T) {
		if dhGroup14Prime.BitLen() != 2048 || !dhGroup14Prime.ProbablyPrime(20) {
			t.Fatalf("dhGroup14Prime invalid: bits=%d prime=%v", dhGroup14Prime.BitLen(), dhGroup14Prime.ProbablyPrime(20))
		}
		if dhGroup16Prime.BitLen() != 4096 || !dhGroup16Prime.ProbablyPrime(20) {
			t.Fatalf("dhGroup16Prime invalid: bits=%d prime=%v", dhGroup16Prime.BitLen(), dhGroup16Prime.ProbablyPrime(20))
		}
	})
}

func testBuildOpenSSHCert(
	certWireType string,
	embeddedPubFields []byte,
	certType uint32,
	keyID string,
	principals []string,
	validAfter, validBefore uint64,
	sigKeyBlob []byte,
	sigAlg string,
) []byte {
	var b []byte
	b = testAppendString(b, []byte(certWireType))
	b = testAppendString(b, []byte("nonce-32-bytes-placeholder-12345"))
	b = append(b, embeddedPubFields...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], 42) // serial
	b = append(b, u64[:]...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], certType)
	b = append(b, u32[:]...)
	b = testAppendString(b, []byte(keyID))
	var prinBuf []byte
	for _, p := range principals {
		prinBuf = testAppendString(prinBuf, []byte(p))
	}
	b = testAppendString(b, prinBuf)
	binary.BigEndian.PutUint64(u64[:], validAfter)
	b = append(b, u64[:]...)
	binary.BigEndian.PutUint64(u64[:], validBefore)
	b = append(b, u64[:]...)
	b = testAppendString(b, nil) // critical options
	b = testAppendString(b, nil) // extensions
	b = testAppendString(b, nil) // reserved
	b = testAppendString(b, sigKeyBlob)
	var sigBuf []byte
	sigBuf = testAppendString(sigBuf, []byte(sigAlg))
	sigBuf = testAppendString(sigBuf, []byte("mock-sig-bytes"))
	b = testAppendString(b, sigBuf)
	return b
}

func testRawKeyFieldsWithoutType(blob []byte) []byte {
	_, rest, err := readSSHString(blob)
	if err != nil {
		panic(err)
	}
	return rest
}

func TestOpenSSHCertificates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	edCA := testBuildEd25519PubBlob()
	rsaCA := testBuildRSAPubBlob(4096)

	edCert := testBuildOpenSSHCert(
		"ssh-ed25519-cert-v01@openssh.com",
		testRawKeyFieldsWithoutType(testBuildEd25519PubBlob()),
		2,
		"host-ed25519-cert",
		[]string{"ssh.example.test", "10.0.0.1"},
		uint64(now.Add(-24*time.Hour).Unix()),
		uint64(now.Add(30*24*time.Hour+30*time.Minute).Unix()),
		edCA,
		"ssh-ed25519",
	)
	rsaForeverCert := testBuildOpenSSHCert(
		"rsa-sha2-512-cert-v01@openssh.com",
		testRawKeyFieldsWithoutType(testBuildRSAPubBlob(2048)),
		2,
		"rsa-forever",
		[]string{"bastion.example.test"},
		uint64(now.Add(-48*time.Hour).Unix()),
		math.MaxUint64,
		rsaCA,
		"rsa-sha2-512",
	)
	ecdsaUserMaxInt64Cert := testBuildOpenSSHCert(
		"ecdsa-sha2-nistp384-cert-v01@openssh.com",
		testRawKeyFieldsWithoutType(testBuildECDSAPubBlob(elliptic.P384(), "nistp384")),
		1,
		"user-p384",
		[]string{"alice"},
		uint64(math.MaxInt64)+100, // overflow valid_after
		math.MaxInt64,             // exact boundary >= math.MaxInt64
		edCA,
		"ssh-ed25519",
	)

	certs := map[string][]byte{
		"ssh-ed25519-cert-v01@openssh.com":         edCert,
		"rsa-sha2-512-cert-v01@openssh.com":        rsaForeverCert,
		"ecdsa-sha2-nistp384-cert-v01@openssh.com": ecdsaUserMaxInt64Cert,
	}

	dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSHCerts\r\n")
		br := bufio.NewReader(conn)
		if _, err := br.ReadString('\n'); err != nil {
			return
		}
		_ = testWritePacket(conn, testBuildKexInitPayload(
			[]string{"mlkem768x25519-sha256"},
			[]string{
				"ssh-ed25519-cert-v01@openssh.com",
				"rsa-sha2-512-cert-v01@openssh.com",
				"ecdsa-sha2-nistp384-cert-v01@openssh.com",
			},
			[]string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"},
			[]string{"hmac-sha2-256"}, []string{"hmac-sha2-256"},
			[]string{"none"}, []string{"none"},
		))
		pkt, err := testReadPacket(br)
		if err != nil {
			return
		}
		cliKex, err := parseKexInit(pkt)
		if err != nil || len(cliKex.HostKeyAlgs) == 0 {
			return
		}
		if _, err := testReadPacket(br); err != nil {
			return
		}
		var reply []byte
		reply = append(reply, 31)
		reply = testAppendString(reply, certs[cliKex.HostKeyAlgs[0]])
		reply = testAppendString(reply, []byte("ephem"))
		reply = testAppendString(reply, []byte("sig"))
		_ = testWritePacket(conn, reply)
	})
	defer cleanup()

	var out model.EndpointResult
	NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
	if out.Error != nil {
		t.Fatalf("unexpected error: %+v", out.Error)
	}
	if len(out.SSH.HostKeys) != 3 {
		t.Fatalf("got %d host keys, want 3: %+v", len(out.SSH.HostKeys), out.SSH.HostKeys)
	}

	k0 := out.SSH.HostKeys[0]
	if k0.KeyType != "Ed25519" || k0.Bits != 256 || k0.SHA256Fingerprint != testFingerprint(edCert) {
		t.Fatalf("k0 key mismatch: %+v", k0)
	}
	if k0.Certificate == nil || k0.Certificate.CertType != "host" || k0.Certificate.KeyID != "host-ed25519-cert" ||
		k0.Certificate.SignatureAlgorithm != "ssh-ed25519" || k0.Certificate.Forever ||
		k0.Certificate.ValidBefore == nil || k0.Certificate.RemainingDays == nil || *k0.Certificate.RemainingDays != 30 ||
		!reflect.DeepEqual(k0.Certificate.Principals, []string{"ssh.example.test", "10.0.0.1"}) {
		t.Fatalf("k0 cert mismatch: %+v", k0.Certificate)
	}

	k1 := out.SSH.HostKeys[1]
	if k1.KeyType != "RSA" || k1.Bits != 2048 || k1.Certificate == nil ||
		!k1.Certificate.Forever || k1.Certificate.ValidBefore != nil || k1.Certificate.RemainingDays != nil ||
		k1.Certificate.SignatureAlgorithm != "rsa-sha2-512" {
		t.Fatalf("k1 forever RSA cert mismatch: %+v, cert=%+v", k1, k1.Certificate)
	}

	k2 := out.SSH.HostKeys[2]
	if k2.KeyType != "ECDSA" || k2.Curve != "P-384" || k2.Bits != 384 || k2.Certificate == nil ||
		k2.Certificate.CertType != "user" || !k2.Certificate.Forever ||
		k2.Certificate.ValidBefore != nil || k2.Certificate.RemainingDays != nil ||
		k2.Certificate.ValidAfter.Unix() != math.MaxInt64 {
		t.Fatalf("k2 P-384 overflow cert mismatch: %+v, cert=%+v", k2, k2.Certificate)
	}
	hasOverflowWarn := false
	for _, w := range out.Warnings {
		if strings.Contains(w, "valid_after") {
			hasOverflowWarn = true
		}
	}
	if !hasOverflowWarn {
		t.Fatalf("expected valid_after overflow warning in %v", out.Warnings)
	}
}

func TestPhase2TruncationAndCancellation(t *testing.T) {
	edBlob := testBuildEd25519PubBlob()
	rsaBlob := testBuildRSAPubBlob(2048)

	setupBaseServer := func(t *testing.T, onConn func(attempt int32, conn net.Conn) bool) (model.DialFunc, func()) {
		t.Helper()
		var attempt atomic.Int32
		return startMockSSHServer(t, func(conn net.Conn) {
			n := attempt.Add(1)
			if onConn != nil && !onConn(n, conn) {
				return
			}
			_, _ = io.WriteString(conn, "SSH-2.0-TruncTest\r\n")
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			_ = testWritePacket(conn, testBuildKexInitPayload(
				[]string{"mlkem768x25519-sha256"},
				[]string{"rsa-sha2-512", "ssh-ed25519"},
				[]string{"aes256-gcm@openssh.com"}, []string{"aes256-gcm@openssh.com"},
				[]string{"hmac-sha2-256"}, []string{"hmac-sha2-256"},
				[]string{"none"}, []string{"none"},
			))
			pkt, err := testReadPacket(br)
			if err != nil {
				return
			}
			cliKex, err := parseKexInit(pkt)
			if err != nil || len(cliKex.HostKeyAlgs) == 0 {
				return
			}
			if _, err := testReadPacket(br); err != nil {
				return
			}
			blob := edBlob
			if cliKex.HostKeyAlgs[0] == "rsa-sha2-512" {
				blob = rsaBlob
			}
			var reply []byte
			reply = append(reply, 31)
			reply = testAppendString(reply, blob)
			reply = testAppendString(reply, []byte("ephem"))
			reply = testAppendString(reply, []byte("sig"))
			_ = testWritePacket(conn, reply)
		})
	}

	hasWarning := func(warnings []string, target string) bool {
		for _, w := range warnings {
			if w == target {
				return true
			}
		}
		return false
	}

	t.Run("probe_budget_exceeded_mid_phase2", func(t *testing.T) {
		baseDial, cleanup := setupBaseServer(t, nil)
		defer cleanup()

		var calls atomic.Int32
		dial := func(ctx context.Context) (net.Conn, error) {
			if calls.Add(1) >= 3 {
				return nil, model.ErrProbeBudgetExceeded
			}
			return baseDial(ctx)
		}

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil {
			t.Fatalf("unexpected Error: %+v", out.Error)
		}
		if !out.ProbesTruncated || out.TruncatedStage != "ssh_hostkeys" || out.TruncatedReason != "probe_budget" {
			t.Fatalf("truncation = (%v, %q, %q), want (true, ssh_hostkeys, probe_budget)", out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason)
		}
		if !hasWarning(out.Warnings, "partial:probe_budget") {
			t.Fatalf("missing partial warning in %v", out.Warnings)
		}
		if len(out.SSH.HostKeys) != 1 || out.SSH.HostKeys[0].KeyType != "RSA" {
			t.Fatalf("expected 1 preserved RSA host key, got %+v", out.SSH.HostKeys)
		}
	})

	t.Run("circuit_open_mid_phase2", func(t *testing.T) {
		baseDial, cleanup := setupBaseServer(t, nil)
		defer cleanup()

		var calls atomic.Int32
		dial := func(ctx context.Context) (net.Conn, error) {
			if calls.Add(1) >= 2 {
				return nil, model.ErrCircuitOpen
			}
			return baseDial(ctx)
		}

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil || !out.ProbesTruncated || out.TruncatedStage != "ssh_hostkeys" || out.TruncatedReason != "circuit_open" {
			t.Fatalf("got Error=%+v Truncated=(%v,%q,%q)", out.Error, out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason)
		}
		if !hasWarning(out.Warnings, "partial:circuit_open") {
			t.Fatalf("missing partial warning in %v", out.Warnings)
		}
	})

	t.Run("target_timeout_mid_phase2", func(t *testing.T) {
		baseDial, cleanup := setupBaseServer(t, nil)
		defer cleanup()

		var calls atomic.Int32
		dial := func(ctx context.Context) (net.Conn, error) {
			if calls.Add(1) >= 2 {
				return nil, context.DeadlineExceeded
			}
			return baseDial(ctx)
		}

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil || !out.ProbesTruncated || out.TruncatedStage != "ssh_hostkeys" || out.TruncatedReason != "target_timeout" {
			t.Fatalf("got Error=%+v Truncated=(%v,%q,%q)", out.Error, out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason)
		}
		if !hasWarning(out.Warnings, "partial:target_timeout") {
			t.Fatalf("missing partial warning in %v", out.Warnings)
		}
	})

	t.Run("throttle_exhausted_mid_phase2_drop_before_kexinit", func(t *testing.T) {
		dial, cleanup := setupBaseServer(t, func(attempt int32, conn net.Conn) bool {
			if attempt >= 2 {
				// Simulate MaxStartups drop right after banner before sending KEXINIT
				_, _ = io.WriteString(conn, "SSH-2.0-TruncTest\r\n")
				return false
			}
			return true
		})
		defer cleanup()

		var out model.EndpointResult
		var sl sleepLog
		fastProber(&sl).Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil || !out.ProbesTruncated || out.TruncatedStage != "ssh_hostkeys" || out.TruncatedReason != "throttle_exhausted" {
			t.Fatalf("got Error=%+v Truncated=(%v,%q,%q)", out.Error, out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason)
		}
		if !hasWarning(out.Warnings, "partial:throttle_exhausted") {
			t.Fatalf("missing partial warning in %v", out.Warnings)
		}
	})
}

func TestWireEdgeCasesAndCertVariants(t *testing.T) {
	t.Run("nil_out_noop", func(t *testing.T) {
		NewProber().Probe(context.Background(), nil, model.Target{}, nil)
	})

	t.Run("cert_variants_rsa_ecdsa_dsa_unknown", func(t *testing.T) {
		now := time.Now().UTC()
		edCA := testBuildEd25519PubBlob()
		rsa256Cert := testBuildOpenSSHCert(
			"rsa-sha2-256-cert-v01@openssh.com",
			testRawKeyFieldsWithoutType(testBuildRSAPubBlob(2048)),
			2, "rsa256", nil,
			uint64(now.Add(-time.Hour).Unix()), uint64(now.Add(48*time.Hour).Unix()),
			edCA, "ssh-ed25519",
		)
		dsaCert := testBuildOpenSSHCert(
			"ssh-dss-cert-v01@openssh.com",
			testRawKeyFieldsWithoutType(testBuildDSAPubBlob(1024)),
			99, "dsa-unknown-type", nil,
			uint64(now.Add(-time.Hour).Unix()), uint64(now.Add(48*time.Hour).Unix()),
			edCA, "ssh-ed25519",
		)
		p256Cert := testBuildOpenSSHCert(
			"ecdsa-sha2-nistp256-cert-v01@openssh.com",
			testRawKeyFieldsWithoutType(testBuildECDSAPubBlob(elliptic.P256(), "nistp256")),
			2, "p256", nil,
			uint64(now.Add(-time.Hour).Unix()), uint64(now.Add(48*time.Hour).Unix()),
			edCA, "ssh-ed25519",
		)
		p521Cert := testBuildOpenSSHCert(
			"ecdsa-sha2-nistp521-cert-v01@openssh.com",
			testRawKeyFieldsWithoutType(testBuildECDSAPubBlob(elliptic.P521(), "nistp521")),
			2, "p521", nil,
			uint64(now.Add(-time.Hour).Unix()), uint64(now.Add(48*time.Hour).Unix()),
			edCA, "ssh-ed25519",
		)
		// Unknown PQC cert base type should retain raw KeyType and IsPQC=true without error.
		var unknownPQCCert []byte
		unknownPQCCert = testAppendString(unknownPQCCert, []byte("ssh-mldsa65-cert-v01@openssh.com"))
		unknownPQCCert = testAppendString(unknownPQCCert, []byte("nonce"))
		unknownPQCCert = testAppendString(unknownPQCCert, []byte("opaque"))

		k1, _, err := parseSSHHostKey("rsa-sha2-256-cert-v01@openssh.com", rsa256Cert, now)
		if err != nil || k1.KeyType != "RSA" || k1.Bits != 2048 || k1.Certificate == nil {
			t.Fatalf("rsa256 cert: err=%v k1=%+v", err, k1)
		}
		k2, _, err := parseSSHHostKey("ssh-dss-cert-v01@openssh.com", dsaCert, now)
		if err != nil || k2.KeyType != "DSA" || k2.Bits != 1024 || k2.Certificate.CertType != "unknown(99)" {
			t.Fatalf("dsa cert: err=%v k2=%+v", err, k2)
		}
		k3, _, err := parseSSHHostKey("ecdsa-sha2-nistp256-cert-v01@openssh.com", p256Cert, now)
		if err != nil || k3.Curve != "P-256" || k3.Bits != 256 {
			t.Fatalf("p256 cert: err=%v k3=%+v", err, k3)
		}
		k4, _, err := parseSSHHostKey("ecdsa-sha2-nistp521-cert-v01@openssh.com", p521Cert, now)
		if err != nil || k4.Curve != "P-521" || k4.Bits != 521 {
			t.Fatalf("p521 cert: err=%v k4=%+v", err, k4)
		}
		k5, _, err := parseSSHHostKey("ssh-mldsa65-cert-v01@openssh.com", unknownPQCCert, now)
		if err != nil || !k5.IsPQC || k5.KeyType != "ssh-mldsa65-cert-v01@openssh.com" {
			t.Fatalf("unknown pqc cert: err=%v k5=%+v", err, k5)
		}
	})

	t.Run("packet_and_wire_malformed_inputs", func(t *testing.T) {
		// pktLen < 2
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint32(1))
		if _, err := readPacket(&buf); err == nil {
			t.Fatalf("expected error for pktLen=1")
		}

		// invalid padding length
		buf.Reset()
		_ = binary.Write(&buf, binary.BigEndian, uint32(8))
		buf.Write([]byte{8, 1, 2, 3, 4, 5, 6, 7})
		if _, err := readPacket(&buf); err == nil {
			t.Fatalf("expected error for invalid padding length")
		}

		// too many consecutive IGNORE packets
		buf.Reset()
		for i := 0; i <= maxSkippedPackets+1; i++ {
			_ = testWritePacket(&buf, []byte{sshMsgIgnore, 0})
		}
		if _, err := readPacket(&buf); err == nil {
			t.Fatalf("expected error for >maxSkippedPackets IGNORE packets")
		}

		// parseKexInit errors
		if _, err := parseKexInit([]byte{1, 2, 3}); err == nil {
			t.Fatalf("expected error for short KEXINIT")
		}
		if _, err := parseKexInit(make([]byte, 80)); err == nil {
			t.Fatalf("expected error for non-20 KEXINIT")
		}

		// buildPhase2KexInitPayload unsupported
		if _, err := buildPhase2KexInitPayload("unsupported-kex"); err == nil {
			t.Fatalf("expected error for unsupported KEX")
		}

		// parseKexReplyKS errors
		if _, err := parseKexReplyKS([]byte{1}); err == nil {
			t.Fatalf("expected short reply error")
		}
		if _, err := parseKexReplyKS([]byte{sshMsgUnimplemented, 0, 0, 0, 1}); err != errKexRejected {
			t.Fatalf("expected errKexRejected for UNIMPLEMENTED, got %v", err)
		}
		if _, err := parseKexReplyKS([]byte{99, 0, 0, 0, 0}); err == nil {
			t.Fatalf("expected unexpected msg type error")
		}
		if _, err := parseKexReplyKS([]byte{sshMsgKexReply, 0, 0, 0, 0}); err == nil {
			t.Fatalf("expected empty K_S error")
		}

		// Bad Ed25519 length
		var badEd []byte
		badEd = testAppendString(badEd, []byte("ssh-ed25519"))
		badEd = testAppendString(badEd, []byte("short"))
		if _, _, err := parseSSHHostKey("ssh-ed25519", badEd, time.Now()); err == nil {
			t.Fatalf("expected error for invalid Ed25519 key length")
		}

		// Truncated RSA/ECDSA/DSA
		if _, _, err := parseSSHHostKey("ssh-rsa", testAppendString(nil, []byte("ssh-rsa")), time.Now()); err == nil {
			t.Fatalf("expected error for truncated RSA")
		}
		if _, _, err := parseSSHHostKey("ecdsa-sha2-nistp256", testAppendString(nil, []byte("ecdsa-sha2-nistp256")), time.Now()); err == nil {
			t.Fatalf("expected error for truncated ECDSA")
		}
		if _, _, err := parseSSHHostKey("ssh-dss", testAppendString(nil, []byte("ssh-dss")), time.Now()); err == nil {
			t.Fatalf("expected error for truncated DSA")
		}

		// Empty/zero mpint roundtrip
		var mpBuf []byte
		mpBuf = appendSSHMPInt(mpBuf, big.NewInt(0))
		v, rem, err := readSSHMPInt(mpBuf)
		if err != nil || v.Sign() != 0 || len(rem) != 0 {
			t.Fatalf("zero mpint roundtrip failed: v=%v rem=%v err=%v", v, rem, err)
		}
	})

	t.Run("phase2_eof_rejection_and_empty_cipher_defaults", func(t *testing.T) {
		edBlob := testBuildEd25519PubBlob()
		dial, cleanup := startMockSSHServer(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-EOFReject\r\n")
			br := bufio.NewReader(conn)
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			// Empty cipher/mac/compression lists to exercise firstOrDefault fallback,
			// and advertise an algorithm that closes cleanly after KEX_INIT.
			_ = testWritePacket(conn, testBuildKexInitPayload(
				[]string{"curve25519-sha256"},
				[]string{"rejected-alg", "ssh-ed25519"},
				nil, nil, nil, nil, nil, nil,
			))
			pkt, err := testReadPacket(br)
			if err != nil {
				return
			}
			cliKex, err := parseKexInit(pkt)
			if err != nil || len(cliKex.HostKeyAlgs) == 0 {
				return
			}
			if _, err := testReadPacket(br); err != nil {
				return
			}
			if cliKex.HostKeyAlgs[0] == "rejected-alg" {
				return // clean EOF after KEX_INIT
			}
			var reply []byte
			reply = append(reply, 31)
			reply = testAppendString(reply, edBlob)
			reply = testAppendString(reply, []byte("ephem"))
			reply = testAppendString(reply, []byte("sig"))
			_ = testWritePacket(conn, reply)
		})
		defer cleanup()

		var out model.EndpointResult
		NewProber().Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Port: 22, Protocol: model.ProtocolSSH}, &out)
		if out.Error != nil || out.ProbesTruncated {
			t.Fatalf("unexpected Error=%+v Truncated=%v", out.Error, out.ProbesTruncated)
		}
		if len(out.SSH.HostKeys) != 1 || out.SSH.HostKeys[0].KeyType != "Ed25519" {
			t.Fatalf("expected 1 Ed25519 host key after EOF rejection, got %+v", out.SSH.HostKeys)
		}
	})
}
