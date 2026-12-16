package quicprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// TestChaCha20Poly1305_RFC8439Vector verifies our pure-Go AEAD against RFC 8439 Section 2.8.2.
func TestChaCha20Poly1305_RFC8439Vector(t *testing.T) {
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT, _ := hex.DecodeString(
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
			"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
			"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
			"3ff4def08e4b7a9de576d26586cec64b6116",
	)
	wantTag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")

	aead, err := newChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("newChaCha20Poly1305: %v", err)
	}
	sealed := aead.Seal(nil, nonce, pt, aad)
	want := append(append([]byte(nil), wantCT...), wantTag...)
	if !bytes.Equal(sealed, want) {
		t.Fatalf("Seal mismatch:\ngot:  %x\nwant: %x", sealed, want)
	}
	opened, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil || !bytes.Equal(opened, pt) {
		t.Fatalf("Open = (%q, %v), want %q", opened, err, pt)
	}
	// Flip a tag bit -> must fail authentication.
	sealed[len(sealed)-1] ^= 0x01
	if _, err := aead.Open(nil, nonce, sealed, aad); err == nil {
		t.Fatalf("expected authentication error on tampered tag")
	}
}

// TestDeriveInitialProtectors_RFC9001Vector verifies QUIC v1 Initial secret/key/IV derivation
// against RFC 9001 Appendix A.1.
func TestDeriveInitialProtectors_RFC9001Vector(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	clientProt, serverProt, err := deriveInitialProtectors(dcid)
	if err != nil {
		t.Fatalf("deriveInitialProtectors: %v", err)
	}
	wantClientIV, _ := hex.DecodeString("fa044b2f42a3fd3b46fb255c")
	wantServerIV, _ := hex.DecodeString("0ac1493ca1905853b0bba03e")
	if !bytes.Equal(clientProt.iv[:], wantClientIV) {
		t.Fatalf("client IV = %x, want %x", clientProt.iv[:], wantClientIV)
	}
	if !bytes.Equal(serverProt.iv[:], wantServerIV) {
		t.Fatalf("server IV = %x, want %x", serverProt.iv[:], wantServerIV)
	}
}

// mockQUICServerCfg configures startMockQUICServer. The behaviour fields apply per
// client attempt (a distinct client UDP address): attempts 1..N when the matching
// *FirstN field is set, every attempt when it is zero. All behaviours are optional.
type mockQUICServerCfg struct {
	tlsCfg       *tls.Config
	requireRetry bool

	closeCode    uint64 // non-zero: answer with an Initial CONNECTION_CLOSE carrying this code
	closeApp     bool   // use the application CONNECTION_CLOSE frame (0x1d) instead of 0x1c
	closeFirstN  int
	silent       bool // read the client's datagrams and never answer
	silentFirstN int
	versionNeg   bool // answer with a Version Negotiation packet that omits QUIC v1
	reset        bool // answer with a stateless-reset look-alike (short header)
	garbage      bool // answer with an Initial the client cannot decrypt (reply, no handshake)
	alwaysRetry  bool // answer every Initial with a Retry, never accepting the token

	stats *mockQUICStats
}

// mockQUICStats counts client attempts (distinct client UDP addresses) seen by the mock.
type mockQUICStats struct{ attempts atomic.Int32 }

func (c mockQUICServerCfg) behaviour(attempt int) string {
	within := func(n int) bool { return n == 0 || attempt <= n }
	switch {
	case c.silent && within(c.silentFirstN):
		return "silent"
	case c.closeCode != 0 && within(c.closeFirstN):
		return "close"
	case c.versionNeg:
		return "vn"
	case c.reset:
		return "reset"
	case c.garbage:
		return "garbage"
	case c.alwaysRetry:
		return "retry"
	}
	return ""
}

// mockSpecialReply writes the scripted non-handshake answer to the client's first packet.
func mockSpecialReply(pc net.PacketConn, addr net.Addr, pkt parsedLongPacket, b string, cfg mockQUICServerCfg) {
	var out []byte
	switch b {
	case "close":
		_, srv, err := deriveInitialProtectors(pkt.dcid)
		if err != nil {
			return
		}
		frame := encodeConnectionCloseFrame(cfg.closeCode)
		if cfg.closeApp {
			frame = appendVarint(appendVarint([]byte{0x1d}, cfg.closeCode), 0)
		}
		out, _ = buildInitialPacket(srv, pkt.scid, randomBytes(8), nil, 0, frame, 0)
	case "garbage":
		_, srv, err := deriveInitialProtectors(randomBytes(8))
		if err != nil {
			return
		}
		out, _ = buildInitialPacket(srv, pkt.scid, randomBytes(8), nil, 0, encodeCryptoFrame(0, []byte("junk")), 0)
	case "vn":
		out = append(out, 0x80|0x0a, 0, 0, 0, 0, byte(len(pkt.scid)))
		out = append(out, pkt.scid...)
		out = append(out, byte(len(pkt.dcid)))
		out = append(out, pkt.dcid...)
		out = append(out, 0x1a, 0x2a, 0x3a, 0x4a) // a version that is not QUIC v1
	case "reset":
		out = append([]byte{0x40 | randomBytes(1)[0]&0x3f}, randomBytes(40)...)
	case "retry":
		out = append(out, 0xC0|(longTypeRetry<<4), 0, 0, 0, 1, byte(len(pkt.scid)))
		out = append(out, pkt.scid...)
		out = append(out, 8, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22)
		out = append(out, []byte("mock-retry-token-1234")...)
		out = append(out, make([]byte, 16)...)
	}
	if out != nil {
		_, _ = pc.WriteTo(out, addr)
	}
}

func startMockQUICServer(t *testing.T, cfg mockQUICServerCfg) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}

	type srvConn struct {
		qconn         *tls.QUICConn
		scid          []byte
		dcid          []byte
		initRead      *packetProtector
		initWrite     *packetProtector
		hsRead        *packetProtector
		hsWrite       *packetProtector
		initReasm     *cryptoReassembler
		hsReasm       *cryptoReassembler
		initOff       uint64
		hsOff         uint64
		initPN        uint64
		hsPN          uint64
	}

	retryToken := []byte("mock-retry-token-1234")
	retrySCID := []byte{0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22}
	conns := make(map[string]*srvConn)
	attempts := make(map[string]int)

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxQUICDatagramBytes)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkts, err := splitCoalescedPackets(buf[:n])
			if err != nil || len(pkts) == 0 {
				continue
			}

			idx, seen := attempts[addr.String()]
			if !seen {
				idx = len(attempts) + 1
				attempts[addr.String()] = idx
				if cfg.stats != nil {
					cfg.stats.attempts.Add(1)
				}
			}
			if b := cfg.behaviour(idx); b != "" {
				if (!seen || b == "retry") && pkts[0].pktType == longTypeInitial {
					mockSpecialReply(pc, addr, pkts[0], b, cfg)
				}
				continue
			}

			for _, pkt := range pkts {
				key := addr.String()
				sc := conns[key]

				if pkt.pktType == longTypeInitial && sc == nil {
					if cfg.requireRetry && !bytes.Equal(pkt.token, retryToken) {
						// Send QUIC v1 Retry packet.
						var r []byte
						r = append(r, 0xC0|(longTypeRetry<<4))
						var ver [4]byte
						binary.BigEndian.PutUint32(ver[:], quicVersion1)
						r = append(r, ver[:]...)
						r = append(r, byte(len(pkt.scid)))
						r = append(r, pkt.scid...)
						r = append(r, byte(len(retrySCID)))
						r = append(r, retrySCID...)
						r = append(r, retryToken...)
						r = append(r, make([]byte, 16)...) // dummy retry tag
						_, _ = pc.WriteTo(r, addr)
						continue
					}

					initC, initS, err := deriveInitialProtectors(pkt.dcid)
					if err != nil {
						continue
					}
					serverSCID := randomBytes(8)
					qconn := tls.QUICServer(&tls.QUICConfig{TLSConfig: cfg.tlsCfg})
					qconn.SetTransportParameters(buildClientTransportParams(serverSCID))
					if err := qconn.Start(context.Background()); err != nil {
						continue
					}
					sc = &srvConn{
						qconn:     qconn,
						scid:      serverSCID,
						dcid:      append([]byte(nil), pkt.scid...),
						initRead:  initC,
						initWrite: initS,
						initReasm: newCryptoReassembler(),
						hsReasm:   newCryptoReassembler(),
					}
					conns[key] = sc
				}
				if sc == nil {
					continue
				}

				switch pkt.pktType {
				case longTypeInitial:
					_, pt, err := sc.initRead.unprotectLongHeader(pkt.rawPacket, pkt.pnOffset)
					if err != nil {
						continue
					}
					frames, err := parseQUICFrames(pt)
					if err != nil {
						continue
					}
					for _, ch := range frames.crypto {
						if ready := sc.initReasm.add(ch.offset, ch.data); len(ready) > 0 {
							_ = sc.qconn.HandleData(tls.QUICEncryptionLevelInitial, ready)
						}
					}
				case longTypeHandshake:
					if sc.hsRead == nil {
						continue
					}
					_, pt, err := sc.hsRead.unprotectLongHeader(pkt.rawPacket, pkt.pnOffset)
					if err != nil {
						continue
					}
					frames, err := parseQUICFrames(pt)
					if err != nil {
						continue
					}
					if frames.closed {
						_ = sc.qconn.Close()
						delete(conns, key)
						continue
					}
					for _, ch := range frames.crypto {
						if ready := sc.hsReasm.add(ch.offset, ch.data); len(ready) > 0 {
							_ = sc.qconn.HandleData(tls.QUICEncryptionLevelHandshake, ready)
						}
					}
				}

				// Drain QUICServer events and send Initial / Handshake flights back.
				for {
					ev := sc.qconn.NextEvent()
					if ev.Kind == tls.QUICNoEvent {
						break
					}
					switch ev.Kind {
					case tls.QUICSetWriteSecret:
						if ev.Level == tls.QUICEncryptionLevelHandshake {
							sc.hsWrite, _ = newPacketProtector(ev.Suite, ev.Data)
						}
					case tls.QUICSetReadSecret:
						if ev.Level == tls.QUICEncryptionLevelHandshake {
							sc.hsRead, _ = newPacketProtector(ev.Suite, ev.Data)
						}
					case tls.QUICWriteData:
						if ev.Level == tls.QUICEncryptionLevelInitial {
							for off := 0; off < len(ev.Data); off += maxCryptoChunkBytes {
								end := min(off+maxCryptoChunkBytes, len(ev.Data))
								cf := encodeCryptoFrame(sc.initOff, ev.Data[off:end])
								sc.initOff += uint64(end - off)
								outPkt, err := buildInitialPacket(sc.initWrite, sc.dcid, sc.scid, nil, sc.initPN, cf, 0)
								sc.initPN++
								if err == nil {
									_, _ = pc.WriteTo(outPkt, addr)
								}
							}
						} else if ev.Level == tls.QUICEncryptionLevelHandshake && sc.hsWrite != nil {
							for off := 0; off < len(ev.Data); off += maxCryptoChunkBytes {
								end := min(off+maxCryptoChunkBytes, len(ev.Data))
								cf := encodeCryptoFrame(sc.hsOff, ev.Data[off:end])
								sc.hsOff += uint64(end - off)
								outPkt, err := buildHandshakePacket(sc.hsWrite, sc.dcid, sc.scid, sc.hsPN, cf)
								sc.hsPN++
								if err == nil {
									_, _ = pc.WriteTo(outPkt, addr)
								}
							}
						}
					case tls.QUICErrorEvent:
						if sc.initWrite != nil {
							if p, err := buildInitialPacket(sc.initWrite, sc.dcid, sc.scid, nil, sc.initPN, encodeConnectionCloseFrame(0x128), 0); err == nil {
								sc.initPN++
								_, _ = pc.WriteTo(p, addr)
							}
						}
						_ = sc.qconn.Close()
						delete(conns, key)
					}
				}
			}
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

func generateTestCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "QUIC Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(180 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, rootDER},
		PrivateKey:  leafKey,
	}, pool
}

func makeUDPDial(addr string, timeout time.Duration) model.DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		return conn, nil
	}
}

func TestProbe_HybridPQCWithRetryAndCertVerification(t *testing.T) {
	cert, pool := generateTestCert(t, "quic.example.test")
	addr := startMockQUICServer(t, mockQUICServerCfg{
		requireRetry: true,
		tlsCfg: &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			NextProtos:       []string{"h3"},
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519},
		},
	})

	var out model.EndpointResult
	NewProber(pool).Probe(context.Background(), makeUDPDial(addr, 500*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     443,
		Protocol: model.ProtocolQUIC,
		SNI:      "quic.example.test",
	}, &out)

	if out.Error != nil {
		t.Fatalf("unexpected error: %+v", out.Error)
	}
	if out.TLS == nil {
		t.Fatalf("expected TLS result for QUIC")
	}
	if out.TLS.QUICVersion != "QUIC v1" || out.TLS.ALPN != "h3" || out.TLS.NegotiatedVersion != "TLS 1.3" {
		t.Fatalf("unexpected QUIC metadata: %+v", out.TLS)
	}
	if out.TLS.NegotiatedGroup != "X25519MLKEM768" || out.TLS.PQCKEXPreferred == nil || !*out.TLS.PQCKEXPreferred {
		t.Fatalf("expected X25519MLKEM768 preferred, got group=%q pref=%v", out.TLS.NegotiatedGroup, out.TLS.PQCKEXPreferred)
	}
	if !out.TLS.PQCGroupScanComplete || !out.TLS.CipherScanComplete {
		t.Fatalf("expected scans complete, got pqc=%v cipher=%v", out.TLS.PQCGroupScanComplete, out.TLS.CipherScanComplete)
	}
	var groups []string
	for _, g := range out.TLS.SupportedGroups {
		groups = append(groups, g.Name)
	}
	if !slices.Contains(groups, "X25519MLKEM768") || !slices.Contains(groups, "SecP384r1MLKEM1024") {
		t.Fatalf("expected X25519MLKEM768 & SecP384r1MLKEM1024, got %v", groups)
	}
	if out.TLS.ChainTrust == nil || !out.TLS.ChainTrust.Trusted || len(out.TLS.CertChain) != 2 {
		t.Fatalf("expected trusted 2-cert chain, got chain=%d trust=%+v", len(out.TLS.CertChain), out.TLS.ChainTrust)
	}
}

func TestProbe_ClassicalQUICOnlyAndBudgetTruncation(t *testing.T) {
	cert, pool := generateTestCert(t, "classic.example.test")
	addr := startMockQUICServer(t, mockQUICServerCfg{
		tlsCfg: &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			NextProtos:       []string{"h3"},
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
	})

	var out model.EndpointResult
	NewProber(pool).Probe(context.Background(), makeUDPDial(addr, 300*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     443,
		Protocol: model.ProtocolQUIC,
		SNI:      "classic.example.test",
	}, &out)

	if out.Error != nil || out.TLS == nil {
		t.Fatalf("unexpected error=%+v tls=%+v", out.Error, out.TLS)
	}
	if out.TLS.NegotiatedGroup != "X25519" || out.TLS.PQCKEXPreferred == nil || *out.TLS.PQCKEXPreferred {
		t.Fatalf("expected classical X25519, got group=%q pref=%v", out.TLS.NegotiatedGroup, out.TLS.PQCKEXPreferred)
	}
	if !out.TLS.PQCGroupScanComplete {
		t.Fatalf("expected PQCGroupScanComplete=true")
	}

	// Budget truncation during Stage 2.
	calls := 0
	limitedDial := func(ctx context.Context) (net.Conn, error) {
		calls++
		if calls > 1 {
			return nil, model.ErrProbeBudgetExceeded
		}
		return makeUDPDial(addr, 300*time.Millisecond)(ctx)
	}
	var truncOut model.EndpointResult
	NewProber(pool).Probe(context.Background(), limitedDial, model.Target{
		Host:     "127.0.0.1",
		Port:     443,
		Protocol: model.ProtocolQUIC,
		SNI:      "classic.example.test",
	}, &truncOut)
	if !truncOut.ProbesTruncated || truncOut.TruncatedStage != "quic_groups" {
		t.Fatalf("expected truncation at quic_groups, got truncated=%v stage=%q", truncOut.ProbesTruncated, truncOut.TruncatedStage)
	}
}

func TestProbe_TimeoutAndReassembler(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	fastRetry(t, 120*time.Millisecond)
	var out model.EndpointResult
	NewProber(nil).Probe(context.Background(), makeUDPDial(pc.LocalAddr().String(), 80*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     443,
		Protocol: model.ProtocolQUIC,
		SNI:      "timeout.example.test",
	}, &out)
	// The prober records the probe; the legacy endpoint error is derived from the
	// classification (silence = unconfirmed) by model.ApplyClassification.
	out.Target = model.Target{Host: "127.0.0.1", Port: 443, Protocol: model.ProtocolQUIC}
	model.ApplyClassification(&out)
	if out.Error == nil || out.Error.Code != "timeout" || out.Error.Stage != "quic_handshake" {
		t.Fatalf("expected timeout at quic_handshake, got %+v", out.Error)
	}

	// Out-of-order + overlapping CRYPTO reassembly.
	r := newCryptoReassembler()
	if got := r.add(5, []byte("world")); len(got) != 0 {
		t.Fatalf("expected buffered out-of-order data, got %q", got)
	}
	if got := r.add(0, []byte("hello")); string(got) != "helloworld" {
		t.Fatalf("reassembled = %q, want helloworld", got)
	}
	if got := r.add(8, []byte("ld!!!")); string(got) != "!!!" {
		t.Fatalf("overlap reassembled = %q, want !!!", got)
	}

	// Verify all three TLS 1.3 cipher suite protectors round-trip Long Header packets.
	for _, suite := range []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	} {
		secretLen := 32
		if suite == tls.TLS_AES_256_GCM_SHA384 {
			secretLen = 48
		}
		secret := bytes.Repeat([]byte{0x42}, secretLen)
		wProt, err := newPacketProtector(suite, secret)
		if err != nil {
			t.Fatalf("newPacketProtector(0x%04x): %v", suite, err)
		}
		rProt, err := newPacketProtector(suite, secret)
		if err != nil {
			t.Fatalf("newPacketProtector(0x%04x): %v", suite, err)
		}
		pkt, err := buildHandshakePacket(wProt, []byte{1, 2, 3, 4}, []byte{5, 6, 7, 8}, 7, encodeCryptoFrame(0, []byte("handshake-payload")))
		if err != nil {
			t.Fatalf("buildHandshakePacket(0x%04x): %v", suite, err)
		}
		split, err := splitCoalescedPackets(pkt)
		if err != nil || len(split) != 1 {
			t.Fatalf("splitCoalescedPackets(0x%04x) = (%d, %v)", suite, len(split), err)
		}
		pn, pt, err := rProt.unprotectLongHeader(split[0].rawPacket, split[0].pnOffset)
		if err != nil || pn != 7 {
			t.Fatalf("unprotectLongHeader(0x%04x) = (pn=%d, err=%v)", suite, pn, err)
		}
		frames, err := parseQUICFrames(pt)
		if err != nil || len(frames.crypto) != 1 || string(frames.crypto[0].data) != "handshake-payload" {
			t.Fatalf("parseQUICFrames(0x%04x) = (%+v, %v)", suite, frames, err)
		}
	}

	// Varint round-trips across all 4 encoding widths.
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1<<62 - 1} {
		enc := appendVarint(nil, v)
		got, n, err := readVarint(enc)
		if err != nil || got != v || n != len(enc) {
			t.Fatalf("varint(%d) = (%d, %d, %v)", v, got, n, err)
		}
	}
}
