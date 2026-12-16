package dtlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type mockDTLSConfig struct {
	supportDTLS13     bool
	supportDTLS12     bool
	supportDTLS10     bool
	requireCookie     bool
	allowedPQCGrps    []uint16
	certChainDER      [][]byte
}

func startMockDTLSServer(t *testing.T, cfg mockDTLSConfig) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}

	cookieVal := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	reasms := make(map[string]*dtlsReassembler)

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxDTLSDatagramLen)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			key := addr.String()
			r, ok := reasms[key]
			if !ok {
				r = newDTLSReassembler()
				reasms[key] = r
			}
			msgs, _, _, _, err := r.feedDatagram(buf[:n])
			if err != nil {
				continue
			}

			for _, m := range msgs {
				if m.msgType != hsClientHello {
					continue
				}
				clientVer, cookie, ciphers, supVers, groups := parseMockDTLSClientHello(m.body)

				if cfg.requireCookie && !bytes.Equal(cookie, cookieVal) {
					// Send HelloVerifyRequest (MsgType 3).
					hvrBody := append([]byte{byte(VersionDTLS12 >> 8), byte(VersionDTLS12 & 0xFF), byte(len(cookieVal))}, cookieVal...)
					rec := buildMockDTLSRecord(hsHelloVerifyRequest, VersionDTLS12, 0, 0, hvrBody)
					_, _ = pc.WriteTo(rec, addr)
					continue
				}

				if cfg.supportDTLS13 && slices.Contains(supVers, VersionDTLS13) {
					var chosenGrp uint16
					for _, g := range groups {
						if slices.Contains(cfg.allowedPQCGrps, g) {
							chosenGrp = g
							break
						}
					}
					if chosenGrp == 0 {
						// Reject with handshake_failure alert.
						alert := wrapDTLSRecord(recordTypeAlert, VersionDTLS12, 0, 1, []byte{2, 40})
						_, _ = pc.WriteTo(alert, addr)
						continue
					}
					shBody := buildMockServerHello(VersionDTLS13, 0x1302, chosenGrp)
					rec := buildMockDTLSRecord(hsServerHello, VersionDTLS12, 0, 1, shBody)
					_, _ = pc.WriteTo(rec, addr)
					continue
				}

				if cfg.supportDTLS12 && clientVer == VersionDTLS12 && len(ciphers) > 0 {
					chosenCipher := ciphers[0]
					shBody := buildMockServerHello(VersionDTLS12, chosenCipher, 0)
					_, _ = pc.WriteTo(buildMockDTLSRecord(hsServerHello, VersionDTLS12, 0, 1, shBody), addr)

					if len(cfg.certChainDER) > 0 {
						var list []byte
						for _, der := range cfg.certChainDER {
							var l [3]byte
							putUint24(l[:], len(der))
							list = append(list, l[:]...)
							list = append(list, der...)
						}
						certBody := make([]byte, 3+len(list))
						putUint24(certBody[0:3], len(list))
						copy(certBody[3:], list)
						// Fragment cert message across 2 records to exercise reassembly!
						mid := len(certBody) / 2
						_, _ = pc.WriteTo(buildMockDTLSFragRecord(hsCertificate, VersionDTLS12, 1, 2, len(certBody), 0, certBody[:mid]), addr)
						_, _ = pc.WriteTo(buildMockDTLSFragRecord(hsCertificate, VersionDTLS12, 1, 3, len(certBody), mid, certBody[mid:]), addr)
					}
					_, _ = pc.WriteTo(buildMockDTLSRecord(hsServerHelloDone, VersionDTLS12, 2, 4, nil), addr)
					continue
				}

				if cfg.supportDTLS10 && clientVer == VersionDTLS10 && len(ciphers) > 0 {
					shBody := buildMockServerHello(VersionDTLS10, ciphers[0], 0)
					_, _ = pc.WriteTo(buildMockDTLSRecord(hsServerHello, VersionDTLS10, 0, 1, shBody), addr)
					_, _ = pc.WriteTo(buildMockDTLSRecord(hsServerHelloDone, VersionDTLS10, 1, 2, nil), addr)
					continue
				}

				alert := wrapDTLSRecord(recordTypeAlert, VersionDTLS12, 0, 1, []byte{2, 40})
				_, _ = pc.WriteTo(alert, addr)
			}
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

func buildMockDTLSRecord(mType byte, ver uint16, msgSeq uint16, recSeq uint64, body []byte) []byte {
	return buildMockDTLSFragRecord(mType, ver, msgSeq, recSeq, len(body), 0, body)
}

func buildMockDTLSFragRecord(mType byte, ver uint16, msgSeq uint16, recSeq uint64, totalLen, fragOff int, frag []byte) []byte {
	hs := make([]byte, dtlsHandshakeHdrLen+len(frag))
	hs[0] = mType
	putUint24(hs[1:4], totalLen)
	binary.BigEndian.PutUint16(hs[4:6], msgSeq)
	putUint24(hs[6:9], fragOff)
	putUint24(hs[9:12], len(frag))
	copy(hs[12:], frag)
	return wrapDTLSRecord(recordTypeHandshake, ver, 0, recSeq, hs)
}

func buildMockServerHello(ver, cipher, keyShareGrp uint16) []byte {
	var b []byte
	legacyVer := ver
	if ver == VersionDTLS13 {
		legacyVer = VersionDTLS12
	}
	b = appendUint16(b, legacyVer)
	b = append(b, make([]byte, 32)...) // random
	b = append(b, 0)                   // session_id len
	b = appendUint16(b, cipher)
	b = append(b, 0) // compression

	var exts []byte
	if ver == VersionDTLS13 {
		exts = appendExt(exts, 0x002b, []byte{byte(VersionDTLS13 >> 8), byte(VersionDTLS13 & 0xFF)})
		if keyShareGrp != 0 {
			var ks []byte
			ks = appendUint16(ks, keyShareGrp)
			ks = appendUint16(ks, 32)
			ks = append(ks, make([]byte, 32)...)
			exts = appendExt(exts, 0x0033, ks)
		}
	}
	b = appendUint16(b, uint16(len(exts)))
	b = append(b, exts...)
	return b
}

func parseMockDTLSClientHello(body []byte) (ver uint16, cookie []byte, ciphers, supVers, groups []uint16) {
	if len(body) < 38 {
		return
	}
	ver = binary.BigEndian.Uint16(body[0:2])
	off := 34
	sidLen := int(body[off])
	off += 1 + sidLen
	if off >= len(body) {
		return
	}
	cLen := int(body[off])
	off++
	if off+cLen > len(body) {
		return
	}
	cookie = append([]byte(nil), body[off:off+cLen]...)
	off += cLen
	if off+2 > len(body) {
		return
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	for i := 0; i+1 < csLen && off+2 <= len(body); i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(body[off:off+2]))
		off += 2
	}
	if off >= len(body) {
		return
	}
	compLen := int(body[off])
	off += 1 + compLen
	if off+2 > len(body) {
		return
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	end := min(off+extTotal, len(body))
	for off+4 <= end {
		eType := binary.BigEndian.Uint16(body[off : off+2])
		eLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+eLen > end {
			break
		}
		eData := body[off : off+eLen]
		off += eLen
		switch eType {
		case 0x002b:
			if len(eData) >= 1 {
				for i := 1; i+1 < len(eData); i += 2 {
					supVers = append(supVers, binary.BigEndian.Uint16(eData[i:i+2]))
				}
			}
		case 0x000a:
			if len(eData) >= 2 {
				for i := 2; i+1 < len(eData); i += 2 {
					groups = append(groups, binary.BigEndian.Uint16(eData[i:i+2]))
				}
			}
		}
	}
	return
}

func makeDTLSTestCerts(t *testing.T, dnsName string) ([][]byte, *x509.CertPool) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "DTLS Test Root"},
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
	return [][]byte{leafDER, rootDER}, pool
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

func TestProbe_DTLS13PQCAndDTLS12CertFallbackWithCookie(t *testing.T) {
	certs, pool := makeDTLSTestCerts(t, "vpn-dtls.example.test")
	addr := startMockDTLSServer(t, mockDTLSConfig{
		supportDTLS13:  true,
		supportDTLS12:  true,
		requireCookie:  true,
		allowedPQCGrps: []uint16{0x11ec, 0x11ed}, // X25519MLKEM768 + SecP384r1MLKEM1024
		certChainDER:   certs,
	})

	var out model.EndpointResult
	NewProber(pool).Probe(context.Background(), makeUDPDial(addr, 400*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     443,
		Protocol: model.ProtocolDTLS,
		SNI:      "vpn-dtls.example.test",
	}, &out)

	if out.Error != nil || out.TLS == nil {
		t.Fatalf("unexpected error=%+v tls=%+v", out.Error, out.TLS)
	}
	if out.TLS.DTLSVersion != "DTLS 1.3" || out.TLS.NegotiatedVersion != "TLS 1.3" {
		t.Fatalf("version mismatch: %+v", out.TLS)
	}
	if out.TLS.NegotiatedGroup != "X25519MLKEM768" || out.TLS.PQCKEXPreferred == nil || !*out.TLS.PQCKEXPreferred {
		t.Fatalf("expected X25519MLKEM768 preferred, got group=%q pref=%v", out.TLS.NegotiatedGroup, out.TLS.PQCKEXPreferred)
	}
	var gNames []string
	for _, g := range out.TLS.SupportedGroups {
		gNames = append(gNames, g.Name)
	}
	if !slices.Contains(gNames, "X25519MLKEM768") || !slices.Contains(gNames, "SecP384r1MLKEM1024") {
		t.Fatalf("expected PQC groups, got %v", gNames)
	}
	if out.TLS.ChainTrust == nil || !out.TLS.ChainTrust.Trusted || len(out.TLS.CertChain) != 2 {
		t.Fatalf("expected trusted 2-cert chain from DTLS 1.2 fallback, got len=%d trust=%+v", len(out.TLS.CertChain), out.TLS.ChainTrust)
	}
	if !out.TLS.PQCGroupScanComplete || !out.TLS.CipherScanComplete {
		t.Fatalf("expected complete scans")
	}
}

func TestProbe_LegacyDTLS12AndDTLS10(t *testing.T) {
	certs, pool := makeDTLSTestCerts(t, "legacy-dtls.example.test")
	addr := startMockDTLSServer(t, mockDTLSConfig{
		supportDTLS13: false,
		supportDTLS12: true,
		supportDTLS10: true,
		requireCookie: true,
		certChainDER:  certs,
	})

	var out model.EndpointResult
	NewProber(pool).Probe(context.Background(), makeUDPDial(addr, 400*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     443,
		Protocol: model.ProtocolDTLS,
		SNI:      "legacy-dtls.example.test",
	}, &out)

	if out.Error != nil || out.TLS == nil {
		t.Fatalf("unexpected error=%+v tls=%+v", out.Error, out.TLS)
	}
	if out.TLS.DTLSVersion != "DTLS 1.2" || !slices.Contains(out.TLS.AcceptedVersions, "TLS 1.2") || !slices.Contains(out.TLS.AcceptedVersions, "TLS 1.1") {
		t.Fatalf("expected DTLS 1.2 + DTLS 1.0 (TLS 1.1 equiv), got dtls=%q versions=%v", out.TLS.DTLSVersion, out.TLS.AcceptedVersions)
	}
	if len(out.TLS.CertChain) != 2 {
		t.Fatalf("expected 2-cert chain, got %d", len(out.TLS.CertChain))
	}
}

func TestProbe_TimeoutAndTruncation(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var out model.EndpointResult
	fastProber(&sleepLog{}).Probe(context.Background(), makeUDPDial(pc.LocalAddr().String(), 80*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     443,
		Protocol: model.ProtocolDTLS,
		SNI:      "down.example.test",
	}, &out)
	if out.Error == nil || out.Error.Code != "timeout" || out.Error.Stage != "dtls_handshake" {
		t.Fatalf("expected timeout at dtls_handshake, got %+v", out.Error)
	}
}
