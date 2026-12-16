package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func generateTestCertChain(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool, [][]byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	return tlsCert, pool, [][]byte{leafDER, caDER}
}

func startLoopbackListener(t *testing.T, serve func(net.Conn)) (string, model.DialFunc) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()

	addr := ln.Addr().String()
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	return addr, dial
}

// parsedWireClientHello captures extensions and fields from a raw ClientHello record for mock servers.
type parsedWireClientHello struct {
	RecordVersion     uint16
	LegacyVersion     uint16
	CipherSuites      []uint16
	SNI               string
	NamedGroups       []uint16
	SigAlgs           []uint16
	SupportedVersions []uint16
	HasSupportedVers  bool
	HasSigAlgs        bool
	HasKeyShare       bool
	KeyShares         map[uint16][]byte
}

func readAndParseWireClientHello(r io.Reader) (parsedWireClientHello, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return parsedWireClientHello{}, err
	}
	if hdr[0] != tlsRecordHandshake {
		return parsedWireClientHello{}, fmt.Errorf("expected handshake record, got %d", hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	buf := make([]byte, recLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return parsedWireClientHello{}, err
	}
	if len(buf) < 4 || buf[0] != tlsHSClientHello {
		return parsedWireClientHello{}, fmt.Errorf("expected ClientHello")
	}
	body := buf[4:]
	pos := 0
	out := parsedWireClientHello{
		RecordVersion: binary.BigEndian.Uint16(hdr[1:3]),
		LegacyVersion: binary.BigEndian.Uint16(body[pos : pos+2]),
		KeyShares:     make(map[uint16][]byte),
	}
	pos += 2 + 32 // version + random
	sessLen := int(body[pos])
	pos += 1 + sessLen

	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	for i := 0; i < csLen; i += 2 {
		out.CipherSuites = append(out.CipherSuites, binary.BigEndian.Uint16(body[pos+i:pos+i+2]))
	}
	pos += csLen

	compLen := int(body[pos])
	pos += 1 + compLen
	if pos >= len(body) {
		return out, nil
	}

	extsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	exts := body[pos : pos+extsLen]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		ed := exts[4 : 4+el]
		exts = exts[4+el:]
		switch et {
		case extServerName:
			if len(ed) >= 5 {
				nl := int(binary.BigEndian.Uint16(ed[3:5]))
				out.SNI = string(ed[5 : 5+nl])
			}
		case extSupportedGroups:
			gl := int(binary.BigEndian.Uint16(ed[0:2]))
			for i := 0; i < gl; i += 2 {
				out.NamedGroups = append(out.NamedGroups, binary.BigEndian.Uint16(ed[2+i:4+i]))
			}
		case extSignatureAlgorithms:
			out.HasSigAlgs = true
			sl := int(binary.BigEndian.Uint16(ed[0:2]))
			for i := 0; i < sl; i += 2 {
				out.SigAlgs = append(out.SigAlgs, binary.BigEndian.Uint16(ed[2+i:4+i]))
			}
		case extSupportedVersions:
			out.HasSupportedVers = true
			vl := int(ed[0])
			for i := 0; i < vl; i += 2 {
				out.SupportedVersions = append(out.SupportedVersions, binary.BigEndian.Uint16(ed[1+i:3+i]))
			}
		case extKeyShare:
			out.HasKeyShare = true
			ksl := int(binary.BigEndian.Uint16(ed[0:2]))
			ks := ed[2 : 2+ksl]
			for len(ks) >= 4 {
				g := binary.BigEndian.Uint16(ks[0:2])
				gl := int(binary.BigEndian.Uint16(ks[2:4]))
				out.KeyShares[g] = slices.Clone(ks[4 : 4+gl])
				ks = ks[4+gl:]
			}
		}
	}
	return out, nil
}

func buildWireTLSRecord(recType uint8, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = recType
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func buildWireHandshakeMsg(msgType uint8, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = msgType
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func buildWireAlert(level, desc uint8) []byte {
	return buildWireTLSRecord(tlsRecordAlert, []byte{level, desc})
}

func buildWireServerHelloMsg(version uint16, suite uint16, group uint16, isHRR bool) []byte {
	var body bytes.Buffer
	legacyVer := version
	if version == VersionTLS13 {
		legacyVer = VersionTLS12
	}
	writeUint16(&body, legacyVer)
	if isHRR {
		body.Write(hrrMagicRandom)
	} else {
		body.Write(make([]byte, 32))
	}
	body.WriteByte(0) // session_id len
	writeUint16(&body, suite)
	body.WriteByte(0) // compression

	var exts bytes.Buffer
	if version == VersionTLS13 {
		writeExtension(&exts, extSupportedVersions, []byte{0x03, 0x04})
		if group != 0 {
			if isHRR {
				var g [2]byte
				binary.BigEndian.PutUint16(g[:], group)
				writeExtension(&exts, extKeyShare, g[:])
			} else {
				var ks [8]byte
				binary.BigEndian.PutUint16(ks[0:2], group)
				binary.BigEndian.PutUint16(ks[2:4], 4)
				writeExtension(&exts, extKeyShare, ks[:])
			}
		}
	}
	if exts.Len() > 0 {
		writeUint16(&body, uint16(exts.Len()))
		body.Write(exts.Bytes())
	}
	return buildWireHandshakeMsg(tlsHSServerHello, body.Bytes())
}

func buildWireCertMsg(rawCerts [][]byte) []byte {
	var list bytes.Buffer
	for _, c := range rawCerts {
		list.WriteByte(byte(len(c) >> 16))
		list.WriteByte(byte(len(c) >> 8))
		list.WriteByte(byte(len(c)))
		list.Write(c)
	}
	var body bytes.Buffer
	l := list.Len()
	body.WriteByte(byte(l >> 16))
	body.WriteByte(byte(l >> 8))
	body.WriteByte(byte(l))
	body.Write(list.Bytes())
	return buildWireHandshakeMsg(tlsHSCertificate, body.Bytes())
}

func TestCatalogAndBatches(t *testing.T) {
	for _, ver := range []uint16{VersionTLS13, VersionTLS12, VersionTLS11, VersionTLS10} {
		batches := CipherBatchesForVersion(ver)
		if len(batches) == 0 {
			t.Fatalf("expected non-empty batches for 0x%04x", ver)
		}
		seen := make(map[uint16]bool)
		for i, b := range batches {
			if len(b) == 0 || len(b) > 64 {
				t.Fatalf("version 0x%04x batch %d has invalid size %d", ver, i, len(b))
			}
			for _, id := range b {
				if seen[id] {
					t.Fatalf("duplicate suite 0x%04x in version 0x%04x", id, ver)
				}
				seen[id] = true
				spec, ok := LookupCipherSuite(id)
				if !ok {
					t.Fatalf("missing catalog entry for 0x%04x", id)
				}
				if spec.Name == "" || spec.KeyExchange == "" || spec.Cipher == "" {
					t.Fatalf("incomplete spec for 0x%04x: %+v", id, spec)
				}
			}
		}
	}

	// Verify representative TLS 1.3, AEAD, DHE, CBC, 3DES, RC4, Camellia, ARIA, NULL, EXPORT entries.
	requiredSuites := []uint16{
		0x1301, 0x1302, 0x1303, 0x1304, 0x1305,
		0xc02f, 0xc030, 0xcca8, 0x009e, 0x0033, 0x0032,
		0xc013, 0x009c, 0x002f, 0x000a, 0x0005, 0x0041, 0xc050, 0x0002, 0x0003,
	}
	for _, id := range requiredSuites {
		if _, ok := LookupCipherSuite(id); !ok {
			t.Errorf("required suite 0x%04x missing from catalog", id)
		}
	}

	// Verify NamedGroup catalog metadata.
	groups := []struct {
		id       uint16
		name     string
		isPQC    bool
		isHybrid bool
		level    int
	}{
		{0x11ec, "X25519MLKEM768", true, true, 3},
		{0x11eb, "SecP256r1MLKEM768", true, true, 3},
		{0x11ed, "SecP384r1MLKEM1024", true, true, 5},
		{0x6399, "X25519Kyber768Draft00", true, true, 3},
		{0x0200, "MLKEM512", true, false, 1},
		{0x0201, "MLKEM768", true, false, 3},
		{0x0202, "MLKEM1024", true, false, 5},
		{0x001d, "X25519", false, false, 0},
		{0x001e, "X448", false, false, 0},
		{0x0017, "secp256r1", false, false, 0},
		{0x0018, "secp384r1", false, false, 0},
		{0x0019, "secp521r1", false, false, 0},
		{0x0100, "ffdhe2048", false, false, 0},
		{0x0104, "ffdhe8192", false, false, 0},
	}
	for _, g := range groups {
		spec, ok := LookupNamedGroup(g.id)
		if !ok {
			t.Fatalf("missing group 0x%04x", g.id)
		}
		if spec.Name != g.name || spec.IsPQC != g.isPQC || spec.IsHybrid != g.isHybrid || spec.NISTLevel != g.level {
			t.Errorf("group 0x%04x mismatch: got %+v, want name=%s pqc=%v hybrid=%v lvl=%d",
				g.id, spec, g.name, g.isPQC, g.isHybrid, g.level)
		}
	}
}

func TestBuildClientHelloAndKeyShares(t *testing.T) {
	// TLS 1.0/1.1 must omit supported_versions, signature_algorithms, key_share, and omit SNI when empty.
	raw10, err := BuildClientHello(HelloOptions{
		Version:      VersionTLS10,
		SNI:          "",
		CipherSuites: []uint16{0x002f},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch10, err := readAndParseWireClientHello(bytes.NewReader(raw10))
	if err != nil {
		t.Fatal(err)
	}
	if ch10.LegacyVersion != VersionTLS10 {
		t.Errorf("legacy version = 0x%04x, want 0x0301", ch10.LegacyVersion)
	}
	if ch10.SNI != "" || ch10.HasSupportedVers || ch10.HasSigAlgs || ch10.HasKeyShare {
		t.Errorf("TLS 1.0 leaked disallowed extensions: %+v", ch10)
	}

	raw11, err := BuildClientHello(HelloOptions{
		Version:           VersionTLS11,
		SNI:               "legacy.example",
		CipherSuites:      []uint16{0xc013},
		NamedGroups:       []uint16{0x0017},
		IncludePQCSigAlgs: true, // must still omit signature_algorithms for <= 0x0302
	})
	if err != nil {
		t.Fatal(err)
	}
	ch11, err := readAndParseWireClientHello(bytes.NewReader(raw11))
	if err != nil {
		t.Fatal(err)
	}
	if ch11.SNI != "legacy.example" || ch11.HasSupportedVers || ch11.HasSigAlgs || ch11.HasKeyShare {
		t.Errorf("TLS 1.1 extension mismatch: %+v", ch11)
	}

	// TLS 1.3 with empty key_share + ML-DSA sig algs.
	rawEmpty, err := BuildClientHello(HelloOptions{
		Version:           VersionTLS13,
		SNI:               "pqc.example",
		CipherSuites:      []uint16{0x1301, 0x1302},
		NamedGroups:       []uint16{0x11ec, 0x001d},
		EmptyKeyShare:     true,
		IncludePQCSigAlgs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	chEmpty, err := readAndParseWireClientHello(bytes.NewReader(rawEmpty))
	if err != nil {
		t.Fatal(err)
	}
	if !chEmpty.HasSupportedVers || !slices.Equal(chEmpty.SupportedVersions, []uint16{0x0304}) {
		t.Errorf("unexpected supported_versions: %x", chEmpty.SupportedVersions)
	}
	if !chEmpty.HasKeyShare || len(chEmpty.KeyShares) != 0 {
		t.Errorf("expected empty key_share, got %+v", chEmpty.KeyShares)
	}
	for _, mldsa := range []uint16{0x0904, 0x0905, 0x0906} {
		if !slices.Contains(chEmpty.SigAlgs, mldsa) {
			t.Errorf("missing ML-DSA sigalg 0x%04x", mldsa)
		}
	}

	// Verify exact draft-ietf-tls-ecdhe-mlkem hybrid share concatenation orders & valid public keys.
	t.Run("HybridAndClassicalKeyShares", func(t *testing.T) {
		cases := []struct {
			groupID uint16
			wantLen int
			check   func([]byte) error
		}{
			{
				groupID: 0x11ec, // X25519MLKEM768: MLKEM768_ek (1184) || X25519_pub (32)
				wantLen: 1216,
				check: func(b []byte) error {
					if _, err := mlkem.NewEncapsulationKey768(b[:1184]); err != nil {
						return err
					}
					_, err := ecdh.X25519().NewPublicKey(b[1184:])
					return err
				},
			},
			{
				groupID: 0x11eb, // SecP256r1MLKEM768: P256_uncompressed (65) || MLKEM768_ek (1184)
				wantLen: 1249,
				check: func(b []byte) error {
					if _, err := ecdh.P256().NewPublicKey(b[:65]); err != nil {
						return err
					}
					_, err := mlkem.NewEncapsulationKey768(b[65:])
					return err
				},
			},
			{
				groupID: 0x11ed, // SecP384r1MLKEM1024: P384_uncompressed (97) || MLKEM1024_ek (1568)
				wantLen: 1665,
				check: func(b []byte) error {
					if _, err := ecdh.P384().NewPublicKey(b[:97]); err != nil {
						return err
					}
					_, err := mlkem.NewEncapsulationKey1024(b[97:])
					return err
				},
			},
			{groupID: 0x0201, wantLen: 1184},
			{groupID: 0x0202, wantLen: 1568},
			{groupID: 0x001d, wantLen: 32},
			{groupID: 0x0017, wantLen: 65},
			{groupID: 0x0018, wantLen: 97},
			{groupID: 0x0019, wantLen: 133},
			{groupID: 0x0100, wantLen: 256},
			{groupID: 0x0101, wantLen: 384},
			{groupID: 0x0102, wantLen: 512},
			{groupID: 0x0103, wantLen: 768},
			{groupID: 0x0104, wantLen: 1024},
		}
		for _, tc := range cases {
			raw, err := BuildClientHello(HelloOptions{
				Version:       VersionTLS13,
				CipherSuites:  []uint16{0x1301},
				NamedGroups:   []uint16{tc.groupID},
				KeyShareGroup: tc.groupID,
			})
			if err != nil {
				t.Fatalf("group 0x%04x BuildClientHello failed: %v", tc.groupID, err)
			}
			ch, err := readAndParseWireClientHello(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("group 0x%04x parse failed: %v", tc.groupID, err)
			}
			share, ok := ch.KeyShares[tc.groupID]
			if !ok {
				t.Fatalf("group 0x%04x missing key_share", tc.groupID)
			}
			if len(share) != tc.wantLen {
				t.Fatalf("group 0x%04x share len = %d, want %d", tc.groupID, len(share), tc.wantLen)
			}
			if tc.check != nil {
				if err := tc.check(share); err != nil {
					t.Fatalf("group 0x%04x key_share validation failed: %v", tc.groupID, err)
				}
			}
		}
	})

	// Unsupported key share groups must return error.
	for _, unsupported := range []uint16{0x0200, 0x6399, 0x001e} {
		if _, err := BuildClientHello(HelloOptions{
			Version:       VersionTLS13,
			CipherSuites:  []uint16{0x1301},
			KeyShareGroup: unsupported,
		}); err == nil {
			t.Errorf("expected error for unsupported KeyShareGroup 0x%04x", unsupported)
		}
	}
}

func TestReadServerResponse(t *testing.T) {
	_, _, rawCerts := generateTestCertChain(t, "wire.example")

	t.Run("FragmentedAndCoalescedHandshake", func(t *testing.T) {
		sh := buildWireServerHelloMsg(VersionTLS12, 0x0033, 0, false)
		cert := buildWireCertMsg(rawCerts)
		shDone := buildWireHandshakeMsg(tlsHSServerHelloDone, nil)

		// Coalesce SH + Cert + SHDone and split across awkward record boundaries.
		stream := append(append(sh, cert...), shDone...)
		var records bytes.Buffer
		split1 := 11
		split2 := len(sh) + 25
		records.Write(buildWireTLSRecord(tlsRecordHandshake, stream[:split1]))
		records.Write(buildWireTLSRecord(tlsRecordHandshake, stream[split1:split2]))
		records.Write(buildWireTLSRecord(tlsRecordHandshake, stream[split2:]))

		resp, err := ReadServerResponse(&records, VersionTLS12, true)
		if err != nil {
			t.Fatal(err)
		}
		if resp.HandshakeVersion != VersionTLS12 || resp.CipherSuite != 0x0033 {
			t.Fatalf("unexpected response: %+v", resp)
		}
		if len(resp.RawCerts) != 2 || !bytes.Equal(resp.RawCerts[0], rawCerts[0]) {
			t.Fatalf("expected 2 certs reassembled, got %d", len(resp.RawCerts))
		}
	})

	t.Run("StopsAfterTLS13ServerHelloEvenWhenNeedCerts", func(t *testing.T) {
		// Use a pipe so if ReadServerResponse doesn't stop after ServerHello, it blocks/times out.
		pr, pw := io.Pipe()
		defer pr.Close()
		sh := buildWireServerHelloMsg(VersionTLS13, 0x1302, 0x11ec, false)
		go func() {
			_, _ = pw.Write(buildWireTLSRecord(tlsRecordHandshake, sh))
		}()

		resp, err := ReadServerResponse(pr, VersionTLS13, true)
		if err != nil {
			t.Fatal(err)
		}
		if resp.HandshakeVersion != VersionTLS13 || resp.CipherSuite != 0x1302 || resp.SelectedGroup != 0x11ec || resp.IsHRR {
			t.Fatalf("unexpected TLS 1.3 response: %+v", resp)
		}
	})

	t.Run("DetectsHRRAndAlert", func(t *testing.T) {
		hrr := buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, 0x1301, 0x0201, true))
		resp, err := ReadServerResponse(bytes.NewReader(hrr), VersionTLS13, false)
		if err != nil {
			t.Fatal(err)
		}
		if !resp.IsHRR || resp.SelectedGroup != 0x0201 || resp.HandshakeVersion != VersionTLS13 {
			t.Fatalf("unexpected HRR response: %+v", resp)
		}

		alert := buildWireAlert(2, 47)
		aResp, err := ReadServerResponse(bytes.NewReader(alert), VersionTLS13, false)
		if err != nil {
			t.Fatal(err)
		}
		if aResp.AlertLevel != 2 || aResp.AlertDesc != 47 {
			t.Fatalf("unexpected alert response: %+v", aResp)
		}
	})

	t.Run("RejectsOversizedRecordAndHandshake", func(t *testing.T) {
		var hdr [5]byte
		hdr[0] = tlsRecordHandshake
		hdr[1] = 0x03
		hdr[2] = 0x03
		binary.BigEndian.PutUint16(hdr[3:5], maxTLSRecordBytes+1)
		if _, err := ReadServerResponse(bytes.NewReader(hdr[:]), VersionTLS12, false); !errors.Is(err, errRecordTooLarge) {
			t.Fatalf("expected errRecordTooLarge, got %v", err)
		}

		// Handshake message > 65536 split across valid <=18432 records.
		var hsHdr [4]byte
		hsHdr[0] = tlsHSCertificate
		bigLen := maxHandshakeBytes + 10
		hsHdr[1] = byte(bigLen >> 16)
		hsHdr[2] = byte(bigLen >> 8)
		hsHdr[3] = byte(bigLen)
		rec := buildWireTLSRecord(tlsRecordHandshake, hsHdr[:])
		if _, err := ReadServerResponse(bytes.NewReader(rec), VersionTLS12, true); !errors.Is(err, errHandshakeTooLarge) {
			t.Fatalf("expected errHandshakeTooLarge, got %v", err)
		}
	})
}

func TestProbeLiveTLS13X25519MLKEM768(t *testing.T) {
	cert, pool, _ := generateTestCertChain(t, "pqc.example.test")
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}

	_, dial := startLoopbackListener(t, func(c net.Conn) {
		defer c.Close()
		sc := tls.Server(c, tlsCfg)
		_ = sc.Handshake()
	})

	prober := NewProber(pool, "")
	var out model.EndpointResult
	prober.Probe(context.Background(), dial, model.Target{
		Host:     "127.0.0.1",
		Protocol: model.ProtocolTLS,
		SNI:      "pqc.example.test",
	}, &out)

	if out.Error != nil {
		t.Fatalf("unexpected error: %+v", out.Error)
	}
	if out.TLS.NegotiatedVersion != "TLS 1.3" || out.TLS.NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("unexpected Stage 1 negotiation: version=%q group=%q", out.TLS.NegotiatedVersion, out.TLS.NegotiatedGroup)
	}
	if out.TLS.PQCKEXPreferred == nil || !*out.TLS.PQCKEXPreferred {
		t.Fatalf("expected PQCKEXPreferred == true, got %v", out.TLS.PQCKEXPreferred)
	}
	if !out.TLS.PQCGroupScanComplete || !out.TLS.CipherScanComplete {
		t.Fatalf("expected both scans complete: groups=%v ciphers=%v", out.TLS.PQCGroupScanComplete, out.TLS.CipherScanComplete)
	}
	if len(out.TLS.CertChain) != 2 || out.TLS.ChainTrust == nil || !out.TLS.ChainTrust.Trusted {
		t.Fatalf("expected trusted 2-cert chain, got len=%d trust=%+v", len(out.TLS.CertChain), out.TLS.ChainTrust)
	}

	groupModes := make(map[string]string)
	for _, g := range out.TLS.SupportedGroups {
		groupModes[g.Name] = g.DetectionMode
	}
	if groupModes["X25519MLKEM768"] != "handshake" {
		t.Errorf("expected X25519MLKEM768 DetectionMode=handshake preserved, got %q", groupModes["X25519MLKEM768"])
	}
	if _, ok := groupModes["X25519"]; !ok {
		t.Errorf("expected X25519 in SupportedGroups, got %+v", out.TLS.SupportedGroups)
	}
	if _, ok := groupModes["secp256r1"]; !ok {
		t.Errorf("expected secp256r1 in SupportedGroups, got %+v", out.TLS.SupportedGroups)
	}
	if len(out.TLS.AcceptedCiphers) < 3 {
		t.Errorf("expected TLS 1.3 suites enumerated, got %+v", out.TLS.AcceptedCiphers)
	}
}

func TestProbeTLS13ClassicalPreferredAndMTLS(t *testing.T) {
	cert, pool, _ := generateTestCertChain(t, "mtls.example.test")
	// TLS 1.2 RequireAnyClientCert fails Handshake() synchronously after sending Server Certificate.
	tlsCfgMTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		ClientAuth:   tls.RequireAnyClientCert,
	}

	_, dial := startLoopbackListener(t, func(c net.Conn) {
		defer c.Close()
		sc := tls.Server(c, tlsCfgMTLS)
		_ = sc.Handshake()
	})

	prober := NewProber(pool, "")
	var out model.EndpointResult
	prober.Probe(context.Background(), dial, model.Target{
		Host:     "127.0.0.1",
		Protocol: model.ProtocolTLS,
		SNI:      "mtls.example.test",
	}, &out)

	if out.Error != nil {
		t.Fatalf("unexpected error: %+v", out.Error)
	}
	if len(out.TLS.CertChain) != 2 || out.TLS.ChainTrust == nil || !out.TLS.ChainTrust.Trusted {
		t.Fatalf("expected mTLS post-cert retention, got certs=%d trust=%+v", len(out.TLS.CertChain), out.TLS.ChainTrust)
	}
	if out.TLS.PQCKEXPreferred != nil {
		t.Fatalf("expected PQCKEXPreferred == nil when Stage 1 handshake fails on mTLS, got %v", *out.TLS.PQCKEXPreferred)
	}
	if !out.TLS.PQCGroupScanComplete || !out.TLS.CipherScanComplete {
		t.Fatalf("expected Stages 2-3 complete despite mTLS failure")
	}

	// Non-mTLS TLS 1.3 classical preference check (server prefers X25519 even when X25519MLKEM768 is offered).
	tlsCfgClassical := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	_, dial2 := startLoopbackListener(t, func(c net.Conn) {
		defer c.Close()
		sc := tls.Server(c, tlsCfgClassical)
		_ = sc.Handshake()
	})
	var out2 model.EndpointResult
	prober.Probe(context.Background(), dial2, model.Target{
		Host:     "127.0.0.1",
		Protocol: model.ProtocolTLS,
		SNI:      "mtls.example.test",
	}, &out2)
	if out2.TLS.NegotiatedGroup != "X25519" || out2.TLS.PQCKEXPreferred == nil || *out2.TLS.PQCKEXPreferred {
		t.Fatalf("expected classical preference false, got group=%q pref=%v", out2.TLS.NegotiatedGroup, out2.TLS.PQCKEXPreferred)
	}
}

func TestProbeTLS10LegacyAndDHEPlaintextCertFallback(t *testing.T) {
	cert, pool, rawCerts := generateTestCertChain(t, "legacy.example.test")

	t.Run("LiveGoTLS10ECDHE", func(t *testing.T) {
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS10,
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
		}
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			sc := tls.Server(c, tlsCfg)
			_ = sc.Handshake()
		})
		prober := NewProber(pool, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolTLS,
			SNI:      "legacy.example.test",
		}, &out)

		if out.Error != nil {
			t.Fatalf("unexpected error: %+v", out.Error)
		}
		if out.TLS.NegotiatedVersion != "TLS 1.0" {
			t.Fatalf("expected Stage 1 legacy retry TLS 1.0, got %q", out.TLS.NegotiatedVersion)
		}
		if !out.TLS.PQCGroupScanComplete || len(out.TLS.SupportedGroups) != 0 {
			t.Fatalf("expected PQCGroupScanComplete=true with 0 groups, got %v len=%d", out.TLS.PQCGroupScanComplete, len(out.TLS.SupportedGroups))
		}
		if len(out.TLS.CertChain) != 2 {
			t.Fatalf("expected 2 certs, got %d", len(out.TLS.CertChain))
		}
		if !slices.Contains(out.TLS.AcceptedVersions, "TLS 1.0") {
			t.Fatalf("expected TLS 1.0 in AcceptedVersions, got %v", out.TLS.AcceptedVersions)
		}
	})

	t.Run("WireDHEPlaintextCertFallback", func(t *testing.T) {
		// Reject Stage 1 Go crypto/tls (only accept DHE-RSA on TLS 1.0) so Stage 3 captures plaintext Certs.
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			ch, err := readAndParseWireClientHello(c)
			if err != nil {
				return
			}
			// Reject TLS 1.3 or TLS 1.1/1.2.
			if ch.HasSupportedVers || ch.LegacyVersion > VersionTLS10 {
				_, _ = c.Write(buildWireAlert(2, 70))
				return
			}
			// Only accept TLS_DHE_RSA_WITH_AES_128_CBC_SHA (0x0033).
			if !slices.Contains(ch.CipherSuites, 0x0033) {
				_, _ = c.Write(buildWireAlert(2, 40))
				return
			}
			sh := buildWireServerHelloMsg(VersionTLS10, 0x0033, 0, false)
			cm := buildWireCertMsg(rawCerts)
			shd := buildWireHandshakeMsg(tlsHSServerHelloDone, nil)
			_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, append(append(sh, cm...), shd...)))
		})

		prober := NewProber(pool, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolTLS,
			SNI:      "legacy.example.test",
		}, &out)

		if out.Error != nil {
			t.Fatalf("unexpected error: %+v", out.Error)
		}
		if !slices.Contains(out.Warnings, "tls_stage1_cert_unavailable") {
			t.Errorf("expected tls_stage1_cert_unavailable warning, got %v", out.Warnings)
		}
		if len(out.TLS.CertChain) != 2 || out.TLS.ChainTrust == nil || !out.TLS.ChainTrust.Trusted {
			t.Fatalf("expected Stage 3 plaintext cert fallback to populate trusted chain, got len=%d trust=%+v", len(out.TLS.CertChain), out.TLS.ChainTrust)
		}
		if len(out.TLS.AcceptedCiphers) != 1 || out.TLS.AcceptedCiphers[0].ID != 0x0033 || out.TLS.AcceptedCiphers[0].TLSVersion != "TLS 1.0" {
			t.Fatalf("unexpected AcceptedCiphers: %+v", out.TLS.AcceptedCiphers)
		}
	})
}

func TestProbeTLS12OnlyAndDowngradeGuard(t *testing.T) {
	cert, pool, rawCerts := generateTestCertChain(t, "tls12.example.test")

	t.Run("LiveTLS12Only", func(t *testing.T) {
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		}
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			sc := tls.Server(c, tlsCfg)
			_ = sc.Handshake()
		})
		prober := NewProber(pool, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolTLS,
			SNI:      "tls12.example.test",
		}, &out)

		if !out.TLS.PQCGroupScanComplete || len(out.TLS.SupportedGroups) != 0 {
			t.Fatalf("expected PQCGroupScanComplete=true with 0 groups, got %v %d", out.TLS.PQCGroupScanComplete, len(out.TLS.SupportedGroups))
		}
		if out.TLS.PQCKEXPreferred != nil {
			t.Fatalf("expected nil PQCKEXPreferred for TLS 1.2, got %v", *out.TLS.PQCKEXPreferred)
		}
		if !slices.Equal(out.TLS.AcceptedVersions, []string{"TLS 1.2"}) {
			t.Fatalf("expected AcceptedVersions=[TLS 1.2], got %v", out.TLS.AcceptedVersions)
		}
	})

	t.Run("RFC5246DowngradeRejection", func(t *testing.T) {
		// Server always replies with TLS 1.0 ServerHello even when probed for TLS 1.3/1.2/1.1!
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			ch, err := readAndParseWireClientHello(c)
			if err != nil {
				return
			}
			if !slices.Contains(ch.CipherSuites, 0x002f) {
				_, _ = c.Write(buildWireAlert(2, 40))
				return
			}
			sh := buildWireServerHelloMsg(VersionTLS10, 0x002f, 0, false)
			cm := buildWireCertMsg(rawCerts)
			shd := buildWireHandshakeMsg(tlsHSServerHelloDone, nil)
			_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, append(append(sh, cm...), shd...)))
		})

		prober := NewProber(pool, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolTLS,
			SNI:      "tls12.example.test",
		}, &out)

		if !out.TLS.PQCGroupScanComplete || !out.TLS.CipherScanComplete {
			t.Fatalf("expected complete scans, got groups=%v ciphers=%v", out.TLS.PQCGroupScanComplete, out.TLS.CipherScanComplete)
		}
		if !slices.Equal(out.TLS.AcceptedVersions, []string{"TLS 1.0"}) {
			t.Fatalf("expected downgrade guard to record only TLS 1.0, got %v", out.TLS.AcceptedVersions)
		}
	})
}

func TestProbeStage2Fallbacks(t *testing.T) {
	t.Run("BatchedDecodeErrorThenSingleEmptyKeyShare", func(t *testing.T) {
		// Stage 1 rejects Go crypto/tls; Stage 2 accepts TLS 1.3 check, rejects batched empty key_share with decode_error (50),
		// and accepts single-group empty key_share for MLKEM1024 (0x0202) and X25519Kyber768Draft00 (0x6399).
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			ch, err := readAndParseWireClientHello(c)
			if err != nil {
				return
			}
			if !ch.HasSupportedVers || !slices.Contains(ch.SupportedVersions, VersionTLS13) {
				_, _ = c.Write(buildWireAlert(2, 40))
				return
			}
			if len(ch.KeyShares) > 0 {
				// 1-probe check or Stage 3 check
				var g uint16
				for k := range ch.KeyShares {
					g = k
					break
				}
				_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, ch.CipherSuites[0], g, false)))
				return
			}
			// Empty key_share path
			if len(ch.NamedGroups) > 1 {
				_, _ = c.Write(buildWireAlert(2, 50)) // decode_error
				return
			}
			if len(ch.NamedGroups) == 1 && (ch.NamedGroups[0] == 0x0202 || ch.NamedGroups[0] == 0x6399) {
				_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, ch.CipherSuites[0], ch.NamedGroups[0], true)))
				return
			}
			_, _ = c.Write(buildWireAlert(2, 40))
		})

		prober := NewProber(nil, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, &out)

		if !out.TLS.PQCGroupScanComplete {
			t.Fatalf("expected PQCGroupScanComplete=true")
		}
		var names []string
		for _, g := range out.TLS.SupportedGroups {
			names = append(names, g.Name)
		}
		if !slices.Contains(names, "MLKEM1024") || !slices.Contains(names, "X25519Kyber768Draft00") {
			t.Fatalf("expected MLKEM1024 and X25519Kyber768Draft00, got %v", names)
		}
	})

	t.Run("SingleEmptyIllegalParamSwitchesToNonEmptyKeyShare", func(t *testing.T) {
		// Server rejects empty key_share with illegal_parameter (47) on batch and missing_extension (109) on single,
		// requiring non-empty ephemeral key shares; supports X25519MLKEM768 (0x11ec) and ffdhe2048 (0x0100).
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			ch, err := readAndParseWireClientHello(c)
			if err != nil {
				return
			}
			if !ch.HasSupportedVers || !slices.Contains(ch.SupportedVersions, VersionTLS13) {
				_, _ = c.Write(buildWireAlert(2, 40))
				return
			}
			if len(ch.KeyShares) == 0 {
				if len(ch.NamedGroups) > 1 {
					_, _ = c.Write(buildWireAlert(2, 47)) // illegal_parameter
				} else {
					_, _ = c.Write(buildWireAlert(2, 109)) // missing_extension
				}
				return
			}
			// Non-empty key_share received! Validate real key share bytes.
			if share, ok := ch.KeyShares[0x11ec]; ok && len(share) == 1216 {
				_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, ch.CipherSuites[0], 0x11ec, false)))
				return
			}
			if share, ok := ch.KeyShares[0x0100]; ok && len(share) == 256 {
				_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, ch.CipherSuites[0], 0x0100, false)))
				return
			}
			// If client sent another non-empty key share (e.g. X25519 in 1-probe TLS 1.3 check) while offering 0x11ec/0x0100, send HRR.
			if slices.Contains(ch.NamedGroups, 0x11ec) {
				_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, ch.CipherSuites[0], 0x11ec, true)))
				return
			}
			if slices.Contains(ch.NamedGroups, 0x0100) {
				_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, ch.CipherSuites[0], 0x0100, true)))
				return
			}
			_, _ = c.Write(buildWireAlert(2, 40))
		})

		prober := NewProber(nil, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, &out)

		if !out.TLS.PQCGroupScanComplete || !out.TLS.CipherScanComplete {
			t.Fatalf("expected scans complete, got groups=%v ciphers=%v", out.TLS.PQCGroupScanComplete, out.TLS.CipherScanComplete)
		}
		if !slices.Contains(out.Warnings, "tls13_nonempty_keyshare_skipped_groups") {
			t.Errorf("expected tls13_nonempty_keyshare_skipped_groups warning, got %v", out.Warnings)
		}
		var names []string
		for _, g := range out.TLS.SupportedGroups {
			names = append(names, g.Name)
		}
		if !slices.Contains(names, "X25519MLKEM768") || !slices.Contains(names, "ffdhe2048") {
			t.Errorf("expected X25519MLKEM768 and ffdhe2048, got %v", names)
		}
	})
}

func TestProbeSTARTTLSAndFailureContracts(t *testing.T) {
	cert, pool, _ := generateTestCertChain(t, "smtp.example.test")

	t.Run("SMTPSuccess", func(t *testing.T) {
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		}
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			_, _ = io.WriteString(c, "220 smtp.example.test ESMTP\r\n")
			buf := make([]byte, 512)
			n, err := c.Read(buf)
			if err != nil || !strings.HasPrefix(string(buf[:n]), "EHLO ") {
				return
			}
			_, _ = io.WriteString(c, "250-smtp.example.test\r\n250 STARTTLS\r\n")
			n, err = c.Read(buf)
			if err != nil || !strings.HasPrefix(strings.ToUpper(string(buf[:n])), "STARTTLS") {
				return
			}
			_, _ = io.WriteString(c, "220 Go ahead\r\n")
			sc := tls.Server(c, tlsCfg)
			_ = sc.Handshake()
		})

		prober := NewProber(pool, "scanner.example.test")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolSMTP,
			SNI:      "smtp.example.test",
		}, &out)

		if out.Error != nil {
			t.Fatalf("unexpected error: %+v", out.Error)
		}
		if !out.TLS.StartTLSUsed || out.TLS.StartTLSSupported == nil || !*out.TLS.StartTLSSupported {
			t.Fatalf("expected StartTLSUsed=true and StartTLSSupported=true")
		}
		if out.TLS.NegotiatedVersion != "TLS 1.3" || len(out.TLS.CertChain) != 2 {
			t.Fatalf("unexpected SMTP TLS result: %+v", out.TLS)
		}
	})

	t.Run("STARTTLSUnsupportedShortCircuits", func(t *testing.T) {
		var connections atomic.Int32
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			connections.Add(1)
			defer c.Close()
			_, _ = io.WriteString(c, "220 smtp.example.test ESMTP\r\n")
			buf := make([]byte, 512)
			_, _ = c.Read(buf)
			_, _ = io.WriteString(c, "250 OK\r\n")
		})

		prober := NewProber(pool, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolSMTP,
		}, &out)

		if out.Error != nil {
			t.Fatalf("expected nil Error on STARTTLS unsupported, got %+v", out.Error)
		}
		if !out.TLS.StartTLSUsed || out.TLS.StartTLSSupported == nil || *out.TLS.StartTLSSupported {
			t.Fatalf("expected StartTLSSupported == false, got %+v", out.TLS)
		}
		if connections.Load() != 1 {
			t.Fatalf("expected short-circuit after 1 connection, got %d", connections.Load())
		}
	})

	t.Run("STARTTLSTransientThrottlePreObservation", func(t *testing.T) {
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			_, _ = io.WriteString(c, "421 Too many connections\r\n")
		})
		prober := NewProber(pool, "")
		prober.env = newFakeClock().env()
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolSMTP,
		}, &out)
		// rate_limited is no longer emitted: 421 is throttle evidence, retried with
		// backoff and, once exhausted, a throttled record the class table maps to partial.
		if out.Error != nil {
			t.Fatalf("legacy error must stay empty until classification, got %+v", out.Error)
		}
		thr := out.Probes[len(out.Probes)-1]
		if thr.Stage != "starttls" && thr.Stage != "tls_handshake" || thr.Status != model.StatusThrottled || thr.Reason != model.ReasonThrottleExhausted || thr.Throttle != model.ThrottleBye421 {
			t.Fatalf("expected throttled/throttle_exhausted with 421_bye evidence, got %+v", out.Probes)
		}
		if !out.ProbesTruncated || out.TruncatedReason != "throttle_exhausted" || !slices.Contains(out.Warnings, "partial:throttle_exhausted") {
			t.Fatalf("expected partial throttle_exhausted, got truncated=%v reason=%q warnings=%v", out.ProbesTruncated, out.TruncatedReason, out.Warnings)
		}
	})

	t.Run("LegacyRSTWithPassingControlProbeIsNormalRejection", func(t *testing.T) {
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			ch, err := readAndParseWireClientHello(c)
			if err != nil {
				return
			}
			if !ch.HasSupportedVers && ch.LegacyVersion == VersionTLS10 {
				// Simulate harsh RST on TLS 1.0 via SO_LINGER(0) or abrupt close after reading ClientHello.
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				return
			}
			// Control / TLS 1.2+ probe succeeds via TLS 1.2 ServerHello.
			if !ch.HasSupportedVers && ch.LegacyVersion == VersionTLS12 && slices.Contains(ch.CipherSuites, 0xc02f) {
				sh := buildWireServerHelloMsg(VersionTLS12, 0xc02f, 0, false)
				cm := buildWireCertMsg(nil)
				shd := buildWireHandshakeMsg(tlsHSServerHelloDone, nil)
				_, _ = c.Write(buildWireTLSRecord(tlsRecordHandshake, append(append(sh, cm...), shd...)))
				return
			}
			_, _ = c.Write(buildWireAlert(2, 40))
		})

		prober := NewProber(pool, "")
		prober.env = newFakeClock().env()
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, &out)

		if out.ProbesTruncated {
			t.Fatalf("legacy RST with passing control probe should not mark truncated: %+v", out)
		}
		if !out.TLS.CipherScanComplete {
			t.Fatalf("expected CipherScanComplete=true")
		}
	})

	t.Run("ProbeBudgetTruncationPreservesStage1", func(t *testing.T) {
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					sc := tls.Server(conn, tlsCfg)
					_ = sc.Handshake()
				}(c)
			}
		}()

		var count atomic.Int32
		dial := func(ctx context.Context) (net.Conn, error) {
			if count.Add(1) > 2 {
				return nil, model.ErrProbeBudgetExceeded
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		}

		prober := NewProber(pool, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolTLS,
			SNI:      "smtp.example.test",
		}, &out)

		if out.Error != nil {
			t.Fatalf("expected nil Error when Stage 1 succeeded before budget truncation, got %+v", out.Error)
		}
		if !out.ProbesTruncated || out.TruncatedStage != "tls_groups" || out.TruncatedReason != "probe_budget" {
			t.Fatalf("unexpected truncation fields: truncated=%v stage=%q reason=%q", out.ProbesTruncated, out.TruncatedStage, out.TruncatedReason)
		}
		if !slices.Contains(out.Warnings, "partial:probe_budget") || slices.Contains(out.Warnings, "rate_limited_or_truncated") {
			t.Errorf("expected partial:probe_budget warning (rate_limited_or_truncated is replaced), got %v", out.Warnings)
		}
		if len(out.TLS.CertChain) != 2 {
			t.Errorf("expected Stage 1 certs preserved, got %d", len(out.TLS.CertChain))
		}
	})

	t.Run("OversizedRecordHandledGracefully", func(t *testing.T) {
		_, dial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			_, _ = readAndParseWireClientHello(c)
			var hdr [5]byte
			hdr[0] = tlsRecordHandshake
			hdr[1] = 0x03
			hdr[2] = 0x03
			binary.BigEndian.PutUint16(hdr[3:5], maxTLSRecordBytes+50)
			_, _ = c.Write(hdr[:])
		})
		prober := NewProber(pool, "")
		var out model.EndpointResult
		prober.Probe(context.Background(), dial, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, &out)

		if !slices.Contains(out.Warnings, "tls_protocol_error") {
			t.Errorf("expected tls_protocol_error warning on oversized record, got %v", out.Warnings)
		}
	})

	t.Run("PreObservationStage1Errors", func(t *testing.T) {
		prober := NewProber(pool, "")
		// Nil EndpointResult guard.
		prober.Probe(context.Background(), func(context.Context) (net.Conn, error) {
			t.Fatal("should not dial when out is nil")
			return nil, nil
		}, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, nil)

		cases := []struct {
			name     string
			err      error
			wantCode string
		}{
			{"CircuitOpen", model.ErrCircuitOpen, "circuit_open"},
			{"ProbeBudget", model.ErrProbeBudgetExceeded, ""},
			{"Timeout", context.DeadlineExceeded, "timeout"},
			{"DialOpError", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, "dial_error"},
			{"GenericError", errors.New("unexpected"), "protocol_error"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var out model.EndpointResult
				prober.Probe(context.Background(), func(context.Context) (net.Conn, error) {
					return nil, tc.err
				}, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, &out)
				if tc.wantCode == "" {
					// rate_limited is no longer emitted for the probe budget: a probe_budget cut
					// record carries it and the legacy error stays empty.
					if out.Error != nil || len(out.Probes) == 0 || out.Probes[0].Reason != model.ReasonProbeBudget {
						t.Fatalf("got error %+v probes %+v, want no error and a probe_budget record", out.Error, out.Probes)
					}
					return
				}
				if out.Error == nil || out.Error.Code != tc.wantCode || out.Error.Stage != "tls_handshake" {
					t.Fatalf("got error %+v, want code=%q stage=tls_handshake", out.Error, tc.wantCode)
				}
			})
		}

		// Stage 1 handshake timeout on both modern and retry.
		_, slowDial := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			buf := make([]byte, 2048)
			_, _ = c.Read(buf)
			time.Sleep(150 * time.Millisecond)
		})
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		var outTimeout model.EndpointResult
		prober.Probe(ctx, slowDial, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, &outTimeout)
		if outTimeout.Error == nil || outTimeout.Error.Code != "timeout" {
			t.Fatalf("expected Stage 1 timeout error, got %+v", outTimeout.Error)
		}
	})

	t.Run("MidScanResetRateLimitedAndStage3Truncation", func(t *testing.T) {
		cert2, pool2, _ := generateTestCertChain(t, "throttle.example.test")
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert2},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		}

		// Sub-case A: Stage 1 succeeds, then all Stage 2 wire probes get TCP RST (including control probe).
		var probeNum atomic.Int32
		_, dialRST := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			if probeNum.Add(1) == 1 {
				sc := tls.Server(c, tlsCfg)
				_ = sc.Handshake()
				return
			}
			_, _ = readAndParseWireClientHello(c)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		})

		prober := NewProber(pool2, "")
		prober.env = newFakeClock().env()
		var outRST model.EndpointResult
		prober.Probe(context.Background(), dialRST, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolTLS,
			SNI:      "throttle.example.test",
		}, &outRST)
		// A peer that resets every wire probe, the control probe included, is closed_by_peer
		// after an ok stage 1: partial(peer_closed_mid_scan); rate_limited is no longer emitted.
		if !outRST.ProbesTruncated || outRST.TruncatedStage != "tls_groups" || outRST.TruncatedReason != "peer_closed_mid_scan" {
			t.Fatalf("expected tls_groups/peer_closed_mid_scan truncation, got truncated=%v stage=%q reason=%q",
				outRST.ProbesTruncated, outRST.TruncatedStage, outRST.TruncatedReason)
		}
		if !slices.Contains(outRST.Warnings, "partial:peer_closed_mid_scan") {
			t.Errorf("expected partial:peer_closed_mid_scan warning, got %v", outRST.Warnings)
		}

		// Sub-case B: Stage 3 hits ErrCircuitOpen -> TruncatedStage="tls_ciphers", TruncatedReason="circuit_open".
		var dialCount atomic.Int32
		_, dialStage3 := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			ch, err := readAndParseWireClientHello(c)
			if err != nil {
				return
			}
			if ch.HasSupportedVers {
				_, _ = c.Write(buildWireAlert(2, 70)) // TLS 1.2-only host -> skips Stage 2 after 1 probe
				return
			}
			_, _ = c.Write(buildWireAlert(2, 40))
		})
		wrappedDial := func(ctx context.Context) (net.Conn, error) {
			if dialCount.Add(1) > 3 {
				return nil, model.ErrCircuitOpen
			}
			return dialStage3(ctx)
		}
		var outS3 model.EndpointResult
		prober.Probe(context.Background(), wrappedDial, model.Target{Host: "127.0.0.1", Protocol: model.ProtocolTLS}, &outS3)
		// No probe of this host was ok (only alerts), so the cut is not a partial result:
		// class n/a with the circuit_open cut as diagnostic (partial needs ok>=1, see
		// TestProbe_CircuitOpenAfterOKIsPartial for the partial case).
		cutRecs := recordsWhere(&outS3, func(p model.ProbeRecord) bool { return p.Reason == model.ReasonCircuitOpen })
		if len(cutRecs) != 1 || cutRecs[0].Stage != "tls_ciphers" {
			t.Fatalf("expected one tls_ciphers/circuit_open cut record, got %+v", outS3.Probes)
		}
		if c := model.Classify("tcp", outS3.Probes); c.Class != model.ClassNA {
			t.Fatalf("expected class n/a, got %+v", c)
		}

		// Sub-case C: Mid-scan STARTTLS ErrTransientThrottle in Stage 2.
		var smtpProbe atomic.Int32
		_, dialSMTPThrottle := startLoopbackListener(t, func(c net.Conn) {
			defer c.Close()
			if smtpProbe.Add(1) == 1 {
				_, _ = io.WriteString(c, "220 smtp.example.test ESMTP\r\n")
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, "250-smtp.example.test\r\n250 STARTTLS\r\n")
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, "220 Go ahead\r\n")
				sc := tls.Server(c, tlsCfg)
				_ = sc.Handshake()
				return
			}
			_, _ = io.WriteString(c, "421 Busy\r\n")
		})
		var outSMTP model.EndpointResult
		prober.Probe(context.Background(), dialSMTPThrottle, model.Target{
			Host:     "127.0.0.1",
			Protocol: model.ProtocolSMTP,
			SNI:      "throttle.example.test",
		}, &outSMTP)
		if !outSMTP.ProbesTruncated || outSMTP.TruncatedReason != "throttle_exhausted" {
			t.Fatalf("expected mid-scan SMTP 421 throttle_exhausted truncation, got truncated=%v reason=%q", outSMTP.ProbesTruncated, outSMTP.TruncatedReason)
		}
	})
}

func TestCatalogAndWireEdgeCases(t *testing.T) {
	if VersionName(0x0300) != "SSL 3.0" || VersionName(0x9999) != "0x9999" {
		t.Errorf("unexpected VersionName outputs: %q %q", VersionName(0x0300), VersionName(0x9999))
	}
	if CipherSuiteName(0x9999) != "0x9999" {
		t.Errorf("unexpected unknown CipherSuiteName: %q", CipherSuiteName(0x9999))
	}
	if info := ToCipherSuiteInfo(0x9999, "TLS 1.2"); info.ID != 0x9999 || info.Name != "0x9999" {
		t.Errorf("unexpected unknown ToCipherSuiteInfo: %+v", info)
	}
	if CipherBatchesForVersion(0x0300) != nil {
		t.Errorf("expected nil batches for SSL 3.0")
	}
	if NamedGroupName(0x9999) != "0x9999" {
		t.Errorf("unexpected unknown NamedGroupName: %q", NamedGroupName(0x9999))
	}
	if g := ToNamedGroupInfo(0x9999, "TLS 1.3", "hrr"); g.ID != 0x9999 || g.Name != "0x9999" {
		t.Errorf("unexpected unknown ToNamedGroupInfo: %+v", g)
	}

	if _, err := BuildClientHello(HelloOptions{Version: 0x0300, CipherSuites: []uint16{0x002f}}); err == nil {
		t.Error("expected error for unsupported TLS version 0x0300")
	}
	if _, err := BuildClientHello(HelloOptions{Version: VersionTLS12}); err == nil {
		t.Error("expected error for empty CipherSuites")
	}

	// ChangeCipherSpec record followed by ServerHello should be tolerated, and malformed records rejected.
	ccs := buildWireTLSRecord(tlsRecordChangeCipherSpec, []byte{0x01})
	sh := buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, 0x1301, 0x001d, false))
	resp, err := ReadServerResponse(bytes.NewReader(append(ccs, sh...)), VersionTLS13, false)
	if err != nil || resp.HandshakeVersion != VersionTLS13 || resp.SelectedGroup != 0x001d {
		t.Fatalf("expected CCS skipped and ServerHello parsed, got resp=%+v err=%v", resp, err)
	}

	// Short alert, unexpected record type, Certificate before ServerHello, truncated ServerHello.
	badInputs := [][]byte{
		buildWireTLSRecord(tlsRecordAlert, []byte{2}),
		buildWireTLSRecord(23, []byte{1, 2, 3}),
		buildWireTLSRecord(tlsRecordHandshake, buildWireCertMsg(nil)),
		buildWireTLSRecord(tlsRecordHandshake, buildWireHandshakeMsg(tlsHSServerHello, []byte{0x03, 0x03})),
	}
	for i, raw := range badInputs {
		if _, err := ReadServerResponse(bytes.NewReader(raw), VersionTLS12, true); err == nil {
			t.Errorf("case %d: expected error for malformed wire input", i)
		}
	}
}
