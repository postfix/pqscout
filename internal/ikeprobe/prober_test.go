package ikeprobe

import (
	"context"
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

type mockIKEConfig struct {
	natT            bool
	requireCookie   bool
	preferredKE     uint16
	allowedEncrs    []encrSpec
	allowedPRFs     []uint16
	allowedIntegs   []uint16
	allowedKEs      []uint16
	allowedADDKE1   []uint16
	advertiseIntEx  bool
	advertisePPK    bool
	vendorID        []byte
	supportIKEv2    bool
	supportIKEv1    bool
}

type parsedInitProposal struct {
	num    byte
	encrs  []encrSpec
	prfs   []uint16
	integs []uint16
	kes    []uint16
	addke1 []uint16
}

func startMockIKEGateway(t *testing.T, cfg mockIKEConfig) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}

	cookieVal := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxIKEPacketBytes)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := buf[:n]
			if cfg.natT {
				if len(pkt) < 4+ikeHeaderLen || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
					continue
				}
				pkt = pkt[4:]
			}
			if len(pkt) < ikeHeaderLen {
				continue
			}

			var spiI [8]byte
			copy(spiI[:], pkt[0:8])
			ver := pkt[17]

			if ver == ikeVersion1 {
				if !cfg.supportIKEv1 {
					if cfg.supportIKEv2 {
						// Respond with IKEv2 INVALID_MAJOR_VERSION (must NOT mark IKEv1Supported).
						resp := assembleIKEPacket(spiI, [8]byte{9, 9, 9, 9, 9, 9, 9, 9}, ikeVersion2, exchangeIKESAInit, flagResponse, 0, []wirePayload{
							{pType: payloadNotify, body: buildNotifyBody(notifyInvalidMajorVersion, nil)},
						})
						_, _ = pc.WriteTo(wrapNATTPacket(resp, cfg.natT), addr)
					}
					continue
				}
				// Reply with a valid IKEv1 Main Mode packet.
				resp := assembleIKEPacket(spiI, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, ikeVersion1, exchangeIKEv1MainMode, 0, 0, nil)
				_, _ = pc.WriteTo(wrapNATTPacket(resp, cfg.natT), addr)
				continue
			}

			if ver != ikeVersion2 || !cfg.supportIKEv2 {
				continue
			}

			props, keGroup, hasCookie := parseClientSAInit(pkt)
			if cfg.requireCookie && !hasCookie {
				resp := assembleIKEPacket(spiI, [8]byte{}, ikeVersion2, exchangeIKESAInit, flagResponse, 0, []wirePayload{
					{pType: payloadNotify, body: buildNotifyBody(notifyCookie, cookieVal)},
				})
				_, _ = pc.WriteTo(wrapNATTPacket(resp, cfg.natT), addr)
				continue
			}

			chosen, ok := matchMockProposal(props, cfg)
			if !ok {
				resp := assembleIKEPacket(spiI, [8]byte{}, ikeVersion2, exchangeIKESAInit, flagResponse, 0, []wirePayload{
					{pType: payloadNotify, body: buildNotifyBody(notifyNoProposalChosen, nil)},
				})
				_, _ = pc.WriteTo(wrapNATTPacket(resp, cfg.natT), addr)
				continue
			}

			if chosen.kes[0] != keGroup {
				var gBuf [2]byte
				binary.BigEndian.PutUint16(gBuf[:], chosen.kes[0])
				resp := assembleIKEPacket(spiI, [8]byte{}, ikeVersion2, exchangeIKESAInit, flagResponse, 0, []wirePayload{
					{pType: payloadNotify, body: buildNotifyBody(notifyInvalidKEPayload, gBuf[:])},
				})
				_, _ = pc.WriteTo(wrapNATTPacket(resp, cfg.natT), addr)
				continue
			}

			var payloads []wirePayload
			payloads = append(payloads, wirePayload{
				pType: payloadSA,
				body:  buildSABody([]proposalSpec{chosen}),
			})
			keBody := make([]byte, 4+32)
			binary.BigEndian.PutUint16(keBody[0:2], chosen.kes[0])
			payloads = append(payloads, wirePayload{pType: payloadKE, body: keBody})
			payloads = append(payloads, wirePayload{pType: payloadNonce, body: make([]byte, 32)})
			if cfg.advertiseIntEx {
				payloads = append(payloads, wirePayload{pType: payloadNotify, body: buildNotifyBody(notifyIntermediateExchangeSupport, nil)})
			}
			if cfg.advertisePPK {
				payloads = append(payloads, wirePayload{pType: payloadNotify, body: buildNotifyBody(notifyUsePPK, nil)})
			}
			if len(cfg.vendorID) > 0 {
				payloads = append(payloads, wirePayload{pType: payloadVendorID, body: cfg.vendorID})
			}

			resp := assembleIKEPacket(spiI, [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4}, ikeVersion2, exchangeIKESAInit, flagResponse, 0, payloads)
			_, _ = pc.WriteTo(wrapNATTPacket(resp, cfg.natT), addr)
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

func parseClientSAInit(pkt []byte) ([]parsedInitProposal, uint16, bool) {
	var props []parsedInitProposal
	var keGroup uint16
	hasCookie := false

	next := pkt[16]
	off := ikeHeaderLen
	for next != payloadNone && off+4 <= len(pkt) {
		cur := next
		next = pkt[off]
		pLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if pLen < 4 || off+pLen > len(pkt) {
			break
		}
		body := pkt[off+4 : off+pLen]
		off += pLen

		switch cur {
		case payloadSA:
			poff := 0
			for poff+8 <= len(body) {
				prLen := int(binary.BigEndian.Uint16(body[poff+2 : poff+4]))
				if prLen < 8 || poff+prLen > len(body) {
					break
				}
				p := parsedInitProposal{num: body[poff+4]}
				nTr := int(body[poff+7])
				toff := poff + 8 + int(body[poff+6])
				for i := 0; i < nTr && toff+8 <= poff+prLen; i++ {
					tLen := int(binary.BigEndian.Uint16(body[toff+2 : toff+4]))
					if tLen < 8 || toff+tLen > poff+prLen {
						break
					}
					tType := body[toff+4]
					tID := binary.BigEndian.Uint16(body[toff+6 : toff+8])
					kb := parseTransformKeyBits(body[toff+8 : toff+tLen])
					switch tType {
					case transformTypeEncr:
						info := LookupEncryption(tID, kb)
						p.encrs = append(p.encrs, encrSpec{id: tID, keyBits: kb, aead: info.AEAD})
					case transformTypePRF:
						p.prfs = append(p.prfs, tID)
					case transformTypeInteg:
						p.integs = append(p.integs, tID)
					case transformTypeKE:
						p.kes = append(p.kes, tID)
					case transformTypeADDKE1:
						p.addke1 = append(p.addke1, tID)
					}
					toff += tLen
				}
				props = append(props, p)
				if body[poff] == 0 {
					break
				}
				poff += prLen
			}
		case payloadKE:
			if len(body) >= 2 {
				keGroup = binary.BigEndian.Uint16(body[0:2])
			}
		case payloadNotify:
			if len(body) >= 4 && binary.BigEndian.Uint16(body[2:4]) == notifyCookie {
				hasCookie = true
			}
		}
	}
	return props, keGroup, hasCookie
}

func matchMockProposal(props []parsedInitProposal, cfg mockIKEConfig) (proposalSpec, bool) {
	for _, p := range props {
		var enc *encrSpec
		for _, want := range cfg.allowedEncrs {
			for _, offered := range p.encrs {
				if offered.id == want.id && offered.keyBits == want.keyBits {
					c := offered
					enc = &c
					break
				}
			}
			if enc != nil {
				break
			}
		}
		if enc == nil {
			continue
		}

		var prf uint16
		for _, want := range cfg.allowedPRFs {
			if slices.Contains(p.prfs, want) {
				prf = want
				break
			}
		}
		if prf == 0 {
			continue
		}

		var integ uint16
		if !enc.aead {
			for _, want := range cfg.allowedIntegs {
				if slices.Contains(p.integs, want) {
					integ = want
					break
				}
			}
			if integ == 0 {
				continue
			}
		}

		var ke uint16
		if cfg.preferredKE != 0 && slices.Contains(p.kes, cfg.preferredKE) && slices.Contains(cfg.allowedKEs, cfg.preferredKE) {
			ke = cfg.preferredKE
		} else {
			for _, want := range cfg.allowedKEs {
				if slices.Contains(p.kes, want) {
					ke = want
					break
				}
			}
		}
		if ke == 0 {
			continue
		}

		var addke []uint16
		if len(p.addke1) > 0 {
			matched := uint16(0)
			for _, want := range cfg.allowedADDKE1 {
				if slices.Contains(p.addke1, want) {
					matched = want
					break
				}
			}
			if matched == 0 {
				continue
			}
			addke = []uint16{matched}
		}

		out := proposalSpec{
			encrs:  []encrSpec{*enc},
			prfs:   []uint16{prf},
			kes:    []uint16{ke},
			addke1: addke,
			isAEAD: enc.aead,
		}
		if !enc.aead {
			out.integs = []uint16{integ}
		}
		return out, true
	}
	return proposalSpec{}, false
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

func TestProbe_ModernPQCHybridWithCookieAndInvalidKE(t *testing.T) {
	addr := startMockIKEGateway(t, mockIKEConfig{
		supportIKEv2:   true,
		supportIKEv1:   false,
		requireCookie:  true,
		preferredKE:    keECP384,
		allowedEncrs:   []encrSpec{{id: encrAESGCM16, keyBits: 256, aead: true}},
		allowedPRFs:    []uint16{prfHMACSHA384},
		allowedKEs:     []uint16{keECP384, keECP256},
		allowedADDKE1:  []uint16{keMLKEM1024, keMLKEM768},
		advertiseIntEx: true,
		advertisePPK:   true,
		vendorID:       []byte{0x88, 0x2f, 0xe5, 0x6d, 0x6f, 0xd2, 0x0d, 0xbc, 0x11, 0x22},
	})

	var out model.EndpointResult
	fastProber(&sleepLog{}).Probe(context.Background(), makeUDPDial(addr, 500*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     500,
		Protocol: model.ProtocolIKE,
	}, &out)

	if out.Error != nil {
		t.Fatalf("unexpected error: %+v", out.Error)
	}
	if out.IKE == nil {
		t.Fatalf("expected IKE result")
	}
	if !out.IKE.IKEv2Supported || out.IKE.IKEv1Supported {
		t.Fatalf("versions mismatch: v2=%v v1=%v", out.IKE.IKEv2Supported, out.IKE.IKEv1Supported)
	}
	if !out.IKE.IntermediateExchange || !out.IKE.UsePPK {
		t.Fatalf("expected IntermediateExchange and UsePPK true, got %+v", out.IKE)
	}
	if !slices.Contains(out.IKE.VendorIDs, "strongSwan") {
		t.Fatalf("expected strongSwan VendorID, got %v", out.IKE.VendorIDs)
	}
	if out.IKE.NegotiatedProposal == nil || out.IKE.NegotiatedProposal.KeyExchange.Name != "ECP_384" {
		t.Fatalf("expected ECP_384 negotiated after INVALID_KE retry, got %+v", out.IKE.NegotiatedProposal)
	}
	if !out.IKE.PQCScanComplete || !out.IKE.ClassicalScanComplete {
		t.Fatalf("expected complete scans, got pqc=%v classical=%v", out.IKE.PQCScanComplete, out.IKE.ClassicalScanComplete)
	}
	var pqcNames []string
	for _, k := range out.IKE.SupportedPQCKeyExchanges {
		pqcNames = append(pqcNames, k.Name)
	}
	if !slices.Contains(pqcNames, "ML-KEM-1024") || !slices.Contains(pqcNames, "ML-KEM-768") {
		t.Fatalf("expected ML-KEM-1024 and ML-KEM-768, got %v", pqcNames)
	}
}

func TestProbe_NATT_PurePQC_WeakClassical_And_IKEv1(t *testing.T) {
	addr := startMockIKEGateway(t, mockIKEConfig{
		natT:         true,
		supportIKEv2: true,
		supportIKEv1: true,
		allowedEncrs: []encrSpec{
			{id: encrAESCBC, keyBits: 256},
			{id: encr3DES},
		},
		allowedPRFs:   []uint16{prfHMACSHA256, prfHMACSHA1},
		allowedIntegs: []uint16{integHMACSHA256, integHMACSHA196},
		allowedKEs:    []uint16{keECP256, keMODP1024, keMLKEM1024},
		vendorID:      []byte("MockVPN-1.0"),
	})

	var out model.EndpointResult
	fastProber(&sleepLog{}).Probe(context.Background(), makeUDPDial(addr, 500*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     4500,
		Protocol: model.ProtocolIKENATT,
	}, &out)

	if out.Error != nil || out.IKE == nil {
		t.Fatalf("unexpected result: err=%+v ike=%+v", out.Error, out.IKE)
	}
	if !out.IKE.NATTraversal || !out.IKE.IKEv2Supported || !out.IKE.IKEv1Supported {
		t.Fatalf("expected NAT-T + IKEv2 + IKEv1, got %+v", out.IKE)
	}
	if !hasTransformName(out.IKE.SupportedPQCKeyExchanges, "ML-KEM-1024") {
		t.Fatalf("expected pure ML-KEM-1024 detected, got %+v", out.IKE.SupportedPQCKeyExchanges)
	}
	if !hasTransformName(out.IKE.SupportedEncryptions, "3DES") {
		t.Fatalf("expected 3DES detected, got %+v", out.IKE.SupportedEncryptions)
	}
	if !hasTransformName(out.IKE.SupportedKeyExchanges, "MODP_1024") {
		t.Fatalf("expected MODP_1024 detected, got %+v", out.IKE.SupportedKeyExchanges)
	}
	if !hasTransformName(out.IKE.SupportedPRFs, "PRF_HMAC_SHA1") || !hasTransformName(out.IKE.SupportedIntegrities, "AUTH_HMAC_SHA1_96") {
		t.Fatalf("expected SHA1 PRF/Integrity detected, got prf=%+v integ=%+v", out.IKE.SupportedPRFs, out.IKE.SupportedIntegrities)
	}
	if !slices.Contains(out.IKE.VendorIDs, "MockVPN-1.0") {
		t.Fatalf("expected ASCII vendor ID, got %v", out.IKE.VendorIDs)
	}
}

func TestProbe_IKEv1OnlyGateway(t *testing.T) {
	addr := startMockIKEGateway(t, mockIKEConfig{
		supportIKEv2: false,
		supportIKEv1: true,
	})

	var out model.EndpointResult
	fastProber(&sleepLog{}).Probe(context.Background(), makeUDPDial(addr, 150*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     500,
		Protocol: model.ProtocolIKE,
	}, &out)

	if out.Error != nil || out.IKE == nil {
		t.Fatalf("expected IKEv1-only result without error, got err=%+v ike=%+v", out.Error, out.IKE)
	}
	if out.IKE.IKEv2Supported || !out.IKE.IKEv1Supported {
		t.Fatalf("expected IKEv1-only, got v2=%v v1=%v", out.IKE.IKEv2Supported, out.IKE.IKEv1Supported)
	}
}

func TestProbe_TimeoutAndBudgetTruncation(t *testing.T) {
	// Blackhole UDP listener that never replies -> timeout error on ike_init.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	var out model.EndpointResult
	fastProber(&sleepLog{}).Probe(context.Background(), makeUDPDial(pc.LocalAddr().String(), 80*time.Millisecond), model.Target{
		Host:     "127.0.0.1",
		Port:     500,
		Protocol: model.ProtocolIKE,
	}, &out)

	if out.Error == nil || out.Error.Code != "timeout" || out.Error.Stage != "ike_init" {
		t.Fatalf("expected timeout error at ike_init, got %+v", out.Error)
	}

	// Probe budget truncation during Stage 2 (only allow 1 probe -> Stage 1 succeeds, Stage 2 truncates).
	addr := startMockIKEGateway(t, mockIKEConfig{
		supportIKEv2: true,
		allowedEncrs: []encrSpec{{id: encrAESGCM16, keyBits: 256, aead: true}},
		allowedPRFs:  []uint16{prfHMACSHA256},
		allowedKEs:   []uint16{keECP256},
	})
	calls := 0
	limitedDial := func(ctx context.Context) (net.Conn, error) {
		calls++
		if calls > 1 {
			return nil, model.ErrProbeBudgetExceeded
		}
		return makeUDPDial(addr, 300*time.Millisecond)(ctx)
	}
	var truncOut model.EndpointResult
	fastProber(&sleepLog{}).Probe(context.Background(), limitedDial, model.Target{
		Host:     "127.0.0.1",
		Port:     500,
		Protocol: model.ProtocolIKE,
	}, &truncOut)
	if !truncOut.ProbesTruncated || truncOut.TruncatedStage != "ike_pqc" || truncOut.TruncatedReason != "probe_budget" {
		t.Fatalf("expected truncation at ike_pqc, got truncated=%v stage=%q reason=%q", truncOut.ProbesTruncated, truncOut.TruncatedStage, truncOut.TruncatedReason)
	}
}

func TestWireAndCatalogHelpers(t *testing.T) {
	if got := LookupEncryption(encrAESGCM16, 256); got.Name != "AES-256-GCM-16" || !got.AEAD {
		t.Fatalf("LookupEncryption AES-256-GCM-16 = %+v", got)
	}
	if got := LookupEncryption(encrChaCha20Poly1305, 0); got.Name != "CHACHA20-POLY1305" || !got.AEAD {
		t.Fatalf("LookupEncryption ChaCha20 = %+v", got)
	}
	if got := LookupKeyExchange(keMLKEM768); !got.IsPQC || got.NISTLevel != 3 || got.Name != "ML-KEM-768" {
		t.Fatalf("LookupKeyExchange ML-KEM-768 = %+v", got)
	}
	if got := LookupPRF(prfHMACSHA384); got.Name != "PRF_HMAC_SHA2_384" {
		t.Fatalf("LookupPRF = %+v", got)
	}
	if got := LookupIntegrity(integHMACSHA512); got.Name != "AUTH_HMAC_SHA2_512_256" {
		t.Fatalf("LookupIntegrity = %+v", got)
	}

	// Non-zero NAT-T marker rejected.
	if _, err := unwrapNATTPacket(make([]byte, 40), true); err != nil {
		t.Fatalf("valid zero NAT-T marker failed: %v", err)
	}
	badNATT := make([]byte, 40)
	badNATT[0] = 1
	if _, err := unwrapNATTPacket(badNATT, true); err == nil {
		t.Fatalf("expected error on non-zero NAT-T marker")
	}

	// SPI mismatch rejected.
	spi := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := assembleIKEPacket([8]byte{9, 9, 9, 9, 9, 9, 9, 9}, [8]byte{}, ikeVersion2, exchangeIKESAInit, flagResponse, 0, nil)
	if _, err := parseIKEv2Response(pkt, spi); err == nil {
		t.Fatalf("expected error on SPI mismatch")
	}
}
