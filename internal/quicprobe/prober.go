package quicprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"slices"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/certinspect"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
	"github.com/postfix/pqscout/internal/tlsprobe"
)

const (
	maxQUICDatagramsPerHandshake = 64
	maxQUICRetries               = 1 // QUIC Retry packets followed per handshake
	maxEscalationRetries         = 1 // throttle / silence retries per probe
)

// Retry knobs (package vars so tests can shrink them): the quiet gap before the one
// escalation retry, the base probe timeout used until SetProbeTimeout is called (the
// retry runs at 2x it; no retry is made when less than it remains of the target
// timeout), and the sleep and jitter used for the gap.
var (
	quietGap    = retry.QuietGap
	defaultBase = retry.DefaultBase
	gapSleep    = retry.RealSleep
	gapJitter   = func(max time.Duration) time.Duration { return time.Duration(mrand.Int64N(int64(max) + 1)) }
)

var stage1QUICCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
}

var stage2QUICPQCCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
}

// Prober probes QUIC v1 (RFC 9000 / RFC 9001) endpoints over UDP using Go's stdlib
// crypto/tls.QUICClient, enumerating TLS 1.3 PQC key exchange groups and X.509 certificates.
type Prober struct {
	rootPool *x509.CertPool
	base     time.Duration // escalation base (--timeout); 0 = defaultBase
}

// SetProbeTimeout sets the base the retry escalation starts from; it follows --timeout.
func (p *Prober) SetProbeTimeout(d time.Duration) { p.base = d }

// ProbeTimeout returns the escalation base in effect.
func (p *Prober) ProbeTimeout() time.Duration {
	if p.base > 0 {
		return p.base
	}
	return defaultBase
}

func NewProber(rootPool *x509.CertPool) *Prober {
	return &Prober{rootPool: rootPool}
}

type handshakeOutcome struct {
	state    tls.ConnectionState
	rawCerts [][]byte
}

func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	now := time.Now().UTC()

	// Stage 1: Full QUIC v1 / TLS 1.3 handshake preferring hybrid PQC groups. This is
	// the only probe a host gets when it fails: no classical-only retry.
	budget := retryBudget(ctx) // waiting budget shared by every attempt of this target
	outcome, rec, err := p.attempt(ctx, dial, target.SNI, stage1QUICCurves, &budget)
	if err != nil {
		out.Probes = append(out.Probes, rec)
		return
	}
	if outcome.state.CurveID != 0 {
		rec.Group = tlsprobe.ToNamedGroupInfo(uint16(outcome.state.CurveID), "TLS 1.3", "handshake").Name
		rec.PQ = isHybridPQCCurve(outcome.state.CurveID)
	}
	out.Probes = append(out.Probes, rec)

	res := &model.TLSResult{
		QUICVersion:        "QUIC v1",
		ALPN:               outcome.state.NegotiatedProtocol,
		NegotiatedVersion:  "TLS 1.3",
		AcceptedVersions:   []string{"TLS 1.3"},
		CipherScanComplete: true, // QUIC v1 mandates TLS 1.3 only
	}

	if outcome.state.CipherSuite != 0 {
		ci := tlsprobe.ToCipherSuiteInfo(outcome.state.CipherSuite, "TLS 1.3")
		res.NegotiatedCipher = ci.Name
		res.AcceptedCiphers = append(res.AcceptedCiphers, ci)
	}

	if outcome.state.CurveID != 0 {
		gi := tlsprobe.ToNamedGroupInfo(uint16(outcome.state.CurveID), "TLS 1.3", "handshake")
		res.NegotiatedGroup = gi.Name
		res.SupportedGroups = append(res.SupportedGroups, gi)
		pref := isHybridPQCCurve(outcome.state.CurveID)
		res.PQCKEXPreferred = &pref
	}

	if len(outcome.rawCerts) > 0 {
		for idx, der := range outcome.rawCerts {
			ci, inspectErr := certinspect.InspectDER(der, idx, now)
			if inspectErr != nil {
				out.AppendWarning("cert_parse_error")
				continue
			}
			res.CertChain = append(res.CertChain, ci)
		}
		trust := certinspect.VerifyChain(outcome.rawCerts, target.SNI, p.rootPool, now)
		res.ChainTrust = &trust
	}

	// Stage 2: Probe remaining PQC hybrid groups individually over QUIC v1.
	truncated := false
	for i, curve := range stage2QUICPQCCurves {
		if outcome.state.CurveID == curve {
			continue
		}
		group := tlsprobe.ToNamedGroupInfo(uint16(curve), "TLS 1.3", "handshake").Name
		sub, subRec, subErr := p.attempt(ctx, dial, target.SNI, []tls.CurveID{curve}, &budget)
		subRec.Group, subRec.PQ = group, true
		if subErr != nil && isTruncationErr(ctx, subErr) {
			out.Probes = append(out.Probes, subRec)
			markTruncated(out, "quic_groups", subRec.Reason)
			// Groups left unprobed by the cut carry no findings.
			for _, rest := range stage2QUICPQCCurves[i+1:] {
				if rest == outcome.state.CurveID {
					continue
				}
				out.Probes = append(out.Probes, model.ProbeRecord{
					Stage: model.StageQUICHandshake, Status: model.StatusNotProbed, PQ: true,
					Group: tlsprobe.ToNamedGroupInfo(uint16(rest), "TLS 1.3", "handshake").Name,
				})
			}
			truncated = true
			break
		}
		out.Probes = append(out.Probes, subRec)
		if subErr != nil {
			continue
		}
		if sub.state.CurveID == curve {
			gi := tlsprobe.ToNamedGroupInfo(uint16(curve), "TLS 1.3", "handshake")
			appendUniqueGroup(&res.SupportedGroups, gi)
		}
		if sub.state.CipherSuite != 0 {
			ci := tlsprobe.ToCipherSuiteInfo(sub.state.CipherSuite, "TLS 1.3")
			appendUniqueCipher(&res.AcceptedCiphers, ci)
		}
	}
	if !truncated {
		res.PQCGroupScanComplete = true
	}

	out.TLS = res
}

// attempt runs one handshake and, for throttle evidence (CONNECTION_CLOSE
// CONNECTION_REFUSED / INTERNAL_ERROR) or silence, one escalation retry on a fresh
// socket after the quiet gap at the escalated timeout. It returns the probe record
// for the final outcome; err is nil exactly when the record is ok.
func (p *Prober) attempt(ctx context.Context, dial model.DialFunc, serverName string, curves []tls.CurveID, budget *time.Duration) (handshakeOutcome, model.ProbeRecord, error) {
	var timeout time.Duration // zero: keep the dialled connection's own deadline
	for retries := 0; ; retries++ {
		outcome, err := p.runHandshake(ctx, dial, serverName, curves, timeout)
		note := ""
		if retries > 0 {
			note = fmt.Sprintf("retries=%d", retries)
		}
		if err == nil {
			return outcome, model.ProbeRecord{Stage: model.StageQUICHandshake, Status: model.StatusOK, Evidence: note, Retries: retries}, nil
		}
		rec := classifyQUICError(ctx, err)
		rec.Retries = retries
		if note != "" {
			rec.Evidence += "; " + note
		}
		throttle := isThrottleClose(err)
		silence := rec.Status == model.StatusTimeout && rec.Reason == model.ReasonIOTimeout
		if retries >= maxEscalationRetries || !(throttle || silence) {
			return outcome, rec, err
		}
		gap := quietGap // reset-style evidence: fixed gap; silence: full jitter in [0, gap]
		if silence {
			gap = gapJitter(quietGap)
		}
		base := p.ProbeTimeout()
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < base {
			rec.Evidence += "; retry skipped: remaining target timeout below base timeout"
			return outcome, rec, err
		}
		if *budget <= 0 {
			rec.Evidence += "; retry skipped: waiting budget exhausted"
			return outcome, rec, err
		}
		gap = min(gap, *budget) // the quiet gap is charged against the shared budget
		if gapSleep(ctx, gap) != nil {
			return outcome, classifyQUICError(ctx, ctx.Err()), ctx.Err()
		}
		*budget -= gap
		timeout = 2 * base
	}
}

// retryBudget is the waiting budget for one target: half the remaining target
// timeout, retry.DefaultBudget without a deadline (the budget of the other probers).
func retryBudget(ctx context.Context) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		return time.Until(dl) / 2
	}
	return retry.DefaultBudget
}

func isThrottleClose(err error) bool {
	var ce *quicCloseError
	return errors.As(err, &ce) && ce.throttle()
}

type quicConnSession struct {
	conn      net.Conn
	qconn     *tls.QUICConn
	dcid      []byte
	scid      []byte
	token     []byte
	initWrite *packetProtector
	initRead  *packetProtector
	hsWrite   *packetProtector
	hsRead    *packetProtector

	initPN        uint64
	hsPN          uint64
	initCryptoOff uint64
	hsCryptoOff   uint64

	initReasm *cryptoReassembler
	hsReasm   *cryptoReassembler

	initRecv    map[uint64]bool
	initLargest uint64
	initNeedAck bool
	hsRecv      map[uint64]bool
	hsLargest   uint64
	hsNeedAck   bool

	bufferedHS []parsedLongPacket
	done       bool
	replied    bool // any datagram arrived from the peer
}

// runHandshake performs one handshake on a fresh dialled (connected) UDP socket.
// timeout > 0 overrides the dialled connection's deadline, capped by ctx's deadline.
func (p *Prober) runHandshake(ctx context.Context, dial model.DialFunc, serverName string, curves []tls.CurveID, timeout time.Duration) (handshakeOutcome, error) {
	conn, err := dial(ctx)
	if err != nil {
		return handshakeOutcome{}, err
	}
	defer conn.Close()
	if timeout > 0 {
		dl := time.Now().Add(timeout)
		if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
			dl = cd
		}
		_ = conn.SetDeadline(dl)
	}
	replied := false // survives Retry packets: a Retry is a QUIC reply

	dcid := randomBytes(8)
	scid := randomBytes(8)
	var token []byte
	retries := 0

	for {
		var rawCerts [][]byte
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			ServerName:         serverName,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
			CurvePreferences:   curves,
			VerifyPeerCertificate: func(certs [][]byte, _ [][]*x509.Certificate) error {
				rawCerts = make([][]byte, len(certs))
				for i, c := range certs {
					rawCerts[i] = append([]byte(nil), c...)
				}
				return nil
			},
		}

		initW, initR, err := deriveInitialProtectors(dcid)
		if err != nil {
			return handshakeOutcome{}, err
		}

		qconn := tls.QUICClient(&tls.QUICConfig{TLSConfig: tlsCfg})
		qconn.SetTransportParameters(buildClientTransportParams(scid))

		sess := &quicConnSession{
			conn:      conn,
			qconn:     qconn,
			dcid:      dcid,
			scid:      scid,
			token:     token,
			initWrite: initW,
			initRead:  initR,
			initReasm: newCryptoReassembler(),
			hsReasm:   newCryptoReassembler(),
			initRecv:  make(map[uint64]bool),
			hsRecv:    make(map[uint64]bool),
			replied:   replied,
		}

		if err := qconn.Start(ctx); err != nil {
			_ = qconn.Close()
			return handshakeOutcome{}, err
		}

		// Send Initial ClientHello flight.
		if err := sess.drainEvents(); err != nil {
			_ = qconn.Close()
			return handshakeOutcome{}, err
		}

		retryDCID, retryToken, retryRequested, hsErr := sess.driveUntilDone()
		replied = sess.replied
		if retryRequested {
			_ = qconn.Close()
			if retries >= maxQUICRetries {
				return handshakeOutcome{}, fmt.Errorf("%w: exceeded max QUIC retries", errQUICNoHandshake)
			}
			retries++
			dcid = retryDCID
			token = retryToken
			continue
		}
		if hsErr != nil {
			_ = qconn.Close()
			return handshakeOutcome{}, hsErr
		}

		// Politely close QUIC connection on server before tearing down UDP socket.
		sess.sendClose()
		cs := qconn.ConnectionState()
		_ = qconn.Close()
		return handshakeOutcome{state: cs, rawCerts: rawCerts}, nil
	}
}

func (s *quicConnSession) driveUntilDone() (retryDCID, retryToken []byte, retryRequested bool, err error) {
	buf := make([]byte, maxQUICDatagramBytes)
	peerCIDUpdated := false

	for i := 0; i < maxQUICDatagramsPerHandshake && !s.done; i++ {
		n, readErr := s.conn.Read(buf)
		if readErr != nil {
			var ne net.Error
			if s.replied && errors.As(readErr, &ne) && ne.Timeout() {
				return nil, nil, false, fmt.Errorf("%w: peer went silent", errQUICNoHandshake)
			}
			return nil, nil, false, readErr
		}
		s.replied = true

		pkts, parseErr := splitCoalescedPackets(buf[:n])
		if parseErr != nil && len(pkts) == 0 {
			return nil, nil, false, parseErr
		}
		// A short-header datagram before any server Initial cannot be decrypted by us:
		// RFC 9000 sec 10.3 stateless reset look-alike.
		if len(pkts) == 0 && n > 0 && buf[0]&0x80 == 0 && !peerCIDUpdated {
			return nil, nil, false, errQUICStatelessReset
		}

		for _, pkt := range pkts {
			if pkt.isVersionNeg {
				if !slices.Contains(pkt.versions, quicVersion1) {
					return nil, nil, false, errQUICVersionNeg
				}
				continue
			}

			if pkt.pktType == longTypeRetry {
				// RFC 9000 §17.2.5: ignore Retry packets after already processing a Retry or receiving Initial.
				if len(s.token) > 0 || peerCIDUpdated {
					continue
				}
				return pkt.scid, pkt.token, true, nil
			}

			if pkt.version != quicVersion1 {
				continue
			}

			switch pkt.pktType {
			case longTypeInitial:
				pn, pt, err := s.initRead.unprotectLongHeader(pkt.rawPacket, pkt.pnOffset)
				if err != nil {
					continue
				}
				// RFC 9000 §7.2: switch client DCID to server's chosen SCID on first valid Initial.
				if !peerCIDUpdated {
					s.dcid = append([]byte(nil), pkt.scid...)
					peerCIDUpdated = true
				}
				frames, err := parseQUICFrames(pt)
				if err != nil {
					return nil, nil, false, err
				}
				if frames.closed {
					return nil, nil, false, closeErr(frames)
				}
				if frames.ackEliciting {
					if len(s.initRecv) == 0 || pn > s.initLargest {
						s.initLargest = pn
					}
					s.initRecv[pn] = true
					s.initNeedAck = true
				}
				for _, ch := range frames.crypto {
					if ready := s.initReasm.add(ch.offset, ch.data); len(ready) > 0 {
						if err := s.qconn.HandleData(tls.QUICEncryptionLevelInitial, ready); err != nil {
							return nil, nil, false, err
						}
					}
				}
				// Drain immediately so Handshake read/write secrets are derived before coalesced Handshake packets.
				if err := s.drainEvents(); err != nil {
					return nil, nil, false, err
				}

			case longTypeHandshake:
				if s.hsRead == nil {
					s.bufferedHS = append(s.bufferedHS, pkt)
					continue
				}
				if err := s.processHandshakePacket(pkt); err != nil {
					return nil, nil, false, err
				}
				if err := s.drainEvents(); err != nil {
					return nil, nil, false, err
				}
			}
		}

		if !s.done {
			if err := s.flushPendingAcks(); err != nil {
				return nil, nil, false, err
			}
		}
	}

	if !s.done {
		return nil, nil, false, fmt.Errorf("%w: handshake did not complete within datagram limit", errQUICNoHandshake)
	}
	return nil, nil, false, nil
}

func closeErr(f parsedFrames) error {
	return &quicCloseError{code: f.closeCode, app: f.closeApp, reason: f.closeReason}
}

func (s *quicConnSession) processHandshakePacket(pkt parsedLongPacket) error {
	pn, pt, err := s.hsRead.unprotectLongHeader(pkt.rawPacket, pkt.pnOffset)
	if err != nil {
		return nil // ignore corrupted/duplicate UDP packet
	}
	frames, err := parseQUICFrames(pt)
	if err != nil {
		return err
	}
	if frames.closed {
		return closeErr(frames)
	}
	if frames.ackEliciting {
		if len(s.hsRecv) == 0 || pn > s.hsLargest {
			s.hsLargest = pn
		}
		s.hsRecv[pn] = true
		s.hsNeedAck = true
	}
	for _, ch := range frames.crypto {
		if ready := s.hsReasm.add(ch.offset, ch.data); len(ready) > 0 {
			if err := s.qconn.HandleData(tls.QUICEncryptionLevelHandshake, ready); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *quicConnSession) drainEvents() error {
	for {
		ev := s.qconn.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return nil
		case tls.QUICSetWriteSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				prot, err := newPacketProtector(ev.Suite, ev.Data)
				if err != nil {
					return err
				}
				s.hsWrite = prot
			}
		case tls.QUICSetReadSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				prot, err := newPacketProtector(ev.Suite, ev.Data)
				if err != nil {
					return err
				}
				s.hsRead = prot
				// Process any Handshake packets that arrived out-of-order before secrets were ready.
				if len(s.bufferedHS) > 0 {
					buffered := s.bufferedHS
					s.bufferedHS = nil
					for _, pkt := range buffered {
						if err := s.processHandshakePacket(pkt); err != nil {
							return err
						}
					}
				}
			}
		case tls.QUICWriteData:
			switch ev.Level {
			case tls.QUICEncryptionLevelInitial:
				if err := s.sendCryptoData(tls.QUICEncryptionLevelInitial, ev.Data); err != nil {
					return err
				}
			case tls.QUICEncryptionLevelHandshake:
				if err := s.sendCryptoData(tls.QUICEncryptionLevelHandshake, ev.Data); err != nil {
					return err
				}
			}
		case tls.QUICHandshakeDone:
			s.done = true
		case tls.QUICErrorEvent:
			return ev.Err
		}
	}
}

func (s *quicConnSession) sendCryptoData(level tls.QUICEncryptionLevel, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	for off := 0; off < len(data); off += maxCryptoChunkBytes {
		end := min(off+maxCryptoChunkBytes, len(data))
		chunk := data[off:end]

		var pkt []byte
		var err error
		if level == tls.QUICEncryptionLevelInitial {
			frames := encodeCryptoFrame(s.initCryptoOff, chunk)
			if s.initNeedAck {
				frames = append(encodeAckFrame(s.initLargest, contiguousAckRange(s.initRecv, s.initLargest)), frames...)
				s.initNeedAck = false
			}
			s.initCryptoOff += uint64(len(chunk))
			pkt, err = buildInitialPacket(s.initWrite, s.dcid, s.scid, s.token, s.initPN, frames, minInitialDatagramBytes)
			s.initPN++
		} else {
			if s.hsWrite == nil {
				return errors.New("handshake write secret not initialized")
			}
			frames := encodeCryptoFrame(s.hsCryptoOff, chunk)
			if s.hsNeedAck {
				frames = append(encodeAckFrame(s.hsLargest, contiguousAckRange(s.hsRecv, s.hsLargest)), frames...)
				s.hsNeedAck = false
			}
			s.hsCryptoOff += uint64(len(chunk))
			pkt, err = buildHandshakePacket(s.hsWrite, s.dcid, s.scid, s.hsPN, frames)
			s.hsPN++
		}
		if err != nil {
			return err
		}
		if _, err := s.conn.Write(pkt); err != nil {
			return err
		}
	}
	return nil
}

func (s *quicConnSession) flushPendingAcks() error {
	if s.initNeedAck {
		s.initNeedAck = false
		ack := encodeAckFrame(s.initLargest, contiguousAckRange(s.initRecv, s.initLargest))
		pkt, err := buildInitialPacket(s.initWrite, s.dcid, s.scid, s.token, s.initPN, ack, minInitialDatagramBytes)
		s.initPN++
		if err != nil {
			return err
		}
		if _, err := s.conn.Write(pkt); err != nil {
			return err
		}
	}
	if s.hsNeedAck && s.hsWrite != nil {
		s.hsNeedAck = false
		ack := encodeAckFrame(s.hsLargest, contiguousAckRange(s.hsRecv, s.hsLargest))
		pkt, err := buildHandshakePacket(s.hsWrite, s.dcid, s.scid, s.hsPN, ack)
		s.hsPN++
		if err != nil {
			return err
		}
		if _, err := s.conn.Write(pkt); err != nil {
			return err
		}
	}
	return nil
}

func contiguousAckRange(recv map[uint64]bool, largest uint64) uint64 {
	var r uint64
	for largest > r && recv[largest-r-1] {
		r++
	}
	return r
}

func (s *quicConnSession) sendClose() {
	if s.hsWrite != nil {
		if pkt, err := buildHandshakePacket(s.hsWrite, s.dcid, s.scid, s.hsPN, encodeConnectionCloseFrame(0)); err == nil {
			s.hsPN++
			_, _ = s.conn.Write(pkt)
		}
	}
}

func isHybridPQCCurve(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

func appendUniqueGroup(dst *[]model.NamedGroupInfo, g model.NamedGroupInfo) {
	for _, existing := range *dst {
		if existing.ID == g.ID && existing.TLSVersion == g.TLSVersion {
			return
		}
	}
	*dst = append(*dst, g)
}

func appendUniqueCipher(dst *[]model.CipherSuiteInfo, c model.CipherSuiteInfo) {
	for _, existing := range *dst {
		if existing.ID == c.ID && existing.TLSVersion == c.TLSVersion {
			return
		}
	}
	*dst = append(*dst, c)
}

func isTruncationErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, model.ErrProbeBudgetExceeded) || errors.Is(err, model.ErrCircuitOpen) {
		return true
	}
	return ctx.Err() != nil
}

// markTruncated records a cut at stage with the reason from the probe record.
func markTruncated(out *model.EndpointResult, stage string, reason model.Reason) {
	out.ProbesTruncated = true
	out.TruncatedStage = stage
	out.TruncatedReason = string(reason)
	out.AppendWarning("partial:" + string(reason))
}

// classifyQUICError maps a handshake failure to one probe record (quic_handshake stage).
// Only a failure that is neither a peer reply, a network condition nor a cut yields
// status error.
func classifyQUICError(ctx context.Context, err error) model.ProbeRecord {
	rec := model.ProbeRecord{Stage: model.StageQUICHandshake, Evidence: err.Error()}
	set := func(st model.ProbeStatus, r model.Reason) model.ProbeRecord {
		rec.Status, rec.Reason = st, r
		return rec
	}
	var ce *quicCloseError
	var ne net.Error
	switch {
	case errors.Is(err, model.ErrCircuitOpen):
		return set(model.StatusThrottled, model.ReasonCircuitOpen)
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		return set(model.StatusTimeout, model.ReasonProbeBudget)
	case ctx.Err() != nil:
		return set(model.StatusTimeout, model.ReasonTargetTimeout)
	case errors.As(err, &ce):
		// Any received CONNECTION_CLOSE is a rejection with the raw code kept; the
		// throttle codes only differ in having been retried once before this point.
		rec.Evidence = ce.evidence()
		return set(model.StatusRejected, model.ReasonHandshakeRejectedUnknownCause)
	case errors.Is(err, errQUICVersionNeg), errors.Is(err, errQUICStatelessReset), errors.Is(err, errQUICNoHandshake):
		return set(model.StatusUnsupported, model.ReasonQUICDetected)
	case errors.Is(err, syscall.ECONNREFUSED):
		rec.Evidence = "ECONNREFUSED on connected UDP socket"
		return set(model.StatusRefused, model.ReasonPortClosed)
	case errors.Is(err, errInvalidQUICPacket):
		// The peer answered with bytes that are not a QUIC packet.
		return set(model.StatusUnsupported, model.ReasonUnsupportedService)
	case errors.As(err, &ne) && ne.Timeout():
		rec.Evidence = "no reply"
		return set(model.StatusTimeout, model.ReasonIOTimeout)
	}
	st, r := model.ClassifyDialError(err)
	return set(st, r)
}
