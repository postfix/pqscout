package dtlsprobe

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/certinspect"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
	"github.com/postfix/pqscout/internal/tlsprobe"
)

const maxDTLSReadDatagrams = 24

var stage1DTLSCiphers = []uint16{
	// TLS 1.3 / DTLS 1.3
	0x1301, 0x1302, 0x1303,
	// DTLS 1.2 Modern AEAD
	0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9,
	0x009e, 0x009f, 0xccaa,
	// DTLS 1.2 CBC fallback
	0xc013, 0xc014, 0xc009, 0xc00a, 0xc027, 0xc028,
	0x002f, 0x0035, 0x003c, 0x003d,
}

var stage1DTLSGroups = []uint16{
	0x11ec, // X25519MLKEM768
	0x11eb, // SecP256r1MLKEM768
	0x11ed, // SecP384r1MLKEM1024
	0x001d, // X25519
	0x0017, // secp256r1
	0x0018, // secp384r1
}

var stage2DTLSPQCGroups = []uint16{
	0x11ec, // X25519MLKEM768
	0x11eb, // SecP256r1MLKEM768
	0x11ed, // SecP384r1MLKEM1024
	0x0202, // MLKEM1024
	0x0201, // MLKEM768
	0x0200, // MLKEM512
}

var dtls13Suites = []uint16{0x1301, 0x1302, 0x1303}

var dtls12ProbeBatches = [][]uint16{
	{0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0x009e, 0x009f},
	{0xc013, 0xc014, 0xc009, 0xc00a, 0xc027, 0xc028, 0x002f, 0x0035},
	{0x000a, 0xc012, 0xc008}, // 3DES legacy
}

// Prober probes DTLS 1.3 / 1.2 / 1.0 UDP VPN endpoints (RFC 6347 / RFC 9147).
type Prober struct {
	rootPool *x509.CertPool
	// Env supplies the clock and jitter of the silence-retry procedure; the zero value is production.
	Env retry.Env
}

func NewProber(rootPool *x509.CertPool) *Prober {
	return &Prober{rootPool: rootPool}
}

// SetProbeTimeout sets the base timeout the retry escalation (x2, x4) starts from; it follows --timeout.
func (p *Prober) SetProbeTimeout(d time.Duration) {
	p.Env.Base = d
}

type dtlsProbeResult struct {
	hello    dtlsServerHello
	gotHello bool
	rawCerts [][]byte
	gotAlert bool
	alert    byte // description of the alert, valid when gotAlert
}

func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	now := time.Now().UTC()

	// Stage 1: Baseline DTLS 1.3 + 1.2 ClientHello offering hybrid PQC + classical groups.
	// UDP silence is retried once at the escalated timeout after the quiet gap; a refusal
	// (ICMP unreachable seen as ECONNREFUSED on the connected socket) is final.
	var (
		s1        dtlsProbeResult
		attemptEr error
	)
	oc, err := p.Env.NewSession(ctx).Run(ctx, retry.Opts{UDP: true}, func(actx context.Context, timeout time.Duration) error {
		s1, attemptEr = p.probeOnce(retry.WithTimeout(actx, timeout), dial, clientHelloOpts{
			recordVersion:     VersionDTLS12,
			clientVersion:     VersionDTLS12,
			supportedVersions: []uint16{VersionDTLS13, VersionDTLS12},
			sni:               target.SNI,
			ciphers:           stage1DTLSCiphers,
			groups:            stage1DTLSGroups,
			keyShareGroups:    []uint16{0x11ec, 0x001d},
		})
		return attemptEr
	})
	if err == nil && oc.Status != model.StatusOK {
		err = attemptEr // silence or refusal after the procedure
	}
	alert, alertSeen := s1.alert, s1.gotAlert
	if err != nil || !s1.gotHello {
		// Retry once with pure DTLS 1.2 (some legacy DTLS 1.2/1.0 VPN servers choke on DTLS 1.3 extensions).
		if (err == nil || !isTruncationErr(ctx, err)) && oc.Status != model.StatusRefused {
			s1Fallback, fbErr := p.probeOnce(ctx, dial, clientHelloOpts{
				recordVersion: VersionDTLS12,
				clientVersion: VersionDTLS12,
				sni:           target.SNI,
				ciphers:       stage1DTLSCiphers[3:],
				groups:        []uint16{0x001d, 0x0017, 0x0018},
			})
			if fbErr == nil && s1Fallback.gotHello {
				s1 = s1Fallback
				err = nil
			} else if err == nil {
				err = fbErr
			}
			if s1Fallback.gotAlert && !s1.gotHello {
				alert, alertSeen = s1Fallback.alert, true
			}
		}
		if err != nil || !s1.gotHello {
			if alertSeen && !s1.gotHello {
				// The peer answered with an alert: handshake rejected, not a failed scan.
				out.Probes = append(out.Probes, model.ProbeRecord{
					Stage: model.StageDTLSHandshake, Status: model.StatusRejected, Reason: model.ReasonTLSAlert,
					Evidence: fmt.Sprintf("alert %d", alert), Connected: true,
				})
				return
			}
			if err == nil {
				err = errInvalidDTLSPacket
			}
			if oc.Status == model.StatusTimeout || oc.Status == model.StatusRefused {
				out.Probes = append(out.Probes, oc.Record(model.StageDTLSHandshake))
			} else {
				out.Probes = append(out.Probes, failureRecord(ctx, model.StageDTLSHandshake, err))
			}
			out.Error = classifyDTLSError(ctx, "dtls_handshake", err)
			return
		}
	}
	stage1 := oc.Record(model.StageDTLSHandshake)
	if stage1.Status != model.StatusOK { // answered only to the DTLS 1.2 fallback
		stage1 = model.ProbeRecord{Stage: model.StageDTLSHandshake, Status: model.StatusOK, Connected: true}
	}
	out.Probes = append(out.Probes, stage1)

	tlsEquiv := dtlsToTLSEquivalentVersion(s1.hello.version)
	res := &model.TLSResult{
		DTLSVersion:       dtlsVersionName(s1.hello.version),
		NegotiatedVersion: tlsEquiv,
		AcceptedVersions:  []string{tlsEquiv},
	}

	if s1.hello.cipherSuite != 0 {
		ci := tlsprobe.ToCipherSuiteInfo(s1.hello.cipherSuite, tlsEquiv)
		res.NegotiatedCipher = ci.Name
		res.AcceptedCiphers = append(res.AcceptedCiphers, ci)
	}

	if s1.hello.version == VersionDTLS13 && s1.hello.selectedGrp != 0 {
		mode := "server_hello"
		if s1.hello.isHRR {
			mode = "hrr"
		}
		gi := tlsprobe.ToNamedGroupInfo(s1.hello.selectedGrp, "TLS 1.3", mode)
		res.NegotiatedGroup = gi.Name
		res.SupportedGroups = append(res.SupportedGroups, gi)
		pref := isStage1Hybrid(s1.hello.selectedGrp)
		res.PQCKEXPreferred = &pref
	}

	rawCerts := s1.rawCerts

	// Stage 2: DTLS 1.3 PQC group enumeration (if DTLS 1.3 negotiated or supported).
	truncated := false
	if s1.hello.version == VersionDTLS13 {
		for _, grp := range stage2DTLSPQCGroups {
			if s1.hello.selectedGrp == grp {
				continue
			}
			sub, subErr := p.probeOnce(ctx, dial, clientHelloOpts{
				recordVersion:     VersionDTLS12,
				clientVersion:     VersionDTLS12,
				supportedVersions: []uint16{VersionDTLS13},
				sni:               target.SNI,
				ciphers:           dtls13Suites,
				groups:            []uint16{grp},
				keyShareGroups:    []uint16{grp},
			})
			if subErr != nil {
				if isTruncationErr(ctx, subErr) {
					markTruncated(ctx, out, "dtls_groups", subErr)
					truncated = true
					break
				}
				continue
			}
			if sub.gotHello && sub.hello.version == VersionDTLS13 && sub.hello.selectedGrp == grp {
				mode := "server_hello"
				if sub.hello.isHRR {
					mode = "hrr"
				}
				appendUniqueGroup(&res.SupportedGroups, tlsprobe.ToNamedGroupInfo(grp, "TLS 1.3", mode))
			}
		}
	}
	if !truncated {
		res.PQCGroupScanComplete = true
	}

	// Stage 3: DTLS 1.2 cipher batches (also captures plaintext Certificate chain if Stage 1 used DTLS 1.3) + DTLS 1.0 check.
	if !truncated {
		for _, batch := range dtls12ProbeBatches {
			sub, subErr := p.probeOnce(ctx, dial, clientHelloOpts{
				recordVersion: VersionDTLS12,
				clientVersion: VersionDTLS12,
				sni:           target.SNI,
				ciphers:       batch,
				groups:        []uint16{0x001d, 0x0017, 0x0018},
			})
			if subErr != nil {
				if isTruncationErr(ctx, subErr) {
					markTruncated(ctx, out, "dtls_ciphers", subErr)
					truncated = true
					break
				}
				continue
			}
			if sub.gotHello && sub.hello.version == VersionDTLS12 {
				if !slices.Contains(res.AcceptedVersions, "TLS 1.2") {
					res.AcceptedVersions = append(res.AcceptedVersions, "TLS 1.2")
				}
				if sub.hello.cipherSuite != 0 {
					appendUniqueCipher(&res.AcceptedCiphers, tlsprobe.ToCipherSuiteInfo(sub.hello.cipherSuite, "TLS 1.2"))
				}
				if len(rawCerts) == 0 && len(sub.rawCerts) > 0 {
					rawCerts = sub.rawCerts
				}
			}
		}
	}

	if !truncated {
		// Check legacy DTLS 1.0 (0xFEFF).
		sub10, subErr := p.probeOnce(ctx, dial, clientHelloOpts{
			recordVersion: VersionDTLS10,
			clientVersion: VersionDTLS10,
			sni:           target.SNI,
			ciphers:       []uint16{0xc013, 0xc014, 0x002f, 0x0035, 0x000a},
			groups:        []uint16{0x0017, 0x0018},
		})
		if subErr != nil && isTruncationErr(ctx, subErr) {
			markTruncated(ctx, out, "dtls_ciphers", subErr)
			truncated = true
		} else if subErr == nil && sub10.gotHello && sub10.hello.version == VersionDTLS10 {
			if !slices.Contains(res.AcceptedVersions, "TLS 1.1") {
				res.AcceptedVersions = append(res.AcceptedVersions, "TLS 1.1")
			}
			if sub10.hello.cipherSuite != 0 {
				appendUniqueCipher(&res.AcceptedCiphers, tlsprobe.ToCipherSuiteInfo(sub10.hello.cipherSuite, "TLS 1.1"))
			}
		}
	}

	if !truncated {
		res.CipherScanComplete = true
	}

	if len(rawCerts) > 0 {
		for idx, der := range rawCerts {
			ci, inspectErr := certinspect.InspectDER(der, idx, now)
			if inspectErr != nil {
				out.AppendWarning("cert_parse_error")
				continue
			}
			res.CertChain = append(res.CertChain, ci)
		}
		trust := certinspect.VerifyChain(rawCerts, target.SNI, p.rootPool, now)
		res.ChainTrust = &trust
	}

	out.TLS = res
}

func (p *Prober) probeOnce(ctx context.Context, dial model.DialFunc, opts clientHelloOpts) (dtlsProbeResult, error) {
	conn, err := dial(ctx)
	if err != nil {
		return dtlsProbeResult{}, err
	}
	defer conn.Close()
	retry.ArmCtx(ctx, conn)

	var (
		msgSeq     uint16
		recSeq     uint64
		retriedHVR bool
		res        dtlsProbeResult
	)

	sendCH := func(cookie []byte) error {
		o := opts
		o.cookie = cookie
		recs, nextSeq := buildDTLSClientHelloRecords(o, msgSeq, recSeq)
		msgSeq++
		recSeq = nextSeq
		for _, r := range recs {
			if _, wErr := conn.Write(r); wErr != nil {
				return wErr
			}
		}
		return nil
	}

	if err := sendCH(nil); err != nil {
		return res, err
	}

	reasm := newDTLSReassembler()
	buf := make([]byte, maxDTLSDatagramLen)

	for i := 0; i < maxDTLSReadDatagrams; i++ {
		n, rErr := conn.Read(buf)
		if rErr != nil {
			// If we already got ServerHello (e.g. DTLS 1.3 encrypted flight finished or server closed), return what we have.
			if res.gotHello {
				return res, nil
			}
			return res, rErr
		}

		msgs, gotAlert, alertDesc, sawEncrypted, parseErr := reasm.feedDatagram(buf[:n])
		if parseErr != nil && len(msgs) == 0 && !gotAlert && !sawEncrypted {
			if res.gotHello {
				return res, nil
			}
			return res, parseErr
		}

		for _, m := range msgs {
			switch m.msgType {
			case hsHelloVerifyRequest:
				if retriedHVR {
					continue
				}
				cookie, cErr := parseHelloVerifyRequest(m.body)
				if cErr != nil {
					return res, cErr
				}
				retriedHVR = true
				reasm = newDTLSReassembler()
				if err := sendCH(cookie); err != nil {
					return res, err
				}
			case hsServerHello:
				sh, shErr := parseServerHello(m.body)
				if shErr != nil {
					return res, shErr
				}
				res.hello = sh
				res.gotHello = true
				// DTLS 1.3 encrypts subsequent Certificate/Finished messages; stop once we have ServerHello or HRR.
				if sh.version == VersionDTLS13 {
					return res, nil
				}
			case hsCertificate:
				if certs, cErr := parseCertificateList(m.body); cErr == nil {
					res.rawCerts = certs
				}
			case hsServerHelloDone:
				return res, nil
			}
		}

		if gotAlert {
			res.gotAlert = true
			res.alert = alertDesc
			return res, nil
		}
		if res.gotHello && (sawEncrypted || len(res.rawCerts) > 0) {
			return res, nil
		}
	}
	return res, nil
}

func isStage1Hybrid(id uint16) bool {
	return id == 0x11ec || id == 0x11eb || id == 0x11ed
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

// markTruncated records the cut that ended stage and warns "partial:<reason>".
func markTruncated(ctx context.Context, out *model.EndpointResult, stage string, err error) {
	rec, _ := retry.CutRecord(ctx, stage, err) // callers checked isTruncationErr
	out.Probes = append(out.Probes, rec)
	out.ProbesTruncated = true
	out.TruncatedStage = stage
	out.TruncatedReason = string(rec.Reason)
	out.AppendWarning("partial:" + string(rec.Reason))
}

// failureRecord maps a stage-1 error to its record: a cut, a dial failure, or an unclassified error.
func failureRecord(ctx context.Context, stage string, err error) model.ProbeRecord {
	if rec, ok := retry.CutRecord(ctx, stage, err); ok {
		return rec
	}
	st, rs := model.ClassifyDialError(err)
	if errors.Is(err, errInvalidDTLSPacket) {
		st, rs = model.StatusError, model.ReasonProbeError
	}
	return model.ProbeRecord{Stage: stage, Status: st, Reason: rs, Evidence: err.Error()}
}

func classifyDTLSError(ctx context.Context, stage string, err error) *model.EndpointError {
	code := "dial_error"
	switch {
	case errors.Is(err, model.ErrCircuitOpen):
		code = "circuit_open"
	case errors.Is(err, errInvalidDTLSPacket):
		code = "protocol_error"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		code = "timeout"
	default:
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			code = "timeout"
		} else if strings.Contains(strings.ToLower(err.Error()), "timeout") {
			code = "timeout"
		}
	}
	return &model.EndpointError{
		Code:    code,
		Stage:   stage,
		Message: err.Error(),
	}
}
