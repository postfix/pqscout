package sshprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
)

// Prober implements model.Prober for wire-level SSH KEXINIT and host-key enumeration.
type Prober struct {
	// Env supplies the clock and jitter of the rate-limit procedure; the zero value is production.
	Env retry.Env
}

// NewProber returns a new wire-level SSH Prober.
func NewProber() *Prober {
	return &Prober{}
}

// SetProbeTimeout sets the base timeout the retry escalation (x2, x4) starts from; it follows --timeout.
func (p *Prober) SetProbeTimeout(d time.Duration) {
	p.Env.Base = d
}

// Probe performs Phase 1 (banner + KEXINIT capture) and Phase 2 (all host keys) over dial.
func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	if out == nil {
		return
	}
	sess := p.Env.NewSession(ctx)
	sshRes, oc, err := p.probeKexInit(ctx, sess, dial)
	switch {
	case err != nil:
		out.Error = classifyPreObservationError(err, ctx)
		out.Probes = append(out.Probes, preObservationRecord(ctx, err))
		return
	case oc.Status != model.StatusOK:
		// Closed by the peer or silent after the retry procedure: classification derives the legacy error.
		out.Probes = append(out.Probes, oc.Record(model.StageSSHKexinit))
		return
	}
	out.Probes = append(out.Probes, oc.Record(model.StageSSHKexinit))
	out.SSH = sshRes

	kexAlg := selectMutualPhase2KEX(sshRes.KEXAlgorithms)
	if kexAlg == "" {
		out.AppendWarning("ssh_no_mutual_kex")
		return
	}

	p.probeHostKeys(ctx, sess, dial, kexAlg, sshRes, out)
}

// probeKexInit runs phase 1 under the rate-limit procedure: a reset or silence before KEXINIT is
// repeated on a fresh connection; any other error is returned as is.
func (p *Prober) probeKexInit(ctx context.Context, sess *retry.Session, dial model.DialFunc) (*model.SSHResult, retry.Outcome, error) {
	var res *model.SSHResult
	oc, err := sess.Run(ctx, retry.Opts{}, func(actx context.Context, timeout time.Duration) (err error) {
		res, err = p.kexInitOnce(actx, dial, timeout)
		return err
	})
	return res, oc, err
}

func (p *Prober) kexInitOnce(ctx context.Context, dial model.DialFunc, timeout time.Duration) (*model.SSHResult, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, retry.DialErr{Err: err}
	}
	defer conn.Close()
	retry.Arm(ctx, conn, timeout)

	banner, br, err := exchangeBanner(conn)
	if err != nil {
		return nil, err
	}
	payload, err := readPacket(br)
	if err != nil {
		return nil, err
	}
	if payload[0] != sshMsgKexInit {
		return nil, fmt.Errorf("%w: expected SSH_MSG_KEXINIT (20), got %d", errInvalidPacket, payload[0])
	}
	kexInit, err := parseKexInit(payload)
	if err != nil {
		return nil, err
	}
	return &model.SSHResult{
		Banner:            banner,
		KEXAlgorithms:     kexInit.KexAlgorithms,
		HostKeyAlgorithms: kexInit.HostKeyAlgs,
		CiphersC2S:        kexInit.CiphersC2S,
		CiphersS2C:        kexInit.CiphersS2C,
		MACsC2S:           kexInit.MACsC2S,
		MACsS2C:           kexInit.MACsS2C,
		CompressionC2S:    kexInit.CompressionC2S,
		CompressionS2C:    kexInit.CompressionS2C,
	}, nil
}

func selectMutualPhase2KEX(serverKEX []string) string {
	set := make(map[string]struct{}, len(serverKEX))
	for _, k := range serverKEX {
		set[k] = struct{}{}
	}
	for _, cand := range phase2KEXOrder {
		if _, ok := set[cand]; ok {
			return cand
		}
	}
	return ""
}

func (p *Prober) probeHostKeys(ctx context.Context, sess *retry.Session, dial model.DialFunc, kexAlg string, sshRes *model.SSHResult, out *model.EndpointResult) {
	seenFP := make(map[string]struct{})
	addHostKey := func(info model.SSHHostKeyInfo, warnings []string) {
		for _, w := range warnings {
			out.AppendWarning(w)
		}
		if _, exists := seenFP[info.SHA256Fingerprint]; exists {
			return
		}
		seenFP[info.SHA256Fingerprint] = struct{}{}
		sshRes.HostKeys = append(sshRes.HostKeys, info)
	}

	rsaGroup, remaining := partitionHostKeyAlgorithms(sshRes.HostKeyAlgorithms)

	// Probe grouped RSA signature schemes in one connection first, falling back only on rejection.
	for i := 0; i < len(rsaGroup); i++ {
		info, warnings, err := p.hostKeyWithRetry(ctx, sess, dial, kexAlg, sshRes, rsaGroup[i:], out)
		if err != nil {
			if errors.Is(err, errTruncated) {
				return
			}
			// Rejection or per-key parse failure: fall back to next RSA scheme.
			continue
		}
		addHostKey(info, warnings)
		break
	}

	// Probe each remaining advertised host-key algorithm individually.
	for _, alg := range remaining {
		info, warnings, err := p.hostKeyWithRetry(ctx, sess, dial, kexAlg, sshRes, []string{alg}, out)
		if err != nil {
			if errors.Is(err, errTruncated) {
				return
			}
			continue
		}
		addHostKey(info, warnings)
	}
}

func partitionHostKeyAlgorithms(advertised []string) (rsaGroup []string, remaining []string) {
	advSet := make(map[string]struct{}, len(advertised))
	for _, alg := range advertised {
		advSet[alg] = struct{}{}
	}
	rsaOrder := []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	rsaSet := make(map[string]struct{}, len(rsaOrder))
	for _, r := range rsaOrder {
		rsaSet[r] = struct{}{}
		if _, ok := advSet[r]; ok {
			rsaGroup = append(rsaGroup, r)
		}
	}
	seenRem := make(map[string]struct{})
	for _, alg := range advertised {
		if _, isRSA := rsaSet[alg]; isRSA {
			continue
		}
		if _, dup := seenRem[alg]; dup {
			continue
		}
		seenRem[alg] = struct{}{}
		remaining = append(remaining, alg)
	}
	return rsaGroup, remaining
}

func firstOrDefault(list []string, fallback string) string {
	if len(list) > 0 && list[0] != "" {
		return list[0]
	}
	return fallback
}

// errTruncated tells probeHostKeys that the stage was cut and already recorded.
var errTruncated = errors.New("ssh_hostkeys truncated")

// hostKeyWithRetry probes one host-key group. A reset after the earlier ok probes is throttling:
// it is backed off and resumed on a fresh connection; exhaustion or a cut truncates the stage.
func (p *Prober) hostKeyWithRetry(ctx context.Context, sess *retry.Session, dial model.DialFunc, kexAlg string, sshRes *model.SSHResult, algs []string, out *model.EndpointResult) (model.SSHHostKeyInfo, []string, error) {
	var (
		info     model.SSHHostKeyInfo
		warnings []string
	)
	oc, err := sess.Run(ctx, retry.Opts{ResetIsThrottle: true}, func(actx context.Context, timeout time.Duration) (err error) {
		info, warnings, err = p.probeSingleHostKeyGroup(actx, dial, kexAlg, sshRes, algs, timeout)
		return err
	})
	switch {
	case err != nil:
		if rec, truncated := classifyPhase2Truncation(ctx, err); truncated {
			markSSHTruncated(out, rec)
			return info, nil, errTruncated
		}
		return info, nil, err // key rejected or unparsable: the caller falls back to the next group
	case oc.Status != model.StatusOK:
		markSSHTruncated(out, oc.Record(model.StageSSHHostkeys))
		return info, nil, errTruncated
	case oc.Retries > 0:
		out.Probes = append(out.Probes, oc.Record(model.StageSSHHostkeys))
	}
	return info, warnings, nil
}

func (p *Prober) probeSingleHostKeyGroup(ctx context.Context, dial model.DialFunc, kexAlg string, sshRes *model.SSHResult, hostKeyAlgs []string, timeout time.Duration) (model.SSHHostKeyInfo, []string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, retry.DialErr{Err: err}
	}
	defer conn.Close()
	retry.Arm(ctx, conn, timeout)

	_, br, err := exchangeBanner(conn)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	srvPkt, err := readPacket(br)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	if srvPkt[0] != sshMsgKexInit {
		if srvPkt[0] == sshMsgDisconnect || srvPkt[0] == sshMsgUnimplemented {
			return model.SSHHostKeyInfo{}, nil, errKexRejected
		}
		return model.SSHHostKeyInfo{}, nil, fmt.Errorf("%w: expected SSH_MSG_KEXINIT (20), got %d", errInvalidPacket, srvPkt[0])
	}

	cliKex := kexInitMsg{
		KexAlgorithms:  []string{kexAlg},
		HostKeyAlgs:    hostKeyAlgs,
		CiphersC2S:     []string{firstOrDefault(sshRes.CiphersC2S, "aes128-ctr")},
		CiphersS2C:     []string{firstOrDefault(sshRes.CiphersS2C, "aes128-ctr")},
		MACsC2S:        []string{firstOrDefault(sshRes.MACsC2S, "hmac-sha2-256")},
		MACsS2C:        []string{firstOrDefault(sshRes.MACsS2C, "hmac-sha2-256")},
		CompressionC2S: []string{firstOrDefault(sshRes.CompressionC2S, "none")},
		CompressionS2C: []string{firstOrDefault(sshRes.CompressionS2C, "none")},
	}
	if err := writePacket(conn, marshalKexInit(cliKex)); err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}

	kexInitPayload, err := buildPhase2KexInitPayload(kexAlg)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	if err := writePacket(conn, kexInitPayload); err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}

	reply, err := readPacket(br)
	if err != nil {
		// Clean EOF right after sending KEX_*_INIT is a host-key algorithm rejection.
		if errors.Is(err, io.EOF) {
			return model.SSHHostKeyInfo{}, nil, errKexRejected
		}
		return model.SSHHostKeyInfo{}, nil, err
	}
	ksBlob, err := parseKexReplyKS(reply)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	return parseSSHHostKey(hostKeyAlgs[0], ksBlob, time.Now().UTC())
}

// markSSHTruncated records the cut and warns "partial:<reason>".
func markSSHTruncated(out *model.EndpointResult, rec model.ProbeRecord) {
	reason := rec.Reason
	if rec.Status == model.StatusRefused {
		reason = model.ReasonConnectLost // the host dropped mid-scan
	}
	out.Probes = append(out.Probes, rec)
	out.ProbesTruncated = true
	out.TruncatedStage = model.StageSSHHostkeys
	out.TruncatedReason = string(reason)
	out.AppendWarning("partial:" + string(reason))
}

// classifyPhase2Truncation reports whether err ends the host-key stage; the record says why. Key
// rejection and protocol errors do not.
func classifyPhase2Truncation(ctx context.Context, err error) (model.ProbeRecord, bool) {
	if errors.Is(err, errKexRejected) || isProtocolErr(err) {
		return model.ProbeRecord{}, false
	}
	return failureRecord(ctx, model.StageSSHHostkeys, err), true
}

// failureRecord maps a probe error to its record: a cut, a dial failure, or an unclassified error.
func failureRecord(ctx context.Context, stage string, err error) model.ProbeRecord {
	var de retry.DialErr
	if errors.As(err, &de) {
		err = de.Err
	}
	if rec, ok := retry.CutRecord(ctx, stage, err); ok {
		return rec
	}
	st, rs := model.ClassifyDialError(err)
	return model.ProbeRecord{Stage: stage, Status: st, Reason: rs, Evidence: err.Error()}
}

func preObservationRecord(ctx context.Context, err error) model.ProbeRecord {
	if isProtocolErr(err) {
		return model.ProbeRecord{Stage: model.StageSSHKexinit, Status: model.StatusError, Reason: model.ReasonProbeError, Evidence: err.Error(), Connected: true}
	}
	return failureRecord(ctx, model.StageSSHKexinit, err)
}

func classifyPreObservationError(err error, ctx context.Context) *model.EndpointError {
	code := "protocol_error"
	switch {
	case errors.Is(err, model.ErrCircuitOpen):
		code = "circuit_open"
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		return nil // a cut: classification derives the error from the probe_budget record
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || isNetTimeout(err):
		code = "timeout"
	case isProtocolErr(err):
		code = "protocol_error"
	default:
		var opErr *net.OpError
		if errors.As(err, &opErr) {
			code = "dial_error"
		}
	}
	return &model.EndpointError{
		Code:    code,
		Stage:   "ssh_kexinit",
		Message: err.Error(),
	}
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isProtocolErr(err error) bool {
	return errors.Is(err, errBannerTooManyLines) ||
		errors.Is(err, errBannerLineTooLong) ||
		errors.Is(err, errInvalidBanner) ||
		errors.Is(err, errPacketTooLarge) ||
		errors.Is(err, errInvalidPacket) ||
		errors.Is(err, errTooManyIgnored)
}
