package sshprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// Prober implements model.Prober for wire-level SSH KEXINIT and host-key enumeration.
type Prober struct{}

// NewProber returns a new wire-level SSH Prober.
func NewProber() *Prober {
	return &Prober{}
}

// Probe performs Phase 1 (banner + KEXINIT capture) and Phase 2 (all host keys) over dial.
func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	if out == nil {
		return
	}
	sshRes, err := p.probeKexInit(ctx, dial)
	if err != nil {
		out.Error = classifyPreObservationError(err, ctx)
		return
	}
	out.SSH = sshRes

	kexAlg := selectMutualPhase2KEX(sshRes.KEXAlgorithms)
	if kexAlg == "" {
		out.AppendWarning("ssh_no_mutual_kex")
		return
	}

	p.probeHostKeys(ctx, dial, kexAlg, sshRes, out)
}

func (p *Prober) probeKexInit(ctx context.Context, dial model.DialFunc) (*model.SSHResult, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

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

func (p *Prober) probeHostKeys(ctx context.Context, dial model.DialFunc, kexAlg string, sshRes *model.SSHResult, out *model.EndpointResult) {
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
		info, warnings, err := p.probeSingleHostKeyGroup(ctx, dial, kexAlg, sshRes, rsaGroup[i:])
		if err != nil {
			if reason, truncated := classifyPhase2Truncation(err, ctx); truncated {
				markSSHTruncated(out, reason)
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
		info, warnings, err := p.probeSingleHostKeyGroup(ctx, dial, kexAlg, sshRes, []string{alg})
		if err != nil {
			if reason, truncated := classifyPhase2Truncation(err, ctx); truncated {
				markSSHTruncated(out, reason)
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

func (p *Prober) probeSingleHostKeyGroup(ctx context.Context, dial model.DialFunc, kexAlg string, sshRes *model.SSHResult, hostKeyAlgs []string) (model.SSHHostKeyInfo, []string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return model.SSHHostKeyInfo{}, nil, err
	}
	defer conn.Close()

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

func markSSHTruncated(out *model.EndpointResult, reason string) {
	out.ProbesTruncated = true
	out.TruncatedStage = "ssh_hostkeys"
	out.TruncatedReason = reason
	out.AppendWarning("rate_limited_or_truncated")
}

func classifyPhase2Truncation(err error, ctx context.Context) (string, bool) {
	switch {
	case errors.Is(err, errKexRejected), isProtocolErr(err):
		return "", false
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		return "probe_budget", true
	case errors.Is(err, model.ErrCircuitOpen):
		return "circuit_open", true
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) || isNetTimeout(err):
		return "target_timeout", true
	default:
		return "rate_limited", true
	}
}

func classifyPreObservationError(err error, ctx context.Context) *model.EndpointError {
	code := "protocol_error"
	switch {
	case errors.Is(err, model.ErrCircuitOpen):
		code = "circuit_open"
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		code = "rate_limited"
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
