package ikeprobe

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
)

// Prober probes IPsec IKEv2 (RFC 7296 / RFC 9370 ML-KEM / RFC 8784 PPK) and legacy IKEv1
// endpoints over UDP/500 or NAT-T UDP/4500.
type Prober struct {
	// Env supplies the clock and jitter of the silence-retry procedure; the zero value is production.
	Env retry.Env
}

func NewProber() *Prober {
	return &Prober{}
}

// SetProbeTimeout sets the base timeout the retry escalation (x2, x4) starts from; it follows --timeout.
func (p *Prober) SetProbeTimeout(d time.Duration) {
	p.Env.Base = d
}

func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	natT := target.Protocol == model.ProtocolIKENATT
	res := &model.IKEResult{
		NATTraversal: natT,
	}

	// Stage 1: Baseline IKEv2 IKE_SA_INIT discovery.
	baseProposals := []proposalSpec{
		{
			encrs:  baselineAEADEncrs,
			prfs:   baselinePRFs,
			kes:    baselineClassicalKEs,
			isAEAD: true,
		},
		{
			encrs:  baselineCBCEncrs,
			prfs:   baselinePRFs,
			integs: baselineIntegs,
			kes:    baselineClassicalKEs,
			isAEAD: false,
		},
	}

	// UDP silence is retried once at the escalated timeout after the quiet gap; a refusal
	// (ICMP unreachable seen as ECONNREFUSED on the connected socket) is final.
	var (
		resp      *ikev2Response
		attemptEr error
	)
	oc, stage1Err := p.Env.NewSession(ctx).Run(ctx, retry.Opts{UDP: true}, func(actx context.Context, timeout time.Duration) error {
		resp, attemptEr = exchangeIKEv2(retry.WithTimeout(actx, timeout), dial, natT, ikev2InitOpts{
			proposals:      baseProposals,
			keGroup:        keECP256,
			includeIntExch: true,
			includeUsePPK:  true,
		})
		return attemptEr
	})
	if stage1Err == nil && oc.Status != model.StatusOK {
		stage1Err = attemptEr // silence or refusal after the procedure
	}

	if stage1Err != nil {
		// If IKEv2 got no reply (timeout), still check for an IKEv1-only VPN gateway
		// unless the probe budget/circuit/context already stopped us or the port is closed.
		if !isTruncationErr(ctx, stage1Err) && oc.Status != model.StatusRefused {
			v1OK, _ := probeIKEv1(ctx, dial, natT)
			if v1OK {
				res.IKEv1Supported = true
				res.AcceptedVersions = []string{"IKEv1"}
				res.PQCScanComplete = true
				res.ClassicalScanComplete = true
				out.Probes = append(out.Probes, model.ProbeRecord{Stage: "ike_v1", Status: model.StatusOK, Connected: true})
				out.IKE = res
				return
			}
		}

		if oc.Status == model.StatusOK || oc.Status == "" {
			out.Probes = append(out.Probes, failureRecord(ctx, model.StageIKEInit, stage1Err))
		} else {
			out.Probes = append(out.Probes, oc.Record(model.StageIKEInit))
		}
		out.Error = classifyIKEError(ctx, "ike_init", stage1Err)
		return
	}
	out.Probes = append(out.Probes, stage1Record(resp, oc))

	res.IKEv2Supported = true
	res.AcceptedVersions = append(res.AcceptedVersions, "IKEv2")
	mergeResponseMeta(res, resp)
	if resp.hasSA && resp.proposal != nil {
		res.NegotiatedProposal = resp.proposal
		recordProposalTransforms(res, resp.proposal)
	}

	// Stage 2: IKEv2 PQC Key Exchange probing (RFC 9370 ADDKE1 + pure ML-KEM KE).
	if truncated := p.probePQCKEX(ctx, dial, natT, res, out); truncated {
		out.IKE = res
		return
	}
	res.PQCScanComplete = true

	// Stage 3: Classical IKEv2 cipher, DH group, PRF, and integrity enumeration.
	if truncated := p.probeClassicalHygiene(ctx, dial, natT, res, out); truncated {
		out.IKE = res
		return
	}
	res.ClassicalScanComplete = true

	// Stage 4: Legacy IKEv1 detection.
	v1OK, v1Err := probeIKEv1(ctx, dial, natT)
	if v1Err != nil && isTruncationErr(ctx, v1Err) {
		markTruncated(ctx, out, "ike_v1", v1Err)
	} else if v1OK {
		res.IKEv1Supported = true
		if !slices.Contains(res.AcceptedVersions, "IKEv1") {
			res.AcceptedVersions = append(res.AcceptedVersions, "IKEv1")
		}
	}

	out.IKE = res
}

// stage1Record is the ike_init probe for a peer that answered: ok with an SA, rejected with a
// NO_PROPOSAL_CHOSEN or unresolved INVALID_KE_PAYLOAD notify.
func stage1Record(resp *ikev2Response, oc retry.Outcome) model.ProbeRecord {
	rec := oc.Record(model.StageIKEInit)
	rec.Connected = true
	switch {
	case resp.hasSA:
	case resp.noProposalChosen:
		rec.Status, rec.Reason, rec.Evidence = model.StatusRejected, model.ReasonHandshakeRejectedUnknownCause, "NO_PROPOSAL_CHOSEN"
	case resp.hasInvalidKE:
		rec.Status, rec.Reason, rec.Evidence = model.StatusRejected, model.ReasonHandshakeRejectedUnknownCause, "INVALID_KE_PAYLOAD"
	}
	return rec
}

func (p *Prober) probePQCKEX(ctx context.Context, dial model.DialFunc, natT bool, res *model.IKEResult, out *model.EndpointResult) bool {
	baseProps, baseKE := pqcBaseProposals(res)

	for _, pqcID := range pqcKECandidates {
		// 1. Hybrid RFC 9370 ADDKE1 probe (classical KE + ML-KEM in ADDKE1).
		hybridProps := make([]proposalSpec, len(baseProps))
		for i, bp := range baseProps {
			cp := bp
			cp.addke1 = []uint16{pqcID}
			hybridProps[i] = cp
		}

		resp, err := exchangeIKEv2(ctx, dial, natT, ikev2InitOpts{
			proposals:      hybridProps,
			keGroup:        baseKE,
			includeIntExch: true,
			includeUsePPK:  true,
		})
		if err != nil {
			if isTruncationErr(ctx, err) {
				markTruncated(ctx, out, "ike_pqc", err)
				return true
			}
			continue
		}
		mergeResponseMeta(res, resp)
		if resp.hasSA && resp.proposal != nil {
			matchedHybrid := false
			for _, ake := range resp.proposal.AdditionalKE {
				if ake.ID == pqcID {
					appendUniqueTransform(&res.SupportedPQCKeyExchanges, ake)
					matchedHybrid = true
				}
			}
			if matchedHybrid {
				continue
			}
		}

		// 2. Pure PQC KE probe (standalone ML-KEM in KE transform type 4).
		pureProps := make([]proposalSpec, len(baseProps))
		for i, bp := range baseProps {
			cp := bp
			cp.kes = []uint16{pqcID}
			cp.addke1 = nil
			pureProps[i] = cp
		}
		pureResp, err := exchangeIKEv2(ctx, dial, natT, ikev2InitOpts{
			proposals:      pureProps,
			keGroup:        pqcID,
			includeIntExch: true,
		})
		if err != nil {
			if isTruncationErr(ctx, err) {
				markTruncated(ctx, out, "ike_pqc", err)
				return true
			}
			continue
		}
		mergeResponseMeta(res, pureResp)
		if pureResp.hasSA && pureResp.proposal != nil && pureResp.proposal.KeyExchange.ID == pqcID {
			appendUniqueTransform(&res.SupportedPQCKeyExchanges, pureResp.proposal.KeyExchange)
		}
	}
	return false
}

func (p *Prober) probeClassicalHygiene(ctx context.Context, dial model.DialFunc, natT bool, res *model.IKEResult, out *model.EndpointResult) bool {
	baseKE := uint16(keECP256)
	baseKEs := baselineClassicalKEs
	if res.NegotiatedProposal != nil && res.NegotiatedProposal.KeyExchange.ID != 0 {
		baseKE = res.NegotiatedProposal.KeyExchange.ID
		baseKEs = []uint16{baseKE}
	}

	// 1. Probe individual encryption algorithms not yet observed.
	for _, enc := range classicalEncrProbes {
		info := LookupEncryption(enc.id, enc.keyBits)
		if hasTransformName(res.SupportedEncryptions, info.Name) {
			continue
		}
		prop := proposalSpec{
			encrs:  []encrSpec{enc},
			prfs:   baselinePRFs,
			integs: baselineIntegs,
			kes:    baseKEs,
			isAEAD: enc.aead,
		}
		resp, err := exchangeIKEv2(ctx, dial, natT, ikev2InitOpts{
			proposals: []proposalSpec{prop},
			keGroup:   baseKE,
		})
		if err != nil {
			if isTruncationErr(ctx, err) {
				markTruncated(ctx, out, "ike_classical", err)
				return true
			}
			continue
		}
		if resp.hasSA && resp.proposal != nil {
			recordProposalTransforms(res, resp.proposal)
		}
	}

	// 2. Probe weak classical DH groups (MODP_1024, MODP_1536, MODP_768).
	encProps := classicalAnchorProposals(res)
	for _, dhID := range weakClassicalKEs {
		info := LookupKeyExchange(dhID)
		if hasTransformName(res.SupportedKeyExchanges, info.Name) {
			continue
		}
		props := make([]proposalSpec, len(encProps))
		for i, ep := range encProps {
			cp := ep
			cp.kes = []uint16{dhID}
			props[i] = cp
		}
		resp, err := exchangeIKEv2(ctx, dial, natT, ikev2InitOpts{
			proposals: props,
			keGroup:   dhID,
		})
		if err != nil {
			if isTruncationErr(ctx, err) {
				markTruncated(ctx, out, "ike_classical", err)
				return true
			}
			continue
		}
		if resp.hasSA && resp.proposal != nil {
			recordProposalTransforms(res, resp.proposal)
		}
	}

	// 3. Probe weak PRFs (SHA1, MD5) and weak Integrity algorithms (HMAC-SHA1-96, HMAC-MD5-96).
	for i := range weakPRFs {
		prfID := weakPRFs[i]
		integID := weakIntegs[i]
		prfInfo := LookupPRF(prfID)
		integInfo := LookupIntegrity(integID)
		if hasTransformName(res.SupportedPRFs, prfInfo.Name) && hasTransformName(res.SupportedIntegrities, integInfo.Name) {
			continue
		}
		props := []proposalSpec{
			{
				encrs:  baselineCBCEncrs,
				prfs:   []uint16{prfID},
				integs: []uint16{integID},
				kes:    baseKEs,
				isAEAD: false,
			},
			{
				encrs:  baselineAEADEncrs,
				prfs:   []uint16{prfID},
				kes:    baseKEs,
				isAEAD: true,
			},
		}
		resp, err := exchangeIKEv2(ctx, dial, natT, ikev2InitOpts{
			proposals: props,
			keGroup:   baseKE,
		})
		if err != nil {
			if isTruncationErr(ctx, err) {
				markTruncated(ctx, out, "ike_classical", err)
				return true
			}
			continue
		}
		if resp.hasSA && resp.proposal != nil {
			recordProposalTransforms(res, resp.proposal)
		}
	}

	return false
}

func pqcBaseProposals(res *model.IKEResult) ([]proposalSpec, uint16) {
	if res.NegotiatedProposal != nil && res.NegotiatedProposal.Encryption.ID != 0 && res.NegotiatedProposal.KeyExchange.ID != 0 {
		np := res.NegotiatedProposal
		enc := encrSpec{
			id:      np.Encryption.ID,
			keyBits: np.Encryption.KeyBits,
			aead:    np.Encryption.AEAD,
		}
		if enc.id == encrChaCha20Poly1305 {
			enc.keyBits = 0
		}
		prfs := baselinePRFs
		if np.PRF != nil && np.PRF.ID != 0 {
			prfs = []uint16{np.PRF.ID}
		}
		integs := baselineIntegs
		if np.Integrity != nil && np.Integrity.ID != 0 {
			integs = []uint16{np.Integrity.ID}
		}
		return []proposalSpec{{
			encrs:  []encrSpec{enc},
			prfs:   prfs,
			integs: integs,
			kes:    []uint16{np.KeyExchange.ID},
			isAEAD: enc.aead,
		}}, np.KeyExchange.ID
	}

	return []proposalSpec{
		{
			encrs:  baselineAEADEncrs,
			prfs:   baselinePRFs,
			kes:    baselineClassicalKEs,
			isAEAD: true,
		},
		{
			encrs:  baselineCBCEncrs,
			prfs:   baselinePRFs,
			integs: baselineIntegs,
			kes:    baselineClassicalKEs,
			isAEAD: false,
		},
	}, keECP256
}

func classicalAnchorProposals(res *model.IKEResult) []proposalSpec {
	if res.NegotiatedProposal != nil && res.NegotiatedProposal.Encryption.ID != 0 {
		np := res.NegotiatedProposal
		enc := encrSpec{
			id:      np.Encryption.ID,
			keyBits: np.Encryption.KeyBits,
			aead:    np.Encryption.AEAD,
		}
		if enc.id == encrChaCha20Poly1305 {
			enc.keyBits = 0
		}
		prfs := baselinePRFs
		if np.PRF != nil && np.PRF.ID != 0 {
			prfs = []uint16{np.PRF.ID}
		}
		integs := baselineIntegs
		if np.Integrity != nil && np.Integrity.ID != 0 {
			integs = []uint16{np.Integrity.ID}
		}
		return []proposalSpec{{
			encrs:  []encrSpec{enc},
			prfs:   prfs,
			integs: integs,
			isAEAD: enc.aead,
		}}
	}
	return []proposalSpec{
		{encrs: baselineAEADEncrs, prfs: baselinePRFs, isAEAD: true},
		{encrs: baselineCBCEncrs, prfs: baselinePRFs, integs: baselineIntegs, isAEAD: false},
	}
}

// exchangeIKEv2 sends one IKE_SA_INIT and transparently retries once on COOKIE or INVALID_KE_PAYLOAD.
func exchangeIKEv2(ctx context.Context, dial model.DialFunc, natT bool, opts ikev2InitOpts) (*ikev2Response, error) {
	if opts.spiI == ([8]byte{}) {
		opts.spiI = randomSPI()
	}

	retriedCookie := false
	retriedKE := false

	for {
		pkt := buildIKEv2SAInit(opts)
		rawResp, err := sendRecvUDP(ctx, dial, wrapNATTPacket(pkt, natT))
		if err != nil {
			return nil, err
		}
		unwrapped, err := unwrapNATTPacket(rawResp, natT)
		if err != nil {
			return nil, err
		}
		resp, err := parseIKEv2Response(unwrapped, opts.spiI)
		if err != nil {
			return nil, err
		}

		// Transparent RFC 7296 §2.6 COOKIE retry.
		if !resp.hasSA && len(resp.cookie) > 0 && !retriedCookie {
			retriedCookie = true
			opts.cookie = resp.cookie
			continue
		}

		// Transparent RFC 7296 §2.7 INVALID_KE_PAYLOAD retry if the requested group was in our proposals.
		if !resp.hasSA && resp.hasInvalidKE && !retriedKE && proposalContainsKE(opts.proposals, resp.invalidKEGroup) {
			retriedKE = true
			opts.keGroup = resp.invalidKEGroup
			continue
		}

		return resp, nil
	}
}

func proposalContainsKE(props []proposalSpec, groupID uint16) bool {
	for _, p := range props {
		if slices.Contains(p.kes, groupID) {
			return true
		}
	}
	return false
}

func probeIKEv1(ctx context.Context, dial model.DialFunc, natT bool) (bool, error) {
	spi := randomSPI()
	pkt := buildIKEv1MainMode(spi)
	rawResp, err := sendRecvUDP(ctx, dial, wrapNATTPacket(pkt, natT))
	if err != nil {
		return false, err
	}
	unwrapped, err := unwrapNATTPacket(rawResp, natT)
	if err != nil {
		return false, err
	}
	return isValidIKEv1Response(unwrapped, spi), nil
}

func sendRecvUDP(ctx context.Context, dial model.DialFunc, payload []byte) ([]byte, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	retry.ArmCtx(ctx, conn)
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, maxIKEPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func mergeResponseMeta(res *model.IKEResult, resp *ikev2Response) {
	if resp == nil {
		return
	}
	if resp.intermediateExch {
		res.IntermediateExchange = true
	}
	if resp.usePPK {
		res.UsePPK = true
	}
	for _, vid := range resp.vendorIDs {
		if vid != "" && !slices.Contains(res.VendorIDs, vid) {
			res.VendorIDs = append(res.VendorIDs, vid)
		}
	}
}

func recordProposalTransforms(res *model.IKEResult, prop *model.IKEProposalInfo) {
	if prop == nil {
		return
	}
	if prop.Encryption.ID != 0 {
		appendUniqueTransform(&res.SupportedEncryptions, prop.Encryption)
	}
	if prop.PRF != nil && prop.PRF.ID != 0 {
		appendUniqueTransform(&res.SupportedPRFs, *prop.PRF)
	}
	if prop.Integrity != nil && prop.Integrity.ID != 0 {
		appendUniqueTransform(&res.SupportedIntegrities, *prop.Integrity)
	}
	if prop.KeyExchange.ID != 0 {
		if prop.KeyExchange.IsPQC {
			appendUniqueTransform(&res.SupportedPQCKeyExchanges, prop.KeyExchange)
		} else {
			appendUniqueTransform(&res.SupportedKeyExchanges, prop.KeyExchange)
		}
	}
	for _, ake := range prop.AdditionalKE {
		if ake.IsPQC {
			appendUniqueTransform(&res.SupportedPQCKeyExchanges, ake)
		} else if ake.ID != 0 {
			appendUniqueTransform(&res.SupportedKeyExchanges, ake)
		}
	}
}

func appendUniqueTransform(dst *[]model.IKETransformInfo, item model.IKETransformInfo) {
	for _, existing := range *dst {
		if existing.ID == item.ID && existing.KeyBits == item.KeyBits && existing.Name == item.Name {
			return
		}
	}
	*dst = append(*dst, item)
}

func hasTransformName(list []model.IKETransformInfo, name string) bool {
	for _, item := range list {
		if item.Name == name {
			return true
		}
	}
	return false
}

func isTruncationErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, model.ErrProbeBudgetExceeded) || errors.Is(err, model.ErrCircuitOpen) {
		return true
	}
	if ctx.Err() != nil {
		return true
	}
	return false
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
	if errors.Is(err, errInvalidIKEPacket) {
		st, rs = model.StatusError, model.ReasonProbeError
	}
	return model.ProbeRecord{Stage: stage, Status: st, Reason: rs, Evidence: err.Error()}
}

func classifyIKEError(ctx context.Context, stage string, err error) *model.EndpointError {
	code := "dial_error"
	switch {
	case errors.Is(err, model.ErrCircuitOpen):
		code = "circuit_open"
	case errors.Is(err, errInvalidIKEPacket):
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
