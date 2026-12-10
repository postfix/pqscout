package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/postfix/pqscout/internal/certinspect"
	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls"
)

var _ model.Prober = (*Prober)(nil)

// Prober implements model.Prober using a linear 3-stage hybrid TLS pipeline.
type Prober struct {
	rootPool *x509.CertPool
	ehloHost string
}

// NewProber creates a new hybrid TLS/STARTTLS Prober.
func NewProber(rootPool *x509.CertPool, ehloHost string) *Prober {
	return &Prober{
		rootPool: rootPool,
		ehloHost: ehloHost,
	}
}

// Probe executes Stage 1 (crypto/tls handshake + cert capture), Stage 2 (TLS 1.3 NamedGroup enumeration),
// and Stage 3 (TLS 1.3-1.0 cipher suite enumeration) against target.
func (p *Prober) Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) {
	if out == nil {
		return
	}
	out.TLS = &model.TLSResult{
		StartTLSUsed: target.Protocol.IsSTARTTLS(),
	}

	if ok := p.runStage1(ctx, dial, target, out); !ok {
		return
	}

	needNonEmptyKeyShare, ok := p.runStage2(ctx, dial, target, out)
	if !ok {
		return
	}

	p.runStage3(ctx, dial, target, out, needNonEmptyKeyShare)
}

func (p *Prober) dialAndUpgrade(ctx context.Context, dial model.DialFunc, target model.Target) (net.Conn, string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, "tls_handshake", err
	}
	if target.Protocol.IsSTARTTLS() {
		if err := starttls.Upgrade(ctx, conn, target.Protocol, p.ehloHost); err != nil {
			_ = conn.Close()
			return nil, "starttls", err
		}
	}
	return conn, "", nil
}

func (p *Prober) runStage1(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) bool {
	conn, errStage, err := p.dialAndUpgrade(ctx, dial, target)
	if err != nil {
		if errors.Is(err, starttls.ErrSTARTTLSUnsupported) {
			supported := false
			out.TLS.StartTLSSupported = &supported
			return false
		}
		if errors.Is(err, starttls.ErrTransientThrottle) {
			out.Error = &model.EndpointError{
				Code:    "rate_limited",
				Stage:   "starttls",
				Message: err.Error(),
			}
			return false
		}
		out.Error = classifyStage1Error(err, errStage, ctx)
		return false
	}

	if target.Protocol.IsSTARTTLS() {
		supported := true
		out.TLS.StartTLSSupported = &supported
	}

	modernState, capturedCerts, modernErr := p.doGoTLSHandshake(ctx, conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         target.SNI,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
		},
	})

	if modernErr == nil {
		recordStage1State(out.TLS, modernState)
	} else if len(capturedCerts) == 0 && ctx.Err() == nil {
		// Retry once with TLS 1.0-1.3 and union of standard + insecure cipher suites.
		conn2, errStage2, dialErr2 := p.dialAndUpgrade(ctx, dial, target)
		if dialErr2 != nil {
			if errors.Is(dialErr2, starttls.ErrTransientThrottle) {
				out.Error = &model.EndpointError{
					Code:    "rate_limited",
					Stage:   "starttls",
					Message: dialErr2.Error(),
				}
				return false
			}
			if errors.Is(dialErr2, model.ErrCircuitOpen) || errors.Is(dialErr2, model.ErrProbeBudgetExceeded) {
				out.Error = classifyStage1Error(dialErr2, errStage2, ctx)
				return false
			}
			if isTransportTimeoutOrCancel(modernErr, ctx) && isTransportTimeoutOrCancel(dialErr2, ctx) {
				out.Error = classifyStage1Error(dialErr2, errStage2, ctx)
				return false
			}
		} else {
			legacyState, legacyCerts, legacyErr := p.doGoTLSHandshake(ctx, conn2, &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         target.SNI,
				MinVersion:         tls.VersionTLS10,
				CipherSuites:       allGoCipherSuites(),
			})
			if len(legacyCerts) > 0 {
				capturedCerts = legacyCerts
			}
			if legacyErr == nil {
				recordStage1State(out.TLS, legacyState)
			} else if len(capturedCerts) == 0 && isTransportTimeoutOrCancel(modernErr, ctx) && isTransportTimeoutOrCancel(legacyErr, ctx) {
				out.Error = classifyStage1Error(legacyErr, "tls_handshake", ctx)
				return false
			}
		}
	} else if len(capturedCerts) == 0 && ctx.Err() != nil {
		out.Error = classifyStage1Error(modernErr, "tls_handshake", ctx)
		return false
	}

	if len(capturedCerts) > 0 {
		populateCerts(out, capturedCerts, target.SNI, p.rootPool)
	} else {
		out.AppendWarning("tls_stage1_cert_unavailable")
	}
	return true
}

func (p *Prober) doGoTLSHandshake(ctx context.Context, conn net.Conn, cfg *tls.Config) (tls.ConnectionState, [][]byte, error) {
	var captured [][]byte
	clonedCfg := cfg.Clone()
	clonedCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		captured = cloneRawCerts(rawCerts)
		return nil
	}
	tlsConn := tls.Client(conn, clonedCfg)
	defer tlsConn.Close()

	err := tlsConn.HandshakeContext(ctx)
	state := tlsConn.ConnectionState()
	return state, captured, err
}

func recordStage1State(res *model.TLSResult, state tls.ConnectionState) {
	verName := VersionName(state.Version)
	res.NegotiatedVersion = verName
	res.NegotiatedCipher = CipherSuiteName(state.CipherSuite)
	if state.CurveID != 0 {
		res.NegotiatedGroup = NamedGroupName(uint16(state.CurveID))
	}
	if state.Version == tls.VersionTLS13 {
		pref := isStage1HybridCurve(uint16(state.CurveID))
		res.PQCKEXPreferred = &pref
		if state.CurveID != 0 {
			appendSupportedGroup(res, ToNamedGroupInfo(uint16(state.CurveID), verName, "handshake"))
		}
	}
	appendAcceptedVersion(res, verName)
	appendAcceptedCipher(res, ToCipherSuiteInfo(state.CipherSuite, verName))
}

func allGoCipherSuites() []uint16 {
	std := tls.CipherSuites()
	insec := tls.InsecureCipherSuites()
	seen := make(map[uint16]struct{}, len(std)+len(insec))
	out := make([]uint16, 0, len(std)+len(insec))
	for _, s := range std {
		if _, ok := seen[s.ID]; !ok {
			seen[s.ID] = struct{}{}
			out = append(out, s.ID)
		}
	}
	for _, s := range insec {
		if _, ok := seen[s.ID]; !ok {
			seen[s.ID] = struct{}{}
			out = append(out, s.ID)
		}
	}
	return out
}

func (p *Prober) runStage2(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) (bool, bool) {
	if out.TLS.NegotiatedVersion != "TLS 1.3" {
		// 1-probe TLS 1.3 check before enumerating groups.
		supported, ok := p.checkTLS13Supported(ctx, dial, target, out)
		if !ok {
			return false, false
		}
		if !supported {
			out.TLS.PQCGroupScanComplete = true
			return false, true
		}
	}

	needNonEmptyKeyShare := false
	batches := [][]uint16{pqcGroupBatchIDs, classicalGroupBatchIDs}
	for _, batch := range batches {
		if needNonEmptyKeyShare {
			if ok := p.probeGroupsNonEmptySingle(ctx, dial, target, out, batch); !ok {
				return true, false
			}
			continue
		}

		remaining := slices.Clone(batch)
		for len(remaining) > 0 {
			opts := HelloOptions{
				Version:           VersionTLS13,
				SNI:               target.SNI,
				CipherSuites:      tls13SuiteIDs,
				NamedGroups:       remaining,
				EmptyKeyShare:     true,
				IncludePQCSigAlgs: true,
			}
			resp, err := p.sendWireProbe(ctx, dial, target, opts, false)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				if isWireProtocolErr(err) {
					out.AppendWarning("tls_protocol_error")
					return needNonEmptyKeyShare, true
				}
				if reason, truncated := p.classifyProbeFailure(ctx, dial, target, out.TLS, err); truncated {
					markTLSTruncated(out, "tls_groups", reason)
					return needNonEmptyKeyShare, false
				}
				break
			}

			if resp.AlertLevel != 0 {
				// (1) On batched decode_error (50) or illegal_parameter (47) (or missing_extension 109),
				// retry with single-group empty key_share probes.
				if resp.AlertDesc == 50 || resp.AlertDesc == 47 || resp.AlertDesc == 109 {
					switched, ok := p.probeGroupsEmptySingle(ctx, dial, target, out, remaining)
					if switched {
						needNonEmptyKeyShare = true
					}
					if !ok {
						return needNonEmptyKeyShare, false
					}
				}
				break
			}

			if resp.HandshakeVersion != VersionTLS13 || resp.SelectedGroup == 0 {
				break
			}
			idx := slices.Index(remaining, resp.SelectedGroup)
			if idx < 0 {
				break
			}
			appendSupportedGroup(out.TLS, ToNamedGroupInfo(resp.SelectedGroup, "TLS 1.3", groupDetectionMode(resp)))
			remaining = slices.Delete(remaining, idx, idx+1)
		}
	}

	out.TLS.PQCGroupScanComplete = true
	return needNonEmptyKeyShare, true
}

func (p *Prober) checkTLS13Supported(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult) (supported bool, ok bool) {
	attempts := [][]uint16{
		allTLS13GroupIDs(),
		{0x001d, 0x0017},
	}
	for i, groups := range attempts {
		checkOpts := HelloOptions{
			Version:           VersionTLS13,
			SNI:               target.SNI,
			CipherSuites:      tls13SuiteIDs,
			NamedGroups:       groups,
			KeyShareGroup:     0x001d,
			IncludePQCSigAlgs: true,
		}
		resp, err := p.sendWireProbe(ctx, dial, target, checkOpts, false)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, true
			}
			if isWireProtocolErr(err) {
				out.AppendWarning("tls_protocol_error")
				return false, false
			}
			if reason, truncated := p.classifyProbeFailure(ctx, dial, target, out.TLS, err); truncated {
				markTLSTruncated(out, "tls_groups", reason)
				return false, false
			}
			return false, true
		}
		if resp.AlertLevel != 0 {
			if i == 0 && (resp.AlertDesc == 47 || resp.AlertDesc == 50) {
				continue
			}
			return false, true
		}
		return resp.HandshakeVersion == VersionTLS13, true
	}
	return false, true
}

func (p *Prober) probeGroupsEmptySingle(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult, groups []uint16) (bool, bool) {
	for i, g := range groups {
		opts := HelloOptions{
			Version:           VersionTLS13,
			SNI:               target.SNI,
			CipherSuites:      tls13SuiteIDs,
			NamedGroups:       []uint16{g},
			EmptyKeyShare:     true,
			IncludePQCSigAlgs: true,
		}
		resp, err := p.sendWireProbe(ctx, dial, target, opts, false)
		if err != nil {
			if errors.Is(err, io.EOF) {
				continue
			}
			if isWireProtocolErr(err) {
				out.AppendWarning("tls_protocol_error")
				return false, true
			}
			if reason, truncated := p.classifyProbeFailure(ctx, dial, target, out.TLS, err); truncated {
				markTLSTruncated(out, "tls_groups", reason)
				return false, false
			}
			continue
		}

		if resp.AlertLevel != 0 {
			// (2) Only if a single-group empty key_share probe returns illegal_parameter (47) or
			// missing_extension (109), switch to single-group non-empty ephemeral key_share probes.
			if resp.AlertDesc == 47 || resp.AlertDesc == 109 {
				ok := p.probeGroupsNonEmptySingle(ctx, dial, target, out, groups[i:])
				return true, ok
			}
			continue
		}

		if resp.HandshakeVersion == VersionTLS13 && resp.SelectedGroup == g {
			appendSupportedGroup(out.TLS, ToNamedGroupInfo(g, "TLS 1.3", groupDetectionMode(resp)))
		}
	}
	return false, true
}

func (p *Prober) probeGroupsNonEmptySingle(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult, groups []uint16) bool {
	for _, g := range groups {
		if !SupportsNonEmptyKeyShare(g) {
			out.AppendWarning("tls13_nonempty_keyshare_skipped_groups")
			continue
		}
		opts := HelloOptions{
			Version:           VersionTLS13,
			SNI:               target.SNI,
			CipherSuites:      tls13SuiteIDs,
			NamedGroups:       []uint16{g},
			KeyShareGroup:     g,
			IncludePQCSigAlgs: true,
		}
		resp, err := p.sendWireProbe(ctx, dial, target, opts, false)
		if err != nil {
			if errors.Is(err, io.EOF) {
				continue
			}
			if isWireProtocolErr(err) {
				out.AppendWarning("tls_protocol_error")
				return true
			}
			if reason, truncated := p.classifyProbeFailure(ctx, dial, target, out.TLS, err); truncated {
				markTLSTruncated(out, "tls_groups", reason)
				return false
			}
			continue
		}
		if resp.AlertLevel != 0 {
			continue
		}
		if resp.HandshakeVersion == VersionTLS13 && resp.SelectedGroup == g {
			appendSupportedGroup(out.TLS, ToNamedGroupInfo(g, "TLS 1.3", groupDetectionMode(resp)))
		}
	}
	return true
}

func (p *Prober) runStage3(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult, needNonEmptyKeyShare bool) {
	versions := []uint16{VersionTLS13, VersionTLS12, VersionTLS11, VersionTLS10}

	tls13Groups := discoveredTLS13GroupIDs(out.TLS)
	if len(tls13Groups) == 0 {
		tls13Groups = allTLS13GroupIDs()
	}

	for _, ver := range versions {
		verName := VersionName(ver)
		batches := CipherBatchesForVersion(ver)
		downgraded := false

		for _, batch := range batches {
			if downgraded {
				break
			}
			remaining := slices.Clone(batch)
			for len(remaining) > 0 {
				opts := HelloOptions{
					Version:      ver,
					SNI:          target.SNI,
					CipherSuites: remaining,
				}
				switch ver {
				case VersionTLS13:
					opts.NamedGroups = tls13Groups
					opts.IncludePQCSigAlgs = true
					if needNonEmptyKeyShare {
						if ks := firstKeyShareGroup(tls13Groups); ks != 0 {
							opts.KeyShareGroup = ks
						} else {
							opts.EmptyKeyShare = true
						}
					} else {
						opts.EmptyKeyShare = true
					}
				case VersionTLS12, VersionTLS11, VersionTLS10:
					opts.NamedGroups = classicalTLS1012CurveIDs
				}

				needCerts := ver <= VersionTLS12 && len(out.TLS.CertChain) == 0
				resp, err := p.sendWireProbe(ctx, dial, target, opts, needCerts)
				if err != nil {
					if errors.Is(err, io.EOF) {
						break
					}
					if isWireProtocolErr(err) {
						out.AppendWarning("tls_protocol_error")
						return
					}
					if reason, truncated := p.classifyProbeFailure(ctx, dial, target, out.TLS, err); truncated {
						markTLSTruncated(out, "tls_ciphers", reason)
						return
					}
					break
				}

				if resp.AlertLevel != 0 {
					break
				}
				// RFC 5246 §E.1 downgrade guard: negotiated version must match probed version.
				if resp.HandshakeVersion != ver {
					downgraded = true
					break
				}

				idx := slices.Index(remaining, resp.CipherSuite)
				if idx < 0 {
					break
				}

				appendAcceptedVersion(out.TLS, verName)
				appendAcceptedCipher(out.TLS, ToCipherSuiteInfo(resp.CipherSuite, verName))

				if needCerts && len(resp.RawCerts) > 0 && len(out.TLS.CertChain) == 0 {
					populateCerts(out, resp.RawCerts, target.SNI, p.rootPool)
				}

				remaining = slices.Delete(remaining, idx, idx+1)
			}
		}
	}

	out.TLS.CipherScanComplete = true
}

func (p *Prober) sendWireProbe(ctx context.Context, dial model.DialFunc, target model.Target, opts HelloOptions, needCerts bool) (ServerResponse, error) {
	helloBytes, err := BuildClientHello(opts)
	if err != nil {
		return ServerResponse{}, err
	}
	conn, _, err := p.dialAndUpgrade(ctx, dial, target)
	if err != nil {
		return ServerResponse{}, err
	}
	defer conn.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	if err := writeAll(conn, helloBytes); err != nil {
		return ServerResponse{}, err
	}
	return ReadServerResponse(conn, opts.Version, needCerts)
}

func (p *Prober) classifyProbeFailure(ctx context.Context, dial model.DialFunc, target model.Target, tlsRes *model.TLSResult, err error) (string, bool) {
	switch {
	case errors.Is(err, starttls.ErrTransientThrottle):
		return "rate_limited", true
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		return "probe_budget", true
	case errors.Is(err, model.ErrCircuitOpen):
		return "circuit_open", true
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) || isNetTimeout(err):
		return "target_timeout", true
	case isResetOrPipe(err):
		// Verify legacy RST vs mid-scan throttling using a baseline TLS 1.2/1.3 control probe.
		ctrlOpts := baselineControlHello(target.SNI, tlsRes)
		ctrlResp, ctrlErr := p.sendWireProbe(ctx, dial, target, ctrlOpts, false)
		if ctrlErr == nil && (ctrlResp.HandshakeVersion != 0 || ctrlResp.AlertLevel != 0) {
			return "", false
		}
		if errors.Is(ctrlErr, model.ErrProbeBudgetExceeded) {
			return "probe_budget", true
		}
		if errors.Is(ctrlErr, model.ErrCircuitOpen) {
			return "circuit_open", true
		}
		if errors.Is(ctrlErr, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) || isNetTimeout(ctrlErr) {
			return "target_timeout", true
		}
		return "rate_limited", true
	default:
		return "rate_limited", true
	}
}

func baselineControlHello(sni string, tlsRes *model.TLSResult) HelloOptions {
	if tlsRes != nil && (tlsRes.NegotiatedVersion == "TLS 1.3" || slices.Contains(tlsRes.AcceptedVersions, "TLS 1.3") || len(tlsRes.SupportedGroups) > 0) {
		return HelloOptions{
			Version:           VersionTLS13,
			SNI:               sni,
			CipherSuites:      []uint16{0x1301, 0x1302, 0x1303},
			NamedGroups:       []uint16{0x11ec, 0x001d, 0x0017, 0x0018},
			KeyShareGroup:     0x001d,
			IncludePQCSigAlgs: true,
		}
	}
	return HelloOptions{
		Version:      VersionTLS12,
		SNI:          sni,
		CipherSuites: []uint16{0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0x009c, 0x002f},
		NamedGroups:  classicalTLS1012CurveIDs,
	}
}

func markTLSTruncated(out *model.EndpointResult, stage, reason string) {
	out.ProbesTruncated = true
	out.TruncatedStage = stage
	out.TruncatedReason = reason
	out.AppendWarning("rate_limited_or_truncated")
}

func classifyStage1Error(err error, stage string, ctx context.Context) *model.EndpointError {
	if stage == "" {
		stage = "tls_handshake"
	}
	code := "protocol_error"
	switch {
	case errors.Is(err, model.ErrCircuitOpen):
		code = "circuit_open"
	case errors.Is(err, model.ErrProbeBudgetExceeded):
		code = "rate_limited"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.Canceled) || isNetTimeout(err):
		code = "timeout"
	default:
		var opErr *net.OpError
		if errors.As(err, &opErr) {
			code = "dial_error"
		}
	}
	return &model.EndpointError{
		Code:    code,
		Stage:   stage,
		Message: err.Error(),
	}
}

func populateCerts(out *model.EndpointResult, rawCerts [][]byte, serverName string, rootPool *x509.CertPool) {
	now := time.Now().UTC()
	chain := make([]model.CertInfo, 0, len(rawCerts))
	for i, der := range rawCerts {
		ci, err := certinspect.InspectDER(der, i, now)
		if err != nil {
			out.AppendWarning("tls_cert_parse_error")
			continue
		}
		chain = append(chain, ci)
	}
	out.TLS.CertChain = chain
	trust := certinspect.VerifyChain(rawCerts, serverName, rootPool, now)
	out.TLS.ChainTrust = &trust
}

func cloneRawCerts(rawCerts [][]byte) [][]byte {
	if len(rawCerts) == 0 {
		return nil
	}
	out := make([][]byte, len(rawCerts))
	for i, c := range rawCerts {
		out[i] = slices.Clone(c)
	}
	return out
}

func groupDetectionMode(resp ServerResponse) string {
	if resp.IsHRR {
		return "hrr"
	}
	return "server_hello"
}

func appendAcceptedVersion(res *model.TLSResult, version string) {
	if version == "" || slices.Contains(res.AcceptedVersions, version) {
		return
	}
	res.AcceptedVersions = append(res.AcceptedVersions, version)
}

func appendAcceptedCipher(res *model.TLSResult, info model.CipherSuiteInfo) {
	for _, existing := range res.AcceptedCiphers {
		if existing.ID == info.ID && existing.TLSVersion == info.TLSVersion {
			return
		}
	}
	res.AcceptedCiphers = append(res.AcceptedCiphers, info)
}

func appendSupportedGroup(res *model.TLSResult, info model.NamedGroupInfo) {
	for i, existing := range res.SupportedGroups {
		if existing.ID == info.ID && existing.TLSVersion == info.TLSVersion {
			if existing.DetectionMode != "handshake" && info.DetectionMode == "handshake" {
				res.SupportedGroups[i] = info
			}
			return
		}
	}
	res.SupportedGroups = append(res.SupportedGroups, info)
}

func discoveredTLS13GroupIDs(res *model.TLSResult) []uint16 {
	var out []uint16
	for _, g := range res.SupportedGroups {
		if g.TLSVersion == "TLS 1.3" && !slices.Contains(out, g.ID) {
			out = append(out, g.ID)
		}
	}
	return out
}

func firstKeyShareGroup(groups []uint16) uint16 {
	for _, g := range groups {
		if SupportsNonEmptyKeyShare(g) {
			return g
		}
	}
	return 0
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		data = data[n:]
		if err != nil {
			return err
		}
	}
	return nil
}

func isNetTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isTransportTimeoutOrCancel(err error, ctx context.Context) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || isNetTimeout(err) {
		return true
	}
	// Distinguish dial errors from TLS handshake alerts/EOF.
	msg := err.Error()
	if strings.Contains(msg, "tls:") || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func isResetOrPipe(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrUnexpectedEOF)
}

func isWireProtocolErr(err error) bool {
	return errors.Is(err, errRecordTooLarge) ||
		errors.Is(err, errHandshakeTooLarge) ||
		errors.Is(err, errMalformedTLS) ||
		errors.Is(err, errUnsupportedKeyShare)
}
