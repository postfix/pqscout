package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

const (
	OwnershipSelfManaged   = "self-managed"
	OwnershipCloudManaged  = "cloud-managed"
	OwnershipVendorManaged = "vendor-managed"
)

type endpointFindings struct {
	targetTLSGroup               string
	targetSSHKEX                 string
	targetIKEPQC                 string
	caIssuer                     string
	starttlsUnsupported          bool
	kexPass                      bool
	kexFail                      bool
	kexWarn                      bool
	pqcNotPreferred              bool
	purePQCRejected              bool
	deprecatedTLS                []string // e.g. SSL 3.0, TLS 1.0, TLS 1.1
	legacyTLS12Blocked           bool     // TLS 1.2 accepted when policy requires TLS 1.3
	missingTLS13                 bool
	weakTLSCiphers               []string
	hasOtherClassicalTLSDefects  bool
	certUntrusted                bool
	certExpired                  bool
	certWeakAuth                 bool
	leafCertExpiryCutoff         bool
	intermediateCertExpiryCutoff bool
	certIsPQC                    bool
	hasTLS12Fallback             bool
	sshWeakKEX                   bool
	sshWeakCiphersMACs           bool
	sshWeakHostKey               bool
	sshCertLifetime              bool
	ikev1Only                    bool
	ikev1Enabled                 bool
	ikeWeakParams                bool
	ikePPKOnly                   bool
	truncated                    bool
	isCompliant                  bool
}

func (f endpointFindings) hasTLSClassicalDefects() bool {
	return len(f.deprecatedTLS) > 0 || f.legacyTLS12Blocked || len(f.weakTLSCiphers) > 0 || f.missingTLS13 || f.hasOtherClassicalTLSDefects
}

// BuildRemediation produces a platform-, ownership-, and policy-tailored remediation
// action plan for an assessed endpoint result.
func BuildRemediation(ep model.EndpointResult, pol Policy) *model.RemediationPlan {
	priority := priorityFromRisk(ep)
	caNote := buildCANote(ep, pol)

	if !ep.HasData() {
		platform, ownership := classifyForError(ep)
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: ownership,
			Summary:   notGradedSummary(ep),
			Steps:     buildErrorSteps(ep),
			CANote:    caNote,
		}
	}

	findings := extractFindings(ep, pol)

	var plan *model.RemediationPlan
	if vendor, ok := detectVendorManaged(ep); ok {
		plan = buildVendorManagedPlan(ep, pol, priority, vendor, findings, caNote)
	} else if cloudPlatform, ok := detectCloudManaged(ep); ok {
		plan = buildCloudManagedPlan(ep, pol, priority, cloudPlatform, findings, caNote)
	} else {
		plan = buildSelfManagedPlan(ep, pol, priority, findings, caNote)
	}

	if ep.ProbesTruncated && plan != nil {
		plan.Steps = append([]string{buildTruncationStep(ep)}, plan.Steps...)
	}
	return plan
}

func buildTruncationStep(ep model.EndpointResult) string {
	var details []string
	if ep.TruncatedStage != "" {
		details = append(details, fmt.Sprintf("stage: %s", ep.TruncatedStage))
	}
	if ep.TruncatedReason != "" {
		details = append(details, fmt.Sprintf("reason: %s", ep.TruncatedReason))
	}
	detailClause := ""
	if len(details) > 0 {
		detailClause = fmt.Sprintf(" (%s)", strings.Join(details, ", "))
	}
	return fmt.Sprintf("Scan was truncated%s before all probes completed; re-scan this endpoint with higher `--timeout` or `--max-probes-per-host` to confirm PQC KEX support and full protocol/cipher coverage before applying edge/server policy changes.", detailClause)
}

// notGradedSummary describes why an endpoint without gradable data has no PQC plan.
func notGradedSummary(ep model.EndpointResult) string {
	if ep.Error != nil && ep.EffectiveClass() == model.ClassErrored {
		return fmt.Sprintf(
			"Scan failed during %s (%s): %s. Resolve network reachability or target configuration and re-scan.",
			ep.Error.Stage, ep.Error.Code, ep.Error.Message,
		)
	}
	detail := string(ep.EffectiveClass())
	if ep.Diagnostic != nil {
		detail = model.DiagnosticText(ep.EffectiveClass(), *ep.Diagnostic)
	}
	return fmt.Sprintf("Endpoint not graded (%s). Confirm the service, then re-scan if PQC readiness is needed.", detail)
}

func priorityFromRisk(ep model.EndpointResult) string {
	if !ep.HasData() {
		return "Info"
	}
	switch ep.Grade.Risk.Level {
	case model.RiskCritical:
		return "P0-Critical"
	case model.RiskHigh:
		return "P1-High"
	case model.RiskMedium:
		return "P2-Medium"
	case model.RiskLow:
		return "P3-Low"
	default:
		return "Info"
	}
}

func preferredTLSGroup(pol Policy) string {
	for _, g := range pol.KEX.ApprovedTLSGroups {
		if strings.Contains(g, "X25519") || strings.Contains(g, "SecP") {
			return g
		}
	}
	if len(pol.KEX.ApprovedTLSGroups) > 0 {
		return pol.KEX.ApprovedTLSGroups[0]
	}
	return "X25519MLKEM768"
}

func preferredSSHKEX(pol Policy) string {
	if len(pol.KEX.ApprovedSSHKEX) > 0 {
		return pol.KEX.ApprovedSSHKEX[0]
	}
	return "mlkem768x25519-sha256"
}

func preferredIKEPQC(pol Policy) string {
	if len(pol.KEX.ApprovedIKEPQC) > 0 {
		return pol.KEX.ApprovedIKEPQC[0]
	}
	return "ML-KEM-768"
}

func extractFindings(ep model.EndpointResult, pol Policy) endpointFindings {
	f := endpointFindings{
		targetTLSGroup: preferredTLSGroup(pol),
		targetSSHKEX:   preferredSSHKEX(pol),
		targetIKEPQC:   preferredIKEPQC(pol),
		truncated:      ep.ProbesTruncated,
		isCompliant:    ep.Grade.Overall == model.GradePass && !ep.ProbesTruncated,
	}

	f.kexPass = ep.Grade.KEXHNDL.Status == model.GradePass
	f.kexFail = ep.Grade.KEXHNDL.Status == model.GradeFail
	f.kexWarn = ep.Grade.KEXHNDL.Status == model.GradeWarn

	if ep.TLS != nil {
		t := ep.TLS
		f.caIssuer = strings.TrimSpace(t.CAIssuer)
		if f.caIssuer == "" && len(t.CertChain) > 1 {
			if t.CertChain[1].Subject != "" {
				f.caIssuer = strings.TrimSpace(t.CertChain[1].Subject)
			} else if t.CertChain[1].Issuer != "" {
				f.caIssuer = strings.TrimSpace(t.CertChain[1].Issuer)
			}
		}
		if f.caIssuer == "" && len(t.CertChain) > 0 {
			f.caIssuer = strings.TrimSpace(t.CertChain[0].Issuer)
		}
		if t.StartTLSUsed && t.StartTLSSupported != nil && !*t.StartTLSSupported {
			f.starttlsUnsupported = true
		}
		if t.PQCKEXPreferred != nil && !*t.PQCKEXPreferred && f.kexWarn {
			f.pqcNotPreferred = true
		}
		for _, r := range ep.Grade.KEXHNDL.Reasons {
			if strings.Contains(r, "requires hybrid") {
				f.purePQCRejected = true
			}
		}

		versions := t.AcceptedVersions
		if len(versions) == 0 && t.NegotiatedVersion != "" {
			versions = []string{t.NegotiatedVersion}
		}
		hasTLS13 := false
		for _, v := range versions {
			switch v {
			case "TLS 1.3":
				hasTLS13 = true
			case "SSL 3.0", "TLS 1.0", "TLS 1.1":
				if !slices.Contains(f.deprecatedTLS, v) {
					f.deprecatedTLS = append(f.deprecatedTLS, v)
				}
			case "TLS 1.2":
				f.hasTLS12Fallback = true
				if pol.ClassicalHygiene.MinTLSVersion == "TLS 1.3" {
					f.legacyTLS12Blocked = true
				}
			}
		}
		if t.CipherScanComplete && !hasTLS13 && len(versions) > 0 {
			f.missingTLS13 = true
		}

		for _, c := range t.AcceptedCiphers {
			if isWeakTLSCipher(c) && !slices.Contains(f.weakTLSCiphers, c.Name) {
				f.weakTLSCiphers = append(f.weakTLSCiphers, c.Name)
			}
		}
		for _, r := range ep.Grade.ClassicalHygiene.Reasons {
			if strings.Contains(r, "CBC") || strings.Contains(r, "static RSA") || strings.Contains(r, "not in policy allowlist") {
				f.hasOtherClassicalTLSDefects = true
			}
		}

		if len(t.CertChain) > 0 {
			leaf := t.CertChain[0]
			f.certIsPQC = leaf.IsPQCSignature && leaf.IsPQCPublicKey
		}
		warnCutoff, failCutoff := resolveCutoffs(pol.AuthLifetime)
		for _, c := range t.CertChain {
			isNonLeafRootCA := c.Position > 0 && c.IsCA && c.SelfSigned
			if isNonLeafRootCA {
				continue
			}
			isPurePQC := c.IsPQCSignature && c.IsPQCPublicKey
			if !isPurePQC && !c.NotAfter.IsZero() {
				exceedsFail := !failCutoff.IsZero() && !c.NotAfter.UTC().Before(failCutoff)
				exceedsWarn := !warnCutoff.IsZero() && !c.NotAfter.UTC().Before(warnCutoff)
				if exceedsFail || exceedsWarn {
					if c.Position == 0 {
						f.leafCertExpiryCutoff = true
					} else {
						f.intermediateCertExpiryCutoff = true
					}
				}
			}
		}
		if t.ChainTrust != nil {
			if !t.ChainTrust.Trusted || (t.ChainTrust.HostnameMatched != nil && !*t.ChainTrust.HostnameMatched) {
				f.certUntrusted = true
			}
			if t.ChainTrust.Expired || t.ChainTrust.NotYetValid {
				f.certExpired = true
			}
		}
		for _, r := range ep.Grade.AuthLifetime.Reasons {
			switch {
			case strings.Contains(r, "expired"), strings.Contains(r, "not yet valid"):
				f.certExpired = true
			case strings.Contains(r, "untrusted"), strings.Contains(r, "self-signed"), strings.Contains(r, "hostname does not match"):
				f.certUntrusted = true
			case strings.Contains(r, "weak signature"), strings.Contains(r, "minimum"), strings.Contains(r, "recommended"), strings.Contains(r, "not permitted"), strings.Contains(r, "deprecated DSA"):
				f.certWeakAuth = true
			case strings.Contains(r, "policy fail cutoff"), strings.Contains(r, "policy warn cutoff"):
				if strings.HasPrefix(r, "cert[0] ") {
					f.leafCertExpiryCutoff = true
				} else if strings.HasPrefix(r, "cert[") {
					f.intermediateCertExpiryCutoff = true
				} else if !f.leafCertExpiryCutoff && !f.intermediateCertExpiryCutoff {
					f.leafCertExpiryCutoff = true
				}
			}
		}
	}

	if ep.SSH != nil {
		for _, r := range ep.Grade.ClassicalHygiene.Reasons {
			if strings.Contains(r, "weak SSH KEX") {
				f.sshWeakKEX = true
			}
			if strings.Contains(r, "cipher") || strings.Contains(r, "MAC") {
				f.sshWeakCiphersMACs = true
			}
		}
		for _, r := range ep.Grade.AuthLifetime.Reasons {
			if strings.Contains(r, "SHA-1") || strings.Contains(r, "minimum") || strings.Contains(r, "recommended") || strings.Contains(r, "DSA") || strings.Contains(r, "not permitted") {
				f.sshWeakHostKey = true
			}
			if strings.Contains(r, "expires") || strings.Contains(r, "unbounded lifetime") || strings.Contains(r, "expired") {
				f.sshCertLifetime = true
			}
		}
	}

	if ep.IKE != nil {
		f.ikev1Only = !ep.IKE.IKEv2Supported && ep.IKE.IKEv1Supported
		f.ikev1Enabled = ep.IKE.IKEv2Supported && ep.IKE.IKEv1Supported
		for _, r := range ep.Grade.KEXHNDL.Reasons {
			if strings.Contains(r, "RFC 8784 PPK") {
				f.ikePPKOnly = true
			}
		}
		if ep.Grade.ClassicalHygiene.Status == model.GradeFail || ep.Grade.ClassicalHygiene.Status == model.GradeWarn {
			f.ikeWeakParams = true
		}
	}

	return f
}

func classifyForError(ep model.EndpointResult) (string, string) {
	if vendor, ok := detectVendorManaged(ep); ok {
		return vendorPlatformName(ep, vendor), OwnershipVendorManaged
	}
	if cloudPlatform, ok := detectCloudManaged(ep); ok {
		return cloudPlatform, OwnershipCloudManaged
	}
	switch {
	case ep.Target.Protocol == model.ProtocolSSH:
		return "SSH", OwnershipSelfManaged
	case ep.Target.Protocol.IsIKE():
		return "IPsec / IKEv2", OwnershipSelfManaged
	case ep.Target.Protocol.IsOpenVPN():
		return "OpenVPN", OwnershipSelfManaged
	case ep.Target.Protocol.IsDTLS():
		return "DTLS", OwnershipSelfManaged
	case ep.Target.Protocol.IsQUIC():
		return "QUIC / HTTP3", OwnershipSelfManaged
	case ep.Target.Protocol.IsSTARTTLS():
		return strings.ToUpper(string(ep.Target.Protocol)) + " STARTTLS", OwnershipSelfManaged
	default:
		return "TLS (Unreachable)", OwnershipSelfManaged
	}
}

func buildErrorSteps(ep model.EndpointResult) []string {
	targetDesc := ep.Target.Host
	if ep.Target.SNI != "" && ep.Target.SNI != ep.Target.Host {
		targetDesc = fmt.Sprintf("%s (SNI %s)", ep.Target.Host, ep.Target.SNI)
	}
	last := model.EndpointError{Code: string(ep.EffectiveClass())}
	if ep.Error != nil {
		last = *ep.Error
	}
	return []string{
		fmt.Sprintf("Verify DNS resolution, firewall rules, and network reachability to %s on %s port %d (last error: %s @ %s: %s).",
			targetDesc, ep.Target.Protocol.TransportNetwork(), ep.Target.Port, last.Code, last.Stage, last.Message),
		"Confirm the target service is listening, expects the configured protocol/SNI, and is not rate-limiting or dropping scanner handshakes.",
		"If the endpoint is behind an internal VPN, jump host, or strict ACL, run pqscout from an authorized vantage point or pass --ca-bundle / --dns-servers as needed.",
		"Re-scan the endpoint with adjusted timing (e.g., --timeout 10s --target-timeout 60s --per-host-delay 100ms) once connectivity is confirmed.",
	}
}

type saasVendor struct {
	platform     string
	vendorName   string
	hostSuffixes []string
	exactHosts   []string
	serverTerms  []string
}

var saasVendors = []saasVendor{
	{
		platform:     "GitHub Pages / SaaS",
		vendorName:   "GitHub",
		hostSuffixes: []string{".github.com", ".github.io", ".githubusercontent.com", ".githubassets.com"},
		exactHosts:   []string{"github.com"},
		serverTerms:  []string{"github.com"},
	},
	{
		platform:     "Salesforce",
		vendorName:   "Salesforce",
		hostSuffixes: []string{".salesforce.com", ".force.com", ".salesforceliveagent.com", ".sfdcstatic.com"},
		exactHosts:   []string{"salesforce.com"},
		serverTerms:  []string{"salesforce", "sfdcedge"},
	},
	{
		platform:     "Zendesk",
		vendorName:   "Zendesk",
		hostSuffixes: []string{".zendesk.com", ".zdassets.com"},
		exactHosts:   []string{"zendesk.com"},
		serverTerms:  []string{"zendesk"},
	},
	{
		platform:     "HubSpot",
		vendorName:   "HubSpot",
		hostSuffixes: []string{".hubspot.com", ".hs-sites.com", ".hubspotemail.net", ".hubspotusercontent.com"},
		exactHosts:   []string{"hubspot.com"},
		serverTerms:  []string{"hubspot"},
	},
	{
		platform:     "Atlassian",
		vendorName:   "Atlassian",
		hostSuffixes: []string{".atlassian.com", ".atlassian.net", ".jira.com", ".bitbucket.org", ".trello.com", ".statuspage.io"},
		exactHosts:   []string{"atlassian.com", "bitbucket.org", "trello.com"},
		serverTerms:  []string{"atlassianproxy", "atlassian"},
	},
	{
		platform:     "ServiceNow",
		vendorName:   "ServiceNow",
		hostSuffixes: []string{".service-now.com", ".servicenow.com"},
		exactHosts:   []string{"servicenow.com"},
		serverTerms:  []string{"servicenow"},
	},
	{
		platform:     "Shopify",
		vendorName:   "Shopify",
		hostSuffixes: []string{".shopify.com", ".myshopify.com", ".shopifycdn.com"},
		exactHosts:   []string{"shopify.com"},
		serverTerms:  []string{"shopify"},
	},
	{
		platform:     "Squarespace",
		vendorName:   "Squarespace",
		hostSuffixes: []string{".squarespace.com", ".squarespace-dns.com", ".sqsp.net"},
		exactHosts:   []string{"squarespace.com"},
		serverTerms:  []string{"squarespace"},
	},
	{
		platform:     "Wix",
		vendorName:   "Wix",
		hostSuffixes: []string{".wix.com", ".wixsite.com", ".wixstatic.com", ".parastorage.com"},
		exactHosts:   []string{"wix.com"},
		serverTerms:  []string{"pepyaka", "wix"},
	},
	{
		platform:     "Netlify",
		vendorName:   "Netlify",
		hostSuffixes: []string{".netlify.app", ".netlify.com"},
		exactHosts:   []string{"netlify.com"},
		serverTerms:  []string{"netlify"},
	},
	{
		platform:     "Vercel",
		vendorName:   "Vercel",
		hostSuffixes: []string{".vercel.app", ".vercel.com", ".now.sh"},
		exactHosts:   []string{"vercel.com"},
		serverTerms:  []string{"vercel"},
	},
	{
		platform:     "Heroku",
		vendorName:   "Heroku",
		hostSuffixes: []string{".herokuapp.com", ".herokucdn.com", ".herokudns.com"},
		exactHosts:   []string{"heroku.com"},
		serverTerms:  []string{"vegur", "heroku"},
	},
	{
		platform:     "Okta",
		vendorName:   "Okta",
		hostSuffixes: []string{".okta.com", ".oktapreview.com", ".okta-emea.com"},
		exactHosts:   []string{"okta.com"},
		serverTerms:  []string{"okta"},
	},
	{
		platform:     "Auth0",
		vendorName:   "Auth0 (Okta)",
		hostSuffixes: []string{".auth0.com"},
		exactHosts:   []string{"auth0.com"},
		serverTerms:  []string{"auth0"},
	},
	{
		platform:     "Workday",
		vendorName:   "Workday",
		hostSuffixes: []string{".workday.com", ".myworkday.com", ".myworkdayjobs.com"},
		exactHosts:   []string{"workday.com"},
		serverTerms:  []string{"workday"},
	},
	{
		platform:     "DocuSign",
		vendorName:   "DocuSign",
		hostSuffixes: []string{".docusign.com", ".docusign.net"},
		exactHosts:   []string{"docusign.com", "docusign.net"},
		serverTerms:  []string{"docusign"},
	},
	{
		platform:     "SendGrid",
		vendorName:   "Twilio SendGrid",
		hostSuffixes: []string{".sendgrid.net", ".sendgrid.com"},
		exactHosts:   []string{"sendgrid.com"},
		serverTerms:  []string{"sendgrid"},
	},
	{
		platform:     "Mailgun",
		vendorName:   "Mailgun",
		hostSuffixes: []string{".mailgun.org", ".mailgun.com"},
		exactHosts:   []string{"mailgun.com"},
		serverTerms:  []string{"mailgun"},
	},
	{
		platform:     "Mimecast",
		vendorName:   "Mimecast",
		hostSuffixes: []string{".mimecast.com", ".mimecast-offshore.com"},
		exactHosts:   []string{"mimecast.com"},
		serverTerms:  []string{"mimecast"},
	},
	{
		platform:     "Proofpoint",
		vendorName:   "Proofpoint",
		hostSuffixes: []string{".pphosted.com", ".proofpoint.com"},
		exactHosts:   []string{"proofpoint.com"},
		serverTerms:  []string{"proofpoint"},
	},
	{
		platform:     "Google Workspace",
		vendorName:   "Google Workspace",
		hostSuffixes: []string{".l.google.com", ".workspace.google.com"},
		exactHosts:   []string{"mail.google.com", "workspace.google.com", "accounts.google.com", "calendar.google.com", "drive.google.com", "docs.google.com", "smtp.gmail.com", "imap.gmail.com", "pop.gmail.com"},
		serverTerms:  []string{"gws", "esf"},
	},
	{
		platform:     "Microsoft 365 / Office 365",
		vendorName:   "Microsoft 365",
		hostSuffixes: []string{".office365.com", ".office.com", ".outlook.com", ".protection.outlook.com", ".sharepoint.com", ".microsoftonline.com", ".teams.microsoft.com"},
		exactHosts:   []string{"office365.com", "outlook.com", "login.microsoftonline.com"},
	},
}

func detectVendorManaged(ep model.EndpointResult) (saasVendor, bool) {
	srvLower := strings.ToLower(strings.TrimSpace(ep.Server))
	hosts := []string{
		strings.TrimRight(strings.ToLower(strings.TrimSpace(ep.Target.SNI)), "."),
		strings.TrimRight(strings.ToLower(strings.TrimSpace(ep.Target.Host)), "."),
	}

	for _, v := range saasVendors {
		if srvLower != "" {
			for _, term := range v.serverTerms {
				if matchesServerToken(srvLower, term) {
					return v, true
				}
			}
		}
		for _, h := range hosts {
			if h == "" {
				continue
			}
			for _, exact := range v.exactHosts {
				if h == exact {
					return v, true
				}
			}
			for _, suf := range v.hostSuffixes {
				if strings.HasSuffix(h, suf) {
					return v, true
				}
			}
		}
	}
	return saasVendor{}, false
}

func matchesServerToken(srvLower, token string) bool {
	if srvLower == token {
		return true
	}
	for _, sep := range []string{"/", " ", "-", "("} {
		if strings.HasPrefix(srvLower, token+sep) {
			return true
		}
	}
	return false
}

func vendorPlatformName(ep model.EndpointResult, vendor saasVendor) string {
	if ep.Target.Protocol == model.ProtocolSSH || ep.SSH != nil {
		return vendor.vendorName + " (SSH)"
	}
	return vendor.platform
}

func buildVendorManagedPlan(ep model.EndpointResult, pol Policy, priority string, vendor saasVendor, f endpointFindings, caNote string) *model.RemediationPlan {
	platform := vendorPlatformName(ep, vendor)
	if ep.Target.Protocol == model.ProtocolSSH || ep.SSH != nil {
		return buildVendorManagedSSHPlan(ep, pol, priority, vendor, platform, f)
	}

	var defectNotes []string
	if len(f.deprecatedTLS) > 0 {
		defectNotes = append(defectNotes, fmt.Sprintf("deprecated protocol(s): %s", strings.Join(f.deprecatedTLS, ", ")))
	}
	if f.legacyTLS12Blocked {
		defectNotes = append(defectNotes, "TLS 1.2 (policy requires TLS 1.3 only)")
	}
	if len(f.weakTLSCiphers) > 0 {
		defectNotes = append(defectNotes, fmt.Sprintf("weak cipher(s): %s", strings.Join(f.weakTLSCiphers, ", ")))
	}
	if f.starttlsUnsupported {
		defectNotes = append(defectNotes, "missing STARTTLS encryption")
	}
	if f.certExpired || f.certUntrusted {
		defectNotes = append(defectNotes, "expired, untrusted, or hostname-mismatched certificate chain")
	}
	if f.certWeakAuth {
		defectNotes = append(defectNotes, "weak leaf certificate key/signature parameters")
	}
	if f.leafCertExpiryCutoff {
		defectNotes = append(defectNotes, fmt.Sprintf("leaf certificate expiring after policy cutoffs (warn: %s, fail: %s)", pol.AuthLifetime.WarnExpiryAfter, pol.AuthLifetime.FailExpiryAfter))
	}
	if f.intermediateCertExpiryCutoff {
		defectNotes = append(defectNotes, fmt.Sprintf("intermediate/CA certificate expiring after policy cutoffs (warn: %s, fail: %s)", pol.AuthLifetime.WarnExpiryAfter, pol.AuthLifetime.FailExpiryAfter))
	}

	targetName := ep.Target.SNI
	if targetName == "" {
		targetName = ep.Target.Host
	}

	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipVendorManaged,
			Summary:   fmt.Sprintf("%s endpoint %s currently satisfies policy %q PQC KEX requirements; confirm vendor roadmap for ML-DSA certificate transition.", platform, targetName, pol.Name),
			Steps: []string{
				fmt.Sprintf("Verify service ownership, tenant ID, and vendor support contract for %s (%s).", targetName, platform),
				fmt.Sprintf("Confirm with %s support that PQC key exchange remains active and request an ML-DSA (FIPS 204) PQC certificate roadmap.", vendor.vendorName),
				fmt.Sprintf("If %s uses a custom domain CNAME behind an organization-controlled CDN/WAF, check whether TLS terminates at your edge or directly on %s.", targetName, vendor.vendorName),
				"Record the vendor's target SLA/ETA in your PQC migration register and re-scan periodically with pqscout.",
			},
			VendorContact: fmt.Sprintf("PQC key exchange is already active on %s; confirm with %s support that PQC KEX remains enabled and request %s's ML-DSA (FIPS 204) PQC certificate roadmap and target deployment date.", targetName, vendor.vendorName, vendor.vendorName),
			CANote:        caNote,
		}
	}

	if f.kexPass {
		defectClause := "remediating any remaining flagged TLS or certificate findings"
		ticketDefects := "remaining flagged TLS/certificate findings"
		if len(defectNotes) > 0 {
			joined := strings.Join(defectNotes, " and ")
			defectClause = fmt.Sprintf("disabling/remediating the flagged %s", joined)
			ticketDefects = joined
		}
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipVendorManaged,
			Summary:   fmt.Sprintf("%s endpoint %s already has PQC key exchange active under policy %q; escalate to %s support to remediate remaining TLS/auth findings.", platform, targetName, pol.Name, vendor.vendorName),
			Steps: []string{
				fmt.Sprintf("Verify service ownership, tenant ID, and vendor support contract for %s (%s).", targetName, platform),
				fmt.Sprintf("Submit a security/support ticket to %s attaching the pqscout JSON findings, noting that PQC key exchange is already active and requesting remediation of the flagged defects (%s) plus an ML-DSA PQC certificate timeline.", vendor.vendorName, ticketDefects),
				fmt.Sprintf("If %s uses a custom domain CNAME behind an organization-controlled CDN/WAF, check whether TLS terminates at your edge (remediable in your CDN) or directly on %s.", targetName, vendor.vendorName),
				"Record the vendor's target SLA/ETA in your PQC migration register and re-scan with pqscout after vendor rollout.",
			},
			VendorContact: fmt.Sprintf("PQC key exchange is already active on %s; open a security/support ticket with %s requesting: (1) %s, and (2) %s's ML-DSA (FIPS 204) PQC certificate roadmap and target deployment date.", targetName, vendor.vendorName, defectClause, vendor.vendorName),
			CANote:        caNote,
		}
	}

	deprecatedClause := "disabling any legacy TLS 1.0/1.1 or weak cipher suites if enabled"
	if len(defectNotes) > 0 {
		deprecatedClause = fmt.Sprintf("disabling/remediating the flagged %s", strings.Join(defectNotes, " and "))
	}

	vendorContact := fmt.Sprintf(
		"Open a security/support ticket with %s requesting: (1) TLS 1.3 with policy-approved hybrid PQC key exchange (%s for policy %q), (2) %s, and (3) %s's ML-DSA (FIPS 204) PQC certificate roadmap and target deployment date.",
		vendor.vendorName, f.targetTLSGroup, pol.Name, deprecatedClause, vendor.vendorName,
	)

	summary := fmt.Sprintf("Third-party SaaS endpoint (%s) is vendor-managed; escalate to %s support to enable TLS 1.3 with %s and remediate flagged TLS/auth gaps.", platform, vendor.vendorName, f.targetTLSGroup)

	steps := []string{
		fmt.Sprintf("Verify service ownership, tenant ID, and vendor support contract for %s (%s).", targetName, platform),
		fmt.Sprintf("Submit a security/support ticket to %s attaching the pqscout JSON findings and requesting TLS 1.3 + %s support, remediation of flagged defects, and an ML-DSA PQC certificate timeline.", vendor.vendorName, f.targetTLSGroup),
		fmt.Sprintf("If %s uses a custom domain CNAME behind an organization-controlled CDN/WAF, check whether TLS terminates at your edge (remediable in your CDN) or directly on %s.", targetName, vendor.vendorName),
		"Record the vendor's target SLA/ETA in your PQC migration register and re-scan with pqscout after vendor rollout (or evaluate PQC-capable alternatives if no roadmap is provided).",
	}

	return &model.RemediationPlan{
		Priority:      priority,
		Platform:      platform,
		Ownership:     OwnershipVendorManaged,
		Summary:       summary,
		Steps:         steps,
		VendorContact: vendorContact,
		CANote:        caNote,
	}
}

func buildVendorManagedSSHPlan(ep model.EndpointResult, pol Policy, priority string, vendor saasVendor, platform string, f endpointFindings) *model.RemediationPlan {
	targetName := ep.Target.Host
	if targetName == "" {
		targetName = ep.Target.SNI
	}

	var sshDefects []string
	var weakHostAlgs []string
	if ep.SSH != nil {
		for _, alg := range ep.SSH.HostKeyAlgorithms {
			if isWeakSSHSigAlg(alg) {
				weakHostAlgs = append(weakHostAlgs, alg)
			}
		}
	}
	if f.sshWeakHostKey {
		if len(weakHostAlgs) > 0 {
			sshDefects = append(sshDefects, fmt.Sprintf("legacy/weak SSH host key algorithm(s): %s", strings.Join(weakHostAlgs, ", ")))
		} else {
			sshDefects = append(sshDefects, "weak SSH host key algorithm(s)")
		}
	}
	if f.sshWeakKEX {
		sshDefects = append(sshDefects, "weak classical SSH KEX algorithms")
	}
	if f.sshWeakCiphersMACs {
		sshDefects = append(sshDefects, "weak SSH ciphers or MACs")
	}
	if f.sshCertLifetime {
		sshDefects = append(sshDefects, "unbounded or expired SSH host certificate lifetimes")
	}

	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipVendorManaged,
			Summary:   fmt.Sprintf("%s endpoint %s already satisfies policy %q PQC SSH KEX (%s) and classical hygiene requirements; confirm vendor roadmap for standardized PQC SSH host keys.", platform, targetName, pol.Name, f.targetSSHKEX),
			Steps: []string{
				fmt.Sprintf("Verify service ownership, organization account, and vendor support contract for %s (%s).", targetName, platform),
				fmt.Sprintf("Confirm %s retains policy-approved PQC SSH KEX (%s) and strong AEAD ciphers/host keys.", vendor.vendorName, f.targetSSHKEX),
				"Re-scan periodically with pqscout and track vendor announcements for standardized PQC SSH host key algorithms.",
			},
			VendorContact: fmt.Sprintf("PQC SSH key exchange (%s) is already active on %s; confirm with %s support that it remains enabled and inquire about %s's roadmap for standardized PQC SSH host key algorithms.", f.targetSSHKEX, targetName, vendor.vendorName, vendor.vendorName),
		}
	}

	if f.kexPass {
		defectClause := "any remaining flagged SSH host-key or algorithm findings"
		if len(sshDefects) > 0 {
			defectClause = strings.Join(sshDefects, "; ")
		}
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipVendorManaged,
			Summary:   fmt.Sprintf("%s endpoint %s already has PQC SSH key exchange active under policy %q; escalate to %s support to remediate flagged SSH defects (%s).", platform, targetName, pol.Name, vendor.vendorName, defectClause),
			Steps: []string{
				fmt.Sprintf("Verify service ownership, organization account, and vendor support contract for %s (%s).", targetName, platform),
				fmt.Sprintf("Submit a security/support ticket to %s attaching the pqscout JSON findings, noting that PQC SSH key exchange is already active and requesting removal/remediation of the flagged SSH defects (%s).", vendor.vendorName, defectClause),
				"Record the vendor's target SLA/ETA in your migration register and re-scan with pqscout after vendor rollout.",
			},
			VendorContact: fmt.Sprintf("PQC SSH key exchange is already active on %s; open a security/support ticket with %s requesting: (1) removal/remediation of the flagged %s, and (2) %s's roadmap for standardized PQC SSH host key algorithms.", targetName, vendor.vendorName, defectClause, vendor.vendorName),
		}
	}

	defectClause := "removing any legacy ssh-rsa host keys or weak SSH ciphers/MACs if enabled"
	if len(sshDefects) > 0 {
		defectClause = fmt.Sprintf("remediating the flagged %s", strings.Join(sshDefects, "; "))
	}
	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  platform,
		Ownership: OwnershipVendorManaged,
		Summary:   fmt.Sprintf("Third-party SSH endpoint (%s) is vendor-managed; escalate to %s support to enable PQC SSH KEX (%s) and remediate flagged SSH gaps.", platform, vendor.vendorName, f.targetSSHKEX),
		Steps: []string{
			fmt.Sprintf("Verify service ownership, organization account, and vendor support contract for %s (%s).", targetName, platform),
			fmt.Sprintf("Submit a security/support ticket to %s attaching the pqscout JSON findings and requesting approved PQC SSH KEX (%s) support, %s, and a PQC SSH host key roadmap.", vendor.vendorName, f.targetSSHKEX, defectClause),
			"Record the vendor's target SLA/ETA in your PQC migration register and re-scan with pqscout after vendor rollout (or evaluate PQC-capable alternatives if no roadmap is provided).",
		},
		VendorContact: fmt.Sprintf("Open a security/support ticket with %s requesting: (1) policy-approved PQC SSH key exchange (%s for policy %q), (2) %s, and (3) %s's roadmap for standardized PQC SSH host key algorithms.", vendor.vendorName, f.targetSSHKEX, pol.Name, defectClause, vendor.vendorName),
	}
}

func detectCloudManaged(ep model.EndpointResult) (string, bool) {
	prov := strings.TrimSpace(ep.CloudProvider)
	srvLower := strings.ToLower(strings.TrimSpace(ep.Server))
	isWebTransport := ep.Target.Protocol == model.ProtocolTLS || ep.Target.Protocol == model.ProtocolQUIC

	// Edge/CDN/WAF/LB services terminate TLS regardless of leaked origin Server header.
	switch prov {
	case "Cloudflare (CDN/WAF)", "Cloudflare":
		return "Cloudflare (CDN/WAF)", true
	case "Cloudflare (Zero Trust Access)", "Cloudflare (Zero Trust Tunnel)", "Cloudflare (Zero Trust Gateway)":
		return prov, true
	case "AWS (CloudFront)", "AWS (ALB/ELB)", "AWS (API Gateway)", "AWS (Global Accelerator)", "AWS (S3)":
		return prov, true
	case "GCP (Cloud LB / GKE Gateway)", "GCP (Cloud Run / GFE)", "GCP (Cloud LB / IAP)":
		return prov, true
	case "Azure (Front Door)", "Azure (CDN)":
		return prov, true
	case "Fastly", "Akamai", "Imperva", "Sucuri":
		if isWebTransport {
			return prov, true
		}
	}

	// Infer edge service from HTTP Server banner if CloudProvider was not enriched.
	if prov == "" && isWebTransport {
		switch {
		case srvLower == "cloudflare":
			return "Cloudflare (CDN/WAF)", true
		case srvLower == "cloudfront":
			return "AWS (CloudFront)", true
		case strings.HasPrefix(srvLower, "awselb"):
			return "AWS (ALB/ELB)", true
		case srvLower == "google frontend":
			return "GCP (Cloud Run / GFE)", true
		}
	}

	// Generic IaaS (EC2, GCP, Azure, DigitalOcean, Oracle Cloud): only classify as cloud-managed
	// for TLS/QUIC when no specific self-managed origin web server banner was observed.
	if isWebTransport && !hasKnownSelfManagedWebServer(srvLower) {
		switch prov {
		case "AWS (EC2)", "AWS":
			return prov, true
		case "GCP", "GCP / Google", "GCP / Google Frontend":
			return "GCP", true
		case "Azure", "DigitalOcean", "Oracle Cloud":
			return prov, true
		}
	}

	return "", false
}

func hasKnownSelfManagedWebServer(srvLower string) bool {
	for _, token := range []string{
		"nginx", "openresty", "apache", "httpd", "envoy", "haproxy",
		"caddy", "microsoft-iis", "iis/", "uvicorn", "gunicorn",
		"tomcat", "apache-coyote", "jetty", "litespeed",
	} {
		if strings.Contains(srvLower, token) {
			return true
		}
	}
	return false
}

func buildCloudManagedPlan(ep model.EndpointResult, pol Policy, priority, platform string, f endpointFindings, caNote string) *model.RemediationPlan {
	var steps []string
	var summary string

	switch {
	case strings.HasPrefix(platform, "Cloudflare (Zero Trust"):
		summary, steps = buildCloudflareZeroTrustSteps(platform, pol, f)
	case strings.HasPrefix(platform, "Cloudflare"):
		summary, steps = buildCloudflareCDNSteps(pol, f)
	case platform == "AWS (CloudFront)":
		summary, steps = buildAWSCloudFrontSteps(pol, f)
	case platform == "AWS (ALB/ELB)":
		summary, steps = buildAWSALBSteps(pol, f)
	case platform == "AWS (API Gateway)":
		summary, steps = buildAWSAPIGatewaySteps(pol, f)
	case platform == "AWS (Global Accelerator)":
		summary, steps = buildAWSGlobalAccelSteps(pol, f)
	case strings.HasPrefix(platform, "AWS"):
		summary, steps = buildAWSEC2Steps(platform, pol, f)
	case strings.HasPrefix(platform, "GCP"):
		summary, steps = buildGCPSteps(platform, pol, f)
	case strings.HasPrefix(platform, "Azure"):
		summary, steps = buildAzureSteps(platform, pol, f)
	case platform == "Fastly":
		summary, steps = buildFastlySteps(pol, f)
	case platform == "Akamai", platform == "Imperva", platform == "Sucuri":
		summary, steps = buildManagedWAFSteps(platform, pol, f)
	default:
		summary, steps = buildGenericCloudSteps(platform, pol, f)
	}

	steps = appendCommonTLSSteps(steps, pol, f)
	steps = append(steps, "Re-run pqscout against this endpoint to confirm policy compliance after edge/load-balancer changes propagate.")

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  platform,
		Ownership: OwnershipCloudManaged,
		Summary:   summary,
		Steps:     steps,
		CANote:    caNote,
	}
}

func buildCloudflareCDNSteps(pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain Cloudflare (CDN/WAF) TLS 1.3 and %s post-quantum configuration under policy %q.", f.targetTLSGroup, pol.Name),
			[]string{
				fmt.Sprintf("Verify in Cloudflare Dashboard -> SSL/TLS -> Edge Certificates that TLS 1.3 and Post-Quantum Key Agreement (%s) remain enabled.", f.targetTLSGroup),
				"Keep SSL/TLS encryption mode set to Full (Strict) and ensure origin servers also rotate toward PQC-ready TLS stacks.",
			}
	}
	minTLSStep := "In Cloudflare Dashboard -> SSL/TLS -> Edge Certificates, set Minimum TLS Version to TLS 1.2 (or TLS 1.3) to disable deprecated TLS 1.0/1.1 and weak legacy ciphers."
	if pol.ClassicalHygiene.MinTLSVersion == "TLS 1.3" {
		minTLSStep = "In Cloudflare Dashboard -> SSL/TLS -> Edge Certificates, set Minimum TLS Version to TLS 1.3 to disable deprecated TLS 1.0/1.1, TLS 1.2 fallback, and weak legacy ciphers."
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, minTLSStep)
		}
		return fmt.Sprintf("PQC key exchange is already active on Cloudflare (CDN/WAF); remediate the remaining TLS, certificate, or scan findings under policy %q.", pol.Name), steps
	}
	var steps []string
	if f.kexFail || f.kexWarn || f.missingTLS13 {
		steps = append(steps, fmt.Sprintf("In Cloudflare Dashboard -> SSL/TLS -> Edge Certificates, enable TLS 1.3 (required for %s).", f.targetTLSGroup))
		steps = append(steps, fmt.Sprintf("Ensure Post-Quantum Key Agreement (%s) is enabled for the zone (enabled by default on modern Cloudflare zones; verify via Zone Settings API / Speed -> Optimization).", f.targetTLSGroup))
	}
	if f.pqcNotPreferred {
		steps = append(steps, fmt.Sprintf("Check custom TLS/cipher ordering or Cloudflare Enterprise cipher settings so %s is negotiated ahead of classical X25519/P-256.", f.targetTLSGroup))
	}
	if pol.Base == "cnsa2" && f.targetTLSGroup == "SecP384r1MLKEM1024" {
		steps = append(steps, "Note: Cloudflare edge defaults to X25519MLKEM768; confirm Enterprise custom TLS group support for SecP384r1MLKEM1024 or front with a CNSA 2.0-compliant gateway.")
	}
	if f.hasTLSClassicalDefects() {
		steps = append(steps, minTLSStep)
	}
	return fmt.Sprintf("Update Cloudflare (CDN/WAF) Edge Certificate and SSL/TLS settings to enforce TLS 1.3 with %s and remove deprecated TLS versions.", f.targetTLSGroup), steps
}

func buildCloudflareZeroTrustSteps(platform string, pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain %s TLS 1.3 and %s configuration under policy %q.", platform, f.targetTLSGroup, pol.Name),
			[]string{
				fmt.Sprintf("Verify in Cloudflare Zero Trust Dashboard that TLS 1.3 and %s remain active on edge/tunnel connections.", f.targetTLSGroup),
			}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			if pol.ClassicalHygiene.MinTLSVersion == "TLS 1.3" {
				steps = append(steps, "In Cloudflare Zero Trust Dashboard -> Settings / Network -> TLS & Edge Certificates (and Cloudflare Dashboard -> SSL/TLS -> Edge Certificates), set Minimum TLS Version to TLS 1.3 to disable deprecated TLS 1.0/1.1, TLS 1.2 fallback, and weak legacy ciphers.")
			} else {
				steps = append(steps, "In Cloudflare Zero Trust Dashboard -> Settings / Network -> TLS & Edge Certificates (and Cloudflare Dashboard -> SSL/TLS -> Edge Certificates), set Minimum TLS Version to TLS 1.2 (or TLS 1.3) to disable deprecated TLS 1.0/1.1 and weak legacy ciphers.")
			}
		}
		return fmt.Sprintf("PQC key exchange is already active on %s; remediate the remaining TLS, certificate, or scan findings under policy %q.", platform, pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("In Cloudflare Zero Trust Dashboard -> Settings / Network -> TLS & Edge Certificates, enforce Minimum TLS Version >= %s and enable TLS 1.3.", pol.ClassicalHygiene.MinTLSVersion),
		fmt.Sprintf("Enable Post-Quantum Key Agreement (%s) for Zero Trust edge and cloudflared tunnel connections (upgrade cloudflared daemon to latest release for PQC origin tunnels).", f.targetTLSGroup),
	}
	return fmt.Sprintf("Configure %s to enforce TLS 1.3 with %s and deprecate legacy TLS versions.", platform, f.targetTLSGroup), steps
}

func buildAWSCloudFrontSteps(pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain AWS CloudFront security policy with %s under policy %q.", f.targetTLSGroup, pol.Name),
			[]string{
				"Keep the CloudFront distribution on TLSv1.3_2025 (or latest TLS 1.3 PQC-capable security policy) and monitor ACM for future ML-DSA certificates.",
			}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			if pol.ClassicalHygiene.MinTLSVersion == "TLS 1.3" {
				steps = append(steps, "In AWS Console -> CloudFront -> Distributions -> Security policy, select TLSv1.3_2025 to enforce TLS 1.3 only and disable TLS 1.2 fallback, deprecated TLS 1.0/1.1, and weak ciphers.")
			} else {
				steps = append(steps, "In AWS Console -> CloudFront -> Distributions -> Security policy, select a modern TLS 1.2+/TLS 1.3 security policy (such as TLSv1.3_2025 or TLSv1.2_2021) to disable deprecated TLS 1.0/1.1 and weak legacy ciphers while retaining PQC KEX.")
			}
		}
		return fmt.Sprintf("PQC key exchange is already active on AWS CloudFront; remediate the remaining TLS, certificate, or scan findings under policy %q.", pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("In AWS Console -> CloudFront -> Distributions -> Security policy, select a TLS 1.3 policy with hybrid PQC support (e.g., TLSv1.3_2025 or TLSv1.2_2021+ with %s enabled).", f.targetTLSGroup),
	}
	if pol.ClassicalHygiene.MinTLSVersion == "TLS 1.3" {
		steps = append(steps, "Select a TLSv1.3-only CloudFront security policy (TLSv1.3_2025) to satisfy the TLS 1.3 minimum requirement and eliminate TLS 1.2 fallback.")
	} else {
		steps = append(steps, "Remove legacy SSLv3 / TLSv1 / TLSv1.1 security policies (such as TLSv1 or TLSv1.1_2016) from all CloudFront distributions.")
	}
	return fmt.Sprintf("Upgrade the AWS CloudFront distribution Security Policy to enable TLS 1.3 with %s and retire legacy TLS protocols.", f.targetTLSGroup), steps
}

func buildAWSALBSteps(pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain AWS ALB/ELB HTTPS listener PQC security policy under policy %q.", pol.Name),
			[]string{
				fmt.Sprintf("Verify the ALB HTTPS listener retains its TLS 1.3 + %s security policy (e.g., ELBSecurityPolicy-TLS13-1-2-PQ-2025-05).", f.targetTLSGroup),
			}
	}
	recPolicy := "ELBSecurityPolicy-TLS13-1-2-PQ-2025-05 (or ELBSecurityPolicy-TLS13-1-3-PQ-2025-05 for TLS 1.3 only)"
	if pol.ClassicalHygiene.MinTLSVersion == "TLS 1.3" {
		recPolicy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-05"
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, fmt.Sprintf("In AWS Console -> EC2 -> Load Balancers -> Listener -> Security policy, select %s to disable deprecated TLS 1.0/1.1 and weak ciphers while retaining PQC KEX.", recPolicy))
		}
		return fmt.Sprintf("PQC key exchange is already active on AWS ALB/ELB; remediate the remaining TLS, certificate, or scan findings under policy %q.", pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("In AWS EC2 Console -> Load Balancers -> Listeners (HTTPS:443), update the SSL negotiation policy to a post-quantum policy such as %s to enable %s.", recPolicy, f.targetTLSGroup),
		"If using Classic Load Balancer (CLB), migrate to an Application Load Balancer (ALB) or Network Load Balancer (NLB) TLS listener with PQC security policy support.",
	}
	return fmt.Sprintf("Update the AWS ALB/ELB HTTPS listener to an AWS post-quantum security policy supporting %s.", f.targetTLSGroup), steps
}

func buildAWSAPIGatewaySteps(pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain AWS API Gateway TLS 1.3 + %s configuration under policy %q.", f.targetTLSGroup, pol.Name),
			[]string{"Keep the API Gateway Custom Domain security policy at TLS_1_3 (or CloudFront-fronted PQC policy)."}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, "In AWS API Gateway -> Custom domain names -> Endpoint configuration, set Security policy to TLS_1_3 (or update the fronting CloudFront -> Distributions -> Security policy) to disable deprecated TLS versions and weak ciphers while retaining PQC KEX.")
		}
		return fmt.Sprintf("PQC key exchange is already active on AWS API Gateway; remediate the remaining TLS, certificate, or scan findings under policy %q.", pol.Name), steps
	}
	steps := []string{
		"In AWS API Gateway -> Custom domain names -> Endpoint configuration, set Security policy to TLS_1_3 (or place an Edge-Optimized / CloudFront distribution with TLSv1.3_2025 in front of the API).",
		fmt.Sprintf("Verify via pqscout whether the regional API Gateway security policy advertises %s; if not yet available in the region, front the API with CloudFront (TLSv1.3_2025).", f.targetTLSGroup),
	}
	return fmt.Sprintf("Configure AWS API Gateway for TLS 1.3 and front with CloudFront PQC security policy if %s is not natively offered.", f.targetTLSGroup), steps
}

func buildAWSGlobalAccelSteps(pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain AWS Global Accelerator endpoint TLS 1.3 + %s posture under policy %q.", f.targetTLSGroup, pol.Name),
			[]string{"Ensure downstream ALB/NLB/EC2 targets retain TLS 1.3 + PQC KEX configuration."}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, "Update the backend ALB/NLB listener (EC2 -> Load Balancers -> Listener -> Security policy) or EC2 TLS config behind AWS Global Accelerator to disable deprecated TLS 1.0/1.1 and weak ciphers while retaining PQC KEX.")
		}
		return fmt.Sprintf("PQC key exchange is already active behind AWS Global Accelerator; remediate the remaining TLS, certificate, or scan findings under policy %q.", pol.Name), steps
	}
	steps := []string{
		"AWS Global Accelerator passes TLS directly to your configured endpoints (ALB/NLB/EC2); upgrade the backend ALB/NLB listener to a PQC security policy (ELBSecurityPolicy-TLS13-1-2-PQ-2025-05) or upgrade TLS on the target EC2 instances.",
		fmt.Sprintf("Ensure backend endpoints negotiate TLS 1.3 with %s and disable TLS 1.0/1.1.", f.targetTLSGroup),
	}
	return fmt.Sprintf("Upgrade the ALB/NLB/EC2 targets behind AWS Global Accelerator to support TLS 1.3 with %s.", f.targetTLSGroup), steps
}

func buildAWSEC2Steps(platform string, pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain %s TLS 1.3 + %s configuration under policy %q.", platform, f.targetTLSGroup, pol.Name),
			[]string{"Keep OS TLS libraries (OpenSSL 3.5+) and certificates patched and within policy validity limits."}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, fmt.Sprintf("In the %s load balancer security policy or host TLS daemon configuration, enforce minimum TLS %s and disable deprecated TLS 1.0/1.1 and weak ciphers while retaining PQC KEX.", platform, pol.ClassicalHygiene.MinTLSVersion))
		}
		return fmt.Sprintf("PQC key exchange is already active on %s; remediate the remaining TLS, certificate, or scan findings under policy %q.", platform, pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("Either place the %s workload behind an AWS ALB or CloudFront distribution with a PQC security policy (%s), OR upgrade the host TLS stack (OpenSSL 3.5+ / Go 1.24+) directly on the instance.", platform, f.targetTLSGroup),
		fmt.Sprintf("Configure the instance web/TLS daemon to advertise TLS 1.3 with %s first in group preference and disable TLS 1.0/1.1 and weak ciphers.", f.targetTLSGroup),
	}
	return fmt.Sprintf("Terminate TLS via a PQC-capable AWS ALB/CloudFront policy or upgrade the %s host TLS library to support %s.", platform, f.targetTLSGroup), steps
}

func buildGCPSteps(platform string, pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain %s TLS 1.3 + %s configuration under policy %q.", platform, f.targetTLSGroup, pol.Name),
			[]string{"Verify GCP SSL policy remains on MODERN/RESTRICTED with TLS 1.2+ or TLS 1.3 and PQC KEX active."}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, fmt.Sprintf("In Google Cloud Console -> Network Services -> Cloud Load Balancing -> SSL policies (or GKE Gateway TLSPolicy), set the profile to RESTRICTED (or MODERN with Minimum TLS version %s) to disable deprecated TLS 1.0/1.1 and weak CBC/3DES ciphers while retaining PQC KEX.", pol.ClassicalHygiene.MinTLSVersion))
		}
		return fmt.Sprintf("PQC key exchange is already active on %s; remediate the remaining TLS, certificate, or scan findings under policy %q.", platform, pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("In Google Cloud Console -> Network Services -> Cloud Load Balancing -> SSL policies (or GKE Gateway TLSPolicy / Cloud Run custom domain), ensure TLS 1.3 is enabled with Google Frontend PQC KEX (%s).", f.targetTLSGroup),
		fmt.Sprintf("Set SSL Policy profile to RESTRICTED (or MODERN with min TLS version %s) to disable TLS 1.0/1.1 and weak CBC/3DES ciphers.", pol.ClassicalHygiene.MinTLSVersion),
	}
	if strings.Contains(platform, "GKE Gateway") {
		steps = append(steps, "If terminating TLS inside GKE Pods/Envoy rather than the GCP L7 external LB, upgrade the Envoy/Gateway data plane to support X25519MLKEM768 or terminate at the external Application Load Balancer.")
	}
	return fmt.Sprintf("Update the %s SSL Policy to enforce %s+ with %s and disable deprecated protocols/ciphers.", platform, pol.ClassicalHygiene.MinTLSVersion, f.targetTLSGroup), steps
}

func buildAzureSteps(platform string, pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain %s TLS 1.3 + %s configuration under policy %q.", platform, f.targetTLSGroup, pol.Name),
			[]string{"Keep Azure TLS 1.3 enabled and monitor Azure Front Door / App Gateway PQC roadmap updates."}
	}
	minVer := strings.ReplaceAll(pol.ClassicalHygiene.MinTLSVersion, "TLS ", "1.")
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, fmt.Sprintf("In Azure Portal -> Front Door / Application Gateway -> TLS policy (Custom Domains / TLS Settings for %s), set Minimum TLS version to %s to disable deprecated TLS 1.0/1.1 and weak ciphers while retaining PQC KEX.", platform, minVer))
		}
		return fmt.Sprintf("PQC key exchange is already active on %s; remediate the remaining TLS, certificate, or scan findings under policy %q.", platform, pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("In Azure Portal -> %s -> Security / Custom Domains / TLS Settings, set Minimum TLS version to %s and ensure TLS 1.3 is enabled.", platform, minVer),
		fmt.Sprintf("Verify whether your %s SKU/region supports hybrid PQC KEX (%s); if unavailable on legacy Azure CDN/App Service, migrate edge termination to Azure Front Door Standard/Premium or a PQC-capable proxy.", platform, f.targetTLSGroup),
	}
	return fmt.Sprintf("Enforce %s+ and PQC-capable TLS 1.3 (%s) in %s.", pol.ClassicalHygiene.MinTLSVersion, f.targetTLSGroup, platform), steps
}

func buildFastlySteps(pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain Fastly TLS 1.3 + %s configuration under policy %q.", f.targetTLSGroup, pol.Name),
			[]string{"Keep Fastly TLS 1.3 enabled and deprecated TLS 1.0/1.1 disabled."}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, "In Fastly Control Panel -> Security -> TLS Management -> Domains, update the TLS configuration to disable TLS 1.0/1.1 and weak ciphers while retaining PQC KEX.")
		}
		return fmt.Sprintf("PQC key exchange is already active on Fastly; remediate the remaining TLS, certificate, or scan findings under policy %q.", pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("In Fastly Control Panel -> Security -> TLS Management -> Domains, select a TLS configuration enabling TLS 1.3 and PQC hybrid key exchange (%s).", f.targetTLSGroup),
		"Disable TLS 1.0 and TLS 1.1 on the Fastly TLS configuration (contact Fastly support if your account requires TLS 1.3 post-quantum beta/activation).",
	}
	return fmt.Sprintf("Update the Fastly TLS configuration to enable TLS 1.3 with %s and disable TLS 1.0/1.1.", f.targetTLSGroup), steps
}

func buildManagedWAFSteps(platform string, pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain %s TLS 1.3 + %s configuration under policy %q.", platform, f.targetTLSGroup, pol.Name),
			[]string{fmt.Sprintf("Confirm %s edge TLS profile remains at TLS 1.3 with %s enabled.", platform, f.targetTLSGroup)}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, fmt.Sprintf("In the %s management portal (Property Manager / Cloud WAF TLS settings), set minimum TLS version to %s and disable SSLv3, TLS 1.0, TLS 1.1, and weak CBC/RC4/3DES cipher suites while retaining PQC KEX.", platform, pol.ClassicalHygiene.MinTLSVersion))
		}
		return fmt.Sprintf("PQC key exchange is already active on %s; remediate the remaining TLS, certificate, or scan findings under policy %q.", platform, pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("In the %s management portal (Property Manager / Cloud WAF TLS settings), enable TLS 1.3 and post-quantum hybrid key exchange (%s).", platform, f.targetTLSGroup),
		fmt.Sprintf("Set minimum TLS version to %s and disable SSLv3, TLS 1.0, TLS 1.1, and weak CBC/RC4/3DES cipher suites.", pol.ClassicalHygiene.MinTLSVersion),
		fmt.Sprintf("If this %s WAF/CDN endpoint is operated by a third-party SaaS vendor rather than your organization's account, escalate to that vendor's support with the pqscout JSON output.", platform),
	}
	return fmt.Sprintf("Update %s edge TLS settings to enable TLS 1.3 with %s and disable legacy protocols.", platform, f.targetTLSGroup), steps
}

func buildGenericCloudSteps(platform string, pol Policy, f endpointFindings) (string, []string) {
	if f.isCompliant {
		return fmt.Sprintf("Maintain %s TLS 1.3 + %s posture under policy %q.", platform, f.targetTLSGroup, pol.Name),
			[]string{"Keep managed LB/VM TLS libraries patched and within certificate lifetime cutoffs."}
	}
	if f.kexPass {
		var steps []string
		if f.hasTLSClassicalDefects() {
			steps = append(steps, fmt.Sprintf("In the %s load balancer or VM TLS settings, set minimum TLS protocol to %s and remove deprecated protocols and weak cipher suites while preserving PQC KEX.", platform, pol.ClassicalHygiene.MinTLSVersion))
		}
		return fmt.Sprintf("PQC key exchange is already active on %s; remediate the remaining TLS, certificate, or scan findings under policy %q.", platform, pol.Name), steps
	}
	steps := []string{
		fmt.Sprintf("Update the %s load balancer or VM TLS stack (OpenSSL 3.5+ / Go 1.24+) to enable TLS 1.3 with %s.", platform, f.targetTLSGroup),
		fmt.Sprintf("Set minimum TLS protocol to %s and remove weak cipher suites.", pol.ClassicalHygiene.MinTLSVersion),
	}
	return fmt.Sprintf("Configure %s TLS termination for TLS 1.3 with %s.", platform, f.targetTLSGroup), steps
}

func appendCommonTLSSteps(steps []string, pol Policy, f endpointFindings) []string {
	if len(f.deprecatedTLS) > 0 {
		steps = append(steps, fmt.Sprintf("Disable deprecated TLS protocol version(s): %s.", strings.Join(f.deprecatedTLS, ", ")))
	}
	if f.legacyTLS12Blocked {
		steps = append(steps, "Disable TLS 1.2 to comply with the policy minimum requirement of TLS 1.3.")
	}
	if len(f.weakTLSCiphers) > 0 {
		steps = append(steps, fmt.Sprintf("Remove weak cipher suite(s): %s.", strings.Join(f.weakTLSCiphers, ", ")))
	}
	if f.certExpired || f.certUntrusted {
		steps = append(steps, "Replace the expired, untrusted, or hostname-mismatched certificate chain with a valid publicly/internally trusted certificate matching the target SNI.")
	}
	if f.certWeakAuth {
		steps = append(steps, fmt.Sprintf("Rotate the leaf certificate to meet policy authentication minimums (RSA >= %d bits, ECC >= %d bits, SHA-2+ signature).", pol.AuthLifetime.MinRSABits, pol.AuthLifetime.MinECCBits))
	}
	if f.leafCertExpiryCutoff {
		steps = append(steps, fmt.Sprintf("Re-issue the certificate with a shorter validity period expiring before policy cutoffs (warn: %s, fail: %s).", pol.AuthLifetime.WarnExpiryAfter, pol.AuthLifetime.FailExpiryAfter))
	}
	if f.intermediateCertExpiryCutoff {
		caLabel := f.caIssuer
		if caLabel == "" {
			caLabel = "your issuing CA"
		}
		if f.leafCertExpiryCutoff {
			steps = append(steps, fmt.Sprintf("Additionally, an intermediate/CA certificate in the chain exceeds policy cutoffs (warn: %s, fail: %s); coordinate with your CA (%s) or plan to switch to a CA chain with shorter intermediate lifetimes / PQC-ready intermediates when available.", pol.AuthLifetime.WarnExpiryAfter, pol.AuthLifetime.FailExpiryAfter, caLabel))
		} else {
			steps = append(steps, fmt.Sprintf("The long-lived certificate exceeding policy cutoffs (warn: %s, fail: %s) is an intermediate/CA certificate in the chain (not your leaf certificate). Coordinate with your CA (%s) or plan to switch to a CA chain with shorter intermediate lifetimes / PQC-ready intermediates when available.", pol.AuthLifetime.WarnExpiryAfter, pol.AuthLifetime.FailExpiryAfter, caLabel))
		}
	}
	return steps
}

func buildSelfManagedPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings, caNote string) *model.RemediationPlan {
	switch {
	case ep.Target.Protocol == model.ProtocolSSH || ep.SSH != nil:
		return buildSSHPlan(ep, pol, priority, f)
	case ep.Target.Protocol.IsIKE() || ep.IKE != nil:
		return buildIKEPlan(ep, pol, priority, f)
	case ep.Target.Protocol.IsOpenVPN() || (ep.TLS != nil && ep.TLS.VPNTransport != ""):
		return buildOpenVPNPlan(ep, pol, priority, f, caNote)
	case ep.Target.Protocol.IsDTLS() || (ep.TLS != nil && ep.TLS.DTLSVersion != ""):
		return buildDTLSPlan(ep, pol, priority, f, caNote)
	case ep.Target.Protocol.IsSTARTTLS():
		return buildSTARTTLSPlan(ep, pol, priority, f, caNote)
	case ep.Target.Protocol.IsQUIC() || (ep.TLS != nil && ep.TLS.QUICVersion != ""):
		return buildQUICPlan(ep, pol, priority, f, caNote)
	default:
		return buildSelfManagedWebTLSPlan(ep, pol, priority, f, caNote)
	}
}

func buildSSHPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings) *model.RemediationPlan {
	platform := "SSH"
	banner := ep.Server
	if banner == "" && ep.SSH != nil {
		banner = ep.SSH.Banner
	}
	if strings.Contains(strings.ToLower(banner), "openssh") {
		platform = "OpenSSH"
	}

	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipSelfManaged,
			Summary:   fmt.Sprintf("Maintain %s PQC KEX (%s) and classical cipher/host-key hygiene under policy %q.", platform, f.targetSSHKEX, pol.Name),
			Steps: []string{
				fmt.Sprintf("Keep %s patched and retain %s first in /etc/ssh/sshd_config KexAlgorithms.", platform, f.targetSSHKEX),
				"Prepare host-key rotation procedures for future standardized PQC SSH host key algorithms.",
			},
		}
	}

	var steps []string
	if !f.kexPass && (f.kexFail || f.kexWarn) {
		if pol.Base == "cnsa2" {
			steps = append(steps, fmt.Sprintf("Upgrade to a CNSA 2.0-capable OpenSSH / SSH daemon supporting %s (OpenSSH 10.x / vendor PQC build) and set `KexAlgorithms %s` in /etc/ssh/sshd_config.", f.targetSSHKEX, f.targetSSHKEX))
		} else {
			steps = append(steps, fmt.Sprintf("Upgrade to OpenSSH 9.9+ (or OpenSSH 10.0+ where %s is enabled by default) and configure `KexAlgorithms %s,sntrup761x25519-sha512@openssh.com,curve25519-sha256` in /etc/ssh/sshd_config.", f.targetSSHKEX, f.targetSSHKEX))
		}
	}
	if f.sshWeakKEX || f.sshWeakCiphersMACs {
		steps = append(steps, "Remove legacy/weak SSH algorithms from /etc/ssh/sshd_config: set `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com` and `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com` (eliminate SHA-1, MD5, CBC, 3DES, arcfour, and group1 KEX).")
	}
	if f.sshWeakHostKey || f.sshCertLifetime {
		steps = append(steps, "Disable `ssh-rsa` and `ssh-dss` host keys (`HostKeyAlgorithms -ssh-rsa,ssh-dss`), rotate to strong `ssh-ed25519` or ECDSA P-384 host keys, and enforce bounded lifetimes on SSH host certificates.")
	}
	if len(steps) == 0 && !f.kexPass {
		steps = append(steps, fmt.Sprintf("Verify /etc/ssh/sshd_config advertises %s and strong AEAD ciphers.", f.targetSSHKEX))
	}
	steps = append(steps, "Validate syntax (`sshd -t`), reload `sshd` (`systemctl reload sshd`), and re-scan with pqscout.")

	summary := fmt.Sprintf("Upgrade and harden %s in /etc/ssh/sshd_config to enable %s PQC key exchange and remove legacy algorithms.", platform, f.targetSSHKEX)
	if f.kexPass {
		summary = fmt.Sprintf("PQC SSH key exchange is already active on %s; harden /etc/ssh/sshd_config to remediate remaining SSH findings.", platform)
	}

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  platform,
		Ownership: OwnershipSelfManaged,
		Summary:   summary,
		Steps:     steps,
	}
}

func buildIKEPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings) *model.RemediationPlan {
	platform := "IPsec / IKEv2"
	if ep.IKE != nil {
		for _, v := range ep.IKE.VendorIDs {
			if strings.Contains(strings.ToLower(v), "strongswan") {
				platform = "strongSwan (IPsec / IKEv2)"
				break
			}
		}
	}

	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipSelfManaged,
			Summary:   fmt.Sprintf("Maintain %s RFC 9370 %s configuration and verify IKE_AUTH gateway certificates out-of-band.", platform, f.targetIKEPQC),
			Steps: []string{
				fmt.Sprintf("Retain IKEv2 INTERMEDIATE (RFC 9242) + RFC 9370 %s proposals on VPN gateways.", f.targetIKEPQC),
				"Audit IKE_AUTH X.509 gateway certificates out-of-band (encrypted during IKE_SA_INIT) for strength and expiry.",
			},
		}
	}

	var steps []string
	if f.ikev1Only || f.ikev1Enabled {
		steps = append(steps, "Disable legacy IKEv1 (e.g., set `keyexchange=ikev2` in strongSwan `swanctl.conf` / `ipsec.conf` or remove IKEv1 crypto maps) and migrate all peers to IKEv2.")
	}
	if !f.kexPass && (f.kexFail || f.kexWarn) {
		keProp := "ke1_mlkem768"
		if f.targetIKEPQC == "ML-KEM-1024" {
			keProp = "ke1_mlkem1024"
		}
		steps = append(steps, fmt.Sprintf("Upgrade the VPN gateway (e.g., strongSwan 6.0+ or vendor firmware with RFC 9242 + RFC 9370 support) and enable %s additional key exchange (e.g., `proposals = aes256gcm16-prfsha384-ecp384-%s` in `swanctl.conf`).", f.targetIKEPQC, keProp))
		if !f.ikePPKOnly && pol.KEX.AllowIKEPPKWarn {
			steps = append(steps, "If peers do not yet support RFC 9370 ML-KEM, deploy RFC 8784 Post-quantum Preshared Keys (PPK) as an interim HNDL mitigation until RFC 9370 rollout completes.")
		}
	}
	if f.ikeWeakParams {
		steps = append(steps, "Remove weak IKE transforms (DES, 3DES, NULL, MODP_768/1024/1536, MD5, SHA1) and enforce AES-256-GCM-16 with SHA-384/SHA-512 PRF.")
	}
	steps = append(steps, "Verify gateway IKE_AUTH certificates out-of-band, reload `swanctl --load-all`, and re-scan UDP/500 & UDP/4500 with pqscout.")

	summary := fmt.Sprintf("Migrate %s to IKEv2 with RFC 9370 %s key exchange and retire legacy IKEv1/weak transforms.", platform, f.targetIKEPQC)
	if f.kexPass {
		summary = fmt.Sprintf("RFC 9370 %s PQC key exchange is already active on %s; remediate remaining IKEv1, transform, or scan findings.", f.targetIKEPQC, platform)
	}

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  platform,
		Ownership: OwnershipSelfManaged,
		Summary:   summary,
		Steps:     steps,
	}
}

func buildOpenVPNPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings, caNote string) *model.RemediationPlan {
	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  "OpenVPN",
			Ownership: OwnershipSelfManaged,
			Summary:   fmt.Sprintf("Maintain OpenVPN TLS 1.3 + %s configuration and tls-crypt-v2 control channel protection.", f.targetTLSGroup),
			Steps:     []string{"Keep OpenVPN and OpenSSL 3.5+ updated and monitor certificate lifetimes."},
			CANote:    caNote,
		}
	}
	var steps []string
	summary := fmt.Sprintf("Upgrade OpenVPN to OpenSSL 3.5+ with TLS 1.3 and `tls-groups %s` to eliminate HNDL exposure.", f.targetTLSGroup)
	if f.kexPass {
		summary = fmt.Sprintf("PQC key exchange is already active on OpenVPN; remediate remaining TLS, certificate, or scan findings under policy %q.", pol.Name)
		if f.hasTLSClassicalDefects() {
			steps = append(steps, "In OpenVPN `server.conf`, enforce `tls-version-min 1.3` and remove weak ciphers while retaining `tls-groups` PQC KEX.")
		}
	} else {
		steps = []string{
			"Upgrade OpenVPN to 2.6+ built against OpenSSL 3.5+ (or wolfSSL with ML-KEM support).",
			fmt.Sprintf("In OpenVPN `server.conf`, enforce `tls-version-min 1.3` and set `tls-groups %s:X25519:prime256v1`.", f.targetTLSGroup),
			"Enable `tls-crypt-v2` to add pre-shared symmetric authentication/obfuscation to the OpenVPN control channel.",
		}
	}
	steps = appendCommonTLSSteps(steps, pol, f)
	steps = append(steps, "Restart the OpenVPN service and re-scan with pqscout (`openvpn://` or `openvpn-tcp://`).")

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  "OpenVPN",
		Ownership: OwnershipSelfManaged,
		Summary:   summary,
		Steps:     steps,
		CANote:    caNote,
	}
}

func buildDTLSPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings, caNote string) *model.RemediationPlan {
	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  "DTLS",
			Ownership: OwnershipSelfManaged,
			Summary:   fmt.Sprintf("Maintain DTLS 1.3 + %s configuration under policy %q.", f.targetTLSGroup, pol.Name),
			Steps:     []string{"Keep DTLS library and certificates up to date."},
			CANote:    caNote,
		}
	}
	var steps []string
	summary := fmt.Sprintf("Upgrade DTLS service to DTLS 1.3 with %s and disable legacy DTLS 1.0/weak ciphers.", f.targetTLSGroup)
	if f.kexPass {
		summary = fmt.Sprintf("PQC key exchange is already active on DTLS; remediate remaining protocol, cipher, certificate, or scan findings under policy %q.", pol.Name)
		if f.hasTLSClassicalDefects() {
			steps = append(steps, "Disable DTLS 1.0 and weak CBC/RC4/3DES cipher suites while keeping DTLS 1.3 PQC KEX active.")
		}
	} else {
		steps = []string{
			fmt.Sprintf("Upgrade the DTLS stack (OpenSSL 3.5+ / wolfSSL / GnuTLS) to support DTLS 1.3 with hybrid PQC key exchange (%s).", f.targetTLSGroup),
			"Disable DTLS 1.0 and weak CBC/RC4/3DES cipher suites; verify UDP MTU/fragmentation limits accommodate ML-KEM key shares (~1.2 KB).",
		}
	}
	steps = appendCommonTLSSteps(steps, pol, f)
	steps = append(steps, "Restart the DTLS service and re-scan with pqscout (`dtls://`).")

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  "DTLS",
		Ownership: OwnershipSelfManaged,
		Summary:   summary,
		Steps:     steps,
		CANote:    caNote,
	}
}

func buildSTARTTLSPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings, caNote string) *model.RemediationPlan {
	protoUpper := strings.ToUpper(string(ep.Target.Protocol))
	var platform string
	switch ep.Target.Protocol {
	case model.ProtocolSMTP, model.ProtocolIMAP, model.ProtocolPOP3:
		platform = fmt.Sprintf("Mail STARTTLS (%s)", protoUpper)
	case model.ProtocolLDAP:
		platform = "LDAP / LDAPS"
	case model.ProtocolFTP:
		platform = "FTP / FTPS"
	default:
		platform = protoUpper + " STARTTLS"
	}

	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipSelfManaged,
			Summary:   fmt.Sprintf("Maintain %s TLS 1.3 + %s configuration under policy %q.", platform, f.targetTLSGroup, pol.Name),
			Steps:     []string{"Keep mail/directory/transfer daemon and OpenSSL 3.5+ libraries updated and monitor certificate renewals."},
			CANote:    caNote,
		}
	}

	var steps []string
	switch ep.Target.Protocol {
	case model.ProtocolSMTP, model.ProtocolIMAP, model.ProtocolPOP3:
		if f.starttlsUnsupported {
			steps = append(steps, "CRITICAL: Enable STARTTLS immediately so credentials and messages are not sent in plaintext (Postfix `main.cf`: `smtpd_tls_security_level = may` or `encrypt` on submission; Dovecot: `ssl = yes`).")
		}
		if f.kexPass {
			if f.hasTLSClassicalDefects() {
				tlsMinV := strings.ReplaceAll(pol.ClassicalHygiene.MinTLSVersion, "TLS ", "TLSv")
				steps = append(steps, fmt.Sprintf("Harden mail TLS settings while retaining PQC KEX: Postfix (`smtpd_tls_protocols = >=%s`, `smtpd_tls_mandatory_protocols = >=%s`) and Dovecot (`ssl_min_protocol = %s`) to disable deprecated TLS 1.0/1.1 and weak ciphers.", tlsMinV, tlsMinV, tlsMinV))
			}
		} else {
			steps = append(steps, fmt.Sprintf("Upgrade OpenSSL to 3.5+ and configure TLS 1.3 + %s: Postfix (`smtpd_tls_protocols = >=%s`, `tls_eecdh_auto_curves = %s:X25519:prime256v1`) and Dovecot (`ssl_min_protocol = %s`, `ssl_curve_list = %s:X25519:P-256`).",
				f.targetTLSGroup, strings.ReplaceAll(pol.ClassicalHygiene.MinTLSVersion, "TLS ", "TLSv"), f.targetTLSGroup,
				strings.ReplaceAll(pol.ClassicalHygiene.MinTLSVersion, "TLS ", "TLSv"), f.targetTLSGroup))
			steps = append(steps, "For SMTP, also publish MTA-STS and DANE/TLSA records once TLS 1.3 + STARTTLS is verified.")
		}
	case model.ProtocolLDAP:
		if f.starttlsUnsupported {
			steps = append(steps, "Enable LDAP STARTTLS or enforce LDAPS (TCP/636) with valid TLS certificates; disable unauthenticated plaintext binds.")
		}
		if f.kexPass {
			if f.hasTLSClassicalDefects() {
				steps = append(steps, fmt.Sprintf("In OpenLDAP/directory TLS config, set `olcTLSProtocolMin` to %s and remove weak ciphers while retaining PQC KEX.", pol.ClassicalHygiene.MinTLSVersion))
			}
		} else {
			steps = append(steps, fmt.Sprintf("Upgrade OpenLDAP/directory TLS stack to OpenSSL 3.5+, set `olcTLSProtocolMin` to %s, and configure OpenSSL `Groups = %s:X25519:prime256v1`.",
				pol.ClassicalHygiene.MinTLSVersion, f.targetTLSGroup))
		}
	case model.ProtocolFTP:
		if f.starttlsUnsupported {
			steps = append(steps, "Enable explicit FTPS (`AUTH TLS`) immediately (vsftpd: `ssl_enable=YES`, `force_local_logins_ssl=YES`, `force_local_data_ssl=YES`) or migrate file transfers to SFTP (OpenSSH 9.9+).")
		}
		if f.kexPass {
			if f.hasTLSClassicalDefects() {
				steps = append(steps, "In vsftpd/ProFTPD, disable SSLv3/TLS 1.0/1.1 (`ssl_tlsv1=NO`) and weak ciphers while retaining TLS 1.3 PQC KEX.")
			}
		} else {
			steps = append(steps, fmt.Sprintf("Configure vsftpd/ProFTPD with OpenSSL 3.5+ to enable TLS 1.3 (`ssl_tlsv1_3=YES`), disable SSLv3/TLS 1.0/1.1 (`ssl_tlsv1=NO`), and prefer %s.", f.targetTLSGroup))
		}
	}
	steps = appendCommonTLSSteps(steps, pol, f)
	steps = append(steps, "Reload the service configuration and re-scan with pqscout.")

	summary := fmt.Sprintf("Upgrade %s to OpenSSL 3.5+ with TLS 1.3 + %s and disable legacy TLS versions.", platform, f.targetTLSGroup)
	if f.starttlsUnsupported {
		summary = fmt.Sprintf("Enable STARTTLS on %s immediately to stop plaintext exposure, enforcing TLS 1.3 with %s.", platform, f.targetTLSGroup)
	} else if f.kexPass {
		summary = fmt.Sprintf("PQC key exchange is already active on %s; remediate remaining TLS, certificate, or scan findings under policy %q.", platform, pol.Name)
	}

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  platform,
		Ownership: OwnershipSelfManaged,
		Summary:   summary,
		Steps:     steps,
		CANote:    caNote,
	}
}

func buildQUICPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings, caNote string) *model.RemediationPlan {
	platform := "QUIC / HTTP3"
	srvLower := strings.ToLower(ep.Server)
	switch {
	case strings.Contains(srvLower, "nginx"):
		platform = "Nginx (QUIC / HTTP3)"
	case strings.Contains(srvLower, "caddy"):
		platform = "Caddy (QUIC / HTTP3)"
	case strings.Contains(srvLower, "envoy"):
		platform = "Envoy (QUIC / HTTP3)"
	case strings.Contains(srvLower, "litespeed"):
		platform = "LiteSpeed (QUIC / HTTP3)"
	}

	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  platform,
			Ownership: OwnershipSelfManaged,
			Summary:   fmt.Sprintf("Maintain %s TLS 1.3 + %s configuration under policy %q.", platform, f.targetTLSGroup, pol.Name),
			Steps:     []string{"Keep HTTP/3 QUIC stack updated and monitor ML-DSA certificate readiness."},
			CANote:    caNote,
		}
	}

	var steps []string
	summary := fmt.Sprintf("Configure %s to negotiate %s over QUIC TLS 1.3 and verify certificate hygiene.", platform, f.targetTLSGroup)
	if f.kexPass {
		summary = fmt.Sprintf("PQC key exchange is already active on %s; remediate remaining certificate, hygiene, or scan findings under policy %q.", platform, pol.Name)
	} else {
		steps = []string{
			fmt.Sprintf("Upgrade your QUIC/HTTP3 server (Nginx 1.25+/OpenSSL 3.5+, Caddy 2.9+/Go 1.24+, Envoy/BoringSSL, or LiteSpeed) to advertise %s in QUIC TLS 1.3 handshakes.", f.targetTLSGroup),
			"Verify UDP initial packet sizing and anti-amplification limits accommodate hybrid ML-KEM key shares (~1.2 KB) without dropping Initial packets.",
		}
	}
	steps = appendCommonTLSSteps(steps, pol, f)
	steps = append(steps, "Reload the service and re-scan with `pqscout --include-quic` (or `quic://`).")

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  platform,
		Ownership: OwnershipSelfManaged,
		Summary:   summary,
		Steps:     steps,
		CANote:    caNote,
	}
}

func buildSelfManagedWebTLSPlan(ep model.EndpointResult, pol Policy, priority string, f endpointFindings, caNote string) *model.RemediationPlan {
	srvLower := strings.ToLower(strings.TrimSpace(ep.Server))
	minTLS := pol.ClassicalHygiene.MinTLSVersion

	type webRecipe struct {
		platform     string
		match        func(string) bool
		steps        func() []string
		hygieneSteps func() []string
	}

	recipes := []webRecipe{
		{
			platform: "Nginx",
			match:    func(s string) bool { return strings.Contains(s, "nginx") || strings.Contains(s, "openresty") },
			steps: func() []string {
				protoLine := "ssl_protocols TLSv1.3 TLSv1.2;"
				if minTLS == "TLS 1.3" {
					protoLine = "ssl_protocols TLSv1.3;"
				}
				return []string{
					"Upgrade Nginx/OpenResty to a build linked against OpenSSL 3.5+ (or BoringSSL with ML-KEM support).",
					fmt.Sprintf("In your Nginx `server`/`http` block, set `%s`, `ssl_ecdh_curve %s:X25519:prime256v1;`, and `ssl_conf_command Options ServerPreference;`.", protoLine, f.targetTLSGroup),
					"Test and reload Nginx: `nginx -t && systemctl reload nginx`.",
				}
			},
			hygieneSteps: func() []string {
				protoLine := "ssl_protocols TLSv1.3 TLSv1.2;"
				if minTLS == "TLS 1.3" {
					protoLine = "ssl_protocols TLSv1.3;"
				}
				return []string{
					fmt.Sprintf("In your Nginx `server`/`http` block, set `%s` and remove deprecated protocols/weak ciphers while retaining PQC KEX.", protoLine),
					"Test and reload Nginx: `nginx -t && systemctl reload nginx`.",
				}
			},
		},
		{
			platform: "Tomcat / Jetty (Java)",
			match: func(s string) bool {
				return strings.Contains(s, "tomcat") || strings.Contains(s, "apache-coyote") || strings.Contains(s, "jetty")
			},
			steps: func() []string {
				return []string{
					fmt.Sprintf("Upgrade the JVM to JDK 24+ (JEP 496/497 ML-KEM support) or configure Tomcat Native / APR with OpenSSL 3.5+ (or front the app server with Nginx/Envoy) to enable %s.", f.targetTLSGroup),
					fmt.Sprintf("In `server.xml` `<SSLHostConfig>` (or Jetty `SslContextFactory`), enforce `%s`+ and disable TLS 1.0/1.1 and weak ciphers.", minTLS),
				}
			},
			hygieneSteps: func() []string {
				return []string{
					fmt.Sprintf("In `server.xml` `<SSLHostConfig>` (or Jetty `SslContextFactory`), enforce `%s`+ and disable TLS 1.0/1.1 and weak ciphers while retaining PQC KEX.", minTLS),
				}
			},
		},
		{
			platform: "Apache httpd",
			match:    func(s string) bool { return strings.Contains(s, "apache") || strings.Contains(s, "httpd") },
			steps: func() []string {
				protoLine := "SSLProtocol -all +TLSv1.3 +TLSv1.2"
				if minTLS == "TLS 1.3" {
					protoLine = "SSLProtocol -all +TLSv1.3"
				}
				return []string{
					"Upgrade Apache httpd (`mod_ssl`) to run against OpenSSL 3.5+.",
					fmt.Sprintf("In `ssl.conf` / VirtualHost, configure `%s`, `SSLOpenSSLConfCmd Groups %s:X25519:prime256v1`, and `SSLHonorCipherOrder on`.", protoLine, f.targetTLSGroup),
					"Test and reload Apache: `apachectl configtest && systemctl reload apache2` (or `httpd`).",
				}
			},
			hygieneSteps: func() []string {
				protoLine := "SSLProtocol -all +TLSv1.3 +TLSv1.2"
				if minTLS == "TLS 1.3" {
					protoLine = "SSLProtocol -all +TLSv1.3"
				}
				return []string{
					fmt.Sprintf("In `ssl.conf` / VirtualHost, configure `%s` and remove weak ciphers while retaining PQC KEX.", protoLine),
					"Test and reload Apache: `apachectl configtest && systemctl reload apache2` (or `httpd`).",
				}
			},
		},
		{
			platform: "Envoy",
			match:    func(s string) bool { return strings.Contains(s, "envoy") },
			steps: func() []string {
				minVer := "TLSv1_2"
				if minTLS == "TLS 1.3" {
					minVer = "TLSv1_3"
				}
				return []string{
					"Upgrade Envoy to a release built with BoringSSL supporting X25519MLKEM768.",
					fmt.Sprintf("In `DownstreamTlsContext.common_tls_context.tls_params`, set `tls_minimum_protocol_version: %s` and `ecdh_curves: [%s, X25519, P-256]`.", minVer, f.targetTLSGroup),
					"Apply the updated Envoy bootstrap/xDS config and drain listeners cleanly.",
				}
			},
			hygieneSteps: func() []string {
				minVer := "TLSv1_2"
				if minTLS == "TLS 1.3" {
					minVer = "TLSv1_3"
				}
				return []string{
					fmt.Sprintf("In `DownstreamTlsContext.common_tls_context.tls_params`, set `tls_minimum_protocol_version: %s` and remove weak ciphers while retaining PQC KEX.", minVer),
					"Apply the updated Envoy bootstrap/xDS config and drain listeners cleanly.",
				}
			},
		},
		{
			platform: "HAProxy",
			match:    func(s string) bool { return strings.Contains(s, "haproxy") },
			steps: func() []string {
				minVer := "TLSv1.2"
				if minTLS == "TLS 1.3" {
					minVer = "TLSv1.3"
				}
				return []string{
					"Upgrade HAProxy to 3.0+ linked against OpenSSL 3.5+.",
					fmt.Sprintf("In `/etc/haproxy/haproxy.cfg` `global`, set `ssl-default-bind-options ssl-min-ver %s` and `ssl-default-bind-curves %s:X25519:P-256`.", minVer, f.targetTLSGroup),
					"Validate and reload HAProxy: `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy`.",
				}
			},
			hygieneSteps: func() []string {
				minVer := "TLSv1.2"
				if minTLS == "TLS 1.3" {
					minVer = "TLSv1.3"
				}
				return []string{
					fmt.Sprintf("In `/etc/haproxy/haproxy.cfg` `global`, set `ssl-default-bind-options ssl-min-ver %s` and remove weak ciphers while retaining PQC KEX.", minVer),
					"Validate and reload HAProxy: `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy`.",
				}
			},
		},
		{
			platform: "Caddy",
			match:    func(s string) bool { return strings.Contains(s, "caddy") },
			steps: func() []string {
				protoLine := "protocols tls1.2 tls1.3"
				if minTLS == "TLS 1.3" {
					protoLine = "protocols tls1.3"
				}
				return []string{
					fmt.Sprintf("Upgrade Caddy to 2.9+ built with Go 1.24+ (Go's standard `crypto/tls` enables `X25519MLKEM768` by default; verify %s support).", f.targetTLSGroup),
					fmt.Sprintf("In your Caddyfile `tls` directive, set `%s` and avoid restricting `curves` to classical-only curves.", protoLine),
					"Reload Caddy (`caddy reload`) and confirm ACME automated certificate management is active.",
				}
			},
			hygieneSteps: func() []string {
				protoLine := "protocols tls1.2 tls1.3"
				if minTLS == "TLS 1.3" {
					protoLine = "protocols tls1.3"
				}
				return []string{
					fmt.Sprintf("In your Caddyfile `tls` directive, set `%s` and remove weak legacy cipher overrides while retaining PQC KEX, then run `caddy reload`.", protoLine),
				}
			},
		},
		{
			platform: "Microsoft-IIS",
			match:    func(s string) bool { return strings.Contains(s, "microsoft-iis") || strings.Contains(s, "iis/") },
			steps: func() []string {
				return []string{
					fmt.Sprintf("Upgrade Windows Server / Schannel to a PQC-capable build (Windows Server 2025+ with SymCrypt ML-KEM updates) or terminate TLS in front of IIS using a PQC-enabled reverse proxy/load balancer supporting %s.", f.targetTLSGroup),
					"Enable TLS 1.3 in Windows Schannel registry/Group Policy and disable SSL 3.0, TLS 1.0, TLS 1.1, RC4, 3DES, and weak CBC suites (via PowerShell `Disable-TlsCipherSuite` / IIS Crypto).",
					"Reboot/apply policy and verify the listener with pqscout.",
				}
			},
			hygieneSteps: func() []string {
				return []string{
					"Disable SSL 3.0, TLS 1.0, TLS 1.1, RC4, 3DES, and weak CBC suites in Windows Schannel registry/Group Policy (via PowerShell `Disable-TlsCipherSuite` / IIS Crypto) while retaining TLS 1.3 PQC KEX.",
				}
			},
		},
		{
			platform: "Uvicorn / Gunicorn (Python)",
			match:    func(s string) bool { return strings.Contains(s, "uvicorn") || strings.Contains(s, "gunicorn") },
			steps: func() []string {
				return []string{
					fmt.Sprintf("Place Uvicorn/Gunicorn behind a PQC-capable reverse proxy such as Nginx (OpenSSL 3.5+) or Caddy 2.9+ configured for TLS 1.3 and %s, rather than terminating public TLS directly in the Python worker.", f.targetTLSGroup),
					"Alternatively, upgrade Python/OpenSSL on the host to OpenSSL 3.5+ and restrict TLS protocols/ciphers to TLS 1.3 AEAD suites.",
				}
			},
			hygieneSteps: func() []string {
				return []string{
					fmt.Sprintf("Configure the TLS termination layer/reverse proxy in front of Uvicorn/Gunicorn to enforce minimum %s and disable deprecated protocols and weak ciphers while retaining PQC KEX.", minTLS),
				}
			},
		},
		{
			platform: "LiteSpeed",
			match:    func(s string) bool { return strings.Contains(s, "litespeed") },
			steps: func() []string {
				return []string{
					fmt.Sprintf("Upgrade LiteSpeed / OpenLiteSpeed to a release linked with BoringSSL/OpenSSL 3.5+ supporting %s.", f.targetTLSGroup),
					fmt.Sprintf("In WebAdmin Console -> Listeners -> SSL, enable TLS 1.3, set minimum protocol to %s, and remove weak ciphers.", minTLS),
				}
			},
			hygieneSteps: func() []string {
				return []string{
					fmt.Sprintf("In WebAdmin Console -> Listeners -> SSL, set minimum protocol to %s and remove weak ciphers while retaining PQC KEX.", minTLS),
				}
			},
		},
	}

	for _, rec := range recipes {
		if rec.match(srvLower) {
			if f.isCompliant {
				return &model.RemediationPlan{
					Priority:  priority,
					Platform:  rec.platform,
					Ownership: OwnershipSelfManaged,
					Summary:   fmt.Sprintf("Maintain %s TLS 1.3 + %s configuration under policy %q.", rec.platform, f.targetTLSGroup, pol.Name),
					Steps:     []string{fmt.Sprintf("Keep %s and its underlying TLS library updated and monitor CA readiness for ML-DSA certificates.", rec.platform)},
					CANote:    caNote,
				}
			}
			var steps []string
			summary := fmt.Sprintf("Upgrade and configure %s to enable TLS 1.3 with %s and remediate classical hygiene/certificate findings.", rec.platform, f.targetTLSGroup)
			if f.kexPass {
				summary = fmt.Sprintf("PQC key exchange is already active on %s; remediate remaining classical hygiene, certificate, or scan findings under policy %q.", rec.platform, pol.Name)
				if f.hasTLSClassicalDefects() {
					steps = rec.hygieneSteps()
				}
			} else {
				steps = rec.steps()
			}
			steps = appendCommonTLSSteps(steps, pol, f)
			steps = append(steps, "Re-scan the endpoint with pqscout to verify policy compliance.")
			return &model.RemediationPlan{
				Priority:  priority,
				Platform:  rec.platform,
				Ownership: OwnershipSelfManaged,
				Summary:   summary,
				Steps:     steps,
				CANote:    caNote,
			}
		}
	}

	// Generic TLS fallback when server and cloud/SaaS provider are unknown.
	if f.isCompliant {
		return &model.RemediationPlan{
			Priority:  priority,
			Platform:  "Generic TLS",
			Ownership: OwnershipSelfManaged,
			Summary:   fmt.Sprintf("Maintain TLS 1.3 + %s configuration under policy %q; confirm asset ownership inventory (self-hosted vs vendor-managed).", f.targetTLSGroup, pol.Name),
			Steps: []string{
				"Verify in asset inventory whether this endpoint is self-hosted infrastructure or a third-party vendor-managed service.",
				"Retain TLS 1.3 with hybrid PQC KEX enabled and monitor CA ML-DSA certificate availability.",
			},
			CANote: caNote,
		}
	}

	var steps []string
	summary := fmt.Sprintf("Confirm whether this endpoint is self-hosted or vendor-managed, then enable TLS 1.3 with %s and remediate flagged TLS/certificate defects.", f.targetTLSGroup)
	if f.kexPass {
		summary = fmt.Sprintf("PQC key exchange is already active; confirm whether this endpoint is self-hosted or vendor-managed and remediate remaining TLS, certificate, or scan findings under policy %q.", pol.Name)
		steps = []string{
			"Verify whether this endpoint is self-hosted infrastructure or a third-party vendor-managed SaaS service (if vendor-managed, escalate to the vendor with the pqscout JSON output).",
		}
		if f.hasTLSClassicalDefects() {
			steps = append(steps, fmt.Sprintf("If self-hosted, enforce minimum TLS version %s and disable deprecated protocols and weak ciphers while retaining PQC KEX.", minTLS))
		}
	} else {
		steps = []string{
			"Verify whether this endpoint is self-hosted infrastructure or a third-party vendor-managed SaaS service (if vendor-managed, escalate to the vendor with the pqscout JSON output).",
			fmt.Sprintf("If self-hosted, upgrade the TLS stack (OpenSSL 3.5+, Go 1.24+, or BoringSSL) and configure TLS 1.3 with %s prioritized over classical curves.", f.targetTLSGroup),
			fmt.Sprintf("Enforce minimum TLS version %s and disable legacy protocols and weak ciphers.", minTLS),
		}
	}
	steps = appendCommonTLSSteps(steps, pol, f)
	steps = append(steps, "Reload the TLS service and re-scan with pqscout.")

	return &model.RemediationPlan{
		Priority:  priority,
		Platform:  "Generic TLS",
		Ownership: OwnershipSelfManaged,
		Summary:   summary,
		Steps:     steps,
		CANote:    caNote,
	}
}

func buildCANote(ep model.EndpointResult, pol Policy) string {
	if ep.TLS == nil || strings.TrimSpace(ep.TLS.CAIssuer) == "" {
		return ""
	}
	issuer := strings.TrimSpace(ep.TLS.CAIssuer)
	lower := strings.ToLower(issuer)

	var pqcSuffix string
	if len(ep.TLS.CertChain) > 0 && ep.TLS.CertChain[0].IsPQCSignature && ep.TLS.CertChain[0].IsPQCPublicKey {
		pqcSuffix = " Leaf certificate already uses PQC signature and public key."
	}

	switch {
	case strings.Contains(lower, "digicert"):
		return fmt.Sprintf("CA (%s): DigiCert offers PQC/ML-DSA testing via DigiCert One and CertCentral. Keep leaf lifetimes short and automate ACME/CertCentral rotation so ML-DSA certificates can be deployed seamlessly as browser/client root stores adopt PQC roots.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "let's encrypt") || strings.Contains(lower, "letsencrypt"):
		return fmt.Sprintf("CA (%s): Let's Encrypt provides automated short-lived (90-day / 6-day) ACME issuance and is preparing PQC/ML-DSA profiles. Keep your ACME client (Certbot/acme.sh/Caddy) current for seamless ML-DSA opt-in and shorter validity windows.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "google trust services"):
		return fmt.Sprintf("CA (%s): Google Trust Services supports automated ACME issuance and is advancing PQC/ML-DSA and Merkle-Tree Certificate readiness with Chrome. Keep ACME automation enabled and monitor GTS PQC profile announcements.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "sectigo"):
		return fmt.Sprintf("CA (%s): Sectigo Quantum Labs provides PQC test PKI and automated ACME/SCM certificate lifecycle management. Automate renewal pipelines now to support ML-DSA migration without manual outages.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "amazon"):
		return fmt.Sprintf("CA (%s): Amazon Trust Services / AWS Certificate Manager (ACM) automates public leaf renewal for CloudFront, ALB, and API Gateway. Monitor AWS ACM announcements for ML-DSA certificate support.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "globalsign"):
		return fmt.Sprintf("CA (%s): GlobalSign Atlas supports automated PKI lifecycle and PQC transition planning. Enforce policy expiry cutoffs and prepare automated renewal for upcoming ML-DSA profiles.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "entrust"):
		return fmt.Sprintf("CA (%s): Entrust offers PQC-ready PKI and Certificate Hub automation. Confirm ML-DSA issuance timelines with Entrust and maintain automated short-lived renewal ahead of policy cutoffs.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "cloudflare"):
		return fmt.Sprintf("CA (%s): Cloudflare Universal/Advanced Certificate Manager rotates edge certificates automatically. Monitor Cloudflare's PQC/ML-DSA edge certificate rollout and ensure origin certificates remain valid under Full (Strict) TLS.%s", issuer, pqcSuffix)
	case strings.Contains(lower, "self-signed"):
		return fmt.Sprintf("CA (Self-Signed): Self-signed certificates lack public trust and automated lifecycle management. Replace with a trusted public CA or an internal PQC-capable PKI (e.g., OpenSSL 3.5+, EJBCA, or step-ca) capable of issuing ML-DSA-65 or short-lived compliant certificates.%s", pqcSuffix)
	default:
		return fmt.Sprintf("CA (%s): Verify %s's ML-DSA (FIPS 204) PQC issuance roadmap (or upgrade internal PKI such as ADCS/EJBCA/OpenSSL 3.5+ to support ML-DSA), enforce lifetimes within policy cutoffs (warn: %s, fail: %s), and automate certificate rotation.%s",
			issuer, issuer, pol.AuthLifetime.WarnExpiryAfter, pol.AuthLifetime.FailExpiryAfter, pqcSuffix)
	}
}
