package model

import (
	"context"
	"errors"
	"net"
	"time"
)

// SchemaVersion 1.1 adds endpoint_class, reachability, diagnostic and probes[]; 1.0 reports still parse.
const SchemaVersion = "1.1"

var (
	ErrProbeBudgetExceeded = errors.New("probe budget exceeded")
	ErrCircuitOpen         = errors.New("endpoint circuit breaker open")
)

type DialFunc func(ctx context.Context) (net.Conn, error)

type Prober interface {
	Probe(ctx context.Context, dial DialFunc, target Target, out *EndpointResult)
}

type Protocol string

const (
	ProtocolTLS        Protocol = "tls"
	ProtocolSSH        Protocol = "ssh"
	ProtocolSMTP       Protocol = "smtp"
	ProtocolIMAP       Protocol = "imap"
	ProtocolPOP3       Protocol = "pop3"
	ProtocolLDAP       Protocol = "ldap"
	ProtocolFTP        Protocol = "ftp"
	ProtocolIKE        Protocol = "ike"
	ProtocolIKENATT    Protocol = "ike-natt"
	ProtocolQUIC       Protocol = "quic"
	ProtocolDTLS       Protocol = "dtls"
	ProtocolOpenVPN    Protocol = "openvpn"
	ProtocolOpenVPNTCP Protocol = "openvpn-tcp"
)

func (p Protocol) IsSTARTTLS() bool {
	switch p {
	case ProtocolSMTP, ProtocolIMAP, ProtocolPOP3, ProtocolLDAP, ProtocolFTP:
		return true
	default:
		return false
	}
}

func (p Protocol) IsTLSFamily() bool {
	return p == ProtocolTLS || p == ProtocolQUIC || p == ProtocolDTLS || p == ProtocolOpenVPN || p == ProtocolOpenVPNTCP || p.IsSTARTTLS()
}

func (p Protocol) IsIKE() bool {
	return p == ProtocolIKE || p == ProtocolIKENATT
}

func (p Protocol) IsQUIC() bool {
	return p == ProtocolQUIC
}

func (p Protocol) IsDTLS() bool {
	return p == ProtocolDTLS
}

func (p Protocol) IsOpenVPN() bool {
	return p == ProtocolOpenVPN || p == ProtocolOpenVPNTCP
}

func (p Protocol) TransportNetwork() string {
	if p.IsIKE() || p.IsQUIC() || p.IsDTLS() || p == ProtocolOpenVPN {
		return "udp"
	}
	return "tcp"
}

type GradeStatus string

const (
	GradePass    GradeStatus = "pass"
	GradeWarn    GradeStatus = "warn"
	GradeFail    GradeStatus = "fail"
	GradeUnknown GradeStatus = "unknown"
	// GradeNA is the neutral grade of endpoints that could not be graded (class n/a,
	// unreachable, unconfirmed). It is never counted in Summary.Overall.
	GradeNA GradeStatus = "n/a"
)

// NewStatusCounts returns a status count map with all four GradeStatus keys initialized to 0.
func NewStatusCounts() map[GradeStatus]int {
	return map[GradeStatus]int{
		GradePass:    0,
		GradeWarn:    0,
		GradeFail:    0,
		GradeUnknown: 0,
	}
}

type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
	RiskUnknown  RiskLevel = "unknown"
)

// NewRiskCounts returns a risk count map with all five RiskLevel keys initialized to 0.
func NewRiskCounts() map[RiskLevel]int {
	return map[RiskLevel]int{
		RiskCritical: 0,
		RiskHigh:     0,
		RiskMedium:   0,
		RiskLow:      0,
		RiskUnknown:  0,
	}
}

type RiskAssessment struct {
	Score   int       `json:"score"`   // 0 (lowest risk) to 100 (highest risk); -1 when unknown/error
	Level   RiskLevel `json:"level"`   // "low" | "medium" | "high" | "critical" | "unknown"
	Summary string    `json:"summary"` // 1-2 plain-English sentences describing the risk and action
}

type Target struct {
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	Protocol     Protocol `json:"protocol"`
	SNI          string   `json:"sni,omitempty"`
	Source       string   `json:"source"` // "cli" | "file" | "nmap_xml" | "discover"
	InitWarnings []string `json:"-"`      // copied into EndpointResult.Warnings at scan start
}

type EndpointError struct {
	Code    string `json:"code"`  // "dns_error" | "dial_error" | "timeout" | "probe_budget" | "protocol_error" | "circuit_open"
	Stage   string `json:"stage"` // "resolve" | "starttls" | "tls_handshake" | "tls_groups" | "tls_ciphers" | "ssh_kexinit" | "ssh_hostkeys"
	Message string `json:"message"`
}

type ScanMetadata struct {
	ToolVersion string    `json:"tool_version"`
	ScannedAt   time.Time `json:"scanned_at"`
	DurationMS  int64     `json:"duration_ms"`
	PolicyName  string    `json:"policy_name"` // defaults to PolicyBase if custom policy omits name
	PolicyBase  string    `json:"policy_base"`
	// TreatRejectedPQGroupAs is set only when the policy overrides the default (non_pq_finding).
	TreatRejectedPQGroupAs string `json:"treat_rejected_pq_group_as,omitempty"`
	TargetsTotal           int    `json:"targets_total"`
	SkippedNmapPorts       int    `json:"skipped_nmap_ports,omitempty"`
	// Discovery is the DNS discovery funnel; nil (omitted) when targets did not come from --domain discovery.
	Discovery *Discovery `json:"discovery,omitempty"`
}

// Discovery counts each stage of --domain discovery. Names that do not resolve are
// counted (UnresolvedNames = DNSNames - ResolvedNames) but never scanned.
type Discovery struct {
	DNSNames         int `json:"dns_names"`           // names found by enumeration
	ResolvedNames    int `json:"resolved_names"`      // unique names with at least one public IP
	UnresolvedNames  int `json:"unresolved_names"`    // names that do not resolve / no longer exist
	UniqueIPs        int `json:"unique_ips"`          // unique public IPs
	IPsWithOpenPorts int `json:"ips_with_open_ports"` // IPs with at least one open scanned port
	Endpoints        int `json:"endpoints"`           // host+port+transport+sni targets
}

type Summary struct {
	Total             int                 `json:"total"`
	Reachable         int                 `json:"reachable"` // graded + errored + n/a + partial
	Graded            int                 `json:"graded"`
	Errored           int                 `json:"errored"` // class errored only
	NA                int                 `json:"n_a"`
	Partial           int                 `json:"partial"`
	Unconfirmed       int                 `json:"unconfirmed"`
	Unreachable       int                 `json:"unreachable"`
	Rejected          int                 `json:"rejected"`        // probe-level, final status only
	Throttled         int                 `json:"throttled"`       // probe-level, final status only
	PQIntolerant      int                 `json:"pq_intolerant"`   // probe-level, final status only
	Truncated         int                 `json:"truncated"`       // legacy alias of partial; kept for compatibility
	NamesReachable    int                 `json:"names_reachable"` // unique SNI/host names with at least one reachable probe target
	Names             int                 `json:"names"`           // endpoints in user vocabulary: unique DNS names scanned
	Services          int                 `json:"services"`        // unique name+port+protocol
	ServicesReachable int                 `json:"services_reachable"`
	ServiceClasses    map[string]int      `json:"service_classes"`   // service count per class (all 6 classes)
	NameClasses       map[string]int      `json:"endpoint_classes"`  // endpoint (DNS name) count per class
	ProbeTargets      int                 `json:"probe_targets"`     // IP+port+transport+SNI probed; equals total
	Risk              map[RiskLevel]int   `json:"risk"`              // all 5 keys initialized to 0
	Overall           map[GradeStatus]int `json:"overall"`           // all 4 keys initialized to 0
	KEXHNDL           map[GradeStatus]int `json:"kex_hndl"`          // all 4 keys initialized to 0
	AuthLifetime      map[GradeStatus]int `json:"auth_lifetime"`     // all 4 keys initialized to 0
	ClassicalHygiene  map[GradeStatus]int `json:"classical_hygiene"` // all 4 keys initialized to 0
	CAIssuers         map[string]int      `json:"ca_issuers,omitempty"`
	CloudProviders    map[string]int      `json:"cloud_providers,omitempty"`
	Servers           map[string]int      `json:"servers,omitempty"`

	// Service-level figures (additive keys; the keys above keep their legacy
	// probe-target meaning). A service counts once: its risk and each dimension status
	// are the worst among its graded probe targets; only class=graded services count.
	ServicesGraded   int                `json:"services_graded,omitempty"`
	ServicesPQCReady int                `json:"services_pqc_ready,omitempty"` // worst KEX / HNDL status is pass
	ServiceRisk      map[RiskLevel]int  `json:"service_risk,omitempty"`
	ServiceDims      *ServiceDimensions `json:"service_dimensions,omitempty"`
	ServiceCAs       map[string]int     `json:"service_ca_issuers,omitempty"` // distinct services reporting the issuer
	ServiceProviders map[string]int     `json:"service_cloud_providers,omitempty"`
	ServiceServers   map[string]int     `json:"service_servers,omitempty"`
}

// ServiceDimensions is the per-dimension status count over graded services.
type ServiceDimensions struct {
	KEXHNDL          map[GradeStatus]int `json:"kex_hndl"`
	AuthLifetime     map[GradeStatus]int `json:"auth_lifetime"`
	ClassicalHygiene map[GradeStatus]int `json:"classical_hygiene"`
}

type ScanReport struct {
	SchemaVersion string           `json:"schema_version"`
	Metadata      ScanMetadata     `json:"scan_metadata"`
	Summary       Summary          `json:"summary"`
	Endpoints     []EndpointResult `json:"endpoints"`
}

type EndpointResult struct {
	Target          Target           `json:"target"`
	ResolvedIP      string           `json:"resolved_ip,omitempty"`
	CloudProvider   string           `json:"cloud_provider,omitempty"`
	Server          string           `json:"server,omitempty"`
	ScannedAt       time.Time        `json:"scanned_at"`
	DurationMS      int64            `json:"duration_ms"`
	ProbesSent      int              `json:"probes_sent"`
	ProbesTruncated bool             `json:"probes_truncated,omitempty"`
	TruncatedStage  string           `json:"truncated_stage,omitempty"`  // "tls_groups" | "tls_ciphers" | "ssh_hostkeys"
	TruncatedReason string           `json:"truncated_reason,omitempty"` // a Reason enum value (see reasons.go)
	Warnings        []string         `json:"warnings,omitempty"`         // single consolidated warning slice
	Error           *EndpointError   `json:"error,omitempty"`            // legacy; also populated for n/a, unreachable, unconfirmed and ok=0 partial endpoints
	Reachability    Reachability     `json:"reachability,omitempty"`
	EndpointClass   EndpointClass    `json:"endpoint_class,omitempty"`
	Diagnostic      *Diagnostic      `json:"diagnostic,omitempty"`
	Probes          []ProbeRecord    `json:"probes,omitempty"`
	TLS             *TLSResult       `json:"tls,omitempty"`
	SSH             *SSHResult       `json:"ssh,omitempty"`
	IKE             *IKEResult       `json:"ike,omitempty"`
	Grade           GradeVerdict     `json:"grade"`
	Remediation     *RemediationPlan `json:"remediation,omitempty"`
}

type RemediationPlan struct {
	Priority      string   `json:"priority"`                 // "P0-Critical" | "P1-High" | "P2-Medium" | "P3-Low" | "Info"
	Platform      string   `json:"platform"`                 // e.g. "Cloudflare (CDN/WAF)", "AWS (CloudFront)", "GCP (Cloud LB / GKE Gateway)", "Nginx", "OpenSSH", "GitHub Pages / SaaS", etc.
	Ownership     string   `json:"ownership"`                // "self-managed" | "cloud-managed" | "vendor-managed"
	Summary       string   `json:"summary"`                  // concise 1-2 sentence action summary
	Steps         []string `json:"steps,omitempty"`          // concrete numbered remediation steps
	VendorContact string   `json:"vendor_contact,omitempty"` // explicit vendor escalation advice when vendor-managed
	CANote        string   `json:"ca_note,omitempty"`        // CA PQC certificate issuance readiness note
}

// AppendWarning appends w to out.Warnings if not already present.
func (r *EndpointResult) AppendWarning(w string) {
	if w == "" {
		return
	}
	for _, existing := range r.Warnings {
		if existing == w {
			return
		}
	}
	r.Warnings = append(r.Warnings, w)
}

type CipherSuiteInfo struct {
	ID          uint16 `json:"id"`
	Name        string `json:"name"`
	TLSVersion  string `json:"tls_version"`  // "TLS 1.0" | "TLS 1.1" | "TLS 1.2" | "TLS 1.3"
	KeyExchange string `json:"key_exchange"` // "TLS13" | "ECDHE" | "DHE" | "RSA" | "EXPORT" | "NULL"
	Cipher      string `json:"cipher"`       // "AES-256-GCM" | "AES-128-GCM" | "AES-128-CCM" | "AES-128-CCM-8" | "CHACHA20" | "AES-CBC" | "3DES" | "RC4" | "CAMELLIA" | "ARIA" | "NULL" | "EXPORT"
	AEAD        bool   `json:"aead"`
	CipherBits  int    `json:"cipher_bits"`
}

type NamedGroupInfo struct {
	ID            uint16 `json:"id"`
	Name          string `json:"name"`
	TLSVersion    string `json:"tls_version"`
	IsPQC         bool   `json:"is_pqc"`
	IsHybrid      bool   `json:"is_hybrid"`
	NISTLevel     int    `json:"nist_level,omitempty"`
	DetectionMode string `json:"detection_mode"` // "handshake" | "hrr" | "server_hello"
}

type TLSResult struct {
	StartTLSUsed         bool              `json:"starttls_used"` // true whenever a STARTTLS protocol path is attempted
	StartTLSSupported    *bool             `json:"starttls_supported,omitempty"`
	QUICVersion          string            `json:"quic_version,omitempty"`  // e.g. "QUIC v1" for quic:// endpoints
	DTLSVersion          string            `json:"dtls_version,omitempty"`  // e.g. "DTLS 1.3" | "DTLS 1.2" | "DTLS 1.0"
	VPNTransport         string            `json:"vpn_transport,omitempty"` // e.g. "openvpn-udp" | "openvpn-tcp"
	ALPN                 string            `json:"alpn,omitempty"`          // negotiated ALPN e.g. "h3"
	NegotiatedVersion    string            `json:"negotiated_version,omitempty"`
	NegotiatedCipher     string            `json:"negotiated_cipher,omitempty"`
	NegotiatedGroup      string            `json:"negotiated_group,omitempty"`
	PQCKEXPreferred      *bool             `json:"pqc_kex_preferred,omitempty"` // true/false on Stage 1 TLS 1.3 handshake; nil otherwise
	PQCGroupScanComplete bool              `json:"pqc_group_scan_complete"`
	CipherScanComplete   bool              `json:"cipher_scan_complete"`
	AcceptedVersions     []string          `json:"accepted_versions,omitempty"`
	AcceptedCiphers      []CipherSuiteInfo `json:"accepted_ciphers,omitempty"`
	SupportedGroups      []NamedGroupInfo  `json:"supported_groups,omitempty"`
	CAIssuer             string            `json:"ca_issuer,omitempty"`
	CertChain            []CertInfo        `json:"cert_chain,omitempty"`
	ChainTrust           *ChainTrustInfo   `json:"chain_trust,omitempty"`
}

type CertInfo struct {
	Position           int       `json:"position"` // 0 = leaf
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial"` // lowercase hex (SerialNumber.Text(16))
	IsCA               bool      `json:"is_ca"`
	SelfSigned         bool      `json:"self_signed"`
	SignatureAlgorithm string    `json:"signature_algorithm"` // "SHA256-RSA" | "ECDSA-SHA256" | "Ed25519" | "Ed448" | "ML-DSA-44|65|87" | "SLH-DSA-*" | dotted OID
	SignatureOID       string    `json:"signature_oid"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"` // "RSA" | "ECDSA" | "Ed25519" | "Ed448" | "DSA" | "ML-DSA-44|65|87" | "SLH-DSA-*" | dotted OID
	PublicKeyOID       string    `json:"public_key_oid"`
	PublicKeyBits      int       `json:"public_key_bits,omitempty"`
	PublicKeyCurve     string    `json:"public_key_curve,omitempty"` // "P-256" | "P-384" | "P-521" | "Ed25519" | "Ed448"
	IsPQCSignature     bool      `json:"is_pqc_signature"`
	IsPQCPublicKey     bool      `json:"is_pqc_public_key"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	RemainingDays      int       `json:"remaining_days"` // floor days; negative if expired
	SANDNS             []string  `json:"san_dns,omitempty"`
	SANIPs             []string  `json:"san_ips,omitempty"`
	SHA256Fingerprint  string    `json:"sha256_fingerprint"` // lowercase 64-char hex
	ParseMode          string    `json:"parse_mode"`         // "x509" | "x509+asn1_oid"
}

type ChainTrustInfo struct {
	Trusted           bool   `json:"trusted"`
	HostnameMatched   *bool  `json:"hostname_matched,omitempty"` // nil for IP-only targets
	Expired           bool   `json:"expired"`                    // leaf + non-root intermediates
	NotYetValid       bool   `json:"not_yet_valid"`              // leaf + non-root intermediates
	SelfSigned        bool   `json:"self_signed"`                // leaf-only (CertChain[0].SelfSigned)
	VerificationError string `json:"verification_error,omitempty"`
}

type SSHResult struct {
	Banner            string           `json:"banner,omitempty"`
	KEXAlgorithms     []string         `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms []string         `json:"host_key_algorithms,omitempty"`
	CiphersC2S        []string         `json:"ciphers_c2s,omitempty"`
	CiphersS2C        []string         `json:"ciphers_s2c,omitempty"`
	MACsC2S           []string         `json:"macs_c2s,omitempty"`
	MACsS2C           []string         `json:"macs_s2c,omitempty"`
	CompressionC2S    []string         `json:"compression_c2s,omitempty"`
	CompressionS2C    []string         `json:"compression_s2c,omitempty"`
	HostKeys          []SSHHostKeyInfo `json:"host_keys,omitempty"`
}

type SSHHostKeyInfo struct {
	Algorithm         string       `json:"algorithm"` // negotiated KEXINIT algorithm e.g. "rsa-sha2-512", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"
	KeyType           string       `json:"key_type"`  // "RSA" | "ECDSA" | "Ed25519" | "DSA" | raw wire string
	Bits              int          `json:"bits,omitempty"`
	Curve             string       `json:"curve,omitempty"`    // "P-256" | "P-384" | "P-521"
	SHA256Fingerprint string       `json:"sha256_fingerprint"` // "SHA256:<unpadded-base64>" over full K_S wire blob (matches ssh-keygen -lf)
	IsPQC             bool         `json:"is_pqc"`             // true for wire key types matching PQC families (mldsa, slhdsa, sphincs, dilithium)
	Certificate       *SSHCertInfo `json:"certificate,omitempty"`
}

type SSHCertInfo struct {
	KeyID              string     `json:"key_id"`
	CertType           string     `json:"cert_type"` // "host" | "user"
	SignatureAlgorithm string     `json:"signature_algorithm"`
	ValidAfter         time.Time  `json:"valid_after"`
	ValidBefore        *time.Time `json:"valid_before,omitempty"` // nil when Forever == true
	Forever            bool       `json:"forever,omitempty"`      // true when valid_before >= math.MaxInt64
	RemainingDays      *int       `json:"remaining_days,omitempty"`
	Principals         []string   `json:"principals,omitempty"`
}

type IKETransformInfo struct {
	ID        uint16 `json:"id"`
	Name      string `json:"name"`
	KeyBits   int    `json:"key_bits,omitempty"`
	AEAD      bool   `json:"aead,omitempty"`
	IsPQC     bool   `json:"is_pqc,omitempty"`
	NISTLevel int    `json:"nist_level,omitempty"`
}

type IKEProposalInfo struct {
	Encryption   IKETransformInfo   `json:"encryption"`
	PRF          *IKETransformInfo  `json:"prf,omitempty"`
	Integrity    *IKETransformInfo  `json:"integrity,omitempty"`
	KeyExchange  IKETransformInfo   `json:"key_exchange"`
	AdditionalKE []IKETransformInfo `json:"additional_ke,omitempty"` // RFC 9370 ADDKE1..ADDKE7
}

type IKEResult struct {
	NATTraversal             bool               `json:"nat_traversal"`
	IKEv2Supported           bool               `json:"ikev2_supported"`
	IKEv1Supported           bool               `json:"ikev1_supported"`
	IntermediateExchange     bool               `json:"intermediate_exchange_supported"` // RFC 9242 notify 16438
	UsePPK                   bool               `json:"use_ppk_supported"`               // RFC 8784 notify 16435 / USE_PPK_INT 16441
	VendorIDs                []string           `json:"vendor_ids,omitempty"`
	AcceptedVersions         []string           `json:"accepted_versions,omitempty"` // "IKEv2" | "IKEv1"
	NegotiatedProposal       *IKEProposalInfo   `json:"negotiated_proposal,omitempty"`
	SupportedPQCKeyExchanges []IKETransformInfo `json:"supported_pqc_key_exchanges,omitempty"`
	SupportedKeyExchanges    []IKETransformInfo `json:"supported_key_exchanges,omitempty"`
	SupportedEncryptions     []IKETransformInfo `json:"supported_encryptions,omitempty"`
	SupportedPRFs            []IKETransformInfo `json:"supported_prfs,omitempty"`
	SupportedIntegrities     []IKETransformInfo `json:"supported_integrities,omitempty"`
	PQCScanComplete          bool               `json:"pqc_scan_complete"`
	ClassicalScanComplete    bool               `json:"classical_scan_complete"`
}

type DimensionGrade struct {
	Status  GradeStatus `json:"status"`
	Reasons []string    `json:"reasons,omitempty"`
}

type GradeVerdict struct {
	Overall          GradeStatus    `json:"overall"`
	Incomplete       bool           `json:"incomplete,omitempty"` // true for class partial: graded from collected data only
	Risk             RiskAssessment `json:"risk"`
	KEXHNDL          DimensionGrade `json:"kex_hndl"`
	AuthLifetime     DimensionGrade `json:"auth_lifetime"`
	ClassicalHygiene DimensionGrade `json:"classical_hygiene"`
}

// CanonicalCloudProvider maps provider labels that name the same provider to one
// label. IP-range detection yields the bare "Cloudflare" while HTTP-header
// refinement yields "Cloudflare (CDN/WAF)" for the same kind of endpoint; sub-products
// (AWS (EC2) vs AWS (CloudFront), Cloudflare Zero Trust) stay distinct.
func CanonicalCloudProvider(p string) string {
	if p == "Cloudflare" {
		return "Cloudflare (CDN/WAF)"
	}
	return p
}
