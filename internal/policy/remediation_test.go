package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func loadTestPolicy(t *testing.T, name string) Policy {
	t.Helper()
	pol, err := Load(name, "")
	if err != nil {
		t.Fatalf("Load(%q): %v", name, err)
	}
	return pol
}

func TestBuildRemediation_PriorityMapping(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	cases := []struct {
		level model.RiskLevel
		want  string
	}{
		{model.RiskCritical, "P0-Critical"},
		{model.RiskHigh, "P1-High"},
		{model.RiskMedium, "P2-Medium"},
		{model.RiskLow, "P3-Low"},
		{model.RiskUnknown, "Info"},
		{"", "Info"},
	}

	for _, tc := range cases {
		ep := model.EndpointResult{
			Target: model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
			TLS:    &model.TLSResult{PQCGroupScanComplete: true, CipherScanComplete: true},
			Grade: model.GradeVerdict{
				Overall: model.GradeFail,
				Risk:    model.RiskAssessment{Level: tc.level, Score: 50},
			},
		}
		if tc.level == model.RiskLow {
			ep.Grade.Overall = model.GradePass
		}
		rem := BuildRemediation(ep, pol)
		if rem == nil {
			t.Fatalf("BuildRemediation returned nil for level %q", tc.level)
		}
		if rem.Priority != tc.want {
			t.Errorf("level %q -> Priority = %q, want %q", tc.level, rem.Priority, tc.want)
		}
	}
}

func TestBuildRemediation_ErrorEndpointTroubleshooting(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	ep := model.EndpointResult{
		Target: model.Target{Host: "down.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "down.example.com"},
		Error:  &model.EndpointError{Code: "timeout", Stage: "tls_handshake", Message: "i/o timeout"},
	}
	ep.Grade = Evaluate(ep, pol, time.Now().UTC())

	rem := BuildRemediation(ep, pol)
	if rem.Priority != "Info" {
		t.Errorf("Priority = %q, want Info", rem.Priority)
	}
	if rem.Summary == "" {
		t.Errorf("Summary should not be empty")
	}
	joined := strings.ToLower(strings.Join(rem.Steps, "\n"))
	for _, want := range []string{"firewall", "reachab", "sni", "timeout"} {
		if !strings.Contains(joined, want) {
			t.Errorf("troubleshooting steps missing %q; steps=%v", want, rem.Steps)
		}
	}
	if rem.VendorContact != "" {
		t.Errorf("unexpected VendorContact on error endpoint: %q", rem.VendorContact)
	}
}

func TestBuildRemediation_VendorManagedSaaS(t *testing.T) {
	nistPol := loadTestPolicy(t, "nist")
	cnsaPol := loadTestPolicy(t, "cnsa2")

	cases := []struct {
		name         string
		ep           model.EndpointResult
		wantPlatform string
	}{
		{
			name: "github_server_banner",
			ep: model.EndpointResult{
				Target: model.Target{Host: "docs.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "docs.example.com"},
				Server: "GitHub.com",
			},
			wantPlatform: "GitHub",
		},
		{
			name: "github_pages_host",
			ep: model.EndpointResult{
				Target: model.Target{Host: "myorg.github.io", Port: 443, Protocol: model.ProtocolTLS, SNI: "myorg.github.io"},
			},
			wantPlatform: "GitHub",
		},
		{
			name: "salesforce",
			ep: model.EndpointResult{
				Target: model.Target{Host: "acme.my.salesforce.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.my.salesforce.com"},
			},
			wantPlatform: "Salesforce",
		},
		{
			name: "zendesk_behind_cloudflare",
			ep: model.EndpointResult{
				Target:        model.Target{Host: "support.acme.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.zendesk.com"},
				CloudProvider: "Cloudflare (CDN/WAF)",
				Server:        "cloudflare",
			},
			wantPlatform: "Zendesk",
		},
		{
			name: "hubspot",
			ep: model.EndpointResult{
				Target: model.Target{Host: "blog.acme.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "1234.hs-sites.com"},
				Server: "HubSpot",
			},
			wantPlatform: "HubSpot",
		},
		{
			name: "atlassian",
			ep: model.EndpointResult{
				Target: model.Target{Host: "acme.atlassian.net", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.atlassian.net"},
			},
			wantPlatform: "Atlassian",
		},
		{
			name: "servicenow",
			ep: model.EndpointResult{
				Target: model.Target{Host: "acme.service-now.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.service-now.com"},
			},
			wantPlatform: "ServiceNow",
		},
		{
			name: "shopify",
			ep: model.EndpointResult{
				Target: model.Target{Host: "shop.acme.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.myshopify.com"},
				Server: "Shopify",
			},
			wantPlatform: "Shopify",
		},
		{
			name: "squarespace",
			ep: model.EndpointResult{
				Target: model.Target{Host: "www.acme.org", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.squarespace.com"},
				Server: "Squarespace",
			},
			wantPlatform: "Squarespace",
		},
		{
			name: "wix",
			ep: model.EndpointResult{
				Target: model.Target{Host: "site.wixsite.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "site.wixsite.com"},
				Server: "Pepyaka",
			},
			wantPlatform: "Wix",
		},
		{
			name: "netlify",
			ep: model.EndpointResult{
				Target: model.Target{Host: "app.netlify.app", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.netlify.app"},
				Server: "Netlify",
			},
			wantPlatform: "Netlify",
		},
		{
			name: "vercel",
			ep: model.EndpointResult{
				Target: model.Target{Host: "web.vercel.app", Port: 443, Protocol: model.ProtocolTLS, SNI: "web.vercel.app"},
				Server: "Vercel",
			},
			wantPlatform: "Vercel",
		},
		{
			name: "heroku",
			ep: model.EndpointResult{
				Target: model.Target{Host: "api.herokuapp.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "api.herokuapp.com"},
			},
			wantPlatform: "Heroku",
		},
		{
			name: "okta",
			ep: model.EndpointResult{
				Target: model.Target{Host: "acme.okta.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.okta.com"},
			},
			wantPlatform: "Okta",
		},
		{
			name: "auth0",
			ep: model.EndpointResult{
				Target: model.Target{Host: "acme.us.auth0.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "acme.us.auth0.com"},
			},
			wantPlatform: "Auth0",
		},
		{
			name: "workday",
			ep: model.EndpointResult{
				Target: model.Target{Host: "wd5.myworkday.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "wd5.myworkday.com"},
			},
			wantPlatform: "Workday",
		},
		{
			name: "docusign",
			ep: model.EndpointResult{
				Target: model.Target{Host: "na4.docusign.net", Port: 443, Protocol: model.ProtocolTLS, SNI: "na4.docusign.net"},
			},
			wantPlatform: "DocuSign",
		},
		{
			name: "sendgrid",
			ep: model.EndpointResult{
				Target: model.Target{Host: "smtp.sendgrid.net", Port: 587, Protocol: model.ProtocolSMTP, SNI: "smtp.sendgrid.net"},
			},
			wantPlatform: "SendGrid",
		},
		{
			name: "mailgun",
			ep: model.EndpointResult{
				Target: model.Target{Host: "smtp.mailgun.org", Port: 587, Protocol: model.ProtocolSMTP, SNI: "smtp.mailgun.org"},
			},
			wantPlatform: "Mailgun",
		},
		{
			name: "mimecast",
			ep: model.EndpointResult{
				Target: model.Target{Host: "us-smtp-inbound-1.mimecast.com", Port: 25, Protocol: model.ProtocolSMTP, SNI: "us-smtp-inbound-1.mimecast.com"},
			},
			wantPlatform: "Mimecast",
		},
		{
			name: "proofpoint",
			ep: model.EndpointResult{
				Target: model.Target{Host: "mxa-001.pphosted.com", Port: 25, Protocol: model.ProtocolSMTP, SNI: "mxa-001.pphosted.com"},
			},
			wantPlatform: "Proofpoint",
		},
		{
			name: "google_workspace_gws",
			ep: model.EndpointResult{
				Target: model.Target{Host: "mail.acme.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "mail.acme.com"},
				Server: "gws",
			},
			wantPlatform: "Google Workspace",
		},
		{
			name: "microsoft_365",
			ep: model.EndpointResult{
				Target: model.Target{Host: "acme-com.mail.protection.outlook.com", Port: 25, Protocol: model.ProtocolSMTP, SNI: "acme-com.mail.protection.outlook.com"},
			},
			wantPlatform: "Microsoft 365",
		},
	}

	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep := tc.ep
			ep.TLS = &model.TLSResult{
				NegotiatedVersion:    "TLS 1.2",
				AcceptedVersions:     []string{"TLS 1.2", "TLS 1.0"},
				PQCGroupScanComplete: true,
				CipherScanComplete:   true,
				CertChain: []model.CertInfo{
					{Position: 0, PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256-RSA", NotAfter: now.Add(180 * 24 * time.Hour)},
				},
			}
			ep.Grade = Evaluate(ep, nistPol, now)

			rem := BuildRemediation(ep, nistPol)
			if rem.Ownership != "vendor-managed" {
				t.Errorf("Ownership = %q, want vendor-managed", rem.Ownership)
			}
			if !strings.Contains(rem.Platform, tc.wantPlatform) {
				t.Errorf("Platform = %q, want substring %q", rem.Platform, tc.wantPlatform)
			}
			if rem.VendorContact == "" {
				t.Fatalf("expected non-empty VendorContact")
			}
			for _, want := range []string{"X25519MLKEM768", "TLS 1.0", "ML-DSA"} {
				if !strings.Contains(rem.VendorContact, want) {
					t.Errorf("VendorContact missing %q: %s", want, rem.VendorContact)
				}
			}
			if len(rem.Steps) < 3 {
				t.Errorf("expected >= 3 steps, got %d", len(rem.Steps))
			}

			// Verify cnsa2 tailors PQC group to SecP384r1MLKEM1024
			ep.Grade = Evaluate(ep, cnsaPol, now)
			cnsaRem := BuildRemediation(ep, cnsaPol)
			if !strings.Contains(cnsaRem.VendorContact, "SecP384r1MLKEM1024") {
				t.Errorf("CNSA2 VendorContact missing SecP384r1MLKEM1024: %s", cnsaRem.VendorContact)
			}
		})
	}
}

func TestBuildRemediation_CloudManagedPlatforms(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	providers := []struct {
		provider string
		wantTerm string
	}{
		{"Cloudflare (CDN/WAF)", "Cloudflare"},
		{"Cloudflare (Zero Trust Access)", "Zero Trust"},
		{"Cloudflare (Zero Trust Tunnel)", "Tunnel"},
		{"Cloudflare (Zero Trust Gateway)", "Gateway"},
		{"AWS (CloudFront)", "CloudFront"},
		{"AWS (ALB/ELB)", "ALB"},
		{"AWS (API Gateway)", "API Gateway"},
		{"AWS (Global Accelerator)", "Global Accelerator"},
		{"AWS (EC2)", "EC2"},
		{"GCP (Cloud LB / GKE Gateway)", "GKE"},
		{"GCP (Cloud Run / GFE)", "Cloud Run"},
		{"GCP (Cloud LB / IAP)", "IAP"},
		{"GCP", "GCP"},
		{"Azure (Front Door)", "Front Door"},
		{"Azure (CDN)", "Azure"},
		{"Azure", "Azure"},
		{"Fastly", "Fastly"},
		{"Akamai", "Akamai"},
		{"Imperva", "Imperva"},
		{"Sucuri", "Sucuri"},
	}

	for _, tc := range providers {
		t.Run(tc.provider, func(t *testing.T) {
			ep := model.EndpointResult{
				Target:        model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
				CloudProvider: tc.provider,
				TLS: &model.TLSResult{
					NegotiatedVersion:    "TLS 1.3",
					AcceptedVersions:     []string{"TLS 1.3", "TLS 1.0"},
					PQCKEXPreferred:      boolPtr(false),
					PQCGroupScanComplete: true,
					CipherScanComplete:   true,
					SupportedGroups: []model.NamedGroupInfo{
						{Name: "X25519", TLSVersion: "TLS 1.3"},
					},
					CertChain: []model.CertInfo{
						{Position: 0, PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256-RSA", NotAfter: time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)},
					},
				},
			}
			ep.Grade = Evaluate(ep, pol, now)
			rem := BuildRemediation(ep, pol)
			if rem.Ownership != "cloud-managed" {
				t.Errorf("Ownership = %q, want cloud-managed", rem.Ownership)
			}
			if !strings.Contains(rem.Platform, tc.wantTerm) {
				t.Errorf("Platform = %q, want substring %q", rem.Platform, tc.wantTerm)
			}
			if len(rem.Steps) < 3 {
				t.Errorf("expected >= 3 steps, got %d", len(rem.Steps))
			}
			joined := strings.Join(rem.Steps, "\n")
			if !strings.Contains(joined, "X25519MLKEM768") {
				t.Errorf("steps missing X25519MLKEM768: %s", joined)
			}
			if !strings.Contains(joined, "TLS 1.0") {
				t.Errorf("steps missing TLS 1.0 remediation: %s", joined)
			}
			if !strings.Contains(joined, "2030-12-31") {
				t.Errorf("steps missing cert expiry cutoff remediation: %s", joined)
			}
		})
	}

	// Verify LOW / passing endpoint produces maintenance steps instead of defect steps
	passEp := model.EndpointResult{
		Target:        model.Target{Host: "good.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "good.example.com"},
		CloudProvider: "Cloudflare (CDN/WAF)",
		TLS: &model.TLSResult{
			NegotiatedVersion:    "TLS 1.3",
			NegotiatedGroup:      "X25519MLKEM768",
			PQCKEXPreferred:      boolPtr(true),
			AcceptedVersions:     []string{"TLS 1.3"},
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", IsPQC: true, IsHybrid: true}},
			CertChain: []model.CertInfo{
				{Position: 0, PublicKeyAlgorithm: "ECDSA", PublicKeyCurve: "P-256", SignatureAlgorithm: "ECDSA-SHA256", NotAfter: now.Add(90 * 24 * time.Hour)},
			},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	passEp.Grade = Evaluate(passEp, pol, now)
	passRem := BuildRemediation(passEp, pol)
	if passRem.Priority != "P3-Low" {
		t.Errorf("pass Priority = %q, want P3-Low", passRem.Priority)
	}
	if !strings.Contains(strings.ToLower(passRem.Summary), "maintain") && !strings.Contains(strings.ToLower(passRem.Summary), "pass") {
		t.Errorf("pass Summary should reflect maintenance/passing state: %q", passRem.Summary)
	}
}

func TestBuildRemediation_CloudflareEdgeTakesPriorityOverOriginNginxBanner(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	ep := model.EndpointResult{
		Target:        model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
		CloudProvider: "Cloudflare (CDN/WAF)",
		Server:        "nginx/1.24.0",
		TLS:           &model.TLSResult{PQCGroupScanComplete: true, CipherScanComplete: true},
	}
	ep.Grade = Evaluate(ep, pol, now)
	rem := BuildRemediation(ep, pol)
	if rem.Ownership != "cloud-managed" || !strings.Contains(rem.Platform, "Cloudflare") {
		t.Errorf("got (%q, %q), want cloud-managed Cloudflare", rem.Ownership, rem.Platform)
	}
}

func TestBuildRemediation_SelfManagedServersAndProtocols(t *testing.T) {
	nistPol := loadTestPolicy(t, "nist")
	cnsaPol := loadTestPolicy(t, "cnsa2")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	webCases := []struct {
		name         string
		server       string
		wantPlatform string
		wantDirective string
	}{
		{"nginx", "nginx/1.24.0", "Nginx", "ssl_ecdh_curve"},
		{"openresty", "openresty/1.25.3", "Nginx", "ssl_ecdh_curve"},
		{"apache", "Apache/2.4.58 (Ubuntu)", "Apache", "SSLOpenSSLConfCmd"},
		{"envoy", "envoy", "Envoy", "ecdh_curves"},
		{"haproxy", "HAProxy", "HAProxy", "ssl-default-bind"},
		{"caddy", "Caddy", "Caddy", "Caddy"},
		{"iis", "Microsoft-IIS/10.0", "Microsoft-IIS", "Schannel"},
		{"uvicorn", "uvicorn", "Uvicorn", "Nginx"},
		{"gunicorn", "gunicorn", "Gunicorn", "Nginx"},
		{"tomcat", "Apache-Coyote/1.1", "Tomcat", "JDK"},
		{"jetty", "Jetty(12.0)", "Jetty", "JDK"},
		{"litespeed", "LiteSpeed", "LiteSpeed", "LiteSpeed"},
	}

	for _, tc := range webCases {
		t.Run(tc.name, func(t *testing.T) {
			ep := model.EndpointResult{
				Target: model.Target{Host: "web.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "web.example.com"},
				Server: tc.server,
				TLS:    &model.TLSResult{PQCGroupScanComplete: true, CipherScanComplete: true, AcceptedVersions: []string{"TLS 1.2"}},
			}
			ep.Grade = Evaluate(ep, nistPol, now)
			rem := BuildRemediation(ep, nistPol)
			if rem.Ownership != "self-managed" {
				t.Errorf("Ownership = %q, want self-managed", rem.Ownership)
			}
			if !strings.Contains(rem.Platform, tc.wantPlatform) {
				t.Errorf("Platform = %q, want %q", rem.Platform, tc.wantPlatform)
			}
			joined := strings.Join(rem.Steps, "\n")
			if !strings.Contains(joined, tc.wantDirective) {
				t.Errorf("Steps missing %q: %s", tc.wantDirective, joined)
			}
		})
	}

	t.Run("openssh_nist_and_cnsa2", func(t *testing.T) {
		ep := model.EndpointResult{
			Target: model.Target{Host: "bastion.example.com", Port: 22, Protocol: model.ProtocolSSH},
			Server: "SSH-2.0-OpenSSH_8.9",
			SSH: &model.SSHResult{
				Banner:            "SSH-2.0-OpenSSH_8.9",
				KEXAlgorithms:     []string{"curve25519-sha256", "diffie-hellman-group1-sha1"},
				HostKeyAlgorithms: []string{"ssh-rsa"},
				CiphersC2S:        []string{"aes256-cbc"},
				MACsC2S:           []string{"hmac-sha1"},
				HostKeys:          []model.SSHHostKeyInfo{{Algorithm: "ssh-rsa", KeyType: "RSA", Bits: 2048}},
			},
		}
		ep.Grade = Evaluate(ep, nistPol, now)
		rem := BuildRemediation(ep, nistPol)
		if rem.Ownership != "self-managed" || rem.Platform != "OpenSSH" {
			t.Errorf("got (%q, %q), want (self-managed, OpenSSH)", rem.Ownership, rem.Platform)
		}
		joined := strings.Join(rem.Steps, "\n")
		for _, want := range []string{"mlkem768x25519-sha256", "KexAlgorithms", "OpenSSH 9.9", "sshd_config"} {
			if !strings.Contains(joined, want) {
				t.Errorf("OpenSSH steps missing %q: %s", want, joined)
			}
		}

		ep.Grade = Evaluate(ep, cnsaPol, now)
		cnsaRem := BuildRemediation(ep, cnsaPol)
		if !strings.Contains(strings.Join(cnsaRem.Steps, "\n"), "mlkem1024nistp384-sha384") {
			t.Errorf("CNSA2 OpenSSH steps missing mlkem1024nistp384-sha384: %v", cnsaRem.Steps)
		}
	})

	t.Run("mail_starttls_unsupported", func(t *testing.T) {
		ep := model.EndpointResult{
			Target: model.Target{Host: "mx.example.com", Port: 25, Protocol: model.ProtocolSMTP},
			TLS: &model.TLSResult{
				StartTLSUsed:      true,
				StartTLSSupported: boolPtr(false),
			},
		}
		ep.Grade = Evaluate(ep, nistPol, now)
		rem := BuildRemediation(ep, nistPol)
		if rem.Priority != "P0-Critical" || rem.Ownership != "self-managed" {
			t.Errorf("got (%q, %q), want (P0-Critical, self-managed)", rem.Priority, rem.Ownership)
		}
		joined := strings.Join(rem.Steps, "\n")
		if !strings.Contains(joined, "STARTTLS") || !strings.Contains(joined, "Postfix") {
			t.Errorf("SMTP steps missing STARTTLS/Postfix guidance: %s", joined)
		}
	})

	t.Run("imap_pop3_ldap_ftp", func(t *testing.T) {
		for _, proto := range []model.Protocol{model.ProtocolIMAP, model.ProtocolPOP3, model.ProtocolLDAP, model.ProtocolFTP} {
			ep := model.EndpointResult{
				Target: model.Target{Host: "svc.example.com", Port: 143, Protocol: proto},
				TLS:    &model.TLSResult{StartTLSUsed: true, StartTLSSupported: boolPtr(true), PQCGroupScanComplete: true, CipherScanComplete: true},
			}
			ep.Grade = Evaluate(ep, nistPol, now)
			rem := BuildRemediation(ep, nistPol)
			if rem.Ownership != "self-managed" || len(rem.Steps) < 2 {
				t.Errorf("proto %s -> unexpected (%q, steps=%d)", proto, rem.Ownership, len(rem.Steps))
			}
		}
	})

	t.Run("ipsec_ikev1_only", func(t *testing.T) {
		ep := model.EndpointResult{
			Target: model.Target{Host: "vpn.example.com", Port: 500, Protocol: model.ProtocolIKE},
			IKE: &model.IKEResult{
				IKEv1Supported:        true,
				IKEv2Supported:        false,
				PQCScanComplete:       true,
				ClassicalScanComplete: true,
			},
		}
		ep.Grade = Evaluate(ep, nistPol, now)
		rem := BuildRemediation(ep, nistPol)
		if rem.Ownership != "self-managed" || !strings.Contains(rem.Platform, "IPsec") {
			t.Errorf("got (%q, %q)", rem.Ownership, rem.Platform)
		}
		joined := strings.Join(rem.Steps, "\n")
		for _, want := range []string{"IKEv1", "RFC 9370", "ML-KEM-768", "strongSwan"} {
			if !strings.Contains(joined, want) {
				t.Errorf("IKE steps missing %q: %s", want, joined)
			}
		}
	})

	t.Run("openvpn_dtls_quic", func(t *testing.T) {
		ovpn := model.EndpointResult{
			Target: model.Target{Host: "ovpn.example.com", Port: 1194, Protocol: model.ProtocolOpenVPN},
			TLS:    &model.TLSResult{VPNTransport: "openvpn-udp", PQCGroupScanComplete: true, CipherScanComplete: true},
		}
		ovpn.Grade = Evaluate(ovpn, nistPol, now)
		if rem := BuildRemediation(ovpn, nistPol); !strings.Contains(rem.Platform, "OpenVPN") || !strings.Contains(strings.Join(rem.Steps, "\n"), "tls-groups") {
			t.Errorf("unexpected OpenVPN remediation: %+v", rem)
		}

		dtls := model.EndpointResult{
			Target: model.Target{Host: "dtls.example.com", Port: 4433, Protocol: model.ProtocolDTLS},
			TLS:    &model.TLSResult{DTLSVersion: "DTLS 1.2", PQCGroupScanComplete: true, CipherScanComplete: true},
		}
		dtls.Grade = Evaluate(dtls, nistPol, now)
		if rem := BuildRemediation(dtls, nistPol); !strings.Contains(rem.Platform, "DTLS") || !strings.Contains(strings.Join(rem.Steps, "\n"), "DTLS 1.3") {
			t.Errorf("unexpected DTLS remediation: %+v", rem)
		}

		quic := model.EndpointResult{
			Target: model.Target{Host: "quic.example.com", Port: 443, Protocol: model.ProtocolQUIC},
			TLS:    &model.TLSResult{QUICVersion: "QUIC v1", PQCGroupScanComplete: true, CipherScanComplete: true},
		}
		quic.Grade = Evaluate(quic, nistPol, now)
		if rem := BuildRemediation(quic, nistPol); !strings.Contains(rem.Platform, "QUIC") || !strings.Contains(strings.Join(rem.Steps, "\n"), "X25519MLKEM768") {
			t.Errorf("unexpected QUIC remediation: %+v", rem)
		}
	})

	t.Run("generic_tls_fallback_mentions_ownership_check", func(t *testing.T) {
		ep := model.EndpointResult{
			Target: model.Target{Host: "unknown.example.com", Port: 8443, Protocol: model.ProtocolTLS, SNI: "unknown.example.com"},
			TLS:    &model.TLSResult{PQCGroupScanComplete: true, CipherScanComplete: true},
		}
		ep.Grade = Evaluate(ep, nistPol, now)
		rem := BuildRemediation(ep, nistPol)
		if rem.Ownership != "self-managed" || rem.Platform != "Generic TLS" {
			t.Errorf("got (%q, %q), want (self-managed, Generic TLS)", rem.Ownership, rem.Platform)
		}
		joined := strings.ToLower(strings.Join(rem.Steps, "\n") + " " + rem.Summary)
		if !strings.Contains(joined, "vendor-managed") || !strings.Contains(joined, "self-hosted") {
			t.Errorf("Generic TLS fallback should advise checking self-hosted vs vendor-managed: %s", joined)
		}
	})
}

func TestBuildRemediation_CANotes(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	cas := []struct {
		issuer   string
		wantWord string
	}{
		{"DigiCert", "DigiCert"},
		{"Let's Encrypt", "ACME"},
		{"Google Trust Services", "Google Trust Services"},
		{"Sectigo", "Sectigo"},
		{"Amazon Trust Services", "ACM"},
		{"GlobalSign", "GlobalSign"},
		{"Entrust", "Entrust"},
		{"Cloudflare", "Cloudflare"},
		{"Self-Signed", "Self-signed"},
		{"Acme Internal Root CA", "Acme Internal Root CA"},
	}

	for _, tc := range cas {
		ep := model.EndpointResult{
			Target: model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS},
			TLS: &model.TLSResult{
				CAIssuer:             tc.issuer,
				PQCGroupScanComplete: true,
				CipherScanComplete:   true,
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		rem := BuildRemediation(ep, pol)
		if rem.CANote == "" {
			t.Fatalf("CAIssuer %q produced empty CANote", tc.issuer)
		}
		if !strings.Contains(rem.CANote, tc.wantWord) {
			t.Errorf("CAIssuer %q CANote missing %q: %s", tc.issuer, tc.wantWord, rem.CANote)
		}
	}

	// Empty CAIssuer -> empty CANote
	noCA := model.EndpointResult{
		Target: model.Target{Host: "ssh.example.com", Port: 22, Protocol: model.ProtocolSSH},
		SSH:    &model.SSHResult{Banner: "SSH-2.0-OpenSSH_9.6"},
	}
	noCA.Grade = Evaluate(noCA, pol, now)
	if rem := BuildRemediation(noCA, pol); rem.CANote != "" {
		t.Errorf("expected empty CANote for SSH endpoint, got %q", rem.CANote)
	}
}

func TestBuildRemediation_VendorManagedSSH(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	t.Run("kex_pass_with_ssh_rsa_defect", func(t *testing.T) {
		ep := model.EndpointResult{
			Target: model.Target{Host: "github.com", Port: 22, Protocol: model.ProtocolSSH},
			Server: "SSH-2.0-babeld-abcdef",
			SSH: &model.SSHResult{
				Banner:            "SSH-2.0-babeld-abcdef",
				KEXAlgorithms:     []string{"mlkem768x25519-sha256", "curve25519-sha256"},
				HostKeyAlgorithms: []string{"ssh-ed25519", "ssh-rsa"},
				CiphersC2S:        []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
				MACsC2S:           []string{"hmac-sha2-256-etm@openssh.com"},
				HostKeys: []model.SSHHostKeyInfo{
					{Algorithm: "ssh-ed25519", KeyType: "Ed25519"},
				},
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		if ep.Grade.KEXHNDL.Status != model.GradePass {
			t.Fatalf("expected KEXHNDL pass, got %s (%v)", ep.Grade.KEXHNDL.Status, ep.Grade.KEXHNDL.Reasons)
		}

		rem := BuildRemediation(ep, pol)
		if rem.Ownership != OwnershipVendorManaged {
			t.Errorf("Ownership = %q, want %q", rem.Ownership, OwnershipVendorManaged)
		}
		if rem.Platform != "GitHub (SSH)" {
			t.Errorf("Platform = %q, want %q", rem.Platform, "GitHub (SSH)")
		}
		allText := rem.Summary + "\n" + strings.Join(rem.Steps, "\n") + "\n" + rem.VendorContact + "\n" + rem.CANote
		for _, forbidden := range []string{"TLS 1.3", "X25519MLKEM768", "CNAME", "ML-DSA", "X.509"} {
			if strings.Contains(allText, forbidden) {
				t.Errorf("SSH remediation must not contain %q; got:\n%s", forbidden, allText)
			}
		}
		if !strings.Contains(strings.ToLower(rem.Summary), "already") || !strings.Contains(strings.ToLower(rem.Summary), "pqc") {
			t.Errorf("Summary should acknowledge active PQC SSH KEX: %q", rem.Summary)
		}
		if !strings.Contains(rem.VendorContact, "ssh-rsa") {
			t.Errorf("VendorContact should mention ssh-rsa defect: %q", rem.VendorContact)
		}
		if !strings.Contains(strings.ToLower(rem.VendorContact), "already active") {
			t.Errorf("VendorContact should acknowledge PQC SSH KEX is already active: %q", rem.VendorContact)
		}
	})

	t.Run("kex_fail_requests_pqc_ssh_kex", func(t *testing.T) {
		ep := model.EndpointResult{
			Target: model.Target{Host: "github.com", Port: 22, Protocol: model.ProtocolSSH},
			SSH: &model.SSHResult{
				Banner:            "SSH-2.0-babeld-abcdef",
				KEXAlgorithms:     []string{"curve25519-sha256"},
				HostKeyAlgorithms: []string{"ssh-ed25519"},
				CiphersC2S:        []string{"chacha20-poly1305@openssh.com"},
				MACsC2S:           []string{"hmac-sha2-256-etm@openssh.com"},
				HostKeys:          []model.SSHHostKeyInfo{{Algorithm: "ssh-ed25519", KeyType: "Ed25519"}},
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		rem := BuildRemediation(ep, pol)
		if rem.Platform != "GitHub (SSH)" {
			t.Errorf("Platform = %q, want %q", rem.Platform, "GitHub (SSH)")
		}
		allText := rem.Summary + "\n" + strings.Join(rem.Steps, "\n") + "\n" + rem.VendorContact
		for _, forbidden := range []string{"TLS 1.3", "X25519MLKEM768", "CNAME", "ML-DSA", "X.509"} {
			if strings.Contains(allText, forbidden) {
				t.Errorf("SSH remediation must not contain %q; got:\n%s", forbidden, allText)
			}
		}
		if !strings.Contains(rem.VendorContact, "mlkem768x25519-sha256") {
			t.Errorf("VendorContact should request mlkem768x25519-sha256: %q", rem.VendorContact)
		}
	})
}

func TestBuildRemediation_KEXPassPreservesPlatformPaths(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	makePassKEXWithLegacyTLS := func(cloudProv, server string) model.EndpointResult {
		ep := model.EndpointResult{
			Target:        model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
			CloudProvider: cloudProv,
			Server:        server,
			TLS: &model.TLSResult{
				NegotiatedVersion:    "TLS 1.3",
				NegotiatedGroup:      "X25519MLKEM768",
				PQCKEXPreferred:      boolPtr(true),
				AcceptedVersions:     []string{"TLS 1.3", "TLS 1.1", "TLS 1.0"},
				PQCGroupScanComplete: true,
				CipherScanComplete:   true,
				SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true}},
				CertChain: []model.CertInfo{
					{Position: 0, PublicKeyAlgorithm: "ECDSA", PublicKeyCurve: "P-256", SignatureAlgorithm: "ECDSA-SHA256", NotAfter: now.Add(90 * 24 * time.Hour)},
				},
				ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		if ep.Grade.KEXHNDL.Status != model.GradePass {
			t.Fatalf("expected KEXHNDL pass for (%q, %q), got %s", cloudProv, server, ep.Grade.KEXHNDL.Status)
		}
		return ep
	}

	cases := []struct {
		name      string
		cloudProv string
		server    string
		wantStep  string
	}{
		{
			name:      "cloudflare_cdn",
			cloudProv: "Cloudflare (CDN/WAF)",
			wantStep:  "In Cloudflare Dashboard -> SSL/TLS -> Edge Certificates, set Minimum TLS Version to TLS 1.2 (or TLS 1.3) to disable deprecated TLS 1.0/1.1 and weak legacy ciphers.",
		},
		{
			name:      "cloudflare_zero_trust",
			cloudProv: "Cloudflare (Zero Trust Access)",
			wantStep:  "Cloudflare Dashboard -> SSL/TLS -> Edge Certificates",
		},
		{
			name:      "aws_cloudfront",
			cloudProv: "AWS (CloudFront)",
			wantStep:  "CloudFront -> Distributions -> Security policy",
		},
		{
			name:      "aws_alb",
			cloudProv: "AWS (ALB/ELB)",
			wantStep:  "EC2 -> Load Balancers -> Listener -> Security policy",
		},
		{
			name:      "gcp_lb",
			cloudProv: "GCP (Cloud LB / GKE Gateway)",
			wantStep:  "Cloud Load Balancing -> SSL policies",
		},
		{
			name:      "azure_front_door",
			cloudProv: "Azure (Front Door)",
			wantStep:  "Front Door / Application Gateway -> TLS policy",
		},
		{
			name:     "nginx",
			server:   "nginx/1.26.0",
			wantStep: "ssl_protocols TLSv1.3 TLSv1.2;",
		},
		{
			name:     "apache",
			server:   "Apache/2.4.62",
			wantStep: "SSLProtocol -all +TLSv1.3 +TLSv1.2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep := makePassKEXWithLegacyTLS(tc.cloudProv, tc.server)
			rem := BuildRemediation(ep, pol)
			sumLower := strings.ToLower(rem.Summary)
			if !strings.Contains(sumLower, "already active") {
				t.Errorf("Summary should acknowledge PQC KEX is already active: %q", rem.Summary)
			}
			if strings.Contains(sumLower, "enable tls 1.3 with x25519mlkem768") || strings.Contains(sumLower, "enforce tls 1.3 with x25519mlkem768") {
				t.Errorf("Summary must not tell operator to enable TLS 1.3 with X25519MLKEM768: %q", rem.Summary)
			}
			joinedSteps := strings.Join(rem.Steps, "\n")
			if !strings.Contains(joinedSteps, tc.wantStep) {
				t.Errorf("Steps missing %q;\ngot:\n%s", tc.wantStep, joinedSteps)
			}
			if strings.Contains(strings.ToLower(joinedSteps), "enable tls 1.3 (required for") || strings.Contains(strings.ToLower(joinedSteps), "upgrade nginx") || strings.Contains(strings.ToLower(joinedSteps), "upgrade apache") {
				t.Errorf("Steps must not advise enabling/upgrading for PQC KEX when already active:\n%s", joinedSteps)
			}
		})
	}
}

func TestBuildRemediation_VendorManagedKEXPassWithLegacyTLS(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	ep := model.EndpointResult{
		Target: model.Target{Host: "mail.acme.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "mail.acme.com"},
		Server: "gws",
		TLS: &model.TLSResult{
			NegotiatedVersion:    "TLS 1.3",
			NegotiatedGroup:      "X25519MLKEM768",
			PQCKEXPreferred:      boolPtr(true),
			AcceptedVersions:     []string{"TLS 1.3", "TLS 1.1"},
			PQCGroupScanComplete: true,
			CipherScanComplete:   true,
			SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true}},
			CertChain: []model.CertInfo{
				{Position: 0, PublicKeyAlgorithm: "ECDSA", PublicKeyCurve: "P-256", SignatureAlgorithm: "ECDSA-SHA256", NotAfter: now.Add(90 * 24 * time.Hour)},
			},
			ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
		},
	}
	ep.Grade = Evaluate(ep, pol, now)
	if ep.Grade.KEXHNDL.Status != model.GradePass {
		t.Fatalf("expected KEXHNDL pass, got %s", ep.Grade.KEXHNDL.Status)
	}

	rem := BuildRemediation(ep, pol)
	if rem.Platform != "Google Workspace" || rem.Ownership != OwnershipVendorManaged {
		t.Errorf("got (%q, %q), want (Google Workspace, vendor-managed)", rem.Platform, rem.Ownership)
	}
	if strings.Contains(rem.VendorContact, "X25519MLKEM768") {
		t.Errorf("VendorContact should NOT ask to enable X25519MLKEM768 when KEXHNDL == pass: %q", rem.VendorContact)
	}
	if !strings.Contains(strings.ToLower(rem.VendorContact), "already active") {
		t.Errorf("VendorContact should acknowledge PQC KEX is already active: %q", rem.VendorContact)
	}
	if !strings.Contains(rem.VendorContact, "TLS 1.1") {
		t.Errorf("VendorContact should mention TLS 1.1 defect: %q", rem.VendorContact)
	}
	if strings.Contains(strings.Join(rem.Steps, "\n"), "X25519MLKEM768") {
		t.Errorf("Steps should not request X25519MLKEM768 when already active: %v", rem.Steps)
	}
}

func TestBuildRemediation_IntermediateOnlyCertExpiry(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	t.Run("intermediate_only_exceeds_cutoff", func(t *testing.T) {
		ep := model.EndpointResult{
			Target:        model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
			CloudProvider: "Cloudflare (CDN/WAF)",
			TLS: &model.TLSResult{
				NegotiatedVersion:    "TLS 1.3",
				NegotiatedGroup:      "X25519MLKEM768",
				PQCKEXPreferred:      boolPtr(true),
				AcceptedVersions:     []string{"TLS 1.3"},
				PQCGroupScanComplete: true,
				CipherScanComplete:   true,
				SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true}},
				CAIssuer:             "DigiCert",
				CertChain: []model.CertInfo{
					{Position: 0, Subject: "CN=app.example.com", Issuer: "CN=DigiCert TLS RSA4096 Root G5", PublicKeyAlgorithm: "ECDSA", PublicKeyCurve: "P-256", SignatureAlgorithm: "ECDSA-SHA256", NotAfter: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)},
					{Position: 1, Subject: "CN=DigiCert Intermediate CA", IsCA: true, SelfSigned: false, PublicKeyAlgorithm: "RSA", PublicKeyBits: 4096, SignatureAlgorithm: "SHA256-RSA", NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)},
				},
				ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		rem := BuildRemediation(ep, pol)
		joined := strings.Join(rem.Steps, "\n")
		if strings.Contains(joined, "Re-issue the certificate with a shorter validity period") {
			t.Errorf("intermediate-only expiry must NOT advise re-issuing leaf certificate:\n%s", joined)
		}
		if !strings.Contains(joined, "intermediate/CA certificate") || !strings.Contains(joined, "DigiCert") {
			t.Errorf("expected intermediate/CA chain guidance mentioning DigiCert:\n%s", joined)
		}
	})

	t.Run("leaf_exceeds_cutoff_keeps_reissue_step", func(t *testing.T) {
		ep := model.EndpointResult{
			Target: model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
			Server: "nginx/1.26.0",
			TLS: &model.TLSResult{
				NegotiatedVersion:    "TLS 1.3",
				NegotiatedGroup:      "X25519MLKEM768",
				PQCKEXPreferred:      boolPtr(true),
				AcceptedVersions:     []string{"TLS 1.3"},
				PQCGroupScanComplete: true,
				CipherScanComplete:   true,
				SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true}},
				CAIssuer:             "DigiCert",
				CertChain: []model.CertInfo{
					{Position: 0, Subject: "CN=app.example.com", PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048, SignatureAlgorithm: "SHA256-RSA", NotAfter: time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)},
				},
				ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		rem := BuildRemediation(ep, pol)
		joined := strings.Join(rem.Steps, "\n")
		if !strings.Contains(joined, "Re-issue the certificate with a shorter validity period") {
			t.Errorf("leaf expiry must keep leaf re-issuance step:\n%s", joined)
		}
	})
}

func TestBuildRemediation_TruncatedScanGuidance(t *testing.T) {
	pol := loadTestPolicy(t, "nist")
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	t.Run("kex_unknown_truncated", func(t *testing.T) {
		ep := model.EndpointResult{
			Target:          model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
			CloudProvider:   "Cloudflare (CDN/WAF)",
			ProbesTruncated: true,
			TruncatedStage:  "tls_groups",
			TruncatedReason: "probe_budget",
			TLS: &model.TLSResult{
				NegotiatedVersion:    "TLS 1.3",
				AcceptedVersions:     []string{"TLS 1.3"},
				PQCGroupScanComplete: false,
				CipherScanComplete:   true,
				CertChain: []model.CertInfo{
					{Position: 0, PublicKeyAlgorithm: "ECDSA", PublicKeyCurve: "P-256", SignatureAlgorithm: "ECDSA-SHA256", NotAfter: now.Add(90 * 24 * time.Hour)},
				},
				ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		rem := BuildRemediation(ep, pol)
		if len(rem.Steps) == 0 {
			t.Fatalf("expected non-empty steps")
		}
		first := rem.Steps[0]
		for _, want := range []string{"truncated", "tls_groups", "probe_budget", "--timeout", "--max-probes-per-host"} {
			if !strings.Contains(first, want) {
				t.Errorf("first step missing %q: %q", want, first)
			}
		}
	})

	t.Run("kex_pass_truncated", func(t *testing.T) {
		ep := model.EndpointResult{
			Target:          model.Target{Host: "app.example.com", Port: 443, Protocol: model.ProtocolTLS, SNI: "app.example.com"},
			Server:          "nginx/1.26.0",
			ProbesTruncated: true,
			TruncatedStage:  "tls_ciphers",
			TruncatedReason: "target_timeout",
			TLS: &model.TLSResult{
				NegotiatedVersion:    "TLS 1.3",
				NegotiatedGroup:      "X25519MLKEM768",
				PQCKEXPreferred:      boolPtr(true),
				AcceptedVersions:     []string{"TLS 1.3"},
				PQCGroupScanComplete: true,
				CipherScanComplete:   false,
				SupportedGroups:      []model.NamedGroupInfo{{Name: "X25519MLKEM768", TLSVersion: "TLS 1.3", IsPQC: true, IsHybrid: true}},
				CertChain: []model.CertInfo{
					{Position: 0, PublicKeyAlgorithm: "ECDSA", PublicKeyCurve: "P-256", SignatureAlgorithm: "ECDSA-SHA256", NotAfter: now.Add(90 * 24 * time.Hour)},
				},
				ChainTrust: &model.ChainTrustInfo{Trusted: true, HostnameMatched: boolPtr(true)},
			},
		}
		ep.Grade = Evaluate(ep, pol, now)
		rem := BuildRemediation(ep, pol)
		if !strings.Contains(strings.ToLower(rem.Summary), "already active") {
			t.Errorf("Summary should acknowledge active PQC KEX: %q", rem.Summary)
		}
		first := rem.Steps[0]
		for _, want := range []string{"truncated", "tls_ciphers", "target_timeout", "--timeout", "--max-probes-per-host"} {
			if !strings.Contains(first, want) {
				t.Errorf("first step missing %q: %q", want, first)
			}
		}
	})
}
