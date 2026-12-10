package certinspect

import (
	"testing"

	"github.com/postfix/pqscout/internal/model"
)

func TestExtractCAIssuer(t *testing.T) {
	tests := []struct {
		name string
		leaf model.CertInfo
		want string
	}{
		{
			name: "self-signed",
			leaf: model.CertInfo{Issuer: "CN=my-host.internal,O=Acme Corp", SelfSigned: true},
			want: "Self-Signed",
		},
		{
			name: "lets encrypt",
			leaf: model.CertInfo{Issuer: "CN=R11,O=Let's Encrypt,C=US"},
			want: "Let's Encrypt",
		},
		{
			name: "digicert",
			leaf: model.CertInfo{Issuer: "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US"},
			want: "DigiCert",
		},
		{
			name: "google trust services",
			leaf: model.CertInfo{Issuer: "CN=WE1,O=Google Trust Services,C=US"},
			want: "Google Trust Services",
		},
		{
			name: "sectigo with escaped comma",
			leaf: model.CertInfo{Issuer: `CN=Sectigo RSA Domain Validation Secure Server CA,O=Sectigo\, Limited,C=GB`},
			want: "Sectigo",
		},
		{
			name: "amazon trust services",
			leaf: model.CertInfo{Issuer: "CN=Amazon RSA 2048 M02,O=Amazon,C=US"},
			want: "Amazon Trust Services",
		},
		{
			name: "globalsign",
			leaf: model.CertInfo{Issuer: "CN=GlobalSign GCC R3 DV TLS CA 2020,O=GlobalSign nv-sa,C=BE"},
			want: "GlobalSign",
		},
		{
			name: "cloudflare",
			leaf: model.CertInfo{Issuer: "CN=Cloudflare Inc ECC CA-3,O=Cloudflare\\, Inc.,C=US"},
			want: "Cloudflare",
		},
		{
			name: "corporate internal CA uses O",
			leaf: model.CertInfo{Issuer: "CN=Corporate Issuing CA 02,O=Acme Enterprise PKI,C=US"},
			want: "Acme Enterprise PKI",
		},
		{
			name: "CN only fallback",
			leaf: model.CertInfo{Issuer: "CN=Internal Root CA"},
			want: "Internal Root CA",
		},
		{
			name: "OU only fallback",
			leaf: model.CertInfo{Issuer: "OU=Security Ops PKI,C=DE"},
			want: "Security Ops PKI",
		},
		{
			name: "empty issuer",
			leaf: model.CertInfo{Issuer: ""},
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractCAIssuer(tc.leaf)
			if got != tc.want {
				t.Errorf("ExtractCAIssuer(%q, selfSigned=%v) = %q, want %q", tc.leaf.Issuer, tc.leaf.SelfSigned, got, tc.want)
			}
		})
	}
}
