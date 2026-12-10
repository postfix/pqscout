package certinspect

import (
	"strings"

	"github.com/postfix/pqscout/internal/model"
)

type caAlias struct {
	needle string
	name   string
}

// knownCAs maps lowercase Organization/CN substrings to clean, canonical CA names.
// Order matters: more specific brands appear before broader parent strings.
var knownCAs = []caAlias{
	{needle: "let's encrypt", name: "Let's Encrypt"},
	{needle: "letsencrypt", name: "Let's Encrypt"},
	{needle: "google trust services", name: "Google Trust Services"},
	{needle: "digicert", name: "DigiCert"},
	{needle: "geotrust", name: "DigiCert (GeoTrust)"},
	{needle: "thawte", name: "DigiCert (Thawte)"},
	{needle: "rapidssl", name: "DigiCert (RapidSSL)"},
	{needle: "sectigo", name: "Sectigo"},
	{needle: "comodo", name: "Sectigo (Comodo)"},
	{needle: "globalsign", name: "GlobalSign"},
	{needle: "amazon", name: "Amazon Trust Services"},
	{needle: "entrust", name: "Entrust"},
	{needle: "zerossl", name: "ZeroSSL"},
	{needle: "cloudflare", name: "Cloudflare"},
	{needle: "godaddy", name: "GoDaddy"},
	{needle: "go daddy", name: "GoDaddy"},
	{needle: "starfield", name: "GoDaddy (Starfield)"},
	{needle: "microsoft", name: "Microsoft"},
	{needle: "apple", name: "Apple"},
	{needle: "buypass", name: "Buypass"},
	{needle: "ssl.com", name: "SSL.com"},
	{needle: "ssl corp", name: "SSL.com"},
	{needle: "identrust", name: "IdenTrust"},
	{needle: "harica", name: "HARICA"},
	{needle: "hellenic academic", name: "HARICA"},
	{needle: "actalis", name: "Actalis"},
	{needle: "swisssign", name: "SwissSign"},
	{needle: "certum", name: "Certum"},
	{needle: "asseco data systems", name: "Certum"},
	{needle: "quovadis", name: "QuoVadis"},
	{needle: "usertrust", name: "Sectigo (USERTrust)"},
	{needle: "network solutions", name: "Network Solutions"},
	{needle: "trustwave", name: "Trustwave"},
	{needle: "baltimore", name: "DigiCert (Baltimore)"},
	{needle: "verisign", name: "DigiCert (VeriSign)"},
}

// ExtractCAIssuer returns a normalized, human-readable Certificate Authority name
// from a leaf certificate's Issuer DN and SelfSigned flag.
func ExtractCAIssuer(leaf model.CertInfo) string {
	if leaf.SelfSigned {
		return "Self-Signed"
	}
	return NormalizeIssuerDN(leaf.Issuer)
}

// NormalizeIssuerDN parses an RFC 2253 X.509 Issuer DN string (such as the output
// of pkix.Name.String()) and returns a clean CA name suitable for reporting.
func NormalizeIssuerDN(issuerDN string) string {
	raw := strings.TrimSpace(issuerDN)
	if raw == "" {
		return ""
	}

	attrs := parseRDNString(raw)
	org := attrs["O"]
	cn := attrs["CN"]
	ou := attrs["OU"]

	// Match well-known public CAs against Organization first, then CommonName.
	for _, candidate := range []string{org, cn, ou} {
		if candidate == "" {
			continue
		}
		lower := strings.ToLower(candidate)
		for _, alias := range knownCAs {
			if strings.Contains(lower, alias.needle) {
				return alias.name
			}
		}
	}

	if org != "" {
		return org
	}
	if cn != "" {
		return cn
	}
	if ou != "" {
		return ou
	}
	return raw
}

// parseRDNString parses an RFC 2253 distinguished name string (e.g.
// "CN=R11,O=Let's Encrypt,C=US") into a map of uppercase attribute keys to
// their first unescaped value.
func parseRDNString(dn string) map[string]string {
	out := make(map[string]string, 4)
	var parts []string
	var cur strings.Builder
	escaped := false

	for i := 0; i < len(dn); i++ {
		ch := dn[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == ',' || ch == '+' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}

	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if key != "" && val != "" {
			if _, exists := out[key]; !exists {
				out[key] = val
			}
		}
	}
	return out
}
