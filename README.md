# pqscout

[![CI](https://github.com/postfix/pqscout/actions/workflows/ci.yml/badge.svg)](https://github.com/postfix/pqscout/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/postfix/pqscout)](https://github.com/postfix/pqscout/releases)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**`pqscout`** is a fast, single-binary Go CLI tool for assessing **Post-Quantum Cryptography (PQC)** readiness across an organization's external or internal perimeter. It probes explicitly supplied **TLS / SSL-VPN**, **QUIC / HTTP/3** (`quic://`), **DTLS VPNs** (`dtls://`), **OpenVPN** (`openvpn://` UDP & `openvpn-tcp://`), **TCP STARTTLS** (`smtp`, `imap`, `pop3`, `ldap`, `ftp`), **SSH**, and **IPsec IKEv2 / IKEv1** (`ike://`, `ike-natt://`) endpoints — with zero external runtime binaries — and grades every endpoint against **NIST IR 8547**, **NSA CNSA 2.0**, **BSI/ANSSI**, or custom YAML/JSON policies.

---

## Highlights

- **Multi-protocol perimeter coverage**
  - **TLS & SSL-VPNs** (`tls://`, `https://`, `smtps://`, `imaps://`, `pop3s://`, `ldaps://`, `ftps://`): TLS 1.3–1.0 version & cipher enumeration, hybrid/pure ML-KEM key-exchange detection (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`), preference detection, and full X.509 certificate chain & OID inspection (including FIPS 204 **ML-DSA** and FIPS 205 **SLH-DSA** OIDs).
  - **QUIC / HTTP/3** (`quic://`, `http3://`, `h3://` on UDP/443): Pure-stdlib RFC 9000 / RFC 9001 QUIC v1 handshake (including multi-packet PQC ClientHello fragmentation, Retry tokens, ALPN `h3`, AES-GCM & ChaCha20-Poly1305 packet protection), hybrid ML-KEM key-exchange enumeration, and full X.509 certificate chain verification.
  - **DTLS VPN Transports** (`dtls://` on UDP/443): RFC 9147 DTLS 1.3, RFC 6347 DTLS 1.2, and legacy DTLS 1.0 probing (HelloVerifyRequest cookie handling, fragmented PQC ClientHello / Certificate reassembly, ML-KEM group enumeration, cipher hygiene, and X.509 certificate inspection).
  - **OpenVPN Gateways** (`openvpn://` UDP/1194 & `openvpn-tcp://` TCP/1194): Native `P_CONTROL_HARD_RESET_CLIENT_V2` + `P_CONTROL_V1` control-channel framing driving full TLS 1.3–1.0, ML-KEM PQC group, and X.509 certificate inspection.
  - **TCP STARTTLS** (`smtp`, `imap`, `pop3`, `ldap`, `ftp`): Native protocol upgrades followed by full TLS/PQC/X.509 inspection.
  - **SSH** (`ssh://`): Unauthenticated `KEXINIT` and host-key / OpenSSH host-certificate inspection (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512`, RSA/ECDSA/Ed25519/PQC host keys, certificate lifetimes).
  - **IPsec VPN Gateways** (`ike://` UDP/500 & `ike-natt://` UDP/4500): Unauthenticated IKEv2 `IKE_SA_INIT` probing (with transparent RFC 7296 `COOKIE` and `INVALID_KE_PAYLOAD` retries), RFC 9370 `ADDKE1` / pure **ML-KEM-1024 / 768 / 512** detection, RFC 8784 `USE_PPK` detection, classical cipher/DH/PRF/integrity checks, and legacy **IKEv1** detection.
- **Per-Platform Remediation Action Plans & Vendor Escalation**: Automatically generates prioritized (`P0-Critical` → `P3-Low`), step-by-step remediation instructions tailored to each platform (**Cloudflare**, **AWS CloudFront/ALB/API GW**, **GCP Cloud LB / GKE Gateway**, **Azure**, **Fastly/Akamai**, **Nginx**, **Apache**, **Tomcat/Jetty**, **Envoy**, **HAProxy**, **Caddy**, **IIS**, **OpenSSH**, **SMTP/IMAP/POP3/LDAP/FTP**, **IPsec IKEv2**, **OpenVPN**, **DTLS**), explicit **Contact Vendor** escalation advice for third-party SaaS endpoints (`GitHub`, `Salesforce`, `Zendesk`, `Okta`, `Google Workspace`, `Microsoft 365`, etc.), and **CA PQC readiness notes** per Certificate Authority.
- **CA Issuer, Cloud/CDN/Gateway & Server Attribution**: Automatically extracts normalized Certificate Authority names (`DigiCert`, `Let's Encrypt`, `Google Trust Services`, `Sectigo`, `Amazon Trust Services`, internal CAs) so teams can verify CA PQC-issuance readiness; attributes IPs/CNAMEs/headers to **Cloudflare (CDN/WAF & Zero Trust Access/Tunnel/Gateway)**, **AWS (CloudFront / ALB / API Gateway / EC2)**, **GCP (Cloud LB / GKE Gateway / Cloud Run / GFE)**, **Azure**, **Fastly**, and **Akamai**; and identifies web/SSH server banners (`nginx`, `Apache`, `envoy`, `cloudflare`, `OpenSSH`, etc.).
- **PDF, Excel CBOM (`.xlsx`), CycloneDX 1.6 CBOM, HTML, Markdown, Table & JSON Reports**: a single-file **PDF report** (`--pdf-out`, pure Go, no external tool) with cover, clickable contents, bookmarks, charts, reason-grouped Appendix A, and page numbers; a **multi-sheet Excel CBOM workbook** (`--xlsx-out`, pure Go stdlib, zero extra dependencies) with `Summary`, `Services`, `Certificates`, `Algorithms`, and `Remediation` sheets; a **CycloneDX 1.6 CBOM JSON** (`--cbom-out` / `--format cbom`) for SBOM/CBOM platforms; a self-contained single-page **HTML executive dashboard** (`--html-out` / `--format html`) or multi-page static HTML site (`--html-out DIR`); concise `table`/`markdown` views; complete `json` output (`schema_version: "1.1"`); and offline re-rendering from saved JSON (`--from-json`).
- **Native Domain Perimeter Discovery (`--domain`)**: Built-in pure-Go perimeter pipeline (uses `subfinder`/`dnsx` when installed with built-in CT + direct UDP DNS fallbacks, followed by a rate-limited TCP connect port scanner strictly on PQC ports — no `nmap -sV` network flooding and zero Python dependency).
- **Safe at perimeter scale (thousands of hosts)**: Deduplicated DNS pre-resolution with direct UDP resolver bypass (never hangs `systemd-resolved`), IP-lane fairness (`<= 1` active target per IP), per-IP pacing, per-target probe budgets, and 3-strike dial circuit breakers.
- **Zero external runtime dependencies**: Static `CGO_ENABLED=0` single binary — no Python, `openssl`, `nmap`, `sslyze`, or `ike-scan` required.

---

## Installation

### Prebuilt Binaries (Recommended)
Download the latest static binary archive for your OS/architecture and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/postfix/pqscout/releases) (source `.tar.gz` and `.zip` archives are also attached automatically to every release):

**Linux (`amd64` / `arm64`):**
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf pqscout_v0.3.0_linux_amd64.tar.gz
./pqscout --version
```

**macOS (`arm64` Apple Silicon / `amd64` Intel):**
```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
tar -xzf pqscout_v0.3.0_darwin_arm64.tar.gz
./pqscout --version
```

**Windows (`amd64` / `arm64`, PowerShell):**
```powershell
Expand-Archive pqscout_v0.3.0_windows_amd64.zip -DestinationPath .\pqscout
.\pqscout\pqscout.exe --version
```

### Install with Go (Go 1.26+)
```bash
go install github.com/postfix/pqscout/cmd/pqscout@latest
```

For building from source, running the test suite, cross-compiling, or cutting a release, see [BUILD.md](./BUILD.md).

---

## Quick Start

```bash
# Scan a single HTTPS endpoint (concise Risk Score + summary on stdout)
pqscout example.com

# Full enterprise domain perimeter assessment (subdomains -> DNS -> rate-limited PQC portscan -> scan -> HTML/PDF/Excel CBOM/CycloneDX CBOM/JSON/MD)
pqscout --domain example.com --policy nist --concurrency 128 --timeout 3s --per-host-delay 10ms \
  --html-out report.html --pdf-out report.pdf --xlsx-out report.xlsx --cbom-out report.cbom.json \
  --json-out report.json --md-out report.md

# Live multi-protocol scan outputting Excel CBOM + CycloneDX 1.6 CBOM + PDF
pqscout https://cloudflare.com quic://cloudflare.com ssh://github.com \
  --xlsx-out live-cbom.xlsx --cbom-out live.cbom.json --pdf-out live.pdf --json-out live.json

# Convert an existing scan JSON offline into Excel CBOM, CycloneDX 1.6 CBOM, PDF, or HTML (no network scan)
pqscout --from-json report.json --xlsx-out report.xlsx --cbom-out report.cbom.json --pdf-out report.pdf

# Scan mixed TLS, QUIC/HTTP3, DTLS, OpenVPN, IPsec, SSH, and SMTP STARTTLS endpoints
pqscout https://example.com quic://example.com dtls://vpn.example.com openvpn://vpn.example.com ike://vpn.example.com ssh://bastion.example.com --json-out report.json

# Audit under NSA CNSA 2.0 policy
pqscout --policy cnsa2 https://example.com ike://vpn.example.com --json-out cnsa2-report.json

# Audit a high-sensitivity / HVA inventory under IR 8547 accelerated deadlines (OMB M-26-15)
pqscout --targets hva.txt --policy nist-hva --json-out hva.json --html-out hva.html

# Scan an inventory file at high speed (thousands of hosts)
pqscout --targets perimeter.txt --concurrency 128 --timeout 3s --per-host-delay 10ms --json-out perimeter.json --md-out perimeter.md

# Import targets directly from an nmap XML scan (TCP + UDP 500/4500)
pqscout --nmap-xml perimeter.xml --policy nist --json-out nmap-pqc.json

# Scan internal services signed by a corporate CA and fail CI on warnings
pqscout --targets internal.txt --ca-bundle corp-ca.pem --policy bsi-anssi --fail-on-warn --json-out internal.json
```

### Executive HTML Dashboard (`--html-out` / `--format html`)
Generate a single self-contained offline HTML5 report with executive KPI cards, interactive SVG charts (Risk Distribution donut, PQC Compliance Dimensions, clickable CA Issuers / Cloud & CDN Providers / Servers bar charts), prioritized **Remediation Action Plan** cards (with **Contact Vendor** escalation callouts for third-party SaaS and **CA PQC Readiness** notes), live search, multi-column filtering/sorting, expandable endpoint details, and CSV export:

![pqscout Executive HTML Report](./docs/images/html-report.png)

### PDF report (`--pdf-out FILE.pdf`)
Writes one self-contained A4 PDF for readers who will not open the HTML: it is built inside the single static binary (no browser, `wkhtmltopdf` or other external tool, no cgo) and works together with `--json-out`, `--md-out` and `--html-out`. A path that cannot be written exits 3, like the other outputs. The output is deterministic: the same report gives byte-identical bytes (creation date = scan time, no random id).

Unit: the whole PDF counts **services** (name + port + protocol) for the verdict, the risk distribution, the compliance dimensions, the remediation group sizes and the inventory, so every figure fits under the services total. A service is rated by its worst IP address (worst risk, and worst status per dimension: fail > warn > unknown > pass); only graded services are counted, and the page says "N graded services of M services". Per-IP counts are not shown in any output. The HTML, site, Markdown and table outputs use the same service-level figures as the PDF, so they reconcile exactly.

Contents, in order: cover (scope, policy, tool version, scan date, duration, "N of M services PQC-ready"); clickable table of contents (every page has "Page X of Y" and a "Contents" link, and the PDF outline mirrors the contents including every remediation group); summary (discovery funnel with the endpoint / service definitions, KPI tiles, risk distribution and the three compliance dimensions, all per graded service, service classes with their plain meaning); top critical and high findings; the remediation plan, grouped as in the HTML report; inventory (CA issuers, cloud / CDN providers, servers, TLS key-exchange groups as bar charts, counted in services); diagnostics (why services are not graded, the CDN "edge, not origin" note, all `pq_intolerant` services with the IP addresses that failed, non-graded services); Appendix A (failing and high-risk services grouped by 1–2 sentence risk reason, worst risk first, header repeated on every page); Appendix B (methodology and definitions).

The PDF stays readable for large scans (a scan of 5,000 services gives about 45 pages): lists are capped and each cap prints an "N more ... see the JSON report" line. Caps: top findings 40, remediation steps 8 per group, reason groups 40, `pq_intolerant` services 1000, non-graded services 300, Appendix A 1500, inventory charts 8 entries each, the contents and the PDF outline list every remediation group (the contents flows onto a second page). Text outside Latin, Greek and Cyrillic (the embedded Go fonts) is printed as `?`.

Navigation: every contents row is one full-width link, every page footer links back to "Contents", and the PDF outline (bookmark panel) holds the sections plus one entry per remediation group.

### Multi-page HTML site (`--html-out DIR`)
`--html-out` has two modes. When the path ends in `.html` it writes the single self-contained page above (unchanged). Otherwise (an existing directory, a path ending in `/`, or any path without a `.html` suffix) it writes a static multi-page site into that directory (the directory is created; its parent must exist), meant for scans too big for one page:

| File | Content |
| --- | --- |
| `index.html` | funnel (DNS names, endpoints = names with an open service, services), KPI cards, risk and compliance charts, CA / provider / server top lists, service-class summary with the grouped reason table, and the top 30 remediation groups |
| `endpoints-NNN.html` | one row per DNS name (200 per page): services, worst class, worst risk, risk summary, providers, links to its services |
| `services-NNN.html` | one row per service name+port+protocol (500 per page): class, number of IPs, grade, risk, PQ group result, CA, provider; an expandable `<details>` lists the IP addresses (IP, class, diagnostic, retries), the leaf certificate (subject, issuer, expiry, chain length) and the remediation reference |
| `diagnostics-NNN.html` | non-graded services only (200 per page); page 1 holds the counts grouped by class and reason; each row expands to its probes (stage, group, status, reason, evidence, retries) |
| `remediation.html` | the full remediation plan |
| `style.css` | shared stylesheet (same theme as the single page) |

Every page carries the tab bar Overview, Endpoints, Services, Diagnostics, Remediation with the current tab highlighted, a "Back to overview" link and, on paged lists, Prev / Next and a page index. Lists are sorted worst first (errored and critical, then high, partial, n/a, unconfirmed, unreachable, then medium and low), then by name. A page is closed early at about 2 MB, so no page grows past a few MB. The site uses relative links and no JavaScript: open `index.html` from disk, or use `--pdf-out` for a single file you can send on.

### Excel CBOM Workbook (`--xlsx-out FILE.xlsx`)
Writes a native, pure-Go OOXML Excel workbook (`.xlsx`, zero external dependencies, deterministic bytes, formula-injection safe) designed for large perimeter audits, spreadsheet filtering, and pivot tables. Every data sheet includes a frozen header row, auto-filter, numeric columns, and risk/grade color coding:

| Sheet | Granularity | Content |
| --- | --- | --- |
| `Summary` | Aggregate | Scan metadata, discovery funnel, graded-service risk distribution, compliance dimensions, service classes, and top CAs / providers / servers |
| `Services` | 1 row per service (`name:port/protocol`, worst IP) | 38 columns: IPs, provider, server/banner, overall & split grades, risk level & score, PQC readiness, negotiated & accepted protocols/KEX/ciphers, leaf cert summary, 1–2 sentence risk summary, auth/hygiene reasons, remediation priority/platform/summary, and diagnostics |
| `Certificates` | 1 row per X.509 cert or SSH host key | Full chain inventory (`X.509 Leaf`, `X.509 Intermediate CA`, `X.509 Cross-Signed Root`, `X.509 Root CA`, `SSH Host Key`) with subject, issuer, key algorithm/bits/curve, signature algorithm/OID, validity dates, remaining days, trust flags, and SHA-256 fingerprint |
| `Algorithms` | 1 row per unique algorithm / protocol | Aggregated CBOM summary (TLS/QUIC/SSH/IKE KEX, ciphers, MACs, protocols, X.509 keys & signatures) with PQC status, NIST level, service counts, and sample services |
| `Remediation` | 1 row per remediation group | Prioritized action plan with platform, ownership, service count, numbered steps, vendor contact notes, CA PQC notes, and sample services |

### CycloneDX 1.6 CBOM (`--cbom-out FILE.json` / `--format cbom`)
Emits a deterministic **CycloneDX 1.6 Cryptography Bill of Materials (CBOM)** JSON document (`$schema: "http://cyclonedx.org/schema/bom-1.6.schema.json"`, `bomFormat: "CycloneDX"`, `specVersion: "1.6"`):

- **`components`**: Deduplicated `type: "cryptographic-asset"` entries for every observed `algorithm` (TLS/QUIC/SSH/IKE KEX, cipher suites, MACs, signature & public-key algorithms with `primitive`, `mode`, `parameterSetIdentifier`, and `nistQuantumSecurityLevel`), `protocol` (`TLS 1.3`, `TLS 1.2`, `QUIC v1`, `SSH-2.0`, `IKEv2`, etc.), `certificate` (X.509 certificates deduplicated by SHA-256 fingerprint with `signatureAlgorithmRef` and `subjectPublicKeyRef`), and `related-crypto-material` (SSH host keys).
- **`services`**: One CycloneDX `service` per scanned `name:port/protocol` with `endpoints`, `provider`, and `pqscout:*` properties (`class`, `overall_grade`, `risk_level`, `risk_score`, `risk_summary`, `pqc_ready`, `ip_addresses`).
- **`dependencies`**: Links every `service` `bom-ref` to the exact `dependsOn` cryptographic asset `bom-ref`s it uses.

```bash
# Stream CycloneDX 1.6 CBOM to stdout and inspect PQC KEM components with jq
pqscout https://cloudflare.com --format cbom | jq '.components[] | select(.cryptoProperties.algorithmProperties.primitive == "kem") | {name, nistLevel: .cryptoProperties.algorithmProperties.nistQuantumSecurityLevel}'

# Convert an existing scan JSON offline into Excel CBOM + CycloneDX 1.6 CBOM
pqscout --from-json report.json --xlsx-out report.xlsx --cbom-out report.cbom.json
```

### Example Terminal Output
```text
PQC Perimeter Assessment Report
Policy: nist (base: nist) | Tool: v0.3.0 | Scanned: 2026-12-10T18:59:56Z | Duration: 5228ms
Services (name+port+protocol): Total=3 Reachable=3 | Graded=3 | Risk (graded services): critical=1 high=0 medium=2 low=0 unknown=0 | PQC-ready (KEX/HNDL pass)=2
CA Issuers (services): Google Trust Services (2), Amazon Trust Services (1)
Cloud / CDN (services): AWS (CloudFront) (1), Cloudflare (CDN/WAF) (1), GCP / Google Frontend (1)
Servers (services): cloudflare (1), gws (1), nginx/1.26.2 (1)

Endpoint            Protocol  Provider               Server        CA Issuer              Risk               Risk Summary
--------            --------  --------               ------        ---------              ----               ------------
cloudflare.com:443  tls       Cloudflare (CDN/WAF)   cloudflare    Google Trust Services  LOW (10/100)       Supports approved PQC key exchange (X25519MLKEM768), protecting TLS 1.3 sessions against harvest-now-decrypt-later attacks.
www.google.com:443  tls       GCP / Google Frontend  gws           Google Trust Services  LOW (10/100)       Supports approved PQC key exchange (X25519MLKEM768), protecting TLS 1.3 sessions against harvest-now-decrypt-later attacks.
aws.amazon.com:443  tls       AWS (CloudFront)       nginx/1.26.2  Amazon Trust Services  HIGH (55/100)      Exposed to harvest-now-decrypt-later attacks: no policy-approved PQC TLS key exchange is supported.
```

### Example JSON Output & `jq` Queries
Full cryptographic observations (TLS versions, every accepted cipher suite, classical & PQC named groups, X.509 certificate chains/OIDs/fingerprints, normalized CA issuers, Cloud/CDN/Gateway & server banners, SSH `KEXINIT`/host keys/certs, IPsec IKEv2/IKEv1 proposals & ML-KEM/PPK flags, and split policy grades) are emitted via `--format json` or `--json-out`:

```json
{
  "schema_version": "1.0",
  "scan_metadata": {
    "tool_version": "v0.3.0",
    "policy_name": "nist",
    "policy_base": "nist",
    "targets_total": 1
  },
  "summary": {
    "total": 1,
    "errored": 0,
    "truncated": 0,
    "risk": { "critical": 0, "high": 0, "medium": 0, "low": 1, "unknown": 0 },
    "overall": { "pass": 1, "warn": 0, "fail": 0, "unknown": 0 },
    "ca_issuers": { "Google Trust Services": 1 },
    "cloud_providers": { "Cloudflare (CDN/WAF)": 1 },
    "servers": { "cloudflare": 1 }
  },
  "endpoints": [
    {
      "target": { "host": "example.com", "port": 443, "protocol": "tls", "sni": "example.com" },
      "resolved_ip": "104.16.132.229",
      "cloud_provider": "Cloudflare (CDN/WAF)",
      "server": "cloudflare",
      "tls": {
        "negotiated_version": "TLS 1.3",
        "negotiated_group": "X25519MLKEM768",
        "pqc_kex_preferred": true,
        "ca_issuer": "Google Trust Services",
        "accepted_versions": ["TLS 1.3", "TLS 1.2"],
        "accepted_ciphers": [ "..." ],
        "supported_groups": [ "..." ],
        "cert_chain": [ "..." ]
      },
      "grade": {
        "overall": "pass",
        "risk": {
          "score": 10,
          "level": "low",
          "summary": "Supports approved PQC key exchange (X25519MLKEM768)..."
        },
        "kex_hndl": { "status": "pass" },
        "auth_lifetime": { "status": "pass" },
        "classical_hygiene": { "status": "pass" }
      }
    }
  ]
}
```

Filter high/critical findings from a large scan with `jq`:
```bash
jq -r '.endpoints[] | select(.grade.risk.level == "critical" or .grade.risk.level == "high") | "\(.target.protocol)://\(.target.host):\(.target.port)\t\(.grade.risk.level) (\(.grade.risk.score))\t\(.grade.risk.summary)"' perimeter.json
```

---

## Built-in Policy Profiles

| Policy (`--policy`) | Intended Standard | TLS / QUIC / DTLS / OpenVPN PQC KEX | SSH PQC KEX | IPsec / IKEv2 PQC | Auth / Key Minimums & Expiry Cutoffs | Classical Hygiene |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`nist`** *(default)* | NIST IR 8547 (Commercial / Enterprise) | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024` (`MLKEM512` = warn) | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761*` | `ML-KEM-768`, `ML-KEM-1024` (`ML-KEM-512` & RFC 8784 `USE_PPK` = warn) | RSA >= 2048, ECC >= 256, EdDSA allowed; warn > `2030-12-31`, fail > `2035-12-31` | Min TLS 1.2 (warns if TLS 1.3 missing); fails TLS 1.0/1.1, RC4/3DES/NULL/SHA1/MD5; IKEv1 alongside IKEv2 = warn |
| **`nist-hva`** | NIST IR 8547 §4 / OMB M-26-15 accelerated (HVA / high-impact) | Same approved groups as `nist` | Same as `nist` | Same as `nist` | Same key minima as `nist`; warn > `2030-12-31`, **fail > `2031-12-31`** (classical cert lifetime past PQC-signature deadline) | Min TLS 1.2; **fails if TLS 1.3 missing** (support required; TLS 1.2 may remain); same weak-cipher/IKEv1 hygiene as `nist` |
| **`cnsa2`** | NSA CNSA 2.0 (National Security Systems) | `SecP384r1MLKEM1024`, `MLKEM1024` only | `mlkem1024nistp384-sha384` only | `ML-KEM-1024` only (`USE_PPK` = fail) | RSA >= 3072, ECC >= 384, **EdDSA disallowed**; warn > `2028-12-31`, fail > `2030-12-31` | **Min TLS 1.3**, `TLS_AES_256_GCM_SHA384` only; SSH AES-256 + SHA2-384/512 only; IKEv2 `AES-256-GCM-16` only; **any IKEv1 = fail** |
| **`bsi-anssi`** | BSI TR-02102 / ANSSI (Hybrid-Mandatory EU) | Hybrid only: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | `mlkem768*`, `mlkem1024*`, `sntrup761*` | `ML-KEM-768`, `ML-KEM-1024` (`USE_PPK` = warn) | RSA >= 2048 (warn < 3072), ECC >= 256, EdDSA allowed; warn > `2030-12-31`, fail > `2035-12-31` | Min TLS 1.2; warns on any TLS 1.2 CBC, `TLS_RSA_*` KEX, IKEv2 CBC, or dual IKEv1 |

`nist-hva` keeps default `nist` PQC KEX rules and only tightens migration cutoffs for operator-selected high-sensitivity target lists. It does **not** auto-classify assets as HVA, does **not** require ML-DSA leaf certificates today, and does **not** ban TLS 1.2 when TLS 1.3 is also offered (OMB M-26-15 requires TLS 1.3 *support*). Classical certificate `notAfter` past `2031-12-31` is treated as a fail for accelerated signature-migration planning (IR 8547 §4).

### Risk Score Scale (`0–100`)
Each endpoint is scored across three independent dimensions (`KEX/HNDL` up to 50 pts + `Auth/Lifetime` up to 25 pts + `Classical Hygiene` up to 25 pts):
- **`LOW (0–20)`**: Approved PQC key exchange active; only minor migration posture notes (e.g., classical cert auth, legacy TLS 1.2 fallback, or out-of-band IPsec `IKE_AUTH` cert check).
- **`MEDIUM (21–45)`**: Partial PQC protection (e.g., PQC group supported but not preferred, `ML-KEM-512` / RFC 8784 `USE_PPK` interim mitigation, or scan truncated).
- **`HIGH (46–74)`**: Exposed to harvest-now-decrypt-later (HNDL) attacks — no policy-approved PQC key exchange.
- **`CRITICAL (75–100)`**: HNDL-exposed plus severe auth/hygiene defects (expired/weak certs, TLS 1.0/1.1, weak ciphers/DH/hashes, plaintext STARTTLS, or IKEv1-only).
- **`UNKNOWN (-1)`**: Unreachable, DNS failure, timeout, or protocol error.

---

## Target Inputs

### 1. Direct CLI Arguments
Flags may appear before, between, or after targets (use `--` to terminate flag parsing):
- Schemeless host: `example.com` (`tls:443`), `bastion.example.com:22` (`ssh`), `vpn.example.com:500` (`ike`), `vpn.example.com:4500` (`ike-natt`), `vpn.example.com:1194` (`openvpn`)
- Explicit URIs: `https://`, `tls://`, `quic://`, `http3://`, `h3://`, `dtls://`, `openvpn://`, `ovpn://`, `openvpn-udp://`, `openvpn-tcp://`, `ovpn-tcp://`, `smtps://`, `imaps://`, `pop3s://`, `ldaps://`, `ftps://`, `smtp://`, `imap://`, `pop3://`, `ldap://`, `ftp://`, `ssh://`, `ike://`, `ikev2://`, `ipsec://`, `ike-natt://`
- Explicit SNI override for IP/virtual-host targets: `tls://203.0.113.10:443?sni=api.example.com`

*(CIDR ranges and wildcard hostnames are intentionally rejected to keep scans strictly scoped to explicit assets.)*

### 2. Target Inventory File (`--targets`)
```text
# Comments and blank lines are ignored.
# Supports URIs or columns: host[:port] [protocol] [sni]
https://www.example.com
203.0.113.10:443 tls api.example.com
mail.example.com:587 smtp
ldap.example.com ldaps
ssh://bastion.example.com:2222
ike://vpn.example.com
ike-natt://vpn.example.com:4500
quic://edge.example.com
dtls://vpn.example.com:443
openvpn://vpn.example.com:1194
openvpn-tcp://vpn.example.com:443
```

### 3. Nmap XML Import (`--nmap-xml`)
Imports open TCP services (`https`, `https-alt`, `tunnel="ssl"`, `smtps`, `imaps`, `pop3s`, `ldaps`, `ftps`, `smtp`, `submission`, `imap`, `pop3`, `ldap`, `ftp`, `ssh`, `openvpn`) and open UDP services (`500/isakmp`, `4500/nat-t-ike`, `1194/openvpn`, `quic`/`http3`, `dtls`) from `nmap -oX` files (up to `64 MiB`), automatically deriving SNI from `<hostname type="user">` or PTR records for TLS-family ports.

Example `nmap` discovery command:
```bash
nmap -sS -sU -sV -p T:21,22,25,110,143,389,443,465,587,636,990,993,995,1194,8443,U:443,500,1194,4500 -oX perimeter.xml -iL hosts.txt
pqscout --nmap-xml perimeter.xml --concurrency 64 --json-out nmap-pqc.json
```

### 4. Native Domain Perimeter Discovery (`--domain`)
For full domain-level perimeter assessments, pass `--domain example.com` directly to `pqscout` (no Python wrapper or `nmap -sV` required):
1. **Subdomain enumeration**: Uses `subfinder` when installed in `PATH` or `~/go/bin`, automatically falling back to built-in parallel passive CT/DNS HTTP sources.
2. **High-concurrency DNS resolution**: Uses `dnsx` when installed, falling back to a direct pure-Go UDP resolver (`1.1.1.1`/`8.8.8.8`) that never stalls `systemd-resolved`, and filters to globally routable public IPs.
3. **Quiet, rate-limited TCP port scanning**: Scans unique public IPs strictly on the 15 PQC ports (`21,22,25,110,143,389,443,465,587,636,990,993,995,1194,8443`, or custom `--ports`) using the built-in pure-Go TCP connect scanner (or `--portscanner naabu` in connect mode) — zero service-probe flooding.
4. **Full PQC + CA + Cloud/CDN + Server Assessment**: Expands open ports back to per-SNI targets, inspects TLS/STARTTLS/SSH/QUIC/OpenVPN, identifies Cloud/CDN/Gateway providers & web servers, extracts CA issuer names, and writes executive HTML / Markdown / JSON reports.

```bash
# End-to-end perimeter assessment -> executive HTML dashboard + JSON
pqscout --domain example.com --policy nist --concurrency 64 --html-out perimeter.html --json-out perimeter.json

# Restrict to HTTPS/8443/SSH, include QUIC/HTTP3, and use naabu connect-mode scanner
pqscout --domain example.com --ports 22,443,8443 --include-quic --portscanner naabu --portscan-rate 500 --html-out perimeter.html
```

---

## Custom Policy Override (`--policy-file`)

Supply a YAML 1.2 or JSON file (`1 MiB` max; unknown fields are rejected strictly). Any omitted field inherits from `base` (which defaults to `--policy`):

```yaml
name: corp-2029
base: nist                        # nist | nist-hva | cnsa2 | bsi-anssi
kex:
  approved_tls_groups: ["X25519MLKEM768", "SecP384r1MLKEM1024"]
  approved_ssh_kex: ["mlkem768x25519-sha256", "mlkem1024nistp384-sha384"]
  approved_ike_pqc: ["ML-KEM-768", "ML-KEM-1024"]
  warn_only_tls_groups: ["MLKEM512"]
  warn_only_ike_pqc: ["ML-KEM-512"]
  allow_ike_ppk_warn: true        # false treats RFC 8784 PPK without ML-KEM as fail
  require_hybrid: true            # true rejects standalone non-hybrid PQC groups
  warn_on_classical_preference: true
auth_lifetime:
  min_rsa_bits: 2048
  warn_rsa_bits: 3072
  min_ecc_bits: 256
  allow_eddsa: true
  warn_expiry_after: "2028-12-31" # YYYY-MM-DD (UTC end-of-day)
  fail_expiry_after: "2030-12-31"
  fail_on_untrusted_chain: true
classical_hygiene:
  min_tls_version: "TLS 1.2"      # "TLS 1.2" | "TLS 1.3"
  allowed_tls13_ciphers: []       # e.g. ["TLS_AES_256_GCM_SHA384"]
  warn_missing_tls13: true
  fail_missing_tls13: false       # true in nist-hva (require TLS 1.3 support)
  tls12_cbc_policy: "cbc_only"    # "cbc_only" | "any" | "ignore"
  warn_tls_rsa_kex: false
  fail_ssh_kex: ["*-sha1*", "diffie-hellman-group1-*"]
  allowed_ssh_ciphers: []
  fail_ssh_ciphers: ["arcfour*", "3des-cbc", "blowfish-cbc", "cast128-cbc", "none"]
  warn_ssh_ciphers: ["aes*-cbc"]
  allowed_ssh_macs: []
  fail_ssh_macs: ["hmac-md5*", "hmac-sha1*", "umac-64*", "none"]
  fail_ikev1: true
  allowed_ike_encryptions: []     # e.g. ["AES-256-GCM-16"]
```

---

## CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--domain` | `""` | Comma-separated root domains for native perimeter discovery (CT/subfinder + DNS + rate-limited PQC port scan). |
| `--ports` | `21,22,...,8443` | Comma-separated TCP ports for `--domain` discovery (defaults to the 15 PQC ports). |
| `--portscanner` | `builtin` | Port scanner backend for `--domain` discovery: `builtin` (pure-Go TCP connect) or `naabu`. |
| `--portscan-rate` | `500` | Maximum TCP connect dials per second during `--domain` discovery (`> 0`). |
| `--include-quic` | `false` | Also probe `quic://` (HTTP/3) on every open TCP 443 host discovered via `--domain`. |
| `--dns-servers` | `""` | Comma-separated DNS servers (e.g. `1.1.1.1:53,8.8.8.8:53`) to bypass `systemd-resolved`. |
| `--targets` | `""` | Path to newline-delimited target file (`1 MiB` max). |
| `--nmap-xml` | `""` | Path to `nmap -oX` XML file (`64 MiB` max). |
| `--policy` | `nist` | Built-in policy profile: `nist`, `nist-hva`, `cnsa2`, or `bsi-anssi`. |
| `--policy-file` | `""` | Custom YAML or JSON policy override file (`1 MiB` max). |
| `--ca-bundle` | `""` | PEM CA bundle replacing system roots for X.509 trust verification (`1 MiB` max). |
| `--ehlo-host` | `pqscout.local` | FQDN sent in SMTP `EHLO` during STARTTLS upgrades. |
| `--from-json` | `""` | Load an existing `pqscout` JSON report and render outputs (`--xlsx-out`, `--cbom-out`, `--pdf-out`, `--html-out`, `--md-out`, `--json-out`, or `--format`) offline without scanning. |
| `--format` | `table` | Stdout format: `table`, `markdown`, `json`, `html`, or `cbom`. |
| `--json-out` | `""` | Write canonical JSON (`schema_version: "1.1"`) report with full details to file. |
| `--md-out` | `""` | Write Markdown summary report to file. |
| `--html-out` | `""` | HTML report: a path ending in `.html` writes one self-contained executive page; a directory (existing, ending in `/`, or without a `.html` suffix) writes the multi-page static site (see "Multi-page HTML site"). |
| `--pdf-out` | `""` | Write the PDF report (A4, with Appendix A grouped by reason; see "PDF report"). Pure Go, no external tool. |
| `--xlsx-out` | `""` | Write the multi-sheet Excel (`.xlsx`) CBOM workbook (`Summary`, `Services`, `Certificates`, `Algorithms`, `Remediation`). Pure Go stdlib, no external tool. |
| `--cbom-out` | `""` | Write a CycloneDX 1.6 CBOM JSON report (`components`, `services`, `dependencies`). |
| `--no-cloud-detect` | `false` | Disable Cloud/CDN/Gateway IP, CNAME, PTR, and HTTP header attribution. |
| `--no-http-probe` | `false` | Disable the single non-redirecting `HEAD /` TLS probe used for gateway & web server header detection. |
| `--concurrency` | `16` | Maximum concurrent worker goroutines (`> 0`; at most 1 active target per IP lane). |
| `--per-host-delay` | `25ms` | Minimum delay between consecutive probes to the same resolved IP (`>= 0`). |
| `--timeout` | `5s` | Absolute per-probe socket deadline (`> 0`); also the escalation base (5/10/20 s scale) for the tls, ssh, ike, dtls, openvpn and quic probers. |
| `--target-timeout` | `60s` | Per-target wall-clock deadline starting upon IP-lane acquisition (`> 0`). |
| `--max-probes-per-host` | `120` | Maximum probe connections per target (`> 0`). |
| `--fail-on-warn` | `false` | Exit `1` when any endpoint's overall grade is `warn`. |
| `--version` | `false` | Print tool version and exit `0`. |

---

## Exit Codes

Exit codes key on the endpoint class (see [Endpoint Classes](#endpoint-classes-and-probe-statuses)), never on the legacy `error` field, which stays populated for `n/a`, `unreachable`, and `unconfirmed` endpoints. Rules apply top to bottom; the first match wins.

| Exit | Condition |
| ---: | --- |
| `2` | Any endpoint of class `errored`, or any `error` probe (including `partial` with reason `probe_error`); also cancellation by `SIGINT`/`SIGTERM`. Wins over everything. |
| `1` | Else any `graded` or `partial` (with at least one ok probe) endpoint graded `fail` or `unknown`; a known failure is never masked by an incomplete scan. |
| `1` | Else a `warn` grade on a `graded` or `partial` (ok >= 1) endpoint with `--fail-on-warn`. |
| `4` | Else any `partial` endpoint (truncated or incomplete scan). A `partial` endpoint with no ok probe never takes the fail/warn/unknown branch. |
| `2` | Else no reachable endpoint although targets were given (`no reachable endpoints`: for example a down VPN, or every endpoint `unreachable` or `unconfirmed`). |
| `0` | Else (`n/a`, `unconfirmed`, `unreachable` endpoints do not fail the run when something else was reachable). |
| `3` | Invalid CLI flags, invalid/empty targets, unreadable CA/policy file, or output-file write error. |

---

## Endpoint Classes and Probe Statuses

Every endpoint (unit: host, port, transport, and SNI; TCP 443 and UDP 443 are two endpoints) falls in exactly one class, computed over its whole probe set (`probes[]`, which holds `stage`, optional `group`, `status`, `reason`, `evidence`). `ok_real` is the number of non-control `ok` probes. The rows are evaluated in this order and the first match wins:

| # | Condition | Class (reason) |
| ---: | --- | --- |
| 1 | any `error` probe and `ok_real` = 0 | `errored` (grade `unknown`); no other status yields `errored` |
| 2 | `ok_real` >= 1 and any `error` probe | `partial` (`probe_error`) |
| 3 | `ok_real` = 0, throttle evidence, and a cut that ended the retries | `partial` (the cut's reason) |
| 4 | `ok_real` >= 1 and a later `closed_by_peer` / unexpected reset | `partial` (`peer_closed_mid_scan`) |
| 5 | `ok_real` >= 1 and any other cut (timeouts, budgets, throttle exhausted, circuit open, later `refused`) | `partial` (the cut's reason; `connect_lost` for `refused`) |
| 6 | `ok_real` = 0, `refused` or connect timeout after an earlier reply/connect | `partial` (`connect_lost`) |
| 7 | `ok_real` = 0, `refused` or connect timeout, no earlier reply/connect | `unreachable` |
| 8 | `ok_real` = 0, UDP, no reply to any probe | `unconfirmed` ("inconclusive") |
| 9 | `ok_real` = 0 and `unsupported` | `n/a` |
| 10 | `ok_real` = 0 and `rejected` or `pq_intolerant` | `n/a` ("handshake rejected") |
| 11 | `ok_real` = 0 and TCP `closed_by_peer` or TCP I/O timeout | `n/a` |
| 12 | `ok_real` = 0 and any other non-ok status or cut | `n/a` |
| 13 | `ok_real` >= 1, no cut, no `error` | `graded` |

A *cut* is a stage ended early by timeout, budget exhaustion, throttle exhaustion, the circuit breaker, or `peer_closed_mid_scan`. A group skipped by a flag (`not_tested`) is not a cut; a group left unprobed by a cut is `not_probed`. Both contribute no findings. The closed list of throttle evidence is: SMTP/IMAP `421`/`BYE`; a `4xx` reply to STARTTLS; a reset/EOF after a passing control probe on the same lane; a non-TLS repeat that succeeds after a reset at the same stage; a PQ-offer reset with a passing control probe. A bare first reset or EOF is not evidence.

**Statuses:** `ok`, `unsupported`, `rejected`, `throttled` (final status means retries were exhausted; a probe that recovered ends `ok` with the retry count in evidence), `closed_by_peer`, `refused` (TCP RST at connect, `ECONNREFUSED`, `ENETUNREACH`, `EHOSTUNREACH`, resolve failure), `timeout` (connect or I/O), `pq_intolerant`, `error` (protocol-parse and internal failures only). `partial` is an endpoint class and a reason, never a probe status.

**Reasons** (`diagnostic.reason`, `truncated_reason`): `throttle_exhausted`, `io_timeout`, `connect_timeout`, `connect_lost`, `peer_closed_mid_scan`, `target_timeout`, `budget_exhausted`, `probe_budget`, `circuit_open`, `probe_error`, `handshake_rejected_unknown_cause`, `dns_error`, `unsupported_service`, `quic_detected`, `port_closed`, `silence`, `closed_by_peer`, `pq_intolerant`, `tls_alert`, `refused`, `unsupported`, `silent_drop`. Default reason per status when nothing more specific applies:

| Status | Default reason |
| --- | --- |
| `rejected` | `handshake_rejected_unknown_cause` (or `tls_alert` for TLS/DTLS alerts) |
| `unsupported` | `unsupported_service` |
| `refused` | `refused` (`dns_error` for resolve failures) |
| `closed_by_peer` | `closed_by_peer` |
| `pq_intolerant` | `pq_intolerant` |
| `throttled` | `throttle_exhausted` |
| `timeout` | `io_timeout` or `connect_timeout` |
| `error` | `probe_error` |
| `ok` | (empty) |

**Reachability** (`reachability`): TCP is `reachable` when the connection opens; connect-phase timeout or refusal is `unreachable`. UDP (IKE, OpenVPN, QUIC, DTLS) is `reachable` only after any reply; silence is `unconfirmed` ("inconclusive"). ICMP unreachable surfaces as `unreachable` through a connected UDP socket whose later read/write returns `ECONNREFUSED` (Linux behaviour; ICMP may be rate-limited or dropped, which degrades to `unconfirmed`) `[UNVERIFIED]`.

**Counting identity:** `total = graded + errored + n/a + partial + unconfirmed + unreachable` and `reachable = graded + errored + n/a + partial`. `rejected`, `throttled`, and `pq_intolerant` are probe-level counts (final statuses only) outside the identity. The main view shows `total`, `reachable`, grade and risk counts, `partial`, and `errored` (only when above 0); `unreachable`, `unconfirmed`, and `n/a` counts appear only in the Diagnostics section.

### Grading by class

| Class / status | Effect |
| --- | --- |
| `graded` | policy grade from the probed data |
| `partial`, ok >= 1 | policy grade of the data collected, flagged incomplete (`incomplete: true`, risk summary prefixed "Incomplete scan"); counted in `partial`, not in `Summary.Overall`; its risk level is kept and counted |
| `partial`, ok = 0 | grade `unknown`, risk "incomplete", counted only in `partial` |
| `n/a`, `unreachable`, `unconfirmed` | grade `n/a`, not graded, never in `Summary.Overall` |
| `errored` | grade `unknown`, not in `Summary.Overall` |
| `rejected` PQ group | non-PQ finding by default (see `treat_rejected_pq_group_as`) |
| `pq_intolerant` | lacking PQ (graded; `ok_real` >= 1 required, otherwise row 10) |
| `throttled` after exhaustion | `partial` (a display label only; feeds no compliance field) |
| `not_probed` / `not_tested` | no finding; a fail or warn is driven only by probed data |

Policy field `treat_rejected_pq_group_as` (`non_pq_finding` default, `warn`, `ignore`) sets how a PQ group the server rejected is graded; invalid values fail policy loading with exit `3`. When `warn` or `ignore` is active the report header shows the override. **`ignore` weakens a security finding**: a server that rejects every PQ group is then reported `n/a` for key exchange instead of `fail`.

### Diagnostics

The Diagnostics section (HTML section, table and Markdown block) lists every non-ok probe with its status, reason, and evidence (raw close code, TLS alert, banner line, retry count), plus the class counts that reconcile to the counting identity. When a Cloud/CDN provider was attributed, rows carry the note "result describes the edge, not the origin"; the absence of the note does not mean there is no WAF.

### QUIC close-code mapping (target behaviour of the QUIC prober)

| Observation | Status / class |
| --- | --- |
| completed handshake | `ok`, graded (a classical success never claims PQ is absent) |
| CONNECTION_CLOSE `0x2` (CONNECTION_REFUSED) or INTERNAL_ERROR | throttle evidence: one retry after the quiet gap; persistent -> `rejected` (`n/a`) |
| CONNECTION_CLOSE `0x100`-`0x1ff` (TLS alert = code - `0x100`, for example `0x128` = alert 40) | `rejected`, reason `handshake_rejected_unknown_cause`, raw code in evidence, `n/a`; alert 40 is low-information (RFC 9001 section 4.8) and is never worded "PQ rejected" or "HTTP/3 off" |
| any other CONNECTION_CLOSE | `rejected`, raw code in evidence, `n/a` |
| QUIC reply without completed handshake, Version Negotiation, Retry without follow-up, stateless reset | `unsupported` ("QUIC detected"), `n/a` |
| silence | `timeout` (I/O), `unconfirmed` |
| `ECONNREFUSED` | `refused`, `unreachable` ("port closed") |

### Retry and timeout escalation (target behaviour of the probers)

Probe timeouts escalate per failing probe: the initial attempt uses `--timeout` (5 s), retry 1 uses x2, retry 2 uses x4, each capped by the remaining `--target-timeout` (the hard cap). Waiting time (quiet gap of 2 s and full-jitter backoff, base 1 s) is budgeted at 50% of `--target-timeout`; probe I/O counts only against the hard cap. `partial` is reported only after the last step fails. Rate limits are never browser-impersonated.

`--timeout` sets the escalation base (5/10/20 s scale) for the tls, ssh, ike, dtls, openvpn and quic probers. Every probe record in the JSON output carries `retries` (the number of retries that probe needed; `0` when none).

**Silent drop vs rate limiting (TLS group and cipher offers):** a CDN edge (for example AWS CloudFront, Cloudflare) can drop a ClientHello for an unsupported group with no alert and no reset. When an offer times out with no data, the prober waits the quiet gap (full jitter in [0, 2 s]) and retries the same offer once at the same base timeout (no escalation). If that times out again it sends the classical control hello on a fresh connection (one try). Control passes: the edge is alive and ignores this offer, so the probe is `rejected` with reason `silent_drop` and evidence `no response; control ok`, and enumeration continues with the next group (never a cut, never `partial`). Once established for one group, later silent groups of the endpoint skip the base retry (one attempt plus the control). Control fails: the edge may be rate limiting or blocking, so the escalation above (10 s, then 20 s) and the existing `io_timeout`, `target_timeout` and `closed_by_peer` rules apply. Worst case per silent group on a live edge: 5 s + gap + 5 s + control. Worst case when the control also fails (timeout path, retry counter 3 = base retry + 2 escalations): 5 + 2 + 5 + 5 (control) + 2 + 10 + 4 + 20 = 53 s of I/O and gaps, waiting at most 8 s, still under the 60 s hard cap.

**Decision for veto (TLS EOF / `close_notify`):** when a TLS offer ends in a clean close (`close_notify` or a non-reset EOF), the prober runs one immediate control probe with no quiet gap. If the control passes the offer is `rejected` (the peer is a TLS server that closed on this offer); if the control fails it is `closed_by_peer`. A reset (as opposed to a clean close) follows the quiet-gap ladder above.

### Edge and WAF note

At a CDN or WAF, results describe the edge, not the origin. HTTP/3 capability is configured per product; none of the rows below is used by any scanner behaviour, and no provider documentation link has been retrieved for them yet, so every row is unverified:

| Provider | HTTP/3 capability (as recorded in the design checklist) | Documentation link and retrieval date |
| --- | --- | --- |
| Cloudflare | per zone | unverified |
| Amazon CloudFront | per distribution, defaulting to HTTP/2 | unverified |
| Fastly | per service | unverified |
| Akamai | per property | unverified |
| F5 | per virtual server | unverified |
| Sucuri | automatic | unverified |
| Imperva | unknown | unverified |

For context, `testssl.sh` tolerates a limited number of socket and OpenSSL failures before aborting a check (`MAX_SOCKET_FAIL` and `MAX_OSSL_FAIL`, defaults of 2 `[UNVERIFIED]`).

### Discovery funnel

With `--domain`, every output (table, markdown, HTML, JSON `scan_metadata.discovery`) opens with the funnel: DNS names found, resolved (unique names with at least one public IP), not resolving (names minus resolved, counted but not scanned), endpoints scanned (DNS names with at least one open service), services (name + port + protocol), unique public IPs, and IPs with at least one open scanned port. Three count lines follow: `Endpoints (DNS names)`, `Services (name+port+protocol)` (with reachable and per-class counts) and the service verdict line (`Total`, `Reachable`, `Graded`, risk of graded services, PQC-ready). With `--targets` or nmap input there is no discovery, so the funnel line is omitted but the count lines remain. Results cut short are labelled "Partial", not "Truncated".

#### Endpoint and service

**The unit of every human-readable figure is the service.** The HTML (single file and site), Markdown, table and PDF outputs all count services; no output shows per-IP counts. A risk level or dimension status of a service is the worst among its graded IP addresses; only graded services enter the risk distribution, the compliance dimensions and the PQC-ready figure (`PQC-ready` = services whose KEX / HNDL status is pass), so every legend and bar fits under the services total. CA issuer, cloud provider and server lists count the distinct services reporting the item. Per-row tables stay per IP address and per-service detail rows may list the IP addresses behind a service.

- **Endpoint** is a DNS name, the scan input (an IP literal counts as its own name).
- **Service** is DNS name + port + protocol. TLS and QUIC on the same port are two services; every IP behind the name is part of the one service. Example: `access.example.com:443/tls` behind two IPs is 1 service.

Status folds upward with one precedence. A service is `graded` when at least one of its IP addresses is graded and none is `errored` or `partial`; otherwise the worst wins: `errored` > `partial` > `n/a` > `unconfirmed` > `unreachable`. An endpoint takes the same fold over its services. A service or endpoint is reachable when its class is `graded`, `errored`, `n/a` or `partial`.

### HTML size

The HTML embeds a slimmed copy of the report: cert chains, cipher and group lists, grades and remediation plans are stored once in a lookup table that the page expands at load, probes are dropped from graded endpoints (the Diagnostics tab lists only non-graded ones). For very large scans use the multi-page site instead, which splits the data over pages of bounded size, and the unused per-endpoint `scanned_at` is dropped. The JSON, markdown and table outputs are unchanged. On a scan with 10,000 per-IP records the embedded data is about a fifth of the naive size.

### Compatibility with schema 1.0

`schema_version` is now `"1.1"`; reports of version 1.0 still parse (the new fields are additive). Consumer-visible changes:

- New grade value `"n/a"` (per-dimension and overall) for `n/a`, `unreachable`, and `unconfirmed` endpoints.
- New exit code `4` for `partial` endpoints; truncated endpoints no longer exit `2`.
- Formerly errored `n/a`, `unreachable`, and `unconfirmed` endpoints (including old QUIC/UDP timeouts) now exit `0`; the legacy `error` object stays populated for them.
- New exit `2` when no endpoint is reachable (including when every endpoint is `unconfirmed`).
- `Summary.Errored` (`errored`) now counts only endpoints of class `errored`; new summary keys `reachable`, `graded`, `n_a`, `partial`, `unconfirmed`, `unreachable`, `rejected`, `throttled`, `pq_intolerant`.
- New endpoint keys `endpoint_class`, `reachability`, `diagnostic`, `probes[]`; `truncated_*` stay populated for `partial` endpoints.
- `rate_limited` is no longer emitted as a `truncated_reason` (replaced by `throttle_exhausted`), and the `rate_limited` error code is superseded by the `throttled` status.
- New `scan_metadata.discovery` object (keys `dns_names`, `resolved_names`, `unresolved_names`, `unique_ips`, `ips_with_open_ports`, `endpoints`), present only when targets came from `--domain` discovery; new summary key `names_reachable`. The legacy summary key `truncated` stays as an alias of `partial`.
- The main-view service line is `Services (name+port+protocol): Total=.. Reachable=.. | Graded=.. | Risk (graded services): critical=.. high=.. medium=.. low=.. unknown=.. | PQC-ready (KEX/HNDL pass)=..` and is printed once in the table, markdown and HTML main views. The JSON keys `summary.total`/`summary.reachable`/`summary.risk`/`overall`/dimension counts and `ca_issuers`/`cloud_providers`/`servers` keep their legacy meaning (IP-level records, machine consumers only).
- Unit names (additive keys, no existing key renamed): the JSON list `endpoints` and `summary.total`/`reachable` are legacy per-IP counts. New summary keys: `names` (endpoints, i.e. DNS names), `names_reachable` (existing), `endpoint_classes`, `services`, `services_reachable`, `service_classes`, `probe_targets` (equals `total`, legacy). Service-level keys used by every renderer: `services_graded`, `services_pqc_ready`, `service_risk` (critical/high/medium/low/unknown over graded services), `service_dimensions` (`kex_hndl`, `auth_lifetime`, `classical_hygiene` status counts over graded services), `service_ca_issuers`, `service_cloud_providers`, `service_servers` (distinct services reporting the item). Reports without them get the counts derived from `endpoints` when rendered.

---

## Protocol Notes & Scope

- **Unauthenticated & passive**: `pqscout` never authenticates to SSH, SMTP/IMAP/POP3/LDAP/FTP, OpenVPN, or IPsec gateways.
- **IPsec gateway certificates**: By protocol design (RFC 7296), IKEv2 sends the responder's X.509 certificate encrypted inside `IKE_AUTH` rather than `IKE_SA_INIT`. Unauthenticated perimeter scanning audits IKEv2 PQC KEX (RFC 9370 ML-KEM / RFC 8784 PPK), classical ciphers/DH/hashes, and legacy IKEv1; IPsec gateway certificates should be audited out-of-band via PKI/config inventory.
- **OpenVPN `--tls-auth` / `--tls-crypt`**: OpenVPN servers hardened with static HMAC/wrapping keys (`--tls-auth` or `--tls-crypt`) silently drop unauthenticated `P_CONTROL_HARD_RESET_CLIENT_V2` packets; `pqscout` reports a timeout at `openvpn_reset` noting that static key wrapping may be active.
- **Why WireGuard is intentionally excluded from network probing**: WireGuard (`Noise_IKpsk2`) silently drops all UDP packets that do not prove knowledge of a pre-shared peer static public key, and it has no algorithm negotiation (hardcoded to Curve25519 + ChaCha20-Poly1305 + BLAKE2s with optional static 256-bit `PresharedKey` or out-of-band Rosenpass ML-KEM). WireGuard PQC posture must therefore be audited from server/peer configuration rather than unauthenticated network scans.
- **Out of scope**: Automatic subnet/CIDR discovery and authenticated service probes.

---

## Architecture & Development

Pipeline: `Discover (discover + portscan) / Load (targets) -> Scan (scanner + tlsprobe/quicprobe/dtlsprobe/openvpnprobe/starttls/certinspect/sshprobe/ikeprobe) -> Enrich (cloudip) -> Evaluate & Remediate (policy) -> Render (report: table/markdown/json/html/pdf)`.

- Build, test, cross-compile & release guide: [BUILD.md](./BUILD.md)
- Detailed design specification: [docs/designs/pqc-perimeter-assessment.md](./docs/designs/pqc-perimeter-assessment.md)

- Cloud/CDN provider labels are canonicalised in one place (`model.CanonicalCloudProvider`): the IP-range label `Cloudflare` and the header-refined `Cloudflare (CDN/WAF)` are one provider, reported as `Cloudflare (CDN/WAF)` in counts, charts and remediation; sub-products (`AWS (EC2)`, `AWS (CloudFront)`, Zero Trust variants) stay distinct.

### Third-party dependencies (Go modules)
- `go.yaml.in/yaml/v3` (Apache-2.0 / MIT): policy files.
- `codeberg.org/go-pdf/fpdf` (MIT): the `--pdf-out` writer. It is the maintained fork; the `github.com/go-pdf/fpdf` path is archived.
- `golang.org/x/image` (BSD-3-Clause): the embedded Go Regular and Go Bold fonts (also BSD-style, by Bigelow & Holmes) and the glyph coverage check; it pulls `golang.org/x/text` (BSD-3-Clause) for its font parser.

All are linked statically; the build needs no cgo and no external binary.
