# Post-Quantum Cryptography (PQC) Perimeter Assessment CLI (`pqscout`)

*   **Author:** OKF Workspace
*   **Status:** Implemented (`v0.2.0`)
*   **Date:** 2026-12-10

---

## Overview

This document specifies a single-binary Go 1.26 command-line tool (`pqscout`, module `github.com/postfix/pqscout`) that inventories and grades the post-quantum cryptography (PQC) readiness of a company's network perimeter across TLS / SSL-VPN, QUIC / HTTP/3, DTLS VPN, OpenVPN (UDP/TCP), TCP STARTTLS, SSH, and IPsec IKEv2 / IKEv1 endpoints. Given an explicit list of endpoints, the tool probes accepted protocol versions, cipher suites and key-exchange groups from its curated IANA catalog within configured probe budgets, X.509 certificate chains, SSH host keys, and IPsec IKEv2/IKEv1 proposals. It then grades each endpoint independently for harvest-now-decrypt-later (HNDL) key-exchange exposure, authentication and lifetime readiness, and classical cryptographic hygiene, and computes a `0–100` risk score with a 1–2 sentence plain-English risk summary.

## The Problem

Organizations preparing for post-quantum migration need a single-binary, zero-runtime-dependency CLI to answer three operational questions about their external perimeter: which TLS and SSH endpoints are exposed to harvest-now-decrypt-later decryption today, which still accept legacy downgradeable ciphers, and which certificates or SSH host keys rely on quantum-vulnerable signing algorithms or lifetimes extending past regulatory deprecation deadlines?

Existing ad-hoc checks fail in three concrete ways:

1.  **Cipher suites alone hide TLS 1.3 PQC readiness:** A TLS 1.3 cipher suite such as `TLS_AES_256_GCM_SHA384` specifies only symmetric encryption and hashing. Whether traffic is protected against HNDL depends on negotiated and supported key-exchange groups (such as `X25519MLKEM768` or `SecP256r1MLKEM768` in TLS, and `mlkem768x25519-sha256` or `sntrup761x25519-sha512` in SSH).
2.  **Single-handshake checks miss downgrade and chain risk:** Inspecting only one default handshake and the leaf certificate misses older accepted TLS versions (TLS 1.0–1.2), legacy cipher suites (such as `DHE-RSA` or `3DES`), secondary SSH host keys still advertised by the server, and intermediate CA certificates whose signature algorithms and lifetimes govern migration.
3.  **Binary "PQC ready: yes/no" labels are not actionable today:** Hybrid PQC key exchange is deployable now, whereas public WebPKI CAs do not yet broadly issue PQC-signed leaf certificates. A single pass/fail score flags almost every public endpoint as failing and obscures endpoints that already mitigate HNDL via hybrid PQC key exchange.

The proposed tool addresses these gaps by enumerating cryptographic capabilities against an explicit perimeter target list from a single compiled Go binary, collecting certificate chains even when expired or untrusted, and reporting split readiness grades alongside raw cryptographic facts in native JSON and Markdown/table summaries.

## Goals

*   **G1 — TLS cryptographic enumeration:** For every direct TLS and TCP STARTTLS endpoint (SMTP, IMAP, POP3, LDAP, FTP) on any port with optional explicit SNI, enumerate accepted TLS protocol versions (TLS 1.0 through TLS 1.3), accepted cipher suites, and supported TLS 1.3 classical and PQC/hybrid key-exchange groups from the scanner's curated IANA catalog within `--max-probes-per-host`.
*   **G2 — Certificate chain and lifetime inspection:** For handshake-inspectable TLS endpoints, collect the presented X.509 certificate chain (leaf and intermediates) even when certificates are expired, self-signed, hostname-mismatched, or untrusted; extract each certificate's public key type and size/curve, signature algorithm (including NIST FIPS 204 ML-DSA and FIPS 205 SLH-DSA OIDs), validity timestamps, and remaining lifetime; and record chain trust and expiry status separately.
*   **G3 — SSH cryptographic and host-key enumeration:** For every SSH endpoint on any port, capture the server's advertised `KEXINIT` lists (key exchange including hybrid PQC algorithms, host key algorithms, encryption ciphers, MACs, compression) and retrieve each distinct SSH host public key reachable via mutually negotiable KEX (RSA, ECDSA, Ed25519, and PQC key types when present), including key type, bit/curve parameters, SHA-256 fingerprint, and OpenSSH host-certificate lifetime metadata.
*   **G4 — Explicit, bounded perimeter execution:** Accept targets strictly from user-supplied inputs (CLI arguments, a target file supporting `host[:port]`, protocol, and SNI, or imported `nmap` XML output) and enforce configurable concurrency, per-IP rate limits, probe budgets, and timeouts so scans do not perform unintended discovery or overwhelm perimeter services.
*   **G5 — Split PQC readiness grading with selectable policies:** Grade each endpoint across three independent dimensions—(1) KEX / HNDL protection, (2) Authentication signatures & key/certificate lifetimes against deprecation cutoffs, and (3) Classical cryptographic hygiene—defaulting to NIST IR 8547 (`nist`), with built-in `cnsa2` and `bsi-anssi` profiles plus custom YAML/JSON policy overrides.
*   **G6 — Minimal, machine-readable outputs:** Emit canonical native JSON (`schema_version: "1.0"`) containing all raw cryptographic facts and split verdicts, a concise terminal/Markdown summary for human review, and distinct non-zero CLI exit codes separating policy failures, scan/network errors, and usage/config errors.
*   **G7 — Zero external runtime executables:** Ship as a single statically linked Go 1.26 binary (`CGO_ENABLED=0`) that performs TLS, STARTTLS, and SSH probing without invoking `openssl`, `ssh-keyscan`, or other external binaries at runtime.

## Non-Goals

*   **NG1 — Active network or subdomain discovery:** The tool will not perform CIDR port scanning, DNS brute-forcing, or Certificate Transparency scraping. Perimeter discovery remains the responsibility of dedicated asset-discovery tools whose output can be supplied via target files or `nmap` XML.
*   **NG2 — WireGuard network probing:** WireGuard (`Noise_IKpsk2`) silently drops all UDP packets lacking a pre-shared peer static public key and performs no algorithm negotiation (hardcoded Curve25519 + ChaCha20-Poly1305 + BLAKE2s with optional static 256-bit `PresharedKey` or out-of-band Rosenpass). WireGuard PQC readiness is therefore excluded from unauthenticated network probing. *(Note: UDP QUIC/HTTP3, DTLS 1.3/1.2/1.0, OpenVPN UDP/TCP, and IPsec IKEv2/IKEv1 were originally deferred from v1 and have now been implemented in `v0.2.0`; see `v0.2.0 Extensions` below.)*
*   **NG3 — Additional export formats in v1:** CycloneDX 1.6 Cryptography Bill of Materials (CBOM), CSV, and standalone HTML report generation are excluded from v1.
*   **NG4 — Authentication or vulnerability exploitation:** The tool never authenticates to SSH or application services, never brute-forces credentials, and does not perform active exploit checks (such as Bleichenbacher or Heartbleed attacks).
*   **NG5 — Continuous daemon or web UI:** The tool runs as a one-shot CLI invocation suitable for manual audits and scheduled CI jobs; it provides no persistent database, scheduler, or web server.

## Critical User Journeys (CUJs)

### CUJ 1: Full perimeter audit from an explicit target file

*   **Given:** A security engineer has a target file listing external HTTPS, TCP STARTTLS services (SMTP, IMAP, POP3, LDAP, FTP), LDAPS, and SSH endpoints (including virtual hosts sharing an IP via explicit SNI) and runs the CLI under the default `nist` policy profile.
*   **When:** The engineer runs `pqscout` with `--targets`, `--json-out`, `--md-out`, and a configured per-IP rate limit.
*   **Then:** The tool probes each endpoint within configured concurrency and per-IP rate limits. It writes a native JSON report containing accepted TLS/QUIC/DTLS/OpenVPN versions, cipher suites, classical/PQC KEX groups, presented certificate chains (algorithms, lifetimes, independent trust/expiry flags), SSH `KEXINIT` lists and host keys, and IPsec IKEv2/IKEv1 proposals. It prints risk summary counts plus a concise per-endpoint Markdown/table view (`Endpoint | Protocol | Risk | Risk Summary`) showing a `0–100` risk score and 1–2 sentence risk summary, while writing full cryptographic details to JSON, and exits `0` if all endpoints pass or `1` if any fail policy.

### CUJ 2: Importing existing `nmap` discovery results under a stricter policy

*   **Given:** An infrastructure team already ran `nmap -sS -sU -sV -oX perimeter.xml` and wants to evaluate perimeter readiness against NSA CNSA 2.0 thresholds (`cnsa2` profile) or an internal custom policy file with organizational deprecation dates.
*   **When:** The team invokes `pqscout --nmap-xml perimeter.xml --policy cnsa2` (or `--policy-file custom.yaml`).
*   **Then:** The CLI extracts open TCP TLS, STARTTLS, SSH, and OpenVPN endpoints plus open UDP IKE (`500`/`4500`), OpenVPN (`1194`), QUIC, and DTLS endpoints (retaining valid user-supplied hostnames for SNI where present), skips non-applicable services without failing the run, evaluates every probed endpoint against the selected policy thresholds (such as AES-256 and ML-KEM-1024 for CNSA 2.0), and reports exact rule-violation reasons and risk summaries.

### CUJ 3: Auditing misconfigured, legacy, or expired perimeter endpoints

*   **Given:** A target list includes an endpoint with an expired self-signed RSA-1024 certificate, an endpoint accepting TLS 1.0 with `DHE-RSA`, an SSH server exposing both `ssh-rsa` and `ssh-ed25519` without PQC KEX, and one unreachable/timed-out host.
*   **When:** The engineer runs a scan across all four targets.
*   **Then:** The scanner does not abort on certificate trust errors or unreachable hosts. It collects and reports the expired certificate's chain, signing algorithm, and expiry date (recording trust and expiry flags separately), enumerates the legacy TLS 1.0/`DHE-RSA` cipher and its certificate via plaintext wire fallback, collects both SSH host keys, flags the advertised SHA-1 `ssh-rsa` algorithm, records the unreachable host with a structured timeout/connection error, and exits `2` rather than conflating network errors with policy compliance.

## Technical Plan (Architecture)

The tool is a single compiled Go 1.26 binary (`pqscout`, module `github.com/postfix/pqscout`) built on Go's standard library plus one maintained, pure-Go, zero-transitive-dependency module (`go.yaml.in/yaml/v3`) for custom YAML/JSON policy overrides. It invokes no external binaries (`openssl`, `ssh-keyscan`, `nmap`, `ike-scan`) at runtime.

**Go 1.26 toolchain baseline (target runtime):** Per the Go 1.26 standard library documentation (linked in `Additional Resources`), `crypto/tls` natively supports `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`, and `crypto/mlkem` implements FIPS 203 ML-KEM-768 and ML-KEM-1024. `crypto/x509.ParseCertificate` parses certificates containing unrecognized signature or public-key OIDs (including ML-DSA, SLH-DSA, and Ed448) without returning an error, while `crypto/tls` advertises only classical `signature_algorithms` in `ClientHello` and rejects nil leaf public keys during server-certificate verification.

### System Data Flow

```text
  CLI Args / Target File / nmap XML
                 |
                 v
   +---------------------------+
   | Target Loader & Normalizer|  (parse, infer defaults, preserve SNI, dedupe)
   +---------------------------+
                 |
                 v
   +---------------------------+
   | Bounded DNS Pre-Resolver  |  (candidate IP sets -> serialized IP lanes;
   | & Fair IP Scheduler       |   Happy Eyeballs pin + per-IP PacedDialer)
   +---------------------------+
          |             |
    [TLS/STARTTLS]    [SSH]
          |             |
          v             v
  +---------------+  +----------------------+
  | STARTTLS      |  | Wire-Level SSH Prober|  (banner + KEXINIT + grouped
  | Upgrader      |  | (RFC 4253 packets)   |   per-key-type KEX_REPLY K_S)
  | (SMTP/IMAP/   |  +----------------------+
  |  POP3/LDAP/   |             |
  |  FTP)         |             |
  +---------------+             |
          |                     |
          v                     |
  +---------------+             |
  | Hybrid TLS    |             |
  | Prober        |             |
  | - Stage 1 TLS |             |
  | - Stage 2 1.3 |             |
  | - Stage 3 Ciph|             |
  +---------------+             |
          |                     |
          v                     |
  +---------------+             |
  | Cert & PubKey |             |
  | Inspector     |             |
  | (x509 + ASN.1 |             |
  |  OID lookup)  |             |
  +---------------+             |
          \                     /
           v                   v
   +---------------------------+
   | Pure Policy Evaluator     |  (nist | cnsa2 | bsi-anssi | custom YAML/JSON)
   | - kex_hndl                |
   | - auth_lifetime           |
   | - classical_hygiene       |
   +---------------------------+
                 |
                 v
   +---------------------------+
   | Renderers & Exit Mapper   |  (native JSON v1, Markdown/table, codes 0-3)
   +---------------------------+
```

The pipeline is decoupled into four stages (`Load -> Scan -> Evaluate -> Render`): `internal/model` owns shared types, the `Prober` interface, the dialer signature, and budget/breaker sentinels; `internal/scanner` executes network probing only through `model.Prober`; and `internal/policy.Evaluate` runs as a pure post-scan function over raw endpoint results. All endpoint warnings consolidate into one slice (`EndpointResult.Warnings`).

### Component Design

#### 1. Target Loader & Normalizer (`internal/targets`)

*   **Supported inputs (combinable in one invocation):**
    *   **CLI positional targets:** `[scheme://]host[:port][?sni=<hostname>]` supporting IPv4, hostnames, and bracketed IPv6 (`[2001:db8::1]:443`). Supported schemes map to protocol and default port: `tls`/`https` (443), `ssh` (22), `smtp` (25, STARTTLS), `smtps` (465, direct TLS), `imap` (143, STARTTLS), `imaps` (993, direct TLS), `pop3` (110, STARTTLS), `pop3s` (995, direct TLS), `ldap` (389, STARTTLS), `ldaps` (636, direct TLS), `ftp` (21, STARTTLS), `ftps` (990, direct TLS). When a scheme is omitted, bare `host` defaults to `tls:443`, and `host:port` infers protocol from well-known ports (`22` -> `ssh`, `25`/`587` -> `smtp`, `110` -> `pop3`, `143` -> `imap`, `389` -> `ldap`, `21` -> `ftp`, all others -> `tls`).
    *   **Target file (`--targets <file>`):** Newline-delimited entries (skipping blank lines and `#` comments) accepting URI form or whitespace-delimited columns `host[:port] [protocol] [sni]`. The protocol column accepts canonical protocol names and scheme aliases; when column 1 omits `:port` and column 2 names a scheme alias (such as `imaps`), its default port (`993`) is inferred before normalizing the protocol to `tls`.
    *   **`nmap` XML import (`--nmap-xml <file>`):** Extracts open TCP ports and IPv4/IPv6 addresses (ignoring MAC addresses and UDP ports). Sets `Target.Host` to the scanned IP address and `Target.SNI` to the preferred valid FQDN hostname (`type="user"` preferred over `type="PTR"`), ignoring malformed/IP/wildcard PTR names rather than aborting import. Maps SSL-tunneled services (taking precedence over plain service names) plus implicit-TLS (`https`, `https-alt`, `smtps`, `imaps`, `pop3s`, `ldapssl`, `ldaps`, `ftps`), STARTTLS (`smtp`, `submission`, `imap`, `pop3`, `ldap`, `ftp`), and `ssh` service names; when `<service>` is absent, falls back strictly to the well-known port whitelist (`21, 22, 25, 110, 143, 389, 443, 465, 587, 636, 990, 993, 995, 8443`) and counts all other ports as skipped.
*   **Normalization & safety:** Hostnames and explicit SNI values are lowercased with trailing DNS dots stripped before deduplicating `(Host, Port, Protocol, SNI)`. For non-IP TLS/STARTTLS targets, `SNI` defaults to the normalized host; explicit CLI/file SNI values that are IP literals or wildcards exit `3`. Per RFC 6066 §3, IPv4/IPv6 TLS/STARTTLS targets lacking an explicit or `nmap`-supplied SNI leave `SNI` empty and emit a `missing_sni_hostname` warning; SSH targets always leave `SNI` empty with no SNI warning. CIDR ranges, wildcard hostnames, oversized input files, and invocations resulting in zero scannable targets exit `3`.

#### 2. Bounded DNS Pre-Resolver, Fair IP Scheduler & Shared `PacedDialer` (`internal/scanner`)

*   **Pre-resolution & IP-lane scheduling:** Before worker dispatch, `Runner.Run` pre-resolves hostname targets into candidate IP sets strictly for IP-lane grouping and early `dns_error` recording, reusing `--concurrency` and `--timeout` (`ProbeTimeout`) to bound lookups. Targets are grouped into serialized IP lanes keyed by canonical candidate IP set (or IP literal directly) and dispatched round-robin across distinct lanes with **at most 1 active target per lane** (`--concurrency 16`). Each target's wall-clock deadline (`--target-timeout 60s`) starts only after acquiring its IP lane, eliminating head-of-line worker starvation and mutual timeout exhaustion across co-hosted SNI virtual hosts.
*   **Stdlib Happy Eyeballs & fresh IP pinning:** On probe #1 after a target acquires its lane, `PacedDialer` delegates directly to Go's standard `net.Dialer.DialContext` against `host:port`—providing fresh DNS resolution (avoiding stale cloud TTLs across long scans) and native RFC 6555 Happy Eyeballs IPv4/IPv6 fallback—then pins `conn.RemoteAddr()` into `resolved_ip` and dials `resolved_ip:port` on probes `2..N`.
*   **Centralized pacing, deadlines, probe budgets, & dial-level circuit breaker:**
    *   **Per-IP pacing:** Enforces `--per-host-delay` (default `25ms`) per pinned IP so consecutive or co-hosted targets behind one VIP respect the configured rate.
    *   **Deadlines & probe budgets:** Enforces an absolute per-probe socket deadline (`--timeout 5s`), increments `out.ProbesSent`, and returns `ErrProbeBudgetExceeded` once `--max-probes-per-host` (`120`) is reached; probers set stage-aware `ProbesTruncated`, `TruncatedStage`, `TruncatedReason`, and `Warnings` (or `Error` when pre-observation).
    *   **Dial-level circuit breaker:** A shared `(resolved_ip, port)` 3-strike breaker tracks **dial-level** TCP failures only (connect refused/unreachable/timeout), resetting to `0` on any successful dial and ignoring `context.Canceled` and `--target-timeout`. Post-dial protocol rejections and throttling are handled by the protocol-aware probers rather than a protocol-blind socket wrapper.
*   Transport errors on one target are recorded on that `EndpointResult` and never cancel sibling targets.

#### 3. TCP STARTTLS Upgrader (`internal/starttls`)

*   Upgrades fresh TCP connections for `smtp`, `imap`, `pop3`, `ldap`, and `ftp` targets prior to TLS probing, enforcing bounded line/frame caps and per-probe deadlines. Uses an RFC 5321-compliant FQDN (`pqscout.local`, overridable via `--ehlo-host`) for SMTP `EHLO` so strict MTAs do not reject single-label hostnames with `501`.
*   Handles multi-line greetings and continuations (SMTP, FTP, IMAP) and parses LDAP `ExtendedResponse` using a bounded BER TLV decoder.
*   Distinguishes permanent STARTTLS absence (server lacks `STARTTLS` capability or explicitly rejects upgrade -> sets `StartTLSUsed: true`, `StartTLSSupported: false`, and short-circuits TLS stages immediately) from transient throttling (`ErrTransientThrottle`: SMTP `421`/`454`, FTP `421`/`431`, or mid-exchange resets -> stops probing immediately, recording a `rate_limited` `EndpointResult.Error` if pre-observation or `probes_truncated: true` + `truncated_reason: "rate_limited"` if prior TLS observations already exist).

#### 4. Hybrid TLS Prober (`internal/tlsprobe`)

Combines Go 1.26's `crypto/tls` with bounded wire-level TLS probing over `PacedDialer` connections (upgraded via `starttls` when applicable) in a **linear 3-stage pipeline** so PQC detection is never starved by legacy cipher sweeps:

*   **Stage 1 — Full Handshake & Certificate Capture (`crypto/tls`):**
    *   Attempts a modern TLS handshake skipping chain verification, setting target SNI when non-IP, and offering Go 1.26's native hybrid PQC groups ahead of classical curves. Retains any captured raw DER chain even if the handshake fails after certificate transmission (such as mutual-TLS endpoints requesting a client certificate), and records the negotiated group and whether the server preferred a Stage 1 hybrid PQC group over classical KEX.
    *   If the modern handshake fails without capturing certificates, retries once permitting TLS 1.0–1.2 with the union of Go's standard and insecure cipher suites (covering `ECDHE-CBC`, `3DES`, `RC4`, and `RSA-KEX`).
    *   *Go 1.26 pure-PQC leaf-key boundary:* Relying on the Go 1.26 baseline, a TLS 1.3-only server with a pure-PQC leaf key fails Stage 1 without aborting the target scan. Because a TLS 1.3 `handshake_failure` alert is wire-indistinguishable from other handshake rejections unless a certificate with an unsupported leaf key was received, Stage 1 appends `tls_stage1_cert_unavailable` to `EndpointResult.Warnings` and continues Stages 2–3. Classical leaf certs signed by a PQC CA succeed in Go 1.26 when sent by the peer, though strict RFC 8446 servers enforcing issuer `signature_algorithms` may still trigger `tls_stage1_cert_unavailable`.
*   **Stage 2 — Wire-Level TLS 1.3 PQC & Classical Key-Exchange Group Enumeration (runs before legacy cipher sweeps):**
    *   If Stage 1 did not negotiate TLS 1.3, sends a 1-probe TLS 1.3 `ClientHello` version check first. If TLS 1.3 is rejected by alert, clean EOF, or version downgrade, marks `pqc_group_scan_complete: true` (zero TLS 1.3 groups) and skips directly to Stage 3 so TLS 1.2-only hosts grade `kex_hndl: fail` rather than `unknown`.
    *   Probes TLS 1.3 NamedGroups covering standard hybrid KEMs (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), draft/pure-PQC KEMs (`X25519Kyber768Draft00`, `MLKEM512`, `MLKEM768`, `MLKEM1024`), and classical groups (`X25519`, `X448`, `secp256r1`, `secp384r1`, `secp521r1`, `ffdhe2048`–`ffdhe8192`).
    *   Sends an RFC 8446 empty `key_share` extension and advertises FIPS 204 ML-DSA `SignatureScheme` codepoints alongside classical schemes, using greedy group removal in small PQC and classical batches with explicit fallback precedence: (1) on batched `decode_error`/`illegal_parameter`, retry with single-group empty `key_share` probes; (2) only if a single-group empty `key_share` probe receives `illegal_parameter`/`missing_extension`, switch to single-group non-empty ephemeral `key_share` probes (`KeyShareGroup == groupID`) for all stdlib-supported groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`, `X25519`, `secp256r1/384/521`) plus `ffdhe2048`–`ffdhe8192` via `math/big`, skipping non-stdlib groups (`MLKEM512`, `X25519Kyber768Draft00`, `X448`) with warning `tls13_nonempty_keyshare_skipped_groups`. Verifies exact TLS 1.3 negotiation on every response and marks `pqc_group_scan_complete: true` upon finishing.
*   **Stage 3 — Wire-Level TLS Version & Cipher Suite Enumeration:**
    *   Enumerates accepted suites for TLS 1.3, TLS 1.2, TLS 1.1, and TLS 1.0 from the curated IANA catalog (modern AEAD plus legacy `DHE-*`, `Camellia`, `ARIA`, `3DES`, `RC4`, `NULL`, `EXPORT`) using greedy cipher removal in bounded batches. TLS 1.3 probes advertise Stage 2's discovered `SupportedGroups` (falling back to the PQC + classical union), set `IncludePQCSigAlgs: true`, and reuse the non-empty `key_share` fallback when needed; TLS 1.0/1.1 probes omit TLS 1.2/1.3 extensions.
    *   Verifies that every `ServerHello`/`HelloRetryRequest` negotiated the exact probed TLS version (preventing RFC 5246 §E.1 TLS 1.0 downgrade responses from falsely registering as TLS 1.2/1.1 support).
    *   Reassembles multi-record handshake messages within bounded caps and reads plaintext TLS 1.0–1.2 `Certificate` DER chains only when Stage 1 captured zero certificates (otherwise stopping immediately after `ServerHello`). Deduplicates cross-stage cipher and group findings by `(ID, TLSVersion)` (preserving `"handshake"` detection mode over `"hrr"`/`"server_hello"`) and marks `cipher_scan_complete: true` upon finishing.
*   **Partial-failure & throttling contract:** Explicit TLS handshake-failure alerts and clean TCP `EOF` before `ServerHello` terminate a greedy loop as normal probe rejection. A TCP `RST` on an unsupported legacy TLS version or cipher batch is treated as rejected unless a baseline TLS 1.2/1.3 control probe also fails with reset/timeout (confirming mid-scan throttling). Confirmed mid-scan throttling, `ErrTransientThrottle`, read timeouts, `ErrProbeBudgetExceeded`, or `ErrCircuitOpen` *after* Stage 1 or Stage 2 observations exist mark `probes_truncated: true`, record `truncated_stage` and `truncated_reason`, and append `rate_limited_or_truncated` to `EndpointResult.Warnings` (preserving completed dimension grades while triggering exit code `2`). Total failure prior to any observations sets `EndpointResult.Error` directly.

#### 5. Certificate & Public Key Inspector (`internal/certinspect`)

*   Uses `crypto/x509.ParseCertificate` as the primary parser to extract Subject, Issuer, Serial, SANs, CA status, validity timestamps, remaining days, SHA-256 fingerprint, and classical key parameters.
*   Pairs `crypto/x509` with a targeted raw ASN.1 OID lookup table inspecting `signatureAlgorithm` and `SubjectPublicKeyInfo` OIDs directly, mapping `Ed448` (`1.3.101.113`), standardized NIST FIPS 204 ML-DSA (`2.16.840.1.101.3.4.3.17`–`.19`), and FIPS 205 SLH-DSA (`.20`–`.31`), and reporting any other unrecognized OID verbatim as a dotted OID string.
*   Computes `ChainTrustInfo` flags independently so multi-fault chains (CUJ 3) do not hide secondary defects behind verification short-circuiting:
    *   `Expired` and `NotYetValid`: evaluated across leaf + non-root intermediate certificates (`Position == 0 || !(IsCA && SelfSigned)`).
    *   `SelfSigned`: evaluated strictly on the **leaf certificate** (`Position == 0`, so valid servers sending their self-signed root CA at `Position > 0` are not falsely flagged), using direct signature verification with raw issuer/subject equality fallback for unsupported PQC or insecure MD5 signature algorithms.
    *   `HostnameMatched`: evaluated against leaf SANs/CN only when `SNI != ""` (omitted/`nil` for IP-only targets).
    *   `Trusted` and `VerificationError`: verified against system roots or an explicit `--ca-bundle` (which replaces system roots).

#### 6. Wire-Level SSH Prober (`internal/sshprobe`)

*   Implements bounded RFC 4253 binary packet framing directly in Go stdlib over `PacedDialer` connections, filtering RFC 8308/OpenSSH pseudo-algorithms (`ext-info-s`, `kex-strict-s-v00@openssh.com`) and skipping `SSH_MSG_IGNORE` and `SSH_MSG_DEBUG` packets. Never attempts user authentication.
*   **Phase 1 (`KEXINIT` inventory):** Exchanges SSH-2.0 version strings and captures the server's complete `SSH_MSG_KEXINIT` lists: `kex_algorithms` (recognizing `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, and classical KEX), `server_host_key_algorithms`, `encryption_algorithms`, `mac_algorithms`, and `compression_algorithms`.
*   **Phase 2 (All host keys):** Selects a mutually supported Phase 2 KEX candidate (`mlkem1024nistp384-sha384`, `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`, `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group14-sha256`, `diffie-hellman-group14-sha1`) and echoes the server's first advertised cipher, MAC, and compression algorithm in the client `KEXINIT` (closing immediately after `KEX_*_REPLY`, before encryption activates). If no mutual KEX exists, appends a warning with empty `HostKeys`. Otherwise, groups RSA signature schemes (`rsa-sha2-512`, `rsa-sha2-256`, `ssh-rsa`) to fetch the RSA key in one connection first (falling back only on rejection) and probes each remaining advertised host-key algorithm individually to extract its `K_S` blob. Handles budget/breaker signals via the partial-truncation contract.
*   Deduplicates host keys by SHA-256 fingerprint (hashed over the full `K_S` blob, matching `ssh-keygen -lf`) and parses RSA bit length, ECDSA curve, Ed25519, DSA, unknown/PQC wire names, and OpenSSH host certificates (`*-cert-v01@openssh.com`), treating `valid_before >= math.MaxInt64` as unbounded `Forever: true` without signed-timestamp overflow.

#### 7. Split Policy & Scoring Engine (`internal/policy`)

Evaluates each endpoint across three independent dimensions (`kex_hndl`, `auth_lifetime`, `classical_hygiene`), each emitting `pass`, `warn`, `fail`, or `unknown` plus explicit reasons. Overall endpoint status follows strict worst-of precedence: **`fail > unknown > warn > pass`**.

| Dimension | Default `nist` (IR 8547) | `cnsa2` (NSA CNSA 2.0) | `bsi-anssi` (EU Hybrid) |
| :--- | :--- | :--- | :--- |
| **`kex_hndl`** | **Pass:** standard/hybrid ML-KEM-768/1024 or SSH `mlkem768x25519`/`mlkem768nistp256`/`mlkem1024nistp384`/`sntrup761x25519` supported (`warn` on TLS if classical preferred over a Stage 1-offered hybrid group). **Warn:** only draft/level-1 PQC (`X25519Kyber768Draft00`, `MLKEM512`). **Fail:** classical-only or `starttls_supported == false`. | **Pass:** ML-KEM-1024 (`SecP384r1MLKEM1024`, `MLKEM1024`, or SSH `mlkem1024nistp384-sha384`) supported (`warn` on TLS if classical preferred over Stage 1-offered `SecP384r1MLKEM1024`). **Fail:** ML-KEM-768, `sntrup761x25519`, draft/level-1 PQC, classical-only, or `starttls_supported == false`. | **Pass:** hybrid PQC+classical KEX supported (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, SSH `mlkem768x25519`/`mlkem768nistp256`/`mlkem1024nistp384`/`sntrup761x25519`; `warn` on TLS if classical preferred over a Stage 1-offered hybrid group). **Fail:** pure-PQC non-hybrid ML-KEM, draft Kyber, classical-only, or `starttls_supported == false`. |
| **`auth_lifetime`** | Evaluates leaf + non-root intermediate certs (non-leaf self-signed root CAs at `Position > 0 && IsCA && SelfSigned` are checked strictly for MD5/SHA-1 signatures and excluded from expiry cutoffs, `Expired`/`NotYetValid`, and key-size minimums; pure-PQC certs with both PQC signature and PQC public key are exempt from classical cutoffs), SSH `HostKeyAlgorithms` (flagging SHA-1 `ssh-rsa` and `ssh-dss`), and SSH `HostKeys`/certs. **Fail:** expired, not-yet-valid, classical `Forever: true` SSH cert, RSA `< 2048`, ECC `< 256`, DSA, MD5/SHA-1, or classical cert/SSH cert expiring after `2035-12-31` (UTC end-of-day). **Warn:** classical expiry after `2030-12-31`, unrecognized OID/SSH key type, or untrusted / hostname-mismatched / untrusted-self-signed leaf chain (configurable to `fail`). Raw SSH keys graded by algorithm/bits only. | **Fail:** expired, not-yet-valid, classical `Forever: true` SSH cert, RSA `< 3072`, ECC `< 384`, Ed25519/Ed448 (not CNSA 2.0 approved), DSA, MD5/SHA-1, or classical cert/SSH cert expiring after `2030-12-31`. **Warn:** classical expiry after `2028-12-31`, unrecognized OID/SSH key type, or untrusted / hostname-mismatched / untrusted-self-signed leaf chain. | **Fail:** expired, not-yet-valid, classical `Forever: true` SSH cert, RSA `< 2048`, ECC `< 256`, DSA, MD5/SHA-1, or classical cert/SSH cert expiring after `2035-12-31`. **Warn:** RSA `< 3072`, classical expiry after `2030-12-31`, unrecognized OID/SSH key type, or untrusted / hostname-mismatched / untrusted-self-signed leaf chain. |
| **`classical_hygiene`** | Evaluates TLS versions/suites, SSH `KEXAlgorithms`, and the union of SSH C2S/S2C cipher and MAC lists via `path.Match` globs. **Fail:** `starttls_supported == false`, TLS `< 1.2`, RC4, 3DES, NULL, EXPORT, weak SSH KEX (`*-sha1*`, `diffie-hellman-group1-*`), weak SSH ciphers (`arcfour*`, `3des-cbc`, `blowfish-cbc`, `cast128-cbc`, `none`), weak SSH MACs (`hmac-md5*`, `hmac-sha1*`, `umac-64*`, `none`). **Warn:** TLS 1.3 absent, TLS 1.2 CBC-only (no AEAD), or SSH `aes*-cbc`. | **Fail:** `starttls_supported == false`, any TLS version `< 1.3`, any TLS 1.3 suite outside `allowed_tls13_ciphers` (`TLS_AES_256_GCM_SHA384`), weak SSH KEX (`*-sha1*`, `diffie-hellman-group1-*`), any SSH cipher outside `allowed_ssh_ciphers` (`aes256-gcm@openssh.com`, `aes256-ctr`), or any SSH MAC outside `allowed_ssh_macs` (`hmac-sha2-384*`, `hmac-sha2-512*`). | **Fail:** `starttls_supported == false`, TLS `< 1.2`, RC4, 3DES, NULL, EXPORT, weak SSH KEX/ciphers/MACs. **Warn:** any accepted TLS 1.2 CBC suite, RSA static key transport (`TLS_RSA_*`), or SSH `aes*-cbc`. |

*   **TLS-only preference note:** `warn_on_classical_preference` applies strictly to TLS when the intersection `(supported_groups ∩ policy.kex.approved_tls_groups ∩ stage1_offered_hybrid_groups)` is non-empty (so pure-`MLKEM1024` servers are not falsely warned, and RFC 4253 client-first SSH KEX is unaffected).
*   **`unknown` emission rules:**
    *   Pre-observation transport error (`Error != nil`): all three dimensions `unknown`.
    *   STARTTLS unsupported (`StartTLSSupported == false`): `auth_lifetime: unknown`, while `kex_hndl` and `classical_hygiene` fail.
    *   Reachable TLS endpoint with zero captured certificates: `auth_lifetime: unknown`.
    *   SSH endpoint with zero captured host keys or truncated Phase 2 (`TruncatedStage == "ssh_hostkeys"`): `auth_lifetime: unknown` unless a confirmed `fail` was already observed in `HostKeyAlgorithms` or collected `HostKeys`.
    *   TLS truncation prior to Stage 2 completion (`!PQCGroupScanComplete`): `kex_hndl: unknown`.
    *   TLS truncation prior to Stage 3 completion (`!CipherScanComplete`): `classical_hygiene: unknown` unless a confirmed `fail` was already observed.
*   **Custom policy overrides (`--policy-file <path.yaml|path.json>`):** Parsed through a single YAML 1.2 decoder (`go.yaml.in/yaml/v3`, strict unknown-field rejection, covering both YAML and JSON) so omitted fields inherit the base profile (`base` defaults to `--policy`, taking precedence over `--policy` when set in the file; `name` defaults to `base`). Dates use `YYYY-MM-DD` evaluated at UTC end-of-day (`!NotAfter.UTC().Before(nextDay00UTC)`); list fields replace the base list when explicitly set; invalid keys or dates exit `3`. Every matrix rule maps 1:1 to orthogonal typed fields in Detailed Implementation Plan Item 4.

#### 8. Output Schema, Renderers & Exit Codes (`internal/report` & `cmd/pqscout`)

*   **Canonical native JSON (`schema_version: "1.0"`):** Contains `scan_metadata`, `summary` (including zero-initialized `risk` counts across `critical`/`high`/`medium`/`low`/`unknown` plus per-dimension status counts), and `endpoints[]` (including `grade.risk` `{score, level, summary}` and all raw TLS/QUIC/DTLS/OpenVPN/SSH/IKE observations).
*   **Terminal & Markdown renderers:** Renders risk summary counts plus a concise 4-column per-endpoint view (`Endpoint`, `Protocol`, `Risk`, `Risk Summary` — e.g. `LOW (10/100)` + 1–2 plain-English sentences describing HNDL posture and immediate defects/next steps) to stdout (`--format table|markdown|json`, default `table`) and optional files (`--json-out`, `--md-out`). Stdout always renders `--format` even when file outputs are written. Flags may appear before, between, or after positional target arguments (stopping at `--`).
*   **Deterministic CLI exit codes:**
    *   `0`: All targets completed without transport/truncation errors and every endpoint has `Overall == "pass"` (or `"warn"` when `--fail-on-warn` is not set).
    *   `1`: All targets completed without transport/truncation errors, and at least one endpoint has `Overall == "fail"`, `Overall == "unknown"`, or (`Overall == "warn"` with `--fail-on-warn`).
    *   `2`: One or more targets suffered a scan/transport/timeout/truncation error (`Error != nil` or `ProbesTruncated == true`), or execution was cancelled via `SIGINT`/`SIGTERM` (exiting `2` immediately without writing partial output files). Takes precedence over `1` so incomplete perimeter coverage is not masked by a policy-failure exit status (`1`).
    *   `3`: Invalid CLI flags (including non-positive numeric/duration bounds), unreadable/invalid/empty target input (including rejected CIDR/wildcard/IP-SNI inputs), invalid `--ca-bundle` PEM, invalid policy file, or failure writing `--json-out`/`--md-out`.

## Alternatives Considered

### Alternative A: Pure-Go Standard/Ecosystem Libraries Only (`crypto/tls` + `golang.org/x/crypto/ssh`)

*   **Pros:** Compiles to a single static binary with the smallest codebase and lowest custom protocol-parser maintenance burden.
*   **Cons:** Go's `crypto/tls` omits legacy cipher suites (`DHE-*`, `Camellia`, `ARIA`, `NULL`, `EXPORT`) and does not support draft or pure-PQC NamedGroups (`X25519Kyber768Draft00`, `MLKEM512/768/1024`), nor does `golang.org/x/crypto/ssh` expose raw server `KEXINIT` algorithm lists without custom packet capture.
*   **Reason for Rejection:** Relying solely on `crypto/tls` produces false negatives during cipher and key-exchange enumeration when perimeter endpoints still accept legacy `DHE`/obsolete ciphers or draft/pure-PQC groups, and pulling in `golang.org/x/crypto/ssh` still requires custom RFC 4253 `KEXINIT` capture while adding a second external module tree (`x/crypto` + `x/sys`).

### Alternative B: Go Orchestrator Wrapping Local `openssl` (3.5+) and `ssh`/`ssh-keyscan` Subprocesses

*   **Pros:** Avoids writing custom TLS and SSH wire parsers and inherits OpenSSL 3.5's legacy cipher, PQC KEM, and ML-DSA/SLH-DSA certificate parsing directly.
*   **Cons:** Requires OpenSSL 3.5+ and OpenSSH with hybrid PQC KEX support (9.0+/9.9+) installed on every runtime host or container, adds process-spawn overhead on large perimeters, and couples core detection to CLI text output that can change across upstream releases.
*   **Reason for Rejection:** Fails in minimal containers, air-gapped hosts, or older OS images lacking OpenSSL 3.5+ and introduces version-sensitive subprocess text parsing.

### Alternative C: Python-Based Implementation

*   **Pros:** Fast prototyping with bindings to OpenSSL/cryptography libraries.
*   **Cons:** Requires a Python runtime and native OpenSSL library packaging on target hosts and does not compile to a self-contained static binary.
*   **Reason for Rejection:** Fails single-binary portability (`G7`) by requiring Python and OpenSSL runtime packaging on every execution host.

### Alternative D: Built-In Active Discovery (CIDR Port Scanning + Subdomain Enumeration)

*   **Pros:** Can uncover shadow-IT or undocumented perimeter endpoints when internal asset inventories are stale.
*   **Cons:** Raw IP/CIDR scans cannot infer virtual hostnames (SNI), causing reverse proxies and CDNs to return fallback certificates or abort handshakes; unsolicited scanning also risks probing unowned shared-cloud IPs and triggering IDS/WAF blocks.
*   **Reason for Rejection:** Breaks explicit authorization boundaries and degrades SNI certificate accuracy; dedicated discovery tools (`nmap`) already feed into the scanner via `--targets` or `--nmap-xml`.

### Alternative E: Low-Noise PQC Snapshot or Single-Handshake Baseline

*   **Pros:** Opens far fewer TCP connections per endpoint (1–4 handshakes), lowering WAF/IDS log volume.
*   **Cons:** A single default handshake misses downgradeable legacy TLS versions (TLS 1.0–1.2), weak accepted ciphers, secondary SSH host keys, and non-default PQC key-exchange groups.
*   **Reason for Rejection:** Fails to detect legacy downgrade surfaces and secondary SSH host keys required by Goals `G1`–`G3`.

### Alternative F: Broader v1 Scope (UDP QUIC/DTLS, CycloneDX CBOM, CSV, HTML) or Raw Inventory Without Grading

*   **Pros:** Covering UDP protocols and multiple export formats would serve HTTP/3/DTLS gateways and Governance, Risk, and Compliance (GRC) tools in v1; omitting grading would eliminate policy-rule maintenance.
*   **Cons:** UDP transport state machines and four parallel report renderers multiply v1 code and schema maintenance; raw inventory alone leaves operators without actionable PQC readiness verdicts.
*   **Reason for Rejection:** Expands v1 maintenance surface beyond core TCP perimeter triage; UDP probers and CBOM/CSV/HTML renderers can be added as additive modules without breaking `schema_version: "1.0"`.

### Alternative G: Third-Party Go Crypto and Scanning Libraries (`cloudflare/circl`, `zmap/zcrypto`)

*   **Pros:** `zmap/zcrypto` provides legacy TLS cipher/handshake primitives and `cloudflare/circl` implements ML-KEM, ML-DSA, and SLH-DSA in Go.
*   **Cons:** Pulling in forked TLS stacks (`zmap/zcrypto`) or large cryptographic suites (`cloudflare/circl`) introduces substantial transitive dependencies, ongoing upstream tracking overhead, and overlaps with Go 1.26's native `crypto/tls` hybrid ML-KEM and `crypto/mlkem` packages.
*   **Reason for Rejection:** Minimal bounded `ClientHello`/`ServerHello` framing and `encoding/asn1` OID lookup meet v1 requirements with a smaller dependency footprint than importing a forked TLS stack.

## Risks & Limits

*   **WAF/IDS, SMTP greet pauses, and OpenSSH `MaxStartups`/`PerSourcePenalties` throttling:** Enumeration opens roughly 15–40 short TCP connections on a typical TLS/STARTTLS endpoint (using greedy Stage 2 group removal, capped at `--max-probes-per-host 120`) and 2–6 connections on a typical SSH endpoint. Aggressive concurrency can trigger WAF resets or OpenSSH bans, and external port-25 MTAs often impose 5–6s `postscreen` greet pauses on every fresh connection (breaching default `--timeout 5s` / `--target-timeout 60s`). **Mitigation:** Pre-resolved 1-active-target-per-IP-lane fair scheduler, shared per-IP `PacedDialer`, configurable `--per-host-delay`/`--timeout`/`--target-timeout`, FQDN `EHLO`, grouped RSA SSH probing, dial-level `(resolved_ip, port)` circuit breaker, baseline control-probe verification for legacy `RST`s, and flagging confirmed mid-scan throttling (`421`/`454`/resets/timeouts) as `probes_truncated: true` + `rate_limited_or_truncated` rather than silently reporting "unsupported". Operators scanning greet-paused MTAs should raise `--timeout` (e.g., `15s`) and `--target-timeout` (e.g., `180s`).
*   **Multi-IP DNS drift and heterogeneous load balancers:** Round-robin DNS or staged PQC rollouts can route consecutive probes to different backends, and cloud VIPs can rotate across 30–90 minute scans. **Mitigation:** Perform fresh DNS resolution via Go's stdlib Happy Eyeballs dialer when each target acquires its lane, then pin `conn.RemoteAddr()` (`resolved_ip`) for probes `2..N` so every subsequent stage inspects the same live backend IP (multi-IP expansion is a documented future option).
*   **Probe-budget truncation:** Endpoints accepting dozens of legacy ciphers could exhaust `--max-probes-per-host` before completing enumeration. **Mitigation:** Run TLS 1.3 PQC/hybrid `NamedGroup` probing (Stage 2) before exhaustive legacy TLS 1.0–1.2 cipher sweeps (Stage 3), record `probes_truncated: true` + `truncated_stage` + `truncated_reason`, grade completed dimensions, and return exit code `2`.
*   **Custom wire-parser interoperability quirks:** Real-world middleboxes and legacy stacks may fragment handshake messages across multiple TLS records, abort on unknown extensions in TLS 1.0/1.1, or reject empty `key_share` extensions. **Mitigation:** Bounded multi-record handshake reassembly (`64 KiB` cap), strict TLS 1.0/1.1 extension gating, single-group non-empty ephemeral `key_share` fallback (`crypto/ecdh`/`crypto/mlkem`/`math/big`) when a peer rejects empty `key_share`, exact negotiated-version checks, and structured error/warning recording without panics.
*   **Go 1.26 TLS 1.3 pure-PQC leaf-key boundary:** Go 1.26 `crypto/tls` cannot negotiate ML-DSA/SLH-DSA leaf certificates over TLS 1.3. **Mitigation:** Stage 1 records an indeterminate `tls_stage1_cert_unavailable` warning (`auth_lifetime: unknown`) while Stages 2–3 still evaluate KEX and cipher hygiene (see `Future Improvements` for post-v1 capture options).
*   **SNI loss on IP-only `nmap` XML targets:** IP-only scans without hostnames cannot send TLS SNI per RFC 6066 §3, so reverse proxies may return default fallback certificates. **Mitigation:** Prefer `<hostname type="user">` from `nmap` XML, omit SNI for raw IPs, and emit a `missing_sni_hostname` warning.
*   **In-memory scale envelope, runtime, & file descriptor limits:** `Runner.Run` accumulates the complete `ScanReport` in memory prior to rendering. Intended v1 scale is **1 to 10,000 endpoints** (design estimate: ~50–150 MiB peak memory at ~5–15 KiB per endpoint; ~30–90 minutes wall-clock runtime at 10,000 endpoints under default `--concurrency 16` across distinct IPs). **Limit & Mitigation:** Active target sockets are bounded by `--concurrency` (default `16`, below typical `256–1024` default soft OS FD limits), keeping memory and socket usage predictable within v1 scale; streaming JSONL output for >10,000 endpoints is deferred out of v1.

## Non-Functional Requirements

*   **Security & Untrusted Input Safety:** Every network reader enforces strict byte, line, and record caps (`4 KiB` STARTTLS line cap, `64` banner lines, `64 KiB` LDAP BER / TLS handshake cap, `18,432` byte TLS record cap, `256 KiB` SSH packet cap) and absolute per-probe deadlines (`conn.SetDeadline`). Local input files are also bounded (`64 MiB` max for `--nmap-xml`, `1 MiB` max for `--targets`, `--policy-file`, and `--ca-bundle`). The tool never transmits credentials, never attempts SSH authentication, and rejects unknown policy fields strictly.
*   **Rate Control & Target Load:** A typical SSH endpoint requires ~2–6 short TCP connections; a typical TLS/STARTTLS endpoint requires ~15–40 connections (bounded by `--max-probes-per-host 120` and `--target-timeout 60s`). Operators tune scan throughput vs. target/WAF load via `--concurrency`, `--per-host-delay`, `--timeout`, and `--target-timeout`.
*   **Portability & Offline Execution:** Builds as a single statically linked Go 1.26 binary (`CGO_ENABLED=0 go build`) with zero external runtime executables and one maintained pure-Go module dependency (`go.yaml.in/yaml/v3`). Runs in air-gapped or restricted corporate networks using only direct TCP connections to the explicitly supplied targets.
*   **Schema Stability:** Native JSON output includes `schema_version: "1.0"` so downstream automation and future converters can validate compatibility explicitly.

## Detailed Implementation Plan

Implementation is organized into **4 incremental, buildable, testable phases**. Each phase compiles without errors and passes its unit/integration tests before starting the next phase. Behavioral rules follow `Component Design`; items below specify exact files, exported APIs, wire/parsing constants, and test coverage.

### Phase 1: Module, Canonical Domain Schema, Target Ingestion & Policy Engine

#### 1. `go.mod` and `go.sum` (Create)

*   **Type / Scope:** Go module definition (Go 1.26).
*   **Proposed Changes:** Initialize module `github.com/postfix/pqscout` targeting `go 1.26` with a single direct dependency on `go.yaml.in/yaml/v3 v3.0.4` for custom YAML/JSON policy files; all remaining packages use Go's standard library.

#### 2. `internal/model/types.go` (Create)

*   **Type / Scope:** Core domain, shared prober/dialer interfaces, sentinel errors, and canonical native JSON schema (`schema_version: "1.0"`).
*   **Proposed Changes:** Define exact exported interfaces, sentinels, canonical string constants, structs, and JSON tags:

```go
const SchemaVersion = "1.0"

var (
    ErrProbeBudgetExceeded = errors.New("probe budget exceeded")
    ErrCircuitOpen         = errors.New("endpoint circuit breaker open")
)

type DialFunc func(ctx context.Context) (net.Conn, error)

type Prober interface {
    Probe(ctx context.Context, dial DialFunc, target Target, out *EndpointResult)
}

type Protocol string    // "tls" | "ssh" | "smtp" | "imap" | "pop3" | "ldap" | "ftp"
type GradeStatus string // "pass" | "warn" | "fail" | "unknown"

type Target struct {
    Host         string   `json:"host"`
    Port         int      `json:"port"`
    Protocol     Protocol `json:"protocol"`
    SNI          string   `json:"sni,omitempty"`
    Source       string   `json:"source"` // "cli" | "file" | "nmap_xml"
    InitWarnings []string `json:"-"`      // copied into EndpointResult.Warnings at scan start
}

type EndpointError struct {
    Code    string `json:"code"`    // "dns_error" | "dial_error" | "timeout" | "rate_limited" | "protocol_error" | "circuit_open"
    Stage   string `json:"stage"`   // "resolve" | "starttls" | "tls_handshake" | "tls_groups" | "tls_ciphers" | "ssh_kexinit" | "ssh_hostkeys"
    Message string `json:"message"`
}

type ScanMetadata struct {
    ToolVersion      string    `json:"tool_version"`
    ScannedAt        time.Time `json:"scanned_at"`
    DurationMS       int64     `json:"duration_ms"`
    PolicyName       string    `json:"policy_name"` // defaults to PolicyBase if custom policy omits name
    PolicyBase       string    `json:"policy_base"`
    TargetsTotal     int       `json:"targets_total"`
    SkippedNmapPorts int       `json:"skipped_nmap_ports,omitempty"`
}

type Summary struct {
    Total            int                 `json:"total"`
    Errored          int                 `json:"errored"`
    Truncated        int                 `json:"truncated"`
    Overall          map[GradeStatus]int `json:"overall"`           // all 4 keys initialized to 0
    KEXHNDL          map[GradeStatus]int `json:"kex_hndl"`          // all 4 keys initialized to 0
    AuthLifetime     map[GradeStatus]int `json:"auth_lifetime"`     // all 4 keys initialized to 0
    ClassicalHygiene map[GradeStatus]int `json:"classical_hygiene"` // all 4 keys initialized to 0
}

type ScanReport struct {
    SchemaVersion string           `json:"schema_version"`
    Metadata      ScanMetadata     `json:"scan_metadata"`
    Summary       Summary          `json:"summary"`
    Endpoints     []EndpointResult `json:"endpoints"`
}

type EndpointResult struct {
    Target          Target         `json:"target"`
    ResolvedIP      string         `json:"resolved_ip,omitempty"`
    ScannedAt       time.Time      `json:"scanned_at"`
    DurationMS      int64          `json:"duration_ms"`
    ProbesSent      int            `json:"probes_sent"`
    ProbesTruncated bool           `json:"probes_truncated,omitempty"`
    TruncatedStage  string         `json:"truncated_stage,omitempty"`  // "tls_groups" | "tls_ciphers" | "ssh_hostkeys"
    TruncatedReason string         `json:"truncated_reason,omitempty"` // "probe_budget" | "rate_limited" | "circuit_open" | "target_timeout"
    Warnings        []string       `json:"warnings,omitempty"`         // single consolidated warning slice
    Error           *EndpointError `json:"error,omitempty"`
    TLS             *TLSResult     `json:"tls,omitempty"`
    SSH             *SSHResult     `json:"ssh,omitempty"`
    Grade           GradeVerdict   `json:"grade"`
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
    NegotiatedVersion    string            `json:"negotiated_version,omitempty"`
    NegotiatedCipher     string            `json:"negotiated_cipher,omitempty"`
    NegotiatedGroup      string            `json:"negotiated_group,omitempty"`
    PQCKEXPreferred      *bool             `json:"pqc_kex_preferred,omitempty"` // true/false on Stage 1 TLS 1.3 handshake; nil otherwise
    PQCGroupScanComplete bool              `json:"pqc_group_scan_complete"`
    CipherScanComplete   bool              `json:"cipher_scan_complete"`
    AcceptedVersions     []string          `json:"accepted_versions,omitempty"`
    AcceptedCiphers      []CipherSuiteInfo `json:"accepted_ciphers,omitempty"`
    SupportedGroups      []NamedGroupInfo  `json:"supported_groups,omitempty"`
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
    Algorithm         string       `json:"algorithm"`          // negotiated KEXINIT algorithm e.g. "rsa-sha2-512", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"
    KeyType           string       `json:"key_type"`           // "RSA" | "ECDSA" | "Ed25519" | "DSA" | raw wire string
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

type DimensionGrade struct {
    Status  GradeStatus `json:"status"`
    Reasons []string    `json:"reasons,omitempty"`
}

type GradeVerdict struct {
    Overall          GradeStatus    `json:"overall"`
    KEXHNDL          DimensionGrade `json:"kex_hndl"`
    AuthLifetime     DimensionGrade `json:"auth_lifetime"`
    ClassicalHygiene DimensionGrade `json:"classical_hygiene"`
}
```

#### 3. `internal/targets/loader.go` and `internal/targets/loader_test.go` (Create)

*   **Type / Scope:** Target ingestion, normalization, and unit tests.
*   **Proposed Changes:**
    *   Export `type LoadResult struct { Targets []model.Target; SkippedNmapPorts int }`, sentinels `ErrInvalidTarget` and `ErrNoTargets`, and `Load(args []string, targetsFile string, nmapXMLFile string) (LoadResult, error)` implementing Component 1 with `1 MiB` (`--targets`) and `64 MiB` (`--nmap-xml`) file caps.
    *   `nmap` XML struct mapping uses `<address addrtype="ipv4|ipv6">`, `<port protocol="tcp">` + child `<state state="open"/>`, `<hostname type="user|PTR">`, and `<service name="..." tunnel="ssl">` including `ldapssl` (`636/tcp`) and `https-alt` (`8443/tcp`).
    *   Tests cover URIs, IPv6 brackets, schemeless defaults, target-file comments/aliases, explicit SNI validation, SSH IP targets, `nmap` XML fixtures (MAC addresses, UDP ports, missing `<service>`, `ldapssl`/`https-alt`, noisy PTR names, `tunnel="ssl"` precedence), deduplication, and CIDR/empty rejections.

#### 4. `internal/policy/policy.go` and `internal/policy/policy_test.go` (Create)

*   **Type / Scope:** Built-in PQC profiles, YAML/JSON override loader, pure split evaluator, and unit tests.
*   **Proposed Changes:**
    *   Export `Policy`, `PolicyOverride`, `Load(profileName string, policyFile string) (Policy, error)` (`1 MiB` cap; single `go.yaml.in/yaml/v3` `yaml.NewDecoder` with `KnownFields(true)` parsing both `.yaml`/`.yml` and `.json`), and `Evaluate(res model.EndpointResult, pol Policy, now time.Time) model.GradeVerdict` implementing Component 7.
    *   Exact `PolicyOverride` YAML/JSON schema fields (single `yaml:` struct tags):
        *   Top-level: `name`, `base` (`"nist"|"cnsa2"|"bsi-anssi"`), `kex`, `auth_lifetime`, `classical_hygiene`.
        *   `kex`: `approved_tls_groups` (`[]string`), `approved_ssh_kex` (`[]string`), `warn_only_tls_groups` (`[]string`), `require_hybrid` (`*bool`), `warn_on_classical_preference` (`*bool`).
        *   `auth_lifetime`: `min_rsa_bits` (`*int`), `warn_rsa_bits` (`*int`), `min_ecc_bits` (`*int`), `allow_eddsa` (`*bool`), `warn_expiry_after` (`*string`, `YYYY-MM-DD` UTC end-of-day), `fail_expiry_after` (`*string`, `YYYY-MM-DD` UTC end-of-day), `fail_on_untrusted_chain` (`*bool`).
        *   `classical_hygiene`: `min_tls_version` (`*string`: `"TLS 1.2"|"TLS 1.3"`), `allowed_tls13_ciphers` (`[]string`, empty = any standard TLS 1.3 suite; `["TLS_AES_256_GCM_SHA384"]` in `cnsa2`), `warn_missing_tls13` (`*bool`: `true` in `nist`, `false` in `bsi-anssi`), `tls12_cbc_policy` (`*string`: `"ignore"|"cbc_only"|"any"`), `warn_tls_rsa_kex` (`*bool`: `true` in `bsi-anssi`), `fail_ssh_kex` (`[]string`, failing `*-sha1*` and `diffie-hellman-group1-*` across all profiles), `allowed_ssh_ciphers` (`[]string`, empty = use `fail`/`warn` lists; `["aes256-gcm@openssh.com","aes256-ctr"]` in `cnsa2`), `fail_ssh_ciphers` (`[]string`), `warn_ssh_ciphers` (`[]string`), `allowed_ssh_macs` (`[]string`, empty in `nist`/`bsi-anssi`; `["hmac-sha2-384*","hmac-sha2-512*"]` in `cnsa2`), `fail_ssh_macs` (`[]string`).
    *   Tests verify all three profiles, custom YAML/JSON overrides, unknown-key/bad-date rejections, UTC end-of-day deprecation cutoffs, `Forever: true` SSH certs, ML-KEM-768 vs 1024, pure-`MLKEM1024` non-warning under Stage 1 approved-hybrid intersection check, Ed25519/Ed448 under `cnsa2`, pure-PQC rejection under `bsi-anssi`, weak SSH KEX (`diffie-hellman-group1-sha1`), `cnsa2` SSH MAC allowlist, expired/untrusted vs `--ca-bundle`-trusted self-signed chains, non-leaf root-CA scope, advertised `ssh-rsa` SHA-1 precedence over empty/truncated `HostKeys`, and truncation `unknown` rules.

#### Phase 1 Verification Checkpoint

*   `go test -race -v ./internal/model/... ./internal/targets/... ./internal/policy/...`

---

### Phase 2: STARTTLS Upgraders, Certificate Inspector & Hybrid TLS Prober

#### 5. `internal/starttls/upgrade.go` and `internal/starttls/upgrade_test.go` (Create)

*   **Type / Scope:** Bounded TCP STARTTLS protocol upgraders and loopback unit tests.
*   **Proposed Changes:**
    *   Export sentinels `ErrSTARTTLSUnsupported` and `ErrTransientThrottle`, and `Upgrade(ctx context.Context, conn net.Conn, proto model.Protocol, ehloHost string) error` (defaulting `ehloHost` to `"pqscout.local"` when empty) implementing Component 3.
    *   Enforce `4 KiB` line cap, `64` banner-line cap, `64 KiB` LDAP BER cap, multi-line continuations (`220-`/`250-`, untagged IMAP `*`), and bounded BER TLV decoding for LDAP `[APPLICATION 24]` (tag `0x78`, request OID `1.3.6.1.4.1.1466.20037`).
    *   Tests run local `net.Listener` mocks for all five protocols covering multi-line greetings, FQDN `EHLO`, happy paths, missing STARTTLS, `421` throttling, oversized lines/banners, malformed LDAP BER replies, and deadline timeouts.

#### 6. `internal/certinspect/inspect.go`, `internal/certinspect/inspect_test.go`, and `internal/certinspect/testdata/mldsa65_cert.der` (Create)

*   **Type / Scope:** Certificate inspector, independent chain verifier, static ML-DSA test fixture, and unit tests.
*   **Proposed Changes:**
    *   Export `InspectDER(der []byte, position int, now time.Time) (model.CertInfo, error)` and `VerifyChain(rawCerts [][]byte, serverName string, rootPool *x509.CertPool, now time.Time) model.ChainTrustInfo` implementing Component 5.
    *   Raw ASN.1 OID lookup table maps `1.3.101.113` (`Ed448`, `448` bits, `IsPQC*: false`), FIPS 204 ML-DSA (`2.16.840.1.101.3.4.3.17`–`.19`), and FIPS 205 SLH-DSA (`.20`–`.31`); normalize Go's `x509.PureEd25519` to `"Ed25519"`.
    *   `SelfSigned` check uses `cert.CheckSignature` (not `CheckSignatureFrom`) falling back to `bytes.Equal(cert.RawIssuer, cert.RawSubject)` on both `x509.ErrUnsupportedAlgorithm` and `x509.InsecureAlgorithmError` (MD5-RSA).
    *   Check in a pre-generated `internal/certinspect/testdata/mldsa65_cert.der` (X.509 v3 DER certificate with `CN=mldsa65.example.test`, OID `2.16.840.1.101.3.4.3.18`, validity `2026-01-01` to `2036-01-01`) so `go test ./...` runs offline without `openssl` and asserts `SignatureAlgorithm: "ML-DSA-65"`, `PublicKeyAlgorithm: "ML-DSA-65"`, `IsPQCSignature: true`, `IsPQCPublicKey: true`, `ParseMode: "x509+asn1_oid"`.
    *   Tests cover RSA/ECDSA/Ed25519/Ed448 certs, MD5 self-signed leaf, multi-fault expired + self-signed + wrong-host chains, valid chains containing a wire-sent self-signed Root CA at `Position > 0`, IP-only `serverName == ""`, custom CA bundles, malformed DER rejection, and static `mldsa65_cert.der`.

#### 7. `internal/tlsprobe/catalog.go` (Create)

*   **Type / Scope:** Curated IANA TLS cipher suite and NamedGroup registries.
*   **Proposed Changes:**
    *   Define lookup tables and ordered probe batches (`<= 64` suites per batch) for TLS 1.3 (`0x1301`–`0x1305`), modern TLS 1.2 AEAD, and legacy TLS 1.0–1.2 suites (`DHE-RSA`, `DHE-DSS`, CBC, `3DES`, `RC4`, `Camellia`, `ARIA`, `NULL`, `EXPORT`), carrying only factual cryptographic metadata (`KeyExchange`, `Cipher`, `AEAD`, `CipherBits` — no policy judgments).
    *   Define `NamedGroup` catalog (`X25519MLKEM768` `0x11ec`, `SecP256r1MLKEM768` `0x11eb`, `SecP384r1MLKEM1024` `0x11ed`, `X25519Kyber768Draft00` `0x6399`, `MLKEM512` `0x0200`, `MLKEM768` `0x0201`, `MLKEM1024` `0x0202`, classical ECDHE/FFDHE) with `IsPQC`, `IsHybrid`, and `NISTLevel`.

#### 8. `internal/tlsprobe/wire.go` (Create)

*   **Type / Scope:** Pure-Go wire-level TLS `ClientHello` / `ServerHello` / `HelloRetryRequest` / TLS 1.0–1.2 `Certificate` codec.
*   **Proposed Changes:**
    *   Define `HelloOptions{Version uint16, SNI string, CipherSuites []uint16, NamedGroups []uint16, KeyShareGroup uint16, EmptyKeyShare bool, IncludePQCSigAlgs bool}` and `ServerResponse{HandshakeVersion uint16, CipherSuite uint16, SelectedGroup uint16, IsHRR bool, AlertLevel uint8, AlertDesc uint8, RawCerts [][]byte}`.
    *   Implement `BuildClientHello(opts HelloOptions) ([]byte, error)`: omits TLS 1.2/1.3 extensions for TLS 1.0/1.1; sends empty `key_share` (`client_shares: []`) or generates an ephemeral key share via `crypto/ecdh`/`crypto/mlkem`/`math/big` when `KeyShareGroup != 0` using `draft-ietf-tls-ecdhe-mlkem` concatenation order (`X25519MLKEM768` = `MLKEM768_ek || X25519_pub`, `SecP256r1MLKEM768` = `P256_uncompressed || MLKEM768_ek`, `SecP384r1MLKEM1024` = `P384_uncompressed || MLKEM1024_ek`); advertises ML-DSA `SignatureScheme` codepoints (`0x0904`–`0x0906`) when `IncludePQCSigAlgs` is true.
    *   Implement `ReadServerResponse(r io.Reader, expectedVersion uint16, needCerts bool) (ServerResponse, error)`: enforces `18,432`-byte TLS record and `64 KiB` handshake caps, reassembles multi-record/coalesced handshake messages, stops immediately after TLS 1.3 `ServerHello`/`HelloRetryRequest` (magic random `CF 21 AD 74 ... 33 9C`), and for TLS 1.0–1.2 stops immediately after `ServerHello` unless `needCerts` is true (in which case it reads through plaintext `Certificate` until `ServerHelloDone`).

#### 9. `internal/tlsprobe/prober.go` and `internal/tlsprobe/prober_test.go` (Create)

*   **Type / Scope:** Hybrid TLS/STARTTLS prober implementing `model.Prober` and loopback integration tests.
*   **Proposed Changes:**
    *   Export `NewProber(rootPool *x509.CertPool, ehloHost string) *Prober` and `(*Prober).Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult)` implementing Component 4's linear 3-stage pipeline (Stage 1 `crypto/tls` extracting `NegotiatedGroup` via `ConnectionState().CurveID` and tri-state `PQCKEXPreferred`, legacy retry combining `tls.CipherSuites()` + `tls.InsecureCipherSuites()`, mTLS cert retention -> Stage 2 TLS 1.3 `NamedGroup` greedy probing + non-empty `key_share` fallback + `PQCGroupScanComplete = true` on confirmed TLS 1.3 rejection -> Stage 3 TLS 1.3–1.0 cipher enumeration with exact version matching + TLS 1.0–1.2 plaintext `Certificate` fallback + `(ID, TLSVersion)` deduplication).
    *   Tests verify Go 1.26 live `X25519MLKEM768` handshake, mTLS post-cert retention, TLS 1.0 legacy retry (`ECDHE-CBC` + `DHE-RSA` plaintext cert fallback), TLS 1.2-only `PQCGroupScanComplete: true`, RFC 5246 §E.1 version-downgrade rejection, empty-`key_share` HRR greedy detection + non-empty `key_share` fallback, multi-record handshake reassembly, `ErrSTARTTLSUnsupported` short-circuit, `ErrTransientThrottle` handling, probe-budget truncation, and oversized-record rejection.

#### Phase 2 Verification Checkpoint

*   `go test -race -v ./internal/starttls/... ./internal/certinspect/... ./internal/tlsprobe/...`

---

### Phase 3: Wire-Level SSH Prober

#### 10. `internal/sshprobe/wire.go`, `internal/sshprobe/prober.go`, and `internal/sshprobe/prober_test.go` (Create)

*   **Type / Scope:** Pure-Go wire-level RFC 4253 SSH prober implementing `model.Prober`, host-key/OpenSSH-certificate decoder, and loopback unit tests.
*   **Proposed Changes:**
    *   `wire.go`: Bounded banner exchange (max 32 pre-banner lines / `4 KiB`, sending `SSH-2.0-pqcscan_1.0\r\n`), RFC 4253 binary packet framing (`256 KiB` cap, skipping `SSH_MSG_IGNORE`/`SSH_MSG_DEBUG`), `SSH_MSG_KEXINIT` codec, ephemeral KEX init encoders (`crypto/mlkem.GenerateKey1024()`/`GenerateKey768()`, `crypto/ecdh`, RFC 3526 DH groups 14 & 16 via `math/big`; `draft-ietf-sshm-mlkem-hybrid-kex` order `MLKEM_ek || classical_pub` for all three ML-KEM hybrid KEX methods), `KEX_*_REPLY` `K_S` extraction, and wire public-key + OpenSSH host-certificate decoders (guarding `valid_before >= math.MaxInt64` as `Forever: true`, warning on `valid_after > math.MaxInt64`, formatting `SHA256Fingerprint` as `"SHA256:<unpadded-base64>"` over the full `K_S` blob).
    *   `prober.go`: Export `NewProber() *Prober` and `(*Prober).Probe(ctx context.Context, dial model.DialFunc, target model.Target, out *model.EndpointResult)` implementing Component 6 (Phase 1 `KEXINIT` capture + Phase 2 server-echoed cipher/MAC/compression, grouped RSA probing, and partial-truncation handling).
    *   `prober_test.go`: Loopback mock SSH servers covering `mlkem768x25519-sha256`/`mlkem768nistp256-sha256`/`mlkem1024nistp384-sha384`/`sntrup761x25519-sha512`, CNSA 2.0 `mlkem1024nistp384-sha384`-only and `P-384`-only KEX, multi-host-key extraction (`ssh-ed25519`, `ecdsa-sha2-nistp256`, grouped `rsa-sha2-512`), OpenSSH host-certificate lifetime & `>= math.MaxInt64` handling, `IGNORE`/`DEBUG`/pre-banner skipping, budget truncation, and oversized-packet rejection.

#### Phase 3 Verification Checkpoint

*   `go test -race -v ./internal/sshprobe/...`

---

### Phase 4: Scanner Coordinator, Renderers, CLI Entrypoint & Documentation

#### 11. `internal/scanner/scanner.go` and `internal/scanner/scanner_test.go` (Create)

*   **Type / Scope:** Bounded DNS pre-resolver, fair IP-lane scheduler, shared per-IP `PacedDialer`, and race/isolation tests.
*   **Proposed Changes:**
    *   Export `type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)`, `type LookupIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)`, `type Config struct { Concurrency int; PerHostDelay, ProbeTimeout, TargetTimeout time.Duration; MaxProbesPerHost int; Dialer DialContextFunc; Resolver LookupIPFunc }`, `NewRunner(cfg Config, probers map[model.Protocol]model.Prober) *Runner`, and `(*Runner).Run(ctx context.Context, targets []model.Target) []model.EndpointResult` implementing Component 2.
    *   Copy `Target.InitWarnings` onto `EndpointResult.Warnings` at scan initialization; enforce bounded pre-resolution (reusing `Config.Concurrency` and `Config.ProbeTimeout`) -> canonical IP-set lane scheduling (`<= 1` active target per lane, starting `TargetTimeout` on lane acquisition) -> probe #1 delegated to `Config.Dialer` (defaulting to stdlib `(&net.Dialer{}).DialContext` for fresh DNS + Happy Eyeballs, pinning `conn.RemoteAddr()` into `out.ResolvedIP` for probes `2..N`) -> dial-level `(resolved_ip, port)` 3-strike breaker (ignoring `context.Canceled` and `TargetTimeout`, resetting to `0` on dial success).
    *   Tests verify `-race` safety, DNS pre-resolution errors, stdlib Happy Eyeballs pinning, 1-active-target-per-lane fair scheduling, dial-level breaker isolation across sibling ports, probe-budget enforcement, and context cancellation.

#### 12. `internal/report/render.go` and `internal/report/render_test.go` (Create)

*   **Type / Scope:** Native JSON, plain-table (`text/tabwriter`), and Markdown summary renderers and unit tests.
*   **Proposed Changes:**
    *   Export `WriteJSON(w io.Writer, report model.ScanReport) error`, `WriteMarkdown(w io.Writer, report model.ScanReport) error`, and `WriteTable(w io.Writer, report model.ScanReport) error` (plain `text/tabwriter`, zero ANSI escapes, backed by one shared row-projection helper).
    *   Render `Endpoint | Protocol | Risk | Risk Summary` (`LOW|MEDIUM|HIGH|CRITICAL (N/100)` or `UNKNOWN` + 1–2 sentence `Grade.Risk.Summary`) while preserving full raw observations and zero-initialized `Summary` maps in `WriteJSON`.
    *   Tests verify `schema_version: "1.0"` JSON round-trip (including zero-initialized `Summary.Risk` and status maps), Markdown/table alignment, SNI display, pipe escaping, and error/fallback rows.

#### 13. `cmd/pqscout/main.go` and `cmd/pqscout/main_test.go` (Create)

*   **Type / Scope:** CLI entrypoint, interspersed flag parser & validation, `Load -> Scan -> Evaluate -> Render` orchestration, exit-code mapping, and end-to-end tests.
*   **Proposed Changes:**
    *   Expose and validate flags (`--concurrency <= 0`, `--max-probes-per-host <= 0`, `--timeout <= 0`, `--target-timeout <= 0`, `--per-host-delay < 0` exit `3`, supporting flags before/between/after targets and `--`): `--targets`, `--nmap-xml`, `--policy` (`nist`), `--policy-file`, `--ca-bundle` (replaces system roots; exits `3` on unreadable/invalid/empty PEM), `--ehlo-host` (`pqscout.local`), `--format` (`table`; `table|markdown|json`), `--json-out`, `--md-out`, `--concurrency` (`16`), `--per-host-delay` (`25ms`), `--timeout` (`5s`), `--target-timeout` (`60s`), `--max-probes-per-host` (`120`), `--fail-on-warn`, `--version` (`-ldflags "-X main.version=..."`).
    *   Wire `signal.NotifyContext` -> `targets.Load` -> `policy.Load` -> optional `--ca-bundle` -> `scanner.Run` (dispatching `tlsprobe`, `quicprobe`, `dtlsprobe`, `openvpnprobe`, `sshprobe`, `ikeprobe`) -> `policy.Evaluate` + zero-initialized `Summary` rollup -> render stdout & files -> exit codes `0`–`3` per Component 8.
    *   E2E tests run against local loopback TLS, STARTTLS, SSH, and UDP IKEv2/NAT-T endpoints asserting JSON/Markdown/table outputs, all 16 flags in interspersed positions, `--ca-bundle` / bad-flag validation, and exit codes `0`–`3`.

#### 14. `README.md` and CI/Release Workflows (Create)

*   **Type / Scope:** Repository documentation, MIT `LICENSE`, `.gitignore`, and GitHub Actions CI (`.github/workflows/ci.yml`) + cross-platform release pipeline (`.github/workflows/release.yml`).

#### Phase 4 Verification Checkpoint

*   `CGO_ENABLED=0 go build -o bin/pqscout ./cmd/pqscout && go vet ./... && go test -count=1 -race -cover ./...`

---

### v0.2.0 Extensions (Implemented)

The following additive packages were implemented after the v1 baseline without breaking `schema_version: "1.0"` or adding any external Go module dependencies:

1.  **Risk Scoring & Concise Summary (`internal/policy/risk.go`):** Computes a `0–100` risk score (`-1` for error/unknown; KEX max 50 + Auth max 25 + Hygiene max 25; `0–20 low`, `21–45 medium`, `46–74 high`, `75–100 critical`) and a deterministic 1–2 sentence plain-English `Summary` surfaced in table/Markdown output while full cryptographic details remain in JSON.
2.  **UDP Transport Support (`internal/scanner/scanner.go`):** Extends `pacedDialer` to dial `target.Protocol.TransportNetwork()` (`udp` vs `tcp`), keys the 3-strike circuit breaker by `(network, ip, port)`, and pins `*net.UDPAddr` remote IPs.
3.  **IPsec IKEv2 / IKEv1 Prober & Policy (`internal/ikeprobe/`, `internal/policy/ike.go`):** Pure-stdlib UDP/500 (`ike://`) and NAT-T UDP/4500 (`ike-natt://`, RFC 3948 4-byte Non-ESP marker) prober implementing RFC 7296 `IKE_SA_INIT` (with `COOKIE` and `INVALID_KE_PAYLOAD` retries), RFC 9242 `INTERMEDIATE_EXCHANGE_SUPPORTED`, RFC 9370 `ADDKE1` + pure **ML-KEM-1024/768/512**, RFC 8784 `USE_PPK`, classical cipher/DH/PRF/integrity checks, and RFC 2409 IKEv1 detection.
4.  **QUIC / HTTP/3 Prober (`internal/quicprobe/`):** Pure-stdlib RFC 9000 / RFC 9001 QUIC v1 prober (`quic://`, `http3://`, `h3://`, UDP/443) built on Go 1.26 `crypto/tls.QUICClient` + `crypto/hkdf` + AES-GCM & pure-Go RFC 8439 ChaCha20-Poly1305 packet/header protection, handling multi-packet ML-KEM ClientHello fragmentation, Retry tokens, exact ACK ranges, ALPN `h3`, PQC group enumeration, and full X.509 chain verification.
5.  **DTLS VPN Prober (`internal/dtlsprobe/`):** Pure-stdlib RFC 9147 DTLS 1.3, RFC 6347 DTLS 1.2, and RFC 4347 DTLS 1.0 prober (`dtls://`, UDP/443) handling `HelloVerifyRequest` cookies, fragmented PQC ClientHello & Certificate reassembly, ML-KEM group enumeration, cipher hygiene, and X.509 verification.
6.  **OpenVPN Control-Channel Prober (`internal/openvpnprobe/`):** Pure-stdlib UDP/1194 (`openvpn://`) and TCP/1194 (`openvpn-tcp://`) `P_CONTROL_HARD_RESET_CLIENT_V2` + `P_CONTROL_V1` reliable `net.Conn` adapter delegating inner TLS 1.3–1.0, ML-KEM PQC group, and X.509 inspection directly to `internal/tlsprobe`.

---

### v0.3.0 Extensions (Implemented)

The following pure-Go modules were added with zero new external Go dependencies and zero Python/nmap requirements:

1.  **CA Issuer Extraction (`internal/certinspect/ca_issuer.go`):** Normalizes leaf X.509 Issuer DNs into canonical CA names (`DigiCert`, `Let's Encrypt`, `Google Trust Services`, `Sectigo`, `Amazon Trust Services`, `GlobalSign`, `Entrust`, `Cloudflare`, `Self-Signed`, or raw `O`/`CN` for internal CAs), populated on `TLSResult.CAIssuer` and aggregated in `Summary.CAIssuers`.
2.  **Cloud / CDN / Gateway & Server Attribution (`internal/cloudip/`):** Combines embedded Cloudflare & Fastly CIDRs, 24h-cached official AWS (`ip-ranges.json`) and Google (`cloud.json` + `goog.json`) feeds, direct UDP DNS CNAME/PTR lookups (defaulting to `1.1.1.1:53`/`8.8.8.8:53` or `--dns-servers`), and a single non-redirecting `HEAD /` TLS probe (opt out with `--no-http-probe` / `--no-cloud-detect`) to identify Cloudflare Zero Trust (Access/Tunnel/Gateway) vs CDN/WAF, AWS CloudFront/ALB/API Gateway/EC2, GCP Cloud LB / GKE Gateway / Cloud Run / GFE, Azure, Akamai, Fastly, and HTTP/SSH `Server` banners.
3.  **Native Domain Perimeter Discovery & Rate-Limited TCP Port Scanner (`internal/discover/`, `internal/portscan/`):** `--domain` orchestrates `subfinder` (with built-in parallel passive CT fallback), `dnsx` (with built-in 200-worker direct UDP DNS fallback), and a quiet rate-limited pure-Go TCP connect port scanner (or `--portscanner naabu`) strictly on the 15 PQC ports (zero `nmap -sV` flooding), expanding open `(ip, port)` pairs back to per-SNI targets.
4.  **Direct UDP DNS Bypass & In-Place TTY Progress (`internal/scanner/`, `internal/cloudip/`):** Deduplicates `preResolve` lookups by unique hostname, bypasses `systemd-resolved` automatically for large host sets or `--dns-servers`, and renders a single in-place `\r\033[2K` progress + ETA line on interactive terminals (clean newline-delimited output on pipes/logs).
5.  **Self-Contained Executive HTML Report (`internal/report/html.go`):** `--html-out` / `--format html` emits a single offline HTML5 file with inline CSS/SVG charts (Risk donut, PQC compliance bars, clickable CA Issuers / Cloud Providers / Servers charts), KPI cards, grouped **Remediation Action Plan** cards, searchable/filterable/sortable grid, expandable detail drawers, Print/PDF support, CSV export, and strict XSS/script-breakout escaping.
6.  **Per-Platform Remediation Action Plans & Vendor Escalation (`internal/policy/remediation.go`):** Classifies each endpoint by platform, priority (`P0-Critical`–`P3-Low`/`Info`), and ownership (`self-managed`, `cloud-managed`, `vendor-managed`), generating protocol- and policy-aware step-by-step instructions (distinguishing active PQC KEX, leaf vs. intermediate CA cert expiry, and truncated scans), third-party vendor escalation guidance (`VendorContact`), and CA PQC readiness notes (`CANote`), surfaced in JSON, Markdown (`## Remediation Action Plan`), HTML, PDF, and Excel reports.
7.  **Multi-Page HTML Site, PDF Report, Excel CBOM (`.xlsx`), CycloneDX 1.6 CBOM & Offline `--from-json` Rendering (`internal/report/html_site.go`, `pdf.go`, `xlsx.go`, `cbom.go`):**
    *   `--html-out DIR` emits a zero-JS multi-page static HTML site with `Risk summary` on both `services` and `endpoints` pages.
    *   `--pdf-out FILE.pdf` builds a deterministic A4 PDF with reason-grouped Appendix A.
    *   `--xlsx-out FILE.xlsx` writes a pure-stdlib OOXML workbook (`Summary`, `Services`, `Certificates`, `Algorithms`, `Remediation`) with frozen headers, auto-filters, and formula-injection neutralization.
    *   `--cbom-out FILE.json` / `--format cbom` emits a deterministic CycloneDX 1.6 Cryptography Bill of Materials (`components`, `services`, `dependencies`).
    *   `--from-json FILE.json` renders any output format offline from a previously captured JSON scan without re-scanning.

---

### Verification Plan

*   **Compilation/Build:** `CGO_ENABLED=0 go build -o bin/pqscout ./cmd/pqscout`
*   **Unit Tests (with race detector):** `go test -count=1 -race -v ./...`
*   **Static Analysis & Linting:** `go vet ./...`
*   **Test Coverage Requirement:** `go test -count=1 -race -cover ./...` achieving >= 80% statement coverage across `cmd/pqscout`, `internal/targets`, `internal/starttls`, `internal/certinspect`, `internal/tlsprobe`, `internal/quicprobe`, `internal/dtlsprobe`, `internal/openvpnprobe`, `internal/sshprobe`, `internal/ikeprobe`, `internal/policy`, `internal/scanner`, and `internal/report`.
*   **E2E/Integration:** Automated offline loopback test suite in `cmd/pqscout/main_test.go` and per-prober tests exercising live Go 1.26 hybrid TLS 1.3 (`X25519MLKEM768`), QUIC v1 (`crypto/tls.QUICServer` + Retry), DTLS 1.3/1.2/1.0, OpenVPN UDP/TCP, TLS 1.2/1.0 legacy ciphers, expired/untrusted self-signed certs, static checked-in `mldsa65_cert.der` OID inspection, all 5 STARTTLS mocks, multi-host-key PQC SSH mock, IKEv2/NAT-T/IKEv1 UDP mocks, `nmap` XML TCP+UDP ingestion, custom YAML/JSON policy overrides, all 16 CLI flags, and exit codes `0`–`3`.

## Additional Resources

*   [Go 1.26 Release Notes](https://go.dev/doc/go1.26), [`crypto/tls` Standard Library Documentation](https://pkg.go.dev/crypto/tls), [`crypto/mlkem` Standard Library Documentation](https://pkg.go.dev/crypto/mlkem), [`crypto/x509` Standard Library Documentation](https://pkg.go.dev/crypto/x509)
*   [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/ipd)
*   [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
*   [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
*   [NIST FIPS 205 — Stateless Hash-Based Digital Signature Standard (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
*   [NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
*   [BSI TR-02102-2 — Cryptographic Mechanisms: Use of Transport Layer Security (TLS)](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html)
*   [ANSSI — Follow-Up Position Paper on Post-Quantum Cryptography](https://cyber.gouv.fr/en/publications/follow-position-paper-post-quantum-cryptography)
*   [RFC 5246 (TLS 1.2)](https://datatracker.ietf.org/doc/html/rfc5246), [RFC 6066 (TLS Extensions / SNI)](https://datatracker.ietf.org/doc/html/rfc6066), [RFC 7919 (FFDHE)](https://datatracker.ietf.org/doc/html/rfc7919), [RFC 8446 (TLS 1.3)](https://datatracker.ietf.org/doc/html/rfc8446), [RFC 4253 (SSH Transport Layer)](https://datatracker.ietf.org/doc/html/rfc4253)
*   [RFC 7296 (IKEv2)](https://datatracker.ietf.org/doc/html/rfc7296), [RFC 3948 (IPsec NAT-T)](https://datatracker.ietf.org/doc/html/rfc3948), [RFC 8784 (IKEv2 PPK)](https://datatracker.ietf.org/doc/html/rfc8784), [RFC 9242 (IKE_INTERMEDIATE)](https://datatracker.ietf.org/doc/html/rfc9242), [RFC 9370 (IKEv2 Multiple Key Exchanges / ADDKE)](https://datatracker.ietf.org/doc/html/rfc9370)
*   [RFC 9000 (QUIC Transport)](https://datatracker.ietf.org/doc/html/rfc9000), [RFC 9001 (QUIC-TLS)](https://datatracker.ietf.org/doc/html/rfc9001), [RFC 6347 (DTLS 1.2)](https://datatracker.ietf.org/doc/html/rfc6347), [RFC 9147 (DTLS 1.3)](https://datatracker.ietf.org/doc/html/rfc9147), [RFC 8439 (ChaCha20-Poly1305)](https://datatracker.ietf.org/doc/html/rfc8439)

## Future Improvements

*   **Offline policy re-scoring:** Extend `--from-json` to optionally re-evaluate saved observations against a different `--policy` / `--policy-file` without re-probing.
*   **Full TLS 1.3 pure-PQC certificate capture:** Upgrade native TLS 1.3 certificate parsing when Go's standard `crypto/x509` and `crypto/tls` add ML-DSA and SLH-DSA OID support, or add a dedicated TLS 1.3 record decryptor if pure-PQC WebPKI certificates become prevalent earlier.
*   **Multi-IP expansion (`--resolve-all-ips`):** Optionally expand multi-A/AAAA hostnames into separate per-IP scan units to detect heterogeneous backends during staged PQC rollouts.
*   **Offline WireGuard & OpenVPN `--tls-crypt` config auditor:** Optional local configuration-file inspection mode for gateways whose protocols intentionally drop unauthenticated probes.
