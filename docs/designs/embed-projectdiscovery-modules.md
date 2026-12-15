# Embed subfinder, dnsx and naabu as Go modules in pqscout

*   **Author:** Janis Vizulis
*   **Status:** Draft
*   **Date:** 2026-12-15

--------------------------------------------------------------------------------

## Overview

`pqscout --domain` finds hosts for a domain in three stages: it lists
subdomains, resolves them to IP addresses, and scans a fixed set of PQC-relevant
TCP ports. Today each stage runs an external program (`subfinder`, `dnsx`,
`naabu`) if one is installed, and otherwise uses built-in Go code in
`internal/discover/discover.go` and `internal/portscan/portscan.go`.

This design removes the external programs and the built-in code. `pqscout`
imports the three projects as Go modules and calls them in-process, so one
binary does everything and `pqscout` itself looks up nothing on `PATH` or in
`~/go/bin`. One caveat: on Windows and macOS the `naabu` library's package
initialisation can run `netsh`, `netstat` or `arp` to read the routing table
(on Linux it uses netlink and runs nothing). That is library behavior
`pqscout` cannot switch off; it is recorded in Risks.

## The Problem

The binary alone does not give the same result on every machine. With
`subfinder`, `dnsx` or `naabu` installed, `--domain` uses them. Without them it
falls back to built-in code that uses different sources and a different scanner.
Two runs of the same command can find different hosts, and the operator cannot
tell which path ran without reading the progress output.

The author requires one self-contained binary that contains these tools. The
design record (`docs/designs/pqc-perimeter-assessment.md`, line 65) says the
tool "invokes no external binaries at runtime" and has one module dependency.
Discovery already breaks that statement when the tools are installed, and this
change replaces it with a different, accurate statement (see Detailed
Implementation Plan, Phase 4).

Known limit, stated up front: the Problem is only partly solved. `subfinder`
reads the operator's provider config file and `<SOURCE>_API_KEY` environment
variables, so a machine with API keys can still find more subdomains than one
without. The design removes the dependence on which programs are installed, not
the dependence on keys. See Risks.

## Goals

*   `--domain` runs subfinder, dnsx and naabu in-process through their Go
    libraries. `pqscout` searches for and executes no external binary (see the
    Windows and macOS caveat in the Overview).
*   One static binary (`CGO_ENABLED=0`) per target in the release workflow.
    The target list changes: `windows/arm64` is dropped (author decision,
    2026-12-15, because `naabu` does not compile there).
*   `--dns-servers`, `--dns-concurrency`, `--portscan-rate` and `--ports` keep
    working. Two flag changes are recorded under "Functionality changed":
    `--portscanner builtin` is removed, and `--portscan-rate` now also sets
    naabu's connect concurrency.
*   The built-in subdomain sources, the UDP resolver and the pure-Go port
    scanner are deleted (author decision, 2026-12-15).
*   The design record, README and BUILD.md state the real dependency list,
    Go version and binary size.

## Non-Goals

*   Changing the TLS, SSH, QUIC, DTLS, OpenVPN, IKE or STARTTLS probers.
*   Changing report formats, the JSON schema or policy evaluation.
*   Adding API-key management to pqscout. `subfinder`'s own config and
    environment variables apply unchanged.
*   Raw SYN scanning. Only the `naabu` connect scan is used.
*   Reducing binary size below the measured 30.9 MB.
*   Supporting `windows/arm64`.

## Open Questions

*   **Question 1**: How many subdomains does `subfinder` return with no API
    keys for a domain the author controls, and with the per-source rate limits
    unset? Phase 2 records the number; it does not gate the change. Owner:
    author.
*   **Question 2 (decided by the author, 2026-12-15: accept)**: Subfinder
    disables TLS certificate verification for all source requests, and the
    library offers no switch. The author accepted this limit; no `replace`
    patch is made, so `go install github.com/postfix/pqscout/cmd/pqscout@latest`
    keeps working. The README states that source requests are not
    certificate-verified and that API keys are optional.

## Critical User Journeys (CUJs)

### CUJ 1: Discovery on a clean machine

*   **Given**: A machine with no `subfinder`, `dnsx`, `naabu` or `libpcap`, and
    a non-root user.
*   **When**: The user runs `pqscout --domain example.com`.
*   **Then**: Subdomains are enumerated, resolved and port-scanned in-process,
    targets are probed, and the report is printed. On Linux, no process is spawned for
    discovery.

### CUJ 2: Discovery through a restricted network

*   **Given**: Egress UDP/53 to public resolvers is blocked.
*   **When**: The user runs `pqscout --domain example.com --dns-servers
    10.0.0.53 --dns-concurrency 10`.
*   **Then**: The DNS-resolution stage queries only `10.0.0.53:53`, at most 10
    queries are in flight, and hosts resolve. Subfinder performs no DNS of its
    own in this configuration; its HTTPS sources need egress and resolve their
    hostnames through the system resolver, which `--dns-servers` does not
    govern (pqscout's own hostname pre-resolution and cloud lookups do use it). The default `crtsh` source first tries `crt.sh` on TCP port 5432
    (PostgreSQL, unencrypted) and falls back to HTTPS when that returns no
    rows, so a blocked port 5432 does not silence it.

### CUJ 3: Resolver unreachable

*   **Given**: `--dns-servers` points at an address that does not answer.
*   **When**: Discovery resolves hosts.
*   **Then**: After the first 20 lookups all fail, `--domain` stops, reports
    a message that ends `DNS resolution failed: dnsx: all lookups failed:
    <error>` (the existing `Run` and `main` wrappers stay) and exits 3.

### CUJ 4: Removed scanner value

*   **Given**: A script that passes `--portscanner builtin`.
*   **When**: It runs against the new binary.
*   **Then**: The run fails at validation with exit 3 and a message that names
    the removal. `--portscanner naabu` and no flag both work.

## Technical Plan (Architecture)

**Decision (author, 2026-12-15):** embed all three tools as Go modules and
delete all three built-in code paths. There is no fallback.

### Spike Results (measured 2026-12-15)

A scratch program (outside the repo) imported
`subfinder/v2@v2.17.0` (`pkg/runner`), `dnsx@v1.3.1` (`libs/dnsx`) and
`naabu/v2@v2.8.0` (`pkg/runner`):

*   Linux/amd64, `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w"`: builds.
    The binary is 30.9 MB; the current `pqscout` built the same way is 10.0 MB.
*   `go.mod` grows by about 107 module lines; the `go` directive rises to
    `1.26.10` because `naabu` requires it.
*   A `naabu` connect scan (`ScanType: "c"`) as a non-root user, with no
    `libpcap` and `CGO_ENABLED=0`, against a loopback listener and a closed
    port, reported only the open port and returned no error.
*   Cross-compile: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`
    and `windows/amd64` build. `windows/arm64` fails inside
    `github.com/Mzack9999/gopacket/pcap` (undefined `pcapErrorNotActivated`,
    `pcapTPtr` and others), so that target is dropped.
*   `CGO_ENABLED=1 go build -race` of the same program succeeds on this host:
    the `pcap` package loads libpcap through `purego` on Unix, so the race
    detector build needs no libpcap. Not run on the CI images.
*   Not measured: runtime behavior of the connect scan on darwin and windows,
    and sizes of the non-Linux builds.

### Components

`internal/discover` keeps its three-stage pipeline and its three test hooks
(`EnumerateFunc`, `ResolveFunc`, `PortScanFunc`). Only the default
implementations behind the hooks change.

```text
--domain example.com
      |
      v
 Stage 1  enumerate   subfinder/v2 pkg/runner
          NewRunner(Options) -> EnumerateSingleDomainWithCtx(ctx, domain, nil)
          returns map[host]map[source]struct{}  -> sorted host list
      |
      v
 Stage 2  resolve     dnsx libs/dnsx
          dnsx.New(Options{BaseResolvers, MaxRetries, Timeout, QuestionTypes: A})
          N workers (N = --dns-concurrency, default 200), each calling
          QueryOne(host) and reading the A records; IsGlobalPublicIP filter
          -> map[ip][]host
      |
      v
 Stage 3  port scan   naabu/v2 pkg/runner
          NewRunner(Options{Host: ips, Ports, Rate, ScanType "c", OnResult})
          -> RunEnumeration(ctx); OnResult collects open ports by IP
      |
      v
 Targets (per-SNI TLS/QUIC, SSH)  -> existing probers
```

### Option values (zero decisions left to the implementer)

Each table is implemented by one pure builder function, so tests can assert on
the values without running a library:

*   `subfinderOptions() *runner.Options` in `internal/discover/enumerate.go`.
*   `dnsxOptions(dnsServers []string) dnsx.Options` in
    `internal/discover/resolve.go`.
*   `naabuOptions(ips []string, ports []int, cfg Config, onResult
    result.ResultFn) *runner.Options` in `internal/portscan/naabu.go`, and the
    constant `connectTimeout = 2 * time.Second` in the same file.

#### subfinder `runner.Options`

| Field | Value | Reason |
| :--- | :--- | :--- |
| `Silent` | `true` | No library output on stdout or stderr. |
| `Threads` | `10` | Matches the CLI default. `NewRunner` does not validate the field, so this is for consistency only. |
| `Timeout` | `30` (seconds, per source) | CLI default. |
| `MaxEnumerationTime` | `2` (minutes) | Whole minutes. `0` makes the library's context expire at once and return an empty result with no error. Replaces the old 90 s cap with a 2-minute cap. |
| `RemoveWildcard` | `false` | `NewRunner` always builds a DNS client, but only the wildcard filter uses it. With this `false` it sends no DNS queries, so `--dns-servers` is not passed to it and its HTTPS sources use the system resolver. |
| `DisableUpdateCheck` | `true` | Read only by the CLI parse path; set for safety. |
| `MaxResponseBodySize` | `16 << 20` (16 MiB) | The deleted built-in HTTP code capped each response body at 16 MiB. The library default is unlimited, and every returned host is fanned into DNS. `MaxResults` stays `0` (unlimited): a source returns a bounded list, and a cap would silently cut coverage. |
| `Proxy` | the first non-empty of `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`, else empty | The library sets a proxy only from this field and never reads the environment; the deleted built-in code used `http.DefaultClient`, which did. A value without `://` gets `http://` prepended (Go's own environment-proxy code does the same; `url.Parse` would otherwise misread `host:port`). `NO_PROXY` is not honored. The `crt.sh:5432` attempt and DNS do not use the proxy. |
| `RateLimit`, `RateLimits` | unset | The CLI's per-source limit table is a flag default and is not applied when `Options` is built directly, so sources run unthrottled. Recorded as a risk. |
| `ProviderConfig`, `Sources`, `ExcludeSources` | unset | Library defaults, including its provider config file (and the `SUBFINDER_PROVIDER_CONFIG` variable) and `<SOURCE>_API_KEY` variables. `SUBFINDER_CONFIG` is read only by the CLI flag parser and has no effect here. Leaving the source filters unset keeps the default source set non-empty; an empty set makes the library call `gologger.Fatal`, which exits the process. |

#### dnsx `dnsx.Options` (via `dnsx.New`)

| Field | Value | Reason |
| :--- | :--- | :--- |
| `BaseResolvers` | `--dns-servers` entries, or `1.1.1.1:53` and `8.8.8.8:53` when none | `dnsx.New` fails on an empty list, and its own default is eight public servers. `retryabledns` treats an entry with no prefix as UDP and a bare host as port 53, so no `udp:` prefix is added. A port is detected with `net.SplitHostPort`; only when that fails is the entry trimmed of `[` `]` and passed to `net.JoinHostPort(host, "53")`, so a bare `[::1]` becomes `[::1]:53` and `[::1]:53` is left as is. |
| `MaxRetries` | `2` | The library rejects `0`; its default of `5` multiplies query volume. `retryabledns` also retries empty answers, so an NXDOMAIN host costs 2 queries. `retryabledns` rotates through the servers per attempt rather than trying them in order. |
| `Timeout` | `2500 ms` | Same per-query timeout as the current resolver. |
| `QuestionTypes` | `[]uint16{dns.TypeA}` | `QueryOne` sends only the first type. `Lookup` is not used because it sends A and AAAA and discards AAAA. |
| `Hostsfile` | `false` | The library default is `true`; hosts-file answers would change results by machine. |

`dnsx.New` also enables TCP fallback, so a truncated reply costs one more
exchange per attempt. `miekg/dns` becomes a direct dependency for the question
type. No pqscout file imports `retryabledns`; the dnsx stage classifies
results inline from the fields of the value `QueryOne` returns, so the count of
six direct dependencies holds.

#### naabu `runner.Options`

Set directly; `ValidateOptions` is not called, which the spike showed is
sufficient when these fields are set.

naabu also reads the `ENABLE_TLS_DETECTION` environment variable into the package variable `scan.EnableTLSDetection` at import time; when set, the connect scan performs a TLS handshake on every open port. `scanWithNaabu` therefore sets `scan.EnableTLSDetection = false` before it runs. naabu also creates files under `TMPDIR`: `NewRunner` creates a LevelDB directory named after the executable (`os.MkdirTemp`), and a scan creates a target-list file. `Close()` removes both. Before creating the directory, the library deletes (`os.RemoveAll`) every directory in `TMPDIR` whose name contains the executable name and whose modification time is older than 48 hours, which would remove an operator's stale `*pqscout*` directories. `scanWithNaabu` therefore points `TMPDIR` at a fresh private directory for the call (see Stage behavior).

| Field | Value | Reason |
| :--- | :--- | :--- |
| `Host` | the unique public IPs, minus the ranges naabu always skips (`0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`), of which `IsGlobalPublicIP` already excludes multicast and `0.0.0.0` but not the rest of `0.0.0.0/8` or `240.0.0.0/4` | `scanWithNaabu` filters them first, so naabu never returns its "no valid ipv4 or ipv6 targets were found" error; when none remain it returns an empty map. |
| `Ports` | the non-empty port list passed in, joined with commas | The field is a string. `Scan` supplies `DefaultPQCPorts` when its input is empty (`resolvePorts`), so the library never sees an empty list. `Run` also defaults its own port list for the progress count; both defaults exist. |
| `ScanType` | `"c"` | Connect scan; no root, no libpcap. |
| `Rate` | `cfg.RateLimit` | `Scan` returns `naabu: rate must be > 0` for `<= 0`; the default of 500 stays in `Run` (`PortScanRate == 0` becomes 500, as today; `validateOptions` rejects negatives before `Run`), so the default lives in one place. |
| `Retries` | `1` | An unset value becomes the SYN-scan default and multiplies probes. |
| `Timeout` | `connectTimeout` (2 s) | A constant: nothing sets a different value, since `PortScanTimeout` is deleted. naabu's own fallback is 3 s. The old default was 1.5 s, recorded under "Functionality changed". |
| `WarmUpTime` | `1` (seconds) | naabu sleeps this long after sending, uninterruptibly, and the default is 2 s. 1 is the smallest value the field allows. |
| `SkipHostDiscovery` | `true` | Deprecated in v2.8.0 and read nowhere; set so the intent is explicit. Host discovery is governed by `WithHostDiscovery` and `OnlyHostDiscovery`, set to `false` in the next row, so a host that exposes only port 22 or 25 is not dropped. |
| `WithHostDiscovery`, `OnlyHostDiscovery`, `ExcludeCDN`, `ServiceDiscovery`, `ServiceVersion` | `false` | Explicit so library defaults cannot change results. |
| `Silent`, `DisableStdout` | `true` | Stdout carries the report. |
| `DisableUpdateCheck` | `true` | Read only by the CLI parse path; set for safety. |
| `OnResult` | the function returned by `newCollector() (result.ResultFn, func() map[string][]int)` | Keyed by `HostResult.IP` so keys match `ExpandTargets` and `ipToHosts`. naabu calls it at the end of the scan, once per IP (once per hostname per IP for hostname targets), so repeated calls for one IP are merged by union. It converts `[]*port.Port` to `int`, keeps TCP only, de-duplicates, sorts, and is guarded by a mutex. |

### Stage behavior

*   **Enumerate.** One subfinder run per `--domain` root, through the package
    variable `runSubfinder` (type `func(ctx context.Context, domain string)
    (map[string]map[string]struct{}, error)`), which builds the options, calls
    `runner.NewRunner` and `EnumerateSingleDomainWithCtx` with a nil writer
    slice. `subfinderEnumerate` wraps any error from it as `subfinder: %w`; that
    is the only place the prefix is added (a recovered panic is returned by
    `runSubfinder` as `panic: <value>` and so surfaces as `subfinder: panic:
    <value>`). The call context comes from the pure helper `withSubfinderCtx(ctx context.Context) context.Context`, which
    returns the context from `contextutil.WithValues(ctx, contextutil.ContextArg("All"),
    contextutil.ContextArg("false"))` from `github.com/projectdiscovery/utils/context`
    and discards that function's error (it occurs only for an odd argument
    count),
    which is what the library CLI sets; without it the `crtsh` source runs an
    unbounded query instead of `LIMIT 10000`. Tests replace `runSubfinder`, so
    no test loads the developer's provider config or API keys. With nil writers and no filters,
    the library returns an error only if `NewRunner` fails, and source failures
    are only logged, so a real total outage returns zero hosts and no error.
    The `Run` rule is therefore a guard plus a warning:
    *   An error for a domain is a progress warning and the other domains
        continue (as today).
    *   Zero hosts for a domain, with `ctx.Err() == nil`, is a progress warning:
        `<method> returned no subdomains for <domain>; sources may have failed
        or need API keys, so results may cover only the apex`. It is suppressed
        when the context was cancelled. This is a coverage caveat, not a
        failure: a total source outage and a domain with no subdomains look the
        same to pqscout, and the README says so.
    *   New behavior: if the hook returned a non-nil error for **every** domain,
        `Run` returns the first of those errors unchanged and `main` exits 3.
*   **Resolve.** Workers check `ctx.Err()` between hosts. `QueryOne` takes no
    context, so cancellation waits for the current query: at most
    `MaxRetries x Timeout` = 5 s per worker, more when a reply is truncated.
    A lookup is **failed** when `QueryOne` returns an error, or the returned
    `StatusCode` is `SERVFAIL` or `REFUSED`. An empty `NOERROR` or `NXDOMAIN`
    answer is not a failure. The failure text is the error's text with newlines
    replaced by `; `, or `<host>: <StatusCode>` when there is no error.
    `retryabledns` rotates servers with one counter shared by all workers, so
    with a dead server in the list some hosts can spend both attempts on it and
    count as failed. A completed lookup that is not failed is a **success**,
    including NXDOMAIN and an empty NOERROR. The stage derives its own cancellable context from the
    caller's. Outcomes, in precedence order (the first that applies wins):
    1.  Panic: a worker `recover` records the first panic, cancels the other
        workers, and the stage returns a nil map and `dnsx: panic: <value>`.
    2.  Parent cancellation (the caller's context is done): the stage returns
        the partial map and the caller's `ctx.Err()`.
    3.  Fail-fast: once at least `min(20, len(hosts))` lookups have completed
        with zero successes, the stage cancels its workers, waits for them to
        exit (up to the 5 s above), and returns a nil map and `dnsx: all lookups
        failed: <text>`, where `<text>` is the failure text of the lowest-index
        failed lookup among those completed when the threshold was reached.
        `main` exits 3. Tests assert the prefix only.
    4.  Otherwise the stage returns the map and logs `[discover] dnsx: <F> of
        <N> lookups failed` through `logProgress` when `F > 0`, with `N =
        len(hosts)`.

    A panicked or cancelled lookup counts as neither a success nor a failure.
    A `dnsx.New` failure is returned as `dnsx: %w`. `dnsConcurrency <= 0`
    selects 200. IPv6 is dropped on purpose; the built-in resolver already used
    `ip4` only.
*   **Port scan.** `scanWithNaabu` runs these steps in this order: (1) set
    `scan.EnableTLSDetection = false`; (2) reject `RateLimit <= 0` with
    `naabu: rate must be > 0`; (3) drop the ranges naabu skips and return an
    empty map if no IP remains; (4) create a private directory with
    `os.MkdirTemp(os.TempDir(), "pqscout-naabu-*")`, set `TMPDIR`, `TMP` and
    `TEMP` to it (Go reads `TMPDIR` on Unix and `TMP`/`TEMP` on Windows, so
    all three are set on every OS), and when the call ends restore each
    variable (`os.Unsetenv` when `os.LookupEnv` reported it unset) and remove
    the directory, so the library's stale-directory sweep sees only that empty
    directory; (5) build the
    options, call `runner.NewRunner` and `RunEnumeration`, wrapping their
    errors as `naabu: %w`, and defer `Close()`; the directory cleanup is deferred before `Close()`, so
    `Close()` runs first and the directory is removed after the LevelDB handle
    is closed (if `NewRunner` fails inside the library, its handle is leaked
    and accepted, and the directory is still removed); before step (4)
    directories (not files) in the real temp directory whose name starts with
    `pqscout-naabu-` and whose modification time is more than 48 h old are
    removed with `os.RemoveAll`, errors ignored, since the library sweep no
    longer sees them; a failure of the `os.MkdirTemp` in step (4) is returned
    as `naabu: %w`. A panic is recovered into
    `naabu: panic: <value>`. `RunEnumeration` returns nil on cancellation and still
    delivers partial results, so the function checks `ctx.Err()` after it
    returns and then returns the collected map together with `ctx.Err()`. `Run`
    wraps the error and `main` reports a cancelled scan with exit 2, as today.
    A completed scan carries a fixed 1 s warm-up tail, and after cancellation
    the call waits for goroutines already started: up to about 1 s for a
    rate-limiter token (not context-aware) plus a dial of up to 2 s, plus that
    warm-up, about 4 s in the worst case.
    naabu sets connect concurrency equal to `Rate`, capped at the process
    open-file limit minus 128 (it raises the soft limit to the hard limit
    first), so `--portscan-rate 500` allows at most 500 simultaneous dials; the dials-per-second limit is still
    enforced by its rate limiter. The old scanner used 100 workers.
*   **Process-level failures.** The libraries can end the process: subfinder
    calls `gologger.Fatal` (which exits) when its source set is empty, and a
    panic in a goroutine the library starts cannot be recovered by pqscout. The
    three wrappers (`runSubfinder`, the `dnsxResolve` workers, `scanWithNaabu`)
    use `recover` for panics in their own goroutine, with the outcomes above;
    each package has a small helper `protect(fn func() error) error` that
    turns a panic into an error `panic: <value>`; `subfinderOptions` leaves the source filters
    unset so the default source set is non-empty.
    The default `crtsh` source opens a PostgreSQL connection through
    `lib/pq`, whose `NewConnector` panics (in the source's goroutine, which
    `recover` cannot reach) when any of `PGHOSTADDR`, `PGSERVICE`,
    `PGSERVICEFILE`, `PGREALM`, `PGREQUIRESSL`, `PGSSLCRL`, `PGREQUIREPEER`,
    `PGKRBSRVNAME`, `PGGSSLIB`, `PGSYSCONFDIR` or `PGLOCALEDIR` is set.
    `runSubfinder` therefore calls `os.Unsetenv` on these eleven variables
    first (pqscout itself uses none of them); a unit test sets each and
    asserts it is unset after the call to `unsetPGEnv()`.
*   **Errors.** A module failure names the module (`subfinder:`, `dnsx:`,
    `naabu:`) and `main` exits 3, the existing discovery-error code.
    `--portscanner builtin` fails in `validateOptions`, which also exits 3,
    matching the `invalid_portscanner` case.

### Logging

The three libraries log through the process-global `gologger`. `Silent: true`
on subfinder and naabu makes each library's setup call set the global level to
silent, so no library output is expected on stdout or stderr and nothing is
redirected; `gologger.Fatal` still prints and exits (see Process-level
failures). Some library packages also run code at import time (naabu's router
setup and privilege check, subfinder's config directory lookup, and
`retryabledns`, which can print to stdout if its range check fails); these run
on every `pqscout` start, including `--version`, and can write on an unusual
host. Verification therefore checks, in a minimal environment, that `--version`
prints exactly the version line to stdout and nothing to stderr, and that a
non-discovery run prints only its report. An import cannot be made lazy in
Go, so if the check fails the work stops and the author decides between an
upstream patch with a `replace` directive (which breaks `go install ...@latest`
and changes the README install section to clone-and-build) and dropping the
module; the change
does not merge until it passes. `pqscout` keeps its existing
`[discover]` progress lines and only changes the method names: `subfinder`,
`dnsx`, `naabu`.

### What gets deleted

*   `internal/discover/discover.go`: `FindBinary`, `EnumerateSubdomains` (old
    body), `enumerateBuiltinHTTP`, `ParseSubdomainText`, `ResolveHosts`,
    `ResolveHostsWithConcurrency`, `resolveWithDNSX`, `dnsxRecord`,
    `ParseDNSXJSON`, `resolveBuiltinDNS`, the options `PortScanner`,
    `PortScanConcurrency` and `PortScanTimeout` (no CLI flag sets the last
    two), and the `backend`, `conc` and `timeout` locals in `Run`. Kept:
    `IsGlobalPublicIP`, `normalizeDomain`, `fqdnRe`, `ExpandTargets`,
    `MapTCPPortToProtocol`, `logProgress`, `Options`, `Stats`, `Run`, and the
    `rate` and ports defaults in `Run`. Unused imports are removed.
*   `internal/portscan/portscan.go`: `scanBuiltin`, `DialFunc`, `FindNaabu`,
    `scanNaabu`, `ParseNaabuOutput`, and `Config.Backend`, `Config.Dialer`,
    `Config.Concurrency` and `Config.Timeout`. Kept: `ParsePorts`,
    `DefaultPQCPorts`, and `Config.Ports` and `Config.RateLimit`.

About 550 lines of production code are removed, plus their tests.

### Functionality changed (author accepted the deletions on 2026-12-15)

*   `--portscanner builtin` is removed. `--portscanner` accepts only `naabu`.
*   There is no fallback when a module fails (see Risks).
*   Built-in CT/HTTP sources (certspotter, crt.sh, urlscan, hackertarget) are
    gone. `subfinder` has its own source list.
*   `--portscan-rate` now also sets the connect concurrency.
*   The per-port connect timeout changes from 1.5 s to a fixed 2 s.
*   A completed scan adds a fixed 1 s warm-up.
*   New: a resolver that fails every early lookup stops discovery with exit 3
    instead of producing an empty result. With few hosts the threshold is
    `len(hosts)`, so an apex-only run whose single lookup returns SERVFAIL also
    exits 3.
*   New: if enumeration errors for every domain, `Run` returns the error and
    `main` exits 3; previously `Run` only logged a warning for each.
*   New: a zero-host enumeration result prints a coverage-caveat warning.
*   The enumeration cap changes from 90 s to 2 minutes per domain, and
    subfinder's per-source rate limits are off.
*   `windows/arm64` is no longer released.
*   Discovery contacts third-party passive sources and sends them the target
    domain, mostly over HTTPS; the default `crtsh` source tries an unencrypted
    PostgreSQL connection to `crt.sh:5432` first and then HTTPS. The design record claimed direct
    connections to the supplied targets only.
*   Subfinder's HTTP client does not verify TLS certificates
    (`InsecureSkipVerify` is set in the library), unlike the deleted built-in
    code. A `<SOURCE>_API_KEY` or provider-config key is therefore sent over
    unauthenticated TLS, and an on-path attacker can drop or alter source
    results (see Open Question 2).
*   Proxy environment variables are mapped to subfinder's `Proxy` field only
    (see the option table); `NO_PROXY` is ignored.
*   Discovery applies a 16 MiB cap to each source response (the built-in code
    had the same cap), but a source whose JSON body exceeds it yields nothing
    instead of a partial list.

All of these go into the release body (item 5 of the BUILD.md release list in 4.5).

### Risks and mitigations

| Risk | Failure mode | Mitigation |
| :--- | :--- | :--- |
| No fallback | A module fails and `--domain` has no second path. | The spike showed `naabu` works unprivileged on Linux. DNS and scan failures exit 3 with the module name. Module-level fakes in tests keep the hooks. |
| Silent source outage | Every subfinder source fails (no egress, rate limit, TLS interception) and the result looks like a domain with no subdomains; the report covers only the apex and the run exits 0. | The zero-host warning carries the coverage caveat, and the README states it. Per-source error surfacing is a Future Improvement. |
| Process-level failure | `gologger.Fatal` or a library goroutine panic ends the process, bypassing exit codes and the partial report. | `recover` in the three wrappers for same-goroutine panics; source filters left unset so `Fatal` is not reachable from pqscout's own configuration. A library goroutine panic is accepted as terminating. |
| Partial DNS failure | A flaky resolver or dead server drops some hosts (rotation uses one shared counter). | The progress line reports the failed-lookup count. |
| Supply chain | About 107 new `go.mod` lines (modules) in a security-assessment tool, including `github.com/Mzack9999/gopacket`, a personal fork. | Exact pins in `go.mod`. `govulncheck` must report no vulnerability reachable from pqscout code before merge; any finding goes to the author. The author reviews the new `go.sum` entries and licenses and the `gopacket` fork. Updates are manual, each followed by the full test suite. |
| Library start-up commands | `naabu`'s package `init()` calls `routing.New()` on every start, including `--version`. On Windows it can run `netsh` and on macOS/BSD `netstat` or `arp` (PATH lookup); Linux uses netlink and runs nothing. | Recorded as an accepted limit; the Linux strace check shows no `execve`. The macOS and Windows behavior is not verified (unverified like the non-Linux connect scan); it is reported upstream if it proves a problem. |
| Egress and privacy | Libraries could make unexpected outbound calls. Subfinder disables TLS verification, so API keys travel over unauthenticated TLS and results can be tampered with on-path; `crtsh` waits up to 30 s on a dropped port 5432 before falling back to HTTPS. | Update checks are not on the library path. Verification traces network and file activity of one discovery run and lists every destination. Subfinder's use of third-party sources, including the unencrypted `crt.sh:5432` attempt, is documented. |
| DNS scope | Among the three embedded modules only `dnsx` uses `--dns-servers`; pqscout's own code also uses it: the scanner's pre-resolution of hostname targets and the cloud CNAME/PTR lookups. Subfinder sends no DNS but its sources use the system resolver; naabu's targets are IPs. | Documented in the README. Verification asserts no UDP/53 traffic to a server outside `--dns-servers` other than the system resolver. |
| Global state and import-time code | `gologger` level, `naabu`'s open-file-limit change and import-time initialisation are process-wide. | Set once before probing starts. Verification checks that `--version` prints only the version line and nothing to stderr, in a minimal environment. Tests that run the libraries do not use `t.Parallel`. |
| Machine-dependent results | API keys, `SUBFINDER_PROVIDER_CONFIG`, `PGPORT`, `PGPASSWORD`, `PGPASSFILE`/`~/.pgpass` (read for a `crt.sh` entry) and the server-parameter variables `PGOPTIONS`, `PGAPPNAME`, `PGTZ`, `PGDATESTYLE`, `PGCLIENTENCODING`, `PGGEQO` (read by the PostgreSQL driver for the `crtsh` attempt; `PGHOST`, `PGUSER`, `PGDATABASE`, `PGSSLMODE` and `PGCONNECT_TIMEOUT` are overridden by the library's connection string), proxy variables and `ENABLE_TLS_DETECTION` change library behavior; per-source rate limits are off. | `scan.EnableTLSDetection` is forced off. The rest is documented as a known limit in the README. Phase 2 records the no-key yield. |
| Temporary files | `naabu` creates a LevelDB directory and a target file under `TMPDIR`, and its startup deletes directories in `TMPDIR` named like the executable and older than 48 h. A crash leaves the directory behind; an unwritable `TMPDIR` makes the scan fail. | `scanWithNaabu` uses a private fresh directory as `TMPDIR` for the call, so the sweep cannot reach operator files on any OS; a unit test pins this on the CI platforms, and the Windows run is not verified, like the Windows connect-scan. The failure is a `naabu:` error and exit 3. Documented in the README. |
| Resource use | 30.9 MB binary, up to 500 concurrent dials. | The author records peak memory for a 500-host run with `/usr/bin/time -v` (Phase 2 checkpoint). `Close()` is deferred. |
| Cross-platform | A target fails to build or run. | CI gains a cross-compile step for every release target (Phase 4). `windows/amd64` and `darwin` connect-scan runtime is not verified; `darwin` gets the single-listener unit tests on the macOS CI job. `windows/arm64` is dropped. |

## Alternatives Considered

The author's instruction on 2026-12-15 is that all three tools
are embedded as modules in one binary (no issue or discussion exists to link),
so each rejection below states that requirement and the technical cost it
carries.

### Alternative A: `subfinder` and `dnsx` as modules, drop `naabu`

*   **Pros**: One static binary. Smaller than the chosen design. Avoids the
    `windows/arm64` build failure.
*   **Cons**: Removes `--portscanner naabu` and keeps the plain dial-loop
    scanner, which has a worker pool and a rate ticker but no file-descriptor
    limit handling.
*   **Reason for Rejection**: Rejected by author: `naabu` is required as a
    module, and its scanner is the reason. Concretely, naabu caps its concurrency at the
    process file-descriptor limit and applies its own target filtering, which
    the 100-worker dial loop lacks.

### Alternative B: Keep the tools as optional external binaries (status quo)

*   **Pros**: The binary stays at about 10 MB with one dependency.
*   **Cons**: Results depend on `PATH` and `~/go/bin`; two machines differ; the
    operator cannot tell which path ran.
*   **Reason for Rejection**: Rejected by author: it fails the single-binary
    requirement and leaves the non-determinism in the Problem.

### Alternative C: Embed all three, keep the built-ins as fallback

*   **Pros**: `--domain` still works when a module errors or finds nothing.
*   **Cons**: About 550 lines and two code paths that can give different
    results, which is the problem this design set out to remove. A silent
    fallback also hides a module failure.
*   **Reason for Rejection**: Rejected by author: every built-in path is
    deleted so one behavior runs everywhere.

### Alternative D: Embed all three, keep only the pure-Go port scanner

*   **Pros**: Keeps a scanner with no extra dependencies, and would let
    `windows/arm64` build with a build tag.
*   **Cons**: Two port-scan paths and a build-tag matrix to maintain.
*   **Reason for Rejection**: Rejected by author: every built-in path is
    deleted, and `windows/arm64` is dropped instead.

### Alternative E: Delete only the `exec` paths and keep the built-ins as the only implementation

*   **Pros**: Fully deterministic and self-contained. Binary stays about 10 MB,
    no new modules, every release target keeps building. It is the smallest
    change that fixes the non-determinism in the Problem.
*   **Cons**: Enumeration is limited to four public HTTP endpoints against
    subfinder's source list, and resolution and scanning use simple loops.
    Coverage of a perimeter is lower.
*   **Reason for Rejection**: Rejected by author: the three tools' behavior and
    source coverage are required, not a stand-in for them. The cost accepted:
    the binary grows from 10.0 MB to 30.9 MB for that coverage.

### Alternative F: Two artifacts, a slim binary and a "full discovery" build tag

*   **Pros**: Keeps the small default binary and offers the modules to those who
    want them.
*   **Cons**: Two build targets per platform and two behaviors for `--domain`,
    so the same command differs by artifact.
*   **Reason for Rejection**: Rejected by author: one binary is required. A second artifact would also
    double the CI and release matrix and make `--domain` output depend on the
    artifact used.

### Why the chosen design

It is the only option that meets both requirements together: one binary, and
the three named tools' behavior and source coverage inside it. It pays with
binary size, a larger dependency surface, a 1 s scan tail, unthrottled
subfinder sources and one dropped release target, listed in Risks.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy**: About 107 new `go.mod` lines (modules) enter a security-assessment
    tool; mitigations are in Risks (pins, `govulncheck`, review of `go.sum` and
    the `gopacket` fork). Discovery sends the target domain to third-party
    passive sources.
*   **Performance & Latency**: Binary grows from 10.0 MB to 30.9 MB (Linux).
    Enumeration is capped at 2 minutes per domain. Each completed port scan
    adds a fixed 1 s. DNS worst-case cancel latency is about 5 s per worker, and port-scan cancel latency about 4 s.
    Peak dials in flight can reach `--portscan-rate`.
*   **Rollout & Rollback**: `--portscanner builtin` is a breaking CLI change
    and the release drops `windows/arm64`; both go in the release body (Phase
    4). Rollback is a revert of the change set; there is no data migration.

--------------------------------------------------------------------------------

### Additional Resources

*   [pqc-perimeter-assessment.md](./pqc-perimeter-assessment.md) (the design record updated here).
*   Branch `fix/discovery-dns-vpn-safety`
    ([PR #2](https://github.com/postfix/pqscout/pull/2)),
    which adds `--dns-concurrency` and its tests; this change builds on it.
*   Library sources read for this design: `subfinder/v2@v2.17.0`,
    `dnsx@v1.3.1` with `retryabledns@v1.0.121`, `naabu/v2@v2.8.0`.

### Future Improvements

*   **Report `naabu` upstream**: `windows/arm64` fails to build; restoring the
    target needs an upstream fix.
*   **Per-source error surfacing**: capture subfinder's source warnings and show
    them in the progress output, so a total source outage is visible.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Prerequisite: these uncommitted working-tree changes are committed and merged
to `main` first, as the branch `fix/discovery-dns-vpn-safety` (PR #2). The
`Options.DNSServers` and `Options.DNSConcurrency` fields and the
`--dns-concurrency` flag are already in `HEAD`. Uncommitted:
`internal/discover/dns_options_test.go` (untracked), `cmd/pqscout/main_test.go`,
`.github/workflows/ci.yml` (removal of the `python3 -m unittest` step) and
`internal/scanner/scanner_test.go` (timer-jitter tolerance). This plan modifies
the first three (4.2 changes `ci.yml` again); `internal/scanner/scanner_test.go`
is not touched. Every phase ends with `go build ./...`,
`go vet ./...` and `go test -count=1 ./...` passing. Every build and test
command runs inside `systemd-run --user --scope -q -p TasksMax=512 -p
MemoryMax=16G -- timeout 900` with `TMPDIR` on disk.

### Target Files to Create/Modify

#### Phase 1: Add the new code and tests beside the old

Old code stays. The release matrix still lists `windows/arm64` until step
4.1, so the change set merges as a single pull request. Run step 1.4a first so the new files compile; step 1.4b runs last. New functions use names that do not collide with the old ones.

##### 1.1 `internal/discover/enumerate.go` (Create)

*   **Type / Scope**: Stage 1.
*   **Proposed Changes**: `subfinderOptions() *runner.Options` per the subfinder
    table. The package variable `runSubfinder` (type in Stage behavior) builds
    the options, calls `runner.NewRunner` and `EnumerateSingleDomainWithCtx`,
    through `protect(fn func() error) error` (defined in this file, together
    with `unsetPGEnv()`, which unsets the eleven `PG*` names and is called first
    thing in `runSubfinder`; the proxy selection and `http://` normalization
    live inside `subfinderOptions`; it turns a
    panic into the error `panic: <value>`), passes `withSubfinderCtx(ctx)` (also
    defined in this file) to the library, and returns a recovered panic as
    `panic: <value>`. `subfinderEnumerate(ctx, domain) ([]string, error)` calls
    `runSubfinder`, wraps its error as `subfinder: %w`, then applies the same
    validation `ParseSubdomainText` applies today: lowercase, trim surrounding whitespace and all trailing
    `.` and a `*.` prefix, drop any name containing `*`, `@`, space or tab,
    keep only names that match `fqdnRe` and end in `.`+domain, de-duplicate and
    sort. The apex is not returned (`Run` adds it). Imports used:
    `subfinder/v2/pkg/runner` and `projectdiscovery/utils/context`.

##### 1.2 `internal/discover/resolve.go` (Create)

*   **Type / Scope**: Stage 2.
*   **Proposed Changes**: `dnsxOptions(dnsServers []string) dnsx.Options` per
    the dnsx table. The package variable `newDNSX = dnsx.New`.
    `dnsxResolve(ctx, hosts, dnsConcurrency, dnsServers, progress io.Writer)
    (map[string][]string, error)` builds the client with `newDNSX` (error
    wrapped `dnsx: %w`), runs `min(dnsConcurrency or 200, len(hosts))` workers
    each calling `QueryOne` through an inline `recover` (a worker goroutine
    cannot return an error, so it records the panic for the stage, per the
    precedence in Stage behavior), reading the A records and
    `StatusCode` from the returned `DNSData`, applying `IsGlobalPublicIP` and
    building `ip -> sorted hosts`, with the failure, fail-fast and logging rules
    in Stage behavior. Empty `hosts` returns an empty map before `newDNSX` is called. Imports used:
    `dnsx/libs/dnsx` and `github.com/miekg/dns` (becomes a direct dependency).

##### 1.3 `internal/portscan/naabu.go` (Create)

*   **Type / Scope**: Stage 3.
*   **Proposed Changes**: The constant `connectTimeout = 2 * time.Second`.
    `resolvePorts(ports []int) []int` returns `DefaultPQCPorts` when empty.
    `newCollector() (result.ResultFn, func() map[string][]int)`: a
    mutex-guarded collector that, for each call, converts `[]*port.Port` to
    `int`, keeps TCP only, merges by union into the entry for `HostResult.IP`,
    and whose getter returns sorted, de-duplicated ports. A `HostResult` with no
    TCP ports creates no entry.
    `naabuOptions(ips, ports, cfg, onResult) *runner.Options` per the naabu
    table. `scanWithNaabu(ctx, ips, ports, cfg) (map[string][]int, error)`
    behaves as in Stage behavior, in the order listed there (flag reset, rate
    check, empty-`ips` return, private temp directory, runner). It also defines
    `protect(fn func() error) error` (a panic becomes the error `panic:
    <value>`) and two helpers: `withPrivateTemp(fn func() error) error` (steps (4) and the
    environment restore) and `sweepOrphans(dir string, now time.Time)` (the
    orphan sweep, called from `scanWithNaabu` with `os.TempDir()` and
    `time.Now()` before `withPrivateTemp`, using the constants
    `orphanPrefix = "pqscout-naabu-"` and `orphanAge = 48 * time.Hour`). Imports used: `naabu/v2/pkg/runner`, `pkg/result`, `pkg/port`,
    `pkg/protocol`, `pkg/scan`.

##### 1.4 `go.mod` and `go.sum` (Modify)

*   **Type / Scope**: Build configuration. A `-race` failure on a CI image (the
    spike ran only on this host) is reported to the author. Two steps: **1.4a** (`go get`) runs
    before 1.1 to 1.3; **1.4b** (`go mod tidy`) runs after 1.1
    to 1.8 (the tests add imports),
    because `go mod tidy` drops modules nothing imports.
*   **Proposed Changes**: 1.4a: run `go get
    github.com/projectdiscovery/subfinder/v2@v2.17.0
    github.com/projectdiscovery/dnsx@v1.3.1
    github.com/projectdiscovery/naabu/v2@v2.8.0 github.com/projectdiscovery/utils@v0.11.17`, then
    fetch the exact packages the new files import so `go.sum` is complete
    before 1.4b: `go get
    github.com/projectdiscovery/subfinder/v2/pkg/runner@v2.17.0
    github.com/projectdiscovery/dnsx/libs/dnsx@v1.3.1
    github.com/projectdiscovery/naabu/v2/pkg/runner@v2.8.0
    github.com/projectdiscovery/naabu/v2/pkg/scan@v2.8.0
    github.com/projectdiscovery/utils/context@v0.11.17
    github.com/projectdiscovery/utils/file@v0.11.17
    github.com/miekg/dns@v1.1.73` (the minimum-version-selection result: naabu requires
    v1.1.73 and dnsx v1.1.72; a package path with a version suffix does not move any other
    module). If a later
    build reports a missing `go.sum` entry, re-run this `go get` command; run
    `go mod tidy` only once 1.1 to 1.3 all exist, because it drops modules
    nothing imports yet. 1.4b: run `go mod
    tidy`. Both need network access. The `go` directive becomes `1.26.10`; a `toolchain` line, if
    added, is not committed. The direct dependencies after the change are six:
    `go.yaml.in/yaml/v3`, the three modules above, `github.com/miekg/dns` and
    `github.com/projectdiscovery/utils`.
    The `govulncheck` run is in the Phase 2 checkpoint, because the new code is
    reachable from `main` only after 2.1. CI and
    release read the Go version from `go.mod`.

##### 1.5 `internal/discover/dns_options_test.go` (Modify)

*   **Type / Scope**: Test helper only in this phase.
*   **Proposed Changes**: Change `startMockDNS` to `startMockDNS(t, delay,
    answer func(host string) ([]net.IP, int), drop func(host string) bool)`:
    `answer` returns the IPs and the DNS rcode for a host (`0` NOERROR, `2`
    SERVFAIL, `3` NXDOMAIN, `5` REFUSED), and `drop` makes the server silent for
    a host. Existing call sites pass a function that returns `mockAnswerIP` and
    `0`, and `nil`. The helper takes the host from the question name,
    lowercased and without the trailing dot; encodes one A record per returned
    IP and sets `ANCOUNT` and the rcode bits in the reply header; and
    `hostsN` changes from `"h" + string(rune('a'+i))` to
    `fmt.Sprintf("h%d.example.com", i)` (add the `fmt` import) so counts above
    26 stay valid. `startMockDNS` keeps returning `(addr, queries, peak)`. No AAAA handling is added: `QueryOne` sends
    only A.

##### 1.6 `internal/discover/enumerate_test.go` (Create)

*   **Type / Scope**: Unit tests with `runSubfinder` replaced by a fake.
*   **Proposed Changes**: Mixed-case names are lowercased; duplicates collapse;
    a name outside the root is dropped; names containing `*`, `@` or a space,
    and names that fail `fqdnRe`, are dropped; a `*.` prefix is trimmed; the
    apex is excluded; an empty result returns an empty slice and no error; an
    error from the fake is returned wrapped with `subfinder:`. A separate test
    asserts that `subfinderOptions()` has `MaxEnumerationTime == 2`, `Timeout == 30`, `Silent`,
    `RemoveWildcard == false`,
    `MaxResponseBodySize == 16<<20` and unset `Sources` and `ExcludeSources`;
    that `withSubfinderCtx(context.Background()).Value(contextutil.ContextArg("All"))`
    equals `contextutil.ContextArg("false")`; that `subfinderOptions()` reads
    the proxy variables in the stated order (the test first clears all four
    with `t.Setenv(name, "")`), prepends `http://` to `proxy.corp:3128`, and
    leaves `http://p:1` unchanged; that `unsetPGEnv()` unsets each of the
    eleven variables (defined in `enumerate.go`); and that
    `protect` turns a panic into `panic: <value>`.

##### 1.7 `internal/discover/resolve_test.go` (Create)

*   **Type / Scope**: Unit tests against the mock DNS server; cases not already
    in `dns_options_test.go`.
*   **Proposed Changes**: A private and a CGNAT answer are dropped while a
    public one is kept; `dnsxOptions(nil)` has `BaseResolvers` `1.1.1.1:53` and `8.8.8.8:53`,
    `MaxRetries == 2`, `Timeout == 2500*time.Millisecond`, `QuestionTypes ==
    [A]` and `Hostsfile == false`; `dnsxOptions([]string{"192.0.2.1"})` gives `192.0.2.1:53`,
    `[]string{"[::1]"}` gives `[::1]:53` and `[]string{"[::1]:5353"}` is left
    as is; empty `hosts` returns an empty map; with `newDNSX` replaced by a
    function that returns an error, `dnsxResolve` returns an error wrapped
    `dnsx:`; SERVFAIL and REFUSED answers count as failures, while NXDOMAIN and
    an empty NOERROR do not; with 20 or more hosts and a server that never
    replies the stage returns an error with the prefix `dnsx: all lookups
    failed`; with fewer than 20 hosts the threshold is `len(hosts)`; one SERVFAIL
    host among 5 hosts with 4 successes returns the map, no error, and writes
    `[discover] dnsx: 1 of 5 lookups failed` to the progress buffer; a cancelled context returns the
    partial map and `ctx.Err()`; a `newDNSX` that returns a zero `&dnsx.DNSX{}`
    makes `QueryOne` panic, and the stage returns an error with the prefix
    `dnsx: panic:`. The two fail-fast tests wait about 5 s each (two attempts
    of 2.5 s per host) and use exactly 20 hosts and concurrency 20 (and, for the fewer-than-20 case, 5
    hosts and concurrency 5) against a mock that drops all queries; the timing is accepted.

##### 1.8 `internal/portscan/naabu_test.go` (Create)

*   **Type / Scope**: Unit tests, no root, loopback only.
*   **Proposed Changes**: A loopback listener's port is reported open and a
    closed loopback port is absent (single-address test, runs everywhere); a
    second subtest with listeners on `127.0.0.1` and `127.0.0.2` checks sorted,
    de-duplicated, per-IP results and is skipped when `127.0.0.2` cannot be
    bound (stock macOS); the collector gets synthetic `HostResult`s: a UDP port
    is dropped, repeated calls for one IP merge, and concurrent calls pass under
    `-race`; with `RateLimit: 500`, empty `ips` returns an empty map; `resolvePorts(nil)` is
    `DefaultPQCPorts`; `scanWithNaabu` with non-empty `ips` and `RateLimit == 0`
    returns the rate error (the `Scan`-level assertion is in 2.7); IPs in
    `240.0.0.1` and `0.1.2.3` are filtered, and a call with only those returns
    an empty map; a stale directory (modification time set 72 h back with
    `os.Chtimes`) whose name contains `fileutil.ExecutableName()` (from
    `github.com/projectdiscovery/utils/file`; the library derives it from
    `os.Args[0]`), created under the
    directory the test sets as `TMPDIR`, `TMP` and `TEMP`, survives a scan, and
    all three variables are restored afterwards (the test calls `os.Unsetenv` on
    one and registers a `t.Cleanup` that restores its original state, because
    `t.Setenv` cannot leave a variable unset); naabu appends `flag.Args()` to
    its targets, so the test binary must not be run with `-args`; the production
    binary is safe because `pqscout` parses with its own `flag.NewFlagSet`
    and never calls `flag.Parse` on the global set (an invariant of
    `main.go:413`, kept by code review; no test); the
    `protect` helper turns a panic into `panic: <value>`; the orphan sweep
    removes a 72 h old `pqscout-naabu-x` directory and keeps a fresh one, a
    plain file with that prefix and a directory with another name; the private
    directory no longer exists after the call; an unusable temp directory
    (the three variables point at a missing path) returns an error with the
    prefix `naabu:`;
    `naabuOptions` has `Timeout == connectTimeout`, `WarmUpTime == 1`,
    `Retries == 1`, `ScanType == "c"`, `Silent`, `DisableStdout` and
    `DisableUpdateCheck` true, `Rate == cfg.RateLimit`, `[]string(opts.Host)` equal to the passed IPs and `Ports` equal to the comma-joined list, and the discovery, CDN, service and `ServiceVersion` fields
    false; with `scan.EnableTLSDetection` set to true beforehand, a call
    with empty `ips` leaves it false; a context cancelled before the call
    (one loopback IP, `Ports` of one open port, `RateLimit: 500`) returns within
    10 s with `ctx.Err()`. Every test other than the rate test uses `RateLimit:
    500`. The scan-based tests use one loopback listener and its port. The
    stale directory is named `x-<ExecutableName()>-stale` (it contains the
    executable name and does not start with `pqscout-naabu-`), and "the
    private directory no longer exists" is asserted by listing the test's
    temp directory afterwards and finding only that stale directory. The call with empty `ips` checks the
    flag reset before the empty-`ips` return, which is the order in Stage
    behavior.

**Phase checkpoint:** the full phase gate above plus `go test -race ./internal/discover ./internal/portscan`
pass; the old paths still serve `Run`.

#### Phase 2: Switch `Run` and the CLI call sites, delete the old code

##### 2.1 `internal/discover/discover.go` (Modify)

*   **Type / Scope**: Orchestration.
*   **Proposed Changes**: Replace the defaults assigned to the locals `enumFn`
    and `resolveFn` (when `opts.EnumerateFunc` or `opts.ResolveFunc` is nil)
    with closures: `enumFn = func(ctx, d) ([]string, string, error) { h, err :=
    subfinderEnumerate(ctx, d); return h, "subfinder", err }`;
    `resolveFn = func(ctx, hosts) (...) { m, err := dnsxResolve(ctx, hosts,
    opts.DNSConcurrency, opts.DNSServers, opts.Progress); return m, "dnsx", err
    }`. `Run` keeps its `rate` default (`PortScanRate == 0` becomes 500, as today) and
    its ports default, builds `portscan.Config{Ports: ports, RateLimit: rate}`
    and calls `scanFn` (default `portscan.Scan`); the existing progress line
    (`using %s`, `rate=%d/s`) keeps its format with the literal `"naabu"` in
    place of the deleted `backend` local and prints that `rate`. Delete the items in "What
    gets deleted" for this file. In the enumeration loop, count domains whose
    hook returned a non-nil error; if that count equals the number of domains,
    return the first such error unchanged; otherwise branch per domain as `if err
    != nil { warning } else if len(hosts) == 0 && ctx.Err() == nil { coverage
    warning replaces the "returned 0 hostname(s)" line } else { the existing
    "returned N hostname(s)" line }`. Rewrite the stale `Run` doc comment
    ("subfinder if available, else built-in ...") to describe the embedded
    modules. A resolve or scan error is returned. Remove unused
    imports, including `time` if nothing else uses it.

##### 2.2 `internal/portscan/portscan.go` (Modify)

*   **Type / Scope**: Package API.
*   **Proposed Changes**: `Scan(ctx, ips, cfg)` (a zero `RateLimit` returns the
    rate error even for empty `ips`, because the rate check runs first) calls
    `scanWithNaabu(ctx, ips, resolvePorts(cfg.Ports), cfg)`, which owns the
    empty-`ips` return. Delete
    the items listed for this file and rewrite the `RateLimit` comment (`must be
    > 0`). Remove unused imports.

##### 2.3 `cmd/pqscout/main.go` (Modify)

*   **Type / Scope**: CLI call site only in this phase.
*   **Proposed Changes**: Remove `PortScanner: opts.portScanner` from the
    `discover.Options` literal. The `portScanner` field (kept for validation) and the flag stay until
    Phase 3, so validation still accepts the old values.

##### 2.4 `cmd/pqscout/main_test.go` (Modify)

*   **Type / Scope**: CLI test, call site only.
*   **Proposed Changes**: In `TestE2EDomainDiscoveryMergeAndCloudDetection` (`main_test.go:1223`), remove the
    `gotOpts.PortScanner != "builtin"` clause from the options assertion. The
    `--portscanner builtin` argument stays until Phase 3.

##### 2.5 `internal/discover/discover_test.go` (Modify)

*   **Type / Scope**: Unit tests.
*   **Proposed Changes**: Delete `TestParseSubdomainText` and
    `TestParseDNSXJSON`. Keep `TestIsGlobalPublicIP` and
    `TestRunPipeline_WithHooks`. Add: `Run` returns the error when
    `ResolveFunc` or `PortScanFunc` returns one; an `EnumerateFunc` error for
    one domain of two logs a warning and the other still runs; errors for every
    domain make `Run` return the first error unchanged (same error value); a
    zero-host result logs the coverage-caveat warning and the run continues with
    the apex; with a cancelled context the zero-host warning is not logged.
    Remove unused imports.

##### 2.6 `internal/discover/dns_options_test.go` (Modify)

*   **Type / Scope**: Unit tests (added by PR #2), per test.
*   **Proposed Changes**:
    *   `TestResolveHosts_UsesOperatorDNSServers`: call `dnsxResolve`, drop the
        `noDNSX` call and the method assertion. Keep the two-server case
        (`256.0.0.1:53` first, the mock second) and assert the mock received
        queries; the shared rotation counter means either attempt may reach the
        mock, and `MaxRetries` 2 gives both servers a try.
    *   `TestResolveHostsWithConcurrency_CapsInFlightQueries` and
        `..._DefaultIsUncappedBelow200`: call `dnsxResolve`, drop `noDNSX`.
    *   `TestResolveHosts_BareIPDefaultsToPort53`: delete (covered by the
        `dnsxOptions` assertions in 1.7).
    *   `TestResolveWithDNSX_PassesServersAndThreads`: delete.
    *   `TestRun_PassesDNSServersToDefaultResolver`: drop `noDNSX`; assert that
        the mock received queries and the resolved IP reached the scan hook.
    *   Delete `noDNSX` and every remaining call to it, and the imports only the
        deleted test used (`os`, `path/filepath`, `runtime`, `strings`).

##### 2.7 `internal/portscan/portscan_test.go` (Modify)

*   **Type / Scope**: Unit tests.
*   **Proposed Changes**: Delete `TestScanBuiltin` and `TestParseNaabuOutput`.
    Keep `TestParsePorts`. Add: `Scan` with non-empty `ips` and `RateLimit == 0`
    returns the rate error; `Scan` with empty `ips` and `RateLimit: 500` returns
    an empty map. Remove unused imports.

**Phase checkpoint:** build, vet and test pass. Run `go run
golang.org/x/vuln/cmd/govulncheck@latest ./...` (the latest release must load
packages on go 1.26.10; if it fails, report to the author) and record its
version in the pull request description; the criterion is no vulnerability
reachable from pqscout code, and any finding is reported to the author before
merge. The author records peak memory for a
500-host run (`/usr/bin/time -v`) and the subfinder no-key yield for a domain
the author controls, in the pull request description.

#### Phase 3: CLI validation

##### 3.1 `cmd/pqscout/main.go` (Modify)

*   **Type / Scope**: CLI.
*   **Proposed Changes**: `validateOptions` accepts only `naabu`; `builtin`
    returns `--portscanner builtin was removed; naabu is built in`; any other
    value returns `invalid --portscanner %q: must be naabu`. Both exit 3 through
    the existing validation path. The flag default becomes `naabu`. The
    `--portscanner` help text drops `builtin`. The `--portscan-rate` help text
    becomes `Max dials/sec and concurrent connections for discovery port scan
    (0 = 500)`.

##### 3.2 `cmd/pqscout/main_test.go` (Modify)

*   **Type / Scope**: CLI tests.
*   **Proposed Changes**: Change `TestE2EDomainDiscoveryMergeAndCloudDetection`'s `--portscanner builtin`
    argument to `naabu`. Add a `builtin_removed` case to the existing error
    table (exit 3; args `--portscanner builtin --domain example.com`, like
    `invalid_portscanner`). Add one separate test that runs `--portscanner builtin
    --domain example.com` and asserts stderr contains `removed`. Keep
    `invalid_portscanner` and the PR #2 `--dns-servers`/`--dns-concurrency` test.

**Phase checkpoint:** build, vet and test pass.

#### Phase 4: Release and documentation

##### 4.1 `.github/workflows/release.yml` (Modify)

*   **Type / Scope**: Release matrix.
*   **Proposed Changes**: Remove the `windows arm64` entry. Verify with `grep
    -n "windows arm64" .github/workflows/release.yml` returning nothing.

##### 4.2 `.github/workflows/ci.yml` (Modify)

*   **Type / Scope**: CI.
*   **Proposed Changes**: After the "Verify static binary build" step, add a step
    named `Cross-compile release targets` with a bash loop over `linux/amd64
    linux/arm64 darwin/amd64 darwin/arm64 windows/amd64` running
    `CGO_ENABLED=0 GOOS=... GOARCH=... go build -trimpath -o /dev/null
    ./cmd/pqscout`. It runs on both matrix legs; the duplication is accepted.

##### 4.3 `README.md` (Modify)

*   **Type / Scope**: User documentation. Line numbers are as of 2026-12-15;
    apply the edits from the bottom of the file up, or locate each by its
    quoted text.
*   **Proposed Changes**:
    *   Line 5 badge: `Go-1.26+` becomes `Go-1.26.10+` (same shields.io pattern). Line 56 "Go 1.26+"
        becomes "Go 1.26.10+". Do not touch lines 106 and 112 (sample output
        `nginx/1.26.2`).
    *   Line 25: replace the whole parenthesis "(uses `subfinder`/`dnsx` when
        installed with built-in CT + direct UDP DNS fallbacks, followed by a
        rate-limited TCP connect port scanner ...)" with "(embeds `subfinder`,
        `dnsx` and `naabu` as Go modules and runs them in-process)" and drop
        "pure-Go" from that line. Line 27: reword "Zero external runtime
        dependencies" to "No external programs or runtime dependencies".
    *   Line 8 ("zero external runtime binaries"): append "(on Windows and macOS
        the `naabu` library may run `netsh`, `netstat` or `arp` at start-up)".
    *   Line 50: remove `arm64` from the Windows entry (lines 51-52 stay).
    *   Lines 235-237 and 244-245: rewrite the three discovery stages and the
        example comment for the built-in tools; the example keeps
        `--portscanner naabu`.
    *   Lines 297, 299, 300: the `--domain` row drops "CT/subfinder"; the
        `--portscanner` row becomes default `naabu`, value `naabu` only;
        `--portscan-rate` reads "Maximum dials per second and concurrent
        connections ... (`0` = 500)". Add a `--dns-concurrency` row after the `--dns-servers` row (line 302):
        `--dns-concurrency` | `0` | "Max in-flight DNS queries during --domain
        discovery (0 = default 200)", the flag's help text at `main.go:423`.
    *   Add a "Discovery notes" paragraph after the closing code fence at README line 246 and before the `---` at line
        248, stating: the binary is about 31 MB on
        Linux; `subfinder` honors its provider config
        (`SUBFINDER_PROVIDER_CONFIG`) and `<SOURCE>_API_KEY` variables; per-source rate limits are off; an
        apex-only result may mean sources failed; discovery sends the domain to
        third-party sources, and the default `crtsh` source tries
        `crt.sh:5432` without encryption first, then HTTPS; subfinder does not
        verify source TLS certificates; only `HTTPS_PROXY`/`HTTP_PROXY` style
        variables are honored (not `NO_PROXY`); among the three embedded modules `--dns-servers`
        governs only the DNS-resolution stage (pqscout's own hostname pre-resolution
        and cloud-detection lookups also use it);
        `naabu` needs a writable temporary directory (`TMPDIR`, or `TMP`/`TEMP` on Windows) and uses a private directory inside it; `windows/arm64` is not released.
    *   Check: `grep -n -i "subfinder\|dnsx\|naabu\|portscan\|zero external\|windows"
        README.md` shows no stale statement.

##### 4.4 `docs/designs/pqc-perimeter-assessment.md` (Modify)

*   **Type / Scope**: Design record. Line numbers are as of 2026-12-15;
    apply the edits from the bottom of the file up, or locate each by its
    quoted text.
*   **Proposed Changes**:
    *   Lines 11, 33, 65, 278, 289-290 state the build requirement: write
        "Go 1.26.10" and `go 1.26.10`. Do **not** change lines 67, 157, 160,
        162, 261, 270, 554, 621, 646 or 650; they describe Go 1.26 standard
        library behavior or its release notes. Line 238 needs no change.
    *   Line 15: "zero-runtime-dependency" becomes "no external programs" (so the
        phrase reads "a single-binary, no external programs CLI"; reword to
        "a single-binary CLI with no external programs" if it reads badly).
    *   Line 33 (G7): retitle G7 "Zero external runtime executables of our own"; keep the existing clause "single statically linked Go 1.26 binary
        (`CGO_ENABLED=0`)" and write its version as "Go 1.26.10"; append:
        "`--domain` discovery embeds `subfinder`, `dnsx` and `naabu` as Go
        modules and runs no external binary of its own (on Windows and macOS the
        `naabu` library may run `netsh`, `netstat` or `arp` at start-up)."
    *   Line 65: replace "one maintained, pure-Go, zero-transitive-dependency
        module" with "a small set of pure-Go modules (`subfinder/v2`, `dnsx`, `naabu/v2`,
        `miekg/dns`, `projectdiscovery/utils`, plus `go.yaml.in/yaml/v3`
        for YAML/JSON policy overrides)", drop the old parenthetical for
        `go.yaml.in/yaml/v3`, and replace "invokes no external binaries ... at
        runtime" with "invokes no external binary of its own at runtime (the
        `naabu` library may run `netsh`, `netstat` or `arp` on Windows and
        macOS at start-up)".
    *   Line 278: replace "one maintained pure-Go module dependency" with the
        same module list, and rewrite the sentence that holds the clauses "Runs in
        air-gapped or restricted corporate networks using ... zero external
        runtime executables ... only direct TCP connections to the explicitly
        supplied targets" as: "Discovery makes direct connections to the
        supplied targets plus, for `--domain`, requests to third-party passive
        sources; no external binary is run by pqscout itself."
    *   Line 290: replace "single direct dependency" with "six direct
        dependencies (list above)".
    *   Lines 616 and 629 describe earlier, historical modules: leave their
        text and append the note "Superseded for `--domain` by
        embed-projectdiscovery-modules.md".
    *   Line 37 (NG1): replace the whole body (both sentences; the title stays) with "The default run performs no
        discovery; `--domain` is an explicit opt-in mode (see
        embed-projectdiscovery-modules.md)".
    *   Alternative D ("Built-In Active Discovery", lines 240-244): append "Superseded: `--domain` now embeds subfinder, dnsx and naabu; see
        embed-projectdiscovery-modules.md".
    *   Line 633: rewrite to describe `--domain` as running the three embedded
        modules; delete the "built-in parallel passive CT fallback", the
        "200-worker direct UDP DNS fallback" and the `--portscanner naabu`
        alternative wording.
    *   Line 30 (G4, "strictly from user-supplied inputs ... no unintended
        discovery"): append "; `--domain` is an explicit opt-in that also
        contacts third-party passive sources".
    *   Add, as a new paragraph immediately before the `### System Data Flow` heading
        (after line 67's paragraph, which keeps its "Go 1.26" wording), the 10.0 MB to
        30.9 MB size change, the removed flag value and a
        link to `embed-projectdiscovery-modules.md`.
    *   Check: `grep -n -i "dependenc\|external binar\|zero-runtime\|direct TCP\|subfinder\|dnsx\|naabu\|unintended\|Certificate Transparency\|Built-In Active Discovery"`
        shows no stale statement.

##### 4.5 `BUILD.md` (Modify)

*   **Type / Scope**: Build documentation. Line numbers are as of 2026-12-15.
*   **Proposed Changes**: Line 3: replace the single-dependency sentence with the
    six-module list. Line 7: the Go requirement becomes 1.26.10; older 1.26.x
    toolchains download it when `GOTOOLCHAIN=auto` (the default) and fail with a
    clear error under `GOTOOLCHAIN=local`. Add that a clean build needs network access to fetch
    modules. Lines 34-39 and 53: remove `windows/arm64` from the cross-compile
    loop and rewrite the prose "Linux, macOS, and Windows (`amd64` + `arm64`)" as "Linux and macOS (`amd64` + `arm64`) and Windows (`amd64`)".
    Add a new item 5 to the numbered release list (before the code block):
    "Release notes": after publishing a release, edit the generated body to list
    every item in "Functionality changed" of this design.

**Phase checkpoint:** `go build ./...`, `go vet ./...`, `go test` pass; the greps in 4.3
and 4.4 show no stale statement; every release target in the matrix builds.

### Verification Plan

The E2E and measurement steps are run by the author on a Linux host with
`strace` and GNU `time` installed; they need a domain the author controls and,
for step (1), a host of the author's that exposes only a non-web port such as
22. Results go in the pull request description.

*   **Compilation/Build**: `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w"
    -o bin/pqscout ./cmd/pqscout`; `file bin/pqscout` reports a statically
    linked executable; record the size.
*   **Cross-compile**: the five release targets build with the same flags;
    record each size.
*   **Unit Tests**: `go test -count=1 -race ./...` inside the scope above. Every
    test named in Phases 1 to 3 exists and passes.
*   **Static Analysis & Linting**: `go vet ./...`, `gofmt -l` on touched files,
    and the `govulncheck` run in the Phase 2 checkpoint.
*   **Test Coverage Requirement**: every new function in `enumerate.go`,
    `resolve.go` and `naabu.go` has at least one test listed above, except the
    default body of `runSubfinder`, which tests replace and E2E step 1 covers; the
    `go test -cover` figures for `internal/discover` and `internal/portscan`
    are recorded, not gated.
*   **E2E/Integration**: (1) `pqscout --domain <the author's domain>` with no
    `subfinder`, `dnsx`, `naabu`, `libpcap` or root on `PATH` returns
    subdomains, IPs and open ports, including the non-web-port host; (2) the
    same run under `strace -f -e trace=execve,connect,openat,mkdirat,unlinkat` shows no
    spawned discovery process, lists every network destination, shows no UDP/53
    traffic to a server outside `--dns-servers` other than the system resolver
    (the run passes `--dns-servers <resolver>` and uses IP targets only, so the
    scanner's hostname pre-resolution does not apply; without the flag, dnsx and
    the cloud CNAME/PTR lookups default to `1.1.1.1:53` and `8.8.8.8:53`),
    lists every file opened for writing, and, with a 72-hour-old directory named `pqscout-stale-operator` pre-seeded in
    the real `TMPDIR`, shows every `mkdirat` and `unlinkat` path under the private
    directory (except the creation and removal of that directory itself and the removal
    of any `pqscout-naabu-*` orphan older than 48 h) and that seeded directory still present afterwards; (3) stdout holds only the report;
    (4) `HOME=/nonexistent bin/pqscout --version` prints exactly the version line
    to stdout and nothing to stderr, a non-discovery run prints only its
    report, and the startup time is recorded; if either check fails, stop and
    report to the author (no merge); (5)
    `--dns-servers 192.0.2.1` exits 3 with `dnsx: all lookups failed`; (6)
    `--portscanner builtin` exits 3 with the removal message; (7) a 500-host
    run's peak memory is recorded with `/usr/bin/time -v`.

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
