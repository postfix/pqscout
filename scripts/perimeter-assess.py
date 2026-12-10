#!/usr/bin/env python3
"""
perimeter-assess.py — End-to-end Post-Quantum Cryptography (PQC) perimeter
discovery, scanning, platform fingerprinting, and remediation generator for pqscout.

Pipeline:
  1. Certificate Transparency (crt.sh) subdomain discovery + DNS liveness filtering
  2. Targeted nmap scan strictly on PQC-relevant TCP (+ optional UDP) ports with -sV
  3. pqscout scan over discovered nmap XML (+ optional QUIC/HTTP3 targets)
  4. Platform fingerprinting (Cloudflare WAF, AWS CloudFront/ALB, GCP Gateway/LB,
     Azure Front Door, Akamai, Fastly, Nginx, Apache, Envoy, HAProxy, Caddy, IIS,
     F5 BIG-IP, Palo Alto GlobalProtect, Cisco Secure Client/ASA, FortiGate,
     Ivanti/Pulse, OpenSSH, Postfix, Exim, Exchange, Dovecot, strongSwan, OpenVPN)
  5. Enriched JSON + actionable Markdown remediation report tailored per platform

Requires Python 3.10+ (stdlib only), nmap, and pqscout.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Strictly the ports pqscout inspects (TLS/SSL-VPN, STARTTLS, SSH, OpenVPN, IPsec/QUIC/DTLS).
NMAP_TCP_PORTS = "21,22,25,110,143,389,443,465,587,636,990,993,995,1194,8443"
NMAP_UDP_PORTS = "443,500,1194,4500"

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


@dataclass
class NmapServiceInfo:
    protocol: str
    port: int
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""


@dataclass
class PlatformFingerprint:
    category: str  # "cdn_waf" | "web_server" | "vpn_gateway" | "ssh" | "mail_starttls" | "directory_ftp" | "unknown"
    platform: str  # e.g. "Cloudflare WAF/CDN", "AWS CloudFront", "Nginx", "OpenSSH", "Postfix"
    version: str = ""
    confidence: str = "low"  # "high" | "medium" | "low"
    evidence: list[str] = field(default_factory=list)


@dataclass
class RemediationAdvice:
    priority: str  # "P0-Critical" | "P1-High" | "P2-Medium" | "P3-Low" | "Info"
    platform: str
    summary: str
    steps: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 1. Certificate Transparency Discovery (crt.sh) & DNS Liveness Filtering
# ---------------------------------------------------------------------------


def parse_ct_entries(raw_text: str, root_domain: str) -> list[str]:
    """Extract normalized, deduplicated FQDNs belonging to root_domain from CT/passive JSON, CSV, HTML, or text."""
    root = root_domain.strip().lower().rstrip(".")
    found: set[str] = set()

    def consider(candidate: str) -> None:
        for line in candidate.splitlines():
            # Handle host,ip CSV lines (e.g., hackertarget hostsearch)
            token = line.split(",", 1)[0]
            h = token.strip().lower().rstrip(".")
            if h.startswith("*."):
                h = h[2:]
            if not h or "*" in h or "@" in h or " " in h:
                continue
            if h == root or h.endswith("." + root):
                if HOSTNAME_RE.match(h):
                    found.add(h)

    stripped = raw_text.strip()
    if stripped.startswith("[") or stripped.startswith("{"):
        data = json.loads(stripped)
        if isinstance(data, dict):
            # Handle urlscan.io {"results": [{"page": {"domain": ...}}]}
            results = data.get("results")
            if isinstance(results, list):
                for item in results:
                    if isinstance(item, dict):
                        page = item.get("page")
                        if isinstance(page, dict) and isinstance(page.get("domain"), str):
                            consider(page["domain"])
                        task = item.get("task")
                        if isinstance(task, dict) and isinstance(task.get("domain"), str):
                            consider(task["domain"])
            data = [data]
        for entry in data:
            if not isinstance(entry, dict):
                continue
            for key in ("name_value", "common_name"):
                val = entry.get(key)
                if isinstance(val, str):
                    consider(val)
            dns_names = entry.get("dns_names")
            if isinstance(dns_names, list):
                for name in dns_names:
                    if isinstance(name, str):
                        consider(name)
    elif "<html" in stripped.lower() or "<td" in stripped.lower():
        # Extract FQDNs from HTML tables (e.g., rapiddns)
        pat = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" + re.escape(root), re.IGNORECASE)
        for m in pat.findall(stripped):
            consider(m)
    else:
        consider(stripped)

    return sorted(found)


def find_subfinder() -> str | None:
    found = shutil.which("subfinder")
    if found:
        return found
    go_bin = Path.home() / "go" / "bin" / "subfinder"
    if go_bin.is_file() and os.access(go_bin, os.X_OK):
        return str(go_bin)
    return None


def _http_get_text(url: str, timeout: float = 25.0) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "pqscout-perimeter-assess/1.0 (+https://github.com/postfix/pqscout)",
            "Accept": "application/json, text/plain, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _query_ct_provider(name: str, domain: str, timeout: float = 25.0) -> list[str]:
    q_dom = urllib.parse.quote(domain)
    if name == "subfinder":
        sf = find_subfinder()
        if not sf:
            raise RuntimeError("subfinder not installed (install via: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)")
        res = subprocess.run([sf, "-d", domain, "-silent"], capture_output=True, text=True, timeout=max(60, int(timeout * 3)), check=False)
        if res.returncode != 0 and not res.stdout.strip():
            raise RuntimeError(f"subfinder exited {res.returncode}: {res.stderr.strip()}")
        return parse_ct_entries(res.stdout, domain)
    if name == "certspotter":
        url = f"https://api.certspotter.com/v1/issuances?domain={q_dom}&include_subdomains=true&expand=dns_names"
        return parse_ct_entries(_http_get_text(url, timeout=timeout), domain)
    if name == "crtsh":
        q = urllib.parse.quote(f"%.{domain}")
        url = f"https://crt.sh/?q={q}&output=json&exclude=expired&deduplicate=Y"
        return parse_ct_entries(_http_get_text(url, timeout=max(30.0, timeout)), domain)
    if name == "urlscan":
        url = f"https://urlscan.io/api/v1/search/?q=domain:{q_dom}&size=10000"
        return parse_ct_entries(_http_get_text(url, timeout=timeout), domain)
    if name == "rapiddns":
        url = f"https://rapiddns.io/subdomain/{q_dom}?full=1"
        return parse_ct_entries(_http_get_text(url, timeout=timeout), domain)
    if name == "hackertarget":
        url = f"https://api.hackertarget.com/hostsearch/?q={q_dom}"
        return parse_ct_entries(_http_get_text(url, timeout=timeout), domain)
    raise ValueError(f"unknown CT source: {name}")


def fetch_ct_subdomains(domain: str, source: str = "auto", timeout: float = 25.0) -> list[str]:
    """
    Fetch subdomains from passive CT & DNS sources.
    - auto: uses subfinder (if installed) for full multi-source CT/DNS coverage; otherwise queries
      certspotter + crt.sh (exclude=expired) + urlscan + rapiddns + hackertarget in parallel and merges all results.
    - all: queries subfinder (if installed) plus all built-in HTTP CT/passive providers in parallel and merges.
    Always includes the apex domain if valid.
    """
    http_providers = ["certspotter", "crtsh", "urlscan", "rapiddns", "hackertarget"]
    if source == "auto":
        if find_subfinder():
            providers = ["subfinder"]
        else:
            print("[ct] tip: install subfinder for highest enterprise CT/passive coverage; querying built-in sources in parallel...", file=sys.stderr)
            providers = http_providers
    elif source == "all":
        providers = (["subfinder"] if find_subfinder() else []) + http_providers
    else:
        providers = [source]

    merged: set[str] = set()
    succeeded = False
    errors_seen: list[str] = []

    def run_one(prov: str) -> tuple[str, list[str] | None, str | None]:
        try:
            print(f"[ct] querying {prov} for {domain}...", file=sys.stderr)
            hosts = _query_ct_provider(prov, domain, timeout=timeout)
            return prov, hosts, None
        except Exception as exc:
            return prov, None, str(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(providers)) as pool:
        for prov, hosts, err in pool.map(run_one, providers):
            if err is not None:
                errors_seen.append(f"{prov}: {err}")
                print(f"[ct] {prov} unavailable ({err})", file=sys.stderr)
            elif hosts is not None:
                print(f"[ct] {prov} returned {len(hosts)} hostname(s)", file=sys.stderr)
                merged.update(hosts)
                if hosts:
                    succeeded = True

    # If auto used subfinder and subfinder failed, fall back to built-in parallel HTTP sources.
    if source == "auto" and providers == ["subfinder"] and not succeeded:
        print("[ct] subfinder failed; falling back to built-in CT/passive HTTP sources in parallel...", file=sys.stderr)
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(http_providers)) as pool:
            for prov, hosts, err in pool.map(run_one, http_providers):
                if err is not None:
                    errors_seen.append(f"{prov}: {err}")
                    print(f"[ct] {prov} unavailable ({err})", file=sys.stderr)
                elif hosts is not None:
                    print(f"[ct] {prov} returned {len(hosts)} hostname(s)", file=sys.stderr)
                    merged.update(hosts)
                    if hosts:
                        succeeded = True

    root = domain.strip().lower().rstrip(".")
    if HOSTNAME_RE.match(root):
        merged.add(root)

    if not succeeded and errors_seen:
        print(
            f"[ct] warning: all CT sources failed ({'; '.join(errors_seen)}); proceeding with apex domain {root} only.",
            file=sys.stderr,
        )
    return sorted(merged)


def find_dnsx() -> str | None:
    found = shutil.which("dnsx")
    if found:
        return found
    go_bin = Path.home() / "go" / "bin" / "dnsx"
    if go_bin.is_file() and os.access(go_bin, os.X_OK):
        return str(go_bin)
    return None


def is_public_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def parse_dnsx_jsonl(raw: str, include_private_ips: bool = False) -> dict[str, list[str]]:
    """Parse dnsx -a -aaaa -resp -json -silent output into {host: [ips]}."""
    live: dict[str, set[str]] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = (obj.get("host") or "").strip().lower().rstrip(".")
        if not host:
            continue
        ips: list[str] = []
        for field_name in ("a", "aaaa"):
            vals = obj.get(field_name)
            if isinstance(vals, list):
                for ip in vals:
                    if isinstance(ip, str) and (include_private_ips or is_public_ip(ip)):
                        ips.append(ip)
        if ips:
            live.setdefault(host, set()).update(ips)
    return {h: sorted(v) for h, v in sorted(live.items())}


def resolve_host(host: str) -> tuple[str, list[str]]:
    """Resolve A/AAAA addresses for host; returns (host, sorted_unique_ips)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        return host, ips
    except OSError:
        return host, []


def filter_live_hosts(
    hosts: list[str],
    hosts_file: Path | None = None,
    include_private_ips: bool = False,
    workers: int = 128,
) -> dict[str, list[str]]:
    """
    Resolve hosts concurrently and return {host: [ips]}.
    Uses dnsx (when installed) for high-speed bulk DNS (10k hosts in ~10s);
    falls back to threaded stdlib resolution with live progress updates.
    """
    dnsx_bin = find_dnsx()
    if dnsx_bin and hosts_file and hosts_file.exists():
        print(f"[dns] resolving {len(hosts)} hostname(s) via dnsx ({dnsx_bin})...", file=sys.stderr)
        t0 = time.time()
        res = subprocess.run(
            [dnsx_bin, "-l", str(hosts_file), "-a", "-resp", "-json", "-silent", "-stats", "-t", "200"],
            stdout=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode == 0 or res.stdout.strip():
            live = parse_dnsx_jsonl(res.stdout, include_private_ips=include_private_ips)
            print(f"[dns] dnsx resolved {len(live)}/{len(hosts)} live public host(s) in {time.time()-t0:.1f}s", file=sys.stderr)
            return live
        print(f"[dns] dnsx exited {res.returncode}; falling back to Python resolver...", file=sys.stderr)

    print(f"[dns] resolving {len(hosts)} hostname(s) with {workers} threads...", file=sys.stderr)
    live: dict[str, list[str]] = {}
    t0 = time.time()
    done = 0
    total = len(hosts)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for host, ips in pool.map(resolve_host, hosts):
            done += 1
            filtered = ips if include_private_ips else [ip for ip in ips if is_public_ip(ip)]
            if filtered:
                live[host] = filtered
            if done % 250 == 0 or done == total:
                elapsed = max(0.01, time.time() - t0)
                print(f"[dns] {done}/{total} checked ({len(live)} live, {done/elapsed:.0f}/s)...", file=sys.stderr)
    return dict(sorted(live.items()))


def map_nmap_service_to_pqscout_proto(svc: NmapServiceInfo) -> str | None:
    """Mirror pqscout's nmap service -> protocol mapping for virtual-host target expansion."""
    if svc.protocol == "udp":
        if svc.name in ("isakmp", "ike", "ikev2"):
            return "ike"
        if svc.name in ("nat-t-ike", "ipsec-nat-t", "ike-natt"):
            return "ike-natt"
        if svc.name in ("quic", "http3", "h3"):
            return "quic"
        if svc.name == "dtls":
            return "dtls"
        if svc.name == "openvpn":
            return "openvpn"
        return {500: "ike", 4500: "ike-natt", 1194: "openvpn"}.get(svc.port)

    # TCP
    if svc.tunnel == "ssl":
        return "tls"
    if svc.name in ("https", "https-alt", "smtps", "imaps", "pop3s", "ldapssl", "ldaps", "ftps"):
        return "tls"
    if svc.name in ("smtp", "submission"):
        return "smtp"
    if svc.name in ("imap", "pop3", "ldap", "ftp", "ssh"):
        return svc.name
    if svc.name == "openvpn":
        return "openvpn-tcp"
    if not svc.name:
        return {
            21: "ftp", 22: "ssh", 25: "smtp", 110: "pop3", 143: "imap",
            389: "ldap", 587: "smtp",
            443: "tls", 465: "tls", 636: "tls", 990: "tls", 993: "tls", 995: "tls", 8443: "tls",
        }.get(svc.port)
    return None


def _fmt_hostport(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def build_targets_from_nmap_and_dns(
    nmap_services: dict[tuple[str, int, str], NmapServiceInfo],
    live_map: dict[str, list[str]],
    probe_quic: bool = True,
) -> list[str]:
    """
    Expand open (ip, port, proto) services discovered by unique-IP nmap back onto all live
    virtual hostnames mapped to each IP, preserving exact SNI while deduplicating SSH/IKE per IP.
    """
    ip_to_hosts: dict[str, list[str]] = {}
    for host, ips in live_map.items():
        for ip in ips:
            ip_to_hosts.setdefault(ip, []).append(host)

    targets: set[str] = set()
    for (addr, port, _net), svc in nmap_services.items():
        # Only process IP keys from nmap_services so we don't duplicate entries.
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            continue
        proto = map_nmap_service_to_pqscout_proto(svc)
        if not proto:
            continue

        hp = _fmt_hostport(addr, port)
        if proto in ("ssh", "ike", "ike-natt"):
            targets.add(f"{proto}://{hp}")
            continue

        hosts = sorted(set(ip_to_hosts.get(addr, [])))
        if not hosts:
            targets.add(f"{proto}://{hp}")
            continue

        for h in hosts:
            targets.add(f"{proto}://{hp}?sni={h}")
            if probe_quic and proto == "tls" and port == 443:
                targets.add(f"quic://{h}:443")

    return sorted(targets)


# ---------------------------------------------------------------------------
# 2. Targeted Nmap Execution & XML Service Parsing
# ---------------------------------------------------------------------------


def run_nmap(
    hosts_file: Path,
    xml_out: Path,
    include_udp: bool = False,
    nmap_bin: str = "nmap",
    extra_args: list[str] | None = None,
) -> None:
    """Run nmap strictly on PQC-relevant ports with lightweight service version detection."""
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    cmd = [
        nmap_bin,
        "-Pn",
        "-T4",
        "--max-retries", "1",
        "--min-parallelism", "64",
        "--host-timeout", "30s",
        "--stats-every", "15s",
        "-sV",
        "--version-light",
        "--open",
        "-oX", str(xml_out),
        "-iL", str(hosts_file),
    ]

    if include_udp and is_root:
        cmd.extend(["-sS", "-sU", "-p", f"T:{NMAP_TCP_PORTS},U:{NMAP_UDP_PORTS}"])
    else:
        if include_udp and not is_root:
            print("[nmap] warning: --include-udp requires root for nmap -sU; scanning TCP ports only.", file=sys.stderr)
        cmd.extend(["-sT" if not is_root else "-sS", "-p", NMAP_TCP_PORTS])

    if extra_args:
        cmd.extend(extra_args)

    print(f"[nmap] running: {' '.join(cmd)}", file=sys.stderr)
    res = subprocess.run(cmd, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"nmap exited with code {res.returncode}")


def parse_nmap_services(xml_path: Path) -> tuple[dict[tuple[str, int, str], NmapServiceInfo], list[tuple[str, int, str]]]:
    """
    Parse nmap -oX XML and return:
      - service_map keyed by (ip_or_hostname, port, transport_proto) -> NmapServiceInfo
      - https_hosts list of (hostname_or_ip, port, ip) for open HTTPS/443 endpoints (for QUIC probing)
    """
    tree = ET.parse(xml_path)
    root = tree.getroot()
    svc_map: dict[tuple[str, int, str], NmapServiceInfo] = {}
    https_candidates: list[tuple[str, int, str]] = []

    for host_el in root.findall("host"):
        ip = ""
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                ip = (addr_el.get("addr") or "").strip()
                break
        if not ip:
            continue

        hostnames: list[str] = []
        primary_name = ""
        for hn in host_el.findall("hostnames/hostname"):
            name = (hn.get("name") or "").strip().lower().rstrip(".")
            if not name:
                continue
            hostnames.append(name)
            if hn.get("type") == "user" and not primary_name:
                primary_name = name
        if not primary_name and hostnames:
            primary_name = hostnames[0]

        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            proto = (port_el.get("protocol") or "tcp").lower()
            try:
                port = int(port_el.get("portid") or "0")
            except ValueError:
                continue
            if port <= 0:
                continue

            svc_el = port_el.find("service")
            info = NmapServiceInfo(
                protocol=proto,
                port=port,
                name=(svc_el.get("name") or "").lower() if svc_el is not None else "",
                product=(svc_el.get("product") or "").strip() if svc_el is not None else "",
                version=(svc_el.get("version") or "").strip() if svc_el is not None else "",
                extrainfo=(svc_el.get("extrainfo") or "").strip() if svc_el is not None else "",
                tunnel=(svc_el.get("tunnel") or "").lower() if svc_el is not None else "",
            )
            svc_map[(ip, port, proto)] = info
            for hn in hostnames:
                svc_map[(hn, port, proto)] = info

            if proto == "tcp" and (port == 443 or info.name in ("https", "https-alt")):
                https_candidates.append((primary_name or ip, port, ip))

    return svc_map, https_candidates


# ---------------------------------------------------------------------------
# 3. pqscout Invocation
# ---------------------------------------------------------------------------


def find_pqscout(explicit: str) -> str:
    if explicit:
        return explicit
    local_bin = Path(__file__).resolve().parent.parent / "bin" / "pqscout"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    found = shutil.which("pqscout")
    if found:
        return found
    raise FileNotFoundError("pqscout binary not found; pass --pqscout /path/to/pqscout or build ./bin/pqscout")


def run_pqscout(
    pqscout_bin: str,
    nmap_xml: Path | None,
    targets_file: Path | None,
    json_out: Path,
    md_out: Path,
    policy: str,
    policy_file: str,
    ca_bundle: str,
    concurrency: int,
    timeout: str,
    per_host_delay: str,
) -> int:
    cmd = [
        pqscout_bin,
        "--policy", policy,
        "--concurrency", str(concurrency),
        "--timeout", timeout,
        "--per-host-delay", per_host_delay,
        "--json-out", str(json_out),
        "--md-out", str(md_out),
    ]
    if nmap_xml and nmap_xml.exists():
        cmd.extend(["--nmap-xml", str(nmap_xml)])
    if targets_file and targets_file.exists() and targets_file.stat().st_size > 0:
        cmd.extend(["--targets", str(targets_file)])
    if policy_file:
        cmd.extend(["--policy-file", policy_file])
    if ca_bundle:
        cmd.extend(["--ca-bundle", ca_bundle])

    print(f"[pqscout] running: {' '.join(cmd)}", file=sys.stderr)
    res = subprocess.run(cmd, check=False)
    # Exit codes 0 (pass), 1 (policy fail), 2 (partial/transport errors) all produce valid JSON reports.
    if res.returncode == 3:
        raise RuntimeError("pqscout exited with usage/config error (code 3)")
    return res.returncode


# ---------------------------------------------------------------------------
# 4. Non-Intrusive HTTP & Service Platform Fingerprinting
# ---------------------------------------------------------------------------


def probe_http_headers(host: str, port: int, sni: str, timeout: float = 4.0) -> tuple[int, dict[str, str], str]:
    """Perform a single non-intrusive HTTPS HEAD / request and return (status, lower_headers, location)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    server_hostname = sni or host

    raw_sock: socket.socket | None = None
    tls_sock: ssl.SSLSocket | None = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=server_hostname)
        tls_sock.settimeout(timeout)

        req = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {server_hostname}\r\n"
            f"User-Agent: pqscout-perimeter-assess/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        tls_sock.sendall(req)

        chunks: list[bytes] = []
        total = 0
        while total < 16384:
            chunk = tls_sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if b"\r\n\r\n" in b"".join(chunks):
                break

        raw_resp = b"".join(chunks).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        lines = raw_resp.splitlines()
        if not lines or not lines[0].startswith("HTTP/"):
            return 0, {}, ""
        parts = lines[0].split()
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                k_low = k.strip().lower()
                if k_low in headers:
                    headers[k_low] = f"{headers[k_low]}; {v.strip()}"
                else:
                    headers[k_low] = v.strip()
        return status, headers, headers.get("location", "")
    except Exception:
        return 0, {}, ""
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def lookup_ptr_and_cname(ip: str, hostname: str) -> list[str]:
    """Best-effort reverse DNS lookup for cloud edge attribution."""
    hints: list[str] = []
    if ip:
        try:
            ptr, aliases, _ = socket.gethostbyaddr(ip)
            for name in [ptr, *aliases]:
                if name:
                    hints.append(name.lower().rstrip("."))
        except OSError:
            pass
    if hostname:
        hints.append(hostname.lower().rstrip("."))
    return hints


def fingerprint_endpoint(
    ep: dict[str, Any],
    nmap_svc: NmapServiceInfo | None,
    http_headers: dict[str, str] | None = None,
    dns_hints: list[str] | None = None,
) -> PlatformFingerprint:
    """Identify the edge WAF/CDN, web server, VPN gateway, SSH daemon, or STARTTLS service."""
    target = ep.get("target") or {}
    proto = (target.get("protocol") or "").lower()
    headers = {k.lower(): v for k, v in (http_headers or {}).items()}
    hints = [h.lower() for h in (dns_hints or [])]
    server_hdr = headers.get("server", "")
    server_low = server_hdr.lower()
    via_low = headers.get("via", "").lower()
    loc_low = headers.get("location", "").lower()
    set_cookie_low = headers.get("set-cookie", "").lower()

    nmap_prod = (nmap_svc.product if nmap_svc else "").strip()
    nmap_ver = (nmap_svc.version if nmap_svc else "").strip()
    nmap_low = f"{nmap_prod} {nmap_ver} {nmap_svc.extrainfo if nmap_svc else ''}".lower()

    # --- 1. SSH Endpoints ---
    if proto == "ssh":
        ssh = ep.get("ssh") or {}
        banner = ssh.get("banner") or ""
        b_low = banner.lower()
        if "openssh" in b_low or "openssh" in nmap_low:
            ver = _extract_version(banner, r"OpenSSH[_-]([0-9A-Za-z.\-]+)") or nmap_ver
            return PlatformFingerprint("ssh", "OpenSSH", ver, "high", [f"SSH banner: {banner or nmap_prod}"])
        if "dropbear" in b_low or "dropbear" in nmap_low:
            ver = _extract_version(banner, r"dropbear[_-]([0-9A-Za-z.\-]+)") or nmap_ver
            return PlatformFingerprint("ssh", "Dropbear SSH", ver, "high", [f"SSH banner: {banner or nmap_prod}"])
        if "cisco" in b_low or "cisco" in nmap_low:
            return PlatformFingerprint("ssh", "Cisco IOS/NX-OS SSH", nmap_ver, "high", [f"SSH banner: {banner or nmap_prod}"])
        if banner:
            return PlatformFingerprint("ssh", f"SSH ({banner})", "", "medium", [f"SSH banner: {banner}"])
        return PlatformFingerprint("ssh", nmap_prod or "SSH Server", nmap_ver, "low", [])

    # --- 2. IPsec / IKEv2 / IKEv1 Endpoints ---
    if proto in ("ike", "ike-natt"):
        ike = ep.get("ike") or {}
        vids = [v.lower() for v in (ike.get("vendor_ids") or [])]
        if any("strongswan" in v for v in vids):
            return PlatformFingerprint("vpn_gateway", "strongSwan IPsec", "", "high", [f"IKE VendorID: {ike.get('vendor_ids')}"])
        if any("cisco" in v for v in vids):
            return PlatformFingerprint("vpn_gateway", "Cisco ASA/FTD/IOS IPsec", "", "high", [f"IKE VendorID: {ike.get('vendor_ids')}"])
        if any("fortinet" in v for v in vids):
            return PlatformFingerprint("vpn_gateway", "Fortinet FortiGate IPsec", "", "high", [f"IKE VendorID: {ike.get('vendor_ids')}"])
        return PlatformFingerprint("vpn_gateway", "IPsec / IKEv2 Gateway", "", "medium", [f"IKE versions: {ike.get('accepted_versions', [])}"])

    # --- 3. OpenVPN Endpoints ---
    if proto in ("openvpn", "openvpn-tcp"):
        return PlatformFingerprint("vpn_gateway", f"OpenVPN ({proto.upper()})", nmap_ver, "high", [f"protocol: {proto}"])

    # --- 4. STARTTLS Services (SMTP, IMAP, POP3, LDAP, FTP) ---
    if proto in ("smtp", "imap", "pop3", "ldap", "ftp"):
        cat = "mail_starttls" if proto in ("smtp", "imap", "pop3") else "directory_ftp"
        for kw, label in (
            ("postfix", "Postfix"),
            ("exim", "Exim"),
            ("microsoft exchange", "Microsoft Exchange"),
            ("sendmail", "Sendmail"),
            ("dovecot", "Dovecot"),
            ("cyrus", "Cyrus IMAP"),
            ("openldap", "OpenLDAP"),
            ("active directory", "Microsoft Active Directory LDAP"),
            ("vsftpd", "vsftpd"),
            ("proftpd", "ProFTPD"),
            ("pure-ftpd", "Pure-FTPd"),
            ("filezilla", "FileZilla Server"),
        ):
            if kw in nmap_low:
                return PlatformFingerprint(cat, f"{label} ({proto.upper()} STARTTLS)", nmap_ver, "high", [f"nmap service: {nmap_prod} {nmap_ver}".strip()])
        return PlatformFingerprint(cat, f"{nmap_prod or proto.upper()} STARTTLS", nmap_ver, "medium" if nmap_prod else "low", [f"protocol: {proto}"])

    # --- 5. SSL-VPN / DTLS VPN Gateways (check before generic web servers!) ---
    if (
        "/global-protect/" in loc_low
        or "globalprotect" in server_low
        or "pan-os" in nmap_low
        or "palo alto" in nmap_low
        or any("pan-os" in k or "globalprotect" in k for k in headers)
    ):
        return PlatformFingerprint("vpn_gateway", "Palo Alto GlobalProtect VPN", nmap_ver, "high", _collect_evidence(headers, nmap_svc))

    if (
        "/+cscoe+/" in loc_low
        or "webvpn" in set_cookie_low
        or "x-cstp-version" in headers
        or "cisco" in nmap_low
    ):
        return PlatformFingerprint("vpn_gateway", "Cisco AnyConnect / Secure Client (ASA/FTD)", nmap_ver, "high", _collect_evidence(headers, nmap_svc))

    if (
        "/remote/login" in loc_low
        or "svpn" in set_cookie_low
        or server_low == "xxxxxxxx-xxxxx"
        or "fortinet" in nmap_low
        or "fortigate" in nmap_low
    ):
        return PlatformFingerprint("vpn_gateway", "Fortinet FortiGate SSL-VPN", nmap_ver, "high", _collect_evidence(headers, nmap_svc))

    if "/dana-na/" in loc_low or "dsid=" in set_cookie_low or "ivanti" in nmap_low or "pulse" in nmap_low:
        return PlatformFingerprint("vpn_gateway", "Ivanti Connect Secure (Pulse) VPN", nmap_ver, "high", _collect_evidence(headers, nmap_svc))

    if proto == "dtls":
        return PlatformFingerprint("vpn_gateway", "DTLS VPN Gateway", nmap_ver, "medium", [f"protocol: dtls"])

    # --- 6. Cloud WAFs / CDNs / Managed Edge Gateways ---
    if "cloudflare" in server_low or "cloudflare" in nmap_low or "cf-ray" in headers or any("cloudflare" in h for h in hints):
        return PlatformFingerprint("cdn_waf", "Cloudflare WAF/CDN", "", "high", _collect_evidence(headers, nmap_svc, hints))

    if (
        "cloudfront" in server_low
        or "cloudfront" in nmap_low
        or "cloudfront" in via_low
        or "x-amz-cf-id" in headers
        or "x-amz-cf-pop" in headers
        or any("cloudfront.net" in h for h in hints)
    ):
        return PlatformFingerprint("cdn_waf", "AWS CloudFront", "", "high", _collect_evidence(headers, nmap_svc, hints))

    if "awselb" in server_low or any("elb.amazonaws.com" in h for h in hints) or "x-amzn-requestid" in headers:
        return PlatformFingerprint("cdn_waf", "AWS ALB / API Gateway", server_hdr, "high", _collect_evidence(headers, nmap_svc, hints))

    if (
        "google frontend" in server_low
        or server_low in ("gws", "esf", "gfe", "sffe")
        or "1.1 google" in via_low
        or any(h.endswith((".googleusercontent.com", ".1e100.net", ".run.app", ".appspot.com")) for h in hints)
    ):
        return PlatformFingerprint("cdn_waf", "GCP Cloud Load Balancer / Cloud Armor", server_hdr, "high", _collect_evidence(headers, nmap_svc, hints))

    if (
        "x-azure-ref" in headers
        or "azure" in server_low
        or any(h.endswith((".azurefd.net", ".azureedge.net", ".cloudapp.azure.com")) for h in hints)
    ):
        return PlatformFingerprint("cdn_waf", "Azure Front Door / Application Gateway", server_hdr, "high", _collect_evidence(headers, nmap_svc, hints))

    if "akamai" in server_low or any(k.startswith("x-akamai") for k in headers) or any("akamai" in h for h in hints):
        return PlatformFingerprint("cdn_waf", "Akamai Edge / WAF", server_hdr, "high", _collect_evidence(headers, nmap_svc, hints))

    if "fastly" in server_low or "x-fastly-request-id" in headers or ("x-served-by" in headers and "cache-" in headers.get("x-served-by", "").lower()):
        return PlatformFingerprint("cdn_waf", "Fastly CDN", server_hdr, "high", _collect_evidence(headers, nmap_svc, hints))

    if "x-iinfo" in headers or "imperva" in headers.get("x-cdn", "").lower() or "incapsula" in set_cookie_low:
        return PlatformFingerprint("cdn_waf", "Imperva Cloud WAF", "", "high", _collect_evidence(headers, nmap_svc, hints))

    # --- 7. Self-Hosted Web Servers, Reverse Proxies & ADCs ---
    web_signatures = [
        ("openresty", "OpenResty / Nginx", r"openresty/([0-9.]+)"),
        ("nginx", "Nginx", r"nginx/([0-9.]+)"),
        ("apache", "Apache HTTP Server", r"Apache/([0-9.]+)"),
        ("httpd", "Apache HTTP Server", r"httpd/([0-9.]+)"),
        ("envoy", "Envoy Proxy", r"envoy/([0-9.]+)"),
        ("haproxy", "HAProxy", r"HAProxy/([0-9.]+)"),
        ("caddy", "Caddy", r"Caddy/([0-9.]+)"),
        ("microsoft-iis", "Microsoft IIS", r"Microsoft-IIS/([0-9.]+)"),
        ("traefik", "Traefik", r"Traefik/([0-9.]+)"),
        ("big-ip", "F5 BIG-IP", r"BIG-IP/([0-9.]+)"),
        ("bigip", "F5 BIG-IP", r"BIG-IP/([0-9.]+)"),
        ("litespeed", "LiteSpeed", r"LiteSpeed/([0-9.]+)"),
        ("jetty", "Eclipse Jetty", r"Jetty\(?([0-9.]+)"),
        ("tomcat", "Apache Tomcat", r"Tomcat/([0-9.]+)"),
    ]
    combined = f"{server_hdr} {nmap_prod} {nmap_ver}".strip()
    combined_low = combined.lower()
    for kw, label, ver_re in web_signatures:
        if kw in combined_low or (kw == "big-ip" and "bigipserver" in set_cookie_low):
            ver = _extract_version(combined, ver_re) or nmap_ver
            conf = "high" if kw in server_low or kw in nmap_low else "medium"
            return PlatformFingerprint("web_server", label, ver, conf, _collect_evidence(headers, nmap_svc))

    if server_hdr:
        return PlatformFingerprint("web_server", server_hdr, "", "medium", _collect_evidence(headers, nmap_svc))
    if nmap_prod:
        return PlatformFingerprint("web_server", nmap_prod, nmap_ver, "medium", _collect_evidence(headers, nmap_svc))
    return PlatformFingerprint("unknown", "Unknown TLS Service", "", "low", _collect_evidence(headers, nmap_svc, hints))


def _extract_version(text: str, pattern: str) -> str:
    m = re.search(pattern, text, re.IGNORECASE)
    return m.group(1) if m else ""


def _collect_evidence(
    headers: dict[str, str],
    nmap_svc: NmapServiceInfo | None,
    hints: list[str] | None = None,
) -> list[str]:
    ev: list[str] = []
    for k in ("server", "cf-ray", "x-amz-cf-id", "x-amz-cf-pop", "via", "x-azure-ref", "x-served-by", "x-cdn", "location"):
        if k in headers and headers[k]:
            val = headers[k][:120]
            ev.append(f"HTTP {k}: {val}")
    if nmap_svc and (nmap_svc.product or nmap_svc.name):
        ev.append(f"nmap: {nmap_svc.name} {nmap_svc.product} {nmap_svc.version}".strip())
    if hints:
        ev.append(f"DNS: {', '.join(hints[:2])}")
    return ev[:5]


# ---------------------------------------------------------------------------
# 5. Platform-Specific Remediation Recommendations
# ---------------------------------------------------------------------------


def build_remediation(ep: dict[str, Any], fp: PlatformFingerprint, policy_base: str) -> RemediationAdvice:
    """Generate concrete, platform-tailored PQC remediation guidance for an endpoint."""
    grade = ep.get("grade") or {}
    risk = grade.get("risk") or {}
    level = (risk.get("level") or "unknown").lower()
    kex_status = ((grade.get("kex_hndl") or {}).get("status") or "unknown").lower()
    auth_status = ((grade.get("auth_lifetime") or {}).get("status") or "unknown").lower()
    hyg_status = ((grade.get("classical_hygiene") or {}).get("status") or "unknown").lower()

    priority_map = {
        "critical": "P0-Critical",
        "high": "P1-High",
        "medium": "P2-Medium",
        "low": "P3-Low",
        "unknown": "Info",
    }
    priority = priority_map.get(level, "Info")

    if ep.get("error"):
        err = ep["error"]
        return RemediationAdvice(
            priority="Info",
            platform=fp.platform,
            summary=f"Endpoint scan failed at {err.get('stage')} ({err.get('code')}).",
            steps=[
                "Verify firewall/WAF reachability from the scanner host and re-run pqscout.",
                "If this is an OpenVPN gateway hardened with --tls-auth/--tls-crypt, verify TLS 1.3 and certificate lifetimes from server config.",
            ],
        )

    tls_group = "SecP384r1MLKEM1024" if policy_base == "cnsa2" else "X25519MLKEM768"
    ssh_kex = "mlkem1024nistp384-sha384" if policy_base == "cnsa2" else "mlkem768x25519-sha256"
    ike_kem = "ML-KEM-1024" if policy_base == "cnsa2" else "ML-KEM-768"

    steps: list[str] = []
    plat = fp.platform

    if level == "low" and kex_status == "pass" and auth_status == "pass" and hyg_status == "pass":
        tls_data = ep.get("tls") or {}
        if "TLS 1.2" in (tls_data.get("accepted_versions") or []):
            steps.append(f"{plat}: Hybrid PQC is active on TLS 1.3. Track TLS 1.2 client usage and disable TLS 1.2 once legacy clients are retired.")
        steps.append("Keep certificate lifetimes short (<= 90 days) and automated via ACME so future ML-DSA WebPKI CAs can be adopted seamlessly.")
        return RemediationAdvice(
            priority="P3-Low",
            platform=plat,
            summary="Meets current PQC policy; maintain automated short-lived certificate rotation and plan legacy TLS 1.2 sunset.",
            steps=steps,
        )

    # Platform-specific KEX & TLS/SSH/IKE configuration guidance.
    if plat == "Cloudflare WAF/CDN":
        if kex_status != "pass":
            steps.append("Cloudflare Dashboard -> SSL/TLS -> Edge Certificates: enable 'Post-Quantum Cryptography' (enables X25519MLKEM768 on TLS 1.3 and HTTP/3).")
        if hyg_status != "pass":
            steps.append("Cloudflare Dashboard -> SSL/TLS -> Edge Certificates: set Minimum TLS Version to TLS 1.3 (or TLS 1.2 with TLS 1.3 enabled) and disable legacy ciphers.")
        steps.append("Verify origin-to-Cloudflare connection also supports TLS 1.3 + ML-KEM (Full Strict SSL mode).")

    elif plat == "AWS CloudFront":
        if kex_status != "pass":
            steps.append("AWS CloudFront Distribution -> Settings -> Security policy: upgrade to the latest AWS TLS 1.3 PQC policy supporting X25519MLKEM768.")
        if hyg_status != "pass":
            steps.append("Disable TLS 1.0/1.1/CBC ciphers by selecting a TLSv1.2_2021+ or TLSv1.3 security policy.")

    elif plat == "AWS ALB / API Gateway":
        if kex_status != "pass":
            steps.append("AWS EC2 Load Balancers -> HTTPS Listener -> Security policy: attach a post-quantum TLS 1.3 policy (e.g., ELBSecurityPolicy-TLS13-1-2-PQ-* with X25519MLKEM768).")
        if hyg_status != "pass":
            steps.append("Remove legacy TLS 1.0/1.1 listeners and enforce TLS 1.3 (or TLS 1.2 AEAD + TLS 1.3).")

    elif plat == "GCP Cloud Load Balancer / Cloud Armor":
        if kex_status != "pass" or hyg_status != "pass":
            steps.append("GCP Network Services -> Load Balancing -> SSL Policies: set profile to MODERN or RESTRICTED with min-tls-version=TLS_1_2 or TLS_1_3 (Google Frontend automatically negotiates X25519MLKEM768 on TLS 1.3).")

    elif plat == "Azure Front Door / Application Gateway":
        steps.append("Azure Front Door / App Gateway -> TLS/SSL policy: enforce TLS 1.3 (AppGwSslPolicy20220101S or custom TLS 1.3 policy) and enable Microsoft PQC hybrid key exchange as rolled out on your tier.")

    elif plat in ("Akamai Edge / WAF", "Fastly CDN", "Imperva Cloud WAF"):
        steps.append(f"{plat}: enable TLS 1.3 with hybrid PQC key exchange ({tls_group}) in the edge TLS profile and disable TLS 1.0/1.1 and non-AEAD ciphers.")

    elif plat in ("Nginx", "OpenResty / Nginx"):
        steps.append("Build or upgrade Nginx against OpenSSL 3.5+ (or BoringSSL/AWS-LC) with FIPS 203 ML-KEM support.")
        steps.append(f"Configure ssl_protocols TLSv1.3; (or TLSv1.2 TLSv1.3;) and ssl_ecdh_curve {tls_group}:X25519:prime256v1; with ssl_prefer_server_ciphers off;.")

    elif plat == "Apache HTTP Server":
        steps.append("Upgrade OpenSSL to 3.5+ and Apache httpd/mod_ssl to a release supporting OpenSSL 3.5 hybrid KEM groups.")
        steps.append(f"Set 'SSLProtocol -all +TLSv1.3' (or '+TLSv1.2 +TLSv1.3') and 'SSLOpenSSLConfCmd Groups {tls_group}:X25519:P-256'.")

    elif plat == "HAProxy":
        steps.append("Upgrade HAProxy to 3.2+ linked against OpenSSL 3.5+ or AWS-LC.")
        steps.append(f"Configure global 'ssl-default-bind-options ssl-min-ver TLSv1.3' (or TLSv1.2) and 'ssl-default-bind-curves {tls_group}:X25519:P-256'.")

    elif plat == "Envoy Proxy":
        steps.append("Upgrade Envoy (built on BoringSSL with ML-KEM support) and configure tls_params minimum_protocol_version: TLSv1_3 with ecdh_curves including X25519MLKEM768.")

    elif plat == "Caddy":
        steps.append("Upgrade Caddy to a build compiled with Go 1.24+ / Go 1.26+ (which enables X25519MLKEM768 by default on TLS 1.3) and set protocols tls1.3 (or tls1.2 tls1.3).")

    elif plat == "Microsoft IIS":
        steps.append("Upgrade to Windows Server 2025+ / SymCrypt updates with ML-KEM TLS 1.3 support, enable TLS 1.3 in SCHANNEL, and disable TLS 1.0/1.1/CBC via Group Policy or IIS Crypto.")

    elif plat == "F5 BIG-IP":
        steps.append("Upgrade TMOS to a PQC-capable release supporting TLS 1.3 ML-KEM groups, or front BIG-IP with a PQC-capable edge WAF/CDN while disabling TLS 1.0/1.1 and weak ciphers in the Client SSL profile.")

    elif plat in ("Palo Alto GlobalProtect VPN", "Cisco AnyConnect / Secure Client (ASA/FTD)", "Fortinet FortiGate SSL-VPN", "Ivanti Connect Secure (Pulse) VPN", "DTLS VPN Gateway"):
        steps.append(f"{plat}: upgrade gateway firmware and client software to a release supporting TLS 1.3 / DTLS 1.3 with {tls_group} (or RFC 9370 {ike_kem} for IPsec tunnels).")
        steps.append("Disable TLS 1.0/1.1, DTLS 1.0, and legacy CBC/3DES/SHA1 cipher suites in the VPN SSL/TLS service profile.")

    elif "IPsec" in plat or "strongSwan" in plat:
        if "strongSwan" in plat:
            steps.append(f"strongSwan 6.0+: configure proposals with RFC 9370 hybrid ML-KEM (e.g., aes256gcm16-prfsha384-ecp384-ke1_mlkem768 or ke1_mlkem1024) and disable IKEv1.")
        else:
            steps.append(f"{plat}: enable IKEv2 with RFC 9370 {ike_kem} (or RFC 8784 PPK as an interim mitigation), enforce AES-256-GCM-16 + SHA2-384 + ECP-384, and disable IKEv1, 3DES, SHA1, and MODP-1024.")
        steps.append("Audit IPsec gateway IKE_AUTH certificates out-of-band (encrypted during unauthenticated IKE_SA_INIT) and enforce short validity periods.")

    elif "OpenVPN" in plat:
        steps.append(f"Upgrade OpenVPN to 2.6+/2.7+ linked with OpenSSL 3.5+, set 'tls-version-min 1.3', 'tls-groups {tls_group}:X25519', and enable '--tls-crypt' or '--tls-crypt-v2' for additional symmetric HNDL defense-in-depth.")

    elif plat == "OpenSSH":
        steps.append(f"Upgrade OpenSSH to 9.9p1+ / 10.0p1+ and configure KexAlgorithms to prefer {ssh_kex} (e.g., 'KexAlgorithms {ssh_kex},sntrup761x25519-sha512@openssh.com,curve25519-sha256').")
        if hyg_status != "pass" or auth_status != "pass":
            steps.append("Remove legacy ssh-rsa (SHA-1), CBC ciphers, and SHA-1/MD5 MACs; prefer ssh-ed25519 host keys or short-lived OpenSSH host certificates.")

    elif fp.category == "ssh":
        steps.append(f"{plat}: upgrade to a PQC-capable SSH implementation supporting {ssh_kex}, disable SHA-1 KEX/MACs and CBC ciphers, and rotate legacy RSA < 2048 host keys.")

    elif fp.category in ("mail_starttls", "directory_ftp"):
        if "Postfix" in plat:
            steps.append(f"Postfix (linked with OpenSSL 3.5+): enforce TLS 1.3 ('smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1'), configure 'tls_eecdh_auto_curves = {tls_group}:X25519:P-256', and ensure STARTTLS is always offered.")
        elif "Exim" in plat:
            steps.append(f"Exim (OpenSSL 3.5+): set 'tls_require_ciphers' / 'openssl_options' to disable TLS 1.0/1.1 and enable TLS 1.3 with {tls_group}.")
        else:
            steps.append(f"{plat}: enable STARTTLS with TLS 1.3 + {tls_group} (OpenSSL 3.5+), disable TLS 1.0/1.1/CBC/3DES, and rotate weak or long-lived certificates.")

    else:
        steps.append(f"Enable TLS 1.3 with hybrid PQC key exchange ({tls_group}) on the TLS termination layer (or place behind a PQC-enabled reverse proxy/WAF) and disable legacy TLS 1.0/1.1 and weak ciphers.")

    # Cross-cutting auth / certificate lifetime guidance.
    if auth_status in ("fail", "warn"):
        auth_reasons = (grade.get("auth_lifetime") or {}).get("reasons") or []
        detail = f" ({'; '.join(auth_reasons[:2])})" if auth_reasons else ""
        steps.append(f"Certificate / key remediation{detail}: replace expired, untrusted, weak-key, or post-cutoff certificates with automated short-lived ECDSA P-384/P-256 (or RSA-3072+ for CNSA 2.0) certificates.")

    return RemediationAdvice(
        priority=priority,
        platform=plat,
        summary=risk.get("summary") or "Remediate PQC and cryptographic hygiene gaps.",
        steps=steps,
    )


# ---------------------------------------------------------------------------
# 6. Enriched Report Generation (JSON + Markdown)
# ---------------------------------------------------------------------------


def write_remediation_markdown(
    out_path: Path,
    domain: str,
    policy_name: str,
    ct_count: int,
    live_count: int,
    enriched_endpoints: list[dict[str, Any]],
) -> None:
    risk_counts = Counter((e.get("grade", {}).get("risk", {}).get("level") or "unknown") for e in enriched_endpoints)
    plat_counts = Counter((e.get("platform", {}).get("platform") or "Unknown") for e in enriched_endpoints)

    lines: list[str] = [
        f"# PQC Perimeter Assessment & Remediation Report — `{domain}`",
        "",
        f"- **Generated:** `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
        f"- **Policy:** `{policy_name}`",
        f"- **CT Discovered Hosts:** `{ct_count}` | **DNS Live Hosts:** `{live_count}` | **Scanned Endpoints:** `{len(enriched_endpoints)}`",
        "",
        "## Risk Summary",
        "",
        "| Critical | High | Medium | Low | Unknown |",
        "| ---: | ---: | ---: | ---: | ---: |",
        f"| {risk_counts['critical']} | {risk_counts['high']} | {risk_counts['medium']} | {risk_counts['low']} | {risk_counts['unknown']} |",
        "",
        "## Detected Platforms & Services",
        "",
        "| Platform / Service | Endpoints |",
        "| :--- | ---: |",
    ]
    for plat, cnt in plat_counts.most_common():
        lines.append(f"| {plat} | {cnt} |")

    lines.extend([
        "",
        "## Endpoint Inventory & Platform Remediation",
        "",
        "| Endpoint | Protocol | Platform | Risk | Risk Summary |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])

    priority_order = {"critical": 0, "high": 1, "medium": 2, "unknown": 3, "low": 4}
    sorted_eps = sorted(
        enriched_endpoints,
        key=lambda e: (
            priority_order.get((e.get("grade", {}).get("risk", {}).get("level") or "unknown"), 9),
            -(e.get("grade", {}).get("risk", {}).get("score") or -1),
            e.get("target", {}).get("host", ""),
        ),
    )

    for ep in sorted_eps:
        tgt = ep.get("target") or {}
        host = tgt.get("host", "")
        port = tgt.get("port", "")
        sni = tgt.get("sni", "")
        ep_label = f"{host}:{port}" + (f" ({sni})" if sni and sni != host else "")
        proto = tgt.get("protocol", "")
        fp = ep.get("platform") or {}
        plat_label = fp.get("platform", "Unknown")
        if fp.get("version"):
            plat_label = f"{plat_label} {fp['version']}"
        risk = (ep.get("grade") or {}).get("risk") or {}
        score = risk.get("score", -1)
        lvl = (risk.get("level") or "unknown").upper()
        badge = "UNKNOWN" if score < 0 or lvl == "UNKNOWN" else f"{lvl} ({score}/100)"
        summary = (risk.get("summary") or "").replace("|", r"\|").replace("\n", " ")
        lines.append(f"| {ep_label} | {proto} | {plat_label} | {badge} | {summary} |")

    lines.extend(["", "## Actionable Remediation Plan (Grouped by Platform)", ""])
    by_platform: dict[str, list[dict[str, Any]]] = {}
    for ep in sorted_eps:
        lvl = (ep.get("grade", {}).get("risk", {}).get("level") or "unknown").lower()
        if lvl == "low":
            continue
        plat = (ep.get("platform") or {}).get("platform") or "Unknown"
        by_platform.setdefault(plat, []).append(ep)

    if not by_platform:
        lines.append("All scanned endpoints are rated **LOW** risk under the active policy.")
    else:
        for plat, eps in by_platform.items():
            lines.append(f"### {plat} ({len(eps)} endpoint(s))")
            lines.append("")
            seen_steps: list[str] = []
            affected: list[str] = []
            for ep in eps:
                tgt = ep.get("target") or {}
                sni = tgt.get("sni") or tgt.get("host")
                risk = (ep.get("grade") or {}).get("risk") or {}
                affected.append(f"`{tgt.get('protocol')}://{sni}:{tgt.get('port')}` ({(risk.get('level') or 'unknown').upper()} {risk.get('score', -1)}/100)")
                for step in (ep.get("remediation") or {}).get("steps") or []:
                    if step not in seen_steps:
                        seen_steps.append(step)
            lines.append("**Affected endpoints:** " + ", ".join(affected[:25]) + (f" (+{len(affected)-25} more)" if len(affected) > 25 else ""))
            lines.append("")
            lines.append("**Recommended remediation:**")
            for step in seen_steps:
                lines.append(f"- {step}")
            lines.append("")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Main CLI Orchestration
# ---------------------------------------------------------------------------


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Discover perimeter hosts via CT (crt.sh), run targeted nmap + pqscout, fingerprint platforms, and generate remediation guidance."
    )
    ap.add_argument("domain", help="Target root domain (e.g., example.com)")
    ap.add_argument("--out-dir", default="", help="Output directory (default: ./pqc-audit-<domain>)")
    ap.add_argument("--pqscout", default="", help="Path to pqscout binary (auto-detected if omitted)")
    ap.add_argument("--policy", default="nist", choices=["nist", "cnsa2", "bsi-anssi"], help="pqscout policy profile")
    ap.add_argument("--policy-file", default="", help="Optional custom YAML/JSON policy override file")
    ap.add_argument("--ca-bundle", default="", help="Optional custom PEM CA bundle")
    ap.add_argument("--concurrency", type=int, default=64, help="pqscout concurrency (default: 64)")
    ap.add_argument("--timeout", default="4s", help="pqscout per-probe timeout (default: 4s)")
    ap.add_argument("--per-host-delay", default="15ms", help="pqscout per-IP probe delay (default: 15ms)")
    ap.add_argument("--max-hosts", type=int, default=0, help="Optional cap on resolved hosts passed to nmap (0 = unlimited)")
    ap.add_argument("--include-private-ips", action="store_true", help="Include RFC1918/private/loopback IPs (skipped by default for external perimeter scans)")
    ap.add_argument("--include-udp", action="store_true", help="Also scan UDP 443,500,1194,4500 in nmap (requires root)")
    ap.add_argument("--no-quic", action="store_true", help="Do not automatically probe quic://<host> for open HTTPS/443 endpoints")
    ap.add_argument("--skip-http-fingerprint", action="store_true", help="Skip non-intrusive HTTPS HEAD / platform fingerprinting")
    ap.add_argument(
        "--ct-source",
        default="auto",
        choices=["auto", "subfinder", "certspotter", "crtsh", "urlscan", "rapiddns", "hackertarget", "all"],
        help="Subdomain/CT discovery source (default: auto -> subfinder if installed, else parallel HTTP CT/passive merge)",
    )
    ap.add_argument("--ct-file", default="", help="Use local crt.sh/certspotter JSON or newline host list instead of live CT queries")
    ap.add_argument("--nmap-xml", default="", help="Reuse existing nmap -oX XML file instead of running nmap")
    ap.add_argument("--pqscout-json", default="", help="Reuse existing pqscout.json to run fingerprinting + remediation only")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    domain = args.domain.strip().lower().rstrip(".")
    out_dir = Path(args.out_dir or f"pqc-audit-{domain}")
    out_dir.mkdir(parents=True, exist_ok=True)

    ct_hosts_path = out_dir / "ct-hosts.txt"
    live_hosts_path = out_dir / "live-hosts.txt"
    unique_ips_path = out_dir / "unique-ips.txt"
    nmap_xml_path = Path(args.nmap_xml) if args.nmap_xml else (out_dir / "nmap.xml")
    pqscout_targets_path = out_dir / "pqscout-targets.txt"
    pqscout_json_path = Path(args.pqscout_json) if args.pqscout_json else (out_dir / "pqscout.json")
    pqscout_md_path = out_dir / "pqscout.md"
    remediation_json_path = out_dir / "remediation.json"
    remediation_md_path = out_dir / "remediation.md"

    ct_hosts: list[str] = []
    live_map: dict[str, list[str]] = {}

    # Step 1: Certificate Transparency discovery & bulk DNS filtering (unless reusing nmap XML / pqscout JSON).
    if not args.nmap_xml and not args.pqscout_json:
        if args.ct_file:
            print(f"[ct] loading hosts from {args.ct_file}...", file=sys.stderr)
            ct_hosts = parse_ct_entries(Path(args.ct_file).read_text(encoding="utf-8"), domain)
        else:
            ct_hosts = fetch_ct_subdomains(domain, source=args.ct_source)
        ct_hosts_path.write_text("\n".join(ct_hosts) + ("\n" if ct_hosts else ""), encoding="utf-8")
        print(f"[ct] discovered {len(ct_hosts)} unique hostname(s) -> {ct_hosts_path}", file=sys.stderr)

        if not ct_hosts:
            print("[ct] no valid hostnames found; exiting.", file=sys.stderr)
            return 1

        live_map = filter_live_hosts(
            ct_hosts,
            hosts_file=ct_hosts_path,
            include_private_ips=args.include_private_ips,
        )
        live_list = list(live_map.keys())
        if args.max_hosts > 0 and len(live_list) > args.max_hosts:
            print(f"[dns] capping live hosts from {len(live_list)} to --max-hosts {args.max_hosts}", file=sys.stderr)
            live_list = live_list[: args.max_hosts]
            live_map = {h: live_map[h] for h in live_list}
        live_hosts_path.write_text("\n".join(live_list) + ("\n" if live_list else ""), encoding="utf-8")

        # Deduplicate to unique IPv4 addresses for nmap (nmap cannot mix IPv4 & IPv6 in one -iL scan).
        unique_ips = sorted({ip for ips in live_map.values() for ip in ips if ":" not in ip})
        if not unique_ips:
            unique_ips = sorted({ip for ips in live_map.values() for ip in ips})
        unique_ips_path.write_text("\n".join(unique_ips) + ("\n" if unique_ips else ""), encoding="utf-8")
        print(
            f"[dns] {len(live_list)} live host(s) across {len(unique_ips)} unique IP(s) -> {live_hosts_path}, {unique_ips_path}",
            file=sys.stderr,
        )

        if not unique_ips:
            print("[dns] no resolvable public IPs found; exiting.", file=sys.stderr)
            return 1

        # Step 2: Targeted nmap scan strictly on unique IPs and PQC-relevant ports.
        run_nmap(unique_ips_path, nmap_xml_path, include_udp=args.include_udp)

    # Parse nmap XML service metadata (if available).
    nmap_services: dict[tuple[str, int, str], NmapServiceInfo] = {}
    https_candidates: list[tuple[str, int, str]] = []
    if nmap_xml_path.exists():
        nmap_services, https_candidates = parse_nmap_services(nmap_xml_path)
        print(f"[nmap] parsed {len(nmap_services)} service entries from {nmap_xml_path}", file=sys.stderr)

    # Step 3: Run pqscout on expanded virtual-host targets (or directly on external --nmap-xml).
    if not args.pqscout_json:
        pqscout_bin = find_pqscout(args.pqscout)
        if live_map:
            expanded = build_targets_from_nmap_and_dns(nmap_services, live_map, probe_quic=not args.no_quic)
            if not expanded:
                print("[pqscout] no open PQC-relevant ports found in nmap results; exiting.", file=sys.stderr)
                return 0
            pqscout_targets_path.write_text("\n".join(expanded) + "\n", encoding="utf-8")
            print(f"[pqscout] expanded {len(expanded)} endpoint target(s) -> {pqscout_targets_path}", file=sys.stderr)
            run_pqscout(
                pqscout_bin=pqscout_bin,
                nmap_xml=None,
                targets_file=pqscout_targets_path,
                json_out=pqscout_json_path,
                md_out=pqscout_md_path,
                policy=args.policy,
                policy_file=args.policy_file,
                ca_bundle=args.ca_bundle,
                concurrency=args.concurrency,
                timeout=args.timeout,
                per_host_delay=args.per_host_delay,
            )
        else:
            extra_targets: Path | None = None
            if not args.no_quic and https_candidates:
                quic_lines = sorted({f"quic://{h}:{p}" for h, p, _ in https_candidates if p == 443})
                if quic_lines:
                    pqscout_targets_path.write_text("\n".join(quic_lines) + "\n", encoding="utf-8")
                    extra_targets = pqscout_targets_path
                    print(f"[pqscout] queued {len(quic_lines)} QUIC/HTTP3 target(s) alongside nmap XML", file=sys.stderr)

            run_pqscout(
                pqscout_bin=pqscout_bin,
                nmap_xml=nmap_xml_path,
                targets_file=extra_targets,
                json_out=pqscout_json_path,
                md_out=pqscout_md_path,
                policy=args.policy,
                policy_file=args.policy_file,
                ca_bundle=args.ca_bundle,
                concurrency=args.concurrency,
                timeout=args.timeout,
                per_host_delay=args.per_host_delay,
            )

    # Step 4: Load pqscout.json & fingerprint platforms concurrently.
    report = json.loads(pqscout_json_path.read_text(encoding="utf-8"))
    endpoints: list[dict[str, Any]] = report.get("endpoints") or []
    policy_base = (report.get("scan_metadata") or {}).get("policy_base") or args.policy
    policy_name = (report.get("scan_metadata") or {}).get("policy_name") or args.policy

    def enrich_one(ep: dict[str, Any]) -> dict[str, Any]:
        tgt = ep.get("target") or {}
        host = tgt.get("host", "")
        port = int(tgt.get("port") or 0)
        sni = tgt.get("sni", "")
        proto = (tgt.get("protocol") or "").lower()
        resolved_ip = ep.get("resolved_ip") or ""

        net_proto = "udp" if proto in ("ike", "ike-natt", "quic", "dtls", "openvpn") else "tcp"
        nmap_svc = (
            nmap_services.get((resolved_ip, port, net_proto))
            or nmap_services.get((host, port, net_proto))
            or nmap_services.get((sni, port, net_proto))
        )
        if nmap_svc is None and proto == "quic":
            nmap_svc = (
                nmap_services.get((resolved_ip, port, "tcp"))
                or nmap_services.get((host, port, "tcp"))
                or nmap_services.get((sni, port, "tcp"))
            )

        http_headers: dict[str, str] = {}
        if not args.skip_http_fingerprint and ep.get("error") is None and proto in ("tls", "quic"):
            _, http_headers, _ = probe_http_headers(resolved_ip or host, port, sni or host)

        # Fast-path fingerprint from HTTP headers + nmap before doing potentially slow reverse DNS PTR.
        fp = fingerprint_endpoint(ep, nmap_svc, http_headers, [sni or host])
        if fp.confidence != "high" and resolved_ip:
            dns_hints = lookup_ptr_and_cname(resolved_ip, sni or host)
            fp = fingerprint_endpoint(ep, nmap_svc, http_headers, dns_hints)
        rem = build_remediation(ep, fp, policy_base)

        enriched = dict(ep)
        enriched["platform"] = asdict(fp)
        enriched["remediation"] = asdict(rem)
        return enriched

    print(f"[fingerprint] identifying platforms & building remediation for {len(endpoints)} endpoint(s)...", file=sys.stderr)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(1, len(endpoints)))) as pool:
        enriched_endpoints = list(pool.map(enrich_one, endpoints))

    # Step 5: Write enriched JSON and Markdown remediation reports.
    enriched_report = dict(report)
    enriched_report["endpoints"] = enriched_endpoints
    remediation_json_path.write_text(json.dumps(enriched_report, indent=2) + "\n", encoding="utf-8")
    write_remediation_markdown(
        out_path=remediation_md_path,
        domain=domain,
        policy_name=policy_name,
        ct_count=len(ct_hosts),
        live_count=len(live_map),
        enriched_endpoints=enriched_endpoints,
    )

    print(f"[done] remediation report: {remediation_md_path}", file=sys.stderr)
    print(f"[done] enriched JSON:      {remediation_json_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
