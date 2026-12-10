#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "perimeter-assess.py"
SPEC = importlib.util.spec_from_file_location("perimeter_assess", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
import sys
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


class TestPerimeterAssess(unittest.TestCase):
    def test_parse_ct_entries_json_and_text(self) -> None:
        raw_json = json.dumps([
            {"common_name": "*.Example.COM", "name_value": "www.example.com\napi.example.com\n*.sub.example.com"},
            {"common_name": "evil-example.com", "name_value": "other.org\nuser@example.com\nvpn.example.com."},
        ])
        got = MOD.parse_ct_entries(raw_json, "example.com")
        self.assertEqual(got, ["api.example.com", "example.com", "sub.example.com", "vpn.example.com", "www.example.com"])

        got_txt = MOD.parse_ct_entries("*.a.example.com\nb.example.com\nnotexample.com\n", "example.com")
        self.assertEqual(got_txt, ["a.example.com", "b.example.com"])

        certspotter_json = json.dumps([
            {"dns_names": ["*.cdn.example.com", "mail.example.com", "unrelated.net"]},
        ])
        self.assertEqual(MOD.parse_ct_entries(certspotter_json, "example.com"), ["cdn.example.com", "mail.example.com"])

        ht_csv = "www.example.com,93.184.216.34\napi.example.com,93.184.216.35\nother.com,1.2.3.4\n"
        self.assertEqual(MOD.parse_ct_entries(ht_csv, "example.com"), ["api.example.com", "www.example.com"])

        urlscan_json = json.dumps({"results": [{"page": {"domain": "edge.example.com"}, "task": {"domain": "other.org"}}]})
        self.assertEqual(MOD.parse_ct_entries(urlscan_json, "example.com"), ["edge.example.com"])

        rapiddns_html = "<html><body><td>portal.example.com</td><td>vpn.example.com</td></body></html>"
        self.assertEqual(MOD.parse_ct_entries(rapiddns_html, "example.com"), ["portal.example.com", "vpn.example.com"])

    def test_parse_nmap_services(self) -> None:
        xml_text = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="203.0.113.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.com" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.27.3" tunnel="ssl"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1"/></port>
      <port protocol="tcp" portid="25"><state state="open"/><service name="smtp" product="Postfix smtpd"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
    </ports>
  </host>
</nmaprun>"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "scan.xml"
            p.write_text(xml_text, encoding="utf-8")
            svc_map, https_cands = MOD.parse_nmap_services(p)

        self.assertEqual(svc_map[("203.0.113.10", 443, "tcp")].product, "nginx")
        self.assertEqual(svc_map[("app.example.com", 22, "tcp")].product, "OpenSSH")
        self.assertEqual(svc_map[("203.0.113.10", 25, "tcp")].product, "Postfix smtpd")
        self.assertNotIn(("203.0.113.10", 80, "tcp"), svc_map)
        self.assertEqual(https_cands, [("app.example.com", 443, "203.0.113.10")])

    def test_platform_fingerprinting_matrix(self) -> None:
        cases = [
            (
                {"target": {"protocol": "tls"}},
                None,
                {"server": "cloudflare", "cf-ray": "9123456-FRA"},
                [],
                "Cloudflare WAF/CDN",
            ),
            (
                {"target": {"protocol": "tls"}},
                None,
                {"via": "1.1 abc.cloudfront.net (CloudFront)", "x-amz-cf-id": "xyz"},
                [],
                "AWS CloudFront",
            ),
            (
                {"target": {"protocol": "tls"}},
                None,
                {"server": "awselb/2.0"},
                [],
                "AWS ALB / API Gateway",
            ),
            (
                {"target": {"protocol": "tls"}},
                None,
                {"server": "Google Frontend", "via": "1.1 google"},
                [],
                "GCP Cloud Load Balancer / Cloud Armor",
            ),
            (
                {"target": {"protocol": "tls"}},
                None,
                {"x-azure-ref": "0abc123"},
                [],
                "Azure Front Door / Application Gateway",
            ),
            (
                {"target": {"protocol": "tls"}},
                MOD.NmapServiceInfo("tcp", 443, "https", "nginx", "1.26.2"),
                {"server": "nginx/1.26.2"},
                [],
                "Nginx",
            ),
            (
                {"target": {"protocol": "tls"}},
                MOD.NmapServiceInfo("tcp", 443, "https", "Apache httpd", "2.4.62"),
                {"server": "Apache/2.4.62 (Ubuntu)"},
                [],
                "Apache HTTP Server",
            ),
            (
                {"target": {"protocol": "tls"}},
                None,
                {"location": "https://vpn.example.com/global-protect/login.esp"},
                [],
                "Palo Alto GlobalProtect VPN",
            ),
            (
                {"target": {"protocol": "tls"}},
                None,
                {"set-cookie": "webvpncontext=00@def"},
                [],
                "Cisco AnyConnect / Secure Client (ASA/FTD)",
            ),
            (
                {"target": {"protocol": "tls"}},
                None,
                {"server": "xxxxxxxx-xxxxx", "location": "/remote/login"},
                [],
                "Fortinet FortiGate SSL-VPN",
            ),
            (
                {"target": {"protocol": "ssh"}, "ssh": {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"}},
                None,
                {},
                [],
                "OpenSSH",
            ),
            (
                {"target": {"protocol": "smtp"}},
                MOD.NmapServiceInfo("tcp", 25, "smtp", "Postfix smtpd"),
                {},
                [],
                "Postfix (SMTP STARTTLS)",
            ),
            (
                {"target": {"protocol": "ike"}, "ike": {"vendor_ids": ["strongSwan"]}},
                None,
                {},
                [],
                "strongSwan IPsec",
            ),
            (
                {"target": {"protocol": "openvpn"}},
                None,
                {},
                [],
                "OpenVPN (OPENVPN)",
            ),
        ]
        for ep, svc, hdrs, hints, want_plat in cases:
            fp = MOD.fingerprint_endpoint(ep, svc, hdrs, hints)
            self.assertEqual(fp.platform, want_plat, f"failed for {want_plat}: got {fp}")

    def test_remediation_and_end_to_end_report_generation(self) -> None:
        sample_report = {
            "schema_version": "1.0",
            "scan_metadata": {"policy_name": "cnsa2", "policy_base": "cnsa2", "tool_version": "v0.2.0"},
            "summary": {"total": 2, "errored": 0, "truncated": 0},
            "endpoints": [
                {
                    "target": {"host": "203.0.113.10", "port": 443, "protocol": "tls", "sni": "app.example.com"},
                    "resolved_ip": "203.0.113.10",
                    "tls": {"accepted_versions": ["TLS 1.2"]},
                    "grade": {
                        "overall": "fail",
                        "risk": {"score": 85, "level": "critical", "summary": "No PQC KEX; TLS 1.2 only."},
                        "kex_hndl": {"status": "fail"},
                        "auth_lifetime": {"status": "warn", "reasons": ["cert expires 2031-01-01"]},
                        "classical_hygiene": {"status": "fail"},
                    },
                },
                {
                    "target": {"host": "203.0.113.10", "port": 22, "protocol": "ssh"},
                    "resolved_ip": "203.0.113.10",
                    "ssh": {"banner": "SSH-2.0-OpenSSH_8.9p1"},
                    "grade": {
                        "overall": "fail",
                        "risk": {"score": 55, "level": "high", "summary": "No PQC SSH KEX."},
                        "kex_hndl": {"status": "fail"},
                        "auth_lifetime": {"status": "pass"},
                        "classical_hygiene": {"status": "pass"},
                    },
                },
            ],
        }
        nmap_xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="203.0.113.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.com" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
    </ports>
  </host>
</nmaprun>"""

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            in_json = Path(td) / "pqscout.json"
            in_xml = Path(td) / "nmap.xml"
            in_json.write_text(json.dumps(sample_report), encoding="utf-8")
            in_xml.write_text(nmap_xml, encoding="utf-8")

            rc = MOD.main([
                "example.com",
                "--out-dir", str(out_dir),
                "--nmap-xml", str(in_xml),
                "--pqscout-json", str(in_json),
                "--skip-http-fingerprint",
            ])
            self.assertEqual(rc, 0)

            rem_md = (out_dir / "remediation.md").read_text(encoding="utf-8")
            self.assertIn("Nginx 1.24.0", rem_md)
            self.assertIn("OpenSSH 8.9p1", rem_md)
            self.assertIn("SecP384r1MLKEM1024", rem_md)
            self.assertIn("mlkem1024nistp384-sha384", rem_md)

            rem_json = json.loads((out_dir / "remediation.json").read_text(encoding="utf-8"))
            self.assertEqual(len(rem_json["endpoints"]), 2)
            self.assertEqual(rem_json["endpoints"][0]["platform"]["platform"], "Nginx")
            self.assertEqual(rem_json["endpoints"][0]["remediation"]["priority"], "P0-Critical")
            self.assertEqual(rem_json["endpoints"][1]["platform"]["platform"], "OpenSSH")

    def test_dnsx_parser_and_unique_ip_target_expansion(self) -> None:
        raw_dnsx = "\n".join([
            json.dumps({"host": "a.example.com", "a": ["93.184.216.34", "10.0.0.5"]}),
            json.dumps({"host": "b.example.com", "a": ["93.184.216.34"]}),
            json.dumps({"host": "internal.example.com", "a": ["192.168.1.10"]}),
            json.dumps({"host": "v6.example.com", "aaaa": ["2606:4700:10::1"]}),
        ])
        live = MOD.parse_dnsx_jsonl(raw_dnsx, include_private_ips=False)
        self.assertEqual(live, {
            "a.example.com": ["93.184.216.34"],
            "b.example.com": ["93.184.216.34"],
            "v6.example.com": ["2606:4700:10::1"],
        })

        nmap_svcs = {
            ("93.184.216.34", 443, "tcp"): MOD.NmapServiceInfo("tcp", 443, "https", "nginx", "1.27", tunnel="ssl"),
            ("93.184.216.34", 22, "tcp"): MOD.NmapServiceInfo("tcp", 22, "ssh", "OpenSSH", "9.6"),
            ("2606:4700:10::1", 443, "tcp"): MOD.NmapServiceInfo("tcp", 443, "https", "Cloudflare"),
        }
        targets = MOD.build_targets_from_nmap_and_dns(nmap_svcs, live, probe_quic=True)
        self.assertEqual(targets, [
            "quic://a.example.com:443",
            "quic://b.example.com:443",
            "quic://v6.example.com:443",
            "ssh://93.184.216.34:22",
            "tls://93.184.216.34:443?sni=a.example.com",
            "tls://93.184.216.34:443?sni=b.example.com",
            "tls://[2606:4700:10::1]:443?sni=v6.example.com",
        ])


if __name__ == "__main__":
    unittest.main()
