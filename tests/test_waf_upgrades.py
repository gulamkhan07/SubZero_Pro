import os
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app
from enumerator.cli import build_parser, main
from enumerator.http_prober import probe_hosts
from enumerator.intelligence.asn_rdap import AsnRdapService, _extract_rdap_org
from enumerator.intelligence.config import IntelligenceConfig
from enumerator.intelligence.registry import PROVIDER_REGISTRY
from enumerator.ip_intel import (
    analyze_domain_dns_waf_signals,
    classify_cname,
    detect_waf_from_http,
    inspect_ip_waf,
    inspect_ips_waf,
    match_waf_from_tls,
    probe_waf_trigger_differential,
)
from enumerator.tls_scraper import extract_cert_intel_from_der


def _der_tlv(tag: int, content: bytes) -> bytes:
    """Minimal ASN.1 DER TLV builder for constructing synthetic test X.509 certs."""
    n = len(content)
    if n < 0x80:
        len_bytes = bytes([n])
    elif n < 0x100:
        len_bytes = bytes([0x81, n])
    else:
        len_bytes = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + len_bytes + content


def _der_rdn(oid_bytes: bytes, value: str) -> bytes:
    atv = _der_tlv(0x30, _der_tlv(0x06, oid_bytes) + _der_tlv(0x0C, value.encode("utf-8")))
    return _der_tlv(0x31, atv)


def _build_synthetic_cert_der(issuer_org: str, issuer_cn: str, subject_org: str, subject_cn: str, san: str) -> bytes:
    issuer_name = _der_tlv(0x30, _der_rdn(b"\x55\x04\x0a", issuer_org) + _der_rdn(b"\x55\x04\x03", issuer_cn))
    subject_name = _der_tlv(0x30, _der_rdn(b"\x55\x04\x0a", subject_org) + _der_rdn(b"\x55\x04\x03", subject_cn))
    general_names = _der_tlv(0x30, _der_tlv(0x82, san.encode("ascii")))
    san_ext = _der_tlv(0x30, _der_tlv(0x06, b"\x55\x1d\x11") + _der_tlv(0x04, general_names))
    exts = _der_tlv(0xA3, _der_tlv(0x30, san_ext))
    tbs = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
        + _der_tlv(0x02, b"\x01")
        + _der_tlv(0x30, b"\x05\x00")
        + issuer_name
        + _der_tlv(0x30, b"")
        + subject_name
        + _der_tlv(0x30, b"")
        + exts,
    )
    return _der_tlv(0x30, tbs + _der_tlv(0x30, b"") + _der_tlv(0x03, b"\x00"))


class TestWafUpgrades(unittest.TestCase):
    def test_modern_waf_registry_and_http_signatures(self):
        expected_providers = (
            "Fastly Next-Gen WAF",
            "Tencent EdgeOne WAF",
            "Gcore CDN / WAF",
            "Bunny Shield WAF",
            "SafeLine WAF",
            "Coraza WAF",
            "NAXSI WAF",
        )
        for name in expected_providers:
            self.assertIn(name, PROVIDER_REGISTRY)

        cases = [
            ({"x-sigsci-edgemodule": "nginx", "x-sigsci-requestid": "req-1"}, "", 406, "Fastly Next-Gen WAF"),
            ({"eo-log-uuid": "1234", "server": "edgeone"}, "", 403, "Tencent EdgeOne WAF"),
            ({"x-id-fe": "gcore-1", "server": "gcore"}, "", 200, "Gcore CDN / WAF"),
            ({"cdn-shield": "active"}, "Blocked by Bunny Shield", 403, "Bunny Shield WAF"),
            ({"x-sl-waf": "blocked"}, "Chaitin SafeLine", 403, "SafeLine WAF"),
            ({"x-coraza-id": "rule-942"}, "Blocked by Coraza WAF", 403, "Coraza WAF"),
            ({"x-naxsi-sig": "1000"}, "Blocked by NAXSI", 403, "NAXSI WAF"),
            ({"nel": '{"report_to":"cf-nel","success_fraction":0.01,"max_age":604800}', "report-to": '{"endpoints":[{"url":"https://a.nel.cloudflare.com/report/v4"}]}'}, "", 200, "Cloudflare WAF"),
            ({}, "Error 1003: Direct IP access not allowed | Cloudflare", 403, "Cloudflare WAF"),
        ]
        for hdrs, body, code, expected in cases:
            res = detect_waf_from_http(hdrs, body, code)
            self.assertIsNotNone(res, f"Failed to detect {expected}")
            self.assertEqual(res["waf_provider"], expected)

    def test_tls_der_cert_extraction_and_waf_match(self):
        der = _build_synthetic_cert_der(
            issuer_org="Cloudflare, Inc.",
            issuer_cn="Cloudflare Inc ECC CA-3",
            subject_org="Cloudflare, Inc.",
            subject_cn="sni.cloudflaressl.com",
            san="edge.example.com",
        )
        intel = extract_cert_intel_from_der(der)
        self.assertEqual(intel["issuer_org"], "Cloudflare, Inc.")
        self.assertEqual(intel["subject_cn"], "sni.cloudflaressl.com")
        self.assertIn("edge.example.com", intel["sans"])

        tls_hit = match_waf_from_tls(intel)
        self.assertIsNotNone(tls_hit)
        self.assertEqual(tls_hit["waf_provider"], "Cloudflare WAF")

        # Empty HTTP headers still infer Cloudflare WAF via TLS certificate metadata
        combined = detect_waf_from_http({"Server": "custom-hidden"}, "<html>OK</html>", 200, tls_info=intel)
        self.assertIsNotNone(combined)
        self.assertEqual(combined["waf_provider"], "Cloudflare WAF")

    @patch("requests.get")
    def test_differential_waf_trigger_for_ip_and_prober(self, mock_req_get):
        clean_resp = Mock(status_code=200, url="https://203.0.113.5", headers={"Server": "nginx"}, history=[])
        clean_resp.iter_content.return_value = iter([b"<html><title>Portal</title></html>"])
        trig_resp = Mock(status_code=403, headers={"Server": "nginx"})
        trig_resp.iter_content.return_value = iter([b"<html><body>Request blocked: Web Application Firewall</body></html>"])

        # 1. Direct helper test
        mock_req_get.return_value = trig_resp
        hit = probe_waf_trigger_differential("https://example.com", baseline_status=200, baseline_body="<html>Portal</html>")
        self.assertIsNotNone(hit)
        self.assertEqual(hit["waf_provider"], "Inline / Generic WAF")
        self.assertEqual(hit["trigger_status"], 403)

        # 2. HTTP Prober uses differential trigger when waf_trigger=True
        clean_resp.iter_content.return_value = iter([b"<html><title>Portal</title></html>"])
        trig_resp.iter_content.return_value = iter([b"<html><body>Request blocked: Web Application Firewall</body></html>"])
        mock_req_get.side_effect = [clean_resp, trig_resp]
        with patch("enumerator.http_prober._resolve_host_ip", return_value="93.184.216.34"), \
             patch("enumerator.intelligence.asn_rdap.GLOBAL_ASN_RDAP.lookup_ip_intel", return_value={"asn": None, "asn_org": "", "country_code": "", "rdap_org": "", "asn_providers": [], "status": "unavailable"}):
            probed = probe_hosts(["silent-waf.example.com"], waf_trigger=True, timeout=1.0)
        self.assertEqual(len(probed), 1)
        self.assertTrue(probed[0]["waf_detected"])
        self.assertEqual(probed[0]["waf_provider"], "Inline / Generic WAF")

        # 3. IP WAF Detector also triggers on waf_trigger=True
        clean_ip_resp = Mock(status_code=200, headers={"Server": "nginx"})
        clean_ip_resp.iter_content.return_value = iter([b"<html><title>App</title></html>"])
        trig_ip_resp = Mock(status_code=406, headers={"x-sigsci-edgemodule": "nginx"})
        trig_ip_resp.iter_content.return_value = iter([b"Not Acceptable"])
        mock_req_get.side_effect = [clean_ip_resp, trig_ip_resp]
        with patch("enumerator.tls_scraper.inspect_host_tls_cert", return_value={"issuer_cn": "", "issuer_org": "", "subject_cn": "", "subject_org": "", "sans": []}):
            ip_res = inspect_ip_waf("93.184.216.34", active_probe=True, waf_trigger=True, include_passive_enrich=False, live_asn=False)
        self.assertEqual(ip_res["verdict"], "waf_cdn")
        self.assertEqual(ip_res["waf_provider"], "Fastly Next-Gen WAF")
        self.assertEqual(ip_res["http_probe"]["trigger_status"], 406)

    def test_live_rdap_extraction_and_origin_bypass_verify_batch(self):
        rdap_json = {
            "name": "AMAZON-02",
            "handle": "NET-34-192-0-0-1",
            "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Amazon Technologies Inc."]]]}],
        }
        self.assertEqual(_extract_rdap_org(rdap_json), "Amazon Technologies Inc. (AMAZON-02)")

        mock_session = Mock()
        mock_resp = Mock(status_code=200)
        mock_resp.json.return_value = rdap_json
        mock_session.get.return_value = mock_resp

        svc = AsnRdapService(config=IntelligenceConfig(enable_asn_enrichment=False, enable_rdap_enrichment=True), session=mock_session)
        rdap_info = svc.lookup_ip_intel("34.205.12.5", allow_network=True, allow_rdap=True)
        self.assertEqual(rdap_info["rdap_org"], "Amazon Technologies Inc. (AMAZON-02)")

        # Origin bypass verification runs once per baseline and skips CDN IPs
        with patch("enumerator.origin_verifier.get_target_baseline", return_value={"domain": "app.example.com", "title": "Customer Portal", "status_code": 200}) as mock_base, \
             patch("enumerator.origin_verifier.verify_single_origin_ip", return_value={"ip": "34.205.12.5", "is_confirmed_origin": True, "origin_state": "confirmed", "evidence": "HTML Title exactly matches target baseline"}) as mock_ver, \
             patch("enumerator.ip_intel._probe_ip_http_and_tls", return_value=(None, {"probed": True, "reachable": True, "proto": "https", "status_code": 200, "server": "nginx", "title": "Customer Portal"}, [], {})):
            batch = inspect_ips_waf(
                ["104.21.5.12", "34.205.12.5"],
                active_probe=True,
                verify_origin=True,
                host_header="app.example.com",
                include_passive_enrich=False,
                live_asn=False,
            )
        mock_base.assert_called_once()
        mock_ver.assert_called_once()
        self.assertEqual(batch["confirmed_origin_count"], 1)
        by_ip = {r["ip"]: r for r in batch["results"]}
        self.assertFalse(by_ip["104.21.5.12"]["is_confirmed_origin"])
        self.assertTrue(by_ip["34.205.12.5"]["is_confirmed_origin"])
        self.assertIn("CONFIRMED WAF BYPASS", by_ip["34.205.12.5"]["verdict_label"])

    def test_dns_ns_spf_mx_passive_intel_and_api_ui_cli(self):
        apex_records = [
            {"type": "NS", "value": "anna.ns.cloudflare.com"},
            {"type": "TXT", "value": "v=spf1 ip4:34.205.12.5 ip4:198.51.100.0/22 include:_spf.google.com ~all"},
            {"type": "MX", "value": "aspmx.l.google.com"},
            {"type": "MX", "value": "mail.target.com"},
        ]

        def fake_resolve(host, specific_resolver=None):
            if host == "mail.target.com":
                return {"status": "resolved", "ips": ["52.10.20.30"]}
            return {"status": "unresolved", "ips": []}

        with patch("enumerator.dns_resolver.check_domain_multi_resolver", side_effect=fake_resolve):
            dns_report = analyze_domain_dns_waf_signals(apex_records, domain="target.com", resolve_mx=True, live_asn=False)

        self.assertIn("Cloudflare WAF", dns_report["ns_waf_providers"])
        leaks = {c["ip"]: c for c in dns_report["origin_leak_candidates"]}
        self.assertIn("34.205.12.5", leaks)
        self.assertIn("52.10.20.30", leaks)
        self.assertTrue(any("SPF" in c["source"] or "MX" in c["source"] for c in leaks.values()))

        # API route & HTML UI verification
        client = app.test_client()
        self.assertEqual(client.post("/api/intel/domain-waf", json={"domain": "not a domain"}).status_code, 400)
        with patch("routes.audit.fetch_domain_dns_waf_intel", return_value=dns_report):
            res = client.post("/api/intel/domain-waf", json={"domain": "target.com"})
            self.assertEqual(res.status_code, 200)
            self.assertIn("Cloudflare WAF", res.get_json()["ns_waf_providers"])

        html = client.get("/").data.decode("utf-8", errors="ignore")
        self.assertIn("ipwaf-waf-trigger", html)
        self.assertIn("ipwaf-verify-origin", html)
        self.assertIn("ipwaf-dns-domain", html)
        self.assertIn("prober-waf-trigger", html)
        self.assertIn("/api/intel/domain-waf", html)
        self.assertRegex(html, r'<input[^>]*id="ipwaf-active-probe"[^>]*\bchecked\b')

        # API /api/intel/ip defaults to active_probe=True unless explicitly false
        with patch("routes.audit.inspect_ips_waf", return_value={"total_checked": 1, "waf_count": 1, "origin_count": 0, "unknown_count": 0, "private_count": 0, "mode": "active", "results": []}) as mock_api_ip:
            client.post("/api/intel/ip", json={"ips": "104.21.5.12"})
            self.assertTrue(mock_api_ip.call_args.kwargs["active_probe"])
            client.post("/api/intel/ip", json={"ips": "104.21.5.12", "active_probe": False})
            self.assertFalse(mock_api_ip.call_args.kwargs["active_probe"])

        # CLI flags & forwarding (active by default, --passive opts out)
        parser = build_parser()
        args = parser.parse_args(["--ip", "34.205.12.5", "--waf-trigger", "--verify-origin", "--host-header", "target.com", "--dns-waf"])
        self.assertTrue(args.waf_trigger)
        self.assertTrue(args.verify_origin)
        self.assertTrue(args.dns_waf)

        with patch("enumerator.cli.inspect_ips_waf", return_value={"total_checked": 1, "waf_count": 0, "origin_count": 1, "unknown_count": 0, "private_count": 0, "mode": "active", "results": []}) as mock_cli_ip:
            main(["--ip", "34.205.12.5", "-silent"])
            self.assertTrue(mock_cli_ip.call_args.kwargs["active_probe"])
            main(["--ip", "34.205.12.5", "--passive", "-silent"])
            self.assertFalse(mock_cli_ip.call_args.kwargs["active_probe"])
            main(["--ip", "34.205.12.5", "--waf-trigger", "--verify-origin", "--host-header", "target.com", "-silent"])
            self.assertTrue(mock_cli_ip.call_args.kwargs["waf_trigger"])
            self.assertTrue(mock_cli_ip.call_args.kwargs["verify_origin"])
            self.assertTrue(mock_cli_ip.call_args.kwargs["active_probe"])

    def test_indian_regional_clouds_global_vps_and_cdn_waf_expansion(self):
        expected_asn_map = {
            140641: "Yotta Cloud (India)",
            18229: "CtrlS / Cloud4C (India)",
            132420: "E2E Networks Cloud (India)",
            45815: "ESDS eNlight Cloud (India)",
            9583: "Sify Cloud / Technologies (India)",
            4758: "NIC MeghRaj / Govt Cloud (India)",
            36351: "IBM Cloud / SoftLayer",
            8560: "IONOS (1&1)",
            60781: "Leaseweb",
            47583: "Hostinger",
            202053: "UpCloud",
            19994: "Rackspace Cloud",
            60068: "CDN77",
            30081: "CacheFly CDN",
            197068: "Qrator WAF / DDoS",
            59796: "StormWall WAF / DDoS",
            40509: "Fly.io Edge",
        }
        svc = AsnRdapService(config=IntelligenceConfig())
        for asn_num, prov_name in expected_asn_map.items():
            self.assertIn(prov_name, PROVIDER_REGISTRY)
            self.assertIn(prov_name, svc.get_providers_for_asn(asn_num))

        http_cases = [
            ({"x-qc-pop": "lhr-uk", "x-qc-cache": "hit"}, "", 200, "QUIC.cloud CDN / WAF"),
            ({"x-77-cache": "HIT", "server": "CDN77-Turbo"}, "", 200, "CDN77"),
            ({"x-cf1": "a", "x-cf2": "b"}, "", 200, "CacheFly CDN"),
            ({"server": "keycdn-engine"}, "", 200, "KeyCDN"),
            ({"server": "QRATOR", "x-qrator-request-id": "q-1"}, "", 403, "Qrator WAF / DDoS"),
            ({"server": "StormWall", "x-stormwall": "block"}, "", 403, "StormWall WAF / DDoS"),
            ({"server": "nsfocus"}, "Blocked by NSFOCUS", 403, "NSFOCUS WAF"),
            ({"x-sangfor-id": "1"}, "Blocked by Sangfor", 403, "Sangfor WAF"),
            ({"server": "nginx"}, "The requested URL was rejected. Support ID: 123 (NGINX App Protect)", 403, "NGINX App Protect WAF"),
            ({"fly-request-id": "abc-lhr"}, "", 200, "Fly.io Edge"),
            ({"x-render-origin-server": "srv"}, "", 200, "Render Edge"),
            ({"x-railway-edge": "railway/us"}, "", 200, "Railway Edge"),
        ]
        for hdrs, body, code, expected in http_cases:
            hit = detect_waf_from_http(hdrs, body, code)
            self.assertIsNotNone(hit, f"Missing HTTP detection for {expected}")
            self.assertEqual(hit["waf_provider"], expected)

        cname_cases = [
            ("c12345.tier1.quicns.com", "QUIC.cloud CDN / WAF"),
            ("123456.rsc.cdn77.org", "CDN77"),
            ("zone.kxcdn.com", "KeyCDN"),
            ("edge.cachefly.net", "CacheFly CDN"),
            ("my-app.fly.dev", "Fly.io Edge"),
            ("service.onrender.com", "Render Edge"),
            ("web-prod.up.railway.app", "Railway Edge"),
        ]
        for cname, expected in cname_cases:
            cm = classify_cname(cname)
            self.assertIsNotNone(cm, f"Missing CNAME detection for {expected}")
            self.assertEqual(cm["waf_provider"], expected)


if __name__ == "__main__":
    unittest.main()
