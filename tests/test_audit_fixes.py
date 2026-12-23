"""
Regression tests covering the multi-perspective security, WAF/CIDR accuracy,
concurrency, cancellation, DNS/CNAME, and export hardening fixes.
ZERO external network dependencies.
"""
import io
import os
import shutil
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

import app as flask_app
from app import app
from enumerator.active_scanner import load_wordlist
from enumerator.cname_auditor import _anchor_pattern, _audit_single_host, _match_fingerprint
from enumerator.dns_resolver import _norm_key, PUBLIC_RESOLVERS
from enumerator.intelligence.config import IntelligenceConfig
from enumerator.intelligence.correlation import CorrelationEngine
from enumerator.intelligence.database import IntelligenceDatabase
from enumerator.intelligence.models import ProviderDataset
from enumerator.ip_intel import detect_waf_from_http, inspect_ips_waf
from enumerator.net_safety import (
    csv_safe_cell,
    is_allowed_host_header,
    is_public_global_ip,
    safe_content_disposition,
)
from enumerator.normalizer import valid_domain
from enumerator.origin_verifier import verify_single_origin_ip
from enumerator.request_utils import _TimeoutAdapter
from enumerator.tls_scraper import extract_sans_from_der
from routes.download import _generate_project_zip
from services.batch_manager import BATCH_JOBS, BATCH_LOCK
from services.job_manager import JOBS, JOBS_LOCK


def _der_tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        len_bytes = bytes([n])
    elif n < 0x100:
        len_bytes = bytes([0x81, n])
    else:
        len_bytes = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + len_bytes + content


class TestAuditRegressionFixes(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    # 1. Wordlist path traversal & exact slicing
    def test_load_wordlist_blocks_traversal_and_slices(self):
        for bad in ("../app.py", "..\\app.py", "/etc/passwd", "C:\\Windows\\win.ini", "custom.txt"):
            with self.assertRaises(ValueError):
                load_wordlist(bad)

        self.assertEqual(len(load_wordlist("100")), 100)
        self.assertEqual(len(load_wordlist("1000")), 1000)
        self.assertEqual(len(load_wordlist("1500")), 1500)

    # 2. SSRF protection across IP classes & API host_header validation
    def test_ssrf_blocks_non_global_ips(self):
        blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.5",
            "192.168.1.10",
            "169.254.169.254",
            "169.254.170.2",
            "100.64.0.1",
            "100.100.100.200",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "fd00:ec2::254",
            "2001:db8::1",
        ]
        for ip in blocked:
            self.assertFalse(is_public_global_ip(ip), f"Expected blocked IP: {ip}")

        self.assertTrue(is_public_global_ip("1.1.1.1"))
        self.assertTrue(is_public_global_ip("138.201.50.1"))
        self.assertTrue(is_public_global_ip("2606:4700:4700::1111"))

        resp = self.client.post("/api/intel/ip", json={"ips": "127.0.0.1", "active_probe": True})
        self.assertEqual(resp.status_code, 200)
        item = resp.get_json()["results"][0]
        self.assertEqual(item["verdict"], "private")

        bad_host = self.client.post(
            "/api/intel/ip",
            json={"ips": "138.201.50.1", "verify_origin": True, "host_header": "evil.com\r\nX-Injected: 1"},
        )
        self.assertEqual(bad_host.status_code, 400)

    # 3. Flask Host / Origin / Sec-Fetch-Site / Security Headers / Token Auth
    def test_app_security_headers_and_local_guards(self):
        self.assertTrue(is_allowed_host_header("127.0.0.1:5000"))
        self.assertTrue(is_allowed_host_header("localhost"))
        self.assertTrue(is_allowed_host_header("[::1]:5000"))
        self.assertFalse(is_allowed_host_header("evil.com"))
        self.assertFalse(is_allowed_host_header("localhost@evil.com"))

        resp_ok = self.client.get("/api/info")
        self.assertEqual(resp_ok.status_code, 200)
        self.assertEqual(resp_ok.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp_ok.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", resp_ok.headers.get("Content-Security-Policy", ""))

        resp_host = self.client.get("/api/info", headers={"Host": "evil.attacker.com"})
        self.assertEqual(resp_host.status_code, 403)

        resp_sfs = self.client.post(
            "/api/scan",
            json={"domain": "example.com"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(resp_sfs.status_code, 403)

        resp_origin = self.client.post(
            "/api/scan",
            json={"domain": "example.com"},
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual(resp_origin.status_code, 403)

        with patch.dict(os.environ, {"SUBZERO_API_TOKEN": "s3cr3t-tok"}):
            self.assertEqual(self.client.get("/api/info").status_code, 401)
            self.assertEqual(
                self.client.get("/api/info", headers={"Authorization": "Bearer s3cr3t-tok"}).status_code,
                200,
            )

    # 4. CSV Formula neutralization & safe Content-Disposition
    def test_csv_formula_neutralization_and_safe_disposition(self):
        self.assertEqual(csv_safe_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(csv_safe_cell("+1+1"), "'+1+1")
        self.assertEqual(csv_safe_cell("-2+3"), "'-2+3")
        self.assertEqual(csv_safe_cell("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(csv_safe_cell("normal.example.com"), "normal.example.com")

        disp = safe_content_disposition('bad"\r\nX-Test: 1.csv')
        self.assertNotIn("\r", disp)
        self.assertNotIn("\n", disp)
        self.assertTrue(disp.startswith('attachment; filename="'))

        job_id = "test-csv-formula-job"
        with JOBS_LOCK:
            JOBS[job_id] = {
                "id": job_id,
                "domain": "example.com",
                "status": "completed",
                "results": [
                    {
                        "subdomain": "=HYPERLINK(\"http://evil\",\"click\").example.com",
                        "sources": ["crtsh"],
                        "confidence": "single-source",
                        "dns": "resolved",
                        "primary_ip": "138.201.50.1",
                        "dns_ips": ["138.201.50.1"],
                        "waf_provider": "+EVIL",
                    }
                ],
                "sources": {"crtsh": 1},
                "errors": [],
                "logs": [],
            }
        try:
            resp = self.client.get(f"/api/results.csv?job={job_id}")
            self.assertEqual(resp.status_code, 200)
            body = resp.get_data(as_text=True)
            self.assertIn("'=HYPERLINK", body)
            self.assertIn("'+EVIL", body)
        finally:
            with JOBS_LOCK:
                JOBS.pop(job_id, None)

    # 5. Cross-category Longest-Prefix Match (/23 Origin beats /12 CDN)
    def test_cross_category_lpm_prefers_more_specific_origin(self):
        tmp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        db = IntelligenceDatabase(config=IntelligenceConfig(cache_dir=tmp_dir))
        db.update_provider_dataset(ProviderDataset(
            provider="BroadTestCDN",
            category="cdn_waf",
            ipv4=["44.16.0.0/12"],
            source="test",
        ))
        db.update_provider_dataset(ProviderDataset(
            provider="SpecificOriginCloud",
            category="vps_hosting",
            ipv4=["44.20.10.0/23"],
            source="test",
        ))
        hit = db.lookup_ip("44.20.10.42")
        self.assertIsNotNone(hit)
        self.assertEqual(hit[0], "SpecificOriginCloud")
        self.assertTrue(hit[2])  # is_origin

    # 6. DER SAN parser ignores 0x82 bytes outside OID 2.5.29.17
    def test_extract_sans_ignores_non_san_0x82_bytes(self):
        fake_domain = b"spoofed.example.com"
        # Place 0x82 inside signature bytes & inside a non-SAN extension (OID 2.5.29.19)
        non_san_ext = _der_tlv(0x30, _der_tlv(0x06, b"\x55\x1d\x13") + _der_tlv(0x04, _der_tlv(0x30, _der_tlv(0x82, fake_domain))))
        real_gn = _der_tlv(0x30, _der_tlv(0x82, b"real.example.com"))
        real_san_ext = _der_tlv(0x30, _der_tlv(0x06, b"\x55\x1d\x11") + _der_tlv(0x04, real_gn))
        exts = _der_tlv(0xA3, _der_tlv(0x30, non_san_ext + real_san_ext))
        tbs = _der_tlv(0x30, _der_tlv(0xA0, _der_tlv(0x02, b"\x02")) + exts)
        sig_junk = _der_tlv(0x03, b"\x00" + _der_tlv(0x82, b"sig.example.com"))
        cert = _der_tlv(0x30, tbs + _der_tlv(0x30, b"") + sig_junk)

        sans = extract_sans_from_der(cert)
        self.assertEqual(sans, {"real.example.com"})

    # 7. Cloudflare Origin CA marks is_origin_ca=True & does not suppress verify_origin
    def test_cloudflare_origin_ca_does_not_suppress_origin_verify(self):
        tls_info = {
            "issuer_org": "Cloudflare, Inc.",
            "issuer_cn": "CloudFlare Origin SSL Certificate Authority",
            "subject_cn": "app.example.com",
            "sans": ["app.example.com"],
        }
        hit = detect_waf_from_http({}, "", 200, tls_info=tls_info)
        self.assertIsNotNone(hit)
        self.assertTrue(hit.get("is_origin_ca"))

        with patch("enumerator.origin_verifier.get_target_baseline", return_value={"domain": "app.example.com", "title": "Portal", "status_code": 200}), \
             patch("enumerator.origin_verifier.verify_single_origin_ip", return_value={"ip": "138.201.50.1", "is_confirmed_origin": True, "origin_state": "confirmed", "evidence": "match"}) as mock_ver, \
             patch("enumerator.ip_intel._probe_ip_http_and_tls", return_value=(hit, {"probed": True, "reachable": True, "proto": "https", "status_code": 200}, [], tls_info)):
            res = inspect_ips_waf(
                ["138.201.50.1"],
                active_probe=True,
                verify_origin=True,
                host_header="app.example.com",
                include_passive_enrich=False,
                live_asn=False,
            )
        mock_ver.assert_called_once()
        self.assertEqual(res["confirmed_origin_count"], 1)

    # 8. origin_verifier brackets IPv6 URLs properly
    @patch("enumerator.origin_verifier.requests.get")
    def test_origin_verifier_brackets_ipv6_url(self, mock_get):
        resp = Mock(status_code=200, headers={"Server": "nginx"})
        resp.iter_content.return_value = iter([b"<title>IPv6 App</title>"])
        mock_get.return_value = resp

        verify_single_origin_ip("2606:4700::1", "example.com", baseline={"title": "IPv6 App"})
        called_url = mock_get.call_args.args[0]
        self.assertTrue(called_url.startswith("https://[2606:4700::1]") or called_url.startswith("http://[2606:4700::1]"))

    # 9. Shared-ASN (AS16509 AWS EC2 vs AWS WAF) does NOT report conflict
    def test_shared_asn_same_vendor_no_conflict(self):
        engine = CorrelationEngine()
        res = engine.classify_single_ip("34.205.12.5", asn_override=16509)
        self.assertNotEqual(res.status, "conflicting")
        self.assertIn("AWS", res.network_provider)

    # 10. batch_cancel cancels strictly current_job_id (leaves unrelated job untouched)
    def test_batch_cancel_isolates_current_job(self):
        batch_id = "test-batch-cancel-1"
        batch_job_id = "test-batch-subjob-1"
        unrelated_job_id = "test-unrelated-job-1"
        batch_ev = threading.Event()
        unrelated_ev = threading.Event()

        with BATCH_LOCK:
            BATCH_JOBS[batch_id] = {
                "id": batch_id,
                "batch_id": batch_id,
                "domains": ["example.com"],
                "status": "running",
                "cancelled": False,
                "current_target": "example.com",
                "current_job_id": batch_job_id,
                "targets": {},
            }
        with JOBS_LOCK:
            JOBS[batch_job_id] = {"id": batch_job_id, "domain": "example.com", "status": "running", "cancelled": False, "cancel_event": batch_ev}
            JOBS[unrelated_job_id] = {"id": unrelated_job_id, "domain": "example.com", "status": "running", "cancelled": False, "cancel_event": unrelated_ev}
        try:
            resp = self.client.post(f"/api/batch/{batch_id}/cancel")
            self.assertEqual(resp.status_code, 200)
            self.assertTrue(JOBS[batch_job_id]["cancelled"])
            self.assertTrue(batch_ev.is_set())
            self.assertFalse(JOBS[unrelated_job_id]["cancelled"])
            self.assertFalse(unrelated_ev.is_set())
        finally:
            with BATCH_LOCK:
                BATCH_JOBS.pop(batch_id, None)
            with JOBS_LOCK:
                JOBS.pop(batch_job_id, None)
                JOBS.pop(unrelated_job_id, None)

    # 11. _TimeoutAdapter enforces default timeout even when timeout=None
    def test_timeout_adapter_enforces_default_when_none(self):
        adapter = _TimeoutAdapter(timeout=11)
        with patch("requests.adapters.HTTPAdapter.send", return_value="ok") as mock_send:
            adapter.send("req", timeout=None)
        self.assertEqual(mock_send.call_args.kwargs["timeout"], 11)

    # 12. valid_domain rejects URLs, wildcards, paths, CRLF, non-strings
    def test_valid_domain_strictness(self):
        self.assertTrue(valid_domain("example.com"))
        self.assertTrue(valid_domain("sub.example.co.uk"))
        for bad in (
            "https://example.com",
            "example.com/path",
            "*.example.com",
            "example.com\r\nX:1",
            "example.com:8080",
            "",
            None,
            123,
            "not a domain",
        ):
            self.assertFalse(valid_domain(bad), f"Expected invalid domain: {bad!r}")

    # 13. cname_auditor anchoring, Ngrok regex, NXDOMAIN vs timeout separation
    def test_cname_auditor_anchoring_ngrok_and_dns_states(self):
        anchored = _anchor_pattern(r".*\.github\.io")
        import re
        self.assertIsNotNone(re.search(anchored, "foo.github.io"))
        self.assertIsNone(re.search(anchored, "foo.github.io.evil.com"))

        self.assertTrue(_match_fingerprint(r"Tunnel\s+.*not\s+found", "Tunnel abc.ngrok.io not found"))

        with patch("enumerator.cname_auditor.resolve_cname", return_value="orphan.custom-saas.example"), \
             patch("enumerator.cname_auditor._check_target_resolution_state", return_value="nxdomain"):
            res_nx = _audit_single_host("old.example.com")
        self.assertEqual(res_nx["status"], "dangling")

        with patch("enumerator.cname_auditor.resolve_cname", return_value="slow.custom-saas.example"), \
             patch("enumerator.cname_auditor._check_target_resolution_state", return_value="error"):
            res_err = _audit_single_host("slow.example.com")
        self.assertEqual(res_err["status"], "info")
        self.assertEqual(res_err["status_label"], "Unverified CNAME")

    # 14. dns_resolver Control D key normalization
    def test_dns_resolver_controld_normalization(self):
        matched = [r["provider"] for r in PUBLIC_RESOLVERS if _norm_key(r["provider"]) == _norm_key("controld")]
        self.assertEqual(matched, ["Control D"])

    # 15. Download ZIP excludes secrets, runtime caches, DBs, binaries, scratch, and 2.6
    def test_project_zip_excludes_sensitive_and_runtime_files(self):
        tmp_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(tmp_dir), True)
        zip_path = tmp_dir / "test_bundle.zip"
        _generate_project_zip(zip_path)
        self.assertTrue(zip_path.is_file())
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
        self.assertTrue(any(n.endswith("app.py") for n in names))
        for name in names:
            norm = name.replace("\\", "/")
            low = norm.lower()
            self.assertNotIn("/.runtime/", low)
            self.assertNotIn("/.venv/", low)
            self.assertNotIn("/.git/", low)
            self.assertNotIn("/bin/", low)
            self.assertNotIn("/scratch/", low)
            self.assertNotIn("/history_data/", low)
            self.assertFalse(low.endswith(".db"))
            self.assertFalse(low.endswith(".env"))
            self.assertFalse(low.endswith(".pem"))
            self.assertFalse(low.endswith(".key"))
            self.assertFalse(norm.endswith("/2.6"))


if __name__ == "__main__":
    unittest.main()
