import io
import json
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from app import app
from enumerator.cli import build_parser, main
from enumerator.ip_intel import inspect_ip_waf, inspect_ips_waf, parse_ip_inputs


class TestIPWafDetector(unittest.TestCase):
    def test_parse_ip_inputs_handles_ipv4_ipv6_urls_and_invalid(self):
        raw = "104.21.5.12, https://18.209.113.130:443/login\n[2606:4700::1111]\n104.21.5.12\nnot-an-ip.example.com"
        valid, invalid = parse_ip_inputs(raw)
        self.assertEqual(valid, ["104.21.5.12", "18.209.113.130", "2606:4700::1111"])
        self.assertEqual(invalid, ["not-an-ip.example.com"])

    @patch("requests.get")
    @patch("enumerator.shodan_free.query_shodan_ip", return_value=["cdn.example.com"])
    @patch("enumerator.ptr_sweeper.lookup_ptr_single", return_value="edge.cloudflare.net")
    def test_inspect_ip_waf_passive_stealth_zero_target_http(self, mock_ptr, mock_shodan, mock_req_get):
        res = inspect_ip_waf("104.21.5.12", active_probe=False, live_asn=False)
        self.assertTrue(res["valid"])
        self.assertEqual(res["mode"], "passive")
        self.assertEqual(res["verdict"], "waf_cdn")
        self.assertEqual(res["waf_provider"], "Cloudflare WAF")
        self.assertTrue(res["is_cdn"])
        self.assertFalse(res["is_origin"])
        self.assertEqual(res["ptr_hostname"], "edge.cloudflare.net")
        self.assertEqual(res["shodan_hostnames"], ["cdn.example.com"])
        mock_req_get.assert_not_called()

    @patch("enumerator.shodan_free.query_shodan_ip", return_value=None)
    @patch("enumerator.ptr_sweeper.lookup_ptr_single", return_value="")
    def test_inspect_ip_waf_origin_candidate(self, mock_ptr, mock_shodan):
        res = inspect_ip_waf("34.205.12.5", active_probe=False, live_asn=False)
        self.assertTrue(res["valid"])
        self.assertEqual(res["verdict"], "origin_candidate")
        self.assertTrue(res["is_origin"])
        self.assertFalse(res["is_cdn"])

    @patch("enumerator.ptr_sweeper.lookup_ptr_single")
    def test_inspect_ip_waf_private_skips_external_lookups(self, mock_ptr):
        res = inspect_ip_waf("127.0.0.1", active_probe=True, live_asn=True)
        self.assertTrue(res["valid"])
        self.assertEqual(res["verdict"], "private")
        mock_ptr.assert_not_called()

    @patch("enumerator.ip_intel._extract_ip_tls_sans", return_value=["api.example.com"])
    @patch("requests.get")
    @patch("enumerator.shodan_free.query_shodan_ip", return_value=[])
    @patch("enumerator.ptr_sweeper.lookup_ptr_single", return_value="")
    def test_inspect_ip_waf_active_probe_confirms_waf_with_host_header(
        self, mock_ptr, mock_shodan, mock_req_get, mock_tls
    ):
        fake_resp = Mock(
            status_code=403,
            headers={"cf-ray": "99112233-BOM", "Server": "cloudflare"},
            text="<title>Attention Required!</title>",
        )
        fake_resp.iter_content.return_value = iter([b"<title>Attention Required!</title>"])
        mock_req_get.return_value = fake_resp

        res = inspect_ip_waf(
            "93.184.216.34",
            active_probe=True,
            host_header="app.example.com",
            live_asn=False,
        )
        self.assertEqual(res["mode"], "active")
        self.assertEqual(res["verdict"], "waf_cdn")
        self.assertEqual(res["waf_provider"], "Cloudflare WAF")
        self.assertTrue(res["waf_confirmed"])
        self.assertTrue(res["http_probe"]["reachable"])
        self.assertEqual(res["tls_sans"], ["api.example.com"])
        self.assertEqual(mock_req_get.call_args.kwargs["headers"]["Host"], "app.example.com")

    @patch("enumerator.shodan_free.query_shodan_ip", return_value=[])
    @patch("enumerator.ptr_sweeper.lookup_ptr_single", return_value="")
    def test_inspect_ips_waf_batch_counts(self, mock_ptr, mock_shodan):
        report = inspect_ips_waf(
            ["104.21.5.12", "192.168.1.5", "bad-host"],
            active_probe=False,
            live_asn=False,
        )
        self.assertEqual(report["total_checked"], 2)
        self.assertEqual(report["waf_count"], 1)
        self.assertEqual(report["private_count"], 1)
        self.assertEqual(report["invalid_ips"], ["bad-host"])

    def test_api_intel_ip_endpoint_and_ui_rendered(self):
        client = app.test_client()

        # Empty and domain-only payloads return 400
        self.assertEqual(client.post("/api/intel/ip", json={}).status_code, 400)
        self.assertEqual(client.post("/api/intel/ip", json={"ips": "example.com"}).status_code, 400)

        with patch("routes.audit.inspect_ips_waf") as mock_inspect:
            mock_inspect.return_value = {
                "total_checked": 2,
                "waf_count": 1,
                "origin_count": 1,
                "unknown_count": 0,
                "private_count": 0,
                "mode": "passive",
                "results": [
                    {"ip": "104.21.5.12", "verdict": "waf_cdn", "waf_provider": "Cloudflare WAF"},
                    {"ip": "34.205.12.5", "verdict": "origin_candidate", "waf_provider": "AWS EC2 / Compute"},
                ],
            }
            resp = client.post("/api/intel/ip", json={"ips": "104.21.5.12, 34.205.12.5"})
            self.assertEqual(resp.status_code, 200)
            payload = resp.get_json()
            self.assertEqual(payload["waf_count"], 1)
            self.assertEqual(payload["origin_count"], 1)

        home = client.get("/")
        self.assertEqual(home.status_code, 200)
        html = home.data.decode("utf-8", errors="ignore")
        self.assertIn("tab-btn-ipwaf", html)
        self.assertIn("view-ipwaf", html)
        self.assertIn("/api/intel/ip", html)

    def test_cli_ip_flags_and_dispatch_exports(self):
        parser = build_parser()
        args = parser.parse_args(["--ip", "104.21.5.12", "--probe", "--host-header", "target.com"])
        self.assertEqual(args.ip_target, "104.21.5.12")
        self.assertTrue(args.probe)
        self.assertEqual(args.host_header, "target.com")

        fake_report = {
            "total_checked": 1,
            "waf_count": 1,
            "origin_count": 0,
            "unknown_count": 0,
            "private_count": 0,
            "mode": "passive",
            "results": [{
                "ip": "104.21.5.12",
                "version": 4,
                "mode": "passive",
                "verdict": "waf_cdn",
                "verdict_label": "Cloudflare WAF",
                "waf_provider": "Cloudflare WAF",
                "network_provider": "Cloudflare WAF",
                "confidence": "high",
                "asn": 13335,
                "asn_org": "CLOUDFLARENET",
                "country_name": "United States",
                "country_flag": "US",
                "ptr_hostname": "edge.cf.net",
                "shodan_hostnames": ["app.example.com"],
                "tls_sans": [],
                "evidence_items": ["CIDR Range Match: Cloudflare WAF"],
            }],
        }

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch("enumerator.cli.inspect_ips_waf", return_value=fake_report):
            txt_p = os.path.join(tmpdir, "ip.txt")
            json_p = os.path.join(tmpdir, "ip.json")
            csv_p = os.path.join(tmpdir, "ip.csv")
            out = io.StringIO()
            with patch("sys.stdout", out):
                main(["--ip", "104.21.5.12", "-silent", "-o", txt_p, "-oJ", json_p, "-oCSV", csv_p])
            self.assertIn("104.21.5.12\tCloudflare WAF\twaf_cdn\thigh", out.getvalue())
            self.assertTrue(os.path.isfile(txt_p))
            with open(json_p, "r", encoding="utf-8") as jf:
                self.assertEqual(json.load(jf)["waf_count"], 1)
            with open(csv_p, "r", encoding="utf-8") as cf:
                self.assertIn("Cloudflare WAF", cf.read())

            # Passing IP via -d routes cleanly without triggering domain scan failure
            out_d = io.StringIO()
            with patch("sys.stdout", out_d):
                main(["-d", "104.21.5.12", "-silent"])
            self.assertIn("104.21.5.12\tCloudflare WAF", out_d.getvalue())


if __name__ == "__main__":
    unittest.main()
