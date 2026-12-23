import os
import unittest
from unittest.mock import Mock, patch
import dns.name
import dns.resolver
import requests

from enumerator.active_scanner import _resolve_single_host
from enumerator.dns_resolver import _query_resolver_single, check_domain_multi_resolver
from enumerator.origin_verifier import verify_single_origin_ip
from enumerator.providers import (
    commoncrawl,
    compute_subfinder_excludes,
    crtsh,
    otx,
    subfinder,
    subfinder_all,
    subfinder_exclude_scope,
    urlscan,
    wayback,
)
from enumerator.request_utils import retry_request
from services.job_manager import _add_log, _job_view
from services.scan_engine import _prioritize_ips_for_recon, _run_scan


class TestStealthDohAndProviders(unittest.TestCase):
    def test_doh_failover_skips_os_socket_on_429(self):
        resp_429 = Mock(status_code=429)
        resp_ok = Mock(status_code=200)
        resp_ok.json.return_value = {"Status": 0, "Answer": [{"type": 1, "data": "203.0.113.5"}]}

        session = Mock()
        session.get.side_effect = [resp_429, resp_ok]

        with patch("socket.getaddrinfo") as mock_sock:
            host, status, ips, _cname = _resolve_single_host("api.example.com", session_or_tls=session, limiter=None)

        self.assertEqual(host, "api.example.com")
        self.assertEqual(status, "resolved")
        self.assertEqual(ips, ["203.0.113.5"])
        mock_sock.assert_not_called()

    def test_doh_nxdomain_never_leaks_to_os_socket(self):
        resp_nx = Mock(status_code=200)
        resp_nx.json.return_value = {"Status": 3}

        session = Mock()
        session.get.return_value = resp_nx

        with patch("socket.getaddrinfo") as mock_sock:
            host, status, ips, _cname = _resolve_single_host("missing.example.com", session_or_tls=session, limiter=None)

        self.assertEqual(status, "nxdomain")
        self.assertEqual(ips, [])
        mock_sock.assert_not_called()

    @patch("enumerator.providers._crtsh_cooldown_sleep")
    @patch("enumerator.providers.retry_request")
    def test_crtsh_html_fallback_when_json_fails(self, mock_retry, mock_sleep):
        resp_429 = Mock(status_code=429, headers={"Retry-After": "4"})
        resp_html = Mock(status_code=200, text="<td>dev.example.com</td><td>vpn.example.com</td>")
        mock_retry.side_effect = [resp_429, resp_html]

        values, err, count = crtsh("example.com")
        self.assertIsNone(err)
        self.assertEqual(values, ["dev.example.com", "vpn.example.com"])
        self.assertEqual(count, 2)
        mock_sleep.assert_called_once_with(4.0)
        # Confirmed urls[1] was skipped after 429 so only 2 requests fired
        self.assertEqual(mock_retry.call_count, 2)

    @patch("enumerator.providers._run_cmd", return_value=([], None, 0))
    def test_subfinder_exclude_scope_passes_es_flag(self, mock_cmd):
        excludes = compute_subfinder_excludes(["crtsh", "hackertarget", "wayback", "sslmate"])
        self.assertEqual(excludes, ["crtsh", "hackertarget", "waybackarchive"])

        with subfinder_exclude_scope(excludes):
            subfinder_all("example.com")
        args = mock_cmd.call_args.args[0]
        self.assertIn("-all", args)
        self.assertIn("-es", args)
        es_val = args[args.index("-es") + 1]
        self.assertEqual(es_val, "crtsh,hackertarget,waybackarchive")

        # Outside scope, no -es passed
        subfinder("example.com")
        args_plain = mock_cmd.call_args.args[0]
        self.assertNotIn("-es", args_plain)

    def test_scan_engine_supersedes_subfinder_when_subfinder_all_selected(self):
        import tempfile
        from pathlib import Path
        from services.job_manager import JOBS

        sf_fast = Mock(return_value=(["fast.example.com"], None, 1))
        sf_deep = Mock(return_value=(["deep.example.com"], None, 1))
        crt_mock = Mock(return_value=(["ct.example.com"], None, 1))

        job_id = "test-supersede-1"
        JOBS[job_id] = {
            "id": job_id, "domain": "example.com", "status": "queued", "progress": "Queued",
            "sources": {}, "errors": [], "results": [], "dns_validation": False,
            "active_dns": False, "active_wordlist": "5000", "verbose_dns": False,
            "dns_rate_limit": 150, "selected_resolver": "all",
            "cancelled": False, "cached": False, "cache_key": ("example.com", "test-supersede"),
            "logs": [], "total_log_count": 0, "log_base_offset": 0,
            "created_at": 0.0, "main_domain": None,
        }
        try:
            with tempfile.TemporaryDirectory() as tmpdir, \
                 patch("services.scan_engine.save_scan_history"), \
                 patch("enumerator.history_store.DB_PATH", Path(tmpdir) / "h.db"), \
                 patch.dict("services.scan_engine.PROVIDERS", {"subfinder": sf_fast, "subfinder_all": sf_deep, "crtsh": crt_mock}), \
                 patch.dict("app.PROVIDERS", {"subfinder": sf_fast, "subfinder_all": sf_deep, "crtsh": crt_mock}):
                _run_scan(job_id, ["subfinder", "subfinder_all", "crtsh"])

            sf_fast.assert_not_called()
            sf_deep.assert_called_once_with("example.com")
            crt_mock.assert_called_once_with("example.com")
            self.assertEqual(JOBS[job_id]["sources"].get("subfinder"), 0)
            self.assertEqual(JOBS[job_id]["sources"].get("subfinder_all"), 1)
            self.assertEqual(JOBS[job_id]["sources"].get("crtsh"), 1)
        finally:
            JOBS.pop(job_id, None)

    @patch("enumerator.providers.retry_request")
    def test_otx_403_returns_helpful_api_key_notice_and_uses_env_key(self, mock_retry):
        resp_403 = Mock(status_code=403)
        mock_retry.return_value = resp_403
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OTX_API_KEY", None)
            values, err, count = otx("example.com")
        self.assertEqual(values, [])
        self.assertEqual(count, 0)
        self.assertIn("OTX_API_KEY", err)

        resp_url = Mock(status_code=200)
        resp_url.json.return_value = {"url_list": [{"hostname": "api.example.com"}]}
        resp_pd = Mock(status_code=200)
        resp_pd.json.return_value = {"passive_dns": [{"hostname": "vpn.example.com"}]}
        mock_retry.side_effect = [resp_url, resp_pd]

        with patch.dict(os.environ, {"OTX_API_KEY": "test-key"}):
            mock_retry.reset_mock()
            values, err, count = otx("example.com")
        self.assertIsNone(err)
        self.assertEqual(values, ["api.example.com", "vpn.example.com"])
        self.assertEqual(mock_retry.call_args_list[0].kwargs["headers"]["X-OTX-API-KEY"], "test-key")

    @patch("enumerator.providers.retry_request")
    def test_urlscan_parses_task_domain_too(self, mock_retry):
        resp = Mock(status_code=200)
        resp.json.return_value = {
            "results": [{"page": {"domain": "app.example.com"}, "task": {"domain": "portal.example.com"}}]
        }
        mock_retry.return_value = resp
        values, err, count = urlscan("example.com")
        self.assertIsNone(err)
        self.assertEqual(values, ["app.example.com", "portal.example.com"])

    @patch("enumerator.providers.retry_request")
    def test_commoncrawl_and_wayback_parse_archives(self, mock_retry):
        idx_resp = Mock(status_code=200)
        idx_resp.json.return_value = [{"cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-47-index"}]
        cc_resp = Mock(status_code=200, text='{"url": "https://shop.example.com/login"}\n{"url": "https://cdn.example.com/a.js"}')
        mock_retry.side_effect = [idx_resp, cc_resp]

        cc_vals, cc_err, cc_cnt = commoncrawl("example.com")
        self.assertIsNone(cc_err)
        self.assertEqual(cc_vals, ["cdn.example.com", "shop.example.com"])

        wb_resp = Mock(status_code=200)
        wb_resp.json.return_value = [["original"], ["https://staging.example.com/api"], ["https://old.example.com/"]]
        mock_retry.side_effect = [wb_resp]
        wb_vals, wb_err, wb_cnt = wayback("example.com")
        self.assertIsNone(wb_err)
        self.assertEqual(wb_vals, ["old.example.com", "staging.example.com"])

    def test_retry_request_retries_cloudflare_530(self):
        mock_session = Mock()
        resp_530 = Mock(status_code=530)
        resp_200 = Mock(status_code=200)
        mock_session.get.side_effect = [resp_530, resp_200]

        with patch("enumerator.request_utils.get_session", return_value=mock_session), \
             patch("enumerator.request_utils.throttle"), \
             patch("enumerator.request_utils.time.sleep"):
            r = retry_request("https://example.org/test", provider="test_530", max_retries=2, base_delay=0.01)
        self.assertIs(r, resp_200)
        self.assertEqual(mock_session.get.call_count, 2)

    def test_job_view_next_since_and_pruning_alignment(self):
        job = {
            "id": "j1", "domain": "example.com", "status": "running", "progress": "Running",
            "sources": {}, "errors": [], "dns_validation": False, "cached": False,
            "logs": [], "total_log_count": 0, "log_base_offset": 0,
        }
        with patch("builtins.print"):
            for i in range(10005):
                _add_log(job, f"msg-{i}")

        self.assertEqual(job["total_log_count"], 10005)
        self.assertEqual(job["log_base_offset"], 5001)
        view = _job_view(job, since=10000)
        self.assertEqual(view["next_since"], 10005)
        self.assertEqual(len(view["logs"]), 5)
        self.assertIn("msg-10004", view["logs"][-1])


class TestReliabilityAndStealthUpgrades(unittest.TestCase):
    @patch("enumerator.providers._crtsh_cooldown_sleep")
    @patch("enumerator.providers.retry_request")
    def test_real_response_403_and_429_bool_false_handled(self, mock_retry, mock_sleep):
        # Real requests.Response with >=400 evaluates bool(resp) == False!
        real_403 = requests.Response()
        real_403.status_code = 403
        mock_retry.return_value = real_403
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OTX_API_KEY", None)
            vals, err, cnt = otx("example.com")
        self.assertEqual(vals, [])
        self.assertEqual(cnt, 0)
        self.assertIn("OTX_API_KEY", err)

        real_429 = requests.Response()
        real_429.status_code = 429
        real_429.headers["Retry-After"] = "7"
        real_html = requests.Response()
        real_html.status_code = 200
        real_html._content = b"<td>stealth.example.com</td>"
        mock_retry.side_effect = [real_429, real_html]
        vals, err, cnt = crtsh("example.com")
        self.assertIsNone(err)
        self.assertEqual(vals, ["stealth.example.com"])
        mock_sleep.assert_called_once_with(7.0)

    def test_retry_request_honors_retry_after_header(self):
        real_429 = requests.Response()
        real_429.status_code = 429
        real_429.headers["Retry-After"] = "6"
        real_200 = requests.Response()
        real_200.status_code = 200

        mock_session = Mock()
        mock_session.get.side_effect = [real_429, real_200]
        with patch("enumerator.request_utils.get_session", return_value=mock_session), \
             patch("enumerator.request_utils.throttle"), \
             patch("enumerator.request_utils.time.sleep") as mock_sleep:
            r = retry_request("https://example.org/api", provider="test_ra", max_retries=2, base_delay=0.5)
        self.assertIs(r, real_200)
        mock_sleep.assert_called_once_with(6.0)

    @patch("enumerator.providers.retry_request")
    def test_urlscan_paginates_via_search_after(self, mock_retry):
        page1_items = [{"page": {"domain": "www.example.com"}, "sort": [100, "id-1"]} for _ in range(100)]
        resp1 = Mock(status_code=200)
        resp1.json.return_value = {"results": page1_items, "has_more": False}
        resp2 = Mock(status_code=200)
        resp2.json.return_value = {"results": [{"page": {"domain": "secret.example.com"}, "sort": [99, "id-2"]}]}
        mock_retry.side_effect = [resp1, resp2]

        vals, err, cnt = urlscan("example.com")
        self.assertIsNone(err)
        self.assertEqual(vals, ["secret.example.com", "www.example.com"])
        self.assertEqual(mock_retry.call_count, 2)
        self.assertEqual(mock_retry.call_args_list[1].kwargs["params"]["search_after"], "100,id-1")

    @patch("enumerator.providers.retry_request")
    def test_commoncrawl_shard_failover_and_error_reporting(self, mock_retry):
        idx_resp = Mock(status_code=200)
        idx_resp.json.return_value = [
            {"cdx-api": "https://index.commoncrawl.org/CC-1"},
            {"cdx-api": "https://index.commoncrawl.org/CC-2"},
        ]
        bad_resp = requests.Response()
        bad_resp.status_code = 502
        ok_resp = Mock(status_code=200, text='{"url": "https://api.example.com/v1"}')
        mock_retry.side_effect = [idx_resp, bad_resp, ok_resp]

        vals, err, cnt = commoncrawl("example.com")
        self.assertIsNone(err)
        self.assertEqual(vals, ["api.example.com"])

        mock_retry.side_effect = [idx_resp, bad_resp, bad_resp]
        vals2, err2, cnt2 = commoncrawl("example.com")
        self.assertEqual(vals2, [])
        self.assertIn("502", err2)

    @patch("enumerator.providers.retry_request")
    def test_wayback_fallback_on_503(self, mock_retry):
        resp_503 = requests.Response()
        resp_503.status_code = 503
        resp_ok = Mock(status_code=200)
        resp_ok.json.return_value = [["original"], ["https://dev.example.com/app"]]
        mock_retry.side_effect = [resp_503, resp_ok]

        vals, err, cnt = wayback("example.com")
        self.assertIsNone(err)
        self.assertEqual(vals, ["dev.example.com"])
        self.assertEqual(mock_retry.call_args_list[0].kwargs["params"]["limit"], "1500")
        self.assertEqual(mock_retry.call_args_list[1].kwargs["params"]["limit"], "500")

    def test_dns_resolver_preserves_dangling_cname_on_nxdomain(self):
        fake_exc = dns.resolver.NXDOMAIN(qnames=[dns.name.from_text("old.example.com.")])
        fake_msg = Mock()
        fake_msg.canonical_name.return_value = dns.name.from_text("deleted.s3.amazonaws.com.")
        fake_exc.kwargs["responses"] = {dns.name.from_text("old.example.com."): fake_msg}

        with patch("dns.resolver.Resolver.resolve", side_effect=fake_exc):
            single = _query_resolver_single("old.example.com", {"name": "Cloudflare Primary", "provider": "Cloudflare", "ip": "1.1.1.1"})
        self.assertEqual(single["status"], "nxdomain")
        self.assertEqual(single["cname"], "deleted.s3.amazonaws.com")

        with patch("enumerator.dns_resolver._query_resolver_single", return_value=single):
            res = check_domain_multi_resolver("old.example.com", specific_resolver="cloudflare")
        self.assertEqual(res["status"], "unresolved")
        self.assertEqual(res["cname"], "deleted.s3.amazonaws.com")
        self.assertIn("Dangling CNAME", res["summary"])

    @patch("enumerator.origin_verifier.requests.get")
    def test_origin_verifier_uses_stealth_user_agent(self, mock_get):
        resp = Mock(status_code=200, headers={"Server": "nginx"})
        resp.iter_content.return_value = iter([b"<title>Example App</title>"])
        mock_get.return_value = resp
        verify_single_origin_ip("138.201.50.1", "example.com", baseline={"title": "Example App"})
        sent_ua = mock_get.call_args.kwargs["headers"]["User-Agent"]
        self.assertNotIn("SubZero", sent_ua)
        self.assertIn("Mozilla/5.0", sent_ua)

    def test_prioritize_ips_for_recon_prefers_direct_over_cdn(self):
        results = [
            {"subdomain": "www.example.com", "is_origin": False, "is_cdn": True, "primary_ip": "104.21.1.1", "dns_ips": ["104.21.1.1"]},
            {"subdomain": "api.example.com", "is_origin": True, "is_cdn": False, "primary_ip": "198.51.100.7", "dns_ips": ["198.51.100.7"]},
            {"subdomain": "vpn.example.com", "is_origin": False, "is_cdn": False, "primary_ip": "198.51.100.2", "dns_ips": ["198.51.100.2"]},
        ]
        buckets = _prioritize_ips_for_recon(results)
        self.assertEqual(buckets["origin_ips"], ["198.51.100.7"])
        self.assertEqual(buckets["tls_targets"], ["198.51.100.7", "198.51.100.2"])
        self.assertEqual(buckets["all_prioritized"], ["198.51.100.7", "198.51.100.2", "104.21.1.1"])


if __name__ == "__main__":
    unittest.main()
