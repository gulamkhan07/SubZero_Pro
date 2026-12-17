"""
On-Demand Live HTTP / Web Service Status & Enterprise WAF Prober.
Strictly decoupled from pure DNS discovery. Checks live status codes, server headers,
WAF signatures (Cloudflare, AWS, Azure, Google Cloud Armor, Akamai, F5, Imperva, etc.),
titles, and latency.
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor, as_completed
import random
import re
import socket
import threading
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import dns.resolver
import requests
import urllib3
from enumerator.intelligence.correlation import GLOBAL_CORRELATION_ENGINE
from enumerator.ip_intel import (
    detect_waf_from_http,
    extract_tls_cert_from_response,
    probe_waf_trigger_differential,
    classify_ips,
    classify_ip,
    get_ip_geo,
)

# Suppress insecure HTTPS warning for internal/self-signed certs during probing
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Rotating modern browser User-Agents to prevent bot signature detection
BROWSER_USER_AGENTS: List[str] = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:128.0) Gecko/20100101 Firefox/128.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15',
]

PROBE_HEADERS = {
    'User-Agent': BROWSER_USER_AGENTS[0],
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate, br',
    'Connection': 'keep-alive',
    'Upgrade-Insecure-Requests': '1',
    'Sec-Fetch-Dest': 'document',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-User': '?1'
}


def _get_probe_headers() -> Dict[str, str]:
    """Generates realistic HTTP request headers with randomized User-Agent rotation."""
    headers = dict(PROBE_HEADERS)
    headers['User-Agent'] = random.choice(BROWSER_USER_AGENTS)
    return headers


class _HttpRateLimiter:
    """
    Thread-safe token-bucket rate limiter with randomized micro-jitter and
    adaptive WAF cooldown backoff.

    Attributes:
        rate: Maximum requests per second (QPS cap).
        jitter: If True, applies +/-20% random variance to break robotic cadence.
        cooldown_seconds: Sleep duration upon detecting HTTP 429 or WAF challenge block.
    """

    def __init__(self, rate: float = 15.0, jitter: bool = True, cooldown_seconds: float = 4.0):
        self._rate = max(float(rate), 0.5)
        self._base_interval = 1.0 / self._rate
        self._jitter = bool(jitter)
        self._cooldown_seconds = max(float(cooldown_seconds), 1.0)
        self._lock = threading.Lock()
        self._last_time = time.monotonic()
        self._cooldown_until = 0.0
        self._backoff_count = 0

    def acquire(self) -> None:
        """Blocks until a token is available, observing any active cooldown and applying jitter."""
        with self._lock:
            now = time.monotonic()
            # If in adaptive cooldown, pause until cooldown expires
            if now < self._cooldown_until:
                sleep_cooldown = self._cooldown_until - now
                time.sleep(sleep_cooldown)
                now = time.monotonic()
                self._last_time = now

            interval = self._base_interval
            if self._jitter:
                # +/-20% randomized variance to blur robotic cadence
                interval *= random.uniform(0.80, 1.20)

            wait = interval - (now - self._last_time)
            if wait > 0:
                time.sleep(wait)
            self._last_time = time.monotonic()

    def report_throttle(self) -> None:
        """Called when a worker encounters an HTTP 429 or WAF block.
        Synchronizes an immediate cooldown across all worker threads.
        """
        with self._lock:
            now = time.monotonic()
            self._backoff_count += 1
            multiplier = min(1.0 + (self._backoff_count * 0.5), 3.0)
            self._cooldown_until = max(self._cooldown_until, now + (self._cooldown_seconds * multiplier))


def _resolve_host_ip(host: str) -> str:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if infos:
            for family, _, _, _, sockaddr in infos:
                if family == socket.AF_INET:
                    return sockaddr[0]
            return infos[0][4][0]
    except Exception:
        pass
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


def _resolve_host_cname(host: str, timeout: float = 1.2) -> str:
    """Fast optional CNAME lookup for live probe correlation."""
    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = timeout
        resolver.lifetime = timeout
        answers = resolver.resolve(host, "CNAME")
        for rdata in answers:
            return str(rdata.target).rstrip(".").lower()
    except Exception:
        pass
    return ""


def _read_body_preview(resp: requests.Response, max_bytes: int = 32768) -> str:
    """Reads up to max_bytes across response stream chunks with safe mock fallback."""
    try:
        chunks: List[bytes] = []
        total = 0
        for piece in resp.iter_content(8192):
            if not piece:
                continue
            if isinstance(piece, str):
                piece_bytes = piece.encode('utf-8', errors='ignore')
            elif isinstance(piece, bytes):
                piece_bytes = piece
            else:
                break
            chunks.append(piece_bytes)
            total += len(piece_bytes)
            if total >= max_bytes:
                break
        if chunks:
            return b"".join(chunks)[:max_bytes].decode('utf-8', errors='ignore')
    except Exception:
        pass
    text_attr = getattr(resp, 'text', '')
    return text_attr[:max_bytes] if isinstance(text_attr, str) else ""


def _build_correlation_evidence(corr, resolved_ip: str, resolved_cname: str) -> str:
    """Formats concise human-readable evidence from CorrelationEngine result."""
    if corr.evidence.cname_match and resolved_cname:
        return f"CNAME Match ({resolved_cname})"
    if corr.evidence.cidr_match and resolved_ip:
        return f"IP Range Match ({resolved_ip})"
    if corr.evidence.asn_match and corr.asn:
        org_suffix = f": {corr.asn_org}" if corr.asn_org else ""
        return f"ASN Match (AS{corr.asn}{org_suffix})"
    return corr.label or ""


def _probe_single_host(
    host: str,
    timeout: float = 3.0,
    specific_resolver: str = None,
    known_ip: str = "",
    rate_limiter: Optional[_HttpRateLimiter] = None,
    known_cname: str = "",
    waf_trigger: bool = False,
) -> dict:
    host = host.strip().lower()
    if not host:
        return {}

    # Quick IP resolution for WAF / origin matching (use known_ip from DNS if provided)
    resolved_ip = known_ip or _resolve_host_ip(host)

    # Try HTTPS first, fallback to HTTP
    endpoints = [f"https://{host}", f"http://{host}"]
    last_err = None

    for url in endpoints:
        r = None
        if rate_limiter is not None:
            rate_limiter.acquire()
        t_start = time.perf_counter()
        try:
            r = requests.get(
                url,
                headers=_get_probe_headers(),
                timeout=timeout,
                verify=False,
                allow_redirects=True,
                stream=True
            )
            elapsed_ms = int((time.perf_counter() - t_start) * 1000)

            # Extract peer TLS metadata while stream socket is still open (0 extra round-trips)
            tls_cert = extract_tls_cert_from_response(r) if url.startswith("https://") else None

            # Read up to 32KB across chunks for title and WAF challenge extraction
            body_chunk = _read_body_preview(r, 32768)

            title = ""
            if body_chunk:
                m = re.search(r'<title[^>]*>(.*?)</title>', body_chunk, re.IGNORECASE | re.DOTALL)
                if m:
                    title = ' '.join(m.group(1).split()).strip()[:90]

            server = ''
            headers_dict = dict(r.headers) if hasattr(r, 'headers') and r.headers else {}
            if headers_dict:
                server = (headers_dict.get('Server') or headers_dict.get('server') or '').strip()[:40]

            status = r.status_code
            final_url = r.url
            hist_list = getattr(r, 'history', None)
            redirect_chain = [getattr(hist, 'url', str(hist)) for hist in hist_list] if isinstance(hist_list, (list, tuple)) else []

            # Check if redirected to a third-party host (Phase 18)
            final_host = (urlparse(final_url).hostname or "").lower()
            orig_host = host.lower()
            is_third_party_redirect = bool(final_host and not (final_host == orig_host or final_host.endswith(f".{orig_host}") or orig_host.endswith(f".{final_host}")))

            # Multi-tier WAF analysis: HTTP headers/cookies/body -> CNAME -> CIDR -> Team Cymru ASN
            # If third-party redirected, check initial response to avoid attributing external provider WAF
            if is_third_party_redirect and isinstance(hist_list, (list, tuple)) and hist_list:
                first_h = hist_list[0]
                init_headers = dict(first_h.headers) if hasattr(first_h, 'headers') and isinstance(getattr(first_h, 'headers', None), (dict, list)) else {}
                init_status = getattr(first_h, 'status_code', 0)
                waf_info = detect_waf_from_http(init_headers, "", init_status)
            else:
                waf_info = detect_waf_from_http(headers_dict, body_chunk, status, tls_info=tls_cert)
                if waf_trigger and waf_info is None:
                    if rate_limiter is not None:
                        rate_limiter.acquire()
                    waf_info = probe_waf_trigger_differential(
                        final_url or url,
                        headers=_get_probe_headers(),
                        baseline_status=status,
                        baseline_body=body_chunk,
                        timeout=timeout,
                        allow_redirects=False,
                    )

            resolved_cname = known_cname.strip().lower().rstrip(".") if known_cname else ""
            if not resolved_cname and not known_ip and resolved_ip and not is_third_party_redirect and not waf_info:
                resolved_cname = _resolve_host_cname(host)

            corr = (
                GLOBAL_CORRELATION_ENGINE.classify_single_ip(
                    resolved_ip,
                    cname_str=resolved_cname,
                    http_waf_info=waf_info,
                    live_asn=bool(not is_third_party_redirect),
                )
                if resolved_ip
                else None
            )

            waf_detected = False
            waf_provider = ""
            waf_badge = "waf"
            waf_evidence = ""

            if waf_info:
                waf_detected = True
                waf_provider = waf_info['waf_provider']
                waf_badge = waf_info['badge_type']
                waf_evidence = waf_info.get('evidence', '')
            elif corr and (corr.is_cdn or corr.waf_confirmed):
                waf_detected = True
                waf_provider = corr.waf_provider
                waf_badge = corr.badge_type
                waf_evidence = _build_correlation_evidence(corr, resolved_ip, resolved_cname)
            elif not corr and resolved_cname:
                cname_only = GLOBAL_CORRELATION_ENGINE.classify_cname_strict(resolved_cname)
                if cname_only and cname_only.get('is_cdn'):
                    waf_detected = True
                    waf_provider = cname_only['waf_provider']
                    waf_badge = cname_only['badge_type']
                    waf_evidence = f"CNAME Match ({resolved_cname})"

            waf_layers = (
                waf_info.get('layers', [waf_provider])
                if waf_info
                else ([waf_provider] if waf_detected and waf_provider else [])
            )

            # If server is empty but WAF is detected, display the WAF platform
            display_server = server
            if not display_server or display_server in ('—', 'Hidden'):
                if waf_detected:
                    display_server = waf_provider
            elif waf_detected and waf_badge != 'origin' and waf_provider.lower() not in display_server.lower():
                display_server = f"{display_server} ({waf_provider})"

            # If WAF rate limit (429) or challenge (403) detected, notify rate limiter to back off
            if rate_limiter is not None and (status == 429 or (status == 403 and waf_detected)):
                rate_limiter.report_throttle()

            geo = get_ip_geo(resolved_ip) if resolved_ip else {"country_name": "Unknown", "country_code": "", "country_flag": "🌐"}
            if geo.get("country_name") in ("Global", "Unknown") and corr and corr.country_code:
                geo = {
                    "country_name": corr.country_name,
                    "country_code": corr.country_code,
                    "country_flag": corr.country_flag,
                }

            return {
                'host': host,
                'subdomain': host,
                'alive': True,
                'status_code': status,
                'title': title or '—',
                'server': display_server or '—',
                'waf_detected': waf_detected,
                'waf_provider': waf_provider,
                'waf_badge': waf_badge,
                'waf_evidence': waf_evidence,
                'waf_confirmed': corr.waf_confirmed if corr else bool(waf_info),
                'waf_confidence': corr.confidence if corr else ('high' if waf_info else 'none'),
                'waf_layers': waf_layers,
                'network_provider': corr.network_provider if corr else '',
                'asn': corr.asn if corr else None,
                'asn_org': corr.asn_org if corr else '',
                'country_name': geo.get('country_name', 'Global'),
                'country_code': geo.get('country_code', ''),
                'country_flag': geo.get('country_flag', '🌐'),
                'is_cdn': corr.is_cdn if corr else bool(waf_detected),
                'is_origin': corr.is_origin if corr else False,
                'ip': resolved_ip,
                'response_time_ms': elapsed_ms,
                'url': final_url,
                'protocol': 'https' if final_url.startswith('https') else 'http',
                'redirect_chain': redirect_chain,
                'error': None
            }
        except requests.exceptions.SSLError:
            continue
        except requests.exceptions.ConnectionError:
            last_err = 'Connection Refused'
            continue
        except requests.exceptions.Timeout:
            last_err = 'Connection Timeout'
            continue
        except Exception as e:
            last_err = str(e)[:50]
            continue
        finally:
            if r is not None:
                try:
                    r.close()
                except Exception:
                    pass

    # HTTP failed; check DNS status across multi-resolvers to determine if domain is truly dead
    dns_info = {}
    try:
        from enumerator.dns_resolver import check_domain_multi_resolver
        dns_info = check_domain_multi_resolver(host, specific_resolver=specific_resolver)
    except Exception:
        pass

    waf_detected = False
    waf_provider = ""
    waf_badge = "waf"
    dns_ips = dns_info.get('ips', [])
    if resolved_ip and resolved_ip not in dns_ips:
        dns_ips.append(resolved_ip)

    if dns_ips:
        ip_intel_res = classify_ips(dns_ips, cname=known_cname, live_asn=True)
        if ip_intel_res.get('is_cdn'):
            waf_detected = True
            waf_provider = ip_intel_res.get('waf_provider', '')
            waf_badge = ip_intel_res.get('badge_type', 'waf')

    if dns_info.get('alive'):
        resolver_str = dns_info.get('resolver', 'Public DNS')
        ip_hint = f" [{dns_ips[0]}]" if dns_ips else ""
        error_msg = f"Port 80/443 closed (DNS Live via {resolver_str}{ip_hint})"
        dns_status = 'resolved'
        dns_resolver = resolver_str
    else:
        error_msg = "Dead (DNS Unresolved across all public resolvers)" if not specific_resolver or specific_resolver == 'all' else f"Dead / Unresolved via {specific_resolver.title()}"
        dns_status = 'unresolved'
        dns_resolver = dns_info.get('resolver') or 'None (Dead across all resolvers)'

    return {
        'host': host,
        'subdomain': host,
        'alive': False,
        'status_code': 0,
        'title': '—',
        'server': waf_provider if waf_detected else '—',
        'waf_detected': waf_detected,
        'waf_provider': waf_provider,
        'waf_badge': waf_badge,
        'ip': dns_ips[0] if dns_ips else resolved_ip,
        'url': f'http://{host}',
        'protocol': 'none',
        'error': error_msg,
        'dns_status': dns_status,
        'dns_resolver': dns_resolver,
        'dns_ips': dns_ips
    }


def probe_hosts(
    hosts: list,
    max_workers: int = 15,
    timeout: float = 3.0,
    specific_resolver: str = None,
    host_ips: dict = None,
    rate_limit: Optional[float] = None,
    jitter: bool = True,
    **kwargs
) -> list:
    unique_hosts = sorted(set(h.strip().lower() for h in hosts if h.strip()))
    if not unique_hosts:
        return []

    rate_limiter = None
    if rate_limit is not None and float(rate_limit) > 0:
        rate_limiter = _HttpRateLimiter(rate=float(rate_limit), jitter=jitter)

    effective_workers = max(1, min(int(max_workers) if max_workers else 15, 20, len(unique_hosts)))
    if rate_limiter is not None and effective_workers > int(rate_limiter._rate):
        effective_workers = max(1, min(effective_workers, int(rate_limiter._rate)))

    results = []
    host_ips_map = host_ips or {}
    host_cnames_map = kwargs.get('host_cnames') or {}
    waf_trigger = bool(kwargs.get('waf_trigger', False))
    with ThreadPoolExecutor(max_workers=effective_workers) as pool:
        futures = [
            pool.submit(
                _probe_single_host,
                h,
                timeout,
                specific_resolver,
                host_ips_map.get(h, ""),
                rate_limiter,
                host_cnames_map.get(h, ""),
                waf_trigger,
            )
            for h in unique_hosts
        ]
        for f in as_completed(futures):
            res = f.result()
            if res:
                results.append(res)

    # Sort results: live 200s first, then other live codes, then offline
    def sort_key(item):
        code = item.get('status_code', 0)
        if code == 200:
            return 0
        if code > 0:
            return 1
        return 2

    return sorted(results, key=sort_key)
