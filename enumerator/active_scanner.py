"""
Active Subdomain Discovery Module.
Performs firewall-resilient concurrent DNS wordlist brute-forcing via Anycast DoH
with allowlisted wordlists, cooperative cancellation, wildcard filtering, and zero OS DNS leaks.
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests
from requests.adapters import HTTPAdapter

from enumerator.request_utils import random_user_agent

DEFAULT_RATE_LIMIT = 150
_ALLOWED_WORDLIST_SIZES: Tuple[str, ...] = ("100", "1000", "1500", "5000", "10000", "20000")
_SAFE_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$", re.I)


class _TokenBucketRateLimiter:
    """Thread-safe token-bucket rate limiter that sleeps OUTSIDE the lock."""

    def __init__(self, rate: float):
        self._rate = max(float(rate), 1.0)
        self._interval = 1.0 / self._rate
        self._lock = threading.Lock()
        self._next_allowed = time.monotonic()

    def acquire(self) -> None:
        with self._lock:
            now = time.monotonic()
            if now < self._next_allowed:
                wait = self._next_allowed - now
                self._next_allowed += self._interval
            else:
                wait = 0.0
                self._next_allowed = now + self._interval
        if wait > 0:
            time.sleep(wait)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
WORDLISTS_DIR = PROJECT_ROOT / 'wordlists'

COMMON_SUBDOMAINS = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "mail2", "test",
    "portal", "ns", "ww1", "host", "support", "dev", "bbs", "ww42",
    "mx", "email", "cloud", "1", "mail1", "2", "forum", "admin",
    "my", "beta", "api", "mobile", "news", "docs", "apps", "cdn",
    "stage", "staging", "app", "auth", "login", "register", "signup",
    "dashboard", "panel", "cpanel", "whm", "web", "router", "gateway",
    "gw", "intranet", "internal", "corp", "corpmail", "office", "owa",
    "exchange", "autodiscover", "sip", "lyncdiscover", "meet", "chat",
    "slack", "jira", "confluence", "git", "gitlab", "github", "bitbucket",
    "ci", "jenkins", "travis", "sonar", "artifactory", "nexus", "sentry",
    "grafana", "prometheus", "kibana", "elastic", "es", "elk", "log",
    "logs", "monitor", "monitoring", "nagios", "zabbix", "status", "health",
    "db", "database", "sql", "mysql", "postgres", "redis", "mongo",
    "oracle", "mssql", "memcached", "rabbitmq", "kafka", "analytics",
    "bi", "data", "warehouse", "redshift", "hadoop", "spark", "tableau",
    "static", "assets", "media", "img", "images", "css", "js",
    "files", "download", "downloads", "upload", "uploads", "storage",
    "s3", "bucket", "content", "video", "videos", "stream", "live",
    "pay", "payment", "checkout", "billing", "invoice", "finance",
    "wallet", "crypto", "auth0", "sso", "identity", "accounts", "id",
    "oauth", "saml", "ldap", "ad", "dc", "vpn1", "vpn2", "openvpn",
    "ssl", "wireguard", "ipsec", "fw", "firewall", "proxy", "squid",
    "waf", "lb", "balancer", "traefik", "nginx", "haproxy", "envoy",
    "api-dev", "api-stage", "api-staging", "api-prod", "api-v1", "api-v2",
    "v1", "v2", "v3", "graphql", "rest", "grpc", "ws", "wss", "socket",
    "connect", "nodes", "cluster", "k8s", "kubernetes", "swarm", "docker",
    "node1", "node2", "node3", "prod", "production", "uat", "qa",
    "dev1", "dev2", "test1", "test2", "sandbox", "lab", "poc",
    "demo", "preview", "review", "canary", "alpha", "edge", "nightly",
    "customer", "client", "members", "partners", "vendors", "affiliates",
    "sales", "marketing", "leads", "crm", "salesforce", "hubspot", "zendesk",
    "help", "faq", "kb", "knowledge", "community", "careers", "jobs",
    "hr", "people", "wiki", "intra", "net", "network", "lan", "wifi",
    "guest", "public", "private", "dmz", "mgmt", "management", "jump",
    "bastion", "ssh", "rdp", "vnc", "telnet", "term", "console",
    "backup", "backups", "bak", "old", "new", "temp", "tmp",
    "ns3", "ns4", "dns", "dns1", "dns2", "whois", "spf", "dmarc",
    "mail3", "mx1", "mx2", "relay", "filter", "antispam", "postmaster",
]

_WORDLIST_ALLOWLIST: Dict[str, Tuple[str, Optional[int]]] = {
    "100": ("subdomains_5000.txt", 100),
    "1000": ("subdomains_5000.txt", 1000),
    "1500": ("subdomains_5000.txt", 1500),
    "5000": ("subdomains_5000.txt", None),
    "10000": ("subdomains_10000.txt", None),
    "20000": ("subdomains_20000.txt", None),
}
_DOH_ENDPOINTS: Tuple[str, ...] = (
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
)


@lru_cache(maxsize=8)
def load_wordlist(size_or_name: str = "5000") -> List[str]:
    """
    Loads an allowlisted wordlist from WORDLISTS_DIR strictly without path traversal.
    Supports exact slicing for '100', '1000', and '1500' from subdomains_5000.txt.
    """
    name = str(size_or_name or "5000").strip()
    if any(sep in name for sep in ("/", "\\", "..")) or ":" in name:
        raise ValueError(f"Invalid wordlist name (path traversal rejected): {name}")

    spec = _WORDLIST_ALLOWLIST.get(name)
    if spec is None:
        # Strict allowlist: reject unknown arbitrary filenames
        raise ValueError(f"Unknown wordlist '{name}'. Allowed: {', '.join(_ALLOWED_WORDLIST_SIZES)}")

    filename, slice_limit = spec
    wl_root = WORDLISTS_DIR.resolve()
    target_path = (WORDLISTS_DIR / filename).resolve()
    if not target_path.is_relative_to(wl_root):
        raise ValueError("Wordlist path escaped WORDLISTS_DIR.")

    if target_path.is_file():
        with open(target_path, 'r', encoding='utf-8', errors='ignore') as f:
            words = [line.strip().lower() for line in f if line.strip() and not line.startswith('#')]
        if words:
            return words[:slice_limit] if slice_limit else words

    return COMMON_SUBDOMAINS[:slice_limit] if slice_limit else list(COMMON_SUBDOMAINS)


def check_wildcard_dns(domain: str) -> bool:
    """Checks if domain has a wildcard DNS record (*.domain.com) using multi-probe public DNS."""
    try:
        from enumerator.wildcard_detector import detect_wildcard_dns
        info = detect_wildcard_dns(domain, timeout=1.5)
        return bool(info.get('is_wildcard'))
    except Exception:
        return False


def _get_doh_session(thread_local: threading.local, pool_size: int) -> requests.Session:
    sess = getattr(thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size, max_retries=0)
        sess.mount("https://", adapter)
        sess.headers.update({
            "Accept": "application/dns-json",
            "User-Agent": random_user_agent(),
        })
        thread_local.session = sess
    return sess


def _resolve_single_host(
    cand: str,
    session_or_tls: Any,
    limiter: Optional[_TokenBucketRateLimiter] = None,
    *,
    allow_os_dns: bool = False,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[str, str, List[str], str]:
    """
    Resolves a candidate domain via dual-provider Anycast DoH (A + AAAA + CNAME).
    Never leaks queries to unencrypted OS DNS unless allow_os_dns=True.
    Returns (candidate, status, ips, cname).
    """
    if cancel_event is not None and cancel_event.is_set():
        return cand, "cancelled", [], ""

    if limiter is not None:
        limiter.acquire()

    if cancel_event is not None and cancel_event.is_set():
        return cand, "cancelled", [], ""

    sess = (
        session_or_tls
        if hasattr(session_or_tls, "get")
        else _get_doh_session(session_or_tls, 4)
    )

    start_idx = sum(ord(ch) for ch in cand) % len(_DOH_ENDPOINTS)
    ordered_endpoints = (_DOH_ENDPOINTS[start_idx], _DOH_ENDPOINTS[(start_idx + 1) % len(_DOH_ENDPOINTS)])
    for endpoint in ordered_endpoints:
        try:
            r = sess.get(f"{endpoint}?name={cand}&type=A", timeout=1.5)
            if r.status_code != 200:
                continue
            d = r.json()
            answers = d.get("Answer") or []
            ips = [a["data"] for a in answers if a.get("type") == 1 and a.get("data")]
            cnames = [str(a["data"]).rstrip(".").lower() for a in answers if a.get("type") == 5 and a.get("data")]
            if ips:
                return cand, "resolved", ips, (cnames[0] if cnames else "")
            status_code = d.get("Status")
            if status_code == 3:
                return cand, "nxdomain", [], (cnames[0] if cnames else "")
            if status_code == 0:
                # Check AAAA so IPv6-only subdomains are not falsely dropped as nxdomain
                try:
                    r6 = sess.get(f"{endpoint}?name={cand}&type=AAAA", timeout=1.5)
                    if r6.status_code == 200:
                        d6 = r6.json()
                        ans6 = d6.get("Answer") or []
                        ips6 = [a["data"] for a in ans6 if a.get("type") == 28 and a.get("data")]
                        if ips6:
                            return cand, "resolved", ips6, (cnames[0] if cnames else "")
                except Exception:
                    pass
                if cnames:
                    return cand, "resolved", [], cnames[0]
                return cand, "nxdomain", [], ""
        except Exception:
            continue

    if allow_os_dns:
        import socket
        try:
            r = socket.getaddrinfo(cand, None)
            ips = sorted({x[4][0] for x in r if x and len(x) > 4})
            if ips:
                return cand, "resolved", ips, ""
        except Exception:
            pass

    return cand, "nxdomain", [], ""


def dns_brute_force(
    domain: str,
    wordlist: List[str] = None,
    max_workers: int = 60,
    wordlist_size: str = "5000",
    log_callback=None,
    verbose: bool = True,
    allow_wildcard_filtering: bool = False,
    wildcard_ips: Optional[List[str]] = None,
    wildcard_info: Optional[Dict[str, Any]] = None,
    rate_limit: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
    allow_os_dns: bool = False,
    **kwargs,
) -> tuple:
    """
    Performs stealth, firewall-resilient active DNS brute-forcing via Anycast DoH
    with cooperative cancellation, chunked submission, and full IP+CNAME wildcard filtering.
    """
    if 'concurrency' in kwargs:
        max_workers = kwargs.pop('concurrency')
    if 'wordlist_name' in kwargs:
        wordlist_size = kwargs.pop('wordlist_name')
    if 'allow_wildcard' in kwargs:
        allow_wildcard_filtering = kwargs.pop('allow_wildcard')

    def log(msg: str):
        if log_callback:
            try:
                log_callback(msg)
            except Exception:
                pass

    root = domain.strip().lower().rstrip('.')
    if not root:
        return [], "Invalid root domain", 0

    log(f"[*] Starting Active DNS Brute-Force for: {root}")

    # Full wildcard baseline (IPs + CNAMEs)
    wc_info: Dict[str, Any] = {'is_wildcard': False, 'wildcard_ips': [], 'wildcard_cnames': []}
    if isinstance(wildcard_info, dict):
        wc_info = wildcard_info
    elif wildcard_ips is not None:
        wc_info = {
            'is_wildcard': len(wildcard_ips) > 0,
            'wildcard_ips': list(wildcard_ips),
            'wildcard_cnames': [],
        }
    else:
        log(f"[*] Probing wildcard DNS on *.{root}...")
        try:
            if getattr(check_wildcard_dns, "__module__", "") != __name__:
                wc_info = {'is_wildcard': bool(check_wildcard_dns(root)), 'wildcard_ips': [], 'wildcard_cnames': []}
            else:
                from enumerator.wildcard_detector import detect_wildcard_dns
                wc_info = detect_wildcard_dns(root, timeout=1.5)
        except Exception:
            wc_info = {'is_wildcard': False, 'wildcard_ips': [], 'wildcard_cnames': []}

    is_wc = bool(wc_info.get('is_wildcard'))
    wc_ip_set = set(wc_info.get('wildcard_ips') or [])
    wc_cname_set = {str(c).strip().lower().rstrip('.') for c in (wc_info.get('wildcard_cnames') or []) if c}

    if is_wc and not allow_wildcard_filtering:
        msg = f"Wildcard DNS detected on *.{root}. Active brute-forcing skipped to prevent false-positive flood."
        log(f"[!] {msg}")
        return [], msg, 0
    if is_wc:
        wc_summary = ', '.join(sorted(wc_ip_set or wc_cname_set)) or 'catchall baseline'
        log(f"[!] Wildcard DNS active on *.{root} ({wc_summary}). Baseline IP/CNAME filtering engaged.")
    else:
        log("[+] Wildcard check passed. Safe to proceed.")

    try:
        words = wordlist if wordlist is not None else load_wordlist(wordlist_size)
    except ValueError as exc:
        log(f"[!] {exc}")
        return [], str(exc), 0

    # Deduplicate and validate labels so invalid names (e.g. foo..root) never go out
    candidates: List[str] = []
    seen_cand: Set[str] = set()
    for w in words:
        if not isinstance(w, str):
            continue
        lbl = w.strip().lower().strip('.')
        if not lbl or not _SAFE_LABEL_RE.match(lbl):
            continue
        cand = f"{lbl}.{root}"
        if cand not in seen_cand:
            seen_cand.add(cand)
            candidates.append(cand)

    total_candidates = len(candidates)
    if total_candidates == 0:
        return [], "No valid wordlist candidates.", 0

    effective_workers = max(10, min(int(max_workers) if max_workers else 60, 80))
    progress_interval = 250 if total_candidates > 5000 else 100
    effective_rate = int(rate_limit) if rate_limit and int(rate_limit) > 0 else DEFAULT_RATE_LIMIT
    if effective_workers > effective_rate:
        effective_workers = max(10, effective_rate)
    limiter = _TokenBucketRateLimiter(effective_rate)
    log(f"[*] Wordlist loaded: {total_candidates:,} queries | {effective_workers} threads | Rate cap: ~{effective_rate:,} QPS")

    t_start = time.time()
    discovered: Set[str] = set()
    resolved_count = 0
    nxdomain_count = 0
    done_count = 0
    lock = threading.Lock()
    tls_sessions = threading.local()
    chunk_size = 500
    cancelled = False

    pool = ThreadPoolExecutor(max_workers=effective_workers)
    try:
        for start in range(0, total_candidates, chunk_size):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            batch = candidates[start : start + chunk_size]
            futures = {
                pool.submit(
                    _resolve_single_host,
                    cand,
                    tls_sessions,
                    limiter,
                    allow_os_dns=allow_os_dns,
                    cancel_event=cancel_event,
                ): cand
                for cand in batch
            }
            for fut in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    break
                try:
                    res_tuple = fut.result()
                    if len(res_tuple) == 4:
                        cand, status, ips, cname = res_tuple
                    else:
                        cand, status, ips = res_tuple
                        cname = ""
                except Exception:
                    cand, status, ips, cname = futures[fut], "nxdomain", [], ""

                if status == "cancelled":
                    cancelled = True
                    continue

                with lock:
                    done_count += 1
                    is_fp = False
                    if status == "resolved" and (ips or cname) and is_wc:
                        if ips and wc_ip_set and set(ips).issubset(wc_ip_set):
                            is_fp = True
                        elif cname and wc_cname_set and cname.lower().rstrip('.') in wc_cname_set:
                            is_fp = True
                    if status == "resolved" and (ips or cname) and not is_fp:
                        resolved_count += 1
                        discovered.add(cand)
                        num_str = f"#{done_count:04d}"
                        target_str = ', '.join(ips[:2]) if ips else f"CNAME:{cname}"
                        log(f"[ACTIVE-DNS {num_str}] [+] {cand} -> {target_str} [RESOLVED]")
                    else:
                        nxdomain_count += 1

                    if done_count % progress_interval == 0 or done_count == total_candidates:
                        pct = round((done_count / total_candidates) * 100) if total_candidates else 100
                        log(f"[ACTIVE-DNS PROGRESS] {done_count:,}/{total_candidates:,} ({pct}%) | Testing: {cand} | Active: {resolved_count} | NXDOMAIN: {nxdomain_count}")
            if cancelled:
                break
    finally:
        pool.shutdown(wait=not cancelled, cancel_futures=True)

    dur = round(time.time() - t_start, 2)
    rate = round(done_count / max(dur, 0.05))
    if cancelled:
        log(f"[ACTIVE-DNS CANCELLED] Stopped after {done_count:,}/{total_candidates:,} queries ({resolved_count} active found).")
        return sorted(discovered), "Cancelled", len(discovered)

    log(f"[ACTIVE-DNS COMPLETE] Finished {done_count:,} queries in {dur}s (~{rate:,} qps) — Active: {resolved_count}, NXDOMAIN: {nxdomain_count}.")
    results = sorted(discovered)
    return results, None, len(results)
