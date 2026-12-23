"""
Shared HTTP Request Utilities with Rate Limiting, Deadlines & Retry Logic.
Provides thread-local pooled sessions, exponential backoff with jitter, HTTP-date Retry-After,
bounded streaming reads, and per-thread provider diagnostics.
"""
__author__ = "SubZero Community"

from email.utils import parsedate_to_datetime
import datetime
import logging
import random
import threading
import time
from typing import Optional

import requests
import requests.adapters

logger = logging.getLogger('subzero')

_thread_local = threading.local()
_IDEMPOTENT_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS'})
_DEFAULT_MAX_BYTES = 20 * 1024 * 1024  # 20 MB cap for passive CT API responses

USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
]


class _TimeoutAdapter(requests.adapters.HTTPAdapter):
    """HTTPAdapter enforcing a default timeout even when requests forwards timeout=None."""
    DEFAULT_TIMEOUT = 15

    def __init__(self, timeout=None, **kwargs):
        self.timeout = timeout or self.DEFAULT_TIMEOUT
        super().__init__(**kwargs)

    def send(self, *args, **kwargs):
        if kwargs.get('timeout') is None:
            kwargs['timeout'] = self.timeout
        return super().send(*args, **kwargs)


def get_session() -> requests.Session:
    """Returns a thread-local requests.Session (eliminates cross-thread CookieJar races)."""
    sess = getattr(_thread_local, 'session', None)
    if sess is None:
        sess = requests.Session()
        adapter = _TimeoutAdapter(
            timeout=15,
            pool_connections=32,
            pool_maxsize=32,
            max_retries=0,
        )
        sess.mount('http://', adapter)
        sess.mount('https://', adapter)
        _thread_local.session = sess
    return sess


def random_user_agent() -> str:
    """Return a random User-Agent header to reduce fingerprinting blocks."""
    return random.choice(USER_AGENTS)


# ---------------------------------------------------------------------------
# Per-provider throttling via monotonic timestamps (sleeps outside lock)
# ---------------------------------------------------------------------------
_provider_timestamps: dict = {}
_throttle_lock = threading.Lock()


def throttle(provider: str, min_interval: float = 1.0):
    """Enforce minimum interval between requests to the same provider."""
    wait = 0.0
    with _throttle_lock:
        last = _provider_timestamps.get(provider, 0.0)
        now = time.monotonic()
        diff = now - last
        if diff < min_interval:
            wait = min_interval - diff
            _provider_timestamps[provider] = now + wait
        else:
            _provider_timestamps[provider] = now
    if wait > 0:
        time.sleep(wait)


# ---------------------------------------------------------------------------
# Thread-local per-provider error diagnostics (no cross-scan race conditions)
# ---------------------------------------------------------------------------
def _get_tls_errors() -> dict:
    errs = getattr(_thread_local, 'provider_errors', None)
    if errs is None:
        errs = {}
        _thread_local.provider_errors = errs
    return errs


def get_provider_last_error(provider: str) -> str:
    """Returns the most recent failure reason recorded for a provider on this thread."""
    return _get_tls_errors().get(provider, '')


def set_provider_last_error(provider: str, error_msg: str):
    """Sets the most recent failure reason recorded for a provider on this thread."""
    _get_tls_errors()[provider] = error_msg


def _diagnose_exception(exc: Exception, timeout: float = 15.0) -> str:
    """Translates raw python requests/socket exceptions into clear, actionable messages."""
    msg = str(exc)
    exc_type = type(exc).__name__

    if isinstance(exc, requests.exceptions.SSLError) or 'SSLError' in exc_type:
        return "SSL certificate verification failed (check corporate proxy / CA store)"
    if isinstance(exc, (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout, requests.Timeout)):
        return f"Connection timed out after {int(timeout)}s (high latency or firewall dropped packet)"
    if isinstance(exc, requests.exceptions.ConnectionError):
        lower_msg = msg.lower()
        if 'getaddrinfo failed' in lower_msg or 'nameresolutionerror' in lower_msg or 'dns' in lower_msg:
            return "DNS name resolution failed (check internet connection / DNS resolver)"
        if 'connection refused' in lower_msg:
            return "Connection refused by remote host"
        if 'connection reset' in lower_msg:
            return "Connection reset by peer / firewall"
        return "Network connection failed (unreachable host)"
    return f"Request error ({exc_type}): {msg[:120]}"


def _compute_retry_sleep(resp, attempt: int, base_delay: float, max_delay: float) -> float:
    """Computes sleep duration honoring numeric or HTTP-date Retry-After headers on 429/503."""
    if resp is not None and getattr(resp, 'status_code', None) in (429, 503):
        try:
            headers_obj = getattr(resp, 'headers', None)
            raw_ra = headers_obj.get('Retry-After') if headers_obj is not None else None
            if raw_ra is not None and isinstance(raw_ra, (str, int, float)):
                ra_str = str(raw_ra).strip()
                parsed: Optional[float] = None
                try:
                    parsed = float(ra_str)
                except ValueError:
                    dt = parsedate_to_datetime(ra_str)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=datetime.timezone.utc)
                    parsed = (dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
                if parsed is not None and parsed > 0:
                    return min(max(max_delay, 20.0), max(1.0, parsed))
        except Exception:
            pass
    delay = min(base_delay * (2 ** attempt), max_delay)
    return delay + random.uniform(0, delay * 0.3)


def _read_bounded_response(resp, max_bytes: int = _DEFAULT_MAX_BYTES) -> None:
    """Reads streamed response bytes up to max_bytes and populates resp._content safely."""
    if getattr(resp, '_content_consumed', False) or not hasattr(resp, 'iter_content'):
        return
    if getattr(resp, 'raw', None) is None:
        return
    chunks = []
    total = 0
    try:
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= max_bytes:
                logger.debug("Response exceeded %d byte cap; truncating safely.", max_bytes)
                break
        resp._content = b"".join(chunks)[:max_bytes]
        resp._content_consumed = True
    finally:
        try:
            resp.close()
        except Exception:
            pass


def retry_request(
    url: str,
    provider: str,
    *,
    method: str = 'GET',
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 15.0,
    timeout: float = 15.0,
    headers: dict = None,
    params: dict = None,
    min_interval: float = 0.5,
    raise_on_failure: bool = False,
    deadline: Optional[float] = None,
    max_bytes: int = _DEFAULT_MAX_BYTES,
):
    """
    HTTP request with exponential backoff + jitter, per-provider throttling,
    optional wall-clock deadline, and bounded response body reads.
    """
    session = get_session()
    req_headers = dict(headers) if headers else {}
    if 'User-Agent' not in req_headers:
        req_headers['User-Agent'] = random_user_agent()
    req_headers.setdefault('Accept-Language', 'en-US,en;q=0.9')

    upper_method = method.upper()
    allow_retry = upper_method in _IDEMPOTENT_METHODS
    effective_retries = max_retries if allow_retry else 1

    last_exc = None
    last_diagnostic = ""

    for attempt in range(effective_retries):
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                last_diagnostic = f"{provider} wall-clock deadline reached"
                break
            req_timeout = max(0.5, min(float(timeout), remaining))
        else:
            req_timeout = float(timeout)

        throttle(provider, min_interval)
        try:
            if upper_method == 'GET':
                resp = session.get(url, headers=req_headers, params=params, timeout=req_timeout, stream=True)
            else:
                resp = session.request(upper_method, url, headers=req_headers, params=params, timeout=req_timeout, stream=True)

            if resp.status_code == 200:
                _read_bounded_response(resp, max_bytes=max_bytes)
                set_provider_last_error(provider, '')
                return resp

            if resp.status_code == 429:
                _read_bounded_response(resp, max_bytes=8192)
                last_diagnostic = "API rate limit reached (HTTP 429 Too Many Requests)"
                if attempt + 1 < effective_retries:
                    sleep_s = _compute_retry_sleep(resp, attempt, base_delay, max_delay)
                    if deadline is not None:
                        rem = deadline - time.monotonic()
                        if rem <= sleep_s:
                            set_provider_last_error(provider, last_diagnostic)
                            return resp
                    time.sleep(sleep_s)
                    continue
                set_provider_last_error(provider, last_diagnostic)
                return resp

            if resp.status_code in (500, 502, 503, 504, 520, 521, 522, 523, 524, 525, 530):
                _read_bounded_response(resp, max_bytes=8192)
                last_diagnostic = f"Remote server temporarily unavailable (HTTP {resp.status_code})"
                if attempt + 1 < effective_retries:
                    sleep_s = _compute_retry_sleep(resp, attempt, base_delay, max_delay)
                    if deadline is not None and (deadline - time.monotonic()) <= sleep_s:
                        set_provider_last_error(provider, last_diagnostic)
                        return resp
                    time.sleep(sleep_s)
                    continue
                set_provider_last_error(provider, last_diagnostic)
                return resp

            _read_bounded_response(resp, max_bytes=min(max_bytes, 262144))
            if resp.status_code == 403:
                last_diagnostic = "Access forbidden / Cloudflare challenge (HTTP 403)"
            elif resp.status_code == 404:
                last_diagnostic = "Target resource not found (HTTP 404)"
            else:
                last_diagnostic = f"Remote returned HTTP {resp.status_code}"
            set_provider_last_error(provider, last_diagnostic)
            return resp

        except (
            requests.exceptions.SSLError,
            requests.exceptions.InvalidURL,
            requests.exceptions.MissingSchema,
            requests.exceptions.TooManyRedirects,
        ) as exc:
            # Non-transient errors: fail fast instead of retrying
            last_exc = exc
            last_diagnostic = _diagnose_exception(exc, req_timeout)
            break

        except (requests.Timeout, requests.ConnectionError, requests.RequestException) as exc:
            last_exc = exc
            last_diagnostic = _diagnose_exception(exc, req_timeout)
            if attempt + 1 < effective_retries:
                delay = min(base_delay * (2 ** attempt), max_delay) + random.uniform(0, 1)
                if deadline is not None and (deadline - time.monotonic()) <= delay:
                    break
                time.sleep(delay)

    if last_diagnostic:
        set_provider_last_error(provider, last_diagnostic)

    if raise_on_failure and last_exc:
        raise last_exc
    return None


def check_network_connectivity(test_endpoints=None, timeout: float = 3.5) -> dict:
    """Checks if this host has active internet connectivity and working DNS."""
    if test_endpoints is None:
        test_endpoints = [
            ('Cloudflare Public DNS', 'https://1.1.1.1'),
            ('Google Public DNS', 'https://8.8.8.8'),
            ('Quad9 DNS', 'https://9.9.9.9'),
        ]

    session = get_session()
    errors = []

    for name, endpoint in test_endpoints:
        try:
            r = session.head(endpoint, timeout=timeout, headers={'User-Agent': random_user_agent()})
            if r.status_code in (200, 301, 302, 400, 403, 405):
                return {'online': True, 'tested_endpoint': name, 'status': 'connected'}
        except Exception as exc:
            errors.append(f"{name}: {_diagnose_exception(exc, timeout)}")

    return {
        'online': False,
        'status': 'offline_or_blocked',
        'errors': errors,
        'advice': "Check your internet connection, WiFi, proxy settings, or firewall.",
    }
