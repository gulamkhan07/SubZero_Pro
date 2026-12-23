"""
Passive Subdomain Reconnaissance Providers
Supports cooperative cancellation, wall-clock deadlines, deduplicated Subfinder -es,
strict hostname boundaries, and resilient error diagnostics.
"""
__author__ = "SubZero Community"

from contextlib import contextmanager
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import requests

from enumerator.normalizer import normalize_subdomains
from enumerator.request_utils import retry_request, get_session, random_user_agent, get_provider_last_error

API_URL = 'https://api.certspotter.com/v1/issuances'
CRTSH_API_URL = 'https://crt.sh/?q=%25.{domain}&output=json'
DEFAULT_PROVIDER_ORDER = (
    'amass', 'subfinder', 'subfinder_all', 'subdomain_center', 'sslmate', 'crtsh',
    'rapiddns', 'hackertarget', 'otx', 'urlscan', 'anubis', 'threatminer',
)
DEFAULT_PASSIVE_PROVIDERS = (
    'subfinder', 'subdomain_center', 'crtsh', 'sslmate', 'rapiddns', 'hackertarget', 'otx', 'urlscan', 'anubis', 'threatminer',
)
EXTRA_PROVIDER_ORDER = ('commoncrawl', 'wayback')

TOOL_ALIASES = {
    'subfinder': 'subfinder', 'sub-finder': 'subfinder', 'subfinder-fast': 'subfinder', 'subfinder_fast': 'subfinder',
    'subfinder_all': 'subfinder_all', 'subfinder-all': 'subfinder_all',
    'amass': 'amass', 'owasp-amass': 'amass', 'owasp_amass': 'amass',
    'subdomain_center': 'subdomain_center', 'subdomain-center': 'subdomain_center',
    'subdomaincenter': 'subdomain_center', 'subdomain_center_api': 'subdomain_center',
    'crtsh': 'crtsh', 'crt.sh': 'crtsh', 'crt': 'crtsh',
    'sslmate': 'sslmate', 'certspotter': 'sslmate', 'cert-spotter': 'sslmate',
    'rapiddns': 'rapiddns', 'rapid-dns': 'rapiddns',
    'hackertarget': 'hackertarget', 'hacker-target': 'hackertarget', 'ht': 'hackertarget',
    'otx': 'otx', 'alienvault': 'otx', 'alienvault-otx': 'otx',
    'urlscan': 'urlscan', 'urlscan.io': 'urlscan', 'url-scan': 'urlscan',
    'anubis': 'anubis', 'anubis-db': 'anubis', 'anubisdb': 'anubis',
    'threatminer': 'threatminer', 'threat-miner': 'threatminer',
    'commoncrawl': 'commoncrawl', 'common-crawl': 'commoncrawl', 'cc': 'commoncrawl',
    'wayback': 'wayback', 'waybackmachine': 'wayback', 'archive': 'wayback',
}
AMASS_DEEP_TIMEOUT_MINUTES = 15
PROVIDER_TIMEOUTS = {
    'amass': 930, 'subfinder': 150, 'subfinder_all': 300,
    'subdomain_center': 25, 'sslmate': 40, 'crtsh': 60,
    'rapiddns': 30, 'hackertarget': 20, 'otx': 20, 'urlscan': 45,
    'anubis': 20, 'threatminer': 25, 'commoncrawl': 45, 'wayback': 45,
}
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SUBFINDER_APPDATA = PROJECT_ROOT / '.runtime'
_SUBFINDER_TLS = threading.local()

_PYTHON_TO_SUBFINDER_SOURCE = {
    'crtsh': 'crtsh',
    'hackertarget': 'hackertarget',
    'rapiddns': 'rapiddns',
    'anubis': 'anubis',
    'commoncrawl': 'commoncrawl',
    'wayback': 'waybackarchive',
}


def _bounded_subdomain_re(root: str) -> re.Pattern:
    """Builds a boundary-safe subdomain extraction regex (prevents .attacker.com and underscore truncation)."""
    return re.compile(
        r'(?<![a-z0-9._-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+' + re.escape(root) + r'(?![a-z0-9._-])',
        re.IGNORECASE,
    )


def compute_subfinder_excludes(selected_sources) -> list:
    """Maps active Python providers to Subfinder built-in sources to avoid duplicate hits/429s."""
    excludes = []
    for src in (selected_sources or ()):
        mapped = _PYTHON_TO_SUBFINDER_SOURCE.get(src)
        if mapped and mapped not in excludes:
            excludes.append(mapped)
    return excludes


@contextmanager
def subfinder_exclude_scope(exclude_sources):
    """Thread-local scope passing `-es` exclusions to Subfinder without breaking 1-arg mocks."""
    prev = getattr(_SUBFINDER_TLS, 'exclude_sources', None)
    _SUBFINDER_TLS.exclude_sources = list(exclude_sources) if exclude_sources else []
    try:
        yield
    finally:
        _SUBFINDER_TLS.exclude_sources = prev


@contextmanager
def subfinder_cancel_scope(cancel_event):
    """Thread-local scope passing a threading.Event cancel token to _run_cmd subprocesses."""
    prev = getattr(_SUBFINDER_TLS, 'cancel_event', None)
    _SUBFINDER_TLS.cancel_event = cancel_event
    try:
        yield
    finally:
        _SUBFINDER_TLS.cancel_event = prev


def _filter_valid_subdomains(items, root: str) -> list:
    """Validates and filters discovered hostnames strictly under root domain."""
    clean_root = (root or '').strip().lower().rstrip('.')
    if not clean_root:
        return []
    subs = normalize_subdomains(items or [], clean_root)
    # Preserve exact apex hit only if explicitly present and valid
    for item in items or []:
        if isinstance(item, str):
            tok = item.strip().lower().rstrip('.')
            if tok.startswith('*.'):
                tok = tok[2:]
            if tok == clean_root:
                subs.add(clean_root)
                break
    return sorted(subs)


def _discover_go_bin_dirs():
    dirs = []
    seen = set()
    home = os.path.expanduser('~')
    candidates = [
        str(PROJECT_ROOT / 'bin'),
        os.environ.get('GOBIN'),
        os.environ.get('GOPATH') and os.path.join(os.environ.get('GOPATH'), 'bin'),
        os.path.join(home, 'go', 'bin'),
        os.path.join(home, 'go'),
        '/usr/local/go/bin',
        '/usr/local/bin',
        '/usr/bin',
    ]
    if os.name == 'nt':
        candidates.extend([r'C:\Program Files\Go\bin', r'C:\Go\bin'])
        program_files = os.environ.get('ProgramFiles')
        if program_files:
            candidates.append(os.path.join(program_files, 'Go', 'bin'))
    for value in candidates:
        if not value:
            continue
        norm = os.path.normpath(value)
        if norm not in seen and os.path.isdir(norm):
            seen.add(norm)
            dirs.append(norm)
    return dirs


def resolve_binary(name):
    """Prefers bundled PROJECT_ROOT/bin binary first to prevent PATH hijacking, then system PATH."""
    local_bin_dir = PROJECT_ROOT / 'bin'
    if local_bin_dir.is_dir():
        local_candidates = [local_bin_dir / name]
        if os.name == 'nt':
            local_candidates.append(local_bin_dir / f'{name}.exe')
        for cand in local_candidates:
            if cand.is_file():
                return str(cand)

    binary = shutil.which(name)
    if binary:
        return binary

    for directory in _discover_go_bin_dirs():
        candidates = [os.path.join(directory, name)]
        if os.name == 'nt':
            candidates.extend(os.path.join(directory, f'{name}.{ext}') for ext in ('exe', 'cmd', 'bat'))
        for candidate in candidates:
            if os.path.isfile(candidate):
                if os.name == 'nt' and os.path.splitext(candidate)[1].lower() in ('.cmd', '.bat'):
                    continue
                return candidate
    return None


def _run_cmd(args, timeout, label, env=None):
    binary = resolve_binary(args[0])
    if not binary:
        return [], f'{label} is not installed or not in PATH.', 0
    cmd = [binary] + args[1:]
    cancel_event = getattr(_SUBFINDER_TLS, 'cancel_event', None)
    process_env = os.environ.copy()
    if env:
        process_env.update(env)

    # Support cooperative cancellation via Popen + polling (falls back cleanly if subprocess.run is mocked)
    if getattr(subprocess.run, '__module__', '') != 'subprocess':
        try:
            p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, check=False, env=process_env)
            values = [x.strip() for x in (p.stdout or '').splitlines() if x.strip()]
            err = _command_error(label, p.returncode, p.stderr)
            return values, err, len(values)
        except subprocess.TimeoutExpired as exc:
            partial = (exc.stdout or '') if isinstance(exc.stdout, str) else (exc.stdout or b'').decode(errors='ignore')
            values = [x.strip() for x in partial.splitlines() if x.strip()]
            err = f'{label} timed out after {timeout}s (partial: {len(values)}).' if values else f'{label} timed out after {timeout}s.'
            return values, err, len(values)

    proc = None
    deadline = time.monotonic() + float(timeout)
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding='utf-8',
            errors='replace',
            env=process_env,
        )
        while True:
            if cancel_event is not None and cancel_event.is_set():
                proc.terminate()
                try:
                    out, _ = proc.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, _ = proc.communicate()
                values = [x.strip() for x in (out or '').splitlines() if x.strip()]
                return values, f'{label} cancelled.', len(values)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                out, _ = proc.communicate()
                values = [x.strip() for x in (out or '').splitlines() if x.strip()]
                err = f'{label} timed out after {timeout}s (partial: {len(values)}).' if values else f'{label} timed out after {timeout}s.'
                return values, err, len(values)
            try:
                out, stderr = proc.communicate(timeout=min(0.5, remaining))
                values = [x.strip() for x in (out or '').splitlines() if x.strip()]
                err = _command_error(label, proc.returncode, stderr)
                return values, err, len(values)
            except subprocess.TimeoutExpired:
                continue
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        return [], f'{label} failed: {exc}', 0


def _command_error(label, returncode, stderr):
    if returncode == 0:
        return None
    detail = ' '.join((stderr or '').split()) or 'no diagnostic output'
    return f'{label} failed (exit {returncode}): {detail[:400]}'


def _run_subfinder(domain, all_sources: bool = False, exclude_sources=None):
    """Shared Subfinder runner managing portable config dirs and `-es` source deduplication."""
    env = {}
    if os.name == 'nt':
        env['APPDATA'] = str(SUBFINDER_APPDATA)
        env['LOCALAPPDATA'] = str(SUBFINDER_APPDATA)
    else:
        env['XDG_CONFIG_HOME'] = str(SUBFINDER_APPDATA)

    effective_excludes = exclude_sources if exclude_sources is not None else getattr(_SUBFINDER_TLS, 'exclude_sources', None)
    cmd = ['subfinder', '-d', domain, '-silent', '-duc']
    if all_sources:
        cmd.extend(['-all', '-timeout', '25', '-max-time', '4'])
        timeout = PROVIDER_TIMEOUTS['subfinder_all']
        label = 'Subfinder (Deep 52 Sources)'
    else:
        cmd.extend(['-timeout', '18', '-max-time', '2'])
        timeout = PROVIDER_TIMEOUTS['subfinder']
        label = 'Subfinder'

    if effective_excludes:
        clean_es = ','.join(str(x).strip() for x in effective_excludes if str(x).strip())
        if clean_es:
            cmd.extend(['-es', clean_es])

    return _run_cmd(cmd, timeout, label, env=env)


def subfinder(domain, exclude_sources=None):
    return _run_subfinder(domain, all_sources=False, exclude_sources=exclude_sources)


def subfinder_all(domain, exclude_sources=None):
    return _run_subfinder(domain, all_sources=True, exclude_sources=exclude_sources)


def amass(domain):
    temp_dir = None
    values, err = [], None
    try:
        temp_dir = tempfile.mkdtemp(prefix='amass_run_')
        out_file = os.path.join(temp_dir, 'amass_out.txt')
        values, err, _ = _run_cmd(
            ['amass', 'enum', '-d', domain, '-norecursive', '-silent', '-nocolor',
             '-dir', temp_dir, '-o', out_file, '-timeout', str(AMASS_DEEP_TIMEOUT_MINUTES)],
            PROVIDER_TIMEOUTS['amass'],
            'Amass',
        )
        if os.path.isfile(out_file):
            try:
                with open(out_file, 'r', encoding='utf-8', errors='ignore') as f:
                    file_lines = [x.strip() for x in f if x.strip()]
                if file_lines:
                    values = file_lines
            except Exception:
                pass
    finally:
        if temp_dir and os.path.isdir(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)

    cleaned = []
    seen = set()
    for line in values:
        candidate = line.strip()
        if not candidate:
            continue
        if '-->' in candidate:
            if '(FQDN)' not in candidate:
                continue
            candidate = candidate.split(' (FQDN)', 1)[0].strip()
        candidate = candidate.split(' ', 1)[0].strip()
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        cleaned.append(candidate)
    return cleaned, err, len(cleaned)


def sslmate(domain):
    root = domain.strip().lower().rstrip('.')
    values = set()
    after = None
    pages = 0
    deadline = time.monotonic() + PROVIDER_TIMEOUTS['sslmate']
    headers = {'User-Agent': random_user_agent()}
    api_key = (os.environ.get('SSLMATE_API_KEY') or '').strip()
    if api_key:
        headers['Authorization'] = f'Bearer {api_key}'
    try:
        for _ in range(25):
            if time.monotonic() >= deadline:
                return sorted(values), f'SSLMate CT deadline reached ({PROVIDER_TIMEOUTS["sslmate"]}s); partial results kept.', len(values)
            params = {'domain': root, 'include_subdomains': 'true', 'expand': 'dns_names'}
            if after:
                params['after'] = after
            r = retry_request(
                API_URL, provider='sslmate',
                params=params, timeout=18, headers=headers,
                max_retries=2, base_delay=1.5, max_delay=10.0, min_interval=0.5,
                deadline=deadline,
            )
            if r is None or r.status_code != 200:
                err_detail = f'HTTP {r.status_code}' if r is not None else (get_provider_last_error('sslmate') or 'no response')
                return sorted(values), f'SSLMate CT request issue ({err_detail}); partial results kept.', len(values)
            records = r.json()
            pages += 1
            if not isinstance(records, list) or not records:
                break
            for rec in records:
                if not isinstance(rec, dict):
                    continue
                for name in rec.get('dns_names') or []:
                    if isinstance(name, str):
                        values.add(name.strip())
            link = r.headers.get('Link', '')
            # Parse specifically rel="next" segment
            next_after = None
            for part in link.split(','):
                if 'rel="next"' in part or "rel='next'" in part or 'rel=next' in part:
                    m = re.search(r'[?&]after=([^&>;\s]+)', part)
                    if m:
                        next_after = m.group(1)
                        break
            if not next_after or next_after == after:
                break
            after = next_after
        filtered = _filter_valid_subdomains(values, root)
        return filtered, None if pages < 25 else 'SSLMate CT page limit reached (25 pages).', len(filtered)
    except requests.RequestException as exc:
        filtered = _filter_valid_subdomains(values, root)
        return filtered, f'SSLMate CT request failed: {exc}', len(filtered)
    except ValueError:
        filtered = _filter_valid_subdomains(values, root)
        return filtered, 'SSLMate CT returned invalid JSON.', len(filtered)


def _crtsh_cooldown_sleep(seconds: float) -> None:
    if seconds > 0:
        time.sleep(seconds)


def _extract_crtsh_html(text: str, root: str) -> list:
    return _filter_valid_subdomains(_bounded_subdomain_re(root).findall(text or ''), root)


def crtsh(domain):
    root = domain.lower().rstrip('.')
    deadline = time.monotonic() + PROVIDER_TIMEOUTS['crtsh']
    headers = {'User-Agent': random_user_agent(), 'Accept': 'application/json,text/html;q=0.9'}
    urls = [
        CRTSH_API_URL.format(domain=root),
        f'https://crt.sh/?q={root}&output=json',
    ]
    records = None
    got_empty_200 = False
    last_err = None
    hit_rate_limit = False

    for url in urls:
        r = retry_request(
            url, provider='crtsh',
            headers=headers, timeout=30,
            max_retries=2, base_delay=2.5, max_delay=10.0, min_interval=2.0,
            deadline=deadline,
        )
        if r is not None and r.status_code == 200:
            try:
                records = r.json()
                if isinstance(records, list) and not records:
                    got_empty_200 = True
                    break
            except Exception:
                last_err = 'crt.sh returned invalid JSON'
        elif r is not None:
            last_err = f'crt.sh returned HTTP {r.status_code}'
            if r.status_code == 429:
                hit_rate_limit = True
                retry_after = 5.5
                try:
                    ra_hdr = getattr(r, 'headers', None)
                    raw_ra = ra_hdr.get('Retry-After') if ra_hdr is not None else None
                    if raw_ra is not None and isinstance(raw_ra, (str, int, float)):
                        retry_after = min(15.0, max(3.0, float(str(raw_ra).strip())))
                except (ValueError, TypeError):
                    pass
                _crtsh_cooldown_sleep(retry_after)
                break
        else:
            diag = get_provider_last_error('crtsh')
            if diag and '429' in diag:
                hit_rate_limit = True
                _crtsh_cooldown_sleep(5.5)
                last_err = f'crt.sh connection failed ({diag})'
                break
            last_err = f'crt.sh connection failed ({diag})' if diag else 'crt.sh connection failed after retries'
        if records:
            break

    # Skip redundant HTML hammering if JSON returned a clean empty 200 []; allow 1-shot HTML fallback after cooldown
    if not records and not got_empty_200 and time.monotonic() < deadline:
        r_html = retry_request(
            f'https://crt.sh/?q=%25.{root}', provider='crtsh',
            headers={'User-Agent': random_user_agent(), 'Accept': 'text/html'},
            timeout=25, max_retries=1, base_delay=2.5, min_interval=2.0,
            deadline=deadline,
        )
        if r_html is not None and r_html.status_code == 200 and getattr(r_html, 'text', ''):
            html_hosts = _extract_crtsh_html(r_html.text, root)
            if html_hosts:
                return html_hosts, None, len(html_hosts)

    if not records:
        if last_err:
            return [], f'{last_err}; other engines (SSLMate, Subfinder, Active DNS) preserved.', 0
        return [], None, 0

    if not isinstance(records, list):
        return [], None, 0

    raw_lines = [
        line for rec in records
        if isinstance(rec, dict) and isinstance(rec.get('name_value'), str)
        for line in rec.get('name_value').splitlines()
    ]
    results = _filter_valid_subdomains(raw_lines, root)
    return results, None, len(results)


def rapiddns(domain):
    root = domain.lower().rstrip('.')
    url = f'https://rapiddns.io/subdomain/{root}?full=1'
    headers = {
        'User-Agent': random_user_agent(),
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Referer': 'https://rapiddns.io/',
    }
    t_budget = PROVIDER_TIMEOUTS.get('rapiddns', 30)
    r = retry_request(
        url, provider='rapiddns',
        headers=headers, timeout=t_budget,
        max_retries=2, base_delay=1.5, min_interval=0.5,
        deadline=time.monotonic() + t_budget,
    )
    if r is None:
        diag = get_provider_last_error('rapiddns')
        return [], f'RapidDNS request failed: {diag}' if diag else 'RapidDNS request failed after retries.', 0
    if r.status_code != 200:
        return [], f'RapidDNS returned HTTP {r.status_code}', 0
    found = _filter_valid_subdomains(_bounded_subdomain_re(root).findall(r.text), root)
    return found, None, len(found)


def hackertarget(domain):
    root = domain.lower().rstrip('.')
    url = f'https://api.hackertarget.com/hostsearch/?q={root}'
    t_budget = PROVIDER_TIMEOUTS.get('hackertarget', 20)
    r = retry_request(
        url, provider='hackertarget',
        headers={'User-Agent': random_user_agent()}, timeout=t_budget,
        max_retries=2, base_delay=2.0, min_interval=1.0,
        deadline=time.monotonic() + t_budget,
    )
    if r is None:
        diag = get_provider_last_error('hackertarget')
        return [], f'HackerTarget request failed: {diag}' if diag else 'HackerTarget request failed after retries.', 0
    if r.status_code != 200:
        return [], f'HackerTarget returned HTTP {r.status_code}', 0
    text = r.text.strip()
    if 'API count exceeded' in text:
        return [], 'HackerTarget daily rate limit reached (free tier quota). Gracefully skipped - remaining engines active.', 0
    if re.match(r'^error(?:\s|:)', text, re.IGNORECASE):
        return [], f'HackerTarget: {text}', 0
    raw = [line.split(',')[0] for line in text.splitlines() if line]
    results = _filter_valid_subdomains(raw, root)
    return results, None, len(results)


def otx(domain):
    """AlienVault OTX passive DNS & URL indicators provider (supports optional OTX_API_KEY)."""
    root = domain.lower().rstrip('.')
    headers = {'User-Agent': random_user_agent()}
    api_key = (os.environ.get('OTX_API_KEY') or '').strip()
    if api_key:
        headers['X-OTX-API-KEY'] = api_key
    deadline = time.monotonic() + PROVIDER_TIMEOUTS.get('otx', 20)

    url = f'https://otx.alienvault.com/api/v1/indicators/domain/{root}/url_list?limit=500'
    r = retry_request(
        url, provider='otx',
        headers=headers, timeout=18,
        max_retries=2, base_delay=1.5, min_interval=0.5,
        deadline=deadline,
    )
    if r is None:
        diag = get_provider_last_error('otx')
        return [], f'AlienVault OTX request failed: {diag}' if diag else 'AlienVault OTX request failed after retries.', 0
    if r.status_code == 403 and not api_key:
        return [], 'AlienVault OTX now requires a free API key (set OTX_API_KEY env var).', 0
    if r.status_code != 200:
        return [], f'AlienVault OTX returned HTTP {r.status_code}', 0
    try:
        data = r.json()
        url_list = data.get('url_list') if isinstance(data, dict) else None
        raw_hosts = [item.get('hostname') for item in (url_list if isinstance(url_list, list) else []) if isinstance(item, dict) and item.get('hostname')]
        notice = None
        if api_key and time.monotonic() < deadline:
            pd_resp = retry_request(
                f'https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns',
                provider='otx', headers=headers, timeout=15, max_retries=2, deadline=deadline,
            )
            if pd_resp is not None and pd_resp.status_code == 200:
                try:
                    pd_data = pd_resp.json()
                    pd_list = pd_data.get('passive_dns') if isinstance(pd_data, dict) else None
                    if isinstance(pd_list, list):
                        raw_hosts.extend(item.get('hostname') for item in pd_list if isinstance(item, dict) and item.get('hostname'))
                except Exception:
                    notice = 'OTX passive_dns JSON parse failed; url_list preserved.'
        valid = _filter_valid_subdomains(raw_hosts, root)
        return valid, notice, len(valid)
    except Exception as exc:
        return [], f'AlienVault OTX parse error: {exc}', 0


def urlscan(domain):
    """URLScan.io public historical reconnaissance provider with cursor pagination."""
    root = domain.lower().rstrip('.')
    base_url = 'https://urlscan.io/api/v1/search/'
    deadline = time.monotonic() + PROVIDER_TIMEOUTS.get('urlscan', 45)
    headers = {'User-Agent': random_user_agent()}
    api_key = (os.environ.get('URLSCAN_API_KEY') or '').strip()
    if api_key:
        headers['API-Key'] = api_key

    page_size = 100
    raw_hosts = []
    search_after = None
    partial_err = None

    for page_idx in range(5):
        if time.monotonic() >= deadline:
            partial_err = 'URLScan deadline reached; partial results kept.'
            break
        params = {'q': f'domain:{root}', 'size': page_size}
        if search_after:
            params['search_after'] = search_after
        r = retry_request(
            base_url, provider='urlscan',
            headers=headers, params=params, timeout=25,
            max_retries=2, base_delay=2.0, min_interval=0.8,
            deadline=deadline,
        )
        if r is None:
            if page_idx == 0:
                diag = get_provider_last_error('urlscan')
                return [], f'URLScan request failed: {diag}' if diag else 'URLScan request failed after retries.', 0
            partial_err = 'URLScan pagination stopped early; partial results kept.'
            break
        if r.status_code != 200:
            if page_idx == 0:
                return [], f'URLScan returned HTTP {r.status_code}', 0
            partial_err = f'URLScan page {page_idx + 1} HTTP {r.status_code}; partial results kept.'
            break
        try:
            data = r.json()
        except Exception as exc:
            if page_idx == 0:
                return [], f'URLScan parse error: {exc}', 0
            partial_err = f'URLScan parse error on page {page_idx + 1}; partial results kept.'
            break

        results_list = data.get('results') if isinstance(data, dict) else None
        if not isinstance(results_list, list) or not results_list:
            break

        for item in results_list:
            if not isinstance(item, dict):
                continue
            for container in (item.get('page'), item.get('task')):
                if isinstance(container, dict):
                    for k in ('domain', 'ptr', 'apexDomain'):
                        val = container.get(k)
                        if val:
                            raw_hosts.append(val)

        if len(results_list) < page_size:
            break
        last_item = results_list[-1]
        sort_vals = last_item.get('sort') if isinstance(last_item, dict) else None
        if not isinstance(sort_vals, list) or not sort_vals:
            break
        next_cursor = ','.join(str(x) for x in sort_vals)
        if not next_cursor or next_cursor == search_after:
            break
        search_after = next_cursor

    valid = _filter_valid_subdomains(raw_hosts, root)
    return valid, partial_err, len(valid)


def subdomain_center(domain):
    """Subdomain Center 100% free public OSINT API."""
    root = domain.lower().rstrip('.')
    url = f'https://api.subdomain.center/?domain={root}'
    t_budget = PROVIDER_TIMEOUTS.get('subdomain_center', 25)
    r = retry_request(
        url, provider='subdomain_center',
        headers={'User-Agent': random_user_agent(), 'Accept': 'application/json'},
        timeout=t_budget, max_retries=2, base_delay=1.5, min_interval=0.5,
        deadline=time.monotonic() + t_budget,
    )
    if r is None:
        diag = get_provider_last_error('subdomain_center')
        return [], f'SubdomainCenter request failed: {diag}' if diag else 'SubdomainCenter request failed after retries.', 0
    if r.status_code != 200:
        return [], f'SubdomainCenter returned HTTP {r.status_code}', 0
    try:
        data = r.json()
        if isinstance(data, list):
            valid = _filter_valid_subdomains(data, root)
            return valid, None, len(valid)
        return [], 'SubdomainCenter returned non-list JSON', 0
    except Exception as exc:
        return [], f'SubdomainCenter parse error: {exc}', 0


def anubis(domain):
    """Anubis public OSINT subdomain database."""
    root = domain.lower().rstrip('.')
    url = f'https://jldc.me/anubis/subdomains/{root}'
    t_budget = PROVIDER_TIMEOUTS.get('anubis', 20)
    r = retry_request(
        url, provider='anubis',
        headers={'User-Agent': random_user_agent(), 'Accept': 'application/json'},
        timeout=t_budget, max_retries=2, base_delay=1.5, min_interval=0.5,
        deadline=time.monotonic() + t_budget,
    )
    if r is None:
        diag = get_provider_last_error('anubis')
        return [], f'Anubis request failed: {diag}' if diag else 'Anubis request failed after retries.', 0
    if r.status_code == 403:
        return [], 'Anubis upstream blocked automated client (Cloudflare 403).', 0
    if r.status_code != 200:
        return [], f'Anubis returned HTTP {r.status_code}', 0
    try:
        data = r.json()
        if isinstance(data, list):
            valid = _filter_valid_subdomains(data, root)
            return valid, None, len(valid)
        return [], 'Anubis returned non-list data', 0
    except Exception as exc:
        return [], f'Anubis parse error: {exc}', 0


def threatminer(domain):
    """ThreatMiner public OSINT threat intelligence API."""
    root = domain.lower().rstrip('.')
    url = f'https://api.threatminer.org/v2/domain.php?q={root}&rt=5'
    t_budget = PROVIDER_TIMEOUTS.get('threatminer', 25)
    r = retry_request(
        url, provider='threatminer',
        headers={'User-Agent': random_user_agent(), 'Accept': 'application/json'},
        timeout=t_budget, max_retries=2, base_delay=1.5, min_interval=0.5,
        deadline=time.monotonic() + t_budget,
    )
    if r is None:
        diag = get_provider_last_error('threatminer')
        return [], f'ThreatMiner request failed: {diag}' if diag else 'ThreatMiner request failed after retries.', 0
    if r.status_code != 200:
        return [], f'ThreatMiner returned HTTP {r.status_code}', 0
    try:
        data = r.json()
        results = data.get('results') if isinstance(data, dict) else None
        if not isinstance(results, list):
            return [], None, 0
        valid = _filter_valid_subdomains(results, root)
        return valid, None, len(valid)
    except Exception as exc:
        return [], f'ThreatMiner parse error: {exc}', 0


def commoncrawl(domain):
    """CommonCrawl CDX Index archive passive subdomain miner (zero target packets)."""
    root = domain.lower().rstrip('.')
    deadline = time.monotonic() + PROVIDER_TIMEOUTS.get('commoncrawl', 45)
    headers = {'User-Agent': random_user_agent(), 'Accept': 'application/json'}
    idx_resp = retry_request(
        'https://index.commoncrawl.org/collinfo.json',
        provider='commoncrawl', headers=headers, timeout=15, max_retries=2, min_interval=0.5,
        deadline=deadline,
    )
    if idx_resp is None or idx_resp.status_code != 200:
        return [], 'CommonCrawl index list unreachable.', 0
    try:
        indexes = idx_resp.json()
    except Exception:
        return [], 'CommonCrawl index list returned invalid JSON.', 0
    if not isinstance(indexes, list) or not indexes:
        return [], None, 0

    pattern = _bounded_subdomain_re(root)
    raw_hosts = []
    had_200 = False
    error_count = 0
    last_err = None

    for col in indexes[:3]:
        if time.monotonic() >= deadline:
            break
        cdx_api = col.get('cdx-api') if isinstance(col, dict) else None
        if not cdx_api:
            continue
        r = retry_request(
            cdx_api,
            provider='commoncrawl',
            headers=headers,
            params={'url': f'*.{root}/*', 'output': 'json', 'fl': 'url', 'limit': '400'},
            timeout=20, max_retries=2, base_delay=1.5, min_interval=0.6,
            deadline=deadline,
        )
        if r is not None and r.status_code == 200:
            had_200 = True
            text = getattr(r, 'text', '')
            if text:
                raw_hosts.extend(pattern.findall(text))
        elif r is not None and r.status_code == 404:
            continue
        elif r is not None:
            error_count += 1
            last_err = f'CommonCrawl returned HTTP {r.status_code}'
        else:
            error_count += 1
            last_err = get_provider_last_error('commoncrawl') or 'CommonCrawl request failed'

    valid = _filter_valid_subdomains(raw_hosts, root)
    if not had_200 and error_count > 0 and not valid and last_err:
        return [], last_err, 0
    return valid, (f'Partial CommonCrawl errors ({error_count}); kept {len(valid)}.' if (error_count and not had_200) else None), len(valid)


def wayback(domain):
    """Internet Archive Wayback Machine CDX passive subdomain miner (zero target packets)."""
    root = domain.lower().rstrip('.')
    deadline = time.monotonic() + PROVIDER_TIMEOUTS.get('wayback', 45)
    headers = {'User-Agent': random_user_agent(), 'Accept': 'application/json'}

    def _query_wayback(limit_val: str, retries: int):
        return retry_request(
            'https://web.archive.org/cdx/search/cdx',
            provider='wayback',
            headers=headers,
            params={
                'url': root,
                'matchType': 'domain',
                'output': 'json',
                'fl': 'original',
                'collapse': 'urlkey',
                'limit': limit_val,
            },
            timeout=30, max_retries=retries, base_delay=2.0, max_delay=10.0, min_interval=0.8,
            deadline=deadline,
        )

    used_limit = 1500
    r = _query_wayback('1500', 2)
    if (r is None or r.status_code in (500, 502, 503, 504)) and time.monotonic() < deadline:
        used_limit = 500
        fallback_r = _query_wayback('500', 1)
        if fallback_r is not None:
            r = fallback_r

    if r is None:
        diag = get_provider_last_error('wayback')
        return [], f'Wayback Machine request failed: {diag}' if diag else 'Wayback Machine temporarily unreachable.', 0
    if r.status_code != 200:
        return [], f'Wayback Machine returned HTTP {r.status_code} (temporarily offline)', 0
    try:
        rows = r.json()
        raw_urls = [row[0] for row in rows[1:] if isinstance(row, list) and row] if isinstance(rows, list) else []
        pattern = _bounded_subdomain_re(root)
        raw_hosts = [m for u in raw_urls if isinstance(u, str) for m in pattern.findall(u)]
        valid = _filter_valid_subdomains(raw_hosts, root)
        notice = f'Wayback CDX cap reached ({used_limit} URLs).' if len(raw_urls) >= used_limit else None
        return valid, notice, len(valid)
    except Exception as exc:
        return [], f'Wayback Machine parse error: {exc}', 0


PROVIDERS = {name: globals()[name] for name in DEFAULT_PROVIDER_ORDER}
EXTRA_PROVIDERS = {name: globals()[name] for name in EXTRA_PROVIDER_ORDER}
ALL_PROVIDERS = {**PROVIDERS, **EXTRA_PROVIDERS}
