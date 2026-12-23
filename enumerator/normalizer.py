import re

_LABEL_TLD = r'(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})'
DOMAIN_RE = re.compile(rf'^(?=.{{1,253}}$)(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{_LABEL_TLD}$', re.I)
SUBDOMAIN_RE = re.compile(rf'^(?=.{{1,253}}$)(?:[a-z0-9_](?:[a-z0-9_-]{{0,61}}[a-z0-9_])?\.)+{_LABEL_TLD}$', re.I)


def clean(value: str) -> str:
    if not isinstance(value, str):
        return ''
    v = value.strip().lower()
    if not v:
        return ''
    if '://' in v:
        v = v.split('://', 1)[1]
    for sep in ('/', '?', '#'):
        if sep in v:
            v = v.split(sep, 1)[0]
    if '@' in v:
        v = v.rsplit('@', 1)[1]
    # Strip port on non-IPv6 hostnames
    if v.count(':') == 1 and not v.startswith('['):
        host_part, port_part = v.rsplit(':', 1)
        if port_part.isdigit():
            v = host_part
    v = v.rstrip('.')
    if v.startswith('*.'):
        v = v[2:]
    return v


def _encode_idna(value: str) -> str:
    try:
        return value.encode('idna').decode('ascii')
    except (UnicodeError, UnicodeDecodeError):
        return value


def valid_domain(value: str) -> bool:
    """Strictly validates a raw root domain string (rejects URLs, paths, wildcards, CRLF)."""
    if not isinstance(value, str):
        return False
    raw = value.strip().lower()
    if not raw or any(ch in raw for ch in ' \t\r\n/@?#:\\'):
        return False
    if raw.startswith('*.'):
        return False
    candidate = raw.rstrip('.')
    if not candidate:
        return False
    if not candidate.isascii():
        candidate = _encode_idna(candidate)
    return bool(DOMAIN_RE.match(candidate))


def normalize_subdomains(values, root: str):
    if not values or not isinstance(root, str):
        return set()
    clean_root = clean(root)
    if not clean_root:
        return set()
    if not clean_root.isascii():
        clean_root = _encode_idna(clean_root)
    out = set()
    suffix = '.' + clean_root
    for value in values:
        if not isinstance(value, str):
            continue
        host = clean(value)
        if not host or host == clean_root:
            continue
        if not host.isascii():
            host = _encode_idna(host)
        if not SUBDOMAIN_RE.match(host):
            continue
        if host.endswith(suffix):
            out.add(host)
    return out
