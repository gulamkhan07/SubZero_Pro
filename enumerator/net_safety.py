"""
Shared network safety, input validation, and export escaping helpers for SubZero.
Prevents SSRF, path traversal, CRLF header injection, and CSV formula injection.
"""
__author__ = "SubZero Community"

import ipaddress
import re
from typing import List, Optional, Tuple, Union
from urllib.parse import urlparse

import dns.resolver

from enumerator.normalizer import DOMAIN_RE, SUBDOMAIN_RE

# Explicit cloud metadata & translation ranges blocked even across Python versions.
_BLOCKED_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_BLOCKED_METADATA_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 CGNAT (incl. Alibaba metadata)
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),  # Local-use NAT64
)

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_PUBLIC_DNS_SERVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
_ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def unwrap_ip(ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]):
    """Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) to IPv4."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def is_public_global_ip(value: Union[str, ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """
    Returns True only if value is a globally routable unicast IPv4/IPv6 address
    and not a loopback, RFC1918, link-local, CGNAT, documentation, multicast,
    reserved, or cloud metadata address.
    """
    try:
        ip_obj = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False

    eff = unwrap_ip(ip_obj)
    if eff in _BLOCKED_METADATA_IPS or ip_obj in _BLOCKED_METADATA_IPS:
        return False
    for net in _BLOCKED_METADATA_NETS:
        if eff.version == net.version and eff in net:
            return False
    return bool(eff.is_global) and not (
        eff.is_private
        or eff.is_loopback
        or eff.is_link_local
        or eff.is_multicast
        or eff.is_reserved
        or eff.is_unspecified
    )


def format_url_host(host_or_ip: str) -> str:
    """Brackets raw IPv6 literals for valid HTTP/HTTPS URL formatting."""
    clean = str(host_or_ip or "").strip().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        inner = clean[1:-1]
        try:
            ipaddress.IPv6Address(inner)
            return f"[{inner}]"
        except ValueError:
            pass
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.version == 6:
            return f"[{ip_obj}]"
        return str(ip_obj)
    except ValueError:
        return clean


def is_ip_literal(value: str) -> bool:
    """Returns True if value (with optional brackets) is a valid IPv4 or IPv6 literal."""
    clean = str(value or "").strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def validate_strict_hostname(raw: str, *, allow_ip: bool = False, allow_underscore: bool = True) -> Optional[str]:
    """
    Validates a plain hostname (no scheme, port, path, query, fragment, userinfo,
    whitespace, or CRLF). Returns lowercased normalized host or None if invalid.
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or any(ch in s for ch in " \t\r\n/@?#\\"):
        return None
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1]
        if allow_ip and is_ip_literal(inner):
            return str(ipaddress.ip_address(inner.split("%", 1)[0]))
        return None
    if ":" in s:
        if allow_ip and is_ip_literal(s):
            return str(ipaddress.ip_address(s.split("%", 1)[0]))
        return None
    clean = s.lower().rstrip(".")
    if not clean or clean.startswith("*."):
        return None
    if is_ip_literal(clean):
        return str(ipaddress.ip_address(clean)) if allow_ip else None
    pattern = SUBDOMAIN_RE if allow_underscore else DOMAIN_RE
    if pattern.match(clean):
        return clean
    return None


def resolve_host_public_ips(host: str, timeout: float = 2.0) -> List[str]:
    """
    Resolves A and AAAA records for host via public resolvers (no OS DNS leak).
    Returns [] if unresolved or if ANY returned IP is non-global/blocked.
    """
    clean_host = validate_strict_hostname(host, allow_ip=True)
    if not clean_host:
        return []
    if is_ip_literal(clean_host):
        return [clean_host] if is_public_global_ip(clean_host) else []

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(_PUBLIC_DNS_SERVERS)
    resolver.timeout = max(0.5, min(float(timeout), 5.0))
    resolver.lifetime = max(1.0, min(float(timeout) * 1.5, 6.0))

    ips: List[str] = []
    for rtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(clean_host, rtype)
            for rr in answers:
                ip_str = str(getattr(rr, "address", rr)).strip()
                if ip_str and ip_str not in ips:
                    ips.append(ip_str)
        except Exception:
            continue

    if not ips:
        return []
    for ip_str in ips:
        if not is_public_global_ip(ip_str):
            return []
    return ips


def is_safe_http_url(url: str) -> bool:
    """Checks that a URL uses http/https with a valid host and no CRLF/control chars."""
    if not isinstance(url, str) or not url or any(ch in url for ch in "\r\n\x00"):
        return False
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def is_allowed_host_header(host_header: str, extra_hosts: Optional[set] = None) -> bool:
    """Validates HTTP Host header against localhost/loopback (+ optional allowlist)."""
    if not host_header:
        return False
    raw = host_header.strip().lower()
    if any(ch in raw for ch in " \t\r\n/@?#\\"):
        return False
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return False
        hostname = raw[1:end]
        rest = raw[end + 1:]
        if rest and not re.match(r"^:\d{1,5}$", rest):
            return False
    elif ":" in raw:
        parts = raw.rsplit(":", 1)
        if len(parts) != 2 or not parts[1].isdigit():
            return False
        hostname = parts[0]
    else:
        hostname = raw
    allowed = _ALLOWED_LOCAL_HOSTS | (extra_hosts or set())
    return hostname in allowed


def csv_safe_cell(value) -> str:
    """Neutralizes CSV/spreadsheet formula injection characters."""
    s = "" if value is None else str(value)
    if s and s.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + s
    return s


def safe_content_disposition(filename: str) -> str:
    """Builds a CRLF- and quote-safe Content-Disposition attachment header."""
    cleaned = _SAFE_FILENAME_RE.sub("_", str(filename or "download")).strip("._")
    if not cleaned:
        cleaned = "download"
    return f'attachment; filename="{cleaned[:180]}"'


def safe_int(value, default: int, min_val: int, max_val: int) -> Tuple[int, bool]:
    """Parses and clamps an integer safely. Returns (clamped_value, is_valid)."""
    if value is None or value == "":
        return default, True
    if isinstance(value, bool):
        return default, False
    try:
        parsed = int(value)
    except (ValueError, TypeError):
        return default, False
    return max(min_val, min(max_val, parsed)), True


def safe_float(value, default: float, min_val: float, max_val: float) -> Tuple[float, bool]:
    """Parses and clamps a float safely. Returns (clamped_value, is_valid)."""
    if value is None or value == "":
        return default, True
    if isinstance(value, bool):
        return default, False
    try:
        parsed = float(value)
    except (ValueError, TypeError):
        return default, False
    if parsed != parsed:  # NaN check
        return default, False
    return max(min_val, min(max_val, parsed)), True
