"""
DNS Wildcard Detection & False-Positive Filter.
Detects if a domain utilizes wildcard DNS records (*.domain.com) across A, AAAA, and CNAME
using public anycast resolvers (no OS DNS leaks) and secondary resolver failover.
"""
__author__ = "SubZero Community"

import random
import string
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

_FALLBACK_RESOLVERS: Tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


def _generate_random_subdomain(domain: str, length: int = 16) -> str:
    """Generates a random non-existent subdomain name."""
    chars = string.ascii_lowercase + string.digits
    rand_prefix = "sz-wc-" + "".join(random.choice(chars) for _ in range(length))
    return f"{rand_prefix}.{domain.strip().lower().rstrip('.')}"


def _clean_cname(ans, host: str) -> str:
    """Returns canonical CNAME only when it actually differs from the queried host (lowercased)."""
    raw_cn = getattr(ans, 'canonical_name', None)
    if not raw_cn:
        return ""
    cn_str = str(getattr(raw_cn, 'to_text', lambda: raw_cn)()).strip().lower().rstrip(".")
    host_clean = host.strip().lower().rstrip(".")
    return cn_str if (cn_str and cn_str != host_clean) else ""


def _resolve_candidate(
    host: str,
    resolver_ip: Optional[str] = "1.1.1.1",
    timeout: float = 1.5,
) -> Tuple[List[str], str, bool]:
    """
    Resolves host via public resolvers for A, AAAA, and CNAME.
    Returns (ips, cname, had_definitive_answer).
    """
    ips: List[str] = []
    cname: str = ""
    definitive = False

    if not HAS_DNSPYTHON:
        return ips, cname, False

    candidates = [resolver_ip] if resolver_ip else []
    for fb in _FALLBACK_RESOLVERS:
        if fb not in candidates:
            candidates.append(fb)

    for ns in candidates:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [ns]
        r.timeout = timeout
        r.lifetime = timeout
        got_nxdomain = False

        for rtype in ("A", "AAAA"):
            try:
                ans = r.resolve(host, rtype)
                definitive = True
                if not cname:
                    cname = _clean_cname(ans, host)
                for rr in ans:
                    ips.append(str(getattr(rr, "address", rr)))
            except dns.resolver.NXDOMAIN:
                definitive = True
                got_nxdomain = True
                break
            except dns.resolver.NoAnswer:
                definitive = True
                continue
            except Exception:
                continue

        if ips:
            return sorted(set(ips)), cname, True

        if not got_nxdomain and not cname:
            try:
                ans_cname = r.resolve(host, "CNAME")
                definitive = True
                if ans_cname:
                    c_val = ans_cname[0].target.to_text().strip().lower().rstrip(".")
                    if c_val and c_val != host.strip().lower().rstrip("."):
                        cname = c_val
            except dns.resolver.NXDOMAIN:
                definitive = True
                got_nxdomain = True
            except dns.resolver.NoAnswer:
                definitive = True
            except Exception:
                pass

        if definitive:
            break

    return sorted(set(ips)), cname, definitive


def detect_wildcard_dns(
    domain: str,
    resolver_ip: str = "1.1.1.1",
    num_probes: int = 3,
    timeout: float = 1.5,
) -> Dict[str, Any]:
    """
    Tests if domain has an active wildcard DNS record by probing multiple
    randomly generated non-existent subdomains across public resolvers.
    """
    clean_domain = domain.strip().lower().rstrip(".")
    probe_results = []
    all_resolved_ips: Set[str] = set()
    detected_cnames: Set[str] = set()

    for _ in range(max(1, num_probes)):
        rand_host = _generate_random_subdomain(clean_domain)
        res = _resolve_candidate(rand_host, resolver_ip=resolver_ip, timeout=timeout)
        if len(res) == 3:
            ips, cname, definitive = res
        else:
            ips, cname = res
            definitive = True
        probe_results.append({
            "host": rand_host,
            "ips": ips,
            "cname": cname,
            "resolved": bool(ips or cname),
            "definitive": definitive,
        })
        if ips:
            all_resolved_ips.update(ips)
        if cname:
            detected_cnames.add(cname.strip().lower().rstrip("."))

    resolved_count = sum(1 for p in probe_results if p["resolved"])
    definitive_count = sum(1 for p in probe_results if p["definitive"])
    # Tolerate 1 transient timeout on >=3 probes when all definitive probes resolved to catchall
    required = max(1, num_probes if num_probes <= 2 else num_probes - 1)
    is_wildcard = (
        resolved_count >= required
        and resolved_count == definitive_count
        and (bool(all_resolved_ips) or bool(detected_cnames))
    )

    return {
        "domain": clean_domain,
        "is_wildcard": is_wildcard,
        "wildcard_ips": sorted(all_resolved_ips),
        "wildcard_cnames": sorted(detected_cnames),
        "probes_tested": num_probes,
        "probes_resolved": resolved_count,
        "checked_resolver": resolver_ip,
    }


def is_wildcard_false_positive(
    resolved_ips: List[str],
    cname: str,
    wildcard_info: Optional[Dict[str, Any]],
) -> bool:
    """Determines if a subdomain matches the wildcard catch-all IP or CNAME baseline."""
    if not wildcard_info or not wildcard_info.get("is_wildcard"):
        return False

    wc_ips = set(wildcard_info.get("wildcard_ips", []))
    wc_cnames = {str(c).strip().lower().rstrip(".") for c in wildcard_info.get("wildcard_cnames", []) if c}

    sub_ips = set(ip.strip() for ip in (resolved_ips or []) if ip and ip.strip())
    sub_cname = (cname or "").strip().lower().rstrip(".")

    if sub_ips and wc_ips and sub_ips.issubset(wc_ips):
        return True
    if sub_cname and wc_cnames and sub_cname in wc_cnames:
        return True
    return False
