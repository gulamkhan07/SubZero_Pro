"""
Reverse DNS (PTR) Subnet Sweeping Engine.
Performs stealth public-resolver PTR sweeps on global origin IPs and their /24 neighbors
(zero OS DNS leaks, skips non-global/private IPs, returns all PTR records safely).
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
from typing import Any, Dict, Iterable, List, Optional, Set

try:
    import dns.reversename
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

from enumerator.net_safety import is_public_global_ip
from enumerator.normalizer import SUBDOMAIN_RE


def lookup_ptr_records(ip: str, resolver_ip: Optional[str] = "1.1.1.1", timeout: float = 1.5) -> List[str]:
    """Returns all valid PTR hostnames for a public global IP via public DNS (no OS DNS leak)."""
    clean_ip = (ip or "").strip()
    if not clean_ip or not is_public_global_ip(clean_ip):
        return []
    if not HAS_DNSPYTHON or not resolver_ip:
        return []
    try:
        rev_name = dns.reversename.from_address(clean_ip)
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [resolver_ip]
        r.timeout = timeout
        r.lifetime = timeout
        ans = r.resolve(rev_name, "PTR")
        out: List[str] = []
        for rr in ans:
            host = str(rr.target).rstrip(".").strip().lower()
            if host and SUBDOMAIN_RE.match(host) and host not in out:
                out.append(host)
        return out
    except Exception:
        return []


def lookup_ptr_single(ip: str, resolver_ip: Optional[str] = "1.1.1.1", timeout: float = 1.5) -> str:
    """Returns primary PTR hostname for a public global IP (empty string on NXDOMAIN/error)."""
    recs = lookup_ptr_records(ip, resolver_ip=resolver_ip, timeout=timeout)
    return recs[0] if recs else ""


def get_surrounding_ips(ip_str: str, window: int = 15) -> List[str]:
    """Generates surrounding valid IPv4 host addresses in the same /24 subnet (clamped safely)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.version != 4:
            return [str(ip_obj)]
        net = ipaddress.ip_network(f"{ip_obj}/24", strict=False)
        base_int = int(ip_obj)
        surrounding = []
        for offset in range(-window, window + 1):
            cand_int = base_int + offset
            if cand_int < 0 or cand_int > 0xFFFFFFFF:
                continue
            cand_ip = ipaddress.ip_address(cand_int)
            if cand_ip in net and cand_ip != net.network_address and cand_ip != net.broadcast_address:
                if is_public_global_ip(cand_ip):
                    surrounding.append(str(cand_ip))
        return surrounding
    except Exception:
        return []


def sweep_ips_for_ptrs(
    ip_list: Iterable[str],
    target_domain: str,
    sweep_surrounding: bool = True,
    window: int = 10,
    resolver_ip: str = "1.1.1.1",
    max_workers: int = 25,
    timeout: float = 1.5,
) -> Dict[str, Any]:
    """Performs multi-threaded reverse DNS sweep strictly over public global IPs."""
    clean_domain = (target_domain or "").strip().lower().rstrip(".")
    initial_ips = list(dict.fromkeys(
        ip.strip() for ip in (ip_list or [])
        if isinstance(ip, str) and ip.strip() and is_public_global_ip(ip.strip())
    ))

    probe_set: Set[str] = set()
    for ip in initial_ips:
        if sweep_surrounding:
            for s_ip in get_surrounding_ips(ip, window=window):
                probe_set.add(s_ip)
        else:
            probe_set.add(ip)

    ptr_records: Dict[str, str] = {}
    discovered_subdomains: Set[str] = set()

    if not probe_set:
        return {
            "target_domain": clean_domain,
            "ips_checked": 0,
            "ptr_records_found": 0,
            "discovered_subdomains": [],
            "ptr_map": {},
        }

    workers = max(1, min(len(probe_set), int(max_workers or 25)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(lookup_ptr_records, ip, resolver_ip, timeout): ip
            for ip in probe_set
        }
        for future in as_completed(futures):
            ip = futures[future]
            try:
                hostnames = future.result()
                if hostnames:
                    ptr_records[ip] = hostnames[0]
                    for hostname in hostnames:
                        if hostname.endswith("." + clean_domain) and hostname != clean_domain:
                            discovered_subdomains.add(hostname)
            except Exception:
                pass

    return {
        "target_domain": clean_domain,
        "ips_checked": len(probe_set),
        "ptr_records_found": len(ptr_records),
        "discovered_subdomains": sorted(discovered_subdomains),
        "ptr_map": ptr_records,
    }
