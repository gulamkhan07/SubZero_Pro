"""
Shodan Free InternetDB Subdomain Harvester for SubZero
Extracts exclusively subdomains from Shodan's free, public
InternetDB API (https://internetdb.shodan.io/) without any paid keys,
ignoring open ports, vulnerabilities, and irrelevant metadata.
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import threading
from typing import Any, Dict, Iterable, List, Optional, Set
import requests

from enumerator.net_safety import is_public_global_ip
from enumerator.normalizer import normalize_subdomains, valid_domain
from enumerator.request_utils import random_user_agent

SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
TIMEOUT = 4.0
_MAX_QUERY_IPS = 150
_thread_local = threading.local()


def _get_thread_session() -> requests.Session:
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        _thread_local.session = sess
    return sess


def query_shodan_ip(ip: str, timeout: float = TIMEOUT) -> Optional[List[str]]:
    """
    Queries Shodan InternetDB for a single public global IP address and returns its raw hostnames list.
    Ignores ports, CVEs, and other metadata.
    """
    if not isinstance(ip, str):
        return None
    clean_ip = ip.strip()
    if not clean_ip:
        return None
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return None
    if not is_public_global_ip(ip_obj):
        return None

    url = SHODAN_INTERNETDB_URL.format(ip=str(ip_obj))
    headers = {
        "User-Agent": random_user_agent(),
        "Accept": "application/json",
    }
    try:
        getter = requests.get if getattr(requests.get, "__module__", "") != "requests.api" else _get_thread_session().get
        resp = getter(url, headers=headers, timeout=max(0.5, min(float(timeout), 15.0)))
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, dict):
                hostnames = data.get('hostnames')
                if isinstance(hostnames, list):
                    return [h for h in hostnames if isinstance(h, str)]
                return []
    except Exception:
        return None
    return None


def harvest_shodan_internetdb(
    ips: Iterable[str],
    target_domain: str,
    max_workers: int = 15,
    timeout: float = TIMEOUT
) -> Dict[str, Any]:
    """
    Concurrently queries Shodan InternetDB across validated public IPs.
    Extracts strictly target subdomains, discarding open ports and CVEs.
    """
    clean_domain = (target_domain or "").strip().lower().rstrip('.') if isinstance(target_domain, str) else ""
    unique_ips: List[str] = []
    seen: Set[str] = set()
    for raw_ip in ips or []:
        if not isinstance(raw_ip, str):
            continue
        clean_ip = raw_ip.strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
        except ValueError:
            continue
        if not is_public_global_ip(ip_obj):
            continue
        norm = str(ip_obj)
        if norm not in seen:
            seen.add(norm)
            unique_ips.append(norm)
            if len(unique_ips) >= _MAX_QUERY_IPS:
                break

    discovered_subs: Set[str] = set()
    errors = 0

    if not unique_ips or not valid_domain(clean_domain):
        return {
            'subdomains': [],
            'total_discovered': 0,
            'total_queried': 0,
            'error_count': 0,
        }

    workers = max(1, min(int(max_workers or 15), 25, len(unique_ips)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(query_shodan_ip, ip, timeout): ip for ip in unique_ips}
        for future in as_completed(futures):
            try:
                hostnames = future.result()
                if hostnames is None:
                    errors += 1
                    continue
                if not hostnames:
                    continue
                # Validate & scope strictly to target subdomains (excludes apex & wildcards)
                for sub in normalize_subdomains(hostnames, clean_domain):
                    discovered_subs.add(sub)
            except Exception:
                errors += 1
                continue

    return {
        'subdomains': sorted(discovered_subs),
        'total_discovered': len(discovered_subs),
        'total_queried': len(unique_ips),
        'error_count': errors,
    }
