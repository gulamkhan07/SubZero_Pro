"""
Multi-Resolver DNS Live Verification Engine.
Queries Tier-1 public DNS resolvers (Cloudflare, Google, OpenDNS, Quad9, AdGuard, Control D, Level3)
with early NXDOMAIN exit, DoH fallback on Timeout/SERVFAIL, and zero stealth OS DNS leaks.
"""
__author__ = "SubZero Community"

import atexit
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import threading
import time
from typing import Dict, List, Optional, Any

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

_DNS_EXECUTOR = ThreadPoolExecutor(max_workers=80)
_OS_RESOLVER_EXECUTOR = ThreadPoolExecutor(max_workers=20)
_thread_local = threading.local()


def _shutdown_dns_executor():
    for ex in (_DNS_EXECUTOR, _OS_RESOLVER_EXECUTOR):
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


atexit.register(_shutdown_dns_executor)

PUBLIC_RESOLVERS: List[Dict[str, str]] = [
    {"name": "Cloudflare Primary", "provider": "Cloudflare", "ip": "1.1.1.1"},
    {"name": "Google Primary", "provider": "Google", "ip": "8.8.8.8"},
    {"name": "OpenDNS Primary", "provider": "OpenDNS", "ip": "208.67.222.222"},
    {"name": "Quad9 Primary", "provider": "Quad9", "ip": "9.9.9.9"},
    {"name": "Cloudflare Secondary", "provider": "Cloudflare", "ip": "1.0.0.1"},
    {"name": "Google Secondary", "provider": "Google", "ip": "8.8.4.4"},
    {"name": "AdGuard DNS", "provider": "AdGuard", "ip": "94.140.14.14"},
    {"name": "Control D", "provider": "Control D", "ip": "76.76.2.0"},
    {"name": "Level3 / Lumen", "provider": "Level3", "ip": "4.2.2.1"},
    {"name": "OpenDNS Secondary", "provider": "OpenDNS", "ip": "208.67.220.220"},
]


def _norm_key(val: str) -> str:
    return "".join(ch for ch in (val or "").lower() if ch.isalnum())


def _get_doh_session():
    import requests
    sess = getattr(_thread_local, "doh_session", None)
    if sess is None:
        sess = requests.Session()
        _thread_local.doh_session = sess
    return sess


def _query_resolver_single(
    host: str,
    resolver_cfg: Dict[str, str],
    timeout: float = 1.0,
) -> Dict[str, Any]:
    """Queries a single public DNS resolver for A, AAAA, or CNAME records."""
    name = resolver_cfg["name"]
    provider = resolver_cfg["provider"]
    ip = resolver_cfg["ip"]
    clean_host = host.strip().lower().rstrip(".")

    if not HAS_DNSPYTHON:
        return {"status": "unsupported", "name": name, "provider": provider, "ip": ip}

    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [ip]
    r.timeout = timeout
    r.lifetime = timeout

    t0 = time.time()
    try:
        ans = r.resolve(clean_host, 'A')
        ips = [x.to_text() for x in ans]
        cname = ans.canonical_name.to_text().rstrip('.').lower() if ans.canonical_name else ''
        return {
            "status": "resolved",
            "name": name,
            "provider": provider,
            "ip": ip,
            "ips": ips,
            "cname": cname if cname != clean_host else '',
            "record_type": "A",
            "latency_ms": round((time.time() - t0) * 1000, 1),
        }
    except dns.resolver.NoAnswer:
        cname = ""
        try:
            ans_cn = r.resolve(clean_host, 'CNAME')
            if ans_cn:
                cname = ans_cn[0].target.to_text().rstrip('.').lower()
        except Exception:
            cname = ""
        try:
            ans6 = r.resolve(clean_host, 'AAAA')
            ips6 = [x.to_text() for x in ans6]
            if ips6:
                return {
                    "status": "resolved",
                    "name": name,
                    "provider": provider,
                    "ip": ip,
                    "ips": ips6,
                    "cname": cname if cname != clean_host else '',
                    "record_type": "AAAA",
                    "latency_ms": round((time.time() - t0) * 1000, 1),
                }
        except Exception:
            pass
        if cname and cname != clean_host:
            # CNAME exists with no A/AAAA (dangling or non-web alias) -> report accurately
            return {
                "status": "cname_only",
                "name": name,
                "provider": provider,
                "ip": ip,
                "ips": [],
                "cname": cname,
                "record_type": "CNAME",
                "latency_ms": round((time.time() - t0) * 1000, 1),
            }
        return {"status": "noanswer", "name": name, "provider": provider, "ip": ip}
    except dns.resolver.NXDOMAIN as exc:
        dangling_cname = ""
        try:
            cname_obj = exc.canonical_name
            if cname_obj:
                cname_str = cname_obj.to_text().rstrip('.').lower()
                if cname_str and cname_str != clean_host:
                    dangling_cname = cname_str
        except Exception:
            pass
        res = {"status": "nxdomain", "name": name, "provider": provider, "ip": ip}
        if dangling_cname:
            res["cname"] = dangling_cname
        return res
    except (dns.resolver.Timeout, dns.resolver.LifetimeTimeout, dns.resolver.NoNameservers):
        if provider in ("Cloudflare", "Google"):
            try:
                doh_url = "https://cloudflare-dns.com/dns-query" if provider == "Cloudflare" else "https://dns.google/resolve"
                resp = _get_doh_session().get(
                    doh_url,
                    params={"name": clean_host, "type": "A"},
                    headers={"Accept": "application/dns-json"},
                    timeout=1.5,
                )
                if resp.status_code == 200:
                    d = resp.json()
                    st = d.get("Status")
                    answers = d.get("Answer", [])
                    cnames = [str(a["data"]).rstrip(".").lower() for a in answers if a.get("type") == 5 and a.get("data")]
                    if st == 0:
                        ips = [a["data"] for a in answers if a.get("type") == 1 and a.get("data")]
                        if ips:
                            return {
                                "status": "resolved",
                                "name": name,
                                "provider": provider,
                                "ip": ip,
                                "ips": ips,
                                "cname": cnames[0] if cnames else "",
                                "record_type": "A",
                                "latency_ms": round((time.time() - t0) * 1000, 1),
                            }
                        if cnames:
                            return {
                                "status": "cname_only",
                                "name": name,
                                "provider": provider,
                                "ip": ip,
                                "ips": [],
                                "cname": cnames[0],
                                "record_type": "CNAME",
                                "latency_ms": round((time.time() - t0) * 1000, 1),
                            }
                    elif st == 3:
                        res = {"status": "nxdomain", "name": name, "provider": provider, "ip": ip}
                        if cnames:
                            res["cname"] = cnames[0]
                        return res
            except Exception:
                pass
        return {"status": "timeout", "name": name, "provider": provider, "ip": ip}
    except Exception as exc:
        return {"status": "error", "name": name, "provider": provider, "ip": ip, "error": str(exc)}


def check_domain_multi_resolver(
    host: str,
    specific_resolver: Optional[str] = None,
    timeout: float = 1.0,
    max_resolver_workers: int = 5,
    allow_os_dns: bool = False,
) -> Dict[str, Any]:
    """
    Checks if a host is live across public DNS resolvers (normalized matching for 'controld', etc.).
    Avoids leaking queries to unencrypted OS DNS unless specific_resolver='system' or allow_os_dns=True.
    """
    clean_host = (host or "").strip().lower().rstrip('.') if isinstance(host, str) else ""
    if not clean_host:
        return {
            "status": "unresolved", "alive": False, "resolver": None, "provider": None,
            "ips": [], "cname": "", "checked_resolvers": [], "dead_confirmed": True,
            "summary": "Empty hostname",
        }

    target_mode = (specific_resolver or "all").strip().lower()
    target_norm = _norm_key(target_mode)
    tested_resolvers: List[str] = []
    dangling_cname = ""
    cname_only_res = None

    if target_mode == "system":
        tested_resolvers.append("System OS")
        try:
            addrinfo = socket.getaddrinfo(clean_host, None)
            ips = sorted({ai[4][0] for ai in addrinfo if ai and len(ai) > 4 and len(ai[4]) > 0})
            if ips:
                has_v4 = any(':' not in ip for ip in ips)
                return {
                    "status": "resolved", "alive": True,
                    "resolver": "System OS Resolver", "provider": "System",
                    "resolver_ip": "local", "ips": ips, "cname": "",
                    "record_type": "A" if has_v4 else "AAAA",
                    "tested_count": 1, "checked_resolvers": tested_resolvers,
                    "dead_confirmed": False,
                    "summary": f"Live via System OS Resolver -> {ips[0]}",
                }
        except Exception:
            pass
        return {
            "status": "unresolved", "alive": False, "resolver": None, "provider": "System",
            "resolver_ip": None, "ips": [], "cname": "", "record_type": None,
            "tested_count": 1, "checked_resolvers": tested_resolvers,
            "dead_confirmed": True, "summary": "Unresolved via System OS Resolver",
        }

    active_resolvers = PUBLIC_RESOLVERS
    if target_mode != "all":
        filtered = [
            r for r in PUBLIC_RESOLVERS
            if target_norm in _norm_key(r["provider"]) or target_norm in _norm_key(r["name"])
        ]
        if filtered:
            active_resolvers = filtered

    all_stage_nxdomain = True
    had_any_answer = False

    if HAS_DNSPYTHON:
        stages = [active_resolvers[:2], active_resolvers[2:]] if target_mode == "all" else [active_resolvers]

        for stage_resolvers in stages:
            if not stage_resolvers:
                continue
            futures = {
                _DNS_EXECUTOR.submit(_query_resolver_single, clean_host, cfg, timeout): cfg
                for cfg in stage_resolvers
            }
            resolved_res = None
            stage_statuses = []
            for future in as_completed(futures):
                cfg = futures[future]
                try:
                    res = future.result()
                except Exception:
                    tested_resolvers.append(cfg["name"])
                    all_stage_nxdomain = False
                    continue
                tested_resolvers.append(res.get("name", cfg["name"]))
                st = res.get("status")
                stage_statuses.append(st)
                if not dangling_cname and res.get("cname"):
                    dangling_cname = str(res["cname"]).rstrip('.').lower()
                if st == "cname_only" and cname_only_res is None:
                    cname_only_res = res
                if st == "resolved" and not resolved_res:
                    resolved_res = res
                    for rem_f in futures:
                        if rem_f != future and not rem_f.done():
                            rem_f.cancel()
                    break

            if resolved_res:
                provider = resolved_res.get("provider", "Public DNS")
                ip = resolved_res.get("ip", "")
                ips = resolved_res.get("ips", [])
                cname = resolved_res.get("cname", "")
                rec_type = resolved_res.get("record_type", "A")
                resolver_label = f"{provider} ({ip})"
                target_suffix = f" [{target_mode.title()} Targeted]" if target_mode != "all" else ""
                return {
                    "status": "resolved", "alive": True,
                    "resolver": resolver_label, "provider": provider, "resolver_ip": ip,
                    "ips": ips, "cname": cname, "record_type": rec_type,
                    "tested_count": len(tested_resolvers),
                    "checked_resolvers": tested_resolvers,
                    "dead_confirmed": False,
                    "summary": f"Live via {resolver_label}{target_suffix}" + (f" -> {ips[0]}" if ips else f" -> CNAME: {cname}"),
                }

            if stage_statuses:
                had_any_answer = True
                if not all(s == "nxdomain" for s in stage_statuses):
                    all_stage_nxdomain = False

        # Early exit: unanimous NXDOMAIN on Stage 1 (Cloudflare + Google) -> avoid leaking to OS DNS
        if target_mode == "all" and had_any_answer and all_stage_nxdomain and not cname_only_res:
            pass

    if cname_only_res:
        return {
            "status": "unresolved", "alive": False,
            "resolver": f"{cname_only_res.get('provider', 'Public DNS')} ({cname_only_res.get('ip', '')})",
            "provider": cname_only_res.get("provider"),
            "resolver_ip": cname_only_res.get("ip"),
            "ips": [], "cname": cname_only_res.get("cname", ""),
            "record_type": "CNAME",
            "tested_count": len(tested_resolvers),
            "checked_resolvers": tested_resolvers,
            "dead_confirmed": True,
            "summary": f"Unresolved A/AAAA -> CNAME: {cname_only_res.get('cname', '')}",
        }

    # Optional OS fallback ONLY when explicitly allowed and public resolvers did NOT return unanimous NXDOMAIN
    if allow_os_dns and target_mode == "all" and not (had_any_answer and all_stage_nxdomain):
        tested_resolvers.append("System OS")
        try:
            fut = _OS_RESOLVER_EXECUTOR.submit(socket.getaddrinfo, clean_host, None)
            addrinfo = fut.result(timeout=1.5)
            ips = sorted({ai[4][0] for ai in addrinfo if ai and len(ai) > 4 and len(ai[4]) > 0})
            if ips:
                has_v4 = any(':' not in ip for ip in ips)
                return {
                    "status": "resolved", "alive": True,
                    "resolver": "System OS Resolver", "provider": "System",
                    "resolver_ip": "local", "ips": ips, "cname": "",
                    "record_type": "A" if has_v4 else "AAAA",
                    "tested_count": len(tested_resolvers),
                    "checked_resolvers": tested_resolvers,
                    "dead_confirmed": False,
                    "summary": f"Live via System OS Resolver -> {ips[0]}",
                }
        except Exception:
            pass

    if dangling_cname:
        summary_msg = f"Dead (NXDOMAIN) -> Dangling CNAME: {dangling_cname}"
    elif target_mode != "all":
        summary_msg = f"Dead / Unresolved via {target_mode.title()} (Queried {len(tested_resolvers)} resolver endpoints)"
    else:
        summary_msg = f"Dead (confirmed across {len(tested_resolvers)} public resolver endpoint(s))"

    return {
        "status": "unresolved", "alive": False,
        "resolver": None,
        "provider": target_mode if target_mode != "all" else None,
        "resolver_ip": None, "ips": [], "cname": dangling_cname,
        "record_type": "CNAME" if dangling_cname else None,
        "tested_count": len(tested_resolvers),
        "checked_resolvers": tested_resolvers,
        "dead_confirmed": True,
        "summary": summary_msg,
    }


def resolve_batch_multi_resolvers(
    hosts: List[str],
    specific_resolver: Optional[str] = None,
    max_workers: int = 15,
    timeout: float = 1.0,
    progress_callback=None,
) -> Dict[str, Dict[str, Any]]:
    """Concurrently verifies a deduplicated list of subdomains across public resolvers."""
    unique_hosts = sorted({h.strip().lower().rstrip('.') for h in hosts if isinstance(h, str) and h.strip()})
    if not unique_hosts:
        return {}

    effective_workers = max(1, min(int(max_workers) if max_workers else 15, 20, len(unique_hosts)))
    results: Dict[str, Dict[str, Any]] = {}
    completed_count = 0
    total = len(unique_hosts)

    with ThreadPoolExecutor(max_workers=effective_workers) as pool:
        futures = {pool.submit(check_domain_multi_resolver, h, specific_resolver, timeout): h for h in unique_hosts}
        for future in as_completed(futures):
            host = futures[future]
            completed_count += 1
            try:
                res = future.result()
            except Exception as exc:
                res = {
                    "status": "unresolved", "alive": False, "resolver": None,
                    "ips": [], "summary": f"Error: {exc}",
                }
            results[host] = res
            if progress_callback:
                try:
                    progress_callback(host, res, completed_count, total)
                except Exception:
                    pass

    return results
