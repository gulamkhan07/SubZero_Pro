"""
SubZero Scan Orchestration and Enrichment Engine.
Executes passive intelligence, active DNS discovery, multi-resolver validation,
TLS scraping, origin verification, and nested subzone discovery with cooperative cancellation.
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
import logging
import os
import re as _re
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set

from services.job_manager import (
    JOBS,
    JOBS_LOCK,
    CACHE,
    MAX_CACHE_ENTRIES,
    _add_log,
)
from enumerator.providers import (
    PROVIDERS,
    EXTRA_PROVIDERS,
    compute_subfinder_excludes,
    subfinder_exclude_scope,
    subfinder_cancel_scope,
)
from enumerator.normalizer import normalize_subdomains, clean
from enumerator.active_scanner import dns_brute_force
from enumerator.history_store import save_scan_history
from enumerator.dns_resolver import check_domain_multi_resolver
from enumerator.ip_intel import classify_ips
from enumerator.tls_scraper import scrape_tls_sans
from enumerator.wildcard_detector import detect_wildcard_dns, is_wildcard_false_positive
from enumerator.origin_verifier import verify_origin_candidates
from enumerator.ptr_sweeper import sweep_ips_for_ptrs
from enumerator.shodan_free import harvest_shodan_internetdb
from enumerator.nested_engine import discover_nested_subdomains
from enumerator.axfr_auditor import check_zone_transfer
from enumerator.shodan_exporter import fetch_domain_apex_records

logger = logging.getLogger('subzero')

_CPU_COUNT = os.cpu_count() or 4
SCAN_EXECUTOR = ThreadPoolExecutor(max_workers=min(2, _CPU_COUNT))


def _is_cancelled(job: Dict[str, Any], cancel_event: Optional[threading.Event] = None) -> bool:
    if cancel_event is not None and cancel_event.is_set():
        return True
    with JOBS_LOCK:
        return bool(job.get('cancelled'))


def _prioritize_ips_for_recon(results: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Deterministically separates and prioritizes Direct/Origin IPs ahead of CDN proxy IPs."""
    origin_ips = sorted({
        r.get('primary_ip') for r in results
        if r.get('is_origin') and r.get('primary_ip') and not r.get('is_wildcard_catchall')
    })
    origin_set = set(origin_ips)
    non_cdn_ips = sorted({
        ip for r in results
        if not r.get('is_wildcard_catchall') and not r.get('is_cdn')
        for ip in r.get('dns_ips', []) if ip and ip not in origin_set
    })
    non_cdn_set = origin_set | set(non_cdn_ips)
    cdn_ips = sorted({
        ip for r in results
        if not r.get('is_wildcard_catchall')
        for ip in r.get('dns_ips', []) if ip and ip not in non_cdn_set
    })
    direct_priority = origin_ips + non_cdn_ips
    all_prioritized = direct_priority + cdn_ips
    return {
        'origin_ips': origin_ips,
        'tls_targets': direct_priority if direct_priority else all_prioritized,
        'all_prioritized': all_prioritized,
    }


def _enrich_subdomain_record(item: Dict[str, Any], dns_res: Dict[str, Any], wc_info: Dict[str, Any]) -> None:
    """Enriches a subdomain result item with DNS resolution and IP intelligence data."""
    item['dns'] = dns_res.get('status', 'not-checked')
    item['dns_resolver'] = dns_res.get('resolver', '')
    item['dns_summary'] = dns_res.get('summary', '')
    ips = dns_res.get('ips', [])
    cname = dns_res.get('cname', '')
    item['dns_ips'] = ips
    item['cname'] = cname
    is_catchall = is_wildcard_false_positive(ips, cname, wc_info)
    item['is_wildcard_catchall'] = is_catchall
    if is_catchall:
        item['dns'] = 'wildcard-catchall'
        item['is_dead'] = True
        item['is_live'] = False
    elif item['dns'] == 'resolved':
        item['is_dead'] = False
        item['is_live'] = True
    else:
        item['is_dead'] = True
        item['is_live'] = False
    if ips or cname:
        intel = classify_ips(ips, cname=cname)
        item['ip_intel'] = intel
        item['primary_ip'] = intel.get('primary_ip', '')
        item['waf_provider'] = intel.get('waf_provider', 'Direct Server')
        item['is_origin'] = intel.get('is_origin', False)
        item['is_cdn'] = intel.get('is_cdn', False)
        item['country_name'] = intel.get('country_name', 'Global')
        item['country_code'] = intel.get('country_code', '')
        item['country_flag'] = intel.get('country_flag', '🌐')


def _resolve_and_enrich_hosts(
    hosts: List[str],
    source_tag: str,
    selected_res: str,
    wc_info: Dict[str, Any],
    found_by: Dict[str, Set[str]],
    results: List[Dict[str, Any]],
    job: Dict[str, Any],
    cancel_event: Optional[threading.Event] = None,
) -> None:
    """Concurrently resolves newly discovered hosts and enriches results safely."""
    _add_log(job, f"[{source_tag.upper()}] Verifying DNS resolution for {len(hosts)} new host(s)...")
    resolver_fn = getattr(sys.modules.get('app'), 'check_domain_multi_resolver', check_domain_multi_resolver)
    new_items = []
    pool = ThreadPoolExecutor(max_workers=min(30, max(1, len(hosts))))
    try:
        futures = {pool.submit(resolver_fn, s, selected_res): s for s in hosts}
        for future in as_completed(futures):
            if _is_cancelled(job, cancel_event):
                pool.shutdown(wait=False, cancel_futures=True)
                return
            s = futures[future]
            found_by.setdefault(s, set()).add(source_tag)
            item = {
                'subdomain': s,
                'sources': [source_tag],
                'confidence': 'single-source',
                'dns': 'not-checked',
            }
            try:
                dns_res = future.result()
                _enrich_subdomain_record(item, dns_res, wc_info)
            except Exception as exc:
                logger.debug("Post-enrich DNS failed for %s: %s", s, exc)
                item['dns'] = 'error'
            new_items.append(item)
    finally:
        pool.shutdown(wait=not _is_cancelled(job, cancel_event), cancel_futures=True)
    results.extend(new_items)


def _run_scan(job_id: str, selected: List[str]) -> None:
    """Core reconnaissance loop wrapped with crash protection and non-blocking cancellation."""
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job or job.get('cancelled'):
            return
        cancel_event = job.get('cancel_event')
        if not isinstance(cancel_event, threading.Event):
            cancel_event = threading.Event()
            job['cancel_event'] = cancel_event
        active_dns = job.get('active_dns', False)
        total_sources = len(selected) + (1 if active_dns else 0)
        job.update(status='running', progress=f'Querying {total_sources} source(s)')

    try:
        _run_scan_body(job, selected, cancel_event, total_sources)
    except Exception as exc:
        logger.exception("Unhandled error in scan job %s: %s", job_id, exc)
        _add_log(job, f"[ERROR] Scan crashed: {type(exc).__name__}: {exc}")
        with JOBS_LOCK:
            if not job.get('cancelled'):
                job.update(
                    status='failed',
                    progress=f'Failed: {type(exc).__name__}',
                    errors=list(job.get('errors') or []) + [f'{type(exc).__name__}: {exc}'],
                )


def _run_scan_body(job: Dict[str, Any], selected: List[str], cancel_event: threading.Event, total_sources: int) -> None:
    _add_log(job, "[*] SubZero v2.2 • High-Speed OSINT Engine")
    _add_log(job, f"[*] Starting reconnaissance job for: {job['domain']}")
    _add_log(job, f"[*] Selected engines: {', '.join(selected + (['active-dns'] if job.get('active_dns') else []))}")

    main_target = clean(job['domain'])
    selected_res = job.get('selected_resolver', 'all')
    active_dns = bool(job.get('active_dns', False))
    found_by: Dict[str, Set[str]] = {}
    counts: Dict[str, int] = {}
    errors: List[str] = []

    if _is_cancelled(job, cancel_event):
        return

    # 1. Audit Main Target Domain (Apex / Root Domain)
    main_ips: List[str] = []
    main_cname = ''
    main_summary = ''
    main_resolver = 'Public DNS'

    if job.get('dns_validation'):
        try:
            resolver_fn = getattr(sys.modules.get('app'), 'check_domain_multi_resolver', check_domain_multi_resolver)
            main_dns = resolver_fn(main_target, selected_res if selected_res else 'all')
            if main_dns and main_dns.get('status') == 'resolved':
                main_ips = main_dns.get('ips', [])
                main_cname = main_dns.get('cname', '')
                main_summary = main_dns.get('summary', '')
                main_resolver = main_dns.get('resolver', 'Public DNS')
        except Exception as exc:
            logger.debug("Multi-resolver check on %s failed: %s", main_target, exc)

    main_item: Dict[str, Any] = {
        'domain': main_target,
        'subdomain': main_target,
        'is_main_domain': True,
        'sources': ['Target Apex'],
        'confidence': 'main-target',
        'dns': 'resolved' if main_ips else 'unresolved',
        'dns_resolver': main_resolver,
        'dns_ips': main_ips,
        'cname': main_cname,
        'dns_summary': main_summary,
    }
    if main_ips or main_cname:
        main_intel = classify_ips(main_ips, cname=main_cname)
        main_item['ip_intel'] = main_intel
        main_item['primary_ip'] = main_intel.get('primary_ip', main_ips[0] if main_ips else '')
        main_item['waf_provider'] = main_intel.get('waf_provider', 'Unknown')
        main_item['is_origin'] = main_intel.get('is_origin', False)
        main_item['is_cdn'] = main_intel.get('is_cdn', False)
        main_item['country_name'] = main_intel.get('country_name', 'Global')
        main_item['country_code'] = main_intel.get('country_code', '')
        main_item['country_flag'] = main_intel.get('country_flag', '🌐')

    if main_item.get('primary_ip'):
        waf_label = main_item.get('waf_provider', 'Unknown')
        _add_log(job, f"[*] [MAIN TARGET DOMAIN] {main_target} -> IP: {main_item['primary_ip']} | WAF Protection: {waf_label}")
    with JOBS_LOCK:
        job['main_domain'] = main_item
        job['main_domain_intel'] = main_item

    if _is_cancelled(job, cancel_event):
        return

    # 2. Check for Wildcard DNS (*.target.com) upfront
    wc_info: Dict[str, Any] = {'is_wildcard': False, 'wildcard_ips': [], 'wildcard_cnames': []}
    if job.get('dns_validation') or active_dns:
        wc_info = detect_wildcard_dns(main_target, timeout=1.5)
        if wc_info.get('is_wildcard'):
            _add_log(job, f"[!] NOTICE: Wildcard DNS (*.{main_target}) is ACTIVE -> IPs: {', '.join(wc_info.get('wildcard_ips', []))}. False-positive catchall filtering enabled.")
    with JOBS_LOCK:
        job['wildcard_dns'] = wc_info

    if _is_cancelled(job, cancel_event):
        return

    # 2.5 Authoritative Name Servers Open Zone Transfer (AXFR) & Apex DNS Harvest
    apex_records = None
    dns_waf_intel = None
    if job.get('dns_validation'):
        try:
            _add_log(job, "[*] Auditing authoritative nameservers for DNS Zone Transfer (AXFR)...")
            axfr_fn = getattr(sys.modules.get('app'), 'check_zone_transfer', check_zone_transfer)
            axfr_res = axfr_fn(main_target, timeout=2.5)
            with JOBS_LOCK:
                job['axfr_audit'] = axfr_res
            if axfr_res.get('is_vulnerable'):
                axfr_subs = axfr_res.get('subdomains', [])
                _add_log(job, f"[!] 🔥 CRITICAL: Authoritative nameserver allows open DNS Zone Transfer (AXFR)! Leaked {len(axfr_subs)} complete zone records!")
                for s in axfr_subs:
                    if s != main_target:
                        found_by.setdefault(s, set()).add('axfr')
                counts['axfr'] = len(axfr_subs)
            else:
                _add_log(job, "[*] DNS Zone Transfer rejected by authoritative nameservers (Standard/Secure).")
        except Exception as exc:
            _add_log(job, f"[!] AXFR pre-flight notice: {exc}")

        if _is_cancelled(job, cancel_event):
            return

        try:
            _add_log(job, "[*] Harvesting authoritative DNS infrastructure records (MX, NS, SOA, TXT, DMARC)...")
            apex_records = fetch_domain_apex_records(main_target, timeout=3.0, specific_resolver=selected_res)
            with JOBS_LOCK:
                job['apex_records'] = apex_records
            if apex_records:
                types_found = list(dict.fromkeys(r['type'] for r in apex_records))
                _add_log(job, f"[DNS-INTEL] Captured {len(apex_records)} authoritative records ({', '.join(types_found)})")
                host_pat = _re.compile(
                    r'(?<![a-z0-9._-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+' + _re.escape(main_target) + r'(?![a-z0-9._-])',
                    _re.IGNORECASE,
                )
                raw_apex_hosts = []
                for rec in apex_records:
                    raw_apex_hosts.extend(host_pat.findall(str(rec.get('value', ''))))
                    opts = rec.get('options') or {}
                    if isinstance(opts, dict) and opts.get('hostmaster'):
                        raw_apex_hosts.extend(host_pat.findall(str(opts.get('hostmaster'))))
                apex_subs = [h for h in normalize_subdomains(raw_apex_hosts, main_target) if h != main_target]
                if apex_subs:
                    for h in apex_subs:
                        found_by.setdefault(h, set()).add('dns-apex')
                    counts['dns-apex'] = len(apex_subs)
                    _add_log(job, f"[DNS-INTEL] Extracted {len(apex_subs)} subdomain(s) passively from MX/NS/SOA/TXT records.")

                try:
                    from enumerator.ip_intel import analyze_domain_dns_waf_signals
                    dns_waf_intel = analyze_domain_dns_waf_signals(
                        apex_records,
                        domain=main_target,
                        resolve_mx=True,
                        live_asn=True,
                        specific_resolver=selected_res,
                    )
                    with JOBS_LOCK:
                        job['dns_waf_intel'] = dns_waf_intel
                    for ev_item in dns_waf_intel.get('evidence_items', []):
                        _add_log(job, f"[DNS-WAF-INTEL] {ev_item}")
                except Exception as exc:
                    logger.debug("DNS WAF signal analysis failed: %s", exc)
        except Exception as exc:
            _add_log(job, f"[!] Apex DNS harvest notice: {exc}")

    if _is_cancelled(job, cancel_event):
        return

    # 3. Concurrent Passive & Active Discovery
    effective_selected = list(selected)
    if 'subfinder_all' in effective_selected and 'subfinder' in effective_selected:
        effective_selected = [s for s in effective_selected if s != 'subfinder']
        counts['subfinder'] = 0
        _add_log(job, "[subfinder] Merged into subfinder_all (52-source superset) to eliminate duplicate API collisions.")

    sf_excludes = compute_subfinder_excludes(effective_selected)

    def _execute_provider(name: str):
        if _is_cancelled(job, cancel_event):
            return [], 'Cancelled', 0
        _add_log(job, f"[{name}] Starting query worker...")
        t0 = time.time()
        try:
            app_mod = sys.modules.get('app')
            providers_dict = getattr(app_mod, 'PROVIDERS', PROVIDERS)
            extra_dict = getattr(app_mod, 'EXTRA_PROVIDERS', EXTRA_PROVIDERS)
            provider_fn = providers_dict[name] if name in providers_dict else extra_dict[name]
            with subfinder_cancel_scope(cancel_event):
                if name in ('subfinder', 'subfinder_all') and sf_excludes:
                    _add_log(job, f"[{name}] Deduplicating shared sources via -es {','.join(sf_excludes)}")
                    with subfinder_exclude_scope(sf_excludes):
                        values, err, cnt = provider_fn(job['domain'])
                else:
                    values, err, cnt = provider_fn(job['domain'])
            dur = round(time.time() - t0, 2)
            if err:
                _add_log(job, f"[{name}] Finished ({dur}s) with notice: {err} | Found {cnt}")
            else:
                _add_log(job, f"[{name}] Finished successfully ({dur}s) | Found {cnt} subdomains")
            for val in values[:25]:
                _add_log(job, f"[{name}] Discovered -> {val}")
            if len(values) > 25:
                _add_log(job, f"[{name}] ... and {len(values) - 25} more subdomains")
            return values, err, cnt
        except Exception as exc:
            dur = round(time.time() - t0, 2)
            _add_log(job, f"[{name}] Exception after {dur}s: {exc}")
            return [], str(exc), 0

    run_active = active_dns
    if active_dns and wc_info.get('is_wildcard'):
        _add_log(job, f"[ACTIVE-DNS] Wildcard DNS active on *.{main_target}. Applying intelligent baseline filtering...")

    pool_workers = min(20, max(1, len(effective_selected) + (1 if run_active else 0)))
    pool = ThreadPoolExecutor(max_workers=pool_workers)
    cancelled_mid_phase = False
    try:
        futures = {pool.submit(_execute_provider, name): name for name in effective_selected}
        if run_active:
            _add_log(job, f"[ACTIVE-DNS] 🚀 Starting Active DNS brute-force ({job.get('active_wordlist', '5000')} wordlist) against *.{main_target}...")
            futures[pool.submit(
                dns_brute_force,
                job['domain'],
                None,
                60,
                job.get('active_wordlist', '5000'),
                lambda m: _add_log(job, f"{m}"),
                job.get('verbose_dns', True),
                allow_wildcard_filtering=True,
                wildcard_ips=wc_info.get('wildcard_ips', []),
                wildcard_info=wc_info,
                rate_limit=job.get('dns_rate_limit', 150),
                cancel_event=cancel_event,
            )] = 'active-dns'
        for future in as_completed(futures):
            name = futures[future]
            try:
                values, error, count = future.result()
            except Exception as exc:
                values, error, count = [], f'{type(exc).__name__}: {exc}', 0
            counts[name] = count
            for host in normalize_subdomains(values, job['domain']):
                found_by.setdefault(host, set()).add(name)
            if error and not values:
                err_str = str(error).lower()
                if not any(k in err_str for k in ('wildcard', 'rate limit', 'api count', 'quota', 'cancelled')):
                    errors.append(f'{name}: {error}')
            with JOBS_LOCK:
                if job.get('cancelled') or cancel_event.is_set():
                    cancelled_mid_phase = True
                    _add_log(job, "[!] Scan was cancelled by user.")
                    break
                job['progress'] = f'Finished {len(counts)}/{total_sources} sources'
                job['discovered_count'] = len(found_by)
                job['live_count'] = len(found_by)
    finally:
        # Never block SCAN_EXECUTOR waiting on cancelled subprocesses or active DNS
        pool.shutdown(wait=not cancelled_mid_phase, cancel_futures=True)

    if cancelled_mid_phase or _is_cancelled(job, cancel_event):
        return

    _add_log(job, "[*] Merging & de-duplicating subdomains across all engines...")
    dns: Dict[str, Dict[str, Any]] = {}

    # 3.5 Audit All Discovered Subdomains
    if job['dns_validation'] and found_by:
        if selected_res and selected_res != 'all':
            _add_log(job, f"[*] Verifying DNS resolution specifically via {selected_res.upper()} for {len(found_by)} unique hosts...")
        else:
            _add_log(job, f"[*] Verifying DNS resolution across Tier-1 resolvers for {len(found_by)} unique hosts...")
        resolver_fn = getattr(sys.modules.get('app'), 'check_domain_multi_resolver', check_domain_multi_resolver)
        dns_pool = ThreadPoolExecutor(max_workers=min(40, max(1, len(found_by))))
        try:
            futures = {dns_pool.submit(resolver_fn, host, selected_res): host for host in found_by}
            total_hosts = len(found_by)
            checked_count = 0
            live_count = 0
            dead_count = 0
            for future in as_completed(futures):
                if _is_cancelled(job, cancel_event):
                    cancelled_mid_phase = True
                    break
                host = futures[future]
                try:
                    res_info = future.result()
                except Exception as exc:
                    logger.debug("DNS resolution exception for %s: %s", host, exc)
                    res_info = {'status': 'error', 'ips': [], 'cname': '', 'resolver': 'Error', 'summary': str(exc)}
                dns[host] = res_info
                checked_count += 1
                is_catchall = is_wildcard_false_positive(res_info.get('ips', []), res_info.get('cname', ''), wc_info)
                if res_info.get('status') == 'resolved' and not is_catchall:
                    live_count += 1
                    resolver_label = res_info.get('resolver', 'Public DNS')
                    ip_part = f" -> {res_info['ips'][0]}" if res_info.get('ips') else ""
                    _add_log(job, f"[DNS-CHECK] 🎯 {host} -> [RESOLVED] via {resolver_label}{ip_part}")
                elif is_catchall:
                    dead_count += 1
                    wc_ip = wc_info.get('wildcard_ips', [''])[0] if wc_info.get('wildcard_ips') else ''
                    wc_ip_str = f" (Points to catchall baseline {wc_ip})" if wc_ip else ""
                    _add_log(job, f"[DNS-CHECK] ⚠️ {host} -> [DEAD / WILDCARD CATCH-ALL]{wc_ip_str}")
                elif res_info.get('status') == 'error':
                    dead_count += 1
                    _add_log(job, f"[DNS-CHECK] ⚠️ {host} -> [LOOKUP ERROR] ({res_info.get('summary', 'exception')})")
                elif res_info.get('cname'):
                    dead_count += 1
                    _add_log(job, f"[DNS-CHECK] ⚠️ {host} -> [DEAD / DANGLING CNAME] -> {res_info['cname']}")
                else:
                    dead_count += 1
                    _add_log(job, f"[DNS-CHECK] 🔴 {host} -> [DEAD] (NXDOMAIN across resolvers)")

                if checked_count % 50 == 0 or checked_count == total_hosts:
                    _add_log(job, f"[*] [DNS-PROGRESS] Verified {checked_count}/{total_hosts} hosts ({live_count} Live, {dead_count} Dead)...")
        finally:
            dns_pool.shutdown(wait=not cancelled_mid_phase, cancel_futures=True)

    if cancelled_mid_phase or _is_cancelled(job, cancel_event):
        return

    results: List[Dict[str, Any]] = []
    for host in sorted(found_by):
        if host == main_target:
            continue
        item = {
            'subdomain': host,
            'sources': sorted(found_by[host]),
            'confidence': 'high' if len(found_by[host]) > 1 else 'single-source',
            'dns': dns[host].get('status', 'unresolved') if host in dns else 'not-checked',
        }
        if host in dns:
            _enrich_subdomain_record(item, dns[host], wc_info)
        results.append(item)

    with JOBS_LOCK:
        job['results'] = copy.deepcopy(results)

    # 4. Advanced Discovery & Intelligence Post-Processing (Stealth-Prioritized)
    if job['dns_validation'] and results and not _is_cancelled(job, cancel_event):
        ip_buckets = _prioritize_ips_for_recon(results)
        tls_targets = ip_buckets['tls_targets']
        candidate_origin_ips = ip_buckets['origin_ips']
        all_resolved_ips = ip_buckets['all_prioritized']

        if tls_targets and not _is_cancelled(job, cancel_event):
            _add_log(job, f"[*] Probing TLS SAN certificates stealthily across {len(tls_targets[:50])} prioritized IP(s) on ports 443 & 8443...")
            try:
                tls_subs = scrape_tls_sans(tls_targets[:50], main_target, ports=[443, 8443], max_workers=6, timeout=2.5)
                new_tls = [s for s in tls_subs if s not in found_by and s != main_target]
                if new_tls and not _is_cancelled(job, cancel_event):
                    _add_log(job, f"[TLS-SAN] Discovered {len(new_tls)} hidden host(s) on direct SSL certificates: {', '.join(new_tls[:5])}")
                    _resolve_and_enrich_hosts(new_tls, 'tls-san', selected_res, wc_info, found_by, results, job, cancel_event)
            except Exception as e:
                _add_log(job, f"[!] TLS probe notice: {e}")

        if candidate_origin_ips and not _is_cancelled(job, cancel_event):
            _add_log(job, f"[*] Stealth-verifying True Origin IPs against WAF bypass for {len(candidate_origin_ips[:20])} candidate(s)...")
            try:
                ver_map = verify_origin_candidates(candidate_origin_ips[:20], main_target, max_workers=4, timeout=3.0)
                for r in results:
                    pip = r.get('primary_ip')
                    if pip in ver_map and ver_map[pip].get('is_confirmed_origin'):
                        r['is_confirmed_origin'] = True
                        r['confirmed_origin'] = ver_map[pip]
                        _add_log(job, f"[ORIGIN-CONFIRMED] 🔥 {pip} ({r['subdomain']}) verified as True Origin Server (WAF Bypass)!")
            except Exception as e:
                _add_log(job, f"[!] Origin verification notice: {e}")

        if candidate_origin_ips and not _is_cancelled(job, cancel_event):
            _add_log(job, f"[*] Running reverse DNS (PTR) sweep via 1.1.1.1 across {len(candidate_origin_ips[:20])} origin subnet(s)...")
            try:
                ptr_res = sweep_ips_for_ptrs(candidate_origin_ips[:20], main_target, sweep_surrounding=True, window=3, max_workers=15)
                ptr_subs = ptr_res.get('discovered_subdomains', [])
                new_ptrs = [s for s in ptr_subs if s not in found_by and s != main_target]
                if new_ptrs and not _is_cancelled(job, cancel_event):
                    _add_log(job, f"[PTR-SWEEP] Discovered {len(new_ptrs)} reverse DNS hostname(s): {', '.join(new_ptrs[:5])}")
                    _resolve_and_enrich_hosts(new_ptrs, 'ptr-sweep', selected_res, wc_info, found_by, results, job, cancel_event)
            except Exception as e:
                _add_log(job, f"[!] PTR sweep notice: {e}")

        if all_resolved_ips and not _is_cancelled(job, cancel_event):
            _add_log(job, f"[*] Querying Shodan InternetDB (passive) across {len(all_resolved_ips[:150])} prioritized IP(s)...")
            try:
                shodan_fn = getattr(sys.modules.get('app'), 'harvest_shodan_internetdb', harvest_shodan_internetdb)
                shodan_res = shodan_fn(all_resolved_ips[:150], main_target, max_workers=15, timeout=3.5)
                shodan_subs = shodan_res.get('subdomains', [])
                new_shodan = [s for s in shodan_subs if s not in found_by and s != main_target]
                if new_shodan and not _is_cancelled(job, cancel_event):
                    _add_log(job, f"[SHODAN-FREE] 🚀 Discovered {len(new_shodan)} hidden host(s) from Shodan InternetDB: {', '.join(new_shodan[:5])}")
                    _resolve_and_enrich_hosts(new_shodan, 'shodan-free', selected_res, wc_info, found_by, results, job, cancel_event)
            except Exception as e:
                _add_log(job, f"[!] Shodan InternetDB notice: {e}")

        if not _is_cancelled(job, cancel_event):
            current_hosts = list(found_by.keys())
            _add_log(job, "[*] Mining multi-level tenant sub-zones for nested asset discovery...")
            try:
                nested_subs = discover_nested_subdomains(
                    main_target,
                    current_hosts,
                    max_candidates=400,
                    max_workers=40,
                    dns_resolver=selected_res,
                    log_cb=lambda m: _add_log(job, m),
                    wildcard_info=wc_info,
                )
                new_nested = [s for s in nested_subs if s not in found_by and s != main_target]
                if new_nested and not _is_cancelled(job, cancel_event):
                    _add_log(job, f"[NESTED-ENGINE] 🔥 Discovered {len(new_nested)} verified live nested subdomain(s)!")
                    _resolve_and_enrich_hosts(new_nested, 'nested-engine', selected_res, wc_info, found_by, results, job, cancel_event)
            except Exception as e:
                _add_log(job, f"[!] Nested discovery notice: {e}")

    if _is_cancelled(job, cancel_event):
        return

    _add_log(job, f"[SUCCESS] Scan completed! Found {len(results)} total unique subdomains.")

    # Prepare snapshots and persist to SQLite OUTSIDE JOBS_LOCK to avoid blocking the server
    results_snapshot = copy.deepcopy(results)
    counts_snapshot = counts.copy()
    errors_snapshot = errors.copy()
    main_snapshot = copy.deepcopy(main_item)
    wc_snapshot = copy.deepcopy(wc_info)
    with JOBS_LOCK:
        axfr_snapshot = copy.deepcopy(job.get('axfr_audit'))
        apex_snapshot = copy.deepcopy(job.get('apex_records'))
        dns_waf_snapshot = copy.deepcopy(job.get('dns_waf_intel'))
        if job.get('cancelled') or cancel_event.is_set():
            return
        job.update(status='completed', progress='Completed', sources=counts_snapshot, errors=errors_snapshot, results=results_snapshot)
        CACHE[job['cache_key']] = (
            time.time(),
            results_snapshot,
            counts_snapshot,
            errors_snapshot,
            main_snapshot,
            wc_snapshot,
            axfr_snapshot,
            apex_snapshot,
            dns_waf_snapshot,
        )
        if len(CACHE) > MAX_CACHE_ENTRIES:
            oldest = sorted(CACHE.items(), key=lambda kv: kv[1][0])[: len(CACHE) - MAX_CACHE_ENTRIES]
            for k, _ in oldest:
                CACHE.pop(k, None)

    save_scan_history(job['id'], job['domain'], results_snapshot, counts_snapshot, main_domain=main_snapshot)
