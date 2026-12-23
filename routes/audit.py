"""
SubZero Security Auditing Blueprint.
Handles HTTP Prober, Dangling CNAME Takeover Auditor, Zone Transfer (AXFR) Checker,
Direct IP WAF/Origin Inspector, and Passive Domain DNS WAF Audit.
"""
__author__ = "SubZero Community"

import sys
from flask import Blueprint, jsonify, request

from services.job_manager import PROJECT_META
from enumerator.http_prober import probe_hosts
from enumerator.cname_auditor import audit_hosts
from enumerator.axfr_auditor import check_zone_transfer
from enumerator.ip_intel import fetch_domain_dns_waf_intel, inspect_ips_waf, parse_ip_inputs
from enumerator.net_safety import safe_float, safe_int, validate_strict_hostname
from enumerator.normalizer import valid_domain

audit_bp = Blueprint('audit', __name__)


def _normalize_hosts_field(raw, max_items: int):
    if isinstance(raw, str):
        items = [h.strip() for h in raw.replace(',', '\n').splitlines() if h.strip()]
    elif isinstance(raw, list):
        items = [h.strip() for h in raw if isinstance(h, str) and h.strip()]
    else:
        return []
    out = []
    seen = set()
    for item in items:
        clean = validate_strict_hostname(item, allow_ip=True)
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
            if len(out) >= max_items:
                break
    return out


@audit_bp.post('/api/probe')
def api_probe():
    data = request.get_json(silent=True) or {}
    raw_hosts = data.get('hosts') if data.get('hosts') is not None else (data.get('subdomains') or [])
    hosts = _normalize_hosts_field(raw_hosts, 300)
    if not hosts:
        return jsonify(error='Provide at least one valid public hostname to probe.'), 400

    timeout, ok_t = safe_float(data.get('timeout'), 4.0, 0.5, 15.0)
    concurrency, ok_c = safe_int(data.get('concurrency'), 30, 1, 50)
    if not (ok_t and ok_c):
        return jsonify(error='Invalid timeout or concurrency parameter.'), 400
    specific_resolver = data.get('dns_resolver') or data.get('selected_resolver')
    rate_raw = data.get('rate_limit')
    rate_limit, ok_r = safe_float(rate_raw, 15.0, 0.0, 100.0) if rate_raw is not None else (15.0, True)
    if not ok_r:
        rate_limit = 15.0
    waf_trigger = bool(data.get('waf_trigger', False))

    probe_extra = {'waf_trigger': True} if waf_trigger else {}
    probed = probe_hosts(
        hosts,
        max_workers=concurrency,
        timeout=timeout,
        specific_resolver=specific_resolver,
        rate_limit=rate_limit if rate_limit > 0 else None,
        **probe_extra,
    )
    alive_count = sum(1 for p in probed if p.get('alive'))
    return jsonify({
        'developed_by': PROJECT_META['developed_by'],
        'total_probed': len(probed),
        'alive_count': alive_count,
        'results': probed,
    })


@audit_bp.post('/api/audit/cname')
def api_audit_cname():
    data = request.get_json(silent=True) or {}
    raw_hosts = data.get('hosts') if data.get('hosts') is not None else (data.get('subdomains') or [])
    hosts = _normalize_hosts_field(raw_hosts, 250)
    if not hosts:
        return jsonify(error='Provide at least one valid hostname to audit.'), 400

    results = audit_hosts(hosts, max_workers=20)
    dangling_count = sum(1 for r in results if r.get('status') == 'dangling')
    cname_count = sum(1 for r in results if r.get('status') in ('dangling', 'info'))

    return jsonify({
        'developed_by': PROJECT_META['developed_by'],
        'total_audited': len(results),
        'dangling_count': dangling_count,
        'cname_count': cname_count,
        'results': results,
    })


@audit_bp.post('/api/audit/axfr')
def api_audit_axfr():
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.') if isinstance(data.get('domain'), str) else ''
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain (e.g. example.com).'), 400

    timeout, ok_t = safe_float(data.get('timeout'), 2.5, 0.5, 10.0)
    if not ok_t:
        return jsonify(error='Invalid timeout parameter.'), 400
    res = check_zone_transfer(domain, timeout=timeout)
    return jsonify(res)


@audit_bp.post('/api/intel/ip')
def api_intel_ip():
    """Inspects one or more IPv4/IPv6 addresses for WAF/CDN protection vs Direct Origin status."""
    data = request.get_json(silent=True) or {}
    raw_ips = data.get('ips') if data.get('ips') is not None else data.get('ip')
    if not raw_ips:
        return jsonify(error='Provide at least one IPv4 or IPv6 address to inspect.'), 400

    valid_ips, invalid_ips = parse_ip_inputs(raw_ips)
    if not valid_ips:
        return jsonify(error='No valid IPv4 or IPv6 addresses found.', invalid_ips=invalid_ips), 400

    active_raw = data.get('active_probe')
    active_probe = True if active_raw is None else bool(active_raw)
    waf_trigger = bool(data.get('waf_trigger', False))
    verify_origin = bool(data.get('verify_origin', False))
    include_passive_enrich = bool(data.get('include_passive_enrich', True))

    raw_host_header = data.get('host_header')
    clean_host_header = ''
    if raw_host_header is not None and str(raw_host_header).strip():
        validated_vhost = validate_strict_hostname(str(raw_host_header), allow_ip=False, allow_underscore=False)
        if not validated_vhost:
            return jsonify(error='Invalid host_header domain name.'), 400
        clean_host_header = validated_vhost

    timeout, ok_t = safe_float(data.get('timeout'), 3.5, 1.0, 10.0)
    if not ok_t:
        timeout = 3.5

    res = inspect_ips_waf(
        valid_ips,
        active_probe=active_probe,
        waf_trigger=waf_trigger,
        verify_origin=verify_origin,
        host_header=clean_host_header,
        include_passive_enrich=include_passive_enrich,
        timeout=timeout,
    )
    res['invalid_ips'] = invalid_ips
    res['developed_by'] = PROJECT_META['developed_by']
    return jsonify(res)


@audit_bp.post('/api/intel/domain-waf')
def api_intel_domain_waf():
    """Passively analyzes domain NS, MX, and SPF records for WAF proxies and non-WAF origin hints."""
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.') if isinstance(data.get('domain'), str) else ''
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain (e.g. example.com).'), 400

    specific_resolver = (data.get('dns_resolver') or '').strip().lower() or None
    timeout, ok_t = safe_float(data.get('timeout'), 3.0, 1.0, 8.0)
    if not ok_t:
        timeout = 3.0

    report = fetch_domain_dns_waf_intel(domain, timeout=timeout, specific_resolver=specific_resolver)
    report['developed_by'] = PROJECT_META['developed_by']
    return jsonify(report)
