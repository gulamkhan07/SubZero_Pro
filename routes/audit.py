"""
SubZero Security Auditing Blueprint.
Handles HTTP Prober, Dangling CNAME Takeover Auditor, and Zone Transfer (AXFR) Checker.
"""
__author__ = "SubZero Community"

import sys
from flask import Blueprint, jsonify, request

from services.job_manager import PROJECT_META
from enumerator.http_prober import probe_hosts
from enumerator.cname_auditor import audit_hosts
from enumerator.axfr_auditor import check_zone_transfer
from enumerator.ip_intel import fetch_domain_dns_waf_intel, inspect_ips_waf, parse_ip_inputs
from enumerator.normalizer import valid_domain

audit_bp = Blueprint('audit', __name__)


def _resolve_hook(local_fn, attr_name: str):
    """Respects test mocks patched on either routes.audit.<fn> or app.<fn>."""
    if hasattr(local_fn, 'assert_called'):
        return local_fn
    return getattr(sys.modules.get('app'), attr_name, local_fn)


@audit_bp.post('/api/probe')
def api_probe():
    data = request.get_json(silent=True) or {}
    hosts = data.get('hosts') or data.get('subdomains') or []
    if isinstance(hosts, str):
        hosts = [h.strip() for h in hosts.replace(',', '\n').splitlines() if h.strip()]
    hosts = [h.strip().lower() for h in hosts if h.strip()][:300]
    if not hosts:
        return jsonify(error='Provide at least one subdomain to probe.'), 400

    timeout = float(data.get('timeout', 4.0))
    concurrency = int(data.get('concurrency', 30))
    specific_resolver = data.get('dns_resolver') or data.get('selected_resolver')
    rate_limit = data.get('rate_limit')
    if rate_limit is None:
        rate_limit = 15.0
    else:
        try:
            rate_limit = float(rate_limit)
        except (ValueError, TypeError):
            rate_limit = 15.0
    waf_trigger = bool(data.get('waf_trigger', False))

    probe_fn = _resolve_hook(probe_hosts, 'probe_hosts')
    probe_extra = {'waf_trigger': True} if waf_trigger else {}
    probed = probe_fn(
        hosts,
        max_workers=concurrency,
        timeout=timeout,
        specific_resolver=specific_resolver,
        rate_limit=rate_limit if rate_limit > 0 else None,
        **probe_extra
    )
    alive_count = sum(1 for p in probed if p.get('alive'))
    return jsonify({
        'developed_by': PROJECT_META['developed_by'],
        'total_probed': len(probed),
        'alive_count': alive_count,
        'results': probed
    })


@audit_bp.post('/api/audit/cname')
def api_audit_cname():
    data = request.get_json(silent=True) or {}
    hosts = data.get('hosts') or data.get('subdomains') or []
    if isinstance(hosts, str):
        hosts = [h.strip() for h in hosts.replace(',', '\n').splitlines() if h.strip()]
    hosts = [h.strip().lower() for h in hosts if h.strip()][:250]
    if not hosts:
        return jsonify(error='Provide at least one subdomain to audit.'), 400

    results = audit_hosts(hosts, max_workers=20)
    dangling_count = sum(1 for r in results if r.get('status') == 'dangling')
    cname_count = sum(1 for r in results if r.get('status') in ('dangling', 'info'))

    return jsonify({
        'developed_by': PROJECT_META['developed_by'],
        'total_audited': len(results),
        'dangling_count': dangling_count,
        'cname_count': cname_count,
        'results': results
    })


@audit_bp.post('/api/audit/axfr')
def api_audit_axfr():
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.')
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain (e.g. example.com).'), 400

    timeout = float(data.get('timeout', 2.5))
    axfr_fn = _resolve_hook(check_zone_transfer, 'check_zone_transfer')
    res = axfr_fn(domain, timeout=timeout)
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
    host_header = str(data.get('host_header') or '').strip()
    try:
        timeout = min(10.0, max(1.0, float(data.get('timeout', 3.5))))
    except (ValueError, TypeError):
        timeout = 3.5

    inspect_fn = _resolve_hook(inspect_ips_waf, 'inspect_ips_waf')
    res = inspect_fn(
        valid_ips,
        active_probe=active_probe,
        waf_trigger=waf_trigger,
        verify_origin=verify_origin,
        host_header=host_header,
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
    domain = (data.get('domain') or '').strip().lower().rstrip('.')
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain (e.g. example.com).'), 400

    specific_resolver = (data.get('dns_resolver') or '').strip().lower() or None
    try:
        timeout = min(8.0, max(1.0, float(data.get('timeout', 3.0))))
    except (ValueError, TypeError):
        timeout = 3.0

    dns_waf_fn = _resolve_hook(fetch_domain_dns_waf_intel, 'fetch_domain_dns_waf_intel')
    report = dns_waf_fn(domain, timeout=timeout, specific_resolver=specific_resolver)
    report['developed_by'] = PROJECT_META['developed_by']
    return jsonify(report)
