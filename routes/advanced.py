"""
SubZero Advanced Attack Surface Blueprint.
Handles permutations, nested sub-zone discovery, and free Shodan InternetDB intelligence.
"""
__author__ = "SubZero Community"

import ipaddress
import re
import sys
from typing import List

from flask import Blueprint, jsonify, request

from enumerator.net_safety import is_public_global_ip, safe_int
from enumerator.normalizer import valid_domain
from enumerator.permutation_engine import generate_permutations, scan_permutations
from enumerator.nested_engine import discover_nested_subdomains, extract_subzones, mine_nested_patterns
from enumerator.shodan_free import harvest_shodan_internetdb
from services.job_manager import PROJECT_META

advanced_bp = Blueprint('advanced', __name__)
_DNS_WORD_RE = re.compile(r'^[a-z0-9_-]{1,63}$', re.I)


def _normalize_list_field(raw, max_items: int, *, dns_words_only: bool = False) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [s.strip() for s in raw.replace(',', '\n').splitlines() if s.strip()]
    elif isinstance(raw, list):
        items = [s.strip() for s in raw if isinstance(s, str) and s.strip()]
    else:
        return []
    cleaned: List[str] = []
    seen = set()
    for item in items:
        low = item.lower()
        if dns_words_only and not _DNS_WORD_RE.match(low):
            continue
        if low not in seen:
            seen.add(low)
            cleaned.append(low)
            if len(cleaned) >= max_items:
                break
    return cleaned


@advanced_bp.post('/api/permutations/generate')
def api_permutations_generate():
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.') if isinstance(data.get('domain'), str) else ''
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain (e.g. example.com).'), 400

    seeds = _normalize_list_field(data.get('seeds'), 200)
    custom_words = _normalize_list_field(data.get('custom_words'), 200, dns_words_only=True)
    limit, ok = safe_int(data.get('limit'), 300, 1, 1000)
    if not ok:
        return jsonify(error='Invalid limit parameter.'), 400

    candidates = generate_permutations(domain, seeds, custom_words=custom_words, max_candidates=limit)
    return jsonify({
        'developed_by': PROJECT_META['developed_by'],
        'domain': domain,
        'total_candidates': len(candidates),
        'candidates': candidates,
    })


@advanced_bp.post('/api/permutations/scan')
def api_permutations_scan():
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.') if isinstance(data.get('domain'), str) else ''
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain (e.g. example.com).'), 400

    seeds = _normalize_list_field(data.get('seeds'), 200)
    custom_words = _normalize_list_field(data.get('custom_words'), 200, dns_words_only=True)
    limit, ok1 = safe_int(data.get('limit'), 250, 1, 500)
    concurrency, ok2 = safe_int(data.get('concurrency'), 25, 1, 50)
    if not (ok1 and ok2):
        return jsonify(error='Invalid limit or concurrency parameter.'), 400
    resolver = data.get('dns_resolver') or data.get('selected_resolver')

    res = scan_permutations(
        domain,
        seeds,
        custom_words=custom_words,
        max_candidates=limit,
        max_workers=concurrency,
        specific_resolver=resolver,
    )
    return jsonify(res)


@advanced_bp.post('/api/nested/subzones')
def api_nested_subzones():
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.') if isinstance(data.get('domain'), str) else ''
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain.'), 400
    hosts = _normalize_list_field(data.get('hosts'), 2000)
    subzones = extract_subzones(hosts, domain)
    candidates = mine_nested_patterns(hosts, domain, max_candidates=100)
    return jsonify({
        'domain': domain,
        'subzones': [{'subzone': sz, 'count': cnt} for sz, cnt in subzones],
        'sample_candidates': candidates[:50],
        'total_subzones': len(subzones),
    })


@advanced_bp.post('/api/nested/scan')
def api_nested_scan():
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.') if isinstance(data.get('domain'), str) else ''
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain.'), 400
    hosts = _normalize_list_field(data.get('hosts'), 2000)
    limit, ok1 = safe_int(data.get('limit'), 500, 1, 1500)
    concurrency, ok2 = safe_int(data.get('concurrency'), 25, 1, 50)
    if not (ok1 and ok2):
        return jsonify(error='Invalid limit or concurrency parameter.'), 400
    resolver = data.get('dns_resolver') or data.get('selected_resolver') or 'all'

    live_hosts = discover_nested_subdomains(
        domain, hosts, max_candidates=limit, max_workers=concurrency, dns_resolver=resolver
    )
    return jsonify({
        'domain': domain,
        'total_discovered': len(live_hosts),
        'subdomains': sorted(live_hosts),
    })


@advanced_bp.post('/api/shodan/free')
def api_shodan_free():
    data = request.get_json(silent=True) or {}
    domain = (data.get('domain') or '').strip().lower().rstrip('.') if isinstance(data.get('domain'), str) else ''
    if not domain or not valid_domain(domain):
        return jsonify(error='Provide a valid root domain.'), 400

    raw_ips = _normalize_list_field(data.get('ips'), 150)
    valid_ips: List[str] = []
    for tok in raw_ips:
        try:
            ip_obj = ipaddress.ip_address(tok)
            if is_public_global_ip(ip_obj):
                valid_ips.append(str(ip_obj))
        except ValueError:
            continue

    harvest_fn = getattr(sys.modules.get('app'), 'harvest_shodan_internetdb', harvest_shodan_internetdb)
    res = harvest_fn(valid_ips, domain)
    return jsonify(res)
