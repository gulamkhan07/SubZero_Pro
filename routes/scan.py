"""
SubZero Scan & Core API Routes Blueprint.
Handles index UI serving, info endpoint, scan initiation, polling status, and job cancellation.
"""
__author__ = "SubZero Community"

import copy
import sys
import threading
import time
import uuid

from flask import Blueprint, jsonify, request, render_template

from services.job_manager import (
    JOBS,
    JOBS_LOCK,
    CACHE,
    CACHE_TTL_SECONDS,
    _ensure_cleanup_thread,
    _job_view,
    _completed_job,
)
from services.scan_engine import SCAN_EXECUTOR, _run_scan
from enumerator.net_safety import safe_int
from enumerator.normalizer import valid_domain
from enumerator.providers import (
    DEFAULT_PROVIDER_ORDER,
    DEFAULT_PASSIVE_PROVIDERS,
    EXTRA_PROVIDER_ORDER,
    TOOL_ALIASES,
)

scan_bp = Blueprint('scan', __name__)
_ALLOWED_WORDLISTS = frozenset({'100', '1000', '1500', '5000', '10000', '20000'})


@scan_bp.get('/')
def index():
    return render_template('index.html')


@scan_bp.get('/api/info')
def api_info():
    """Returns project architecture and author metadata."""
    return jsonify({
        'name': 'SubZero',
        'version': '2.2.0',
        'author': 'SubZero Community',
        'role': 'Open Source Community',
        'license': 'MIT',
        'repository': 'https://github.com/gulamkhan07/SubZero_Pro',
        'status': 'online',
        'description': 'Enterprise-Grade OSINT Reconnaissance, Multi-Resolver DNS Integrity, Permutations Engine, Wayback URL Miner & Cloud Asset Auditor.',
    })


@scan_bp.post('/api/scan')
def scan():
    _ensure_cleanup_thread()
    data = request.get_json(silent=True) or {}
    raw_domain = data.get('domain')
    domain = raw_domain.strip().lower().rstrip('.') if isinstance(raw_domain, str) else ''
    if not valid_domain(domain):
        return jsonify(error='Enter a valid root domain, e.g. example.com'), 400

    provider_order = tuple(getattr(sys.modules.get('app'), 'DEFAULT_PROVIDER_ORDER', DEFAULT_PROVIDER_ORDER)) + tuple(
        getattr(sys.modules.get('app'), 'EXTRA_PROVIDER_ORDER', EXTRA_PROVIDER_ORDER)
    )
    passive_providers = getattr(sys.modules.get('app'), 'DEFAULT_PASSIVE_PROVIDERS', DEFAULT_PASSIVE_PROVIDERS)
    tool_aliases = getattr(sys.modules.get('app'), 'TOOL_ALIASES', TOOL_ALIASES)

    requested = data.get('sources')
    if requested is None:
        requested = list(passive_providers)
    if isinstance(requested, str):
        requested = [requested]
    if not isinstance(requested, list):
        return jsonify(error='sources must be a list of provider names.'), 400
    requested = [tool_aliases.get(s.strip().lower(), s.strip().lower()) for s in requested if isinstance(s, str)]

    exclude_list = data.get('exclude') or data.get('exclude_sources') or []
    if isinstance(exclude_list, str):
        exclude_list = [x.strip().lower() for x in exclude_list.replace(' ', ',').split(',') if x.strip()]
    exclude_set = {tool_aliases.get(x.strip().lower(), x.strip().lower()) for x in exclude_list if isinstance(x, str)}

    selected = [name for name in provider_order if name in requested and name not in exclude_set]
    active_dns = bool(data.get('active_dns'))
    active_wordlist = str(data.get('active_wordlist') or '5000').strip()
    if active_dns and active_wordlist not in _ALLOWED_WORDLISTS:
        return jsonify(error=f"Invalid active_wordlist. Allowed values: {', '.join(sorted(_ALLOWED_WORDLISTS, key=int))}."), 400
    if not active_dns:
        active_wordlist = ''

    verbose_dns = bool(data.get('verbose_dns', True))
    dns_rate_limit, ok_rate = safe_int(data.get('dns_rate_limit'), 150, 10, 500)
    if not ok_rate:
        return jsonify(error='Invalid dns_rate_limit parameter.'), 400

    if not selected and not active_dns:
        return jsonify(error='Select at least one discovery source or enable active DNS brute-force.'), 400

    validate_dns = bool(data.get('validate_dns'))
    selected_resolver = str(data.get('dns_resolver') or data.get('selected_resolver') or 'all').strip().lower()
    cache_key = (domain, tuple(selected), validate_dns, active_dns, active_wordlist, selected_resolver)
    now = time.time()
    cancel_event = threading.Event()
    with JOBS_LOCK:
        job = {
            'id': uuid.uuid4().hex,
            'domain': domain,
            'status': 'queued',
            'progress': 'Queued',
            'sources': {},
            'errors': [],
            'results': [],
            'dns_validation': validate_dns,
            'active_dns': active_dns,
            'active_wordlist': active_wordlist or '5000',
            'verbose_dns': verbose_dns,
            'dns_rate_limit': dns_rate_limit,
            'selected_resolver': selected_resolver,
            'cancelled': False,
            'cancel_event': cancel_event,
            'cached': False,
            'cache_key': cache_key,
            'logs': [],
            'total_log_count': 0,
            'created_at': now,
            'main_domain': None,
        }
        cached = CACHE.get(cache_key)
        if cached and now - cached[0] < CACHE_TTL_SECONDS:
            cached_main = cached[4] if len(cached) > 4 else None
            cached_wc = cached[5] if len(cached) > 5 else None
            cached_axfr = cached[6] if len(cached) > 6 else None
            cached_apex = cached[7] if len(cached) > 7 else None
            cached_dns_waf = cached[8] if len(cached) > 8 else None
            job.update(
                status='completed',
                progress='Completed (cached)',
                results=copy.deepcopy(cached[1]),
                sources=cached[2].copy(),
                errors=cached[3].copy(),
                cached=True,
                main_domain=copy.deepcopy(cached_main),
                wildcard_dns=copy.deepcopy(cached_wc),
                axfr_audit=copy.deepcopy(cached_axfr),
                apex_records=copy.deepcopy(cached_apex),
                dns_waf_intel=copy.deepcopy(cached_dns_waf),
            )
        JOBS[job['id']] = job
        response_view = _job_view(job)
        should_submit = (job['status'] != 'completed')

    if should_submit:
        SCAN_EXECUTOR.submit(_run_scan, job['id'], selected)
    return jsonify(response_view), 202


@scan_bp.get('/api/scan/<job_id>')
@scan_bp.get('/api/status/<job_id>')
def scan_status(job_id):
    since = request.args.get('since', 0, type=int)
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        # Run SQLite fallback OUTSIDE JOBS_LOCK
        job, _ = _completed_job(job_id)
    if not job:
        return jsonify(error='Scan job not found.'), 404
    return jsonify(_job_view(job, since=since))


@scan_bp.post('/api/scan/<job_id>/cancel')
def cancel_scan(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify(error='Scan job not found.'), 404
        if job.get('status') not in ('completed', 'cancelled', 'failed'):
            job.update(cancelled=True, status='cancelled', progress='Cancellation requested.')
            ev = job.get('cancel_event')
            if isinstance(ev, threading.Event):
                ev.set()
        return jsonify(_job_view(job))
