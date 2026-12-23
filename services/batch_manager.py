"""
SubZero Batch Scan Queue & Restoration Service.
Coordinates multi-target automated sequential scanning, TTL cleanup, and safe history restoration.
"""
__author__ = "SubZero Community"

from concurrent.futures import ThreadPoolExecutor
import json
import logging
import sys
import threading
import time
from typing import Any, Dict, List, Optional
import uuid

from services.job_manager import JOBS, JOBS_LOCK, PROJECT_META
from services.scan_engine import _run_scan, _CPU_COUNT
from enumerator.net_safety import safe_int
from enumerator.providers import DEFAULT_PROVIDER_ORDER, DEFAULT_PASSIVE_PROVIDERS, EXTRA_PROVIDER_ORDER, TOOL_ALIASES
from enumerator.history_store import get_conn

logger = logging.getLogger('subzero.batch')

BATCH_JOBS: Dict[str, Dict[str, Any]] = {}
BATCH_LOCK = threading.RLock()
BATCH_EXECUTOR = ThreadPoolExecutor(max_workers=min(2, _CPU_COUNT))


def cleanup_old_batches(max_age_seconds: int = 1800) -> int:
    """Removes completed/cancelled/failed batch records older than max_age_seconds."""
    now = time.time()
    removed = 0
    with BATCH_LOCK:
        stale_ids = [
            bid for bid, b in BATCH_JOBS.items()
            if b.get('status') in ('completed', 'cancelled', 'failed')
            and now - b.get('created_at', now) > max_age_seconds
        ]
        for bid in stale_ids:
            BATCH_JOBS.pop(bid, None)
            removed += 1
    return removed


def resolve_selected_sources(config: Dict[str, Any]) -> List[str]:
    """Shared source-resolution helper: defaults to fast passive suite (Amass/subfinder_all opt-in) and honors exclude."""
    allowed_order = tuple(DEFAULT_PROVIDER_ORDER) + tuple(EXTRA_PROVIDER_ORDER)
    requested = config.get('sources')
    if requested is None:
        requested = list(DEFAULT_PASSIVE_PROVIDERS)
    elif isinstance(requested, str):
        requested = [requested]
    normalized = [TOOL_ALIASES.get(s.strip().lower(), s.strip().lower()) for s in requested if isinstance(s, str)]

    exclude_raw = config.get('exclude') or config.get('exclude_sources') or []
    if isinstance(exclude_raw, str):
        exclude_raw = [x.strip().lower() for x in exclude_raw.replace(' ', ',').split(',') if x.strip()]
    exclude_set = {TOOL_ALIASES.get(x.strip().lower(), x.strip().lower()) for x in exclude_raw if isinstance(x, str)}

    return [name for name in allowed_order if name in normalized and name not in exclude_set]


def _run_batch(batch_id: str, domains: List[str], config: Dict[str, Any]) -> None:
    """Executes a sequential batch reconnaissance job across multiple root domains."""
    any_failed = False
    cancelled = False

    try:
        selected = resolve_selected_sources(config)
        active_dns = bool(config.get('active_dns', False))
        active_wordlist = str(config.get('active_wordlist', '5000')).strip()
        if not selected and not active_dns:
            selected = list(DEFAULT_PASSIVE_PROVIDERS)
        validate_dns = bool(config.get('validate_dns', False))
        dns_rate_limit, _ = safe_int(config.get('dns_rate_limit'), 150, 10, 500)
        selected_resolver = str(config.get('dns_resolver') or config.get('selected_resolver') or 'all').strip().lower()
        cache_wl = active_wordlist if active_dns else ''

        for idx, domain in enumerate(domains):
            sub_job_id = uuid.uuid4().hex
            cancel_event = threading.Event()

            # Atomically re-check cancellation right before registering & starting each target job
            with BATCH_LOCK:
                batch = BATCH_JOBS.get(batch_id)
                if not batch or batch.get('cancelled'):
                    cancelled = True
                    break
                batch['status'] = 'running'
                batch['current_target'] = domain
                batch['current_index'] = idx + 1
                batch['current_job_id'] = sub_job_id
                batch['progress'] = f'Scanning {idx + 1}/{len(domains)}: {domain}'
                batch.setdefault('targets', {})[domain] = {
                    'job_id': sub_job_id,
                    'status': 'scanning',
                    'count': 0,
                }

            with JOBS_LOCK:
                job = {
                    'id': sub_job_id,
                    'domain': domain,
                    'status': 'running',
                    'progress': 'Batch scanning...',
                    'sources': {},
                    'errors': [],
                    'results': [],
                    'dns_validation': validate_dns,
                    'active_dns': active_dns,
                    'active_wordlist': active_wordlist,
                    'verbose_dns': False,
                    'dns_rate_limit': dns_rate_limit,
                    'selected_resolver': selected_resolver,
                    'cancelled': False,
                    'cancel_event': cancel_event,
                    'cached': False,
                    'cache_key': (domain, tuple(selected), validate_dns, active_dns, cache_wl, selected_resolver),
                    'logs': [],
                    'total_log_count': 0,
                    'created_at': time.time(),
                }
                JOBS[sub_job_id] = job

            target_status = 'completed'
            try:
                run_scan_fn = getattr(sys.modules.get('app'), '_run_scan', _run_scan)
                run_scan_fn(sub_job_id, selected)
            except Exception as exc:
                any_failed = True
                target_status = 'failed'
                logger.exception("[BATCH ERROR] Scan for %s crashed: %s", domain, exc)
                with JOBS_LOCK:
                    failed_job = JOBS.get(sub_job_id)
                    if failed_job and failed_job.get('status') not in ('completed', 'cancelled'):
                        failed_job.update(
                            status='failed',
                            progress=f'Failed: {type(exc).__name__}',
                            errors=list(failed_job.get('errors') or []) + [f'Engine error: {exc}'],
                        )

            with JOBS_LOCK:
                fin = JOBS.get(sub_job_id)
                cnt = len(fin.get('results', [])) if fin else 0
                if fin and fin.get('cancelled'):
                    target_status = 'cancelled'
                    cancelled = True
                elif fin and fin.get('status') == 'failed':
                    target_status = 'failed'
                    any_failed = True

            with BATCH_LOCK:
                batch = BATCH_JOBS.get(batch_id)
                if batch:
                    if batch.get('cancelled'):
                        cancelled = True
                        if target_status == 'completed':
                            target_status = 'cancelled'
                    batch.setdefault('targets', {})[domain] = {
                        'job_id': sub_job_id,
                        'status': target_status,
                        'count': cnt,
                    }
                    if cancelled:
                        break
    except Exception as exc:
        any_failed = True
        logger.exception("[BATCH ERROR] Fatal batch error for %s: %s", batch_id, exc)

    with BATCH_LOCK:
        batch = BATCH_JOBS.get(batch_id)
        if not batch:
            return
        if cancelled or batch.get('cancelled'):
            batch['status'] = 'cancelled'
            batch['progress'] = 'Batch cancelled.'
        elif any_failed:
            batch['status'] = 'failed'
            batch['progress'] = f'Batch finished with errors ({len(domains)} targets).'
        else:
            batch['status'] = 'completed'
            batch['progress'] = f'All {len(domains)} targets scanned successfully.'


def _get_or_restore_batch(batch_id: str) -> Optional[Dict[str, Any]]:
    """
    Retrieves an active batch from memory. Only synthesizes a 'latest' view from
    SQLite scan history when batch_id is explicitly 'latest' / 'latest_batch'
    (and never caches 'latest' under a fixed key that shadows newer batches).
    """
    if batch_id in ('latest', 'latest_batch'):
        with BATCH_LOCK:
            if BATCH_JOBS:
                return list(BATCH_JOBS.values())[-1]
        try:
            with get_conn() as conn:
                rows = conn.execute('''
                    SELECT domain, id, count, subdomains_json
                    FROM (
                        SELECT domain, id, count, subdomains_json, timestamp,
                               ROW_NUMBER() OVER (PARTITION BY domain ORDER BY timestamp DESC) AS rn
                        FROM scan_history
                        WHERE domain != 'example.com'
                    )
                    WHERE rn = 1
                    ORDER BY timestamp DESC
                    LIMIT 3
                ''').fetchall()
                if rows:
                    domains = [r['domain'] for r in rows]
                    targets = {}
                    total_cnt = 0
                    for r in rows:
                        d = r['domain']
                        jid = r['id']
                        cnt = r['count']
                        total_cnt += cnt
                        targets[d] = {'job_id': jid, 'status': 'completed', 'count': cnt}
                        with JOBS_LOCK:
                            if jid not in JOBS:
                                subs = json.loads(r['subdomains_json'] or '[]')
                                JOBS[jid] = {
                                    'id': jid,
                                    'domain': d,
                                    'status': 'completed',
                                    'progress': 'Completed',
                                    'cancelled': False,
                                    'created_at': time.time(),
                                    'results': [{'subdomain': s, 'dns': 'not-checked'} for s in subs],
                                    'main_domain': None,
                                }
                    return {
                        'id': 'latest_history',
                        'batch_id': 'latest_history',
                        'is_synthetic_history': True,
                        'domains': domains,
                        'status': 'completed',
                        'progress': f'Showing {len(domains)} most recent scanned domain(s) from history.',
                        'total_subdomains_found': total_cnt,
                        'completed_count': len(domains),
                        'total_domains': len(domains),
                        'targets': targets,
                        'cancelled': False,
                        'created_at': time.time(),
                        'developed_by': PROJECT_META['developed_by'],
                    }
        except Exception as exc:
            logger.debug("History restore for latest batch failed: %s", exc)
        return None

    with BATCH_LOCK:
        return BATCH_JOBS.get(batch_id)
