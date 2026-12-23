"""
SubZero State & Job Management Service.
Centralized, thread-safe in-memory job store, bounded cache, and history restoration.
"""
__author__ = "SubZero Community"

import copy
import json
import logging
import threading
import time
from typing import Any, Dict, Optional, Tuple
from flask import jsonify

from enumerator.history_store import prune_old_history, get_conn

__version__ = "2.2.0"

logger = logging.getLogger('subzero.jobs')

PROJECT_META = {
    'developed_by': 'SubZero Community',
    'version': __version__,
}

JOBS: Dict[str, Dict[str, Any]] = {}
JOBS_LOCK = threading.RLock()
CACHE: Dict[Tuple, Tuple] = {}
CACHE_TTL_SECONDS = 600
MAX_CACHE_ENTRIES = 100
MAX_JOB_AGE_SECONDS = 1800  # 30 minutes
_stop_cleanup = threading.Event()
_cleanup_thread_started = False
_cleanup_start_lock = threading.Lock()


def _cleanup_old_jobs() -> None:
    """Periodically remove finished/failed/cancelled jobs, expired cache entries, and old batches."""
    while not _stop_cleanup.wait(300):
        now = time.time()
        with JOBS_LOCK:
            to_delete = [
                jid for jid, job in JOBS.items()
                if job.get('status') in ('completed', 'cancelled', 'failed')
                and now - job.get('created_at', now) > MAX_JOB_AGE_SECONDS
            ]
            for jid in to_delete:
                JOBS.pop(jid, None)
            expired_keys = [k for k, v in CACHE.items() if now - v[0] > CACHE_TTL_SECONDS]
            for k in expired_keys:
                CACHE.pop(k, None)
            if len(CACHE) > MAX_CACHE_ENTRIES:
                oldest = sorted(CACHE.items(), key=lambda kv: kv[1][0])[: len(CACHE) - MAX_CACHE_ENTRIES]
                for k, _ in oldest:
                    CACHE.pop(k, None)
        try:
            from services.batch_manager import cleanup_old_batches
            cleanup_old_batches(max_age_seconds=MAX_JOB_AGE_SECONDS)
        except Exception as exc:
            logger.debug("Batch cleanup skipped: %s", exc)
        try:
            prune_old_history(max_age_days=90, max_rows=500)
        except Exception as exc:
            logger.debug("History prune skipped: %s", exc)


def _ensure_cleanup_thread() -> None:
    """Ensures the background job cleanup daemon thread is started exactly once."""
    global _cleanup_thread_started
    if _cleanup_thread_started:
        return
    with _cleanup_start_lock:
        if not _cleanup_thread_started:
            _stop_cleanup.clear()
            _cleanup_thread_started = True
            threading.Thread(target=_cleanup_old_jobs, daemon=True, name='job-cleanup').start()


def _add_log(job: Dict[str, Any], msg: str) -> None:
    """Appends a timestamped log line to a job record and prints to stdout safely."""
    ts = time.strftime('%H:%M:%S')
    entry = f'[{ts}] {msg}'
    try:
        print(entry, flush=True)
    except UnicodeEncodeError:
        try:
            safe_entry = entry.encode('ascii', errors='backslashreplace').decode('ascii')
            print(safe_entry, flush=True)
        except Exception:
            pass
    except Exception:
        pass
    with JOBS_LOCK:
        if 'logs' not in job:
            job['logs'] = []
        job['logs'].append(entry)
        job['total_log_count'] = job.get('total_log_count', 0) + 1
        if len(job['logs']) > 10000:
            trimmed = len(job['logs']) - 5000
            job['logs'] = job['logs'][-5000:]
            job['log_base_offset'] = job.get('log_base_offset', 0) + trimmed


def _job_view(job: Dict[str, Any], include_results: bool = True, since: int = 0) -> Dict[str, Any]:
    """Generates a lock-safe serialized view of a job for JSON API status responses."""
    with JOBS_LOCK:
        all_logs = list(job.get('logs', []))
        base_offset = int(job.get('log_base_offset', 0) or 0)
        rel_since = max(0, int(since or 0) - base_offset)
        sliced_logs = all_logs[rel_since:] if rel_since < len(all_logs) else []
        next_since = base_offset + len(all_logs)
        data = {
            'id': job['id'],
            'domain': job['domain'],
            'status': job['status'],
            'developed_by': PROJECT_META['developed_by'],
            'progress': job['progress'],
            'sources': dict(job.get('sources') or {}),
            'errors': list(job.get('errors') or []),
            'dns_validation': job.get('dns_validation', False),
            'active_dns': job.get('active_dns', False),
            'selected_resolver': job.get('selected_resolver', 'all'),
            'cached': job.get('cached', False),
            'main_domain': copy.deepcopy(job.get('main_domain')) or {
                'domain': job['domain'],
                'subdomain': job['domain'],
                'dns': 'not-checked',
                'dns_ips': [],
                'waf_provider': 'Direct Server',
            },
            'logs': sliced_logs,
            'next_since': next_since,
            'total_logs': job.get('total_log_count', next_since),
            'wildcard_dns': copy.deepcopy(job.get('wildcard_dns')),
            'axfr_audit': copy.deepcopy(job.get('axfr_audit')),
            'dns_waf_intel': copy.deepcopy(job.get('dns_waf_intel')),
        }
        if include_results and job.get('status') == 'completed':
            data['results'] = copy.deepcopy(job.get('results', []))
        return data


def _completed_job(job_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[Any]]:
    """Retrieves a completed scan job by ID, with SQLite history fallback (no lock held during I/O)."""
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job:
            if job['status'] != 'completed':
                return None, (jsonify(error='Scan is not complete yet.'), 409)
            return job, None

    try:
        with get_conn() as conn:
            row = conn.execute(
                'SELECT id, domain, count, sources_json, subdomains_json, results_json, main_domain_json '
                'FROM scan_history WHERE id = ?',
                (job_id,),
            ).fetchone()

            if row:
                sources = json.loads(row['sources_json'] or '{}')
                src_list = list(sources.keys()) if sources else ['History']
                raw_results = None
                if row['results_json']:
                    try:
                        raw_results = json.loads(row['results_json'])
                    except json.JSONDecodeError:
                        raw_results = None

                main_dom = None
                if row['main_domain_json']:
                    try:
                        main_dom = json.loads(row['main_domain_json'])
                    except json.JSONDecodeError:
                        main_dom = None

                if raw_results and isinstance(raw_results, list) and isinstance(raw_results[0], dict) if raw_results else False:
                    results = raw_results
                else:
                    subs = json.loads(row['subdomains_json'] or '[]')
                    results = [
                        {
                            'subdomain': s,
                            'sources': src_list,
                            'confidence': 'high',
                            'dns': 'not-checked',
                            'dns_ips': [],
                            'cname': '',
                        }
                        for s in subs
                    ]
                restored = {
                    'id': row['id'],
                    'domain': row['domain'],
                    'status': 'completed',
                    'progress': 'Completed',
                    'results': results,
                    'sources': sources,
                    'errors': [],
                    'cached': True,
                    'cancelled': False,
                    'dns_validation': False,
                    'created_at': time.time(),
                    'logs': [],
                    'main_domain': main_dom,
                }
                with JOBS_LOCK:
                    JOBS[job_id] = restored
                return restored, None
    except Exception as exc:
        logger.warning("Failed to restore job %s from history DB: %s", job_id, exc)
        return None, (jsonify(error='Internal database error while retrieving scan job.'), 500)

    return None, (jsonify(error='Scan job not found.'), 404)
