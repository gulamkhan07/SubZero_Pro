"""
Scan History & Diff Change Tracking Store.
Maintains persistent timeline of subdomain scans and calculates delta additions/removals.
"""
__author__ = "SubZero Community"

from contextlib import contextmanager
import json
import logging
from pathlib import Path
import sqlite3
import threading
import time

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIR = PROJECT_ROOT / '.runtime'
DB_PATH = RUNTIME_DIR / 'history.db'

logger = logging.getLogger('subzero.history')
_init_lock = threading.Lock()
_initialized_db_path = None


@contextmanager
def _get_conn():
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute('PRAGMA busy_timeout=5000;')
        yield conn
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


# Public alias so external modules don't import the private name.
get_conn = _get_conn


def init_db(force: bool = False):
    global _initialized_db_path
    target = str(DB_PATH)
    if not force and _initialized_db_path == target and DB_PATH.exists():
        return
    with _init_lock:
        if not force and _initialized_db_path == target and DB_PATH.exists():
            return
        with _get_conn() as conn:
            conn.execute('PRAGMA journal_mode=WAL;')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS scan_history (
                    id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    formatted_date TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    sources_json TEXT NOT NULL,
                    subdomains_json TEXT NOT NULL
                )
            ''')
            existing_cols = {
                row['name']
                for row in conn.execute('PRAGMA table_info(scan_history)').fetchall()
            }
            if 'results_json' not in existing_cols:
                try:
                    conn.execute('ALTER TABLE scan_history ADD COLUMN results_json TEXT;')
                except sqlite3.OperationalError as exc:
                    if 'duplicate column' not in str(exc).lower():
                        raise
            if 'main_domain_json' not in existing_cols:
                try:
                    conn.execute('ALTER TABLE scan_history ADD COLUMN main_domain_json TEXT;')
                except sqlite3.OperationalError as exc:
                    if 'duplicate column' not in str(exc).lower():
                        raise
            conn.execute('CREATE INDEX IF NOT EXISTS idx_domain ON scan_history(domain)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON scan_history(timestamp DESC)')
        _initialized_db_path = target


def save_scan_history(job_id: str, domain: str, results: list, sources: dict, main_domain: dict = None):
    init_db()
    ts = time.time()
    formatted = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))
    subdomains = [r.get('subdomain', '') if isinstance(r, dict) else str(r) for r in (results or [])]
    subdomains = sorted(set(s for s in subdomains if s))
    results_json = json.dumps(results if isinstance(results, list) else [])
    main_domain_json = json.dumps(main_domain if isinstance(main_domain, dict) else {})

    try:
        with _get_conn() as conn:
            conn.execute('''
                INSERT OR REPLACE INTO scan_history
                (id, domain, timestamp, formatted_date, count, sources_json, subdomains_json, results_json, main_domain_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                job_id,
                domain.strip().lower().rstrip('.'),
                ts,
                formatted,
                len(subdomains),
                json.dumps(sources or {}),
                json.dumps(subdomains),
                results_json,
                main_domain_json,
            ))
    except Exception as exc:
        logger.warning("Failed to save scan history: %s", exc)


def get_recent_scans(limit=50, domain: str = None) -> list:
    init_db()
    if not isinstance(limit, int):
        try:
            limit = int(limit)
        except (ValueError, TypeError):
            limit = 50
    limit = max(1, min(limit, 500))
    try:
        with _get_conn() as conn:
            if domain:
                d = domain.strip().lower().rstrip('.')
                rows = conn.execute('''
                    SELECT id, domain, timestamp, formatted_date, count, sources_json
                    FROM scan_history
                    WHERE domain = ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                ''', (d, limit)).fetchall()
            else:
                rows = conn.execute('''
                    SELECT id, domain, timestamp, formatted_date, count, sources_json
                    FROM scan_history
                    ORDER BY timestamp DESC
                    LIMIT ?
                ''', (limit,)).fetchall()

            out = []
            for r in rows:
                parsed_sources = json.loads(r['sources_json'] or '{}')
                out.append({
                    'id': r['id'],
                    'domain': r['domain'],
                    'timestamp': r['timestamp'],
                    'formatted_date': r['formatted_date'],
                    'count': r['count'],
                    'sources': parsed_sources,
                    'sources_used': list(parsed_sources.keys()),
                    'result_count': r['count'],
                })
            return out
    except Exception as exc:
        logger.warning("Error fetching recent scans: %s", exc)
        return []


def get_domain_scans(domain: str) -> list:
    return get_recent_scans(limit=100, domain=domain)


def compute_diff(old_scan_id: str, new_scan_id: str) -> dict:
    init_db()
    try:
        with _get_conn() as conn:
            old_row = conn.execute('SELECT * FROM scan_history WHERE id = ?', (old_scan_id,)).fetchone()
            new_row = conn.execute('SELECT * FROM scan_history WHERE id = ?', (new_scan_id,)).fetchone()

            if not old_row or not new_row:
                return {'error': 'One or both scan snapshots not found.'}

            if str(old_row['domain']).lower() != str(new_row['domain']).lower():
                return {'error': f"Cannot diff scans from different domains ({old_row['domain']} vs {new_row['domain']})."}

            old_subs = set(json.loads(old_row['subdomains_json'] or '[]'))
            new_subs = set(json.loads(new_row['subdomains_json'] or '[]'))

            added = sorted(new_subs - old_subs)
            removed = sorted(old_subs - new_subs)
            persisted = sorted(old_subs & new_subs)

            return {
                'domain': new_row['domain'],
                'old_scan': {
                    'id': old_row['id'],
                    'date': old_row['formatted_date'],
                    'count': old_row['count'],
                },
                'new_scan': {
                    'id': new_row['id'],
                    'date': new_row['formatted_date'],
                    'count': new_row['count'],
                },
                'added_count': len(added),
                'removed_count': len(removed),
                'persisted_count': len(persisted),
                'counts': {
                    'added': len(added),
                    'removed': len(removed),
                    'unchanged': len(persisted),
                },
                'added': added,
                'removed': removed,
                'persisted': persisted,
                'unchanged': persisted,
            }
    except Exception as exc:
        logger.exception("Diff computation failed: %s", exc)
        return {'error': f'Diff computation failed: {exc}'}


def prune_old_history(max_age_days: int = 90, max_rows: int = 500) -> int:
    """Prune scan history older than max_age_days, keeping at most max_rows (>= 1)."""
    init_db()
    safe_days = max(1, int(max_age_days))
    safe_max_rows = max(1, int(max_rows))
    cutoff = time.time() - (safe_days * 86400)
    try:
        with _get_conn() as conn:
            cur1 = conn.execute('DELETE FROM scan_history WHERE timestamp < ?', (cutoff,))
            deleted = cur1.rowcount if cur1.rowcount > 0 else 0
            cur2 = conn.execute('''
                DELETE FROM scan_history WHERE id NOT IN (
                    SELECT id FROM scan_history ORDER BY timestamp DESC LIMIT ?
                )
            ''', (safe_max_rows,))
            if cur2.rowcount > 0:
                deleted += cur2.rowcount
            return deleted
    except Exception as exc:
        logger.warning("Failed to prune scan history: %s", exc)
        return 0
