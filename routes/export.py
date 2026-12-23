"""
SubZero Results Export Blueprint.
Handles TXT, CSV, JSON, HTML report, and 1:1 Shodan schema exports.
"""
__author__ = "SubZero Community"

import copy
import csv
import io
import json
import logging
import time

from flask import Blueprint, jsonify, render_template, request, Response

from services.job_manager import JOBS, JOBS_LOCK, _completed_job, _job_view
from services.filter_service import _filter_results
from enumerator.net_safety import csv_safe_cell, safe_content_disposition
from enumerator.normalizer import valid_domain
from enumerator.shodan_exporter import export_shodan_format
from enumerator.ip_intel import classify_ips
from enumerator.history_store import get_conn

export_bp = Blueprint('export', __name__)
logger = logging.getLogger('subzero.export')


@export_bp.get('/api/results.txt')
def results_txt():
    job, error = _completed_job(request.args.get('job', ''))
    if error:
        return error
    status_filter = (request.args.get('status') or request.args.get('filter') or 'all').strip().lower()
    query = request.args.get('q', '').strip()
    results = _filter_results(job.get('results', []), status_filter, query)
    raw = request.args.get('raw', '').lower() in ('1', 'true', 'yes')
    filter_label = f" ({status_filter.upper()})" if status_filter in ('live', 'dead') else ""
    header = "" if raw else f"# SubZero • Target: {job['domain']} • Total Found{filter_label}: {len(results)}\n\n"
    body = header + '\n'.join(row.get('subdomain', '') for row in results if row.get('subdomain'))
    filename_suffix = f"_{status_filter}" if status_filter in ('live', 'dead') else ""
    return Response(
        body + ('\n' if body else ''),
        mimetype='text/plain',
        headers={'Content-Disposition': safe_content_disposition(f"{job['domain']}{filename_suffix}_subdomains.txt")},
    )


@export_bp.get('/api/results/ips.txt')
def results_ips_txt():
    job, error = _completed_job(request.args.get('job', ''))
    if error:
        return error
    status_filter = (request.args.get('status') or request.args.get('filter') or 'all').strip().lower()
    query = request.args.get('q', '').strip()
    results = _filter_results(job.get('results', []), status_filter, query)
    all_ips = set()
    for row in results:
        for ip in row.get('dns_ips', []):
            if ip and str(ip).strip():
                all_ips.add(str(ip).strip())
    sorted_ips = sorted(all_ips)
    raw = request.args.get('raw', '').lower() in ('1', 'true', 'yes')
    filter_label = f" ({status_filter.upper()})" if status_filter in ('live', 'dead') else ""
    header = "" if raw else f"# SubZero • Target: {job['domain']} • Unique Resolved IPs{filter_label}: {len(sorted_ips)}\n\n"
    body = header + '\n'.join(sorted_ips)
    filename_suffix = f"_{status_filter}" if status_filter in ('live', 'dead') else ""
    return Response(
        body + ('\n' if body else ''),
        mimetype='text/plain',
        headers={'Content-Disposition': safe_content_disposition(f"{job['domain']}{filename_suffix}_unique_ips.txt")},
    )


@export_bp.get('/api/results.csv')
def results_csv():
    job, error = _completed_job(request.args.get('job', ''))
    if error:
        return error
    status_filter = (request.args.get('status') or request.args.get('filter') or 'all').strip().lower()
    query = request.args.get('q', '').strip()
    results = _filter_results(job.get('results', []), status_filter, query)
    raw = request.args.get('raw', '').lower() in ('1', 'true', 'yes')
    out = io.StringIO()
    w = csv.writer(out)
    if not raw:
        filter_note = f' [Filter: {status_filter.upper()}]' if status_filter in ('live', 'dead') else ''
        w.writerow(['# SubZero', csv_safe_cell(f'Target: {job["domain"]}{filter_note}')])
    w.writerow([
        'subdomain', 'sources', 'confidence', 'dns', 'primary_ip',
        'waf_provider', 'is_origin', 'dns_resolver', 'dns_ips',
    ])
    w.writerows([[
        csv_safe_cell(row.get('subdomain', '')),
        csv_safe_cell(', '.join(row.get('sources') or [])),
        csv_safe_cell(row.get('confidence', '')),
        csv_safe_cell(row.get('dns', '')),
        csv_safe_cell(row.get('primary_ip', '')),
        csv_safe_cell(row.get('waf_provider', '')),
        'YES (Origin 🔥)' if row.get('is_origin') else ('NO (CDN/WAF)' if row.get('is_cdn') else 'Unknown'),
        csv_safe_cell(row.get('dns_resolver', '')),
        csv_safe_cell(', '.join(row.get('dns_ips') or [])),
    ] for row in results])
    filename_suffix = f"_{status_filter}" if status_filter in ('live', 'dead') else ""
    return Response(
        out.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': safe_content_disposition(f"{job['domain']}{filename_suffix}_subdomains.csv")},
    )


@export_bp.get('/api/results.json')
def results_json():
    job, error = _completed_job(request.args.get('job', ''))
    if error:
        return error
    status_filter = (request.args.get('status') or request.args.get('filter') or 'all').strip().lower()
    query = request.args.get('q', '').strip()
    results = _filter_results(job.get('results', []), status_filter, query)
    with JOBS_LOCK:
        job_view = _job_view(job)
    job_view['results'] = results
    job_view['total_subdomains'] = len(results)
    if status_filter in ('live', 'dead'):
        job_view['status_filter'] = status_filter
    filename_suffix = f"_{status_filter}" if status_filter in ('live', 'dead') else ""
    return Response(
        json.dumps(job_view, indent=2),
        mimetype='application/json',
        headers={'Content-Disposition': safe_content_disposition(f"{job['domain']}{filename_suffix}_subdomains.json")},
    )


@export_bp.get('/api/results/shodan.json')
def results_shodan_json():
    """Exports scan results formatted in exact 1:1 Shodan Domain API JSON schema."""
    job, error = _completed_job(request.args.get('job', ''))
    if error:
        return error
    status_filter = (request.args.get('status') or request.args.get('filter') or 'all').strip().lower()
    query = request.args.get('q', '').strip()
    results = _filter_results(job.get('results', []), status_filter, query)

    shodan_data = export_shodan_format(
        job['domain'],
        results,
        apex_records=job.get('apex_records'),
    )
    filename_suffix = f"_{status_filter}" if status_filter in ('live', 'dead') else ""
    return Response(
        json.dumps(shodan_data, indent=4),
        mimetype='application/json',
        headers={'Content-Disposition': safe_content_disposition(f"{job['domain']}{filename_suffix}_shodan.json")},
    )


@export_bp.get('/api/shodan/domain')
def api_shodan_domain():
    """
    Shodan-compatible domain reconnaissance endpoint.
    Accepts ?job=<job_id> or ?domain=<domain_name>.
    """
    job_id = request.args.get('job', '').strip()
    domain = request.args.get('domain', '').strip().lower().rstrip('.')

    if job_id:
        job, error = _completed_job(job_id)
        if error:
            return error
        shodan_data = export_shodan_format(
            job['domain'],
            job.get('results', []),
            apex_records=job.get('apex_records'),
        )
        return jsonify(shodan_data)

    if not domain or not valid_domain(domain):
        return jsonify(error="Provide a valid 'domain' (e.g. example.com) or 'job' query parameter."), 400

    with JOBS_LOCK:
        matched_job = None
        for j in reversed(list(JOBS.values())):
            if j.get('domain') == domain and j.get('status') == 'completed':
                matched_job = {
                    'domain': j['domain'],
                    'results': copy.deepcopy(j.get('results', [])),
                    'apex_records': copy.deepcopy(j.get('apex_records')),
                }
                break

    if matched_job:
        shodan_data = export_shodan_format(
            matched_job['domain'],
            matched_job['results'],
            apex_records=matched_job['apex_records'],
        )
        return jsonify(shodan_data)

    shodan_data = export_shodan_format(domain, results=[], include_live_apex=True)
    return jsonify(shodan_data)


@export_bp.get('/dns/domain/<domain>')
@export_bp.get('/api/dns/domain/<domain>')
def shodan_domain_direct(domain: str):
    """
    1:1 drop-in replacement endpoint for Shodan's Domain API:
    https://api.shodan.io/dns/domain/{domain}
    """
    clean_domain = (domain or '').strip().lower().rstrip('.')
    if not clean_domain or not valid_domain(clean_domain):
        return jsonify(error="Provide a valid root domain (e.g. example.com)."), 400

    # 1. Check in-memory completed jobs
    with JOBS_LOCK:
        matched_job = None
        for j in reversed(list(JOBS.values())):
            if j.get('domain') == clean_domain and j.get('status') == 'completed':
                matched_job = {
                    'domain': j['domain'],
                    'results': copy.deepcopy(j.get('results', [])),
                    'apex_records': copy.deepcopy(j.get('apex_records')),
                }
                break

    if matched_job:
        shodan_data = export_shodan_format(
            matched_job['domain'],
            matched_job['results'],
            apex_records=matched_job['apex_records'],
        )
        return jsonify(shodan_data)

    # 2. Check persistent scan history database
    try:
        with get_conn() as conn:
            row = conn.execute(
                'SELECT id, domain, subdomains_json FROM scan_history WHERE domain = ? ORDER BY timestamp DESC LIMIT 1',
                (clean_domain,),
            ).fetchone()
            if row:
                subs = json.loads(row['subdomains_json'] or '[]')
                results = [{'subdomain': s} for s in subs]
                shodan_data = export_shodan_format(clean_domain, results=results, include_live_apex=True)
                return jsonify(shodan_data)
    except Exception as exc:
        logger.debug("History lookup failed for %s: %s", clean_domain, exc)

    # 3. Live authoritative apex DNS fallback
    shodan_data = export_shodan_format(clean_domain, results=[], include_live_apex=True)
    return jsonify(shodan_data)


@export_bp.get('/api/results.html')
def results_html():
    job, error = _completed_job(request.args.get('job', ''))
    if error:
        return error
    status_filter = (request.args.get('status') or request.args.get('filter') or 'all').strip().lower()
    query = request.args.get('q', '').strip()
    # Copy before mutating so live job dicts stay thread-safe
    results = copy.deepcopy(_filter_results(job.get('results', []), status_filter, query))
    resolved_count = sum(1 for r in results if r.get('dns') == 'resolved')
    high_conf_count = sum(1 for r in results if r.get('confidence') == 'high')

    for r in results:
        ips = r.get('dns_ips') or ([r['primary_ip']] if r.get('primary_ip') else [])
        if ips and not r.get('waf_provider'):
            intel = classify_ips(ips, cname=r.get('cname', ''))
            r['waf_provider'] = intel.get('waf_provider', '')
            r['is_cdn'] = intel.get('is_cdn', False)
            r['is_origin'] = intel.get('is_origin', False)
            r['badge_type'] = intel.get('badge_type', '')

    main_domain = copy.deepcopy(job.get('main_domain'))
    if main_domain and (main_domain.get('primary_ip') or main_domain.get('dns_ips')) and not main_domain.get('waf_provider'):
        m_ips = [main_domain['primary_ip']] if main_domain.get('primary_ip') else main_domain.get('dns_ips', [])
        m_intel = classify_ips(m_ips, cname=main_domain.get('cname', ''))
        main_domain['waf_provider'] = m_intel.get('waf_provider', '')
        main_domain['is_cdn'] = m_intel.get('is_cdn', False)
        main_domain['is_origin'] = m_intel.get('is_origin', False)

    try:
        rendered = render_template(
            'report_template.html',
            domain=job['domain'],
            main_domain=main_domain,
            results=results,
            total_count=len(results),
            resolved_count=resolved_count,
            high_conf_count=high_conf_count,
            sources_count=len(job.get('sources') or {}),
            active_dns=job.get('active_dns', False),
            scan_date=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime()),
        )
    except Exception as exc:
        logger.exception("HTML report rendering failed for job %s: %s", job.get('id'), exc)
        return jsonify(error='Failed to render HTML report. Use JSON or CSV export instead.'), 500
    filename_suffix = f"_{status_filter}" if status_filter in ('live', 'dead') else ""
    return Response(
        rendered,
        mimetype='text/html',
        headers={'Content-Disposition': safe_content_disposition(f"{job['domain']}{filename_suffix}_recon_report.html")},
    )
