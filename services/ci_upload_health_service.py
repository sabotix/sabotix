"""CIH-01 part 1: CI upload health, one row per Project x scanner (internal plan CIH-01).

A CI template that breaks quietly (a wrong `scan_type`, a project outside the token's scope, an old Trivy flag) shows
today in three places piece by piece, and none of them answers "when did this project's Gitleaks upload last
succeed?". This module reads three existing sources and joins them; it writes nothing and has no migration:

1. `n_test_import` through `n_test` and `n_environment`: per project (`NativeEnvironment.product_id`) and scanner
   (`n_scan_tool`, K5 a) the newest accepted import (`status` `ok` or `unknown`), the newest attempt and its status, and the imports of the
   last `IMPORT_WINDOW_DAYS` days.
2. `n_upload_rejection` (SCANS-10): the refusals of the last 30 days, grouped by the resolved project and sent
   `scan_type`; the `scan_type` is tied to a scanner with `scanner_catalog_service.name_keys` and one that matches no
   scanner is its own "unknown scanner" row, never dropped. Only the fields the table already holds are read: the
   status, the error code, the cleaned `detail` and the environment; no report body, no token.
3. `stream_cadence_service.late_streams`: how many of the pair's streams are late (SCANS-10's signal).
4. Part 2, K2 b: the warnings of accepted uploads, the same table's `http_status=200`, `error_code='warning:<kind>'`
   rows (`upload_rejection_service.mark_warning`), counted over `WARNING_WINDOW_DAYS` and tied to a scanner like a
   refusal. They never count as refusals and never change a row's status; a warning-only pair of a project that is
   resolved gets a row, one whose project is not resolved (a preflight for a project not created yet) only counts on a
   row that exists.

A row is `failed` (the last attempt was refused or not ok, or a refusal in the last 7 days came after the last ok
import), `stale` (the last accepted import is older than the scanner's threshold), `none` (no accepted import at all) or `current`.
The thresholds are constants per scanner (K3 a); a scanner not listed falls back to `COVERAGE_FRESHNESS_DAYS`, so
`/config/scan-coverage` and this page never disagree about the same scanner.

Statements: each is one grouped query; none runs per row (`tests/test_cih_01_budget.py`).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import case, func
from sqlalchemy.dialects.postgresql import aggregate_order_by, array_agg

from services.parsers.scan_meta import INVENTORY_ONLY

#: Days after which the last ok import of a scanner is stale. Constants, not settings: an untuned limit is a
#: constant, and the owner changes it here. Keyed by the scanner's name (case, spaces, hyphens and underscores are
#: ignored); a scanner not listed uses `coverage_service.get_freshness_threshold_days()`.
STALE_DAYS = {
    'Gitleaks Scan': 7,
    'Trivy Scan': 7,
    'Dependency Check Scan': 7,
    'CycloneDX SBOM': 7,
    'Semgrep': 7,
    'Semgrep JSON Report': 7,
    'ZAP Scan': 30,
    'Fortify Scan': 30,
    'Fortify (FPR)': 30,
}
REJECTION_WINDOW_DAYS = (7, 30)
WARNING_WINDOW_DAYS = 7
#: The CSV refuses beyond this many rows (413), like the audit export's bound: a cut-off file must not pass for whole.
CSV_MAX_ROWS = 20000
#: Hours the Job Health card counts refusals over.
CARD_WINDOW_HOURS = 24
IMPORT_WINDOW_DAYS = 30
#: A refusal this recent, with no ok import after it, makes the pair `failed`.
FAILED_WINDOW_DAYS = 7
PAGE_SIZE = 100

CURRENT, STALE, FAILED, NONE = 'current', 'stale', 'failed', 'none'
#: Worst first: the order the page lists the rows in.
STATUS_ORDER = {FAILED: 0, STALE: 1, NONE: 2, CURRENT: 3}
#: An accepted upload: `ok`, or `unknown` (the parser cannot tell whether the scan was complete, for example a CycloneDX
#: SBOM that has no `vulnerabilities` array: it was taken and stored, and `scan_stream_service` counts it as a round).
#: Only these make a last success.
_ACCEPTED_STATUSES = ('ok', 'unknown')
#: Import statuses that are not a failure of the scan: the accepted ones, and `legacy`, which predates the completeness
#: contract and succeeded (it is not an accepted status, so it is not a last success). `format_invalid`, `incomplete`
#: and any other value is a failed attempt.
_NOT_FAILED_STATUSES = _ACCEPTED_STATUSES + ('legacy',)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _latest(col, *order):
    """The first element of an array ordered newest first: a group's latest value, in the same statement."""
    return array_agg(aggregate_order_by(col, *order))[1]


def stale_days_for(tool_name, fallback):
    """The scanner's stale threshold in days: its `STALE_DAYS` entry, else `fallback`."""
    from services.scanner_catalog_service import normalize_scanner_name
    wanted = normalize_scanner_name(tool_name)
    for name, days in STALE_DAYS.items():
        if normalize_scanner_name(name) == wanted:
            return days
    return fallback


def status_of(row, now) -> str:
    """`failed` > `stale` > `none` > `current` for a row built by `rows()`."""
    last_ok = row['last_ok_at']
    attempt_failed = row['last_attempt_status'] is not None and row['last_attempt_status'] not in _NOT_FAILED_STATUSES
    last_rejection = row['last_rejection_at']
    rejected_since = (row['rejections_7d'] > 0 and last_rejection is not None
                      and (last_ok is None or last_rejection > last_ok))
    if attempt_failed or rejected_since:
        return FAILED
    if last_ok is None:
        return NONE
    if last_ok < now - timedelta(days=row['stale_days']):
        return STALE
    return CURRENT


def rows(session, *, project_ids=None, environment_id=None, now=None) -> list:
    """The Project x scanner rows, worst first.

    `project_ids` is the caller's authorized scope, as `access_service.granted_project_scope` returns it: `None` is
    every project (and the only scope that also sees refusals whose project could not be resolved), `[]` is nothing
    (no statement is issued), a list is those projects. `environment_id` narrows both sources to one environment.
    """
    from models.dashboard import UploadRejection as R
    from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest, NativeTestImport
    from services.coverage_service import get_freshness_threshold_days
    from services.scanner_catalog_service import name_keys, normalize_scanner_name
    from services.stream_cadence_service import late_streams

    from services.upload_rejection_service import WARNING_CODE_PREFIX, WARNING_KINDS

    if project_ids is not None and not project_ids:
        return []
    ids = None if project_ids is None else sorted({int(p) for p in project_ids})
    now = now or _now()

    # 1. Imports: one grouped statement; the project name rides along.
    imported = NativeTestImport.created
    query = (session.query(
                NativeEnvironment.product_id.label('project_id'), NativeProject.name.label('project_name'),
                NativeTest.scan_tool_id.label('tool_id'),
                func.max(imported).filter(NativeTestImport.status.in_(_ACCEPTED_STATUSES)).label('last_ok_at'),
                func.max(imported).label('last_attempt_at'),
                _latest(NativeTestImport.status, imported.desc(), NativeTestImport.id.desc()).label('attempt_status'),
                # Display only: the newest attempt's BOM-without-vulnerabilities marker (NULL for every other import).
                _latest(NativeTestImport.scan_metadata[INVENTORY_ONLY].as_boolean(), imported.desc(),
                        NativeTestImport.id.desc()).label('attempt_inventory_only'),
                func.count(NativeTestImport.id).filter(
                    imported >= now - timedelta(days=IMPORT_WINDOW_DAYS)).label('imports_30d'))
             .select_from(NativeTestImport)
             .join(NativeTest, NativeTest.id == NativeTestImport.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
             .filter(NativeTest.scan_tool_id.isnot(None), NativeTestImport.is_scan())
             .group_by(NativeEnvironment.product_id, NativeProject.name, NativeTest.scan_tool_id))
    if ids is not None:
        query = query.filter(NativeEnvironment.product_id.in_(ids))
    if environment_id:
        query = query.filter(NativeTest.environment_id == environment_id)
    imports = query.all()

    # 2. Refusals: one grouped statement over the pair's sent scan_type. A refusal whose project was not resolved
    #    belongs to no project; only the unrestricted scope reads those.
    since_30 = now - timedelta(days=max(REJECTION_WINDOW_DAYS))
    since_7 = now - timedelta(days=min(REJECTION_WINDOW_DAYS))
    scope = [R.project_id.in_(ids)] if ids is not None else []
    sent_product = case((R.project_id.is_(None), R.product_name))
    sent_project = case((R.project_id.is_(None), R.project_name))
    environment_name = func.coalesce(NativeEnvironment.name, R.environment)
    rejection_query = (session.query(
                           R.project_id, NativeProject.name.label('project_name'),
                           sent_product.label('sent_product'), sent_project.label('sent_project'), R.scan_type,
                           func.coalesce(func.sum(R.occurrences).filter(R.last_at >= since_7), 0).label('n_7'),
                           func.sum(R.occurrences).label('n_30'), func.max(R.last_at).label('last_at'),
                           _latest(R.http_status, R.last_at.desc(), R.id.desc()).label('status'),
                           _latest(R.error_code, R.last_at.desc(), R.id.desc()).label('code'),
                           _latest(R.detail, R.last_at.desc(), R.id.desc()).label('detail'),
                           _latest(environment_name, R.last_at.desc(), R.id.desc()).label('environment'))
                       .select_from(R)
                       .outerjoin(NativeProject, NativeProject.id == R.project_id)
                       .outerjoin(NativeEnvironment, NativeEnvironment.id == R.environment_id)
                       .filter(R.last_at >= since_30, R.http_status >= 400, *scope)
                       .group_by(R.project_id, NativeProject.name, sent_product, sent_project, R.scan_type))
    if environment_id:
        rejection_query = rejection_query.filter(R.environment_id == environment_id)
    refusals = rejection_query.all()

    # 3. The scanner catalogue: names, aliases and the stale fallback (one statement each, never per row).
    tools = session.query(NativeScanTool).order_by(NativeScanTool.id).all()
    tool_by_id = {t.id: t for t in tools}
    tool_by_key = {}
    for tool in tools:
        for key in name_keys(tool):
            tool_by_key.setdefault(key, tool.id)
    fallback = get_freshness_threshold_days()

    table = {}

    def entry(project_id, project_name, tool_id, sent=None, unknown_name=None, create=True):
        key = (project_id, tool_id, sent, unknown_name)
        if key not in table:
            if not create:
                return None
            tool = tool_by_id.get(tool_id)
            name = tool.name if tool is not None else unknown_name
            table[key] = {
                'project_id': project_id, 'project_name': project_name, 'scan_tool_id': tool_id,
                'scanner': name, 'unknown_scanner': tool is None, 'sent': sent,
                'stale_days': stale_days_for(name, fallback) if tool is not None else fallback,
                'last_ok_at': None, 'last_attempt_at': None, 'last_attempt_status': None,
                'last_attempt_inventory_only': False, 'imports_30d': 0,
                'rejections_7d': 0, 'rejections_30d': 0, 'last_rejection_at': None, 'last_rejection': None,
                'warnings_7d': 0, 'warning_kinds': {}, 'last_warning_at': None, 'late_streams': 0}
        return table[key]

    for r in imports:
        row = entry(r.project_id, r.project_name, r.tool_id)
        row.update(last_ok_at=r.last_ok_at, last_attempt_at=r.last_attempt_at, last_attempt_status=r.attempt_status,
                   last_attempt_inventory_only=bool(r.attempt_inventory_only), imports_30d=int(r.imports_30d or 0))

    for r in refusals:
        tool_id = tool_by_key.get(normalize_scanner_name(r.scan_type)) if r.scan_type else None
        sent = None
        if r.project_id is None:
            sent = ' / '.join(part for part in (r.sent_product, r.sent_project) if part) or None
        unknown = None if tool_id is not None else (r.scan_type or None)
        row = entry(r.project_id, r.project_name, tool_id, sent=sent if r.project_id is None else None,
                    unknown_name=unknown)
        row['rejections_7d'] += int(r.n_7 or 0)
        row['rejections_30d'] += int(r.n_30 or 0)
        if row['last_rejection_at'] is None or r.last_at > row['last_rejection_at']:
            row['last_rejection_at'] = r.last_at
            row['last_rejection'] = {'status': int(r.status), 'code': r.code, 'detail': r.detail,
                                     'environment': r.environment, 'scan_type': r.scan_type, 'at': r.last_at}

    # 4. Warnings of accepted uploads (one grouped statement), tied to a scanner like a refusal. They are not refusals:
    #    `status_of` does not read them.
    since_w = now - timedelta(days=WARNING_WINDOW_DAYS)
    warning_query = (session.query(
                         R.project_id, NativeProject.name.label('project_name'),
                         sent_product.label('sent_product'), sent_project.label('sent_project'), R.scan_type,
                         R.error_code, func.sum(R.occurrences).label('n'), func.max(R.last_at).label('last_at'))
                     .select_from(R)
                     .outerjoin(NativeProject, NativeProject.id == R.project_id)
                     .filter(R.last_at >= since_w, R.http_status < 400, R.error_code.startswith(WARNING_CODE_PREFIX),
                             *scope)
                     .group_by(R.project_id, NativeProject.name, sent_product, sent_project, R.scan_type,
                               R.error_code))
    if environment_id:
        warning_query = warning_query.filter(R.environment_id == environment_id)
    for r in warning_query.all():
        tool_id = tool_by_key.get(normalize_scanner_name(r.scan_type)) if r.scan_type else None
        sent = None
        if r.project_id is None:
            sent = ' / '.join(part for part in (r.sent_product, r.sent_project) if part) or None
        unknown = None if tool_id is not None else (r.scan_type or None)
        row = entry(r.project_id, r.project_name, tool_id, sent=sent, unknown_name=unknown,
                    create=r.project_id is not None)
        if row is None:
            continue
        kind = r.error_code[len(WARNING_CODE_PREFIX):]
        row['warnings_7d'] += int(r.n or 0)
        row['warning_kinds'][kind] = row['warning_kinds'].get(kind, 0) + int(r.n or 0)
        if row['last_warning_at'] is None or r.last_at > row['last_warning_at']:
            row['last_warning_at'] = r.last_at

    # 5. Late streams, for the projects that have imports (a stream needs one). Skipped when none.
    late_project_ids = sorted({r.project_id for r in imports})
    if late_project_ids:
        by_pair = {}
        for late in late_streams(session, project_ids=late_project_ids, environment_id=environment_id, now=now):
            pair = (late.get('project_id'), late.get('scan_tool_id'))
            by_pair[pair] = by_pair.get(pair, 0) + 1
        for row in table.values():
            row['late_streams'] = by_pair.get((row['project_id'], row['scan_tool_id']), 0)

    order = list(WARNING_KINDS)
    result = list(table.values())
    for row in result:
        row['status'] = status_of(row, now)
        # The kinds in the order `WARNING_KINDS` lists them; one this build does not know stays, last.
        row['warning_kinds'] = sorted(row['warning_kinds'].items(),
                                      key=lambda kv: (order.index(kv[0]) if kv[0] in order else len(order), kv[0]))
    result.sort(key=lambda r: (STATUS_ORDER[r['status']], -r['late_streams'], (r['project_name'] or '~').lower(),
                               r['project_id'] or 0, (r['scanner'] or '').lower()))
    return result


def refusals_last_day(session, *, now=None) -> int:
    """Refused calls of the last `CARD_WINDOW_HOURS` hours, every project and the unresolved ones: the Job Health card
    (staff only). One statement; a warning row is not a refusal (`http_status >= 400`). Raises when the query fails."""
    from models.dashboard import UploadRejection as R
    now = now or _now()
    total = (session.query(func.coalesce(func.sum(R.occurrences), 0))
             .filter(R.last_at >= now - timedelta(hours=CARD_WINDOW_HOURS), R.http_status >= 400).scalar())
    return int(total or 0)


# -- CIH-01 F1: the digest's "CI uploads" lines -----------------------------------------------------------------------

#: A pair whose last accepted upload is older than this is abandoned, not newly stale: it is not alerted, so the first
#: run does not list every scanner a project dropped long ago.
ALERT_ABANDONED_DAYS = 90
#: Refusals on two adjacent UTC days within the last this many days (today included) are "consecutive days".
REFUSAL_STREAK_WINDOW_DAYS = 3
ALERT_STALE, ALERT_REFUSED = 'stale', 'refused'


def alerts(session, *, project_ids, now=None) -> list:
    """The pairs the daily digest has a "CI uploads" line for, for the projects in `project_ids` (the caller's scope).

    - `stale`: a scanner of the project with an accepted (`ok`) upload, none newer than its `STALE_DAYS` threshold,
      and the last one not older than `ALERT_ABANDONED_DAYS`. `days` is the whole days since it.
    - `refused`: uploads refused (`http_status >= 400`, `n_upload_rejection`) on two adjacent UTC days of the last
      `REFUSAL_STREAK_WINDOW_DAYS` (today included); the scanner is the sent `scan_type` tied to a scanner like
      `rows()` does, or that text itself, or none.

    Each item: `key` (stable per project and scanner, what the digest remembers), `kind`, `project_id`,
    `project_name`, `scanner`, `days` (stale only). The state of the pair, not an event: it is in the list for as long
    as it holds, and the digest decides what is new. `rows()`'s statements plus three; none per item.
    """
    from models.dashboard import UploadRejection as R
    from models.native import NativeProject, NativeScanTool
    from services.scanner_catalog_service import name_keys, normalize_scanner_name

    ids = sorted({int(p) for p in project_ids or ()})
    if not ids:
        return []
    now = now or _now()
    out = []

    for row in rows(session, project_ids=ids, now=now):
        last_ok = row['last_ok_at']
        if (row['project_id'] is None or row['unknown_scanner'] or last_ok is None
                or last_ok >= now - timedelta(days=row['stale_days'])
                or last_ok < now - timedelta(days=ALERT_ABANDONED_DAYS)):
            continue
        out.append({'key': f"{ALERT_STALE}:{row['project_id']}:{row['scan_tool_id']}", 'kind': ALERT_STALE,
                    'project_id': row['project_id'], 'project_name': row['project_name'],
                    'scanner': row['scanner'], 'days': (now - last_ok).days})

    start = datetime.combine((now - timedelta(days=REFUSAL_STREAK_WINDOW_DAYS - 1)).date(), datetime.min.time())
    day = func.date(R.bucket_start)
    found = (session.query(R.project_id, R.scan_type, day.label('day'))
             .filter(R.http_status >= 400, R.project_id.in_(ids), R.bucket_start >= start)
             .group_by(R.project_id, R.scan_type, day).all())
    if found:
        tools = session.query(NativeScanTool).order_by(NativeScanTool.id).all()
        tool_by_key = {}
        for tool in tools:
            for key in name_keys(tool):
                tool_by_key.setdefault(key, tool)
        names = dict(session.query(NativeProject.id, NativeProject.name)
                     .filter(NativeProject.id.in_({f.project_id for f in found})).all())
        pairs = {}
        for project_id, scan_type, d in found:
            tool = tool_by_key.get(normalize_scanner_name(scan_type)) if scan_type else None
            if tool is not None:
                ident, label = f'{tool.id}', tool.name
            elif scan_type:
                ident, label = f'x-{normalize_scanner_name(scan_type)}', scan_type
            else:
                ident, label = 'none', None
            pair = pairs.setdefault((project_id, ident), {'label': label, 'days': set()})
            pair['days'].add(d)
        for (project_id, ident), pair in pairs.items():
            if any(d + timedelta(days=1) in pair['days'] for d in pair['days']):
                out.append({'key': f'{ALERT_REFUSED}:{project_id}:{ident}', 'kind': ALERT_REFUSED,
                            'project_id': project_id, 'project_name': names.get(project_id),
                            'scanner': pair['label'], 'days': None})

    out.sort(key=lambda a: ((a['project_name'] or '').lower(), a['project_id'], a['kind'], a['scanner'] or ''))
    return out


#: The CSV's columns: English names, like every file format (not translated).
CSV_COLUMNS = ('project', 'scanner', 'status', 'last_accepted_upload', 'last_attempt', 'last_attempt_status',
               'uploads_30d', 'refused_7d', 'refused_30d', 'last_refusal_status', 'last_refusal_code',
               'last_refusal_at', 'last_refusal_detail', 'warnings_7d', 'warning_kinds', 'late_streams',
               'stale_after_days')


def csv_records(filtered) -> list:
    """One list per row, in `CSV_COLUMNS` order: the page's rows, same values (dates as ISO text, UTC)."""
    def iso(value):
        return value.isoformat(timespec='seconds') if value else ''

    out = []
    for row in filtered:
        last = row['last_rejection'] or {}
        out.append([
            row['project_name'] or row['sent'] or '', row['scanner'] or '', row['status'],
            iso(row['last_ok_at']), iso(row['last_attempt_at']), row['last_attempt_status'] or '',
            row['imports_30d'], row['rejections_7d'], row['rejections_30d'],
            last.get('status') or '', last.get('code') or '', iso(last.get('at')), last.get('detail') or '',
            row['warnings_7d'], ' '.join(f'{kind}={n}' for kind, n in row['warning_kinds']), row['late_streams'],
            row['stale_days'] if not row['unknown_scanner'] else ''])
    return out


def is_problem(row) -> bool:
    """A row the "only problems" view keeps: anything but `current`, or a late stream."""
    return row['status'] != CURRENT or row['late_streams'] > 0


def options(all_rows):
    """The filter choices of a result: ([(project_id, name)], [(scan_tool_id, name)]), each sorted by name."""
    projects = {r['project_id']: r['project_name'] for r in all_rows if r['project_id'] is not None}
    scanners = {r['scan_tool_id']: r['scanner'] for r in all_rows if r['scan_tool_id'] is not None}
    return (sorted(projects.items(), key=lambda kv: (kv[1] or '').lower()),
            sorted(scanners.items(), key=lambda kv: (kv[1] or '').lower()))


def filter_rows(all_rows, *, project_id=None, scan_tool_id=None, only_problems=False) -> list:
    """`all_rows` narrowed by project, scanner and "only problems"; the order is kept."""
    out = []
    for row in all_rows:
        if project_id and row['project_id'] != project_id:
            continue
        if scan_tool_id and row['scan_tool_id'] != scan_tool_id:
            continue
        if only_problems and not is_problem(row):
            continue
        out.append(row)
    return out


def paginate(filtered, page, page_size=PAGE_SIZE) -> dict:
    """One page of `filtered`: {'rows', 'page', 'pages', 'total', 'first'}; `page` is clamped to what exists."""
    total = len(filtered)
    pages = max(1, -(-total // page_size))
    page = min(max(int(page or 1), 1), pages)
    start = (page - 1) * page_size
    return {'rows': filtered[start:start + page_size], 'page': page, 'pages': pages, 'total': total,
            'first': start + 1 if total else 0}
