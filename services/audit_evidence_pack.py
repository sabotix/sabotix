"""AUD-01 part 4: the audit evidence pack's collector and its CSV / manifest / zip builder (internal plan
aud-01-audit-evidence.md section 4.1). Pure service functions: no route, no template. Part 5 (the last section of this
module) puts them behind the scan report queue: `kind='evidence_pack'`, `format='zip'`, the same `n_scan_report` row,
number series, claim, lease, three attempts, retention and verification as every report; part 6 adds the form.

What the zip holds (fixed names; the two PDFs marked * are written by part 5 and handed to `build_zip`)

    reports/<report_no>.pdf   the ready PDF reports of the scope made in the period, exactly as they were sealed (a
                              report whose bytes the retention job removed has no file; the manifest says so and keeps
                              its hash)
    coverage.csv              environment x scan category: successful runs in the period, first and last, the state at
                              the period's end and why it is not current
    sla.csv                   by severity: opened, closed, closed within the SLA, overdue at the period's end
    risk_acceptances.csv      the decisions made in the period, or in force at its end
    false_positives.csv       the false positive decisions given or withdrawn in the period
    audit_log.csv             the audit rows of the scope's evidence actions in the period
    control_mapping.pdf *     what the pack is evidence of (`compliance_mapping.EVIDENCE`)
    manifest.json             every file with its SHA-256, the reports by number, scope, period, mapping version
    manifest.pdf *            the same, sealed when a signing key is installed (RPT-03)

Rules this module keeps
    * The period is two calendar days, both inclusive, in UTC (the database stores naive UTC). A timestamp is "in the
      period" when `from 00:00 <= t < (to + 1 day) 00:00`; a date column when `from <= d <= to`. At most
      `EVIDENCE_PACK_MAX_DAYS` days. A report is "in the period" by `generated_at`, the time its PDF prints.
    * The scope is a portfolio (`product_type_id`), projects (`project_ids`) or environments (`environment_ids`);
      given together they narrow each other. A finding's project is `NativeEnvironment.product_id`, never the old
      engagement chain.
    * People appear by name and role only (K4). No e-mail, IP address, user id, API token prefix or identity number is
      in any file: the columns are not read, and every free text that is read (names, a justification, an audit
      detail) goes through `scrub`, which masks an address, an IP or an 11-digit number that a person typed into it.
    * A limit is a permanent failure with a narrowing hint (K6 a): `PackTooLarge` is a `ScanReportError`, which the
      queue does not retry. Evidence is never cut off.
    * Nothing here writes. `collect` reads in a fixed number of statements: the count depends on the kinds of rows,
      never on the number of environments, findings, decisions or audit rows (tests/test_aud_01_pack_budget.py).

Measurement basis (also in `manifest.json`, `basis`): coverage is reconstructed from the scan imports as they stood
at the period's end. The SLA table's "overdue at the end" and the two decision tables' "in force at the end" use the
current state of each finding or decision, because the database keeps no history of a finding's flags; a finding
closed after the period's end is therefore not counted overdue, and the manifest says that.
"""
import csv
import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone

from flask_babel import force_locale, gettext
from sqlalchemy import Date, DateTime, String, and_, cast, func, or_, select

from models import db
from models.dashboard import AuditLog, User
from models.native import (
    NativeAppUser, NativeEnvironment, NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding, NativeProduct,
    NativeProject, NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeRiskAcceptanceRevision, NativeScanReport,
    NativeScanTool, NativeTest, NativeTestImport,
)
from services import compliance_mapping, coverage_service
from services.scan_report_service import SCAN_REPORT_MAX_ROWS_CSV, ScanReportError
from utils.csv_safe import safe_cell
from utils.errors import N_

# -- limits (code constants, not settings: an untuned limit is a constant) ---------------------------------------------

#: Longest period a pack covers, in calendar days (both ends included).
EVIDENCE_PACK_MAX_DAYS = 400
#: The zip's size limit, and the sum of the report files that go into it.
EVIDENCE_PACK_MAX_BYTES = 100 * 1024 * 1024
#: Most reports one pack holds.
EVIDENCE_PACK_MAX_REPORTS = 200
#: Most audit rows one pack holds.
EVIDENCE_PACK_MAX_AUDIT_ROWS = 50_000
#: Most rows of any other table of the pack (the CSV limit of the scan reports).
EVIDENCE_PACK_MAX_CSV_ROWS = SCAN_REPORT_MAX_ROWS_CSV

#: The report kinds a pack takes the PDFs of.
EVIDENCE_PACK_REPORT_KINDS = (NativeScanReport.KIND_ENVIRONMENT, NativeScanReport.KIND_DELTA,
                              NativeScanReport.KIND_PROJECT, NativeScanReport.KIND_PORTFOLIO)

#: The audit actions that are evidence of how findings were handled (checked against the `log_action` and
#: `build_audit_entry` calls on 2026-10-23): risk acceptance, false positive, finding state, report and SBOM events.
EVIDENCE_PACK_ACTIONS = (
    # risk acceptance
    'risk_acceptance_requested', 'risk_acceptance_revision_proposed', 'risk_acceptance_approved',
    'risk_acceptance_rejected', 'risk_acceptance_escalated_threat_intel', 'risk_acceptance_undated',
    'auto_risk_accept', 'auto_ra_revoked_threat_intel', 'ra_expired', 'create_ra_bundle', 'edit_ra_bundle',
    'bulk_risk_acceptance', 'revoke_bundle', 'remove_finding_from_ra',
    # false positive
    'mark_false_positive', 'remove_finding_from_fp', 'ai_false_positive_applied', 'ai_false_positive_auto_applied',
    'finding_kept_valid',   # FP-DECISION-CARD-01: "Valid — keep open" on the finding page's decision card
    'cross_ecosystem_auto_fp', 'cross_ecosystem_auto_fp_reopened', 'cross_ecosystem_auto_fp_undone',
    'kernel_header_auto_fp', 'kernel_header_auto_fp_reopened', 'kernel_header_auto_fp_undone',
    'pip_extras_auto_fp', 'pip_extras_auto_fp_reopened', 'pip_extras_auto_fp_undone',
    # a finding's state and content
    'status_change', 'edit_finding', 'edit_native_finding', 'delete_finding', 'classify_finding', 'bulk_action',
    'finding_text_redacted',   # SECRETS-01 D6: credentials masked in a finding's stored display text (owner script)
    # reports and SBOM
    'scan_report_requested', 'scan_report_generated', 'scan_report_failed', 'scan_report_unchanged',
    'scan_report_downloaded', 'scan_report_files_pruned', 'sbom_export',
)
#: Actions of that list whose audit rows name no scope (`bulk_risk_acceptance` and `create_ra_bundle` are written
#: without a target). They are not in `audit_log.csv`; the manifest lists them as out of scope, and the bundles
#: themselves are in `risk_acceptances.csv`.
EVIDENCE_PACK_UNSCOPED_ACTIONS = ('bulk_risk_acceptance', 'create_ra_bundle')

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
MANIFEST_SCHEMA = 1

FILE_COVERAGE = 'coverage.csv'
FILE_SLA = 'sla.csv'
FILE_RISK_ACCEPTANCES = 'risk_acceptances.csv'
FILE_FALSE_POSITIVES = 'false_positives.csv'
FILE_AUDIT_LOG = 'audit_log.csv'
FILE_MANIFEST_JSON = 'manifest.json'
FILE_MANIFEST_PDF = 'manifest.pdf'
FILE_CONTROL_MAPPING = 'control_mapping.pdf'
REPORTS_DIR = 'reports/'

#: UTF-8 with a byte-order mark, CRLF, comma, RFC 4180: the scan reports' CSV dialect (RPT-02 K2).
CSV_ENCODING = 'utf-8-sig'
CSV_LINE_TERMINATOR = '\r\n'

#: A zip entry's date: fixed, so the same content is the same bytes.
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)


# -- errors ------------------------------------------------------------------------------------------------------------

class PackScopeError(ScanReportError, ValueError):
    """The scope or the period asked for is not one a pack can be made of (empty, unknown, too long)."""


class PackTooLarge(ScanReportError):
    """A limit of the pack is exceeded. Permanent for this scope and period (K6 a): the person narrows the period or
    the scope. `reason` is `bytes`, `reports`, `audit_rows` or `csv_rows`; the sentence carries the hint."""

    def __init__(self, reason, msgid, **params):
        self.reason = reason
        super().__init__(msgid, **params)


def _too_large_bytes():
    return PackTooLarge('bytes', N_('The evidence pack would be larger than %(limit)s MB. Narrow the period or the '
                                    'scope (fewer projects or environments) and request it again.'),
                        limit=EVIDENCE_PACK_MAX_BYTES // (1024 * 1024))


def _too_large_rows():
    return PackTooLarge('csv_rows', N_('A table of the pack has more than %(limit)s rows. Narrow the period or the '
                                       'scope (fewer projects or environments) and request it again.'),
                        limit=EVIDENCE_PACK_MAX_CSV_ROWS)


# -- free text (K4) ----------------------------------------------------------------------------------------------------

_OCTET = r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
_EMAIL = re.compile(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}')
_IPV4 = re.compile(rf'(?<![\w.]){_OCTET}(?:\.{_OCTET}){{3}}(?![\w.]*\w)')
_IPV6 = re.compile(r'(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}'
                   r'|(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?)'
                   r'(?![\w:])')
_IDENTITY_NUMBER = re.compile(r'(?<!\d)[1-9]\d{10}(?!\d)')


def scrub(text):
    """`text` with an e-mail address, an IP address and an 11-digit identity number replaced by a fixed marker; None
    stays None. A person typing a justification or a name must not be able to put contact data into the pack (K4)."""
    if text is None:
        return None
    value = str(text)
    value = _EMAIL.sub('[e-mail removed]', value)
    value = _IPV6.sub('[address removed]', value)
    value = _IPV4.sub('[address removed]', value)
    return _IDENTITY_NUMBER.sub('[number removed]', value)


# -- period and scope --------------------------------------------------------------------------------------------------

def _not_dates():
    return PackScopeError(N_('The period is not a pair of dates (YYYY-MM-DD).'))


def _as_date(value):
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError:
        raise _not_dates()


def normalize_period(period):
    """`(from, to)` as dates: a pair, or a dict with `period_from` / `period_to` (or `from` / `to`). Both ends are
    included; `from` is not after `to`; at most `EVIDENCE_PACK_MAX_DAYS` days."""
    if isinstance(period, dict):
        first = period.get('period_from', period.get('from'))
        last = period.get('period_to', period.get('to'))
    else:
        try:
            first, last = period
        except (TypeError, ValueError):
            raise _not_dates()
    first, last = _as_date(first), _as_date(last)
    if first > last:
        raise PackScopeError(N_('The period starts after it ends.'))
    if (last - first).days + 1 > EVIDENCE_PACK_MAX_DAYS:
        raise PackScopeError(N_('The period is longer than %(max)s days.'), max=EVIDENCE_PACK_MAX_DAYS)
    return first, last


def _bounds(first, last):
    """The half-open interval of naive UTC timestamps the period covers."""
    return datetime.combine(first, time.min), datetime.combine(last + timedelta(days=1), time.min)


def _ids(values):
    try:
        found = sorted({int(v) for v in values})
    except (TypeError, ValueError):
        raise PackScopeError(N_('The scope names an id that is not a number.'))
    if not found:
        raise PackScopeError(N_('The scope is empty.'))
    return found


def _resolve_scope(session, scope):
    """The scope as the rows it names: the environments (with their project), the projects and the portfolio. Every
    given key narrows (`AND`); at least one is required; an empty list is "nothing" and refused."""
    scope = scope or {}
    conditions, kind = [], None
    if scope.get('environment_ids') is not None:
        conditions.append(NativeEnvironment.id.in_(_ids(scope['environment_ids'])))
        kind = 'environments'
    if scope.get('project_ids') is not None:
        conditions.append(NativeEnvironment.product_id.in_(_ids(scope['project_ids'])))
        kind = kind or 'projects'
    product_type_id = None
    if scope.get('product_type_id') is not None:
        product_type_id = _ids([scope['product_type_id']])[0]
        conditions.append(NativeProject.prod_type_id == product_type_id)
        kind = kind or 'portfolio'
    if not conditions:
        raise PackScopeError(N_('The scope is empty.'))
    rows = session.execute(
        select(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id,
               NativeProject.name.label('project_name'), NativeProject.prod_type_id,
               NativeProduct.name.label('portfolio'))
        .select_from(NativeEnvironment)
        .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
        .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id)
        .where(and_(*conditions))
        .order_by(NativeProject.name, NativeEnvironment.name, NativeEnvironment.id)).all()
    if not rows:
        raise PackScopeError(N_('The scope holds no environment.'))
    projects = {}
    for row in rows:
        projects.setdefault(row.product_id, {'id': row.product_id, 'name': row.project_name,
                                             'product_type_id': row.prod_type_id})
    portfolio = None
    if product_type_id is not None:
        portfolio = {'id': product_type_id, 'name': next((r.portfolio for r in rows if r.portfolio), None)}
    return {
        'kind': kind,
        'product_type': portfolio,
        'projects': sorted(projects.values(), key=lambda p: (p['name'], p['id'])),
        'environments': [{'id': r.id, 'name': r.name, 'project_id': r.product_id, 'project': r.project_name}
                         for r in rows],
    }


# -- people ------------------------------------------------------------------------------------------------------------

def _people(session, ids):
    """{n_app_user id: (name, role)}: the name a person goes by and the role of the dashboard account with the same
    e-mail (compared lower-cased); nothing else of the person is read. No account: the role is ''. One statement."""
    ids = sorted({i for i in ids if i is not None})
    if not ids:
        return {}
    rows = session.execute(
        select(NativeAppUser.id, NativeAppUser.first_name, NativeAppUser.last_name, NativeAppUser.username,
               User.name.label('account_name'), User.role)
        .outerjoin(User, func.lower(User.email) == func.lower(NativeAppUser.email))
        .where(NativeAppUser.id.in_(ids))).all()
    people = {}
    for row in rows:
        written = ' '.join(part for part in (row.first_name, row.last_name) if part and part.strip())
        name = (row.account_name or '').strip() or written or (row.username or '')
        people[row.id] = (scrub(name), row.role or '')
    return people


def _person(people, user_id):
    return people.get(user_id, (None, ''))


# -- dates -------------------------------------------------------------------------------------------------------------

def _iso(value):
    """A date or datetime as an ISO date; None stays None."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    return value.isoformat()


def _iso_time(value):
    return None if value is None else value.replace(microsecond=0).isoformat()


def _in(column, start, end):
    return and_(column >= start, column < end)


# -- the collector -----------------------------------------------------------------------------------------------------

def collect(scope, period, session):
    """Everything a pack holds, as plain data (JSON-safe except `report_files`, the bytes of the reports).

    `scope`: `{'product_type_id': id}`, `{'project_ids': [...]}` or `{'environment_ids': [...]}`;
    `period`: `(from, to)` calendar days, both included. Raises `PackScopeError` for a scope or period that cannot be
    made into a pack and `PackTooLarge` when a limit is passed. Reads only; the statements are fixed in number."""
    first, last = normalize_period(period)
    start, end = _bounds(first, last)
    resolved = _resolve_scope(session, scope)
    env_ids = [e['id'] for e in resolved['environments']]
    project_ids = [p['id'] for p in resolved['projects']]
    freshness, expected = coverage_service.read_coverage_policy()

    reports, files, without = _collect_reports(session, resolved, env_ids, project_ids, start, end)
    ras, fps = _collect_decisions(session, env_ids, last, start, end)
    return {
        'schema': MANIFEST_SCHEMA,
        'scope': resolved,
        'period': {'from': first.isoformat(), 'to': last.isoformat(), 'days': (last - first).days + 1},
        'mapping_version': compliance_mapping.MAPPING_VERSION,
        'freshness_days': freshness,
        'expected_categories': list(expected),
        'reports': reports,
        'report_files': files,
        'environments_without_report': without,
        'coverage': _collect_coverage(session, resolved, env_ids, start, end, freshness, expected),
        'sla': _collect_sla(session, env_ids, first, last, start, end),
        'risk_acceptances': ras,
        'false_positives': fps,
        'audit': _collect_audit(session, resolved, env_ids, project_ids, start, end),
    }


def _covered_environments(row):
    """The environments a ready report describes. An environment report or comparison: its environment. A project or
    portfolio report: the environments its request froze in `scope_json`."""
    if row.kind in (NativeScanReport.KIND_ENVIRONMENT, NativeScanReport.KIND_DELTA):
        return {row.environment_id}
    frozen = row.scope_json if isinstance(row.scope_json, dict) else {}
    return set(frozen.get('environment_ids') or [])


def _collect_reports(session, resolved, env_ids, project_ids, start, end):
    """The ready PDF reports of the scope generated in the period (two statements: the rows, then the bytes of those
    whose file is still held), the report files by arc name, and the environments no report of the period covers. A
    report belongs when every environment it describes is in the scope: a pack of one environment must not carry a
    project report that also describes others."""
    R = NativeScanReport
    env_set = set(env_ids)
    candidates = [R.environment_id.in_(env_ids), and_(R.kind == R.KIND_PROJECT, R.project_id.in_(project_ids))]
    portfolio_ids = sorted({p['product_type_id'] for p in resolved['projects'] if p['product_type_id'] is not None})
    if portfolio_ids:
        candidates.append(and_(R.kind == R.KIND_PORTFOLIO, R.product_type_id.in_(portfolio_ids)))
    rows = session.execute(
        select(R.id, R.report_no, R.revision, R.kind, R.environment_id, R.generated_at, R.size_bytes, R.pdf_sha256,
               R.pruned_at, R.scope_json, R.language)
        .where(R.status == R.STATUS_READY, R.format == R.FORMAT_PDF, R.kind.in_(EVIDENCE_PACK_REPORT_KINDS),
               _in(R.generated_at, start, end), or_(*candidates))
        .order_by(R.generated_at, R.id)).all()
    rows = [r for r in rows if _covered_environments(r) and _covered_environments(r) <= env_set]
    if len(rows) > EVIDENCE_PACK_MAX_REPORTS:
        raise PackTooLarge('reports', N_('The scope holds more than %(limit)s reports in this period. Narrow the '
                                         'period or the scope (fewer projects or environments) and request it again.'),
                           limit=EVIDENCE_PACK_MAX_REPORTS)
    held = [r for r in rows if r.pruned_at is None]
    if sum(r.size_bytes or 0 for r in held) > EVIDENCE_PACK_MAX_BYTES:
        raise _too_large_bytes()
    blobs = {}
    if held:
        blobs = {rid: bytes(data) for rid, data in session.execute(
            select(R.id, R.pdf_data).where(R.id.in_([r.id for r in held]))).all() if data is not None}
    envs = {e['id']: e for e in resolved['environments']}
    reports, files, covered = [], {}, set()
    for r in rows:
        covered |= _covered_environments(r)
        data = blobs.get(r.id)
        env = envs.get(r.environment_id) or {}
        entry = {
            'report_no': r.report_no, 'revision': r.revision, 'kind': r.kind, 'language': r.language,
            'environment': env.get('name'), 'project': env.get('project'),
            'generated_at': _iso_time(r.generated_at),
            'file': None, 'removed': data is None, 'removed_at': _iso_time(r.pruned_at),
            'sha256': r.pdf_sha256, 'size': r.size_bytes,
        }
        if data is not None:
            name = f'{REPORTS_DIR}{r.report_no}.pdf'
            digest = hashlib.sha256(data).hexdigest()
            entry.update(file=name, sha256=digest, size=len(data), matches_record=(digest == r.pdf_sha256))
            files[name] = data
        reports.append(entry)
    without = [{'id': e['id'], 'project': e['project'], 'name': e['name']}
               for e in resolved['environments'] if e['id'] not in covered]
    return reports, files, without


def _collect_coverage(session, resolved, env_ids, start, end, freshness, expected):
    """One row per environment and displayed category, from the imports up to the period's end: one statement. The
    verdict is the coverage matrix's (`get_scan_coverage_matrix`) with the period's end in place of now."""
    at = func.coalesce(NativeTestImport.created, NativeTest.created, cast(NativeTest.scan_date, DateTime))
    in_period = at >= start
    status = func.coalesce(NativeTestImport.status, 'legacy')
    groups = session.execute(
        select(NativeTest.environment_id, NativeScanTool.name.label('tool'), status.label('status'),
               func.count().filter(in_period).label('n_period'),
               func.min(at).filter(in_period).label('first_period'),
               func.max(at).filter(in_period).label('last_period'),
               func.max(at).label('last_any'))
        .select_from(NativeTest)
        .join(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
        .outerjoin(NativeTestImport, NativeTestImport.test_id == NativeTest.id)
        .where(NativeTest.environment_id.in_(env_ids), ~NativeTestImport.is_move_twin_test(NativeTest.id),
               or_(at.is_(None), at < end))
        .group_by(NativeTest.environment_id, NativeScanTool.name, status)).all()
    by_cell = {}
    for g in groups:
        category = coverage_service.SCAN_TYPE_CATEGORY.get(g.tool, 'Custom')
        if category in coverage_service.CATEGORIES:
            by_cell.setdefault((g.environment_id, category), []).append(g)
    expected = set(expected)
    rows = []
    for env in resolved['environments']:
        present = {cat for (eid, cat) in by_cell if eid == env['id']}
        for category in coverage_service.CATEGORIES:
            if category in coverage_service.SHOWN_WHEN_PRESENT and category not in present and category not in expected:
                continue
            runs = by_cell.get((env['id'], category), [])
            is_expected = category in expected
            ok = [g for g in runs if g.status == 'ok' and g.last_any is not None]
            legacy = [g for g in runs if g.status == 'legacy' and g.last_any is not None]
            dated = [g for g in runs if g.last_any is not None]
            last_success = max((g.last_any for g in ok), default=None)
            latest = max(dated, key=lambda g: g.last_any) if dated else None
            failed = latest is not None and latest.status in ('incomplete', 'format_invalid')
            if not runs:
                state = 'none' if is_expected else 'not_applicable'
            elif last_success is not None:
                state = 'current' if (end - last_success).days <= freshness else 'stale'
            elif legacy:
                state = 'unverified'
            elif failed:
                state = 'failed'
            else:
                state = 'none' if is_expected else 'not_applicable'
            firsts = [g.first_period for g in ok if g.first_period is not None]
            lasts = [g.last_period for g in ok if g.last_period is not None]
            rows.append({
                'environment_id': env['id'], 'project': env['project'], 'environment': env['name'],
                'category': category, 'expected': is_expected,
                'runs_in_period': sum(g.n_period for g in ok),
                'first_in_period': _iso(min(firsts)) if firsts else None,
                'last_in_period': _iso(max(lasts)) if lasts else None,
                'last_success': _iso(last_success), 'status': state,
                'attempt_status': latest.status if failed else None,
                'attempt_at': _iso(latest.last_any) if failed else None,
                'scanners': sorted({g.tool for g in runs}),
            })
    return rows


def _collect_sla(session, env_ids, first, last, start, end):
    """One row per severity: opened, closed, closed within the SLA and overdue at the period's end: one statement.
    "Overdue" is the one definition of a breach (`SLAService.breach_filter`: a robust-active finding under an enabled
    policy whose deadline is before the day it is measured on), measured on the period's last day instead of today, on
    the current state of the finding (see the module text). Closed within or after the deadline compares the day a
    finding was closed with its deadline, which is not the breach question."""
    from services.sla_service import SLAService
    F = NativeFinding
    pairs = SLAService.enabled_pairs_table()
    opened_on = func.coalesce(F.date, cast(F.created, Date))
    real = and_(F.duplicate.is_(False), F.out_of_scope.is_(False))
    opened = and_(opened_on >= first, opened_on <= last, real)
    closed = and_(F.mitigated.isnot(None), _in(F.mitigated, start, end), real, F.false_p.is_(False))
    mitigated_on = cast(F.mitigated, Date)
    rows = session.execute(
        select(F.severity,
               func.count().filter(opened).label('opened'),
               func.count().filter(closed).label('closed'),
               func.count().filter(and_(closed, F.sla_expiration_date.isnot(None),
                                        mitigated_on <= F.sla_expiration_date)).label('closed_in_sla'),
               func.count().filter(and_(closed, F.sla_expiration_date.isnot(None),
                                        mitigated_on > F.sla_expiration_date)).label('closed_late'),
               func.count().filter(and_(closed, F.sla_expiration_date.is_(None))).label('closed_no_sla'),
               func.count().filter(and_(SLAService.breach_filter(NativeEnvironment.product_id, F.severity, today=last,
                                                                 pairs=pairs),
                                        opened_on <= last)).label('overdue_at_end'))
        .select_from(F).join(NativeTest, NativeTest.id == F.test_id)
        .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
        .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, F.severity))
        .where(NativeTest.environment_id.in_(env_ids))
        .group_by(F.severity)).all()
    found = {r.severity: r for r in rows}
    out = []
    for severity in SEVERITIES:
        r = found.get(severity)
        out.append({'severity': severity,
                    **{key: (getattr(r, key) if r else 0)
                       for key in ('opened', 'closed', 'closed_in_sla', 'closed_late', 'closed_no_sla',
                                   'overdue_at_end')}})
    return out


def _collect_decisions(session, env_ids, last, start, end):
    """The risk acceptances and false positive decisions of the scope that matter to the period: one statement each
    and one for the names of the people (`_people`). Findings are counted inside the scope only."""
    RA, RAF, Rev, F, T = (NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeRiskAcceptanceRevision,
                          NativeFinding, NativeTest)
    rejected = (select(Rev.risk_acceptance_id.label('ra_id'), Rev.decided_at.label('rejected_at'),
                       Rev.decided_by_id.label('rejected_by_id'))
                .where(Rev.status == 'rejected')
                .distinct(Rev.risk_acceptance_id)
                .order_by(Rev.risk_acceptance_id, Rev.decided_at.desc().nulls_last()).subquery())
    in_force_from = func.coalesce(RA.approved_at, RA.created_at)
    ra_rows = session.execute(
        select(RA.id, RA.name, RA.origin, RA.status, RA.created_by_id, RA.created_at, RA.approved_by_id,
               RA.approved_at, RA.expiration_date, rejected.c.rejected_at, rejected.c.rejected_by_id,
               func.count(func.distinct(RAF.finding_id)).label('findings'))
        .select_from(RA)
        .join(RAF, RAF.risk_acceptance_id == RA.id)
        .join(F, F.id == RAF.finding_id)
        .join(T, T.id == F.test_id)
        .outerjoin(rejected, rejected.c.ra_id == RA.id)
        .where(T.environment_id.in_(env_ids),
               or_(_in(RA.created_at, start, end),
                   and_(RA.status == 'approved', _in(RA.approved_at, start, end)),
                   _in(rejected.c.rejected_at, start, end),
                   and_(RA.status == 'approved', in_force_from < end,
                        or_(RA.expiration_date.is_(None), RA.expiration_date >= last))))
        .group_by(RA.id, rejected.c.rejected_at, rejected.c.rejected_by_id)
        .order_by(RA.created_at, RA.id)).all()
    FP, FPF = NativeFalsePositive, NativeFalsePositiveFinding
    fp_rows = session.execute(
        select(FP.id, FP.name, FP.justification, FP.created_by_id, FP.created_at, FP.retired_at, FP.retired_by_id,
               func.count(func.distinct(FPF.finding_id)).label('findings'))
        .select_from(FP)
        .join(FPF, FPF.false_positive_id == FP.id)
        .join(F, F.id == FPF.finding_id)
        .join(T, T.id == F.test_id)
        .where(T.environment_id.in_(env_ids), or_(_in(FP.created_at, start, end), _in(FP.retired_at, start, end)))
        .group_by(FP.id)
        .order_by(FP.created_at, FP.id)).all()
    if len(ra_rows) > EVIDENCE_PACK_MAX_CSV_ROWS or len(fp_rows) > EVIDENCE_PACK_MAX_CSV_ROWS:
        raise _too_large_rows()
    people = _people(session, [r.created_by_id for r in ra_rows] + [r.approved_by_id for r in ra_rows]
                     + [r.rejected_by_id for r in ra_rows] + [r.created_by_id for r in fp_rows]
                     + [r.retired_by_id for r in fp_rows])
    ras = []
    for r in ra_rows:
        events = []
        if r.created_at is not None and start <= r.created_at < end:
            events.append('requested')
        if r.status == 'approved' and r.approved_at is not None and start <= r.approved_at < end:
            events.append('approved')
        if r.rejected_at is not None and start <= r.rejected_at < end:
            events.append('rejected')
        effective = r.approved_at or r.created_at
        in_force = (r.status == 'approved' and effective is not None and effective < end
                    and (r.expiration_date is None or r.expiration_date >= last))
        if in_force:
            events.append('in_force_at_period_end')
        approved = r.status == 'approved'
        requester, requester_role = _person(people, r.created_by_id)
        decider, decider_role = _person(people, r.approved_by_id if approved else r.rejected_by_id)
        ras.append({
            'name': scrub(r.name), 'origin': r.origin, 'status': r.status,
            'requested_by': requester, 'requested_by_role': requester_role, 'requested_at': _iso_time(r.created_at),
            'decided_by': decider, 'decided_by_role': decider_role,
            'decided_at': _iso_time(r.approved_at if approved else r.rejected_at),
            'expiration_date': _iso(r.expiration_date), 'findings_in_scope': r.findings,
            'in_force_at_period_end': in_force, 'events': events,
        })
    fps = []
    for r in fp_rows:
        events = []
        if r.created_at is not None and start <= r.created_at < end:
            events.append('given')
        if r.retired_at is not None and start <= r.retired_at < end:
            events.append('withdrawn')
        decider, decider_role = _person(people, r.created_by_id)
        withdrawer, withdrawer_role = _person(people, r.retired_by_id)
        fps.append({
            'name': scrub(r.name), 'justification': scrub(r.justification),
            'decided_by': decider, 'decided_by_role': decider_role, 'decided_at': _iso_time(r.created_at),
            'withdrawn_by': withdrawer, 'withdrawn_by_role': withdrawer_role, 'withdrawn_at': _iso_time(r.retired_at),
            'findings_in_scope': r.findings,
            'in_force_at_period_end': (r.created_at is not None and r.created_at < end
                                       and (r.retired_at is None or r.retired_at >= end)),
            'events': events,
        })
    return ras, fps


def _audit_scope_clause(resolved, env_ids, project_ids):
    """The audit rows that belong to the scope: `audit_log_service._scope_clause` (findings, imports, AI reviews, review
    cases, manual scans, scan streams, SCA groups, and the projects when the scope is made of whole projects) plus the
    three target types that clause does not know and that carry the pack's evidence actions: an environment (SBOM
    export), a risk acceptance (through its findings) and a scan report (the scope's own reports)."""
    from services.audit_log_service import _scope_clause
    F, T, R = NativeFinding, NativeTest, NativeScanReport
    whole_projects = resolved['kind'] in ('projects', 'portfolio')
    report_scope = [R.environment_id.in_(env_ids)]
    if whole_projects:
        report_scope.append(and_(R.kind == R.KIND_PROJECT, R.project_id.in_(project_ids)))
    return or_(
        _scope_clause(env_ids, project_ids=project_ids if whole_projects else None),
        and_(AuditLog.target_type == 'environment', AuditLog.target_id.in_([str(i) for i in env_ids])),
        and_(AuditLog.target_type == 'risk_acceptance', AuditLog.target_id.in_(
            select(cast(NativeRiskAcceptanceFinding.risk_acceptance_id, String))
            .join(F, F.id == NativeRiskAcceptanceFinding.finding_id)
            .join(T, T.id == F.test_id).where(T.environment_id.in_(env_ids)))),
        and_(AuditLog.target_type == 'scan_report', AuditLog.target_id.in_(
            select(cast(R.id, String)).where(or_(*report_scope)))),
    )


def _collect_audit(session, resolved, env_ids, project_ids, start, end):
    """The audit rows of the pack's actions in the scope and the period, oldest first: one statement. Only the columns
    of K4 are read (no e-mail, no IP address, no user id, no API token prefix); the free text is scrubbed."""
    wanted = [a for a in EVIDENCE_PACK_ACTIONS if a not in EVIDENCE_PACK_UNSCOPED_ACTIONS]
    rows = session.execute(
        select(AuditLog.timestamp, AuditLog.actor_type, AuditLog.user_name, AuditLog.user_role, AuditLog.action,
               AuditLog.target_type, AuditLog.target_id, AuditLog.detail)
        .where(_in(AuditLog.timestamp, start, end), AuditLog.action.in_(wanted),
               _audit_scope_clause(resolved, env_ids, project_ids))
        .order_by(AuditLog.timestamp, AuditLog.id)
        .limit(EVIDENCE_PACK_MAX_AUDIT_ROWS + 1)).all()
    if len(rows) > EVIDENCE_PACK_MAX_AUDIT_ROWS:
        raise PackTooLarge('audit_rows', N_('The audit log has more than %(limit)s rows for this scope and period. '
                                            'Narrow the period or the scope (fewer projects or environments) and '
                                            'request it again.'), limit=EVIDENCE_PACK_MAX_AUDIT_ROWS)
    return [{'timestamp': _iso_time(r.timestamp), 'actor_type': r.actor_type, 'user_name': scrub(r.user_name),
             'user_role': r.user_role, 'action': r.action, 'target_type': r.target_type, 'target_id': r.target_id,
             'detail': scrub(r.detail)} for r in rows]


# -- the tables (header first, then a row per record) -------------------------------------------------------------------

def _yes_no(value):
    return gettext('Yes') if value else gettext('No')


def coverage_rows(pack):
    """`coverage.csv`: header, then one row per environment and category. The "why" is the Scan coverage page's
    sentence for a category that is required and not current (same catalogue entries)."""
    from services.scan_report_audit import _gap_reason
    days = pack['freshness_days']
    rows = [[gettext('Project'), gettext('Environment'), gettext('Category'), gettext('Required'),
             gettext('Successful scans in the period'), gettext('First successful scan in the period'),
             gettext('Last successful scan in the period'), gettext('Last successful scan up to the period end'),
             gettext('State at the period end'), gettext('Scanners'), gettext('Why it is not current')]]
    for r in pack['coverage']:
        why = ''
        if r['expected'] and r['status'] in ('stale', 'failed', 'unverified', 'none'):
            why = _gap_reason({'status': r['status'], 'last_success': r['last_success'],
                               'attempt_status': r['attempt_status'], 'attempt_at': r['attempt_at']}, days)
        rows.append([r['project'], r['environment'], r['category'], _yes_no(r['expected']), r['runs_in_period'],
                     r['first_in_period'], r['last_in_period'], r['last_success'], r['status'],
                     ', '.join(r['scanners']), why])
    return rows


def sla_rows(pack):
    """`sla.csv`: header, then one row per severity."""
    rows = [[gettext('Severity'), gettext('Opened in the period'), gettext('Closed in the period'),
             gettext('Closed within the SLA'), gettext('Closed after the SLA deadline'),
             gettext('Closed, no SLA deadline'), gettext('Overdue at the period end')]]
    for r in pack['sla']:
        rows.append([r['severity'], r['opened'], r['closed'], r['closed_in_sla'], r['closed_late'],
                     r['closed_no_sla'], r['overdue_at_end']])
    return rows


def risk_acceptance_rows(pack):
    """`risk_acceptances.csv`: header, then one row per decision. Neither the proof nor the recommendation is read
    (INV-02's rule)."""
    rows = [[gettext('Name'), gettext('Origin'), gettext('Status'), gettext('Requested by'),
             gettext('Requester role'), gettext('Requested at'), gettext('Decided by'), gettext('Decider role'),
             gettext('Decided at'), gettext('Expires'), gettext('Findings in scope'),
             gettext('In force at the period end'), gettext('Reason it is listed')]]
    for r in pack['risk_acceptances']:
        rows.append([r['name'], r['origin'], r['status'], r['requested_by'], r['requested_by_role'],
                     r['requested_at'], r['decided_by'], r['decided_by_role'], r['decided_at'], r['expiration_date'],
                     r['findings_in_scope'], _yes_no(r['in_force_at_period_end']), ', '.join(r['events'])])
    return rows


def false_positive_rows(pack):
    """`false_positives.csv`: header, then one row per decision given or withdrawn in the period."""
    rows = [[gettext('Name'), gettext('Justification'), gettext('Decided by'), gettext('Decider role'),
             gettext('Decided at'), gettext('Withdrawn by'), gettext('Withdrawer role'), gettext('Withdrawn at'),
             gettext('Findings in scope'), gettext('In force at the period end'), gettext('Reason it is listed')]]
    for r in pack['false_positives']:
        rows.append([r['name'], r['justification'], r['decided_by'], r['decided_by_role'], r['decided_at'],
                     r['withdrawn_by'], r['withdrawn_by_role'], r['withdrawn_at'], r['findings_in_scope'],
                     _yes_no(r['in_force_at_period_end']), ', '.join(r['events'])])
    return rows


def audit_rows(pack):
    """`audit_log.csv`: header, then one row per audit event. No e-mail, no IP address (K4)."""
    rows = [[gettext('Timestamp (UTC)'), gettext('Actor type'), gettext('Actor name'), gettext('Actor role'),
             gettext('Action'), gettext('Target type'), gettext('Target ID'), gettext('Detail')]]
    for r in pack['audit']:
        rows.append([r['timestamp'], r['actor_type'], r['user_name'], r['user_role'], r['action'], r['target_type'],
                     r['target_id'], r['detail']])
    return rows


def csv_bytes(rows):
    """`rows` as a CSV file: UTF-8 with a byte-order mark, CRLF, comma, RFC 4180 quoting, every cell through
    `safe_cell` (a text starting with `=`, `+`, `-`, `@`, a tab or a carriage return is stored as text)."""
    if len(rows) - 1 > EVIDENCE_PACK_MAX_CSV_ROWS:
        raise _too_large_rows()
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator=CSV_LINE_TERMINATOR)
    writer.writerow(rows[0])
    for row in rows[1:]:
        writer.writerow([safe_cell(cell) for cell in row])
    return buffer.getvalue().encode(CSV_ENCODING)


# -- the manifest ------------------------------------------------------------------------------------------------------

def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def manifest(pack, files, *, prepared_for=None, generated_at=None, pack_no=None, language='en', requested_by=None):
    """The manifest as a dict: every file in `files` ({arc name: bytes}; `manifest.json` and `manifest.pdf` are not in
    it: the first cannot hold its own hash and the second is made from it) with its size and SHA-256, the reports by
    number (a report whose file the retention job removed is listed with `removed` and the hash it had), the
    environments no report of the period covers, the scope, the period, the mapping version, when it was made, for
    whom and (part 5) by whom (`requested_by`: `{'name', 'role'}`, nothing else of the person), and the basis of the
    figures."""
    generated = generated_at or datetime.now(timezone.utc)
    if isinstance(generated, datetime):
        if generated.tzinfo is not None:
            generated = generated.astimezone(timezone.utc).replace(tzinfo=None)
        generated = generated.replace(microsecond=0).isoformat() + 'Z'
    scope = pack['scope']
    report_keys = ('report_no', 'revision', 'kind', 'environment', 'project', 'generated_at', 'file', 'removed',
                   'removed_at', 'sha256', 'size', 'matches_record')
    person = None if not requested_by else {'name': scrub(requested_by.get('name')),
                                            'role': requested_by.get('role') or ''}
    data = {
        'schema': MANIFEST_SCHEMA,
        'pack_no': pack_no,
        'generated_at': generated,
        'prepared_for': scrub(prepared_for),
        'language': language,
        'mapping_version': pack['mapping_version'],
        'period': pack['period'],
        'scope': {'kind': scope['kind'], 'product_type': scope['product_type'],
                  'projects': [{'id': p['id'], 'name': p['name']} for p in scope['projects']],
                  'environments': [{'id': e['id'], 'name': e['name'], 'project': e['project']}
                                   for e in scope['environments']]},
        'files': [{'name': name, 'size': len(data), 'sha256': _sha256(data)} for name, data in sorted(files.items())],
        'reports': [{k: r[k] for k in report_keys if k in r} for r in pack['reports']],
        'environments_without_report': pack['environments_without_report'],
        'row_counts': {FILE_COVERAGE: len(pack['coverage']), FILE_SLA: len(pack['sla']),
                       FILE_RISK_ACCEPTANCES: len(pack['risk_acceptances']),
                       FILE_FALSE_POSITIVES: len(pack['false_positives']), FILE_AUDIT_LOG: len(pack['audit'])},
        'audit': {'actions': list(EVIDENCE_PACK_ACTIONS), 'out_of_scope_actions': list(EVIDENCE_PACK_UNSCOPED_ACTIONS)},
        'personal_data': {'included': ['name', 'role'],
                          'excluded': ['e-mail address', 'IP address', 'user id', 'API token prefix',
                                       'identity number']},
        'basis': {
            'period': 'Calendar days in UTC, both ends included. A report is in the period by the time its file '
                      'was generated.',
            'coverage': 'Reconstructed from the scan imports up to the end of the period.',
            'sla_overdue_at_end': 'Findings open when the pack was made (the dashboard definition of active) under an '
                                  'enabled SLA policy whose deadline is before the last day of the period; a '
                                  'finding closed after the period is not counted.',
            'in_force_at_period_end': 'Decisions approved by the end of the period, not expired by its last day and '
                                      'still approved when the pack was made.',
        },
    }
    if person is not None:
        data['requested_by'] = person
    return data


def manifest_json(manifest_data):
    """The manifest as bytes: UTF-8, sorted keys, two-space indent, a trailing newline. The seal of part 5 hashes these
    very bytes."""
    return (json.dumps(manifest_data, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode('utf-8')


# -- the zip -----------------------------------------------------------------------------------------------------------

class BuiltPack:
    """What `build_zip` made: the zip's `data` and `sha256`, the `manifest` dict and its `manifest_json` bytes, and
    every file by arc name (`files`, with `manifest.json` and, when given, `manifest.pdf`)."""

    def __init__(self, data, manifest_data, manifest_bytes, files):
        self.data = data
        self.sha256 = _sha256(data)
        self.manifest = manifest_data
        self.manifest_json = manifest_bytes
        self.files = files


def build_files(pack):
    """The report PDFs and the five CSV tables of `pack`, by arc name, in the current locale."""
    files = dict(pack['report_files'])
    files[FILE_COVERAGE] = csv_bytes(coverage_rows(pack))
    files[FILE_SLA] = csv_bytes(sla_rows(pack))
    files[FILE_RISK_ACCEPTANCES] = csv_bytes(risk_acceptance_rows(pack))
    files[FILE_FALSE_POSITIVES] = csv_bytes(false_positive_rows(pack))
    files[FILE_AUDIT_LOG] = csv_bytes(audit_rows(pack))
    return files


def build_zip(pack, *, language='en', prepared_for=None, generated_at=None, pack_no=None, extra_files=None,
              manifest_pdf=None, requested_by=None):
    """The zip, in memory. `language` picks the CSV headers and sentences (the data and `manifest.json` are
    language-free). `extra_files` ({arc name: bytes}, e.g. `control_mapping.pdf`) are listed in the manifest like the
    rest; `manifest_pdf(manifest_dict, manifest_json_bytes) -> bytes` is part 5's hook for the sealed manifest, called
    last so it can carry `manifest.json`'s hash. A zip over `EVIDENCE_PACK_MAX_BYTES` raises `PackTooLarge`."""
    with force_locale(language):
        files = build_files(pack)
    files.update(extra_files or {})
    manifest_data = manifest(pack, files, prepared_for=prepared_for, generated_at=generated_at, pack_no=pack_no,
                             language=language, requested_by=requested_by)
    manifest_bytes = manifest_json(manifest_data)
    files[FILE_MANIFEST_JSON] = manifest_bytes
    if manifest_pdf is not None:
        files[FILE_MANIFEST_PDF] = manifest_pdf(manifest_data, manifest_bytes)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, files[name])
    data = buffer.getvalue()
    if len(data) > EVIDENCE_PACK_MAX_BYTES:
        raise _too_large_bytes()
    return BuiltPack(data, manifest_data, manifest_bytes, files)


# -- part 5: the queue -------------------------------------------------------------------------------------------------
#
# A pack is requested with `enqueue_pack` (reached through `scan_report_service.enqueue` with a `PackScope`), made by
# `scan_report_jobs.process_report` (`scope_for_report` -> `collect_for_scope` -> `render_zip`) and read back through the
# ordinary report endpoints. What differs from a report: the row has no environment and no project, so access is the
# pack rule of `scan_report_access` over the project ids frozen in `scope_json`; the file is a zip (`format='zip'`,
# never in `scan_report_service.AVAILABLE_FORMATS`); it is not sealed itself (PAdES is a PDF's), its `manifest.pdf` is,
# and the zip's SHA-256 is the row's `pdf_sha256`, which the verification page compares.

class PackAccessDenied(ScanReportError):
    """The person may not ask for a pack of these projects (K3 a: admin, sec_admin, or owner of every project). The
    route answers 403."""


@dataclass
class PackScope:
    """What a pack covers: `scope` (`product_type_id`, `project_ids`, `environment_ids`, as `collect` takes them) and
    the `period` (two dates, both included). The document's own fields (language, who it is for) are the row's, set
    here only for the request. `report` is the queued row once there is one."""
    scope: dict
    period: tuple
    language: str = 'en'
    prepared_for: str | None = None
    classification: str | None = None
    title: str | None = None
    report: NativeScanReport | None = None

    kind = NativeScanReport.KIND_EVIDENCE_PACK


def _frozen_scope(resolved):
    """`scope_json` of a pack: the projects and environments the request resolved to (so what is produced is what was
    authorised, not what the database says by the time the sweep runs), and the portfolio when one was asked for. The
    period is added by the caller."""
    frozen = {'project_ids': [p['id'] for p in resolved['projects']],
              'environment_ids': [e['id'] for e in resolved['environments']]}
    if resolved['product_type'] is not None:
        frozen['product_type_id'] = resolved['product_type']['id']
    return frozen


def enqueue_pack(scope, user, session=None):
    """Write the queued pack request and its audit row `audit_evidence_pack_requested` in one transaction (no zip is
    made here). Refuses: no user, a scope or period that is empty, unknown or too long (`PackScopeError`), and a person
    who is not admin, sec_admin or owner of every project the scope resolves to (`PackAccessDenied`). Returns the
    committed row, `status='queued'`, `format='zip'`, `kind='evidence_pack'`, its number from the report sequence."""
    from services import scan_report_access
    from utils.audit import commit_audited_transaction, human_actor
    s = session if session is not None else db.session
    if user is None:
        raise ScanReportError(N_('A report is requested by a signed-in user.'))
    first, last = normalize_period(scope.period)
    resolved = _resolve_scope(s, scope.scope)
    frozen = _frozen_scope(resolved)
    if not scan_report_access.may_request_evidence_pack(user, frozen['project_ids']):
        s.rollback()
        raise PackAccessDenied(N_('An audit evidence pack can be requested for projects you own.'))
    frozen.update(period_from=first.isoformat(), period_to=last.isoformat())
    report = NativeScanReport(
        report_no=NativeScanReport.next_report_no(s), revision=1, kind=NativeScanReport.KIND_EVIDENCE_PACK,
        environment_id=None, project_id=None, scan_tool_id=None, test_import_id=None,
        product_type_id=frozen.get('product_type_id'), scope_json=frozen,
        language=scope.language or 'en', classification=scope.classification or None,
        prepared_for=scope.prepared_for or None, title=scope.title or None, options=None,
        format=NativeScanReport.FORMAT_ZIP, status=NativeScanReport.STATUS_QUEUED, requested_by_id=user.id)
    try:
        s.add(report)
        s.flush()
        commit_audited_transaction(
            'audit_evidence_pack_requested', target_type='scan_report', target_id=str(report.id),
            detail=(f"{report.report_no} (zip; {first.isoformat()} to {last.isoformat()}; "
                    f"{len(frozen['project_ids'])} projects, {len(frozen['environment_ids'])} environments)"),
            session=s, actor=human_actor(user))
    except Exception:
        s.rollback()
        raise
    return report


def scope_for_report(report, session=None):
    """The `PackScope` a stored pack row asks for, read from the scope and period it froze. A row whose scope cannot
    be read is a `PackScopeError` (a permanent failure, nothing to retry)."""
    frozen = report.scope_json if isinstance(report.scope_json, dict) else {}
    scope = {key: frozen[key] for key in ('product_type_id', 'project_ids', 'environment_ids') if key in frozen}
    if not scope:
        raise PackScopeError(N_('The scope is empty.'))
    return PackScope(scope=scope, period=(frozen.get('period_from'), frozen.get('period_to')),
                     language=report.language or 'en', prepared_for=report.prepared_for,
                     classification=report.classification, title=report.title, report=report)


def collect_for_scope(scope, session=None):
    """`collect` for a `PackScope` plus the document the PDFs and the manifest print: the pack number, who it is for and
    the requester's name and role (nothing else of them). Reads only; `process_report` adds `generated_at`."""
    s = session if session is not None else db.session
    data = collect(scope.scope, scope.period, s)
    report = scope.report
    requester = getattr(report, 'requested_by', None) if report is not None else None
    data['kind'] = NativeScanReport.KIND_EVIDENCE_PACK
    data['document'] = {
        'pack_no': report.report_no if report is not None else None,
        'prepared_for': report.prepared_for if report is not None else scope.prepared_for,
        'language': scope.language,
        'requested_by': ({'name': scrub(getattr(requester, 'name', None) or ''), 'role': getattr(requester, 'role', '')}
                         if requester is not None else None),
    }
    return data


def render_zip(data, language, seal=None, site_name=None):
    """The pack's zip as bytes: `build_zip` over `data` (`collect_for_scope`'s answer) with `control_mapping.pdf` and a
    `manifest.pdf` that `seal(pdf_bytes) -> bytes` seals when given (the queue passes the RPT-03 seal; without it the
    manifest is drawn unsealed). Raises `PackTooLarge` over `EVIDENCE_PACK_MAX_BYTES`."""
    from services import audit_evidence_pack_pdf as pdfs
    if data.get('kind') != NativeScanReport.KIND_EVIDENCE_PACK:
        raise ScanReportError(N_('Only an audit evidence pack is a zip file.'))
    document = data.get('document') or {}

    def manifest_pdf(manifest_data, manifest_bytes):
        pdf = pdfs.manifest_pdf(manifest_data, manifest_bytes, language, sealed=seal is not None, site_name=site_name)
        return seal(pdf) if seal is not None else pdf

    return build_zip(data, language=language, prepared_for=document.get('prepared_for'),
                     generated_at=document.get('generated_at'), pack_no=document.get('pack_no'),
                     requested_by=document.get('requested_by'),
                     extra_files={FILE_CONTROL_MAPPING: pdfs.control_mapping_pdf(language)},
                     manifest_pdf=manifest_pdf).data


def manifest_json_of(zip_bytes):
    """The bytes of `manifest.json` inside a pack's zip (the data snapshot of the row)."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        return archive.read(FILE_MANIFEST_JSON)


def stored_manifest(report, session=None):
    """The `manifest.json` a ready pack row stored as its data snapshot (gzip), as a dict; None when the row has none
    (not ready, snapshot over `SCAN_REPORT_MAX_SNAPSHOT_BYTES`) or it cannot be read. Part 6's detail page lists the
    zip's files from it, so the list stays when the retention job has removed the zip."""
    import gzip
    from sqlalchemy.orm import undefer
    s = session if session is not None else db.session
    row = (s.query(NativeScanReport).options(undefer(NativeScanReport.snapshot_data))
           .filter(NativeScanReport.id == report.id).first())
    if row is None or not row.snapshot_data:
        return None
    try:
        data = json.loads(gzip.decompress(bytes(row.snapshot_data)))
    except (OSError, ValueError, EOFError):
        return None
    return data if isinstance(data, dict) else None


def file_list(report, manifest_data):
    """The zip's files for the detail page: `[{'name', 'size', 'sha256', 'kind'}]` from the manifest's `files`, then
    `manifest.json` (its SHA-256 is the row's data snapshot hash; its size is not recorded) and `manifest.pdf` (the
    sealed one; neither hash nor size is recorded: the manifest cannot hold the hash of a file made from it). `kind` is
    `report`, `table`, `mapping` or `manifest`. [] without a manifest."""
    if not manifest_data:
        return []
    rows = []
    for item in manifest_data.get('files') or []:
        name = item.get('name') or ''
        if name.startswith(REPORTS_DIR):
            kind = 'report'
        elif name == FILE_CONTROL_MAPPING:
            kind = 'mapping'
        else:
            kind = 'table'
        rows.append({'name': name, 'size': item.get('size'), 'sha256': item.get('sha256'), 'kind': kind})
    rows.append({'name': FILE_MANIFEST_JSON, 'size': None, 'sha256': report.snapshot_sha256, 'kind': 'manifest'})
    rows.append({'name': FILE_MANIFEST_PDF, 'size': None, 'sha256': None, 'kind': 'manifest'})
    return rows
