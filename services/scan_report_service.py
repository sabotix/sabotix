"""RPT-01 part 2: the scan report for one Environment, collected from the database and drawn as a PDF.

A customer asks the supplier for SAST evidence (Fortify above all) and compares it with the scanner's own report.
This module builds the document: `resolve_scope` says what is covered, `collect` reads it into one JSON-safe dict
that does not depend on the language, `snapshot_hash` fingerprints that dict, `render_pdf` draws it in a language,
`enqueue` writes the queued request row and `verify` answers whether a file is the one a report number was issued for.
The queue, the claim, the sweep and the e-mail belong to part 3 (`services/scan_report_jobs.py`); the routes to part 4.

What the findings are, and how they are counted
    * The project is `NativeEnvironment.product_id`, never `.engagement` (AGENTS, "Known trap").
    * Run scope ("latest run" or one chosen run): the findings the run's observations name (`NativeFindingObservation`),
      the ones it saw and the ones it closed. "Current state": every finding of the environment's tests. In both, a
      finding's state is its state now: open is `FindingsService._robust_active_filter()`, the rest follow the order
      `finding_state_service` shows (false positive, risk accepted, out of scope, fixed). Duplicates and findings
      under review are never in a customer report.
    * KEV and EPSS come from `NativeVulnIntel`, never from the finding's own columns (they go stale).
    * What a person decided is printed as it stands: the approver's name and role, the end date and the justification
      (user decision K6). The machine a scan ran on is printed by name and platform, the user name never (K7); the
      command line only in the opt-in appendix.
    * OWASP Top 10: only the 2025 edition is named (part 6). A dependency finding is A03:2025 by what it is; any other
      finding's category comes from its `OWASP-Axx:2025`
      tag, else from its 2021 tag translated to 2025, else from its CWE's mapping (`owasp_2025_codes`); the rest
      count as "not mapped". The executive summary's overall risk level (`overall_risk_level`) and its priority
      recommendations (`recommendations`) are derived from the counts, never written by hand.

Bounds are code constants, not settings (nobody tunes them): a scope with more than `SCAN_REPORT_MAX_ROWS` rows is
refused at request time and the detail section stops at `SCAN_REPORT_MAX_DETAILED` findings and says so. The PDF size
cap (`SCAN_REPORT_MAX_FILE_BYTES`) belongs to `services/scan_report_jobs.py`, which checks it after `render`. A
`LocalizedError` raised here is a permanent, user-facing refusal (part 3 does not retry it); any other exception is
retried. xhtml2pdf's time and memory grow faster than the row count (`report_service.DEV_REPORT_MAX_ROWS`), so the PDF holds the rows this limit allows and no more.
"""
import base64
import gzip
import hashlib
import hmac
import html
import json
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from io import BytesIO

from flask import current_app, render_template
from flask_babel import force_locale, gettext
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import load_only
from xhtml2pdf import pisa

from models import db
from models.native import (
    NativeAppUser, NativeEnvironment, NativeFinding, NativeFindingObservation, NativeRiskAcceptance,
    NativeRiskAcceptanceFinding, NativeScanReport, NativeScanTool, NativeTest, NativeTestImport, NativeVulnIntel,
)
from services import scan_report_audit
from services.compliance_mapping import (
    BASIS_CATEGORY, BASIS_CVE, BASIS_TAG, EVIDENCE, EVIDENCE_NAMES, EVIDENCE_SCHEME_LABELS, ISO_27001_EDITION, ISO_CONTROLS, MAPPING_VERSION, PCI_624_CLASSES,
    PCI_DSS_EDITION, PCI_REQUIREMENTS, iso_rows_known, map_finding, pci_rows_known, requirement_key,
)
from services.locale_service import LOCALE_NAMES, default_locale, enum_label, normalize_locale
from services.parsers import scan_meta
from utils.errors import LocalizedError, N_

logger = logging.getLogger(__name__)

#: Rows in the finding table; more is refused when the report is requested ("narrow the scope").
SCAN_REPORT_MAX_ROWS = 20000
#: Large environment PDFs put their findings in Appendix D; Word and comparisons retain this limit.
SCAN_REPORT_TABLE_PDF_FROM_ROWS = 2500
#: RPT-02: the same limit for a CSV file (one line per finding costs a few hundred bytes, not a PDF page). It is the
#: portfolio report's `PORTFOLIO_MAX_ROWS`, and the file still has to fit `scan_report_jobs.SCAN_REPORT_MAX_FILE_BYTES`.
SCAN_REPORT_MAX_ROWS_CSV = 20000
#: The formats a request may ask for, in the order the request forms show them: the PDF is the document to hand over,
#: the Word file its editable copy (RPT-02 part 2), the CSV file the list for a spreadsheet.
AVAILABLE_FORMATS = (NativeScanReport.FORMAT_PDF, NativeScanReport.FORMAT_DOCX, NativeScanReport.FORMAT_CSV)
#: Findings in the detail section (most severe first); the section says "N of M".
SCAN_REPORT_MAX_DETAILED = 300

#: The `data` layout version; part of the snapshot, so a layout change never gives an old hash to new data.
#: 2 (part 6): `options.group_by`, the `owasp` section, a finding's `owasp_2025`/`owasp_2025_source`/`owasp_api`,
#: description and recommendation as segments (prose and code blocks), the stream's `scan_host`.
#: 3 (RPT-05): `categories` (issues by category) and `counts.new_in_run`/`counts.new_runs`.
#: 4 (RPT-07): `options.compliance`/`options.regulatory_context`, and with the option on a finding's `compliance`
#: and the `compliance` section (the section and the row key are absent when the option is off).
#: 5 (report fixes 2026-10-22): the streams are one per scan stream (`runs`, `first_scan`, `older`, `newer_scan`), a
#: dependency finding's `owasp_2025_source` may be `category`, and a description's `[FIXED_VERSION]` placeholder is
#: filled or dropped. A snapshot of schema 4 or less keeps its streams as stored; the keys are read with `.get`.
#: 6 (AUD-01): `scope_statement` in every kind of report (the scanners and the categories without a current scan, for
#: sections 1.2 and 1.3 of the document control); the sections' words are fixed text, not data.
SNAPSHOT_SCHEMA = 6

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
#: The five states a report can include. Keys follow `locale_service.ENUM_LABELS['finding_state']`.
STATES = ('open', 'fixed', 'risk_accepted', 'false_positive', 'out_of_scope')
#: User decision K6: open, risk accepted, false positive and fixed.
DEFAULT_STATES = ('open', 'fixed', 'risk_accepted', 'false_positive')
DEFAULT_MIN_SEVERITY = 'Low'
RUN_LATEST, RUN_IMPORT, RUN_CURRENT = 'latest', 'import', 'current'
#: How the finding table and the detail section are ordered: by severity, or grouped by OWASP Top 10 2025 category.
GROUP_BY_SEVERITY, GROUP_BY_OWASP = 'severity', 'owasp2025'
GROUP_BY_CHOICES = (GROUP_BY_SEVERITY, GROUP_BY_OWASP)

#: The only OWASP Top 10 edition a report names (user decision 2026-10-07: "2021 is out of our lives, only 2025").
#: A 2021 tag is translated to its 2025 category and the edition is never printed. API projects may carry the
#: OWASP API Security Top 10 2023 tags, which get their own sub-section.
OWASP_EDITION, OWASP_API_EDITION = '2025', '2023'
OWASP_CODES = tuple(f'A{n:02d}' for n in range(1, 11))
OWASP_API_CODES = tuple(f'API{n}' for n in range(1, 11))
#: The category row of the findings that no tag and no CWE mapping places in a 2025 category.
OWASP_UNMAPPED = 'unmapped'
#: Where a finding's 2025 category came from (Appendix A says how many came from each).
OWASP_SOURCE_TAG, OWASP_SOURCE_EDITION, OWASP_SOURCE_CWE = 'tag', 'edition', 'cwe'
#: A dependency finding (SCA library or OS package) is filed under A03:2025 by what it is, the standards page's rule.
OWASP_SOURCE_CATEGORY = 'category'
_OWASP_TOP_PER_CATEGORY = 5

_CLASSIFICATION_MAX, _PREPARED_FOR_MAX, _TITLE_MAX = 120, 200, 300
#: Text taken from a scanner is bounded before it goes into the snapshot.
_DESCRIPTION_MAX, _MITIGATION_MAX, _REFERENCE_MAX, _REFERENCES_MAX = 1800, 1000, 200, 5
#: One code block (a scanner's `<pre>`): lines kept, and the column a longer line is wrapped at.
_CODE_LINES_MAX, _CODE_WIDTH = 24, 96
_CATEGORIES_PRINTED = 50
#: Scanners whose report format has no field for the scanner's own version (Trivy's JSON: no version of itself).
_TOOLS_WITHOUT_VERSION = ('trivy',)
#: Rows of the issues-by-category table; more categories are counted in `more` and left out of the print.
_CATEGORY_ROWS_MAX = 150
_CWE_PREFIX = re.compile(r'^CWE-\d+:\s*')
_CHUNK = 500
#: Logo types xhtml2pdf can draw (it has no SVG or WebP reader).
_LOGO_TYPES = ('image/png', 'image/jpeg', 'image/gif')
_OWASP_2025_TAG = re.compile(r'^OWASP-(A\d{2}):2025$')
_OWASP_2021_TAG = re.compile(r'^OWASP-(A\d{2}):2021$')
_OWASP_API_TAG = re.compile(r'^OWASP-(API\d{1,2}):2023$')
_HTTP_URL = re.compile(r'^https?://[^\s<>"\']+$', re.IGNORECASE)
_PRE_BLOCK = re.compile(r'<pre\b[^>]*>(.*?)</pre>', re.IGNORECASE | re.DOTALL)
#: The caption the Fortify parser writes above its source snippet (`fortify.py:_build_description`).
_CODE_CAPTION = re.compile(r'<h4>\s*Vulnerable Code\s*\((.*?)\)\s*</h4>', re.IGNORECASE | re.DOTALL)
_TAG = re.compile(r'<[^>]+>')


# -- errors ---------------------------------------------------------------------------------------------------------
# `LocalizedError`s: the English text reaches the log and `n_scan_report.error`, `.i18n` is stored for the page.

class ScanReportError(LocalizedError):
    """A report that cannot be made for the scope it was asked for."""


class ScopeTooLarge(ScanReportError):
    """More rows than `SCAN_REPORT_MAX_ROWS`: narrow the scope. Permanent for this scope."""


class NoScanRun(ScanReportError):
    """The scope has no scan run to report on."""


class PdfRenderError(Exception):
    """xhtml2pdf could not draw the document. Deliberately not a `LocalizedError`: it may be transient (memory), so
    the queue retries it."""


#: RPT-02: what the queue raises for a file it could not make, whatever its format (the old name stays for callers).
RenderError = PdfRenderError


def normalize_format(fmt=None):
    """The format a request asks for: `None` is the PDF. Anything outside `AVAILABLE_FORMATS` is an error (a form
    posts fixed values, so a stray one is a hand-made request), not something to guess at."""
    if fmt is None or fmt == '':
        return NativeScanReport.FORMAT_PDF
    fmt = str(fmt).strip().lower()
    if fmt not in AVAILABLE_FORMATS:
        raise ScanReportError(N_('Unknown report format: %(format)s.'), format=fmt[:20])
    return fmt


def row_limit(fmt):
    """The most findings a report of format `fmt` may list: `SCAN_REPORT_MAX_ROWS` for a document, the larger
    `SCAN_REPORT_MAX_ROWS_CSV` for a CSV file."""
    return (SCAN_REPORT_MAX_ROWS_CSV if fmt == NativeScanReport.FORMAT_CSV else
            SCAN_REPORT_TABLE_PDF_FROM_ROWS if fmt == NativeScanReport.FORMAT_DOCX else SCAN_REPORT_MAX_ROWS)


def format_of(scope):
    """The format of the report a scope was made for (`scope.report.format`; the PDF when there is no row yet)."""
    return getattr(getattr(scope, 'report', None), 'format', None) or NativeScanReport.FORMAT_PDF


def too_many_rows(rows, fmt):
    """The refusal of a scope with more than `row_limit(fmt)` findings. A document's refusal names the CSV file as
    the way to get the whole list (RPT-02 K10 (a)), and every refusal is logged once so that the need for a larger
    document can be read from the log."""
    limit = row_limit(fmt)
    logger.info('scan report: a %s of %d findings was refused (limit %d)', fmt, rows, limit)
    if fmt == NativeScanReport.FORMAT_DOCX:
        return ScopeTooLarge(N_('The report would list %(rows)d findings and the Word limit is %(limit)d. Ask for the '
                                'findings as a CSV file (up to %(csv_limit)d), or narrow the scope: one scanner, a '
                                'single run, fewer states or a higher minimum severity.'),
                             rows=rows, limit=limit, csv_limit=SCAN_REPORT_MAX_ROWS_CSV)
    if fmt == NativeScanReport.FORMAT_CSV:
        return ScopeTooLarge(N_('The report would list %(rows)d findings and the limit is %(limit)d. Narrow the '
                                'scope: one scanner, a single run, fewer states or a higher minimum severity.'),
                             rows=rows, limit=limit)
    return ScopeTooLarge(N_('The report would list %(rows)d findings and the PDF limit is %(limit)d. Ask for the '
                            'findings as a CSV file (up to %(csv_limit)d), or narrow the scope: one scanner, a '
                            'single run, fewer states or a higher minimum severity.'),
                         rows=rows, limit=limit, csv_limit=SCAN_REPORT_MAX_ROWS_CSV)


# -- scope ----------------------------------------------------------------------------------------------------------

@dataclass
class ReportScope:
    """What a report covers. `options` are the normalised choices (`normalize_options`); `report` is the queued row,
    when there is one, and supplies the document control section (number, revision, requester)."""
    environment: NativeEnvironment
    project: object
    scan_tool: NativeScanTool | None
    test_import: NativeTestImport | None
    options: dict
    report: NativeScanReport | None = None
    notes: list = field(default_factory=list)

    #: RPT-08: the kind of report this scope is for; `collect_for` and `enqueue` pick their path by it.
    kind = NativeScanReport.KIND_ENVIRONMENT

    @property
    def mode(self):
        return RUN_IMPORT if self.test_import is not None else self.options['run']


def _truthy(value, default):
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes', 'on')
    return bool(value)


def _text(value, limit):
    value = (value or '').strip() if isinstance(value, str) else ''
    return value[:limit]


def normalize_options(options=None, *, language=None):
    """The form's choices as a plain dict, every key present. Unknown states or severities are an error (a form posts
    fixed values, so a stray one is a bug or a hand-made request), not something to guess at."""
    raw = dict(options or {})
    states = raw.get('states')
    if states is None:
        chosen = list(DEFAULT_STATES)
    elif not states:
        # An explicit empty choice is "no state", not "the default": it must not widen into a report of everything.
        raise ScanReportError(N_('Choose at least one finding state.'))
    else:
        if isinstance(states, str):
            states = [states]
        unknown = [s for s in states if s not in STATES]
        if unknown:
            raise ScanReportError(N_('Unknown finding state: %(state)s.'), state=str(unknown[0])[:40])
        chosen = [s for s in STATES if s in states]
    min_severity = raw.get('min_severity') or DEFAULT_MIN_SEVERITY
    if min_severity not in SEVERITIES:
        raise ScanReportError(N_('Unknown minimum severity: %(severity)s.'), severity=str(min_severity)[:40])
    run = raw.get('run') or RUN_LATEST
    if run not in (RUN_LATEST, RUN_IMPORT, RUN_CURRENT):
        raise ScanReportError(N_('Unknown run choice: %(run)s.'), run=str(run)[:40])
    group_by = raw.get('group_by') or GROUP_BY_SEVERITY
    if group_by not in GROUP_BY_CHOICES:
        raise ScanReportError(N_('Unknown grouping: %(group)s.'), group=str(group_by)[:40])
    compliance = _truthy(raw.get('compliance'), False)
    return {
        'run': run,
        'scan_tool_id': raw.get('scan_tool_id'),
        'test_import_id': raw.get('test_import_id'),
        'states': chosen,
        'min_severity': min_severity,
        'detail': _truthy(raw.get('detail'), True),
        'appendix_b': _truthy(raw.get('appendix_b'), False),
        'group_by': group_by,
        # RPT-07: the compliance mapping appendix (off by default, K1) and, inside it, the Turkish regulatory context
        # (K3). The context means nothing without the appendix, so it is never on alone.
        'compliance': compliance,
        'regulatory_context': compliance and _truthy(raw.get('regulatory_context'), False),
        'language': normalize_locale(raw.get('language') or language) or default_locale(),
        'classification': _text(raw.get('classification'), _CLASSIFICATION_MAX),
        'prepared_for': _text(raw.get('prepared_for'), _PREPARED_FOR_MAX),
        'title': _text(raw.get('title'), _TITLE_MAX),
    }


def resolve_scope(environment, scan_tool=None, test_import=None, options=None, report=None, session=None):
    """The scope of a report. Access is the caller's (route) business; this checks only that the pieces belong
    together. A chosen run fixes the scanner stream; `scan_tool` alone narrows to one scanner."""
    s = session if session is not None else db.session
    if environment is None:
        raise ScanReportError(N_('The environment does not exist.'))
    project = environment.product          # NativeEnvironment.product_id, never .engagement
    if project is None:
        raise ScanReportError(N_('This environment is not linked to a project.'))
    if test_import is not None:
        test = test_import.test
        if test is None or test.environment_id != environment.id:
            raise ScanReportError(N_('The chosen scan run does not belong to this environment.'))
        if (test_import.routing or {}).get(NativeTestImport.MOVE_TWIN_KEY) is not None:
            raise ScanReportError(N_('The chosen entry is not a scan run.'))
        if scan_tool is not None and test.scan_tool_id != scan_tool.id:
            raise ScanReportError(N_('The chosen scan run was made by another scanner.'))
        scan_tool = test.scan_tool
    elif scan_tool is not None:
        used = s.query(NativeTest.id).filter(NativeTest.environment_id == environment.id,
                                             NativeTest.scan_tool_id == scan_tool.id).first()
        if used is None:
            raise ScanReportError(N_('This scanner has no scan stream in the environment.'))
    opts = normalize_options(options)
    if test_import is not None:
        opts['run'] = RUN_IMPORT
    elif opts['run'] == RUN_IMPORT:
        raise ScanReportError(N_('A single run was asked for but none was chosen.'))
    opts['scan_tool_id'] = scan_tool.id if scan_tool is not None else None
    opts['test_import_id'] = test_import.id if test_import is not None else None
    return ReportScope(environment=environment, project=project, scan_tool=scan_tool, test_import=test_import,
                       options=opts, report=report)


def scope_for_report(report, session=None):
    """The scope a stored report row asks for: its options with the row's own columns laid over them. What part 3
    calls before `collect`. A project or portfolio report (RPT-08) gets its `PortfolioScope`, read from the
    environments the request froze in `scope_json`."""
    options = dict(report.options or {})
    options.update(language=report.language, classification=report.classification,
                   prepared_for=report.prepared_for, title=report.title)
    kind = report.kind or NativeScanReport.KIND_ENVIRONMENT
    if kind == NativeScanReport.KIND_EVIDENCE_PACK:
        from services import audit_evidence_pack      # AUD-01 part 5: the scope and period the request froze
        return audit_evidence_pack.scope_for_report(report, session=session)
    if kind == NativeScanReport.KIND_DELTA:
        # RPT-06 part 4: a comparison's baseline column and target token; a point that no longer resolves is refused.
        from services import scan_report_delta
        return scan_report_delta.scope_for_delta_report(report, session=session)
    if kind in (NativeScanReport.KIND_PROJECT, NativeScanReport.KIND_PORTFOLIO):
        from services import scan_report_portfolio
        root = report.project if kind == NativeScanReport.KIND_PROJECT else report.portfolio
        return scan_report_portfolio.resolve_portfolio_scope(root, kind, options, report=report, session=session)
    return resolve_scope(report.environment, report.scan_tool, report.test_import, options, report=report,
                         session=session)


# -- reading the database -------------------------------------------------------------------------------------------

def _state_predicates():
    """SQL for each state; they partition the findings that are not duplicates. `open` is the shared robust-active
    filter, so a count here and the dashboard's agree."""
    from services.findings_service import FindingsService
    n = NativeFinding
    return {
        'open': FindingsService._robust_active_filter(),
        'false_positive': n.false_p == True,                                                      # noqa: E712
        'risk_accepted': and_(n.false_p == False, n.risk_accepted == True),                       # noqa: E712
        'out_of_scope': and_(n.false_p == False, n.risk_accepted == False,                       # noqa: E712
                             n.out_of_scope == True),                                            # noqa: E712
        'fixed': and_(n.false_p == False, n.risk_accepted == False, n.out_of_scope == False,     # noqa: E712
                      or_(n.mitigated != None, n.active == False)),                              # noqa: E711,E712
    }


def _state_of(finding):
    """The state of a finding row, by the same rules as `_state_predicates`. None for a duplicate."""
    if finding.duplicate:
        return None
    if finding.false_p:
        return 'false_positive'
    if finding.risk_accepted:
        return 'risk_accepted'
    if finding.out_of_scope:
        return 'out_of_scope'
    if finding.mitigated is not None or not finding.active:
        return 'fixed'
    return 'open'


def _latest_imports(s, tests):
    """{test id: its newest scan import}: one row per test, so a long import history is not read."""
    ids = [t.id for t in tests]
    if not ids:
        return {}
    ranked = (s.query(NativeTestImport.id.label('import_id'),
                      func.row_number().over(partition_by=NativeTestImport.test_id,
                                             order_by=(NativeTestImport.created.desc(),
                                                       NativeTestImport.id.desc())).label('rank'))
              .filter(NativeTestImport.test_id.in_(ids), NativeTestImport.is_scan())
              .subquery())
    imports = (s.query(NativeTestImport).join(ranked, ranked.c.import_id == NativeTestImport.id)
               .filter(ranked.c.rank == 1).all())
    return {i.test_id: i for i in imports}


def _streams(s, scope):
    """[(NativeTest, newest NativeTestImport or None)], the scanner streams the report speaks about, in a fixed
    order. For a chosen run: that run's stream and that run."""
    if scope.test_import is not None:
        return [(scope.test_import.test, scope.test_import)]
    query = (s.query(NativeTest).filter(NativeTest.environment_id == scope.environment.id,
                                        NativeTest.scan_tool_id != None))                         # noqa: E711
    if scope.scan_tool is not None:
        query = query.filter(NativeTest.scan_tool_id == scope.scan_tool.id)
    tests = query.order_by(NativeTest.id).all()
    latest = _latest_imports(s, tests)
    rows = [(t, latest.get(t.id)) for t in tests]
    if scope.mode == RUN_LATEST:
        rows = [(t, i) for t, i in rows if i is not None]
    return rows


def _collapse_streams(pairs, scope):
    """`[(NativeTest, newest NativeTestImport or None, info)]`: one entry per scan stream, for what the report PRINTS
    about the scans. `_streams` has one row per test, and a CI pipeline makes a new test for every run, so a stream
    scanned fifteen times would print fifteen times. The stream is the application's own (`scan_stream_service.
    StreamKey`: scanner, test title, service, branch or tag); its entry is its newest run. `info` says how many runs of
    the stream the report covers (`runs`), the first one's scan date (`first_scan`), and whether the stream is OLDER
    (`older`, with `newer_scan`, the newest run of the same scanner): no run for more than
    `scan_stream_service.DEFAULT_STALE_DAYS` while its scanner kept running under another title or service, the
    rule that makes the application call a stream an orphan. Branches of one title and service count as one for that
    test, as there. The report still lists such a stream's findings; it only says the stream is not a current scan.
    A single chosen run is one stream and is never marked. The findings the report covers are unchanged: they are
    `_finding_ids_query`'s, from `_streams`."""
    from services.scan_stream_service import DEFAULT_STALE_DAYS
    if scope.test_import is not None:
        return [(t, i, {'runs': 1, 'first_scan': _iso(t.scan_date), 'older': False, 'newer_scan': None})
                for t, i in pairs]

    def stamp(test, run):
        return (run.created if run is not None and run.created else test.created) or datetime.min

    groups = {}
    for test, run in pairs:
        groups.setdefault((test.scan_tool_id, test.title, test.service, test.branch_tag), []).append((test, run))
    chosen = []
    for key, members in groups.items():
        test, run = max(members, key=lambda m: (stamp(*m), m[0].id))
        scan_days = [m[0].scan_date for m in members if m[0].scan_date]
        chosen.append((key, test, run, {'runs': len(members), 'first_scan': _iso(min(scan_days)) if scan_days else None,
                                        'older': False, 'newer_scan': None}))
    newest_of_tool, newest_of_logical = {}, {}
    for key, test, run, _info in chosen:
        when = stamp(test, run)
        newest_of_tool[key[0]] = max(newest_of_tool.get(key[0], when), when)
        logical = (key[0], key[1], key[2])
        newest_of_logical[logical] = max(newest_of_logical.get(logical, when), when)
    for key, test, run, info in chosen:
        reference = newest_of_tool[key[0]]
        own = newest_of_logical[(key[0], key[1], key[2])]
        if (reference - own).days > DEFAULT_STALE_DAYS:
            info['older'] = True
            info['newer_scan'] = _iso(reference.date())
    chosen.sort(key=lambda c: (c[3]['older'], c[1].id))
    return [(test, run, info) for _key, test, run, info in chosen]


def _finding_ids_query(s, scope, streams):
    n = NativeFinding
    predicates = _state_predicates()
    conditions = [n.duplicate == False, n.under_review == False,                               # noqa: E712
                  or_(*[predicates[k] for k in scope.options['states']])]
    if scope.options['min_severity'] != SEVERITIES[-1]:
        conditions.append(n.severity.in_(SEVERITIES[:SEVERITIES.index(scope.options['min_severity']) + 1]))
    if scope.mode == RUN_CURRENT:
        query = (s.query(n.id).join(NativeTest, n.test_id == NativeTest.id)
                 .filter(NativeTest.environment_id == scope.environment.id))
        if scope.scan_tool is not None:
            query = query.filter(NativeTest.scan_tool_id == scope.scan_tool.id)
    else:
        import_ids = [i.id for _t, i in streams if i is not None]
        obs = NativeFindingObservation
        query = (s.query(n.id).join(obs, obs.finding_id == n.id)
                 .filter(obs.test_import_id.in_(import_ids or [-1]), obs.environment_id == scope.environment.id))
    return query.filter(*conditions).distinct()


def runs_without_scan_metadata(report, session=None):
    """How many of the scan runs this report speaks about carry no `scan_metadata` (imports made before the parsers
    recorded it, CI uploads among them; RPT-02 part 4 reads it afterwards only for manual scans whose receipt is kept,
    and a document holding only its markers still counts as none: `scan_meta.recorded`). The report prints "Not
    recorded" for their scan details and the report page says why. A stream with no run at all is not counted: that is
    no scan, not an old one. 0 when the scope cannot be resolved (the page then simply shows no notice)."""
    s = session if session is not None else db.session
    try:
        scope = scope_for_report(report, session=s)
    except ScanReportError:
        return 0
    if scope.kind == NativeScanReport.KIND_DELTA:
        from services import scan_report_delta     # RPT-06 part 4: the runs of both points
        return scan_report_delta.runs_without_metadata(scope, session=s)
    if scope.kind != NativeScanReport.KIND_ENVIRONMENT:
        return 0            # RPT-08: a project or portfolio report prints no per-stream scan details
    return sum(1 for _test, run, _info in _collapse_streams(_streams(s, scope), scope)
               if run is not None and not scan_meta.recorded(run.scan_metadata))


def count_rows(scope, session=None):
    """How many findings the finding table would hold. `enqueue` refuses above `SCAN_REPORT_MAX_ROWS`."""
    s = session if session is not None else db.session
    streams = _streams(s, scope)
    if scope.mode != RUN_CURRENT and not streams:
        return 0
    return s.query(func.count()).select_from(_finding_ids_query(s, scope, streams).subquery()).scalar() or 0


def _chunks(values, size=_CHUNK):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


def _plain(value, limit):
    """Scanner text as plain text: tags stripped, entities decoded, paragraphs kept, bounded. It is data from a CI
    upload, so it is never passed on as markup (the template escapes it)."""
    if not value:
        return []
    from utils.sanitizer import sanitize_text
    text = html.unescape(sanitize_text(str(value)) or '')
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    text = ''.join(ch for ch in text if ch == '\n' or ch == '\t' or ch >= ' ')
    clipped = len(text) > limit
    text = text[:limit].rstrip()
    paragraphs = [' '.join(p.split()) for p in re.split(r'\n\s*\n|\n', text)]
    paragraphs = [p for p in paragraphs if p]
    if clipped and paragraphs:
        paragraphs[-1] += ' …'
    return paragraphs


def _code_lines(inner):
    """The lines of a scanner's `<pre>` block as the PDF prints them: tags inside it dropped, entities decoded,
    tabs expanded, a line longer than `_CODE_WIDTH` wrapped (the continuation indented), at most `_CODE_LINES_MAX`
    lines and a final `…` when there were more. Whitespace inside a line is kept: it is code."""
    text = html.unescape(_TAG.sub('', inner or '')).replace('\r\n', '\n').replace('\r', '\n').expandtabs(4)
    text = ''.join(ch for ch in text if ch == '\n' or ch >= ' ')
    raw = [line.rstrip() for line in text.split('\n')]
    while raw and not raw[0]:
        raw.pop(0)
    while raw and not raw[-1]:
        raw.pop()
    lines = []
    for line in raw:
        head, rest = line[:_CODE_WIDTH], line[_CODE_WIDTH:]
        lines.append(head)
        while rest:
            lines.append('    ' + rest[:_CODE_WIDTH - 4])
            rest = rest[_CODE_WIDTH - 4:]
    if len(lines) > _CODE_LINES_MAX:
        lines = lines[:_CODE_LINES_MAX] + ['…']
    return lines


def _segments(value, limit):
    """Scanner text as the segments the PDF prints, in order: `{'kind': 'p', 'text': ...}` for a paragraph of plain
    text (as `_plain` makes it) and `{'kind': 'code', 'caption': ..., 'lines': [...]}` for each `<pre>` block the
    scanner wrote (Fortify's "Vulnerable Code" snippet, whose caption names the file and line). `limit` bounds the
    prose; a code block is bounded by `_code_lines`. Nothing here is markup: the template escapes every string."""
    if not value:
        return []
    raw = str(value)
    out, pos, budget = [], 0, limit

    def prose(chunk):
        nonlocal budget
        if budget <= 0:
            return
        paragraphs = _plain(chunk, budget)
        budget -= sum(len(p) for p in paragraphs)
        out.extend({'kind': 'p', 'text': p} for p in paragraphs)

    for match in _PRE_BLOCK.finditer(raw):
        before = raw[pos:match.start()]
        caption = None
        cap = _CODE_CAPTION.search(before)
        if cap:
            caption = html.unescape(_TAG.sub('', cap.group(1))).strip() or None
            before = before[:cap.start()] + before[cap.end():]
        prose(before)
        lines = _code_lines(match.group(1))
        if lines:
            out.append({'kind': 'code', 'caption': caption, 'lines': lines})
        pos = match.end()
    prose(raw[pos:])
    return out


def _person_name(user):
    if user is None:
        return None
    from utils.display_name import resolve_display_name
    return resolve_display_name(given_name=user.first_name, family_name=user.last_name, username=user.username,
                                email=user.email)


def _iso(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value.replace(microsecond=0).isoformat()
    return value.isoformat()


def _cwe_label(value):
    """`79` and `CWE-79` are both stored: print `CWE-79`."""
    value = (value or '').strip()
    if not value:
        return None
    return f'CWE-{value}' if value.isdigit() else value


def _location(finding, dast_uri=None):
    if finding.file_path:
        return finding.file_path
    if finding.component_name:
        return finding.component_name
    return dast_uri or None


def _intel_map(s, findings):
    """{CVE: (epss, kev)} from `NativeVulnIntel` for the CVEs of `findings` (the effective CVE, ADV-12)."""
    from services.advisory_identity import effective_cve
    cves = {(effective_cve(f) or '').strip().upper() for f in findings}
    cves.discard('')
    found = {}
    for part in _chunks(sorted(cves)):
        for row in s.query(NativeVulnIntel).filter(NativeVulnIntel.cve.in_(part)).all():
            found[row.cve.upper()] = (row.epss_score, bool(row.kev_listed))
    return found


def _risk_acceptances(s, finding_ids):
    """{finding id: the approved acceptance now covering it}: approver name and role, approval and end dates (K6)."""
    from models.dashboard import User
    out = {}
    for part in _chunks(finding_ids):
        rows = (s.query(NativeRiskAcceptanceFinding.finding_id, NativeRiskAcceptance, NativeAppUser)
                .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id)
                .outerjoin(NativeAppUser, NativeAppUser.id == NativeRiskAcceptance.approved_by_id)
                .filter(NativeRiskAcceptanceFinding.finding_id.in_(part), NativeRiskAcceptance.status == 'approved')
                .order_by(NativeRiskAcceptance.approved_at.desc(), NativeRiskAcceptance.id.desc()).all())
        for finding_id, ra, approver in rows:
            if finding_id in out:
                continue
            role = None
            if approver is not None and approver.email:
                role = (s.query(User.role).filter(func.lower(User.email) == approver.email.lower()).scalar())
            out[finding_id] = {
                'name': ra.name,
                'approved_by': _person_name(approver),
                'approver_role': role,
                'approved_at': _iso(ra.approved_at.date() if ra.approved_at else None),
                'expires': _iso(ra.expiration_date),
                'origin': ra.origin,
            }
    return out


def _false_positives(s, finding_ids):
    """{finding id: the live false-positive decision}: its justification as written, when it was decided."""
    from services.findings_service import FindingsService
    out = {}
    for part in _chunks(finding_ids):
        for finding_id, decisions in FindingsService(s).false_positive_decisions(part).items():
            if decisions:
                first = decisions[0]         # newest first
                out[finding_id] = {'justification': _plain(first['justification'], _DESCRIPTION_MAX),
                                   'decided_at': (first['decided_at'] or '')[:10] or None,
                                   'review_due': first['review_due']}
    return out


def _fortify_details(s, fortify_ids, tool_names):
    """{finding id: Fortify's priority detail}. `scanner_evidence` is deferred, so it is read only for these ids."""
    from services.fortify_filter_service import fortify_priority_detail
    out = {}
    for part in _chunks(fortify_ids):
        for finding_id, evidence in (s.query(NativeFinding.id, NativeFinding.scanner_evidence)
                                     .filter(NativeFinding.id.in_(part)).all()):
            out[finding_id] = fortify_priority_detail(tool_names[finding_id], evidence)
    return out


def owasp_2025_codes(tags, cwe):
    """`([codes], source)`: the OWASP Top 10 2025 categories of a finding, lowest code first, and where they came
    from. In order: a dependency finding (an SCA library or OS package, by its `sca` / `os-package` tag) is
    A03:2025 Software Supply Chain Failures (`'category'`), the one rule `FindingsService.is_dependency_tags` and the
    standards page share, so the report and that page never disagree; else the finding's own `OWASP-Axx:2025` tags
    (`'tag'`); else its 2021 tags translated to their 2025 categories (`'edition'`; 2021 itself is never printed);
    else the CWE's 2025 mapping (`'cwe'`, `standards_data.CWE_TO_OWASP_2025`, the mapping `TaxonomyService.resolve`
    falls back to); else `([], None)`. The first code is the category the finding is counted under."""
    from services.findings_service import FindingsService
    from services.standards_data import OWASP_TOP_10_2025, get_owasp_tags_for_cwe, owasp_2021_to_2025
    tags = [t for t in (tags or []) if isinstance(t, str)]
    if FindingsService.is_dependency_tags(tags):
        return [FindingsService.DEPENDENCY_OWASP_CODE], OWASP_SOURCE_CATEGORY
    codes = {m.group(1) for t in tags for m in [_OWASP_2025_TAG.match(t)] if m and m.group(1) in OWASP_TOP_10_2025}
    if codes:
        return sorted(codes), OWASP_SOURCE_TAG
    codes = {c for t in tags for m in [_OWASP_2021_TAG.match(t)] if m for c in [owasp_2021_to_2025(m.group(1))] if c}
    if codes:
        return sorted(codes), OWASP_SOURCE_EDITION
    codes = {m.group(1) for t in get_owasp_tags_for_cwe(cwe) for m in [_OWASP_2025_TAG.match(t)] if m}
    if codes:
        return sorted(codes), OWASP_SOURCE_CWE
    return [], None


def _owasp_api_codes(tags):
    """The `OWASP-APIn:2023` categories a finding carries, in catalogue order."""
    found = {m.group(1) for t in (tags or []) if isinstance(t, str) for m in [_OWASP_API_TAG.match(t)] if m}
    return [c for c in OWASP_API_CODES if c in found]


def _scan_dates(s, import_ids):
    """{import id: the newest scan date its observations carry}."""
    if not import_ids:
        return {}
    rows = (s.query(NativeFindingObservation.test_import_id, func.max(NativeFindingObservation.scan_date))
            .filter(NativeFindingObservation.test_import_id.in_(import_ids))
            .group_by(NativeFindingObservation.test_import_id).all())
    return {i: d for i, d in rows}


def _manual_scan_info(s, import_ids):
    """{import id: what a manual scan job recorded about the run (scanner/ruleset/database versions, commit)}."""
    if not import_ids:
        return {}
    from models.manual_scan import ManualScanJob, ManualScanReport, ManualScanTask
    rows = (s.query(ManualScanReport.result_test_import_id, ManualScanTask, ManualScanJob)
            .join(ManualScanTask, ManualScanTask.id == ManualScanReport.task_id)
            .join(ManualScanJob, ManualScanJob.id == ManualScanTask.job_id)
            .filter(ManualScanReport.result_test_import_id.in_(import_ids)).all())
    out = {}
    for import_id, task, job in rows:
        out[import_id] = {'scanner_version': task.scanner_version, 'ruleset_version': task.ruleset_version,
                          'database_version': task.db_version, 'image_digest': task.image_digest,
                          'ref': getattr(job, 'ref', None), 'commit_sha': getattr(job, 'commit_sha', None)}
    return out


def _importer(ti):
    """Who or what made the import, as the import recorded it. A token is named by its prefix, never its secret."""
    if ti.initiator_type == 'api_token' or (ti.api_token_prefix and not ti.initiator_name):
        return {'type': 'api_token', 'token_prefix': ti.api_token_prefix, 'name': ti.executor_name}
    return {'type': ti.initiator_type or None, 'name': ti.initiator_name or ti.executor_name, 'token_prefix': None}


def _scan_host(machine):
    """`{'hostname', 'platform'}` of the machine a scan ran on, or None. Only these two keys are ever taken, so a user
    name that some parser stored beside them cannot reach a report (K7: the host is printed, the user never)."""
    if not isinstance(machine, dict):
        return None
    host = {key: str(machine[key]).strip()[:120] for key in ('hostname', 'platform')
            if machine.get(key) is not None and str(machine[key]).strip()}
    return host or None


#: The longest scan detail the PDF prints in one key/value row (RPT-01-F3). A row cannot be split across pages, so a
#: value of thousands of characters (a source root, a build label, a list of paths) would fail the whole render. The
#: stored value and the fingerprint are untouched: this is applied when the page is drawn.
_META_TEXT_PRINTED = 400
_META_ITEM_PRINTED = 160
_COMMAND_LINE_PRINTED = 4000


def scanner_summary(streams):
    """The cover's Scanner line: `['Trivy Scan 0.58.1', 'Dependency Check Scan']`, each distinct scanner once, in the
    order its first stream is printed (current streams before older ones), with the version the newest of its streams
    records (`tool_version`, else a manual scan's `scanner_version`). A scanner whose version nobody recorded is named
    without one, never with a blank. `streams` are the view's, one per scan stream, so a scanner scanned fifteen times
    still appears once."""
    order, versions = [], {}
    for st in streams:
        tool = st.get('tool')
        if not tool:
            continue
        if tool not in versions:
            order.append(tool)
            versions[tool] = None
        version = ((st.get('meta') or {}).get('tool_version')
                   or (st.get('manual_scan') or {}).get('scanner_version'))
        if version and versions[tool] is None:
            versions[tool] = str(version)
    return [f'{tool} {versions[tool]}' if versions[tool] else tool for tool in order]


def _printable_meta(meta):
    """`meta` as the page may print it: every text cut to `_META_TEXT_PRINTED` characters (`_META_ITEM_PRINTED` inside
    the rule pack and data source lists, the command line `_COMMAND_LINE_PRINTED` in all, its credentials masked) with
    a closing `…`. Numbers
    and other values pass through, and so do the warnings: each is a paragraph of its own, which can break across pages."""
    def cut(value, limit):
        if isinstance(value, str) and len(value) > limit:
            return value[:limit - 1].rstrip() + '…'
        return value

    out = {}
    for key, value in meta.items():
        if key == 'command_line' and isinstance(value, list):
            # Review 086 O1: credentials are masked again on paper, so a command line stored before the masking
            # rule was widened prints masked too (the stored value and the snapshot hash stay as they are).
            from services.parsers.scan_meta import redact_arguments
            value = redact_arguments(value)
            # One block in one cell: the arguments are kept in order until the block would pass its limit.
            kept, size = [], 0
            for arg in value:
                arg = cut(arg, _META_ITEM_PRINTED)
                size += len(str(arg)) + 1
                if size > _COMMAND_LINE_PRINTED:
                    kept.append('…')
                    break
                kept.append(arg)
            out[key] = kept
        elif key == 'warnings':
            out[key] = value
        elif isinstance(value, list):
            out[key] = [{k: cut(v, _META_ITEM_PRINTED) for k, v in item.items()} if isinstance(item, dict)
                        else cut(item, _META_ITEM_PRINTED) for item in value]
        elif isinstance(value, dict):
            out[key] = {k: cut(v, _META_ITEM_PRINTED) for k, v in value.items()}
        else:
            out[key] = cut(value, _META_TEXT_PRINTED)
    return out


def _scan_metadata(meta, appendix_b):
    """The stored `scan_metadata` as the report may show it: the scan host as `scan_host` (name and platform; never
    a user name, K7), and the command line and warnings only when Appendix B was asked for. Lists are bounded for the
    printed document."""
    if not isinstance(meta, dict):
        return None
    keep = {k: v for k, v in meta.items() if k not in ('machine', 'command_line', 'warnings')}
    host = _scan_host(meta.get('machine'))
    if host:
        keep['scan_host'] = host
    if appendix_b:
        for key in ('command_line', 'warnings'):
            if meta.get(key):
                keep[key] = meta[key]
    categories = keep.get('filtered_categories')
    if isinstance(categories, list):
        keep['filtered_categories_total'] = len(categories)
        keep['filtered_categories'] = [str(c)[:120] for c in categories[:_CATEGORIES_PRINTED]]
    return keep


def _stream_row(test, ti, scan_dates, manual, appendix_b, info=None):
    # Schema 5: with `info` (an environment report's streams, `_collapse_streams`) the runs of this stream the report
    # covers, the first one's scan date, and whether the stream is an older one (no run for more than the stale window
    # while its scanner kept scanning). The comparison report's streams stay as they were.
    extra = {} if info is None else {'runs': info['runs'], 'first_scan': info['first_scan'],
                                     'older': bool(info['older']), 'newer_scan': info['newer_scan']}
    return {
        **extra,
        'tool': test.scan_tool.name if test.scan_tool else None,
        'category': test.scan_tool.category if test.scan_tool else None,
        'test_title': test.title, 'service': test.service, 'branch_tag': test.branch_tag,
        'commit_hash': test.commit_hash, 'build_id': test.build_id, 'version': test.version,
        'scan_date': _iso(scan_dates.get(ti.id) or test.scan_date) if ti is not None else _iso(test.scan_date),
        'import': None if ti is None else {
            'id': ti.id, 'imported_at': _iso(ti.created), 'status': ti.status,
            'findings_parsed': ti.findings_parsed, 'findings_new': ti.findings_new,
            'findings_closed': ti.findings_closed, 'findings_reactivated': ti.findings_reactivated,
            'channel': ti.import_channel, 'importer': _importer(ti), 'artifact_sha256': ti.artifact_hash,
            'diagnostics': (ti.diagnostics or '')[:300] or None,
        },
        'scan_metadata': _scan_metadata(ti.scan_metadata, appendix_b) if ti is not None else None,
        'manual_scan': manual.get(ti.id) if ti is not None else None,
    }


_LIGHT = ('id', 'test_id', 'title', 'severity', 'active', 'mitigated', 'false_p', 'risk_accepted', 'out_of_scope',
          'duplicate', 'date', 'created', 'file_path', 'line', 'component_name', 'component_version', 'cve',
          'resolved_cve', 'advisory_id', 'cwe', 'cvssv3_score', 'unique_id_from_tool', 'tags', 'priority',
          'risk_level', 'dast_evidence')


def _sort_key(row):
    return (_SEVERITY_RANK.get(row['severity'], len(SEVERITIES)), (row['title'] or '').lower(),
            row['location'] or '', row['line'] or 0, row['id'])


def rows_for_ids(s, ids, *, light=True, compliance=False):
    """The finding table's rows for the finding ids `ids`, most severe first (`_sort_key`): the one row builder.
    `collect_rows` calls it for the ids a scope holds; the comparison report (`services/scan_report_delta.py`, RPT-06)
    for the ids its two points hold. Reads the findings by `_LIGHT` columns only, the live threat intel and the OWASP
    2025 category; a row's state is its state now (`_state_of`), and a duplicate is skipped. `light` as in
    `collect_rows`; `compliance` adds each row's compliance mapping (RPT-07). `enrich_rows` adds the rest."""
    from services.advisory_identity import effective_cve
    from services.fortify_filter_service import _category as fortify_category
    from services.fortify_filter_service import fortify_instance_id, is_fortify_tool

    findings = []
    for part in _chunks(ids):
        findings += (s.query(NativeFinding).options(load_only(*[getattr(NativeFinding, c) for c in _LIGHT]))
                     .filter(NativeFinding.id.in_(part)).all())
    test_ids = {f.test_id for f in findings}
    tests = {t.id: t for t in s.query(NativeTest).filter(NativeTest.id.in_(test_ids or [-1])).all()}
    tool_names = {f.id: (tests[f.test_id].scan_tool.name if tests[f.test_id].scan_tool else None)
                  for f in findings}
    intel = _intel_map(s, findings)

    rows = []
    for f in findings:
        state = _state_of(f)
        if state is None:
            continue
        cve = (effective_cve(f) or '').strip() or None
        epss, kev = intel.get((cve or '').upper(), (None, False))
        tool = tool_names[f.id]
        category = None
        if is_fortify_tool(tool):
            category = fortify_category(f)
        uri = ((f.dast_evidence or {}).get('uri') if isinstance(f.dast_evidence, dict) else None)
        tags = [t for t in (f.tags or []) if isinstance(t, str)]
        owasp, owasp_source = owasp_2025_codes(tags, f.cwe)
        row_compliance = (map_finding(owasp=owasp, tags=tags, cve=cve, state=state, severity=f.severity, kev=kev)
                          if compliance else None)
        row = {
            'id': f.id, 'title': f.title, 'category': category, 'severity': f.severity, 'state': state,
            'tool': tool, 'location': _location(f, uri), 'line': f.line,
            'component': f.component_name, 'component_version': f.component_version,
            'cwe': _cwe_label(f.cwe), 'cve': cve, 'cvss': f.cvssv3_score, 'kev': kev, 'epss': epss,
            'priority': f.priority, 'risk_level': f.risk_level,
            'first_seen': _iso(f.date or (f.created.date() if f.created else None)),
            'closed_on': _iso(f.mitigated.date()) if f.mitigated else None,
            'tags': tags[:30],
            'owasp_2025': owasp, 'owasp_2025_source': owasp_source, 'owasp_api': _owasp_api_codes(tags),
            'scanner_id': fortify_instance_id(tool, f.unique_id_from_tool),
        }
        if not light:
            row.update({'fortify': None, 'fortify_note': False, 'risk_acceptance': None, 'false_positive': None})
        if row_compliance is not None:
            row['compliance'] = row_compliance
        rows.append(row)
    rows.sort(key=_sort_key)
    return rows


def collect_rows(scope, s, *, light=True, streams=None, max_rows=None):
    """The first half of `collect` (RPT-08): `(streams, rows)` for one environment scope, rows sorted most severe first.

    Reads the finding ids the scope holds, the findings by `_LIGHT` columns only, the live threat intel and the
    OWASP 2025 category, and builds each row's own fields (state, location, KEV/EPSS, tags, the compliance mapping when
    asked for). What needs more queries (a person's risk acceptance or false-positive decision, Fortify's folder, the
    scanner's description text) is `enrich_rows`'s. `light=False` gives the full row shape, with those four keys
    (`fortify`, `fortify_note`, `risk_acceptance`, `false_positive`) present as placeholders for `enrich_rows` to fill;
    `light=True` leaves them out, which is what the portfolio collector keeps in memory for thousands of rows.
    `max_rows` is the cap (None: the limit of the scope's report format, `row_limit`, read when called). Raises
    `ScopeTooLarge` above it and `NoScanRun` when a run scope has no run. `streams` may be passed when the caller has
    read them already.
    """
    opts = scope.options
    max_rows = row_limit(format_of(scope)) if max_rows is None else max_rows
    with s.no_autoflush:
        if streams is None:
            streams = _streams(s, scope)
        if scope.mode != RUN_CURRENT and not streams:
            raise NoScanRun(N_('No scan run was found for this scope.'))
        ids_query = _finding_ids_query(s, scope, streams)
        ids = [row[0] for row in ids_query.order_by(NativeFinding.id).all()]
        if len(ids) > max_rows:
            if max_rows in (SCAN_REPORT_MAX_ROWS, SCAN_REPORT_MAX_ROWS_CSV, SCAN_REPORT_TABLE_PDF_FROM_ROWS):
                scope_format = format_of(scope)
                raise too_many_rows(len(ids), scope_format)
            raise ScopeTooLarge(N_('The report would list %(rows)d findings and the limit is %(limit)d. Narrow the '
                                   'scope: one scanner, a single run, fewer states or a higher minimum severity.'),
                                rows=len(ids), limit=max_rows)

        rows = rows_for_ids(s, ids, light=light, compliance=bool(opts.get('compliance')))
    return streams, rows


def finding_texts(s, ids):
    """{finding id: the detail section's text} for `ids`: description and recommendation as segments, the http(s)
    references. `enrich_rows` reads it for the first rows; the comparison report for its new and changed findings."""
    found = {}
    for part in _chunks(ids):
        for fid, description, mitigation, refs in (
                s.query(NativeFinding.id, NativeFinding.description, NativeFinding.mitigation,
                        NativeFinding.refs).filter(NativeFinding.id.in_(part)).all()):
            links = [u for u in re.split(r'[\s,]+', refs or '') if _HTTP_URL.match(u)]
            from utils.helpers import fill_fixed_version_placeholder
            # An NVD text's unfilled `[FIXED_VERSION]` is filled from the finding's own fix or its sentence dropped,
            # as on the finding page; the stored text is untouched.
            found[fid] = {'description': _segments(fill_fixed_version_placeholder(description, mitigation),
                                                   _DESCRIPTION_MAX),
                          'recommendation': _segments(fill_fixed_version_placeholder(mitigation), _MITIGATION_MAX),
                          'references': [u[:_REFERENCE_MAX] for u in links[:_REFERENCES_MAX]]}
    return found


def enrich_rows(s, rows, *, texts=False, text_limit=None):
    """The second half of `collect` (RPT-08): what costs a query per kind of decision, added to `rows` in place.

    The approved risk acceptance behind a `risk_accepted` row, the false-positive decision behind a `false_positive`
    row, Fortify's priority detail (`fortify`, `fortify_note`) and, with `texts`, the description, recommendation and
    references of the first `text_limit` rows as given (`row['text']`; None: `SCAN_REPORT_MAX_DETAILED`, read when
    called). Returns the ids that got a text, in order.
    A row needs only what `collect_rows` put in it, so the portfolio collector can enrich the few rows it keeps."""
    from services.fortify_filter_service import is_fortify_tool

    text_limit = SCAN_REPORT_MAX_DETAILED if text_limit is None else text_limit
    with s.no_autoflush:
        accepted = _risk_acceptances(s, [r['id'] for r in rows if r['state'] == 'risk_accepted'])
        dismissed = _false_positives(s, [r['id'] for r in rows if r['state'] == 'false_positive'])
        fortify_ids = [r['id'] for r in rows if is_fortify_tool(r['tool'])]
        fortify = _fortify_details(s, fortify_ids, {r['id']: r['tool'] for r in rows})
        for r in rows:
            detail = fortify.get(r['id'])
            r['fortify'] = ({'folder': detail['priority'], 'source': detail['source'],
                             'impact': detail['impact'], 'likelihood': detail['likelihood']}
                            if detail else None)
            r['fortify_note'] = bool(is_fortify_tool(r['tool']) and (detail is None or detail['source'] != 'priority_order'
                                                                     or detail['priority'] != r['severity']))
            r['risk_acceptance'] = accepted.get(r['id']) if r['state'] == 'risk_accepted' else None
            r['false_positive'] = dismissed.get(r['id']) if r['state'] == 'false_positive' else None

        detailed = []
        if texts:
            detailed = [r['id'] for r in rows[:text_limit]]
            found = finding_texts(s, detailed)
            for r in rows:
                if r['id'] in found:
                    r['text'] = found[r['id']]
    return detailed


def collect(scope, session=None):
    """Everything the report prints, as one JSON-safe dict that does not depend on the language.

    Raises `ScopeTooLarge` above `SCAN_REPORT_MAX_ROWS` (the scope may have grown since the request) and `NoScanRun`
    when a run scope has no run. `data['document']` (number, revision, requester, time) is the only part that is
    not scope data; `snapshot_hash` leaves it out, so the same scope gives the same hash whenever it is read.
    RPT-08: `collect_rows` then `enrich_rows`; this is the environment report. `collect_for` picks the collector by
    the scope's kind.

    RPT-02: a CSV report (`scope.report.format`) lists up to `SCAN_REPORT_MAX_ROWS_CSV` findings and, with the detail
    section on, carries the description, recommendation and references of every row, not of the first
    `SCAN_REPORT_MAX_DETAILED` only (K3 (a)). That makes its data, and so its snapshot hash, differ from the PDF's of
    the same scope; the report page says which hash belongs to which file.
    """
    from utils.helpers import get_app_version

    s = session if session is not None else db.session
    opts = scope.options
    fmt = format_of(scope)
    with s.no_autoflush:
        streams, rows = collect_rows(scope, s, light=False)
        detailed = enrich_rows(s, rows, texts=opts['detail'],
                               text_limit=len(rows) if fmt == NativeScanReport.FORMAT_CSV else None)
        import_ids = [i.id for _t, i in streams if i is not None]
        counts = _counts(rows)
        counts['new_in_run'] = _new_in_run(s, scope, import_ids, rows)
        counts['new_runs'] = len(import_ids)

        dates = _scan_dates(s, import_ids)
        manual = _manual_scan_info(s, import_ids)
        stream_rows = [_stream_row(t, i, dates, manual, opts['appendix_b'], info)
                       for t, i, info in _collapse_streams(streams, scope)]
        scan_dates = sorted(r['scan_date'] for r in stream_rows if r['scan_date'])

        env = scope.environment
        data = {
            'schema': SNAPSHOT_SCHEMA,
            'scope': {
                'product': scope.project.product.name if scope.project.product else None,
                'project': scope.project.name,
                'environment': env.name, 'environment_type': env.type, 'environment_id': env.id,
                'scm_uri': env.source_code_management_uri,
                'scanner': scope.scan_tool.name if scope.scan_tool else None,
                'mode': scope.mode,
                'scan_date_from': scan_dates[0] if scan_dates else None,
                'scan_date_to': scan_dates[-1] if scan_dates else None,
            },
            'options': {k: opts[k] for k in ('run', 'states', 'min_severity', 'detail', 'appendix_b', 'group_by',
                                             'compliance', 'regulatory_context')},
            'streams': stream_rows,
            'counts': counts,
            'categories': _category_section(rows),
            'owasp': _owasp_section(rows),
            'standards': _standards(rows),
            'findings': rows,
            'detailed': {'shown': len(detailed), 'total': len(rows)} if opts['detail'] else None,
        }
        if opts.get('compliance'):
            data['compliance'] = _compliance_section(rows, opts)
        data['scope_statement'] = scan_report_audit.collect_scope_statement(s, [env], {env.id: stream_rows})
        data['document'] = _document(scope, get_app_version())
    return data


def collect_for(scope, session=None):
    """`collect` for the kind of scope: an environment report (`ReportScope`) or a project or portfolio report
    (`scan_report_portfolio.PortfolioScope`, RPT-08), or a comparison (`scan_report_delta.DeltaScope`, RPT-06). What
    the queue calls once it knows the report's kind. AUD-01 part 5: an audit evidence pack (`PackScope`)."""
    if getattr(scope, 'kind', None) == NativeScanReport.KIND_EVIDENCE_PACK:
        from services import audit_evidence_pack
        return audit_evidence_pack.collect_for_scope(scope, session=session)
    if getattr(scope, 'kind', None) == NativeScanReport.KIND_DELTA:
        from services import scan_report_delta           # RPT-06 part 4: a comparison
        return scan_report_delta.collect_delta(scope, session=session)
    if getattr(scope, 'kind', NativeScanReport.KIND_ENVIRONMENT) in (NativeScanReport.KIND_PROJECT,
                                                                     NativeScanReport.KIND_PORTFOLIO):
        from services import scan_report_portfolio
        return scan_report_portfolio.collect_portfolio(scope, session=session)
    return collect(scope, session=session)


def _counts(rows):
    by_severity = {sev: 0 for sev in SEVERITIES}
    by_state = {state: 0 for state in STATES}
    matrix = {sev: {state: 0 for state in STATES} for sev in SEVERITIES}
    folders = {sev: 0 for sev in SEVERITIES}
    fortify_rows = 0
    kev_open = 0
    for r in rows:
        sev = r['severity'] if r['severity'] in by_severity else 'Info'
        by_severity[sev] += 1
        by_state[r['state']] += 1
        matrix[sev][r['state']] += 1
        if r['state'] == 'open' and r['kev']:
            kev_open += 1
        fortify = r.get('fortify')           # absent on a light row (`collect_rows(light=True)`)
        if fortify is not None and fortify['folder'] in folders:
            folders[fortify['folder']] += 1
        if fortify is not None or (r['tool'] and 'fortify' in r['tool'].lower()):
            fortify_rows += 1
    return {'total': len(rows), 'by_severity': by_severity, 'by_state': by_state, 'matrix': matrix,
            'fortify_folders': folders if fortify_rows else None, 'kev_open': kev_open}


def _new_in_run(s, scope, import_ids, rows):
    """How many of the listed findings were first reported by the run(s) the report covers (RPT-05): the findings
    whose observation in that import has the outcome `new`. None when the scope is no run (the current state of the
    environment has no "this run"). The rows are the report's own, so a state or severity filter narrows it too."""
    if scope.mode == RUN_CURRENT or not import_ids:
        return None
    obs = NativeFindingObservation
    new_ids = set()
    for part in _chunks([r['id'] for r in rows]):
        new_ids.update(row[0] for row in s.query(obs.finding_id)
                       .filter(obs.test_import_id.in_(import_ids), obs.finding_id.in_(part),
                               obs.outcome == 'new').all())
    return len(new_ids)


def _category_label(category):
    """A scanner category without the `CWE-n:` prefix the Fortify parser puts in a title (`CWE-79: Cross-Site
    Scripting` is the category `Cross-Site Scripting`)."""
    return _CWE_PREFIX.sub('', (category or '').strip()).strip()


def _category_section(rows):
    """Issues by category (Fortify's "Issue Breakdown by Category"): for each category the scanner names, the
    findings by severity (open and all). Only findings that carry a category are counted (today Fortify's; other
    scanners name a rule or a package, which is not a category), the others are `uncategorised`. Most severe open
    findings first. None when no finding has a category. At most `_CATEGORY_ROWS_MAX` rows; `more` counts the rest."""
    groups, uncategorised = {}, 0
    for r in rows:
        label = _category_label(r.get('category'))
        if not label:
            uncategorised += 1
            continue
        group = groups.get(label)
        if group is None:
            group = groups[label] = {'name': label, 'cwe': r.get('cwe'),
                                     'open': {sev: 0 for sev in SEVERITIES}, 'total': {sev: 0 for sev in SEVERITIES},
                                     'open_count': 0, 'count': 0}
        sev = r['severity'] if r['severity'] in _SEVERITY_RANK else 'Info'
        group['total'][sev] += 1
        group['count'] += 1
        if r['state'] == 'open':
            group['open'][sev] += 1
            group['open_count'] += 1
    if not groups:
        return None
    ordered = sorted(groups.values(),
                     key=lambda g: tuple(-g['open'][sev] for sev in SEVERITIES) + (-g['count'], g['name'].lower()))
    return {'rows': ordered[:_CATEGORY_ROWS_MAX], 'total': len(ordered),
            'more': max(0, len(ordered) - _CATEGORY_ROWS_MAX), 'uncategorised': uncategorised}


def _owasp_section(rows):
    """The OWASP Top 10 2025 section: for every category A01–A10 and the "not mapped" row, the findings counted
    under it by severity (open and all), and the ids of its most severe findings (open first). A finding is counted
    under its first 2025 category (`owasp_2025[0]`), so the rows add up to the total. `api` holds the OWASP API
    Security Top 10 2023 categories that have findings; `sources` says how many findings got their category from a
    2025 tag, a translated 2021 tag, the CWE mapping, or not at all. `rows` are ordered most severe first."""
    def bucket(code):
        return {'code': code, 'open': {sev: 0 for sev in SEVERITIES}, 'total': {sev: 0 for sev in SEVERITIES},
                'open_count': 0, 'count': 0, 'top': []}
    categories = {code: bucket(code) for code in OWASP_CODES + (OWASP_UNMAPPED,)}
    api = {code: {'code': code, 'open_count': 0, 'count': 0} for code in OWASP_API_CODES}
    sources = {OWASP_SOURCE_CATEGORY: 0, OWASP_SOURCE_TAG: 0, OWASP_SOURCE_EDITION: 0, OWASP_SOURCE_CWE: 0,
               OWASP_UNMAPPED: 0}
    candidates = {code: [] for code in categories}
    for position, r in enumerate(rows):
        sev = r['severity'] if r['severity'] in _SEVERITY_RANK else 'Info'
        code = r['owasp_2025'][0] if r['owasp_2025'] else OWASP_UNMAPPED
        cat = categories[code]
        cat['total'][sev] += 1
        cat['count'] += 1
        if r['state'] == 'open':
            cat['open'][sev] += 1
            cat['open_count'] += 1
        candidates[code].append((r['state'] != 'open', _SEVERITY_RANK.get(r['severity'], 9), position, r['id']))
        sources[r['owasp_2025_source'] or OWASP_UNMAPPED] += 1
        for api_code in r['owasp_api']:
            api[api_code]['count'] += 1
            if r['state'] == 'open':
                api[api_code]['open_count'] += 1
    for code, cat in categories.items():
        cat['top'] = [fid for _closed, _rank, _pos, fid in sorted(candidates[code])[:_OWASP_TOP_PER_CATEGORY]]
    return {'edition': OWASP_EDITION, 'api_edition': OWASP_API_EDITION,
            'categories': [categories[code] for code in OWASP_CODES + (OWASP_UNMAPPED,)],
            'api': [api[code] for code in OWASP_API_CODES if api[code]['count']],
            'sources': sources}


def _top_ids(candidates):
    """The ids of the most severe findings of a table row, open first (the same choice as the OWASP section)."""
    return [fid for _closed, _rank, _pos, fid in sorted(candidates)[:_OWASP_TOP_PER_CATEGORY]]


def _compliance_section(rows, options):
    """RPT-07: the findings counted under each PCI DSS v4.0.1 requirement and ISO/IEC 27001:2022 Annex A control
    (`services/compliance_mapping.py`). A finding is counted under every requirement or control it relates to, so
    the totals can exceed the number of findings. `pci` has a row for every requirement the mapping can reach (zeros
    included) and one for each further requirement a scanner's own tag names; `pci_unmapped` counts the findings no
    requirement reached. `pci_classes` are the attack classes (a)-(f) of 6.2.4. Names and prose are not stored: the
    view looks them up in the report's language, and only `MAPPING_VERSION` stands for the table in the snapshot."""
    def bucket():
        return {'open': 0, 'total': 0, 'candidates': [], 'by_basis': {BASIS_TAG: 0, BASIS_CATEGORY: 0, BASIS_CVE: 0}}
    pci = {req: bucket() for req in pci_rows_known()}
    iso = {ctrl: bucket() for ctrl in iso_rows_known()}
    classes = {cls: bucket() for cls in sorted(PCI_624_CLASSES)}
    unmapped = {'open': 0, 'total': 0}

    def count(target, r, position):
        is_open = r['state'] == 'open'
        target['total'] += 1
        target['open'] += 1 if is_open else 0
        target['candidates'].append((not is_open, _SEVERITY_RANK.get(r['severity'], 9), position, r['id']))

    for position, r in enumerate(rows):
        mapped = r.get('compliance') or {}
        if not mapped.get('pci'):
            unmapped['total'] += 1
            unmapped['open'] += 1 if r['state'] == 'open' else 0
        for entry in mapped.get('pci') or []:
            target = pci.get(entry['req'])
            if target is None:
                target = pci[entry['req']] = bucket()
            count(target, r, position)
            if entry['basis'] in target['by_basis']:
                target['by_basis'][entry['basis']] += 1
        for entry in mapped.get('iso') or []:
            target = iso.get(entry['ctrl'])
            if target is None:
                target = iso[entry['ctrl']] = bucket()
            count(target, r, position)
        for cls in mapped.get('pci_classes') or []:
            if cls in classes:
                count(classes[cls], r, position)

    def finish(key, b):
        return {key[0]: key[1], 'open': b['open'], 'total': b['total'], 'by_basis': b['by_basis'],
                'top': _top_ids(b['candidates'])}
    return {
        'mapping_version': MAPPING_VERSION, 'pci_edition': PCI_DSS_EDITION, 'iso_edition': ISO_27001_EDITION,
        'pci': [finish(('req', req), pci[req]) for req in sorted(pci, key=requirement_key)],
        'pci_classes': [{'cls': cls, 'open': b['open'], 'total': b['total'], 'top': _top_ids(b['candidates'])}
                        for cls, b in classes.items()],
        'pci_unmapped': unmapped,
        'iso': [{'ctrl': ctrl, 'open': b['open'], 'total': b['total'], 'top': _top_ids(b['candidates'])}
                for ctrl, b in ((c, iso[c]) for c in sorted(iso, key=requirement_key))],
        'evidence': [f'{scheme}:{code}' for scheme, code in EVIDENCE],
        'regulatory_context': bool(options.get('regulatory_context')),
    }


def _standards(rows):
    """Appendix A: the findings in the MITRE CWE Top 25 and under PCI DSS tags, from the tags the scanners wrote.
    The OWASP breakdown is the report's own section (`_owasp_section`); no edition but 2025 is ever named."""
    cwe_top25 = 0
    pci = {}
    for r in rows:
        if 'CWE-Top25' in r['tags']:
            cwe_top25 += 1
        for tag in r['tags']:
            # `PCI-4.0.1:6.2.4` (RPT-07, one tag per requirement) belongs to the compliance appendix, not to this count.
            if tag.startswith('PCI-') and ':' not in tag:
                pci[tag] = pci.get(tag, 0) + 1
    return {'cwe_top25': cwe_top25, 'pci': [{'tag': t, 'count': c} for t, c in sorted(pci.items())]}


# -- what the executive summary derives from the counts ------------------------------------------------------------

RISK_CRITICAL, RISK_HIGH, RISK_MEDIUM, RISK_LOW, RISK_NONE = 'critical', 'high', 'medium', 'low', 'none'


def overall_risk_level(counts):
    """The overall risk level of the scope, by the rule the document prints: Critical when an open Critical finding
    exists; else High when an open High finding or an open finding in the CISA KEV catalogue exists; else Medium
    when an open Medium finding exists; else Low when any finding is open; else none. Nothing but open findings
    counts: a fixed, accepted or dismissed finding is not open risk."""
    open_by = {sev: counts['matrix'].get(sev, {}).get('open', 0) for sev in SEVERITIES}
    if open_by['Critical']:
        return RISK_CRITICAL
    if open_by['High'] or counts.get('kev_open'):
        return RISK_HIGH
    if open_by['Medium']:
        return RISK_MEDIUM
    if open_by['Low'] or open_by['Info']:
        return RISK_LOW
    return RISK_NONE


_RECOMMENDATIONS_MAX = 5


def recommendations(data):
    """The priority recommendations of the executive summary, derived from the data only (no free text): what is
    open and Critical (by rule or title), what is in the KEV catalogue, the 2025 categories with the most open
    findings, open High findings when nothing is Critical, and the nearest risk-acceptance end date. Each item is
    `{'kind': ..., ...}`; the template puts the words to it. At most `_RECOMMENDATIONS_MAX`, in that order."""
    counts = data['counts']
    rows = data['findings']
    open_rows = [r for r in rows if r['state'] == 'open']
    items = []
    critical = [r for r in open_rows if r['severity'] == 'Critical']
    if critical:
        groups = {}
        for r in critical:
            label = r['category'] or r['title'] or ''
            groups[label] = groups.get(label, 0) + 1
        top = sorted(groups.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        items.append({'kind': 'critical', 'n': len(critical), 'groups': [{'label': l, 'n': n} for l, n in top]})
    if counts.get('kev_open'):
        items.append({'kind': 'kev', 'n': counts['kev_open']})
    categories = [c for c in data['owasp']['categories'] if c['code'] != OWASP_UNMAPPED and c['open_count']]
    for cat in sorted(categories, key=lambda c: (-c['open_count'], c['code']))[:3]:
        items.append({'kind': 'owasp', 'code': cat['code'], 'open': cat['open_count'],
                      'critical': cat['open']['Critical'], 'high': cat['open']['High']})
    high = [r for r in open_rows if r['severity'] == 'High']
    if high and not critical:
        items.append({'kind': 'high', 'n': len(high)})
    accepted = [r for r in rows if r['state'] == 'risk_accepted']
    if accepted:
        ends = sorted(r['risk_acceptance']['expires'] for r in accepted
                      if r.get('risk_acceptance') and r['risk_acceptance'].get('expires'))
        items.append({'kind': 'risk_accepted', 'n': len(accepted), 'first_end': ends[0] if ends else None})
    if not open_rows:
        items.append({'kind': 'clean', 'total': counts['total']})
    return items[:_RECOMMENDATIONS_MAX]


def _schedule_of(report):
    """RPT-04-F3: `{'id', 'cadence'}` of the schedule that asked for a scheduled report, None for a report a person
    asked for. A schedule deleted since the report was queued leaves `schedule_id` NULL: the report is still
    scheduled, and says so without a number. No person is named."""
    if report is None or getattr(report, 'origin', None) != 'scheduled':
        return None
    from models.native import NativeScanReportSchedule
    row = db.session.get(NativeScanReportSchedule, report.schedule_id) if report.schedule_id else None
    return {'id': row.id if row is not None else None, 'cadence': row.cadence if row is not None else None}


def _document(scope, app_version):
    """Document control: who asked, when, which number. Not scope data, so not part of the snapshot hash."""
    report = scope.report
    requester = getattr(report, 'requested_by', None) if report is not None else None
    return {
        'schedule': _schedule_of(report),
        'report_no': report.report_no if report is not None else None,
        'revision': report.revision if report is not None else None,
        'requested_by': ({'name': requester.name or requester.email, 'role': requester.role}
                         if requester is not None else None),
        'requested_at': _iso(report.requested_at) if report is not None else None,
        'generated_at': _iso(datetime.now(timezone.utc)),
        'classification': scope.options['classification'] or None,
        'prepared_for': scope.options['prepared_for'] or None,
        'title': scope.options['title'] or None,
        'language': scope.options['language'],
        'app_version': app_version,
    }


# -- fingerprint and verification -----------------------------------------------------------------------------------

def _json_default(value):
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    raise TypeError(f'{type(value).__name__} is not part of a report snapshot')


def canonical_snapshot(data, *, with_document=False):
    """The canonical JSON bytes of a report's data: keys sorted, compact separators, UTF-8, the findings ordered by id.
    The one function that makes the body `snapshot_hash` fingerprints, so a stored snapshot and the hash can never
    disagree about it. `data['document']` (number, revision, requester, time) is left out, as the hash leaves it out;
    `with_document=True` keeps it, for the copy stored in `n_scan_report.snapshot_data` (dropping the key from that
    copy and calling this again gives back the hashed bytes)."""
    body = {k: v for k, v in data.items() if with_document or k != 'document'}
    body['findings'] = sorted(body.get('findings') or [], key=lambda row: row['id'])
    return json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                      default=_json_default).encode('utf-8')


def snapshot_hash(data):
    """SHA-256 of the canonical JSON of the data a report is drawn from, without its `document` section. The same
    findings and metadata give the same hash however they were read: keys are sorted and the findings are ordered
    by id before hashing."""
    return hashlib.sha256(canonical_snapshot(data)).hexdigest()


def load_snapshot(report):
    """The data a report was drawn from, read back from `snapshot_data` (gzip JSON, `document` included), or None when
    the report has none (made before migration 217, or its snapshot was over the size limit) or the stored bytes are
    not a readable snapshot. The caller decides what that means: this does not check the hash. Compare
    `snapshot_hash(snapshot)` with `report.snapshot_sha256` before trusting it as evidence."""
    stored = report.snapshot_data
    if not stored:
        return None
    try:
        data = json.loads(gzip.decompress(bytes(stored)).decode('utf-8'))
    except (OSError, EOFError, ValueError):
        logger.warning('Scan report %s: its stored snapshot is not readable.', getattr(report, 'report_no', None))
        return None
    return data if isinstance(data, dict) else None


def sha256_hex(payload):
    """SHA-256 of bytes: the file hash stored in `n_scan_report.pdf_sha256` and compared by `verify`."""
    return hashlib.sha256(payload).hexdigest()


VERIFY_MATCH, VERIFY_MISMATCH, VERIFY_UNKNOWN, VERIFY_NOT_READY, VERIFY_INVALID = (
    'match', 'mismatch', 'unknown_report', 'not_ready', 'invalid_hash')
#: RPT-01-F1: a report that will never have a PDF of its own: it failed, or (RPT-04) its data had not changed.
VERIFY_FAILED, VERIFY_UNCHANGED = 'failed', 'unchanged'
#: RPT-01-F1: the answers that say something about a report's existence or state rather than about the file. Someone
#: who may not open the report gets `VERIFY_MISMATCH` instead (`answer_for`), so the page cannot be used to count the
#: reports or to learn which are finished.
VERIFY_STATE_ANSWERS = frozenset({VERIFY_UNKNOWN, VERIFY_NOT_READY, VERIFY_FAILED, VERIFY_UNCHANGED})


def verify(report_no, sha256, session=None):
    """Whether `sha256` is the file hash of the report issued as `report_no`: `{'result': ..., 'report': row|None}`,
    `result` one of the `VERIFY_*` constants. Nothing is changed or revealed beyond the row the caller may already
    see (the route asks for a login)."""
    s = session if session is not None else db.session
    candidate = (sha256 or '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', candidate):
        return {'result': VERIFY_INVALID, 'report': None}
    report = s.query(NativeScanReport).filter(NativeScanReport.report_no == (report_no or '').strip().upper()).first()
    if report is None:
        return {'result': VERIFY_UNKNOWN, 'report': None}
    if report.status == NativeScanReport.STATUS_FAILED:
        return {'result': VERIFY_FAILED, 'report': report}
    if report.status == NativeScanReport.STATUS_UNCHANGED:
        return {'result': VERIFY_UNCHANGED, 'report': report}
    if report.status != NativeScanReport.STATUS_READY or not report.pdf_sha256:
        return {'result': VERIFY_NOT_READY, 'report': report}
    same = hmac.compare_digest(candidate, report.pdf_sha256.lower())
    return {'result': VERIFY_MATCH if same else VERIFY_MISMATCH, 'report': report}


def answer_for(result, full):
    """The verify answer a person is shown (RPT-01-F1). `full` is whether they may open the report (for an unknown
    number: whether they may open every report). Without it, an answer about the report's existence or state is the
    mismatch answer: they learn only whether the file is the report issued under the number."""
    if not full and result in VERIFY_STATE_ANSWERS:
        return VERIFY_MISMATCH
    return result


# -- the request ----------------------------------------------------------------------------------------------------

def _scope_summary(scope):
    parts = [f'{scope.project.name}/{scope.environment.name}',
             scope.scan_tool.name if scope.scan_tool else 'all scanners',
             {RUN_LATEST: 'latest run', RUN_CURRENT: 'current state'}.get(
                 scope.mode, f'run {scope.test_import.id}' if scope.test_import else 'run')]
    return ', '.join(parts)


#: RPT-04: the audit actor of a report a schedule put in the queue (`system_actor`): the timetable job that does it.
SCHEDULE_AUDIT_ACTOR = 'scan_report_schedule_job'


def enqueue(scope, options=None, user=None, session=None, *, schedule=None, fmt=None):
    """Write the queued request (milliseconds; no PDF is drawn here) and audit it.

    Counts the rows first and refuses above `SCAN_REPORT_MAX_ROWS` at once ("narrow the scope"), so nobody waits in
    the queue for a refusal. `options` (the form's choices) replace those of the scope when given. Returns the
    committed `NativeScanReport`, `status='queued'`, `requested_by` the user; its number comes from the database
    sequence. Part 3 claims and draws it.

    RPT-04: `schedule` (a `NativeScanReportSchedule`) makes it a scheduled report: `schedule_id` set,
    `origin='scheduled'`. Without a user (the daily dispatch) `requested_by` stays NULL and the audit row's actor is
    `system_actor(SCHEDULE_AUDIT_ACTOR)`; with one ("run now") the person is the requester and the actor. The pending
    limit per person is the route's, so the dispatch has none. The commit also commits whatever the caller's
    transaction already holds: the dispatch's claim of the schedule's slot goes in with the report row.

    RPT-02: `fmt` is the file's format (`pdf`, the default, or `csv`); it is the row's `format`, never an option, and
    it sets the row limit. A schedule always asks for a PDF (K5 (a)).

    AUD-01 part 5: a `PackScope` is an audit evidence pack. It is a zip (`format='zip'`, never one of
    `AVAILABLE_FORMATS`, so `fmt` and `options` do not apply), is never scheduled and is audited
    `audit_evidence_pack_requested`; `audit_evidence_pack.PackAccessDenied` is the K3 refusal.
    """
    from utils.audit import human_actor, log_action, system_actor
    s = session if session is not None else db.session
    if getattr(scope, 'kind', None) == NativeScanReport.KIND_EVIDENCE_PACK:
        from services import audit_evidence_pack
        if schedule is not None:
            raise ScanReportError(N_('An audit evidence pack cannot be scheduled.'))
        return audit_evidence_pack.enqueue_pack(scope, user, session=s)
    if user is None and schedule is None:
        raise ScanReportError(N_('A report is requested by a signed-in user.'))
    fmt = NativeScanReport.FORMAT_PDF if schedule is not None else normalize_format(fmt)    # K5 (a): scheduled = PDF
    if getattr(scope, 'kind', None) in (NativeScanReport.KIND_PROJECT, NativeScanReport.KIND_PORTFOLIO):
        from services import scan_report_portfolio       # RPT-08: a project or portfolio root
        return scan_report_portfolio.enqueue_portfolio(scope, options, user, session=s, fmt=fmt)
    if getattr(scope, 'kind', None) == NativeScanReport.KIND_DELTA:
        from services import scan_report_delta           # RPT-06 part 4: a comparison (never scheduled)
        if schedule is not None:
            raise ScanReportError(N_('A comparison report cannot be scheduled.'))
        return scan_report_delta.enqueue_delta(scope, user, session=s, fmt=fmt)
    if options is not None:
        scope = resolve_scope(scope.environment, scope.scan_tool, scope.test_import, options, session=s)
    opts = scope.options
    if scope.mode != RUN_CURRENT and not _streams(s, scope):
        raise NoScanRun(N_('No scan run was found for this scope.'))
    rows = count_rows(scope, session=s)
    if rows > row_limit(fmt):
        raise too_many_rows(rows, fmt)
    revision = (s.query(func.max(NativeScanReport.revision))
                .filter(NativeScanReport.environment_id == scope.environment.id,
                        NativeScanReport.scan_tool_id == (scope.scan_tool.id if scope.scan_tool else None),
                        # RPT-06 part 4: a comparison counts its own revisions (`enqueue_delta`).
                        NativeScanReport.kind == NativeScanReport.KIND_ENVIRONMENT)
                .scalar() or 0) + 1
    report = NativeScanReport(
        report_no=NativeScanReport.next_report_no(s), revision=revision,
        environment_id=scope.environment.id, project_id=scope.project.id,
        scan_tool_id=scope.scan_tool.id if scope.scan_tool else None,
        test_import_id=scope.test_import.id if scope.test_import else None,
        language=opts['language'], classification=opts['classification'] or None,
        prepared_for=opts['prepared_for'] or None, title=opts['title'] or None, options=opts,
        format=fmt, status=NativeScanReport.STATUS_QUEUED, requested_by_id=user.id if user is not None else None)
    detail = _scope_summary(scope)
    if fmt != NativeScanReport.FORMAT_PDF:
        detail += f'; {fmt}'
    if schedule is not None:
        report.schedule_id = schedule.id
        report.origin = NativeScanReport.ORIGIN_SCHEDULED
        detail += f'; schedule #{schedule.id}'
    try:
        s.add(report)
        log_action('scan_report_requested', target_type='environment', target_id=scope.environment.id,
                   detail=f'{report.report_no} ({detail})', session=s, commit=False,
                   actor=human_actor(user) if user is not None else system_actor(SCHEDULE_AUDIT_ACTOR))
        s.commit()
    except Exception:
        s.rollback()
        raise
    return report


# -- the PDF --------------------------------------------------------------------------------------------------------

#: The severity colours as the dashboard's tokens give them (`static/css/tokens.css`), as hex: a PDF is outside the
#: design system and xhtml2pdf has no variables. Info is a neutral grey (the tokens have none).
SEVERITY_COLOURS = {'Critical': '#a51c2c', 'High': '#c85f10', 'Medium': '#dda80c', 'Low': '#3b7cc4',
                    'Info': '#6b7280'}


def _parse_dt(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _parse_date(value):
    parsed = _parse_dt(value)
    return parsed.date() if parsed else None


def _local(moment):
    """A naive UTC moment in the zone the dashboard shows times in (`utc_to_ist`, Europe/Istanbul)."""
    import pytz
    return pytz.utc.localize(moment).astimezone(pytz.timezone('Europe/Istanbul'))


#: The cover logo is drawn inside this box (points), keeping its proportions; the page header gets a copy this high.
_LOGO_BOX = (230, 76)
_LOGO_HEADER_HEIGHT = 18


def _logo():
    """The instance logo for the cover as `{'uri', 'width', 'height', 'small_width', 'small_height'}` (a data URI:
    xhtml2pdf's trusted schemes are `file` and `data`), or None: no logo, a type xhtml2pdf cannot draw, or an
    unreadable image. `small_*` is the page header's size."""
    from services.branding_service import BrandingService
    try:
        content, mime = BrandingService.get_logo_data()
        if not content or mime not in _LOGO_TYPES:
            return None
        from PIL import Image
        with Image.open(BytesIO(content)) as image:
            width, height = image.size
    except Exception:
        logger.warning('scan report: the logo could not be read, the cover shows the site name', exc_info=True)
        return None
    if not width or not height:
        return None
    scale = min(_LOGO_BOX[0] / width, _LOGO_BOX[1] / height)
    small = _LOGO_HEADER_HEIGHT / height
    return {'uri': f'data:{mime};base64,{base64.b64encode(content).decode("ascii")}',
            'width': max(1, round(width * scale)), 'height': max(1, round(height * scale)),
            'small_width': max(1, round(width * small)), 'small_height': _LOGO_HEADER_HEIGHT}


def _soften(text, width=24):
    """`text` with a space inside every unbroken run longer than `width`: a file name or URL inside a title would
    otherwise run out of its table cell, since xhtml2pdf only breaks lines at spaces."""
    if not text or len(text) <= width:
        return text
    return ' '.join(re.sub(r'(\S{%d})(?=\S)' % width, r'\1 ', token) for token in text.split(' '))


def _label(table, key):
    """The name `table` holds for `key` (a code marked with `N_` in `services/compliance_mapping.py`), in the report's
    language; None for a code the table does not know (a requirement only a scanner's tag named)."""
    name = table.get(key)
    return gettext(name) if name else None


def _pci_name(req):
    return _label(PCI_REQUIREMENTS, req)


def _compliance_lines(mapped):
    """A finding's mapping as the detail card prints it: the PCI DSS requirements (with the 6.2.4 attack class) and
    the ISO/IEC 27001 controls, names looked up in the report's language. None when the option was off."""
    if not mapped:
        return None
    pci = [{'req': e['req'], 'name': _pci_name(e['req']),
            'cls': e.get('cls'), 'cls_name': _label(PCI_624_CLASSES, e.get('cls'))}
           for e in mapped.get('pci') or []]
    iso = [{'ctrl': e['ctrl'], 'name': _label(ISO_CONTROLS, e['ctrl'])} for e in mapped.get('iso') or []]
    return {'pci': pci, 'iso': iso}


def _compliance_view(section, by_id):
    """The compliance appendix laid out for the template: names and the findings behind each row, in the report's
    language. The snapshot holds numbers and codes only."""
    if not section:
        return None

    def top(ids):
        return [by_id[i] for i in ids if i in by_id]
    classes = [{**c, 'name': _label(PCI_624_CLASSES, c['cls']), 'top': top(c['top'])} for c in section['pci_classes']]
    return {
        **section,
        'pci': [{**r, 'name': _pci_name(r['req']), 'top': top(r['top'])} for r in section['pci']],
        'pci_classes': classes,
        'iso': [{**r, 'name': _label(ISO_CONTROLS, r['ctrl']), 'top': top(r['top'])} for r in section['iso']],
        'evidence': [{'scheme': scheme, 'code': code, 'scheme_label': _label(EVIDENCE_SCHEME_LABELS, scheme) or scheme,
                      'name': _label(EVIDENCE_NAMES.get(scheme, {}), code)}
                     for scheme, code in (item.split(':', 1) for item in section['evidence'])],
    }


def _view(data, language):
    """`data` laid out for the template: dates parsed (the template formats them in the report's language), the
    bars sized, the long hashes split. No text is translated here; the template does that."""
    from services.branding_service import BrandingService
    from services.settings_service import get_dashboard_url
    document = data.get('document') or {}
    counts = data['counts']
    total = counts['total'] or 1
    biggest = max(counts['by_severity'].values() or [0]) or 1
    # RPT-01-F2: the bar is cells of the row itself, as percentages of the 64 that the middle column takes (`fill` and
    # `rest`). A table nested in a cell cannot be narrower than its padding, and xhtml2pdf raises when it is (1
    # Critical beside 100 Medium); the portfolio report draws its bars the same way.
    bars = [{'severity': sev, 'count': counts['by_severity'][sev], 'colour': SEVERITY_COLOURS[sev],
             'share': round(100.0 * counts['by_severity'][sev] / total),
             'fill': max(2, round(64.0 * counts['by_severity'][sev] / biggest)) if counts['by_severity'][sev] else 0}
            for sev in SEVERITIES]
    for bar in bars:
        bar['rest'] = 64 - bar['fill']
    from services import scan_left_out as left_out
    snapshot = snapshot_hash(data)
    generated = _parse_dt(document.get('generated_at'))
    streams = []
    for stream in data['streams']:
        meta = _printable_meta(dict(stream.get('scan_metadata') or {}))
        imp = dict(stream.get('import') or {})
        streams.append({**stream, 'imported_at': _parse_dt(imp.get('imported_at')),
                        'scan_day': _parse_date(stream.get('scan_date')),
                        'first_scan_day': _parse_date(stream.get('first_scan')),
                        'newer_scan_day': _parse_date(stream.get('newer_scan')),
                        'meta': meta,
                        # SCANCFG-01 phase 6: what a run from a saved scan definition left out (translated here, inside
                        # the report's locale; [] for every scan without a definition, so no row is printed).
                        'left_out': left_out.lines(meta),
                        'definition_label': left_out.definition_label(meta),
                        # A scanner whose report never carries its own version (Trivy's JSON): "not recorded" then says why.
                        'version_not_in_report': bool(stream.get('tool') and not meta.get('tool_version')
                                                      and any(name in stream['tool'].lower()
                                                              for name in _TOOLS_WITHOUT_VERSION)),
                        'started_at': _parse_dt(meta.get('scan_started_at')),
                        'finished_at': _parse_dt(meta.get('scan_finished_at')),
                        'report_generated_at': _parse_dt(meta.get('report_generated_at')),
                        # RPT-02 part 4: the details were read afterwards from the stored scan file (None otherwise).
                        'read_afterwards': _parse_dt(scan_meta.read_afterwards(meta)),
                        'data_sources': [{**d, 'when': _parse_dt(d.get('timestamp'))}
                                         for d in meta.get('data_sources') or [] if isinstance(d, dict)]})
    from services.standards_data import get_owasp_category
    names = {code: (get_owasp_category(OWASP_EDITION, code) or {}).get('name') for code in OWASP_CODES}
    api_names = {code: (get_owasp_category(OWASP_API_EDITION, code) or {}).get('name') for code in OWASP_API_CODES}
    findings = []
    for position, f in enumerate(data['findings'], start=1):
        ra, fp = f.get('risk_acceptance'), f.get('false_positive')
        mapped = _compliance_lines(f.get('compliance'))
        findings.append({**f, 'no': position, 'title': _soften(f['title']), 'category': _soften(f.get('category')),
                         'first_seen_day': _parse_date(f.get('first_seen')),
                         'closed_day': _parse_date(f.get('closed_on')),
                         'ra_approved_day': _parse_date((ra or {}).get('approved_at')),
                         'ra_expires_day': _parse_date((ra or {}).get('expires')),
                         'fp_decided_day': _parse_date((fp or {}).get('decided_at')),
                         'owasp': [{'code': c, 'name': names.get(c)} for c in f.get('owasp_2025') or []],
                         'owasp_api': [{'code': c, 'name': api_names.get(c)} for c in f.get('owasp_api') or []],
                         'compliance_lines': mapped})
    by_id = {f['id']: f for f in findings}

    # The OWASP section: catalogue names and prose are looked up here, in the report's language, so the snapshot
    # holds codes and counts only (a wording change in the catalogue is not a data change).
    owasp = data.get('owasp') or {'categories': [], 'api': [], 'sources': {}}
    categories = []
    for cat in owasp['categories']:
        code = cat['code']
        entry = get_owasp_category(OWASP_EDITION, code) if code != OWASP_UNMAPPED else None
        summary = (entry or {}).get('summary')
        categories.append({**cat, 'unmapped': code == OWASP_UNMAPPED, 'name': (entry or {}).get('name'),
                           'summary': gettext(summary) if summary else None,
                           'top': [by_id[i] for i in cat['top'] if i in by_id]})
    api = [{**cat, 'name': api_names.get(cat['code'])} for cat in owasp['api']]

    # The finding table and the detail section: one block by severity, or one block per 2025 category.
    group_by = data['options'].get('group_by') or GROUP_BY_SEVERITY
    detail_findings = [f for f in findings if 'text' in f]
    if group_by == GROUP_BY_OWASP:
        groups = []
        for cat in categories:
            code = cat['code']
            members = [f for f in findings if (f['owasp_2025'][0] if f['owasp_2025'] else OWASP_UNMAPPED) == code]
            if members:
                groups.append({'code': code, 'name': cat['name'], 'unmapped': cat['unmapped'], 'findings': members,
                               'details': [f for f in members if 'text' in f]})
        detail_findings = [f for g in groups for f in g['details']]
    else:
        groups = [{'code': None, 'name': None, 'unmapped': False, 'findings': findings, 'details': detail_findings}]

    risk = overall_risk_level(counts)
    risk_colours = {RISK_CRITICAL: SEVERITY_COLOURS['Critical'], RISK_HIGH: SEVERITY_COLOURS['High'],
                    RISK_MEDIUM: SEVERITY_COLOURS['Medium'], RISK_LOW: SEVERITY_COLOURS['Low'], RISK_NONE: '#2f7d4f'}
    risk_labels = {RISK_CRITICAL: enum_label('Critical', 'severity'), RISK_HIGH: enum_label('High', 'severity'),
                   RISK_MEDIUM: enum_label('Medium', 'severity'), RISK_LOW: enum_label('Low', 'severity'),
                   RISK_NONE: gettext('No open risk')}
    advice = [{**item, 'name': names.get(item.get('code')), 'first_end_day': _parse_date(item.get('first_end'))}
              for item in recommendations(data)]

    any_filtered = any((s['meta'].get('filtered_categories') for s in streams))
    letters = iter('ABCDEFG')
    appendix = {'standards': next(letters),
                'compliance': next(letters) if data['options'].get('compliance') else None,
                'hidden': next(letters) if any_filtered else None,
                'command': next(letters) if data['options'].get('appendix_b') else None}
    appendix['definitions'] = next(letters)

    has_fortify = bool(counts['fortify_folders'])
    category_table = data.get('categories')
    if category_table:
        category_table = {**category_table,
                          'rows': [{**c, 'name': _soften(c['name'], 40)} for c in category_table['rows']]}
    classification = document.get('classification')
    compliance = _compliance_view(data.get('compliance'), by_id) if data['options'].get('compliance') else None
    return {
        'site_name': BrandingService.get_branding_context()['site_name'],
        'logo': _logo(),
        'language_name': LOCALE_NAMES.get(language, language),
        'fonts_dir': os.path.join(current_app.root_path, 'static', 'fonts'),
        'verify_url': f"{get_dashboard_url().rstrip('/')}/reports/scan/verify",
        'data': data, 'doc': document, 'scope': data['scope'], 'options': data['options'], 'counts': counts,
        'bars': bars, 'streams': streams, 'scanners': scanner_summary(streams), 'findings': findings, 'standards': data['standards'],
        'detailed': data.get('detailed'), 'severities': SEVERITIES, 'states': STATES,
        'state_labels': {state: enum_label(state, 'finding_state') for state in STATES},
        'severity_colours': SEVERITY_COLOURS, 'has_fortify': has_fortify, 'category_table': category_table,
        'top_open': [f for f in findings if f['state'] == 'open'][:5],
        'detail_findings': detail_findings, 'groups': groups, 'group_by': group_by,
        'owasp': {'categories': categories, 'api': api, 'sources': owasp['sources'],
                  'mapped': sum(c['count'] for c in categories if not c['unmapped'])},
        'risk': risk, 'risk_label': risk_labels[risk], 'risk_colour': risk_colours[risk], 'advice': advice,
        'appendix': appendix, 'any_filtered': any_filtered, 'compliance': compliance,
        'snapshot': snapshot, 'snapshot_lines': [snapshot[:32], snapshot[32:]],
        'generated_at': generated, 'generated_local': _local(generated) if generated else None,
        'classification': classification, 'language': language,
        'requested_by': document.get('requested_by'),
        'schedule': document.get('schedule'),
        'requested_at': _parse_dt(document.get('requested_at')),
        'last_scan_day': _parse_date(data['scope'].get('scan_date_to')),
        'first_scan_day': _parse_date(data['scope'].get('scan_date_from')),
    }


def _view_portfolio(data, language):
    """`data` of a project or portfolio report (RPT-08) laid out for its template: see `scan_report_portfolio.view`."""
    from services import scan_report_portfolio
    return scan_report_portfolio.view(data, language)


#: The colour of each bucket of the comparison report (the summary bars): fixed is green, new is the High orange, a
#: changed status is blue, ongoing is neutral, not seen is the Medium amber.
DELTA_BUCKET_COLOURS = {'new': '#c85f10', 'fixed': '#2f7d4f', 'changed': '#3b7cc4', 'ongoing': '#6b7280',
                        'unseen_open': '#dda80c'}


#: The shortest bar (percent of its cell) the comparison's summary draws for a group that has findings.
DELTA_BAR_MIN_WIDTH = 25


def _view_delta(data, language):
    """A comparison report's data (`services/scan_report_delta.collect_delta`) laid out for
    `templates/reports/scan_report_delta.html`, as `_view` does for an environment report: dates parsed, findings
    numbered through the whole document in the order the tables print them, bars sized, catalogue names looked up in
    the report's language. The words of the document are the template's."""
    from services import scan_report_delta as delta
    from services.branding_service import BrandingService
    from services.settings_service import get_dashboard_url
    from services.standards_data import get_owasp_category

    document = data.get('document') or {}
    scope = data['scope']
    counts = data['counts']
    snapshot = snapshot_hash(data)
    generated = _parse_dt(document.get('generated_at'))
    generated_day = generated.date() if generated else None

    names = {code: (get_owasp_category(OWASP_EDITION, code) or {}).get('name') for code in OWASP_CODES}
    api_names = {code: (get_owasp_category(OWASP_API_EDITION, code) or {}).get('name') for code in OWASP_API_CODES}
    findings = []
    for position, f in enumerate(data['findings'], start=1):
        ra, fp = f.get('risk_acceptance'), f.get('false_positive')
        findings.append({**f, 'no': position, 'title': _soften(f['title']), 'category': _soften(f.get('category')),
                         'first_seen_day': _parse_date(f.get('first_seen')),
                         'closed_day': _parse_date(f.get('closed_on')),
                         'ra_approved_day': _parse_date((ra or {}).get('approved_at')),
                         'ra_expires_day': _parse_date((ra or {}).get('expires')),
                         'fp_decided_day': _parse_date((fp or {}).get('decided_at')),
                         'owasp': [{'code': c, 'name': names.get(c)} for c in f.get('owasp_2025') or []],
                         'owasp_api': [{'code': c, 'name': api_names.get(c)} for c in f.get('owasp_api') or []]})

    buckets = []
    for key in delta.BUCKETS:
        bucket_counts = counts[key]
        buckets.append({
            'key': key, 'counts': bucket_counts, 'rows': [f for f in findings if f['bucket'] == key],
            'severities': [(sev, bucket_counts['by_severity'][sev]) for sev in SEVERITIES
                           if bucket_counts['by_severity'][sev]],
            'categories': [(c['code'], c['count']) for c in data['owasp'][key]['categories'] if c['count']],
        })
    biggest = max(counts[b['key']]['total'] for b in buckets) or 1
    total = sum(counts[b['key']]['total'] for b in buckets) or 1
    bars = [{'key': b['key'], 'count': counts[b['key']]['total'], 'colour': DELTA_BUCKET_COLOURS[b['key']],
             'share': round(100.0 * counts[b['key']]['total'] / total),
             # xhtml2pdf raises on a nested bar table narrower than about 16 percent of its cell (the cell's own padding
             # leaves it a negative width), so a small group gets a bar no shorter than this.
             'width': max(DELTA_BAR_MIN_WIDTH, round(100.0 * counts[b['key']]['total'] / biggest))
             if counts[b['key']]['total'] else 0}
            for b in buckets]
    bucket_labels = {'new': gettext('New'), 'fixed': enum_label('fixed', 'finding_state'),
                     'changed': gettext('Changed status'), 'ongoing': gettext('Ongoing'),
                     'unseen_open': gettext('Not seen, not closed')}

    owasp_rows = [{**row, 'name': None if row['code'] == OWASP_UNMAPPED else names.get(row['code']),
                   'unmapped': row['code'] == OWASP_UNMAPPED}
                  for row in data['owasp']['comparison']]
    owasp_total = {key: sum(r[key] for r in owasp_rows) for key in ('baseline_open', 'target_open', 'new', 'fixed')}
    target_owasp = data['owasp']['target']
    owasp_api = [{**cat, 'name': api_names.get(cat['code'])} for cat in target_owasp['api']]

    def side_streams(side):
        out = []
        for stream in data['streams'][side]:
            imp = dict(stream.get('import') or {})
            out.append({**stream, 'imp': imp, 'imported_at': _parse_dt(imp.get('imported_at')),
                        'scan_day': _parse_date(stream.get('scan_date')),
                        # RPT-02 part 4: the run's details were read afterwards from the stored scan file.
                        'read_afterwards': _parse_dt(scan_meta.read_afterwards(stream.get('scan_metadata')))})
        return out

    def point(side):
        info = scope[side]
        moment = _parse_dt(info.get('moment'))
        return {**info, 'moment_dt': moment, 'day': moment.date() if moment else generated_day,
                'imported_day': _parse_date(info.get('imported_at')), 'is_latest': info['kind'] == delta.POINT_LATEST}

    target = delta.target_view(data)
    risk = overall_risk_level(target['counts'])
    risk_colours = {RISK_CRITICAL: SEVERITY_COLOURS['Critical'], RISK_HIGH: SEVERITY_COLOURS['High'],
                    RISK_MEDIUM: SEVERITY_COLOURS['Medium'], RISK_LOW: SEVERITY_COLOURS['Low'], RISK_NONE: '#2f7d4f'}
    risk_labels = {RISK_CRITICAL: enum_label('Critical', 'severity'), RISK_HIGH: enum_label('High', 'severity'),
                   RISK_MEDIUM: enum_label('Medium', 'severity'), RISK_LOW: enum_label('Low', 'severity'),
                   RISK_NONE: gettext('No open risk')}
    advice = [{**item, 'name': names.get(item.get('code')), 'first_end_day': _parse_date(item.get('first_end'))}
              for item in recommendations(target)]
    streams = {'baseline': side_streams('baseline'), 'target': side_streams('target')}
    return {
        'site_name': BrandingService.get_branding_context()['site_name'],
        'logo': _logo(),
        'language_name': LOCALE_NAMES.get(language, language),
        'fonts_dir': os.path.join(current_app.root_path, 'static', 'fonts'),
        'verify_url': f"{get_dashboard_url().rstrip('/')}/reports/scan/verify",
        'data': data, 'doc': document, 'scope': scope, 'options': data['options'], 'counts': counts,
        'summary': delta.delta_summary(data), 'limits': list(data.get('limits') or []),
        'baseline': point('baseline'), 'target': point('target'), 'streams': streams,
        'target_incomplete': any(st['imp'].get('status') == 'incomplete' for st in streams['target']),
        'findings': findings, 'buckets': buckets, 'bars': bars, 'bucket_labels': bucket_labels,
        'detailed': data.get('detailed'), 'detail_findings': [f for f in findings if 'text' in f],
        'severities': SEVERITIES, 'states': STATES,
        'state_labels': {state: enum_label(state, 'finding_state') for state in STATES},
        'severity_colours': SEVERITY_COLOURS, 'has_fortify': bool(counts['target']['fortify_folders']),
        'top_new': [f for f in findings if f['bucket'] == 'new' and f['state'] == 'open'][:5],
        'owasp': {'rows': owasp_rows, 'total': owasp_total, 'api': owasp_api, 'sources': target_owasp['sources']},
        'standards': data['standards'],
        'risk': risk, 'risk_label': risk_labels[risk], 'risk_colour': risk_colours[risk], 'advice': advice,
        'appendix': {'standards': 'A', 'definitions': 'B'},
        'snapshot': snapshot, 'snapshot_lines': [snapshot[:32], snapshot[32:]],
        'generated_at': generated, 'generated_local': _local(generated) if generated else None,
        'classification': document.get('classification'), 'language': language,
        'requested_by': document.get('requested_by'),
        'schedule': document.get('schedule'),
        'requested_at': _parse_dt(document.get('requested_at')),
        'last_scan_day': _parse_date(scope.get('scan_date_to')),
        'first_scan_day': _parse_date(scope.get('scan_date_from')),
    }


#: The template and the view builder (a function of this module, by name) of each kind of report, chosen by
#: `data['kind']`; data without the key is an environment report. The comparison (RPT-06 part 3) and the project and
#: portfolio reports (RPT-08 part 3) define their own view builder and template; until they exist the kind cannot be
#: drawn (`PdfRenderError`).
_RENDERERS = {
    NativeScanReport.KIND_ENVIRONMENT: ('reports/scan_report.html', '_view'),
    NativeScanReport.KIND_DELTA: ('reports/scan_report_delta.html', '_view_delta'),
    NativeScanReport.KIND_PROJECT: ('reports/scan_report_portfolio.html', '_view_portfolio'),
    NativeScanReport.KIND_PORTFOLIO: ('reports/scan_report_portfolio.html', '_view_portfolio'),
}


def render(data, language, fmt=None, *, seal=None, site_name=None):
    """The report as file bytes in `fmt` (`pdf`, the default, `docx` or `csv`), drawn in `language`. The one call the
    queue makes (RPT-02); each format has its own writer and its own errors (`PdfRenderError`,
    `scan_report_docx.DocxRenderError`, `scan_report_csv.CsvRenderError`), which the queue treats alike. The size limit
    is the caller's.

    AUD-01 part 5: `fmt='zip'` is the audit evidence pack and nothing else (`data` of `collect_for` for a `PackScope`;
    any other data is refused). It is not an `AVAILABLE_FORMATS` format. `seal(pdf) -> pdf` seals the pack's
    `manifest.pdf`, `site_name` is printed on it; the zip itself is not sealed."""
    if fmt == NativeScanReport.FORMAT_ZIP:
        from services import audit_evidence_pack
        return audit_evidence_pack.render_zip(data, language, seal=seal, site_name=site_name)
    fmt = normalize_format(fmt)
    if fmt == NativeScanReport.FORMAT_CSV:
        from services import scan_report_csv
        return scan_report_csv.render(data, language)
    if fmt == NativeScanReport.FORMAT_DOCX:
        return render_docx(data, language)
    return render_pdf(data, language)


def render_docx(data, language):
    """The report as DOCX bytes (RPT-02 part 2), drawn in `language` from the very view the PDF is drawn from
    (`_RENDERERS`: the same builder per kind), so the Word file and the PDF of one report say the same things."""
    from services import scan_report_docx
    language = normalize_locale(language) or default_locale()
    kind = (data.get('kind') if isinstance(data, dict) else None) or NativeScanReport.KIND_ENVIRONMENT
    _template, view_name = _RENDERERS.get(kind, (None, None))
    build_view = globals().get(view_name) if view_name else None
    if build_view is None:
        logger.error('scan report: no layout for a %r report', kind)
        raise scan_report_docx.DocxRenderError('This kind of report cannot be drawn.')
    with force_locale(language):
        view = build_view(data, language)
        view['audit_sections'] = scan_report_audit.build(view, scan_report_audit.FMT_DOCX)   # AUD-01: sections 1.2, 1.3
        return scan_report_docx.render(view, kind)


_EMPTY_CELL = re.compile(r'(<t[dh]\b[^>]*>)\s*(</t[dh]>)')


def _fill_empty_cells(markup):
    """Every empty table cell gets a non-breaking space (RPT-01-F3). xhtml2pdf cannot split a table row across pages, and
    an empty `<td></td>` in a table that has to break at a page boundary is measured as a cell as tall as the page, so
    the whole render raised reportlab's `LayoutError` ("tallest row 785.5 points, too large", a key/value row with no
    value: a scan whose import recorded no files-scanned count). The templates already write `&nbsp;` into the cells
    they know can be empty; this is the net under the ones they do not know about."""
    return _EMPTY_CELL.sub(r'\1&nbsp;\2', markup)


def render_pdf(data, language):
    """The report as PDF bytes, drawn in `language` ('tr' or 'en'). Raises `PdfRenderError` when xhtml2pdf fails; the bytes
    never come back as None. The size cap is the caller's.

    Everything on the page is text from `data` or a `_()` in the template: the document is not read from the
    request, so it renders the same in a scheduler thread. The logo and `site_name` come from `BrandingService`.
    The template and its view follow the kind of report (`_RENDERERS`).
    """
    language = normalize_locale(language) or default_locale()
    kind = (data.get('kind') if isinstance(data, dict) else None) or NativeScanReport.KIND_ENVIRONMENT
    template, view_name = _RENDERERS.get(kind, (None, None))
    build_view = globals().get(view_name) if view_name else None
    if build_view is None:
        logger.error('scan report: no template for a %r report', kind)
        raise PdfRenderError('This kind of report cannot be drawn.')
    with force_locale(language):
        view = build_view(data, language)
        table_in_appendix = (kind == NativeScanReport.KIND_ENVIRONMENT
                             and len(data.get('findings') or []) > SCAN_REPORT_TABLE_PDF_FROM_ROWS)
        if table_in_appendix:
            if len(data['findings']) > SCAN_REPORT_MAX_ROWS:
                raise too_many_rows(len(data['findings']), NativeScanReport.FORMAT_PDF)
            view['table_in_appendix'] = True
            # Reserve D for the appended table without renaming any appendix in a small report.
            letters = iter('ABCEFGHI')
            view['appendix'] = {key: next(letters) if value else None for key, value in view['appendix'].items()}
        view['audit_sections'] = scan_report_audit.build(view, scan_report_audit.FMT_PDF)    # AUD-01: sections 1.2, 1.3
        html_content = _fill_empty_cells(render_template(template, **view))
    out = BytesIO()
    status = pisa.CreatePDF(BytesIO(html_content.encode('utf-8')), dest=out)
    if status.err:
        logger.error('scan report: xhtml2pdf could not draw the report (%s errors)', status.err)
        raise PdfRenderError('The PDF could not be drawn.')
    if table_in_appendix:
        from pypdf import PdfWriter
        from services.scan_report_table_pdf import render_appendix
        with force_locale(language):
            appendix_pdf = render_appendix(view)
            appendix_title = gettext('Appendix D — Findings')
        merged = BytesIO()
        with PdfWriter() as writer:
            writer.append(BytesIO(out.getvalue()))
            writer.append(BytesIO(appendix_pdf), outline_item=appendix_title)
            writer.write(merged)
        return merged.getvalue()
    return out.getvalue()
