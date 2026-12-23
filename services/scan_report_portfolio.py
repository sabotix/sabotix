"""RPT-08 part 2: the project and portfolio scan report, collected from the database.

One document for every environment of a project (`kind='project'`) or of a portfolio's projects (`kind='portfolio'`):
an executive summary, not a finding list (user decision K2). `resolve_portfolio_scope` says which environments the
report covers, `collect_portfolio` reads them one at a time into one JSON-safe dict, `enqueue_portfolio` writes the
queued request. The scan report queue, `snapshot_hash`, `canonical_snapshot` and the PDF cover are the environment
report's (`services/scan_report_service.py`); the template and the routes are parts 3 and 4.

What the data holds
    * The environments are found through `NativeEnvironment.product_id`, never `.engagement` (AGENTS, "Known trap"):
      an environment that only the old engagement level knows is not in a report. Which environments the report
      covers is frozen when it is requested (`scope_json`); an environment added later enters the next revision.
    * Every environment is read with the environment report's own light collection (`collect_rows(light=True)`), one
      after the other, and only its counts, its OWASP 2025 breakdown, its streams and its best finding candidates are
      kept: the rows themselves are dropped, so the memory is that of the largest environment, not of the portfolio.
    * An environment with no scan run is listed as `no_run` (user decision K4), never skipped: a report must not say
      "all is well" about something nobody scanned.
    * The ranking of the riskiest environments is explicit and printed in the document (`rank_key`): the environment
      report's `overall_risk_level` first, then the open Critical, High, KEV and total counts, the priority score sum
      and the name. The gamified score of the weekly report is never used.
    * `findings` holds at most `PORTFOLIO_TOP_FINDINGS` open findings, at most `PORTFOLIO_TOP_PER_ENVIRONMENT` per
      environment, the ones in the CISA KEV catalogue first, then the most severe. They are the only rows in the
      snapshot; the full list is the environment's own report.

Bounds are code constants, not settings: more than `PORTFOLIO_MAX_ENVIRONMENTS` environments or more than
`PORTFOLIO_MAX_ROWS` findings in all is refused when the report is requested (`LocalizedError`, permanent).
"""
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import func

from models import db
from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport
from services import scan_report_audit
from services import scan_report_service as svc
from services.scan_report_service import ReportScope, ScanReportError, ScopeTooLarge
from services.parsers import scan_meta
from utils.errors import N_

logger = logging.getLogger(__name__)

#: Environments one report may cover; more is refused ("narrow the environment type or ask for a project report").
PORTFOLIO_MAX_ENVIRONMENTS = 40
#: Light finding rows one report may read in all (the sum over its environments). A light row is a few hundred bytes
#: in the database and a few KB as a dict, and only one environment's rows are held at a time.
PORTFOLIO_MAX_ROWS = 20000
#: The findings the document names, and the most one environment may contribute to them.
PORTFOLIO_TOP_FINDINGS = 50
PORTFOLIO_TOP_PER_ENVIRONMENT = 10
#: The riskiest environments the executive summary lists.
PORTFOLIO_RISKIEST = 10
#: With the detail section on, the first findings that get their description (the document names at most
#: `PORTFOLIO_TOP_FINDINGS`, so every one of them does; half the environment report's cap, as the plan sets it).
PORTFOLIO_DETAIL_MAX = svc.SCAN_REPORT_MAX_DETAILED // 2
#: A summary document lists what matters, so it starts at Medium (an environment report starts at Low).
PORTFOLIO_DEFAULT_MIN_SEVERITY = 'Medium'
ENVIRONMENT_TYPES = ('all', 'ci_cd', 'pentest')
_TOP_OWASP_PER_ENVIRONMENT = 3
_WORST_ENVIRONMENTS_PER_CATEGORY = 3
_CRITICAL_GROUPS = 3
_RECOMMENDATIONS_MAX = svc._RECOMMENDATIONS_MAX + 2

#: The order `rank_key` puts the risk levels in (the riskiest first).
_RISK_ORDER = {svc.RISK_CRITICAL: 0, svc.RISK_HIGH: 1, svc.RISK_MEDIUM: 2, svc.RISK_LOW: 3, svc.RISK_NONE: 4}
#: Why an environment of a frozen scope is not in the report.
EXCLUDED_REMOVED = 'removed'
#: Review 086 R3: an environment moved to a project outside the frozen scope after the request.
EXCLUDED_MOVED = 'moved'


class NoEnvironments(ScanReportError):
    """The scope has no environment at all (nothing to report on). Permanent for this scope."""


class TooManyEnvironments(ScanReportError):
    """More than `PORTFOLIO_MAX_ENVIRONMENTS` environments. Permanent for this scope."""


class PortfolioTooLarge(ScopeTooLarge):
    """More than `PORTFOLIO_MAX_ROWS` findings over all environments. Permanent for this scope."""


# -- scope ----------------------------------------------------------------------------------------------------------

@dataclass
class PortfolioScope:
    """What a project or portfolio report covers. `root` is the `NativeProject` (kind `project`) or the portfolio
    `NativeProduct` (kind `portfolio`); `environments` are the covered environments in the order the document lists
    them (project, then environment name); `projects` are `{'id', 'name', 'removed'}` for the covered projects, the
    names of a frozen scope as they were at request time when a project has gone since; `excluded` are environments
    of a frozen scope that cannot be read now (`{'environment_id', 'reason'}`). `report` is the queued row, when
    there is one, and supplies the document control section."""
    kind: str
    root: object
    options: dict
    projects: list
    environments: list
    excluded: list = field(default_factory=list)
    report: NativeScanReport | None = None

    @property
    def mode(self):
        return self.options['run']

    def freeze(self):
        """The scope as `n_scan_report.scope_json` keeps it: what production reads instead of looking again. Ids and
        names only, so the row stays small and holds nothing a person decided."""
        return {
            'kind': self.kind,
            'root': {'id': self.root.id, 'name': self.root.name},
            'project_ids': [p['id'] for p in self.projects],
            'projects': [{'id': p['id'], 'name': p['name']} for p in self.projects],
            'environment_ids': [e.id for e in self.environments],
            'environment_type': self.options['environment_type'],
            'excluded': list(self.excluded),
            'frozen_at': svc._iso(datetime.now(timezone.utc)),
        }


def normalize_portfolio_options(options=None, *, language=None):
    """The form's choices for a project or portfolio report: `scan_report_service.normalize_options` with this
    report's own defaults. Minimum severity starts at Medium, the detail section is off (K2), no command-line
    appendix, no compliance appendix (a one-line summary waits for a follow-up), and a single chosen run means
    nothing for many environments. `environment_type` is `all`, `ci_cd` or `pentest`."""
    raw = dict(options or {})
    if not raw.get('min_severity'):
        raw['min_severity'] = PORTFOLIO_DEFAULT_MIN_SEVERITY
    if raw.get('detail') is None:
        raw['detail'] = False
    raw['appendix_b'] = False
    raw['compliance'] = False
    raw['regulatory_context'] = False
    opts = svc.normalize_options(raw, language=language)
    if opts['run'] == svc.RUN_IMPORT:
        raise ScanReportError(N_('A single scan run cannot be chosen for a project or product report.'))
    environment_type = raw.get('environment_type') or 'all'
    if environment_type not in ENVIRONMENT_TYPES:
        raise ScanReportError(N_('Unknown environment type: %(type)s.'), type=str(environment_type)[:40])
    opts['scan_tool_id'] = None
    opts['test_import_id'] = None
    opts['environment_type'] = environment_type
    return opts


def resolve_portfolio_scope(root, kind, options=None, report=None, session=None):
    """The scope of a project or portfolio report. Access is the caller's (route) business.

    With no `report`, or a report with no frozen scope, the environments are read now: every environment whose
    `product_id` is one of the root's projects, filtered by `environment_type`. With a `report` whose `scope_json`
    names environments (the request froze them), exactly those that still exist are the scope, and the ones that
    do not are listed in `excluded`. An empty scope or one over `PORTFOLIO_MAX_ENVIRONMENTS` is refused."""
    s = session if session is not None else db.session
    if kind not in (NativeScanReport.KIND_PROJECT, NativeScanReport.KIND_PORTFOLIO):
        raise ValueError(f'{kind!r} is not a project or portfolio report kind')
    if root is None:
        raise ScanReportError(N_('The project or product does not exist.'))
    opts = normalize_portfolio_options(options)
    frozen = report.scope_json if report is not None and isinstance(report.scope_json, dict) else None
    if frozen is not None and isinstance(frozen.get('environment_ids'), list):
        projects, environments, excluded = _frozen_scope(s, frozen)
    else:
        projects, environments = _live_scope(s, root, kind, opts['environment_type'])
        excluded = []
    if not environments:
        raise NoEnvironments(N_('No environment was found for this scope.'))
    if len(environments) > PORTFOLIO_MAX_ENVIRONMENTS:
        raise TooManyEnvironments(N_('The report would cover %(count)d environments and the limit is %(limit)d. '
                                     'Narrow the environment type or ask for a project report.'),
                                  count=len(environments), limit=PORTFOLIO_MAX_ENVIRONMENTS)
    return PortfolioScope(kind=kind, root=root, options=opts, projects=projects, environments=environments,
                          excluded=excluded, report=report)


def _live_scope(s, root, kind, environment_type):
    """(projects, environments) as the database holds them now. Environments by `NativeEnvironment.product_id`."""
    if kind == NativeScanReport.KIND_PROJECT:
        project_rows = [root]
    else:
        project_rows = (s.query(NativeProject).filter(NativeProject.prod_type_id == root.id)
                        .order_by(func.lower(NativeProject.name), NativeProject.id).all())
    projects = [{'id': p.id, 'name': p.name, 'removed': False} for p in project_rows]
    if not projects:
        return projects, []
    query = (s.query(NativeEnvironment).join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
             .filter(NativeEnvironment.product_id.in_([p['id'] for p in projects])))
    if environment_type != 'all':
        query = query.filter(NativeEnvironment.type == environment_type)
    environments = query.order_by(func.lower(NativeProject.name), func.lower(NativeEnvironment.name),
                                  NativeEnvironment.id).all()
    return projects, environments


def _frozen_scope(s, frozen):
    """(projects, environments, excluded) for a scope the request froze: the environments it named, in its order,
    that still exist and still belong to one of its projects. A gone environment is `excluded` with reason `removed`,
    one moved to a project outside the frozen ones with reason `moved` (review 086 R3: its findings are not the
    requester's to read); a gone project keeps the name it had."""
    ids = [int(i) for i in frozen['environment_ids']]
    project_ids = [int(i) for i in frozen.get('project_ids') or []]
    found = {e.id: e for e in s.query(NativeEnvironment).filter(NativeEnvironment.id.in_(ids or [-1])).all()}
    allowed = set(project_ids)
    moved = {i for i, e in found.items() if allowed and e.product_id not in allowed}
    environments = [found[i] for i in ids if i in found and i not in moved]
    excluded = [dict(item) for item in frozen.get('excluded') or [] if isinstance(item, dict)]
    excluded += [{'environment_id': i, 'reason': EXCLUDED_REMOVED} for i in ids if i not in found]
    excluded += [{'environment_id': i, 'reason': EXCLUDED_MOVED} for i in ids if i in moved]
    names = {int(p['id']): p.get('name') for p in frozen.get('projects') or [] if isinstance(p, dict) and 'id' in p}
    live = {p.id: p for p in s.query(NativeProject).filter(NativeProject.id.in_(project_ids or [-1])).all()}
    projects = [{'id': i, 'name': live[i].name if i in live else names.get(i), 'removed': i not in live}
                for i in project_ids]
    return projects, environments, excluded


def _environment_scope(environment, options):
    """The environment report's `ReportScope` for one environment of a portfolio, with the portfolio's choices. Run,
    states and minimum severity are the portfolio's; no scanner or single run is chosen."""
    return ReportScope(environment=environment, project=environment.product, scan_tool=None, test_import=None,
                       options=options)


def count_rows_portfolio(scope, session=None):
    """How many light finding rows the report would read: the sum of `count_rows` over its environments. Stops adding
    once it is over `PORTFOLIO_MAX_ROWS`, so a huge portfolio is refused without counting all of it."""
    s = session if session is not None else db.session
    total = 0
    for environment in scope.environments:
        total += svc.count_rows(_environment_scope(environment, scope.options), session=s)
        if total > PORTFOLIO_MAX_ROWS:
            break
    return total


# -- the request ----------------------------------------------------------------------------------------------------

def _scope_summary(scope):
    label = 'project' if scope.kind == NativeScanReport.KIND_PROJECT else 'portfolio'
    return f'{label}: {scope.root.name} ({len(scope.environments)} env)'


def _format_note(fmt):
    """The audit detail's suffix for a file that is not the default PDF (RPT-02)."""
    return '' if fmt == NativeScanReport.FORMAT_PDF else f'; {fmt}'


def enqueue_portfolio(scope, options=None, user=None, session=None, *, fmt=None):
    """`scan_report_service.enqueue` for a project or portfolio root: write the queued request and audit it.

    `scope` is a `PortfolioScope`; `options` (the form's choices) replace its own when given. The environments are
    frozen into `scope_json` now: production reads that set, not the database's state of the day. Refuses an empty
    or too large scope and more than `PORTFOLIO_MAX_ROWS` findings at once. A project report keeps the project in
    `project_id`, a portfolio report the portfolio in `product_type_id`, and neither has an environment. The revision
    counts the reports of the same root and kind. RPT-02: `fmt` is the file's format (the row's `format`); both formats
    share `PORTFOLIO_MAX_ROWS`, which is the CSV limit already."""
    from utils.audit import human_actor, log_action
    s = session if session is not None else db.session
    if user is None:
        raise ScanReportError(N_('A report is requested by a signed-in user.'))
    fmt = svc.normalize_format(fmt)
    if options is not None:
        scope = resolve_portfolio_scope(scope.root, scope.kind, options, session=s)
    opts = scope.options
    rows = count_rows_portfolio(scope, session=s)
    if rows > PORTFOLIO_MAX_ROWS:
        raise PortfolioTooLarge(N_('The report would read %(rows)d findings and the limit is %(limit)d. Raise the '
                                   'minimum severity or ask for fewer environments.'),
                                rows=rows, limit=PORTFOLIO_MAX_ROWS)
    is_project = scope.kind == NativeScanReport.KIND_PROJECT
    revision_query = (s.query(func.max(NativeScanReport.revision))
                      .filter(NativeScanReport.kind == scope.kind, NativeScanReport.environment_id == None))   # noqa: E711
    revision_query = revision_query.filter((NativeScanReport.project_id if is_project
                                            else NativeScanReport.product_type_id) == scope.root.id)
    revision = (revision_query.scalar() or 0) + 1
    report = NativeScanReport(
        report_no=NativeScanReport.next_report_no(s), revision=revision, kind=scope.kind,
        environment_id=None, project_id=scope.root.id if is_project else None,
        product_type_id=None if is_project else scope.root.id, scope_json=scope.freeze(),
        scan_tool_id=None, test_import_id=None,
        language=opts['language'], classification=opts['classification'] or None,
        prepared_for=opts['prepared_for'] or None, title=opts['title'] or None, options=opts, format=fmt,
        status=NativeScanReport.STATUS_QUEUED, requested_by_id=user.id)
    try:
        s.add(report)
        log_action('scan_report_requested', target_type='project' if is_project else 'product',
                   target_id=scope.root.id, detail=f'{report.report_no} ({_scope_summary(scope)}{_format_note(fmt)})', session=s,
                   commit=False, actor=human_actor(user))
        s.commit()
    except Exception:
        s.rollback()
        raise
    return report


# -- ranking and selection ------------------------------------------------------------------------------------------

def rank_key(record):
    """The order of the riskiest environments, the rule the document prints: risk level (Critical first), open
    Critical, open High, open findings in the KEV catalogue, open findings, the sum of their priority scores, then
    the environment name (project name and id only break a tie of names). Only counts, so anyone can check it."""
    counts = record['counts']
    open_by = {sev: counts['matrix'][sev]['open'] for sev in svc.SEVERITIES}
    return (_RISK_ORDER[record['risk']], -open_by['Critical'], -open_by['High'], -counts['kev_open'],
            -counts['by_state']['open'], -record['priority_sum'], record['name'].lower(), record['project'].lower(),
            record['id'])


def finding_key(row):
    """The order of the findings the document names: KEV first, then the environment report's own order (severity,
    title, location, line, id)."""
    return (not row['kev'],) + svc._sort_key(row)


def _priority_sum(rows):
    return int(round(sum(float(r['priority'] or 0) for r in rows if r['state'] == 'open')))


def _light_stream(test, run, dates, manual):
    """A scanner stream of an environment as the portfolio prints it: the scanner, its version when the run recorded
    one, the date and the revision scanned. `scan_recorded` says whether the run carried scan metadata at all."""
    meta = run.scan_metadata if run is not None and isinstance(run.scan_metadata, dict) else {}
    info = manual.get(run.id) if run is not None else None
    return {
        'tool': test.scan_tool.name if test.scan_tool else None,
        'category': test.scan_tool.category if test.scan_tool else None,
        'branch_tag': test.branch_tag, 'commit_hash': test.commit_hash,
        'scan_date': svc._iso(dates.get(run.id) or test.scan_date) if run is not None else svc._iso(test.scan_date),
        'import_id': run.id if run is not None else None,
        'imported_at': svc._iso(run.created) if run is not None else None,
        'tool_version': str(meta.get('tool_version') or (info or {}).get('scanner_version') or '')[:60] or None,
        'ruleset_version': str(meta.get('ruleset_version') or (info or {}).get('ruleset_version') or '')[:60] or None,
        'scan_recorded': scan_meta.recorded(meta),    # RPT-02 part 4: the backfill markers alone are not a record
    }


def _owasp_rows(owasp):
    """An environment's non-zero OWASP 2025 rows: open findings by severity count the matrix and the ranking read."""
    return [{'code': c['code'], 'open': c['open_count'], 'critical': c['open']['Critical'], 'high': c['open']['High'],
             'total': c['count']}
            for c in owasp['categories'] if c['count']]


def _read_environment(s, environment, options):
    """One environment, read light: `(record, candidates, critical_groups, aggregates)`. `record` is what the
    document prints per environment; `candidates` the open rows that may be named (at most
    `PORTFOLIO_TOP_PER_ENVIRONMENT`, best first); the rows themselves are dropped by the caller."""
    escope = _environment_scope(environment, options)
    try:
        streams, rows = svc.collect_rows(escope, s, light=True, max_rows=PORTFOLIO_MAX_ROWS)
    except svc.NoScanRun:
        streams, rows = [], []
    except ScopeTooLarge as exc:
        # One environment alone above the whole portfolio's cap: the portfolio's sentence, not the environment report's.
        raise PortfolioTooLarge(N_('The report would read %(rows)d findings and the limit is %(limit)d. Raise the '
                                   'minimum severity or ask for fewer environments.'),
                                rows=exc.params['rows'], limit=PORTFOLIO_MAX_ROWS) from exc
    no_run = not any(run is not None for _test, run in streams)
    import_ids = [run.id for _t, run in streams if run is not None]
    dates = svc._scan_dates(s, import_ids)
    manual = svc._manual_scan_info(s, import_ids)
    stream_rows = [_light_stream(t, run, dates, manual) for t, run in streams if run is not None]
    scan_dates = sorted(r['scan_date'] for r in stream_rows if r['scan_date'])

    counts = svc._counts(rows)
    owasp = svc._owasp_section(rows)
    accepted = svc._risk_acceptances(s, [r['id'] for r in rows if r['state'] == 'risk_accepted'])
    ends = sorted(v['expires'] for v in accepted.values() if v.get('expires'))
    top = sorted(((c['open_count'], c['code'], c) for c in owasp['categories']
                  if c['code'] != svc.OWASP_UNMAPPED and c['open_count']), key=lambda t: (-t[0], t[1]))
    record = {
        'id': environment.id, 'project': environment.product.name, 'project_id': environment.product_id,
        'name': environment.name, 'type': environment.type, 'scm_uri': environment.source_code_management_uri,
        'no_run': no_run, 'streams': stream_rows,
        'scan_date_to': scan_dates[-1] if scan_dates else None,
        'counts': counts, 'risk': svc.overall_risk_level(counts), 'priority_sum': _priority_sum(rows),
        'owasp_top3': [{'code': code, 'open': n, 'critical': c['open']['Critical'], 'high': c['open']['High']}
                       for n, code, c in top[:_TOP_OWASP_PER_ENVIRONMENT]],
        'owasp_rows': _owasp_rows(owasp),
        'ra_first_end': ends[0] if ends else None,
    }
    open_rows = [r for r in rows if r['state'] == 'open']
    candidates = sorted(open_rows, key=finding_key)[:PORTFOLIO_TOP_PER_ENVIRONMENT]
    for row in candidates:
        row['environment_id'] = environment.id
        row['environment'] = environment.name
        row['project'] = environment.product.name
    critical = {}
    for r in open_rows:
        if r['severity'] == 'Critical':
            label = r['category'] or r['title'] or ''
            critical[label] = critical.get(label, 0) + 1
    return record, candidates, critical, {'owasp': owasp, 'standards': svc._standards(rows), 'rows': len(rows)}


def _merge_counts(total, counts):
    total['total'] += counts['total']
    total['kev_open'] += counts['kev_open']
    for sev in svc.SEVERITIES:
        total['by_severity'][sev] += counts['by_severity'][sev]
        for state in svc.STATES:
            total['matrix'][sev][state] += counts['matrix'][sev][state]
    for state in svc.STATES:
        total['by_state'][state] += counts['by_state'][state]


def _merge_owasp(total, owasp):
    for cat, part in zip(total['categories'], owasp['categories']):
        cat['count'] += part['count']
        cat['open_count'] += part['open_count']
        for sev in svc.SEVERITIES:
            cat['open'][sev] += part['open'][sev]
            cat['total'][sev] += part['total'][sev]
    by_code = {c['code']: c for c in total['api']}
    for part in owasp['api']:
        by_code[part['code']]['count'] += part['count']
        by_code[part['code']]['open_count'] += part['open_count']
    for key, n in owasp['sources'].items():
        total['sources'][key] += n


def _empty_owasp():
    """The portfolio's OWASP section before any environment is added: every category zero, the API rows all present
    (only those with findings stay at the end), no `top` lists (the document names the worst environments instead)."""
    empty = svc._owasp_section([])
    for cat in empty['categories']:
        cat.pop('top', None)
    empty['api'] = [{'code': code, 'open_count': 0, 'count': 0} for code in svc.OWASP_API_CODES]
    return empty


def _worst_environments(records):
    """For each OWASP 2025 category (and "not mapped"), the ids of the environments with the most open findings in it,
    worst first: open Critical, open High, open findings, then the environment's rank. At most three."""
    worst = {}
    for code in svc.OWASP_CODES + (svc.OWASP_UNMAPPED,):
        scored = []
        for record in records:
            row = next((r for r in record['owasp_rows'] if r['code'] == code and r['open']), None)
            if row:
                scored.append((-row['critical'], -row['high'], -row['open'], record['rank'], record['id']))
        if scored:
            worst[code] = [item[-1] for item in sorted(scored)[:_WORST_ENVIRONMENTS_PER_CATEGORY]]
    return worst


def collect_portfolio(scope, session=None):
    """Everything a project or portfolio report prints, as one JSON-safe dict that does not depend on the language
    (the layout is in the module docstring). `data['document']` is the only part that is not scope data; the
    snapshot hash leaves it out, so the same scope gives the same hash whenever it is read.

    Raises `PortfolioTooLarge` above `PORTFOLIO_MAX_ROWS` light rows in all (the scope may have grown since the
    request). An environment with no scan run is a record with `no_run`, not an error."""
    from utils.helpers import get_app_version

    s = session if session is not None else db.session
    opts = scope.options
    total = svc._counts([])
    owasp = _empty_owasp()
    standards = {'cwe_top25': 0, 'pci': {}}
    records, pool, critical_groups, read_rows = [], [], {}, 0
    with s.no_autoflush:
        for environment in scope.environments:
            record, candidates, critical, parts = _read_environment(s, environment, opts)
            read_rows += parts['rows']
            if read_rows > PORTFOLIO_MAX_ROWS:
                raise PortfolioTooLarge(N_('The report would read %(rows)d findings and the limit is %(limit)d. Raise the '
                                           'minimum severity or ask for fewer environments.'),
                                        rows=read_rows, limit=PORTFOLIO_MAX_ROWS)
            records.append(record)
            pool += candidates
            _merge_counts(total, record['counts'])
            _merge_owasp(owasp, parts['owasp'])
            standards['cwe_top25'] += parts['standards']['cwe_top25']
            for item in parts['standards']['pci']:
                standards['pci'][item['tag']] = standards['pci'].get(item['tag'], 0) + item['count']
            for label, n in critical.items():
                critical_groups[label] = critical_groups.get(label, 0) + n

        records.sort(key=rank_key)
        for rank, record in enumerate(records, start=1):
            record['rank'] = rank
        owasp['api'] = [c for c in owasp['api'] if c['count']]
        owasp['worst_environments'] = _worst_environments(records)
        owasp['environments'] = [{'environment_id': r['id'], 'rows': r['owasp_rows']} for r in records]
        for record in records:
            record.pop('owasp_rows')
        selected = sorted(pool, key=finding_key)[:PORTFOLIO_TOP_FINDINGS]
        detailed = svc.enrich_rows(s, selected, texts=opts['detail'], text_limit=PORTFOLIO_DETAIL_MAX)

        scanned = [r for r in records if not r['no_run']]
        dates = sorted(stream['scan_date'] for r in records for stream in r['streams'] if stream['scan_date'])
        ra_ends = sorted(r['ra_first_end'] for r in records if r['ra_first_end'])
        groups = sorted(critical_groups.items(), key=lambda kv: (-kv[1], kv[0]))[:_CRITICAL_GROUPS]
        project_rows = [{'id': p['id'], 'name': p['name'], 'removed': p['removed']} for p in scope.projects]
        root_is_project = scope.kind == NativeScanReport.KIND_PROJECT
        data = {
            'schema': svc.SNAPSHOT_SCHEMA,
            'kind': scope.kind,
            'scope': {
                'product': scope.root.product.name if root_is_project and scope.root.product else (
                    None if root_is_project else scope.root.name),
                'project': scope.root.name if root_is_project else None,
                'projects': project_rows,
                'environment_type': opts['environment_type'], 'mode': scope.mode,
                'environment_count': len(records), 'scanned_count': len(scanned),
                'excluded': list(scope.excluded),
                'scan_date_from': dates[0] if dates else None, 'scan_date_to': dates[-1] if dates else None,
            },
            'options': {k: opts[k] for k in ('run', 'states', 'min_severity', 'detail', 'group_by',
                                             'environment_type')},
            'environments': records,
            'counts': total,
            'summary': {
                'risk': svc.overall_risk_level(total),
                'open_critical': total['matrix']['Critical']['open'], 'open_high': total['matrix']['High']['open'],
                'kev_open': total['kev_open'], 'risk_accepted': total['by_state']['risk_accepted'],
                'false_positive': total['by_state']['false_positive'], 'ra_first_end': ra_ends[0] if ra_ends else None,
                'critical_groups': [{'label': label, 'n': n} for label, n in groups],
            },
            'owasp': owasp,
            'standards': {'cwe_top25': standards['cwe_top25'],
                          'pci': [{'tag': t, 'count': c} for t, c in sorted(standards['pci'].items())]},
            'findings': selected,
            'detailed': {'shown': len(detailed), 'total': len(selected)} if opts['detail'] else None,
        }
        data['scope_statement'] = scan_report_audit.collect_scope_statement(
            s, scope.environments, {r['id']: r['streams'] for r in records})
        data['document'] = svc._document(scope, get_app_version())
    return data


def portfolio_recommendations(data):
    """The priority recommendations of the portfolio's executive summary, derived from its data only: the three
    riskiest environments, the open Critical findings (by group), the KEV ones, environments nobody has scanned, the
    2025 categories with the most open findings, open High findings when nothing is Critical, and the nearest risk
    acceptance end date. Each item is `{'kind': ..., ...}`; the template puts the words to it."""
    counts, summary = data['counts'], data['summary']
    open_total = counts['by_state']['open']
    items = []
    riskiest = [e for e in data['environments'] if e['counts']['by_state']['open']][:3]
    if riskiest:
        items.append({'kind': 'riskiest', 'environments': [
            {'id': e['id'], 'project': e['project'], 'name': e['name'], 'risk': e['risk'],
             'open': e['counts']['by_state']['open']} for e in riskiest]})
    if summary['open_critical']:
        items.append({'kind': 'critical', 'n': summary['open_critical'], 'groups': summary['critical_groups']})
    if counts.get('kev_open'):
        items.append({'kind': 'kev', 'n': counts['kev_open']})
    unscanned = sum(1 for e in data['environments'] if e['no_run'])
    if unscanned:
        items.append({'kind': 'no_run', 'n': unscanned})
    categories = [c for c in data['owasp']['categories'] if c['code'] != svc.OWASP_UNMAPPED and c['open_count']]
    for cat in sorted(categories, key=lambda c: (-c['open_count'], c['code']))[:3]:
        items.append({'kind': 'owasp', 'code': cat['code'], 'open': cat['open_count'],
                      'critical': cat['open']['Critical'], 'high': cat['open']['High']})
    if summary['open_high'] and not summary['open_critical']:
        items.append({'kind': 'high', 'n': summary['open_high']})
    if summary['risk_accepted']:
        items.append({'kind': 'risk_accepted', 'n': summary['risk_accepted'], 'first_end': summary['ra_first_end']})
    if not open_total:
        items.append({'kind': 'clean', 'total': counts['total']})
    return items[:_RECOMMENDATIONS_MAX]


# -- the document (RPT-08 part 3) -----------------------------------------------------------------------------------

# The order of the environment table: project, then environment (the order a person looks things up in); the
# riskiest table has its own order, `rank_key`.
def _environment_sort_key(record):
    return (record['project'].lower(), record['name'].lower(), record['id'])


def _type_label(environment_type):
    from flask_babel import gettext
    return {'ci_cd': gettext('CI/CD'), 'pentest': gettext('Pentest')}.get(environment_type, environment_type or '')


def view(data, language):
    """`data` (a project or portfolio report, `collect_portfolio`) laid out for `templates/reports/scan_report_portfolio.html`:
    dates parsed (the template formats them in the report's language), bars sized, catalogue names and the labels of
    the enumerations looked up here in the report's language, the long hashes split. The template puts the sentences
    to it. `render_pdf` calls this through `scan_report_service._view_portfolio`, inside `force_locale(language)`."""
    import os
    from flask import current_app
    from flask_babel import gettext
    from services.branding_service import BrandingService
    from services.locale_service import LOCALE_NAMES, enum_label
    from services.settings_service import get_dashboard_url
    from services.standards_data import get_owasp_category

    document = data.get('document') or {}
    counts, summary, scope = data['counts'], data['summary'], data['scope']
    kind = data.get('kind') or NativeScanReport.KIND_PORTFOLIO
    snapshot = svc.snapshot_hash(data)
    generated = svc._parse_dt(document.get('generated_at'))

    open_by = {sev: counts['matrix'][sev]['open'] for sev in svc.SEVERITIES}
    biggest = max(open_by.values() or [0]) or 1
    open_total = counts['by_state']['open'] or 1
    # The bar is cells of the row itself, as percentages of the 64 that the middle column takes: a table nested in a
    # cell cannot be narrower than its padding, and xhtml2pdf raises when it is (a severity with 1 of 1,000 findings).
    bars = [{'severity': sev, 'count': open_by[sev], 'colour': svc.SEVERITY_COLOURS[sev],
             'share': round(100.0 * open_by[sev] / open_total),
             'fill': max(2, round(64.0 * open_by[sev] / biggest)) if open_by[sev] else 0}
            for sev in svc.SEVERITIES]
    for bar in bars:
        bar['rest'] = 64 - bar['fill']

    risk_colours = {svc.RISK_CRITICAL: svc.SEVERITY_COLOURS['Critical'], svc.RISK_HIGH: svc.SEVERITY_COLOURS['High'],
                    svc.RISK_MEDIUM: svc.SEVERITY_COLOURS['Medium'], svc.RISK_LOW: svc.SEVERITY_COLOURS['Low'],
                    svc.RISK_NONE: '#2f7d4f'}
    risk_labels = {svc.RISK_CRITICAL: enum_label('Critical', 'severity'), svc.RISK_HIGH: enum_label('High', 'severity'),
                   svc.RISK_MEDIUM: enum_label('Medium', 'severity'), svc.RISK_LOW: enum_label('Low', 'severity'),
                   svc.RISK_NONE: gettext('No open risk')}
    no_run_label = gettext('No scan run')

    def environment_row(e):
        e_open = {sev: e['counts']['matrix'][sev]['open'] for sev in svc.SEVERITIES}
        # Each distinct scanner once (a CI pipeline makes a test per run, and every one is a stream here); streams are in
        # test order, so the version of the newest stream that records one wins.
        by_tool = {}
        for stream in e['streams']:
            if stream['tool']:
                by_tool[stream['tool']] = stream['tool_version'] or by_tool.get(stream['tool'])
        scanners = [{'tool': tool, 'version': version} for tool, version in by_tool.items()]
        return {
            **e, 'label': svc._soften(f"{e['project']} › {e['name']}", 28),
            'project_label': svc._soften(e['project'], 28), 'name_label': svc._soften(e['name'], 28),
            'type_label': _type_label(e['type']),
            'open_by': e_open, 'open': e['counts']['by_state']['open'], 'kev': e['counts']['kev_open'],
            'ra': e['counts']['by_state']['risk_accepted'], 'fp': e['counts']['by_state']['false_positive'],
            'risk_label': no_run_label if e['no_run'] else risk_labels[e['risk']],
            'risk_colour': '#64748b' if e['no_run'] else risk_colours[e['risk']],
            'last_scan_day': svc._parse_date(e['scan_date_to']),
            'scanners': scanners, 'ra_first_end_day': svc._parse_date(e['ra_first_end']),
        }

    ranked = [environment_row(e) for e in data['environments']]            # already in `rank_key` order
    by_id = {e['id']: e for e in ranked}
    riskiest = [e for e in ranked if e['open']][:PORTFOLIO_RISKIEST]
    listed = sorted(ranked, key=_environment_sort_key)

    # OWASP Top 10 2025: names looked up here, so the snapshot holds codes and counts only.
    owasp = data['owasp']
    names = {code: (get_owasp_category(svc.OWASP_EDITION, code) or {}).get('name') for code in svc.OWASP_CODES}
    api_names = {code: (get_owasp_category(svc.OWASP_API_EDITION, code) or {}).get('name')
                 for code in svc.OWASP_API_CODES}
    categories = [{**cat, 'unmapped': cat['code'] == svc.OWASP_UNMAPPED,
                   'name': names.get(cat['code'])} for cat in owasp['categories']]
    open_in = {item['environment_id']: {r['code']: r['open'] for r in item['rows']} for item in owasp['environments']}
    worst = []
    for cat in categories:
        ids = owasp['worst_environments'].get(cat['code']) or []
        if ids:
            worst.append({'code': cat['code'], 'unmapped': cat['unmapped'], 'name': cat['name'],
                          'environments': [{'label': by_id[i]['label'], 'open': open_in.get(i, {}).get(cat['code'], 0)}
                                           for i in ids if i in by_id]})
    api = [{**cat, 'name': api_names.get(cat['code'])} for cat in owasp['api']]

    findings = []
    for position, f in enumerate(data['findings'], start=1):
        findings.append({**f, 'no': position, 'title': svc._soften(f['title']),
                         'category': svc._soften(f.get('category')),
                         'where': svc._soften(f"{f['project']} › {f['environment']}", 28),
                         'first_seen_day': svc._parse_date(f.get('first_seen')),
                         'owasp': [{'code': c, 'name': names.get(c)} for c in f.get('owasp_2025') or []]})
    advice = []
    for item in portfolio_recommendations(data):
        item = dict(item)
        if item['kind'] == 'riskiest':
            item['environments'] = [{**e, 'label': svc._soften(f"{e['project']} › {e['name']}", 28),
                                     'risk_label': risk_labels[e['risk']]} for e in item['environments']]
        item['name'] = names.get(item.get('code'))
        item['first_end_day'] = svc._parse_date(item.get('first_end'))
        advice.append(item)

    risk = summary['risk']
    detail_findings = [f for f in findings if 'text' in f]
    classification = document.get('classification')
    projects = [{**p, 'label': svc._soften(p['name'] or '', 28)} for p in scope['projects']]
    excluded = list(scope.get('excluded') or [])
    return {
        'site_name': BrandingService.get_branding_context()['site_name'],
        'logo': svc._logo(),
        'language_name': LOCALE_NAMES.get(language, language),
        'fonts_dir': os.path.join(current_app.root_path, 'static', 'fonts'),
        'verify_url': f"{get_dashboard_url().rstrip('/')}/reports/scan/verify",
        'data': data, 'kind': kind, 'doc': document, 'scope': scope, 'options': data['options'], 'counts': counts,
        'summary': summary, 'bars': bars, 'severities': svc.SEVERITIES, 'states': svc.STATES,
        'state_labels': {state: enum_label(state, 'finding_state') for state in svc.STATES},
        'severity_colours': svc.SEVERITY_COLOURS, 'has_fortify': False,
        'environments': listed, 'riskiest': riskiest, 'environment_type_label': {
            'all': gettext('All environment types'), 'ci_cd': gettext('CI/CD environments only'),
            'pentest': gettext('Pentest environments only')}.get(scope['environment_type'], scope['environment_type']),
        'projects': projects, 'projects_removed': sum(1 for p in projects if p['removed']),
        'excluded': excluded, 'unscanned': sum(1 for e in ranked if e['no_run']),
        'owasp': {'categories': categories, 'api': api, 'sources': owasp['sources'], 'worst': worst,
                  'mapped': sum(c['count'] for c in categories if not c['unmapped'])},
        'findings': findings, 'detail_findings': detail_findings, 'detailed': data.get('detailed'),
        'standards': data['standards'], 'advice': advice,
        'risk': risk, 'risk_label': risk_labels[risk], 'risk_colour': risk_colours[risk],
        'appendix': {'standards': 'A', 'definitions': 'B'},
        'snapshot': snapshot, 'snapshot_lines': [snapshot[:32], snapshot[32:]],
        'generated_at': generated, 'generated_local': svc._local(generated) if generated else None,
        'classification': classification, 'language': language,
        'requested_by': document.get('requested_by'),
        'schedule': document.get('schedule'),
        'requested_at': svc._parse_dt(document.get('requested_at')),
        'last_scan_day': svc._parse_date(scope.get('scan_date_to')),
        'first_scan_day': svc._parse_date(scope.get('scan_date_from')),
        'ra_first_end_day': svc._parse_date(summary.get('ra_first_end')),
    }
