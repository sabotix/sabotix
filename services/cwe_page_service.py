"""
CVP-09 part 1 — the view model of the in-app CWE page (`/cwe/<n>`).

Two kinds of data, kept apart on the page and here:

1. **The catalogue entry**: MITRE's name, short name, description, kind, abstraction and status from the bundled
   catalogue (`services.cwe_catalog`, CVP-06), the Top 25 rank, the OWASP Top 10 **2025** categories and the
   catalogue's version and attribution. The same for every viewer, read from memory, never from the network.
2. **The open risk in this install**: the open *code* findings that carry the CWE in the projects the viewer may see.
   Counts, severity mix, project and environment names, the finding preview and the related CVEs all come from it.

Rules this module keeps, each one a way the page would otherwise go wrong:

* **One finding set, the findings list's.** `open_code_findings_filter()` is `FindingsService._cwe_filter([n])`,
  `_robust_active_filter()` and `NOT _dependency_finding_filter(None)`: exactly what `/findings?cwe=<n>&category=code`
  filters on (`FindingsService._build_findings_query`, `active_only` is the list's default). The viewer's projects
  narrow it the way that query's `product_ids` does, `NativeEnvironment.product_id IN (...)`, never through the old
  engagement link. Every one of the four queries uses this one predicate, so a count and the list its link opens
  cannot disagree, and the drill-downs (`product_id=`, `cve=`) each list their own group's number.
* **The viewer's scope** (the CVE page's contract, FDI-11): `product_ids=None` is "no restriction" (admin, sec_admin,
  manager: `portfolio_reach_service.viewer_scope`), a collection is "only these projects", and an empty collection is
  "sees nothing" and is answered without a single query. `resolve_viewer_scope()` fails closed: a scope that cannot
  be resolved is `[]`, never None.
* **A fixed number of SELECTs**: at most four (summary, top projects, preview, related CVEs), aggregates and limited
  reads, never one per project or finding; one when the CWE has no open finding in scope, none for an empty scope.
  They run in one savepoint; a failure is logged, the session stays usable and the page shows `counts_failed`.
* **`ix_n_finding_cwe_open`** (migration 233): a partial index on `cwe` with the robust-active predicate, which is
  the equality `_cwe_filter` produces plus the filter every query here carries.
* **K1 (b)**: a number the catalogue does not know gets a page only when the viewer can see an open finding with it;
  otherwise `build_cwe_page()` returns None (the route's 404, drawn as a CWE-specific not-found page from
  `unknown_cwe()`; any other 404 stays the generic page). **K4 (a)**: an unreadable catalogue raises
  `CatalogueUnavailable` (the route's 500 with a correlation id), never a page that passes a missing definition off
  as normal data.
* **OWASP Top 10 2025 only** (`standards_data.CWE_TO_OWASP_2025`); the 2021 map is not imported.
"""
import logging
import re
from dataclasses import dataclass, field

from sqlalchemy import and_, func, not_

logger = logging.getLogger(__name__)

#: The largest CWE number the page accepts (six digits, as `/findings?cwe=` reads it).
MAX_NUMBER = 999999
#: List limits (K2 b, K3 b); what is left over is counted, not listed.
MAX_FINDINGS = 6
MAX_PROJECTS = 5
MAX_CVES = 6
#: The severities the summary counts, in the order the page shows them. Anything else is `other`.
SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')
#: The OWASP Top 10 edition this page maps to (OWASP-07: 2025 only).
OWASP_EDITION = '2025'

_CWE_ID_RE = re.compile(r'(?:CWE-)?(\d{1,6})', re.IGNORECASE)
#: A related CVE is shown only when its id is a valid CVE id (what `/cve/<id>` serves).
_CVE_PATTERN = r'^CVE-[0-9]{4}-[0-9]{4,}$'
_CVE_RE = re.compile(_CVE_PATTERN)
_UPSTREAM_URL = 'https://cwe.mitre.org/data/definitions/{number}.html'


class CatalogueUnavailable(Exception):
    """The bundled CWE catalogue could not be read (K4 a): a broken install, shown as a 500, never as data."""


@dataclass
class SeverityCount:
    severity: str          # one of SEVERITIES, or 'other'
    count: int


@dataclass
class ProjectRow:
    project_id: int
    name: str
    findings: int
    environments: int


@dataclass
class FindingRow:
    finding_id: int
    title: str
    severity: str
    project_id: int | None
    project_name: str
    environment_id: int | None
    environment_name: str
    scanner: str
    first_seen: object      # date the finding was found (its `date`, else its creation date)
    age_days: int
    file_path: str
    line: int | None
    cve: str                # a valid CVE id or ''


@dataclass
class CveGroup:
    cve: str
    findings: int


@dataclass
class OwaspCategory:
    code: str               # 'A05'
    version: str            # always OWASP_EDITION
    name: str               # the category's English name, as the standards pages show it
    summary: str            # in the request's language (standards_data.localized_summary)


@dataclass
class CweEnvironment:
    """The viewer-scoped "In our environment" box."""
    open_findings: int = 0
    projects: int = 0
    environments: int = 0
    oldest_open_days: int | None = None
    severity: list = field(default_factory=list)       # [SeverityCount] in SEVERITIES order, 'other' last if any
    top_projects: list = field(default_factory=list)   # [ProjectRow], at most MAX_PROJECTS
    more_projects: int = 0
    more_findings: int = 0                             # open findings in the projects beyond top_projects
    scoped: bool = False                               # True when the viewer's scope narrowed the counts
    failed: bool = False


@dataclass
class CwePage:
    number: int
    in_catalogue: bool = False
    name: str = ''                  # MITRE's official name (upstream text, English)
    short_name: str = ''
    description: str = ''
    kind: str = ''                  # raw catalogue value: 'weakness', 'category', 'view'
    abstraction: str = ''           # raw: 'Pillar', 'Class', 'Base', 'Variant', 'Compound', ''
    status: str = ''                # raw: 'Stable', 'Draft', 'Incomplete', 'Deprecated', ...
    top25_rank: int | None = None
    top25_year: int | None = None
    owasp_categories: list = field(default_factory=list)   # [OwaspCategory]
    environment: CweEnvironment = field(default_factory=CweEnvironment)
    findings: list = field(default_factory=list)           # [FindingRow], at most MAX_FINDINGS
    related_cves: list = field(default_factory=list)       # [CveGroup], at most MAX_CVES
    more_cves: int = 0
    catalogue_version: str = ''
    catalogue_date: str = ''
    catalogue_attribution: str = ''
    upstream_url: str = ''
    counts_failed: bool = False

    @property
    def cwe_id(self):
        return f'CWE-{self.number}'

    @property
    def more_findings(self):
        """Open findings in scope that the preview does not list."""
        return max(0, self.environment.open_findings - len(self.findings))


@dataclass
class UnknownCwe:
    """What the not-found page of a well-formed number says (K1 b): the number, the catalogue it was looked up in, and
    the MITRE link the reader can check it at."""
    number: int
    catalogue_version: str = ''
    catalogue_date: str = ''
    upstream_url: str = ''

    @property
    def cwe_id(self):
        return f'CWE-{self.number}'


def unknown_cwe(number):
    """The view model of the not-found page for `number` (normalized, in range). Raises `CatalogueUnavailable`."""
    from services import cwe_catalog
    try:
        version, released = cwe_catalog.version()
    except Exception as exc:
        raise CatalogueUnavailable('the bundled CWE catalogue could not be read') from exc
    return UnknownCwe(number=number, catalogue_version=version or '', catalogue_date=released or '',
                      upstream_url=_UPSTREAM_URL.format(number=number))


@dataclass
class ViewerScope:
    product_ids: object             # None = no restriction; a list = only these projects (empty = nothing)
    failed: bool = False
    narrowed: bool = False          # True only when the list leaves out a project the page would count unscoped


def normalize_cwe_id(raw):
    """The CWE number in `raw` (`89`, `CWE-89`, `cwe-89`, `0089`), or None for anything else.

    Zero, a sign, a decimal point, an empty value or more than six digits is None (the route's 404). The route
    redirects to `/cwe/<number>` when `raw` is not already `str(number)`.
    """
    match = _CWE_ID_RE.fullmatch((raw or '').strip()) if isinstance(raw, str) else None
    if not match:
        return None
    number = int(match.group(1))
    return number if 0 < number <= MAX_NUMBER else None


def resolve_viewer_scope(session, user):
    """The viewer's projects (`portfolio_reach_service.viewer_scope`), failing closed.

    A scope that cannot be resolved is logged, the session rolled back, and the result is `[]` with `failed=True`: the
    page then shows the catalogue and no open finding, never every project's.
    """
    from services.portfolio_reach_service import viewer_scope
    try:
        ids = viewer_scope(user)
    except Exception:
        logger.warning("cwe_page: could not resolve the viewer's scope", exc_info=True)
        session.rollback()
        return ViewerScope(product_ids=[], failed=True, narrowed=True)
    return ViewerScope(product_ids=ids, narrowed=ids is not None and _leaves_out_a_project(session, ids))


def _leaves_out_a_project(session, ids):
    """True when some project is not in `ids`, so the page's counts really are narrower than an unscoped viewer's.

    One indexed SELECT with LIMIT 1. A user without grants holds every project today (the viewer baseline), and the
    "only the projects you can access" note must not appear for them. A query that fails answers True: the note stays.
    """
    from models.native import NativeProject
    try:
        with session.begin_nested():
            query = session.query(NativeProject.id)
            if ids:
                query = query.filter(NativeProject.id.notin_(sorted(ids)))
            return query.limit(1).first() is not None
    except Exception:
        logger.warning("cwe_page: could not compare the viewer's scope with every project", exc_info=True)
        return True


def open_code_findings_filter(number):
    """The open code findings with CWE `number`: the predicate of `/findings?cwe=<number>&category=code`."""
    from services.findings_service import FindingsService
    return and_(FindingsService._cwe_filter([number]),
                FindingsService._robust_active_filter(),
                not_(FindingsService._dependency_finding_filter(None)))


def _scoped_query(session, number, product_ids, *columns):
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    query = (session.query(*columns)
             .select_from(NativeFinding)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .filter(open_code_findings_filter(number)))
    if product_ids is not None:
        query = query.filter(NativeEnvironment.product_id.in_(sorted(product_ids)))
    return query


def _load_summary(session, number, product_ids, env):
    from models.native import NativeEnvironment, NativeFinding
    from utils.helpers import calculate_age
    severity = func.lower(NativeFinding.severity)
    row = _scoped_query(
        session, number, product_ids,
        func.count(NativeFinding.id),
        func.count(func.distinct(NativeEnvironment.product_id)),
        func.count(func.distinct(NativeEnvironment.id)),
        func.min(func.coalesce(NativeFinding.date, func.date(NativeFinding.created))),
        *[func.count(NativeFinding.id).filter(severity == name) for name in SEVERITIES],
    ).one()
    total, projects, environments, oldest = (int(row[0] or 0), int(row[1] or 0), int(row[2] or 0), row[3])
    env.open_findings, env.projects, env.environments = total, projects, environments
    env.oldest_open_days = calculate_age(oldest) if total and oldest is not None else None
    counts = [int(c or 0) for c in row[4:]]
    env.severity = [SeverityCount(name, count) for name, count in zip(SEVERITIES, counts)]
    other = total - sum(counts)
    if other > 0:
        env.severity.append(SeverityCount('other', other))


def _load_top_projects(session, number, product_ids, env):
    from models.native import NativeEnvironment, NativeFinding, NativeProject
    findings = func.count(NativeFinding.id)
    rows = (_scoped_query(session, number, product_ids,
                          NativeEnvironment.product_id, NativeProject.name, findings,
                          func.count(func.distinct(NativeEnvironment.id)),
                          func.sum(findings).over())
            .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
            .group_by(NativeEnvironment.product_id, NativeProject.name)
            .order_by(findings.desc(), NativeProject.name, NativeEnvironment.product_id)
            .limit(MAX_PROJECTS)
            .all())
    env.top_projects = [ProjectRow(project_id=pid, name=name or f'Project {pid}', findings=int(count),
                                   environments=int(envs))
                        for pid, name, count, envs, _total in rows]
    in_projects = int(rows[0][4] or 0) if rows else 0
    env.more_projects = max(0, env.projects - len(env.top_projects))
    env.more_findings = max(0, in_projects - sum(p.findings for p in env.top_projects))


def _load_preview(session, number, product_ids):
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
    from services.advisory_identity import effective_cve_expr
    from utils.helpers import calculate_age
    rows = (_scoped_query(session, number, product_ids,
                          NativeFinding.id, NativeFinding.title, NativeFinding.severity, NativeFinding.date,
                          NativeFinding.created, NativeFinding.file_path, NativeFinding.line,
                          effective_cve_expr().label('effective_cve'),
                          NativeEnvironment.product_id, NativeProject.name.label('project_name'),
                          NativeEnvironment.id.label('environment_id'),
                          NativeEnvironment.name.label('environment_name'),
                          NativeScanTool.name.label('scanner'))
            .outerjoin(NativeProject, NativeProject.id == NativeEnvironment.product_id)
            .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
            # The findings list's order (priority first, then newest), with the id to make it deterministic.
            .order_by(NativeFinding.priority.desc().nulls_last(), NativeFinding.date.desc(), NativeFinding.id.desc())
            .limit(MAX_FINDINGS)
            .all())
    preview = []
    for (fid, title, severity, found, created, file_path, line, cve, pid, project_name, env_id, env_name,
         scanner) in rows:
        first_seen = found or (created.date() if created is not None else None)
        preview.append(FindingRow(
            finding_id=fid, title=title or '', severity=severity or '', project_id=pid,
            project_name=project_name or (f'Project {pid}' if pid is not None else ''),
            environment_id=env_id, environment_name=env_name or '', scanner=scanner or '',
            first_seen=first_seen, age_days=calculate_age(first_seen) if first_seen else 0,
            file_path=file_path or '', line=line, cve=cve if cve and _CVE_RE.match(cve) else ''))
    return preview


def _load_related_cves(session, number, product_ids):
    """Up to MAX_CVES valid CVE ids of the open findings in scope, by count, and how many groups there are in all.

    The effective CVE (ADV-12: a GHSA-only finding's resolved one), the value `/findings?cve=` matches, so each
    group's link lists its number. A subquery, so the GROUP BY names a plain column.

    The subquery is a fence (`OFFSET 0`): the planner does not pull the CVE-id regex down into the findings scan,
    where its guess (one row, where a common CWE has about a thousand) chose a nested loop that re-read the
    environments once per finding. Fenced, the scan keeps the estimate the list's count has and the joins hash.
    """
    from services.advisory_identity import effective_cve_expr
    inner = (_scoped_query(session, number, product_ids, effective_cve_expr().label('effective_cve'))
             .offset(0).subquery())
    cve = inner.c.effective_cve
    findings = func.count()
    rows = (session.query(cve, findings, func.count().over())
            .filter(cve.op('~')(_CVE_PATTERN))
            .group_by(cve)
            .order_by(findings.desc(), cve)
            .limit(MAX_CVES)
            .all())
    groups = [CveGroup(cve=value, findings=int(count)) for value, count, _total in rows]
    total = int(rows[0][2]) if rows else 0
    return groups, max(0, total - len(groups))


def load_open_findings(session, number, product_ids, scoped=None):
    """(CweEnvironment, [FindingRow], [CveGroup], more_cves) for the viewer's open code findings with CWE `number`.

    `product_ids`: None = no restriction; a collection = only these projects (empty = nothing, answered without
    querying). At most four SELECTs, one when there is no open finding. A failure leaves `environment.failed` set
    and every list empty. `scoped` (None = "whenever `product_ids` is a collection") is whether the note about the
    viewer's narrowed access is shown: `resolve_viewer_scope` passes `narrowed`.
    """
    if scoped is None:
        scoped = product_ids is not None
    env = CweEnvironment(scoped=scoped)
    if product_ids is not None and not product_ids:
        return env, [], [], 0
    try:
        with session.begin_nested():
            _load_summary(session, number, product_ids, env)
            preview, cves, more_cves = [], [], 0
            if env.open_findings:
                _load_top_projects(session, number, product_ids, env)
                preview = _load_preview(session, number, product_ids)
                cves, more_cves = _load_related_cves(session, number, product_ids)
    except Exception:
        logger.warning("cwe_page: open findings of CWE-%s could not be read", number, exc_info=True)
        return CweEnvironment(scoped=scoped, failed=True), [], [], 0
    return env, preview, cves, more_cves


def owasp_categories(number):
    """The OWASP Top 10 2025 categories the official mapping files CWE `number` under (all of them, in code order)."""
    from services.standards_data import CWE_TO_OWASP_2025, OWASP_TOP_10_2025, localized_summary
    categories = []
    for code in sorted(set(CWE_TO_OWASP_2025.get(number, []))):
        item = OWASP_TOP_10_2025.get(code)
        if not item:
            continue
        categories.append(OwaspCategory(code=code, version=OWASP_EDITION, name=item.get('name', ''),
                                        summary=localized_summary(OWASP_EDITION, code) or ''))
    return categories


def build_cwe_page(session, number, *, product_ids, scope_failed=False, scoped=None):
    """The view model for `/cwe/<number>`, or None when the page does not exist (K1 b: the route's 404).

    `number` must already be normalized (`normalize_cwe_id`). `product_ids` is the viewer's scope
    (`resolve_viewer_scope`); `scope_failed=True` marks the counts as failed (the scope passed is then `[]`).
    `scoped` is `ViewerScope.narrowed` (None: every collection counts as a narrowed scope).
    Raises `CatalogueUnavailable` when the bundled catalogue cannot be read (K4 a).
    """
    from services import cwe_catalog
    from services.threat_assessment_service import CWE_TOP25, CWE_TOP25_YEAR
    if not isinstance(number, int) or not 0 < number <= MAX_NUMBER:
        raise ValueError(f'not a CWE number: {number!r}')
    try:
        item = cwe_catalog.entry(number)
        version, released = cwe_catalog.version()
        attribution = cwe_catalog.attribution()
    except Exception as exc:
        raise CatalogueUnavailable('the bundled CWE catalogue could not be read') from exc

    page = CwePage(number=number, catalogue_version=version or '', catalogue_date=released or '',
                   catalogue_attribution=attribution or '', upstream_url=_UPSTREAM_URL.format(number=number))
    if item:
        page.in_catalogue = True
        page.name = item.get('name') or ''
        page.short_name = item.get('short') or ''
        page.description = item.get('description') or ''
        page.kind = item.get('kind') or ''
        page.abstraction = item.get('abstraction') or ''
        page.status = item.get('status') or ''
    if number in CWE_TOP25:
        page.top25_rank, page.top25_year = CWE_TOP25[number], CWE_TOP25_YEAR
    page.owasp_categories = owasp_categories(number)

    env, preview, cves, more_cves = load_open_findings(session, number, product_ids, scoped=scoped)
    if scope_failed:
        env.failed = True
    page.environment, page.findings, page.related_cves, page.more_cves = env, preview, cves, more_cves
    page.counts_failed = env.failed
    if not page.in_catalogue and not env.open_findings:
        return None
    return page
