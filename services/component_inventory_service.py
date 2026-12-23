"""INV-01: reading the component inventory (`n_scan_component`, MAL-01) for people. Read only: nothing here writes.

Part 1 (the project's Components page) is `environment_components`. The reader follows the rules of the writer
(`scan_component_service`):

- a stream (environment, scan tool, title, service) shows only its newest list (`current_list_tests`); older lists are
  history and never listed;
- an environment with no list is "no inventory", never an empty table: the absence of a package cannot be read from an
  environment that never listed any (the MAL-01 rule), so the page says so instead of showing nothing;
- a row has no date of its own: "last seen" is the scan date of the test that carries the list;
- a row is a package version, not a scanner's line: the same (environment, ecosystem, package key, version) listed by
  several scanners is ONE row naming every scanner (`scanners`, sorted), with the newest scan date among them. The
  grouping is done in SQL, so `total` and the paging count rows as a person reads them.

The open finding count of a row is the environment's open findings (`FindingsService._robust_active_filter`) on the
same package and version. A finding's `component_name` is the report's own spelling (`org.apache:log4j-core`,
`Foo_Bar`), so it is compared by `component_key` inside the row's ecosystem, never by plain text and never across
ecosystems.

Part 2 reads the same inventory across the installation (`search`, `export_rows`, `coverage_gap`), narrowed to the
projects `access_service.granted_project_scope` allows (None: all, []: nothing, a list: those projects; never
collapsed). The search reads each stream's newest list only, like the project page.
"""
import re
from collections import defaultdict


def _scanner_names(aggregated):
    """The scanner names of one grouped row, sorted, without the empty name of a test that has no scanner."""
    return sorted({name for name in (aggregated or ()) if name})

#: Rows on one page of the project's Components page.
PAGE_SIZE = 200
#: The most rows a CSV export of a search carries. A larger result is refused whole (`SearchTooLarge`): a truncated
#: inventory export passes for a complete one.
EXPORT_MAX_ROWS = 50000
#: A package name or prefix is at least this long (a one-letter prefix names the whole inventory).
NAME_MIN = 2
#: Longest name and version range the search form accepts.
NAME_MAX = 200
SPEC_MAX = 200
#: Days back a scanner test counts as recent for the coverage gap (K4 a).
COVERAGE_WINDOW_DAYS = 30


def _page(value):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return 1


def project_environments(session, project_id):
    """[(id, name)] of the project's environments, by name. Resolved by `product_id`, never by `project_id` (the
    post-merge rule: an environment created after the merge has no engagement)."""
    from models.native import NativeEnvironment
    return [(row.id, row.name) for row in session.query(NativeEnvironment.id, NativeEnvironment.name)
            .filter(NativeEnvironment.product_id == project_id).order_by(NativeEnvironment.name, NativeEnvironment.id)]


def open_finding_counts(session, rows):
    """{(environment id, row index): n}: the open findings on each listed row's package and version, in one grouped
    statement for all of `rows` (dicts with environment_id, ecosystem, package, version).

    The groups are narrowed in SQL to the environments and versions on the page; the package is matched in Python
    with `component_key` (the report's spelling differs from the stored key)."""
    from sqlalchemy import func
    from models.native import NativeFinding, NativeTest
    from services.findings_service import FindingsService
    from services.scan_component_service import component_key
    if not rows:
        return {}
    environments = sorted({row['environment_id'] for row in rows})
    versions = sorted({row['version'] for row in rows})
    groups = (session.query(NativeTest.environment_id, NativeFinding.component_name, NativeFinding.component_version,
                            func.count(NativeFinding.id))
              .join(NativeTest, NativeFinding.test_id == NativeTest.id)
              .filter(NativeTest.environment_id.in_(environments), NativeFinding.component_name.isnot(None),
                      NativeFinding.component_version.in_(versions), FindingsService._robust_active_filter())
              .group_by(NativeTest.environment_id, NativeFinding.component_name, NativeFinding.component_version)
              .all())
    by_environment_version = defaultdict(list)
    for environment_id, component_name, component_version, count in groups:
        by_environment_version[(environment_id, component_version)].append((component_name, count))
    counts = {}
    for index, row in enumerate(rows):
        total = 0
        for component_name, count in by_environment_version.get((row['environment_id'], row['version']), ()):
            if component_key(row['ecosystem'], component_name) == row['package']:
                total += count
        counts[index] = total
    return counts


def ordered_by_open_findings(query, order):
    """INV-07: `query` (grouped inventory rows with environment_id, ecosystem, package and version columns) as a
    SELECT that carries each row's open finding count (`open_findings`) and is ordered by it, descending, then by
    `order(base)` (a list of ordering expressions over the rows' columns). The caller pages it.

    The count is `open_finding_counts`' rule in SQL: the environment's open findings (`_robust_active_filter`) on the
    row's version whose package key (`sql_finding_key`, the SQL twin of `component_key`) is the row's package; a
    test pins the two to the same answers. Findings are read grouped by (environment, name, version) and only for the
    (environment, version) pairs the rows hold; the rows are joined to them, so the count is not a statement of its own
    and does not depend on the page."""
    from sqlalchemy import and_, func, select, tuple_
    from models.native import NativeFinding, NativeTest
    from services.findings_service import FindingsService
    base = query.order_by(None).cte('listed')
    found = (select(NativeTest.environment_id.label('environment_id'),
                    NativeFinding.component_name.label('component_name'),
                    NativeFinding.component_version.label('component_version'),
                    func.count(NativeFinding.id).label('n'))
             .select_from(NativeFinding)
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .where(NativeFinding.component_name.isnot(None), FindingsService._robust_active_filter(),
                    tuple_(NativeTest.environment_id, NativeFinding.component_version).in_(
                        select(base.c.environment_id, base.c.version)))
             .group_by(NativeTest.environment_id, NativeFinding.component_name, NativeFinding.component_version)
             .subquery('open_found'))
    open_count = func.coalesce(func.sum(found.c.n), 0)
    return (select(*base.c, open_count.label('open_findings'))
            .select_from(base.outerjoin(found, and_(
                found.c.environment_id == base.c.environment_id, found.c.component_version == base.c.version,
                sql_finding_key(base.c.ecosystem, found.c.component_name) == base.c.package)))
            .group_by(*base.c)
            .order_by(open_count.desc(), *order(base)))


def environment_components(session, project_id, environment_id=None, page=1, ecosystem=None):
    """The Components page of one project, or of one of its environments (`environment_id`, already checked to belong
    to the project by the caller).

    Returns a dict:
      environments  [(id, name)] of the project (the selector);
      scope         [(id, name)] the environments read (one, or all of them);
      without_list  [(id, name)] of those with no current list: "no inventory" (an environment whose every stream is
                    stale is one);
      rows          this page's rows, one per (environment, ecosystem, package key, version), each {environment_id,
                    environment, ecosystem, package, name, version, scanners (sorted names), scan_date (the newest of
                    those lists), open_findings}, most open findings first, then package, version, environment;
      streams       {environment id: [(test id, scanner, title, service)]}: the scan streams of `scope` with a current
                    list, named, in menu order (INV-05; the test id is the stream's SBOM address);
      stale_streams [{environment_id, environment, scanner, title, service, last_upload}] (INV-07): the streams of
                    `scope` whose newest list is older than `scan_stream_service.DEFAULT_STALE_DAYS`; their packages are
                    not read, and the SBOM menu does not offer them;
      stale_days    that threshold;
      ecosystems    [(ecosystem, packages)] the scope's lists hold, most first (INV-06: the ecosystem filter's choices,
                    OS distribution keys and `jdk` among them); `ecosystem` is the one asked for (None: all);
      os            {environment id: ['amazon 2023', ...]}: the distribution row (`os`) of each environment's lists. It
                    is the environment's operating system, not a package, so it is never in `rows` or `total`;
      total, page, pages, page_size.
    """
    from sqlalchemy import case, distinct, func, literal_column
    from models.native import NativeScanComponent, NativeScanTool, NativeTest
    from services.advisory_ecosystems import OS
    from services.scan_component_service import streams_by_freshness
    from services.scan_stream_service import DEFAULT_STALE_DAYS

    environments = project_environments(session, project_id)
    names = dict(environments)
    scope = [(i, n) for i, n in environments if environment_id is None or i == environment_id]
    # The streams are the lists, named: one SELECT answers both (the fresh list tests are `current_list_tests`'
    # `include_stale=False` picks) and tells the stale streams apart.
    streams, stale = streams_by_freshness(session, [i for i, _name in scope])
    for row in stale:
        row['environment'] = names.get(row['environment_id'], '')
    lists = {i: [row[0] for row in rows] for i, rows in streams.items()}
    without_list = [(i, n) for i, n in scope if not lists.get(i)]
    test_ids = sorted(t for tests in lists.values() for t in tests)

    result = {'environments': environments, 'scope': scope, 'without_list': without_list, 'rows': [],
              'streams': streams, 'stale_streams': stale, 'stale_days': DEFAULT_STALE_DAYS, 'total': 0, 'page': 1,
              'pages': 1, 'page_size': PAGE_SIZE, 'ecosystems': [], 'ecosystem': ecosystem, 'os': {}}
    if not test_ids:
        return result

    # One row per package version: the group key is the identity; `name` is the report's spelling (the lists of one key
    # may spell it differently, so `min(name)` is the deterministic choice); the date is the newest among the scanners.
    key = (NativeTest.environment_id, NativeScanComponent.ecosystem, NativeScanComponent.package,
           NativeScanComponent.version)
    grouped = (session.query(NativeTest.environment_id, NativeScanComponent.ecosystem, NativeScanComponent.package,
                             NativeScanComponent.version)
               .select_from(NativeScanComponent)
               .join(NativeTest, NativeScanComponent.test_id == NativeTest.id)
               .filter(NativeScanComponent.test_id.in_(test_ids)).group_by(*key).subquery())
    # One small statement answers three things: the packages per ecosystem (the total and the filter's choices) and the
    # environments' distribution rows (INV-06: `os`, one per environment, shown as its OS and not counted as a package).
    # The case expressions are literals, not bound values, so the SELECT list and GROUP BY render the same text.
    is_os = grouped.c.ecosystem == literal_column("'os'")
    os_package = case((is_os, grouped.c.package), else_=literal_column("''"))
    os_version = case((is_os, grouped.c.version), else_=literal_column("''"))
    by_ecosystem, distributions = defaultdict(int), defaultdict(list)
    for eco, env_id, package, version, count in (
            session.query(grouped.c.ecosystem, grouped.c.environment_id, os_package, os_version, func.count())
            .group_by(grouped.c.ecosystem, grouped.c.environment_id, os_package, os_version).all()):
        if eco == OS:
            distributions[env_id].append(f'{package} {version}'.strip())
        else:
            by_ecosystem[eco] += count
    result['os'] = {env_id: sorted(set(names)) for env_id, names in distributions.items()}
    result['ecosystems'] = sorted(by_ecosystem.items(), key=lambda item: (-item[1], item[0]))
    total = sum(n for eco, n in by_ecosystem.items() if ecosystem is None or eco == ecosystem)
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(_page(page), pages)
    if not total:
        result.update(total=0)
        return result
    listed = (session.query(*key, func.min(NativeScanComponent.name).label('name'),
                            func.max(NativeTest.scan_date).label('scan_date'),
                            func.array_agg(distinct(func.coalesce(NativeScanTool.name, ''))).label('scanners'))
              .select_from(NativeScanComponent)
              .join(NativeTest, NativeScanComponent.test_id == NativeTest.id)
              .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
              .filter(NativeScanComponent.test_id.in_(test_ids), NativeScanComponent.ecosystem != OS)
              .group_by(*key))
    if ecosystem is not None:
        listed = listed.filter(NativeScanComponent.ecosystem == ecosystem)
    found = session.execute(
        ordered_by_open_findings(listed, lambda base: [base.c.package, base.c.version, base.c.environment_id,
                                                       base.c.ecosystem])
        .limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)).all()
    rows = [{'environment_id': r.environment_id, 'environment': names.get(r.environment_id, ''),
             'ecosystem': r.ecosystem, 'package': r.package, 'name': r.name, 'version': r.version,
             'scanners': _scanner_names(r.scanners), 'scan_date': r.scan_date, 'open_findings': int(r.open_findings)}
            for r in found]
    result.update(rows=rows, total=total, page=page, pages=pages)
    return result


# -- Part 2: the installation-wide search, the coverage gap and the CSV --------------------------------------------------

class SearchError(ValueError):
    """A form input the search refuses. `field` names it; `message` is a fixed, translated sentence, never exception
    text."""

    def __init__(self, field, message):
        super().__init__(message)
        self.field = field
        self.message = message


class SearchTooLarge(Exception):
    """A result larger than `EXPORT_MAX_ROWS`: the export is refused, nothing is cut."""

    def __init__(self, total):
        super().__init__('result too large')
        self.total = total


#: One clause of a version range: an optional operator, then a version that does not itself start with one.
_RANGE_CLAUSE = re.compile(r'^\s*(>=|<=|==|=|>|<)?\s*([^\s<>=]\S*)\s*$')


def ecosystems(session=None, project_ids=None):
    """The ecosystems the search offers: the language registries a scanner list can name (sorted), `jdk`, then (with a
    `session`) the OS distribution keys the lists in scope hold (`amazon:2023`, `debian:12`; INV-06). The `os` row of a
    distribution is not a package and is never offered. One `SELECT DISTINCT`, not cached, narrowed to the projects
    `project_ids` allows (None: all, []: none); without a `session` no OS key is known and none is listed."""
    from models.native import NativeEnvironment, NativeScanComponent, NativeTest
    from services.advisory_ecosystems import JDK, OS, is_os_ecosystem
    from services.inventory_match_common import MATCH_ECOSYSTEMS
    os_keys = set()
    if session is not None and (project_ids is None or list(project_ids)):
        query = (session.query(NativeScanComponent.ecosystem).select_from(NativeScanComponent)
                 .filter(~NativeScanComponent.ecosystem.in_(sorted(MATCH_ECOSYSTEMS | {JDK, OS}))))
        if project_ids is not None:
            query = (query.join(NativeTest, NativeScanComponent.test_id == NativeTest.id)
                     .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                     .filter(NativeEnvironment.product_id.in_(list(project_ids))))
        os_keys = {eco for (eco,) in query.distinct() if is_os_ecosystem(eco)}
    return sorted(MATCH_ECOSYSTEMS) + [JDK] + sorted(os_keys)


def ecosystem_choosable(value):
    """The canonical ecosystem `value` names when the inventory can hold it, else None: a language registry, `jdk`, or an
    OS distribution key (`is_os_ecosystem`). A shape check, not a look at the data: a key no list carries is a search
    with no hit. `os` (the distribution row) is not choosable."""
    from services.advisory_ecosystems import JDK, canonical_ecosystem, is_os_ecosystem
    from services.inventory_match_common import MATCH_ECOSYSTEMS
    eco = canonical_ecosystem(value)
    if eco is not None and (eco in MATCH_ECOSYSTEMS or eco == JDK or is_os_ecosystem(eco)):
        return eco
    return None


def _exact_only_ecosystem(ecosystem):
    """Whether versions of `ecosystem` can only be compared for equality (INV-06 K3: apk-tools ordering is not
    implemented, so an apk distribution's packages take an exact version and no range)."""
    from services.advisory_ecosystems import package_manager_of
    return package_manager_of(ecosystem) == 'apk'


def read_query(name, ecosystem=None, version_spec=None):
    """The search inputs, checked: (name, ecosystem or None, spec or None). Raises `SearchError`.

    The name is trimmed and at least `NAME_MIN` characters; an ecosystem must be one the inventory can hold
    (`ecosystem_choosable`: a language registry, `jdk` or an OS key, spelled in any case, canonical on return); a
    version range is clauses joined by commas (`>= 2.0, < 2.17.1`, the operators Inventory Watch reads) and needs an
    ecosystem, since versions compare by the ecosystem's own rules; in an apk distribution only one exact version
    (`1.2.4-r1`, `= 1.2.4-r1`) is read, because apk's order is not implemented."""
    from flask_babel import gettext
    name = (name or '').strip()
    if len(name) < NAME_MIN:
        raise SearchError('name', gettext('Enter at least two characters of the package name.'))
    if len(name) > NAME_MAX:
        raise SearchError('name', gettext('The package name is too long.'))
    eco = ecosystem_choosable(ecosystem)
    if (ecosystem or '').strip() and eco is None:
        raise SearchError('ecosystem', gettext('Choose one of the listed ecosystems.'))
    spec = (version_spec or '').strip() or None
    if spec is not None:
        if eco is None:
            raise SearchError('version', gettext("A version range needs an ecosystem: versions compare by the ecosystem's own rules."))
        clauses = spec.split(',')
        if len(spec) > SPEC_MAX or not all(_RANGE_CLAUSE.match(clause) for clause in clauses):
            raise SearchError('version', gettext('The version range could not be read. Use clauses such as ">= 2.0, < 2.17.1".'))
        if _exact_only_ecosystem(eco) and (len(clauses) > 1 or _RANGE_CLAUSE.match(spec).group(1) not in (None, '=', '==')):
            raise SearchError('version', gettext('Versions of this ecosystem cannot be put in order here. Enter one exact version.'))
    return name, eco, spec


def _like_escaped(text):
    return text.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def _package_match(name, ecosystem):
    """The SQL condition for "the package is `name`": the comparison key equal to the name's key or starting with it
    (K1 a: `log4j` finds `log4j-core` and `log4j-api`), and, so a bare artifact finds a Maven `group:artifact` (and a
    bare name a `@scope/name` or `namespace/name`), a key whose last segment, after `:` or `/`, starts with it.
    Without an ecosystem the name is keyed by every ecosystem's rule (PEP 503 for PyPI, lower case for the rest)."""
    from sqlalchemy import or_
    from models.native import NativeScanComponent
    from services.scan_component_service import component_key
    from services.inventory_match_common import MATCH_ECOSYSTEMS
    ecos = [ecosystem] if ecosystem else sorted(MATCH_ECOSYSTEMS)
    keys = sorted({component_key(e, name) for e in ecos} - {''})
    package = NativeScanComponent.package
    conditions = []
    for key in keys:
        escaped = _like_escaped(key)
        conditions.append(package == key)
        conditions.append(package.like(escaped + '%', escape='\\'))
        if ':' not in key and '/' not in key:
            conditions.append(package.like('%:' + escaped + '%', escape='\\'))
            conditions.append(package.like('%/' + escaped + '%', escape='\\'))
    return or_(*conditions)


def _scoped_filters(project_ids, session=None):
    """Filters on NativeEnvironment / NativeProject / NativeProduct (joined by the caller): the viewer's project
    scope and the exclusion policy the project page applies (an excluded project's page is a 404, so it is not listed
    here either). With a `session` the policy's two settings are read in one statement through it (the default reads
    them one by one through the settings service)."""
    from models.native import NativeEnvironment
    from services.project_policy_service import ProjectPolicyService
    filters = []
    if project_ids is not None:
        filters.append(NativeEnvironment.product_id.in_(list(project_ids)))
    excluded, included = ProjectPolicyService.get_exclusion_settings(session=session)
    filters.append(ProjectPolicyService.active_project_filter(excluded, included))
    return filters


def _search_query(session, name, ecosystem, project_ids, test_ids):
    """The matching packages, one row per (environment, ecosystem, package key, version): `scanners` names every
    scanner whose current list holds it, `scan_date` is the newest of those lists, `name` is `min(name)` of the
    spellings the lists share (deterministic)."""
    from sqlalchemy import distinct, func
    from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeScanComponent, NativeScanTool,
                               NativeTest)
    from services.advisory_ecosystems import OS
    key = (NativeScanComponent.ecosystem, NativeScanComponent.package, NativeScanComponent.version,
           NativeEnvironment.id.label('environment_id'), NativeEnvironment.name.label('environment'),
           NativeProject.id.label('project_id'), NativeProject.name.label('project'))
    query = (session.query(*key, func.min(NativeScanComponent.name).label('name'),
                           func.max(NativeTest.scan_date).label('scan_date'),
                           func.array_agg(distinct(func.coalesce(NativeScanTool.name, ''))).label('scanners'))
             .select_from(NativeScanComponent)
             .join(NativeTest, NativeScanComponent.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
             .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
             .filter(NativeScanComponent.test_id.in_(test_ids), NativeScanComponent.ecosystem != OS,
                     _package_match(name, ecosystem), *_scoped_filters(project_ids))
             .group_by(*key))
    if ecosystem:
        query = query.filter(NativeScanComponent.ecosystem == ecosystem)
    return query


def _result_row(r, readable):
    return {'project_id': r.project_id, 'project': r.project, 'environment_id': r.environment_id,
            'environment': r.environment, 'ecosystem': r.ecosystem, 'package': r.package, 'name': r.name,
            'version': r.version, 'scanners': _scanner_names(r.scanners), 'scan_date': r.scan_date,
            'open_findings': int(r.open_findings), 'readable': readable}


def search(session, *, name, ecosystem=None, version_spec=None, project_ids=None, page=1, page_size=PAGE_SIZE,
           max_rows=None):
    """Where a package is installed: one row per package version and environment (`scanners` names every scanner that
    lists it) of every current list (each stream's newest, unless it is stale: INV-07, `include_stale=False`) whose
    package matches `name` (`_package_match`), in the projects `project_ids` allows (None: all, []: nothing),
    ordered by open findings (most first), then package, version, project and environment, optionally in one
    `ecosystem` and within `version_spec` (`inventory_match_common.version_affected`, the comparator Inventory Watch
    uses). `name`, `ecosystem` and `version_spec` are already checked by `read_query`.

    A version the comparator cannot read is kept, with `readable` False (shown as "unreadable", never dropped);
    `readable` is None when no range was asked. Returns {rows, total, page, pages, page_size}. With `max_rows` set,
    every row is returned (no paging) and a result of more than `max_rows` raises `SearchTooLarge`.

    Statements: the current lists, one count and one page of rows (with a version range, one read of the matches
    judged in Python, since versions are not comparable in SQL), and the exclusion settings."""
    from sqlalchemy import func
    from services.inventory_match_common import version_affected
    from services.scan_component_service import current_list_tests

    result = {'rows': [], 'total': 0, 'page': 1, 'pages': 1, 'page_size': page_size}
    if project_ids is not None and not list(project_ids):
        return result
    lists = current_list_tests(session, include_stale=False)
    test_ids = sorted(t for tests in lists.values() for t in tests)
    if not test_ids:
        return result
    query = _search_query(session, name, ecosystem, project_ids, test_ids)
    # INV-07: most open findings first (counted in SQL, `ordered_by_open_findings`), then the old order.
    ordered = ordered_by_open_findings(
        query, lambda base: [base.c.package, base.c.version, base.c.project, base.c.environment,
                             base.c.environment_id, base.c.ecosystem])

    if version_spec is None:
        total = session.query(func.count()).select_from(query.order_by(None).subquery()).scalar()
        if max_rows is not None:
            if total > max_rows:
                raise SearchTooLarge(total)
            rows = [_result_row(r, None) for r in session.execute(ordered).all()]
            result.update(rows=rows, total=total, pages=1, page_size=max(1, len(rows)))
            return result
        pages = max(1, -(-total // page_size))
        page = min(_page(page), pages)
        rows = [_result_row(r, None) for r in session.execute(ordered.limit(page_size).offset((page - 1) * page_size)).all()]
        result.update(rows=rows, total=total, page=page, pages=pages)
        return result

    # A version range: judge every match once; keep the ones inside the range and the ones that cannot be told.
    exact_only = _exact_only_ecosystem(ecosystem)
    kept = []
    for r in session.execute(ordered.execution_options(yield_per=2000)):
        affected = _exact_version(r.version, version_spec) if exact_only else version_affected(
            r.ecosystem, r.version, version_spec, None)
        if affected is False:
            continue
        kept.append((r, affected is True))
        if max_rows is not None and len(kept) > max_rows:
            raise SearchTooLarge(len(kept))
    total = len(kept)
    if max_rows is not None:
        result.update(rows=[_result_row(r, ok) for r, ok in kept], total=total, pages=1, page_size=max(1, total))
        return result
    pages = max(1, -(-total // page_size))
    page = min(_page(page), pages)
    chosen = kept[(page - 1) * page_size:page * page_size]
    result.update(rows=[_result_row(r, ok) for r, ok in chosen], total=total, page=page, pages=pages)
    return result


def _exact_version(version, spec):
    """An apk row against the one exact version `read_query` allowed (`1.2.4-r1`, `= 1.2.4-r1`, `== 1.2.4-r1`): equal
    text or not, never "cannot tell"."""
    return version == _RANGE_CLAUSE.match(spec).group(2)


def export_rows(session, *, name, ecosystem=None, version_spec=None, project_ids=None):
    """The rows of `search` for the CSV: every one, or `SearchTooLarge` when there are more than `EXPORT_MAX_ROWS`."""
    return search(session, name=name, ecosystem=ecosystem, version_spec=version_spec, project_ids=project_ids,
                  max_rows=EXPORT_MAX_ROWS)['rows']


def coverage_gap(session, project_ids=None, today=None):
    """The environments whose inventory is missing although they should have one (K4 a): a test of a scanner that
    lists packages (`inventory_match_common.SCANNER_COVERAGE`: Dependency-Check, Trivy) in the last
    `COVERAGE_WINDOW_DAYS` days, and no current list in the environment: no stream whose newest list is within
    `scan_stream_service.DEFAULT_STALE_DAYS` (INV-07; an environment that has only stale lists has "no current
    inventory" and is here). A SAST-only environment is not here.
    Returns [{environment_id, environment, project_id, project, scan_date, scanner, has_stale_list, last_list}] (the
    newest covered test of each environment; `has_stale_list` says the environment does hold a list, all of them stale,
    `last_list` being the newest list's scan date, or None), by project and environment name. `project_ids` scopes like
    `search` (None all, [] nothing). One statement plus the exclusion settings."""
    from datetime import date, datetime, time, timedelta
    from sqlalchemy import exists, func, select
    from sqlalchemy.orm import aliased
    from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeScanComponent, NativeScanTool,
                               NativeTest)
    from services.inventory_match_common import SCANNER_COVERAGE
    from services.scan_component_service import stale_cutoff
    if project_ids is not None and not list(project_ids):
        return []
    since = (today or date.today()) - timedelta(days=COVERAGE_WINDOW_DAYS)
    fresh_since = stale_cutoff(datetime.combine(today, time()) if today else None)
    listed = aliased(NativeTest)
    older = aliased(NativeTest)
    has_list = exists().where(NativeScanComponent.test_id == older.id).where(older.environment_id == NativeEnvironment.id)
    last_list = (select(func.max(older.scan_date)).where(older.environment_id == NativeEnvironment.id)
                 .where(exists().where(NativeScanComponent.test_id == older.id)).correlate(NativeEnvironment)
                 .scalar_subquery())
    covered = func.lower(func.regexp_replace(NativeScanTool.name, r'[\s\-_]+', '', 'g')).in_(sorted(SCANNER_COVERAGE))
    found = (session.query(NativeEnvironment.id.label('environment_id'), NativeEnvironment.name.label('environment'),
                           NativeProject.id.label('project_id'), NativeProject.name.label('project'),
                           NativeTest.scan_date.label('scan_date'), NativeScanTool.name.label('scanner'),
                           has_list.label('has_stale_list'), last_list.label('last_list'))
             .select_from(NativeTest)
             .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
             .filter(covered, NativeTest.scan_date >= since,
                     ~exists().where(NativeScanComponent.test_id == listed.id)
                     .where(listed.environment_id == NativeEnvironment.id).where(listed.scan_date >= fresh_since),
                     *_scoped_filters(project_ids))
             .distinct(NativeEnvironment.id)
             .order_by(NativeEnvironment.id, NativeTest.scan_date.desc().nulls_last(), NativeTest.id.desc())
             .all())
    rows = [dict(environment_id=r.environment_id, environment=r.environment, project_id=r.project_id,
                 project=r.project, scan_date=r.scan_date, scanner=r.scanner,
                 has_stale_list=bool(r.has_stale_list), last_list=r.last_list) for r in found]
    rows.sort(key=lambda row: (row['project'].lower(), row['environment'].lower(), row['environment_id']))
    return rows


# -- INV-04: the overview of the installation-wide Components page -------------------------------------------------------

#: Packages on one page of the overview.
OVERVIEW_PAGE_SIZE = 50
#: Versions a row of the overview names before "+N".
OVERVIEW_VERSIONS_SHOWN = 5
#: A severity's rank among a package's open findings (the highest one is shown), and back.
_SEVERITY_RANKS = (('critical', 4), ('high', 3), ('medium', 2), ('low', 1))
_SEVERITY_BY_RANK = {4: 'Critical', 3: 'High', 2: 'Medium', 1: 'Low', 0: 'Info'}


def _sql_trimmed(name_column):
    from sqlalchemy import func
    return func.regexp_replace(name_column, r'^\s+|\s+$', '', 'g')


def _sql_pypi_key(name_column):
    """`component_key('pypi', name)` in SQL: trimmed, PEP 508 extras dropped, PEP 503, lower case."""
    from sqlalchemy import func
    bare = _sql_trimmed(func.split_part(_sql_trimmed(name_column), '[', 1))
    return func.lower(func.regexp_replace(bare, '[-_.]+', '-', 'g'))


def _sql_plain_key(name_column):
    """`component_key(<any other ecosystem>, name)` in SQL: trimmed, lower case."""
    from sqlalchemy import func
    return func.lower(_sql_trimmed(name_column))


def sql_finding_key(ecosystem_column, name_column):
    """`scan_component_service.component_key(ecosystem, name)` (no namespace) as a SQL expression over an inventory
    row's ecosystem and a finding's `component_name`. `open_finding_counts` matches in Python with `component_key`;
    the overview orders and pages by the open finding count, so it needs the same key in SQL. A test pins the two to
    the same answers."""
    from sqlalchemy import case
    return case((ecosystem_column == 'pypi', _sql_pypi_key(name_column)), else_=_sql_plain_key(name_column))


def _version_sort_key(version):
    """A natural order for version strings (`1.10.0` after `1.9.0`); not an ecosystem's comparator, only for reading."""
    return [(0, int(part), '') if part.isdigit() else (1, 0, part) for part in re.split(r'(\d+)', version or '') if part]


def sort_runtimes(installations):
    """The Runtimes tile's order, one place for the overview and the top search box: most environments first, then
    vendor, then major version in natural order. `installations` is [{vendor, major, environments}]."""
    return sorted(installations, key=lambda item: (-item['environments'], item['vendor'],
                                                   _version_sort_key(item['major'])))


#: The top search box lists at most this many packages (GSEARCH-PKG-01).
SUGGESTION_PACKAGES = 5
#: The queries (trimmed, lower case) that also bring the Java runtimes the overview's Runtimes tile shows.
RUNTIME_QUERIES = ('java', 'jdk')


def search_suggestions(session, query, project_ids):
    """What the top search box adds to its answer for `query` (GSEARCH-PKG-01): {packages, runtimes}.

    `packages` is up to `SUGGESTION_PACKAGES` of [{ecosystem, package, name, environments}], one per (ecosystem,
    package key), found the way the Components search finds them (`_package_match`, the same `_scoped_filters` and the
    same current lists: each stream's newest, not stale), most environments first, then package. `runtimes` is
    [{vendor, major, environments}] in the Runtimes tile's order, only when `query` is `java` or `jdk` (any case).
    Both read only the projects `project_ids` allows (None: all, []: nothing; never collapsed).

    A query the Components search would refuse (under `NAME_MIN` or over `NAME_MAX` characters) finds nothing.
    Statements: the current lists, the exclusion settings (one read, `_scoped_filters`) and one grouped read of the
    matches; with a Java query one more for the runtimes.
    """
    from sqlalchemy import distinct, func, literal_column
    from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeScanComponent, NativeTest)
    from services.advisory_ecosystems import OS
    from services.scan_component_service import current_list_tests

    result = {'packages': [], 'runtimes': []}
    name = (query or '').strip()
    if not NAME_MIN <= len(name) <= NAME_MAX or (project_ids is not None and not list(project_ids)):
        return result
    lists = current_list_tests(session, include_stale=False)
    test_ids = sorted(t for tests in lists.values() for t in tests)
    if not test_ids:
        return result
    scope_filters = _scoped_filters(project_ids, session)

    def scoped(select_query):
        return (select_query
                .select_from(NativeScanComponent)
                .join(NativeTest, NativeScanComponent.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
                .filter(NativeScanComponent.test_id.in_(test_ids), *scope_filters))

    package_name = func.min(NativeScanComponent.name)
    environments = func.count(distinct(NativeEnvironment.id))
    found = (scoped(session.query(NativeScanComponent.ecosystem, NativeScanComponent.package,
                                  package_name.label('name'), environments.label('environments')))
             .filter(NativeScanComponent.ecosystem != OS, _package_match(name, None))
             .group_by(NativeScanComponent.ecosystem, NativeScanComponent.package)
             .order_by(environments.desc(), NativeScanComponent.package, NativeScanComponent.ecosystem)
             .limit(SUGGESTION_PACKAGES).all())
    result['packages'] = [{'ecosystem': r.ecosystem, 'package': r.package, 'name': r.name,
                           'environments': r.environments} for r in found]

    if name.lower() in RUNTIME_QUERIES:
        major = func.split_part(NativeScanComponent.version, literal_column("'.'"), literal_column('1'))
        rows = (scoped(session.query(NativeScanComponent.package, major.label('major'), environments.label('n')))
                .filter(NativeScanComponent.ecosystem == 'jdk')
                .group_by(NativeScanComponent.package, major).all())
        result['runtimes'] = sort_runtimes([{'vendor': r.package, 'major': r.major, 'environments': r.n}
                                            for r in rows])
    return result


def _overview_environments(session, project_ids):
    """[(environment id, project id, project name, product id, product name)] of the environments the viewer's scope
    and the exclusion policy leave (`_scoped_filters`, the search's rule), one statement."""
    from models.native import NativeEnvironment, NativeProduct, NativeProject
    return (session.query(NativeEnvironment.id, NativeProject.id, NativeProject.name, NativeProduct.id,
                          NativeProduct.name)
            .select_from(NativeEnvironment)
            .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
            .outerjoin(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
            .filter(*_scoped_filters(project_ids))
            .all())


def overview(session, *, project_ids=None, ecosystem=None, product_type_id=None, project_id=None, open_only=False,
             page=1, page_size=OVERVIEW_PAGE_SIZE):
    """The overview of the installation-wide Components page (INV-04): what the current package lists (each stream's
    newest, `current_list_tests`) of the projects `project_ids` allows (None: all, []: nothing; `_scoped_filters`, the
    search's rule) hold, as one row per package (ecosystem, package key).

    `product_type_id` and `project_id` narrow the scope (the tiles and the table); `ecosystem` and `open_only` narrow
    the table only, so the tiles keep the per-ecosystem breakdown. Every input is already checked by the caller; an id
    outside the scope matches nothing.

    Returns a dict:
      tiles        {packages, packages_with_open, environments_with, environments_without,
                    ecosystems [(ecosystem, packages)] most first,
                    runtimes [{vendor, major, environments}] (INV-06 K5: the JDK installations by vendor and major
                    version, the environments each runs in, most first)};
      products     [(id, name)], projects [(id, name)]: the filter choices, the scope's Products and Projects that have
                   an inventory; project_rows [(id, name, product id, product name)] the same Projects with their
                   Product (the filter's `ui.scope_select`, SELECTOR-STD-01 P9);
      rows         this page: {ecosystem, package, name (min of the lists' spellings, as the 0.8.24 dedupe), versions
                   (sorted), projects, environments, open_findings, top_severity (None without an open finding),
                   licences [(name, verdict state)]};
      total, page, pages, page_size.

    Open findings are `FindingsService._robust_active_filter` findings of an environment whose current list holds the
    package at the finding's version, matched by `sql_finding_key` (the key `open_finding_counts` uses), each finding
    counted once per package. Order: open findings descending, then projects descending, then name. Ordered and paged
    in SQL.

    Statements, whatever the data: the exclusion settings, the scope's environments, their current lists, the tiles,
    one page of rows; with rows on the page one more for their licence findings, and the licence policy only when one
    is found.
    """
    from sqlalchemy import and_, case, distinct, func, literal, literal_column, select, union_all
    from models.native import NativeEnvironment, NativeFinding, NativeScanComponent, NativeTest
    from services.advisory_ecosystems import OS
    from services.findings_service import FindingsService
    from services.scan_component_service import current_list_tests

    result = {'tiles': {'packages': 0, 'packages_with_open': 0, 'environments_with': 0, 'environments_without': 0,
                        'ecosystems': [], 'runtimes': []},
              'products': [], 'projects': [], 'project_rows': [], 'rows': [], 'total': 0, 'page': 1, 'pages': 1, 'page_size': page_size}
    if project_ids is not None and not list(project_ids):
        return result

    environments = _overview_environments(session, project_ids)
    lists = (current_list_tests(session, [row[0] for row in environments], include_stale=False)
             if environments else {})
    listed = [row for row in environments if lists.get(row[0])]
    result['products'] = sorted({(row[3], row[4]) for row in listed if row[3] is not None},
                                key=lambda item: ((item[1] or '').lower(), item[0]))
    result['projects'] = sorted({(row[1], row[2]) for row in listed}, key=lambda item: ((item[1] or '').lower(), item[0]))
    # SELECTOR-STD-01 P9: the same Projects with their Product, for the filter's `ui.scope_select` (no statement).
    result['project_rows'] = sorted({(row[1], row[2], row[3], row[4]) for row in listed},
                                    key=lambda item: ((item[3] or '').lower(), (item[1] or '').lower(), item[0]))

    chosen = [row for row in environments
              if (product_type_id is None or row[3] == product_type_id) and (project_id is None or row[1] == project_id)]
    env_ids = sorted(row[0] for row in chosen if lists.get(row[0]))
    result['tiles']['environments_with'] = len(env_ids)
    result['tiles']['environments_without'] = len(chosen) - len(env_ids)
    test_ids = sorted(t for env in env_ids for t in lists[env])
    if not test_ids:
        return result

    # The scope's inventory: one row per list entry of a current list in the chosen environments. The distribution row
    # of an environment (`os`, INV-06) is the environment's OS, not a package: it is not here.
    inv = (select(NativeTest.environment_id.label('environment_id'), NativeEnvironment.product_id.label('project_id'),
                  NativeScanComponent.ecosystem.label('ecosystem'), NativeScanComponent.package.label('package'),
                  NativeScanComponent.version.label('version'), NativeScanComponent.name.label('name'))
           .select_from(NativeScanComponent)
           .join(NativeTest, NativeScanComponent.test_id == NativeTest.id)
           .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
           .where(NativeScanComponent.test_id.in_(test_ids), NativeScanComponent.ecosystem != OS)
           .cte('inv'))
    finding_test = NativeTest.__table__.alias('finding_test')
    rank = case(*[(func.lower(NativeFinding.severity) == name, value) for name, value in _SEVERITY_RANKS], else_=0)
    # Each open finding once per package it is on (two lists naming the same version join it twice).
    matched = (select(inv.c.ecosystem, inv.c.package, NativeFinding.id.label('finding_id'), rank.label('rank'))
               .select_from(NativeFinding)
               .join(finding_test, NativeFinding.test_id == finding_test.c.id)
               .join(inv, and_(inv.c.environment_id == finding_test.c.environment_id,
                               inv.c.version == NativeFinding.component_version,
                               inv.c.package == sql_finding_key(inv.c.ecosystem, NativeFinding.component_name)))
               .where(finding_test.c.environment_id.in_(env_ids), NativeFinding.component_name.isnot(None),
                      FindingsService._robust_active_filter())
               .distinct()
               .subquery('matched'))
    opened = (select(matched.c.ecosystem, matched.c.package, func.count(matched.c.finding_id).label('open_findings'),
                     func.max(matched.c.rank).label('top_rank'))
              .group_by(matched.c.ecosystem, matched.c.package)
              .subquery('opened'))

    # The tiles: packages and packages with an open finding, per ecosystem. The table's total is read from here too.
    # INV-06 K5: the Runtimes tile (JDK installations by vendor and major version, the environments each runs in) rides
    # in the same statement as the second SELECT of a UNION ALL, so the overview's statement count does not grow. Literal
    # columns, not bound values, so the SELECT list and GROUP BY of the runtime part render the same text.
    packages = select(inv.c.ecosystem, inv.c.package).distinct().subquery('packages')
    major = func.split_part(inv.c.version, literal_column("'.'"), literal_column('1'))
    per_ecosystem = (select(literal_column("'t'").label('kind'), packages.c.ecosystem.label('ecosystem'),
                            literal_column("''").label('package'), literal_column("''").label('major'),
                            func.count().label('n'), func.count(opened.c.package).label('with_open'))
                     .select_from(packages.outerjoin(opened, and_(opened.c.ecosystem == packages.c.ecosystem,
                                                                  opened.c.package == packages.c.package)))
                     .group_by(packages.c.ecosystem))
    runtimes = (select(literal_column("'r'"), inv.c.ecosystem, inv.c.package, major,
                       func.count(distinct(inv.c.environment_id)), literal_column('0'))
                .where(inv.c.ecosystem == literal_column("'jdk'")).group_by(inv.c.ecosystem, inv.c.package, major))
    by_ecosystem, installations = {}, []
    for kind, eco, vendor, major_version, n, with_open in session.execute(union_all(per_ecosystem, runtimes)).all():
        if kind == 't':
            by_ecosystem[eco] = (n, with_open)
        else:
            installations.append({'vendor': vendor, 'major': major_version, 'environments': n})
    result['tiles'].update(
        packages=sum(n for n, _open in by_ecosystem.values()),
        packages_with_open=sum(o for _n, o in by_ecosystem.values()),
        ecosystems=sorted(((eco, n) for eco, (n, _open) in by_ecosystem.items()), key=lambda item: (-item[1], item[0])),
        runtimes=sort_runtimes(installations))
    counts = [value for eco, value in by_ecosystem.items() if ecosystem is None or eco == ecosystem]
    total = sum(with_open if open_only else n for n, with_open in counts)
    pages = max(1, -(-total // page_size))
    page = min(_page(page), pages)
    result.update(total=total, page=page, pages=pages)
    if not total:
        return result

    grouped = (select(inv.c.ecosystem, inv.c.package, func.min(inv.c.name).label('name'),
                      func.array_agg(distinct(inv.c.version)).label('versions'),
                      func.count(distinct(inv.c.project_id)).label('projects'),
                      func.count(distinct(inv.c.environment_id)).label('environments'))
               .group_by(inv.c.ecosystem, inv.c.package)
               .subquery('grouped'))
    open_count = func.coalesce(opened.c.open_findings, literal(0))
    query = (select(grouped, open_count.label('open_findings'), opened.c.top_rank)
             .select_from(grouped.outerjoin(opened, and_(opened.c.ecosystem == grouped.c.ecosystem,
                                                         opened.c.package == grouped.c.package))))
    if ecosystem is not None:
        query = query.where(grouped.c.ecosystem == ecosystem)
    if open_only:
        query = query.where(opened.c.package.isnot(None))
    found = session.execute(
        query.order_by(open_count.desc(), grouped.c.projects.desc(), func.lower(grouped.c.name), grouped.c.name,
                       grouped.c.ecosystem, grouped.c.package)
        .limit(page_size).offset((page - 1) * page_size)).all()
    rows = [{'ecosystem': r.ecosystem, 'package': r.package, 'name': r.name,
             'versions': sorted(r.versions or (), key=_version_sort_key), 'projects': r.projects,
             'environments': r.environments, 'open_findings': r.open_findings,
             'top_severity': _SEVERITY_BY_RANK.get(r.top_rank) if r.open_findings else None, 'licences': []}
            for r in found]
    _attach_licences(session, rows, env_ids)
    result['rows'] = rows
    return result


def _attach_licences(session, rows, env_ids):
    """Each row's licences [(name, verdict state)] from the open licence findings (LIC-01's source: a Trivy licence
    finding names the package and its licence) of the chosen listed environments, on the row's package (matched by
    `component_key` inside the row's ecosystem) at a version the row holds. One statement, plus the policy read only
    when a licence finding is found; the verdict state is None when there is no policy (no badge). A package no
    licence finding names keeps an empty list: the page leaves the cell empty rather than guess."""
    from sqlalchemy import or_
    from models.native import NativeFinding, NativeTest
    from services import oss_licence_policy_service as licence_policy
    from services.findings_service import FindingsService
    from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
    from services.scan_component_service import component_key
    if not rows:
        return
    pypi = sorted({row['package'] for row in rows if row['ecosystem'] == 'pypi'})
    others = sorted({row['package'] for row in rows if row['ecosystem'] != 'pypi'})
    names = []
    if pypi:
        names.append(_sql_pypi_key(NativeFinding.component_name).in_(pypi))
    if others:
        names.append(_sql_plain_key(NativeFinding.component_name).in_(others))
    versions = sorted({version for row in rows for version in row['versions']})
    found = (session.query(NativeFinding.component_name, NativeFinding.component_version, NativeFinding.license_name,
                           NativeFinding.title, NativeFinding.tags)
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .filter(NativeTest.environment_id.in_(env_ids), NativeFinding.component_name.isnot(None),
                     NativeFinding.component_version.in_(versions), licence_policy._licence_filter(),
                     FindingsService._robust_active_filter(), or_(*names))
             .all())
    found = [f for f in found if scan_class_from_tags(f.tags) == CLASS_LICENSE]
    if not found:
        return
    policy = licence_policy.policy_map(session)
    for row in rows:
        held = set(row['versions'])
        seen = {}
        for f in found:
            if f.component_version not in held or component_key(row['ecosystem'], f.component_name) != row['package']:
                continue
            name = licence_policy.licence_name_of(f)
            if name and licence_policy.key_of(name) not in seen:
                seen[licence_policy.key_of(name)] = (name, licence_policy.verdict_state(name, policy))
        row['licences'] = sorted(seen.values(), key=lambda item: item[0].lower())
