"""MAL-01: the component inventory a scan report carries, kept per test (`n_scan_component`, migration 243).

Before this the application held only the components a scanner reported a vulnerability on (findings). A package with
no CVE (a malicious package: OSV's `MAL-*` records almost never carry one) was invisible. Three report formats list
every package they examined, vulnerable or not: Dependency-Check (`dependencies`), a CycloneDX BOM (top-level
`components`) and Trivy with `--list-all-pkgs` (`Packages`). Their parsers hand that list over as
`ScanParseResult.components` (`services/parsers/base.py`), and the import keeps it here, in its own transaction.

The rules are the content index's (`scan_content_index_service`, ADV-15 Q1 = A):

- a list belongs to its test and goes with it (ON DELETE CASCADE);
- a later run of the same stream that `ImportService._is_authoritative_run` calls the newest replaces the earlier runs'
  lists (`ImportService._earlier_scan_list_tests`), in the same transaction;
- the reader takes the newest list of each stream (`current_list_tests`), so a list a non-authoritative run kept never
  hides a newer one;
- INV-07: the pages people read take only the streams whose newest list is no older than
  `scan_stream_service.DEFAULT_STALE_DAYS` (`include_stale=False`): a stream that stopped uploading keeps its last list,
  but what it listed may be gone. Inventory Watch and the malicious package check keep reading every stream.

Only a report read without a problem keeps a list, an empty list is no list, and a report over
`BaseScanParser.MAX_LISTED_COMPONENTS` keeps none: a package missing from a kept list is read as gone.
"""
import logging
import re

logger = logging.getLogger(__name__)

#: Rows per DELETE statement when a list is replaced, and the most one import deletes (the content index's bounds).
REPLACE_BATCH_ROWS = 5000
REPLACE_MAX_ROWS = 200000
#: Rows per INSERT statement.
INSERT_BATCH_ROWS = 2000

_PACKAGE_MAX = 300
_VERSION_MAX = 100


def component_key(ecosystem, name, namespace=''):
    """The comparison key of a package in `ecosystem` (canonical), or '' when there is none.

    Used on both sides of the malicious package match, so a scan's package and an advisory's package compare equal
    exactly when they are the same registry name:

    - PyPI: PEP 503 (lower case, every run of `-`, `_` and `.` one `-`), without PEP 508 extras;
    - npm: `@scope/name` (a Package URL's namespace is the scope, `%40` already decoded), lower case;
    - Maven: `group:artifact`; Go and Packagist: `namespace/name` (a Package URL splits them at the last slash);
    - every other ecosystem (NuGet included: its names are case-insensitive): the name, lower case.

    crates.io keeps `-` and `_` as written: they are one name on the registry, but that is folded when the two sides
    are compared (`sql_package_key(..., fold_crates=True)`, `inventory_match_common.matched_rows`), not in the stored
    key, so rows stored before the fold existed match without a re-import and their derived finding uids stay put.
    """
    from services.advisory_ecosystems import canonical_ecosystem, without_extras
    eco = canonical_ecosystem(ecosystem) or ''
    name = (name or '').strip()
    namespace = (namespace or '').strip().strip('/')
    if not eco or not name:
        return ''
    if eco == 'pypi':
        return re.sub(r'[-_.]+', '-', without_extras(name)).lower()
    if eco == 'npm':
        if namespace and not name.startswith('@'):
            scope = namespace if namespace.startswith('@') else f'@{namespace}'
            name = f'{scope}/{name}'
        return name.lower()
    if eco == 'maven':
        if namespace and ':' not in name:
            name = f'{namespace}:{name}'
        return name.lower()
    if eco in ('go', 'packagist'):
        if namespace and not name.startswith(namespace + '/'):
            name = f'{namespace}/{name}'
        return name.lower()
    return name.lower()


def display_name(ecosystem, namespace, name):
    """The package as people read it: `@scope/name` for npm, `group:artifact` for Maven, `namespace/name` for Go and
    Packagist, the name otherwise; the report's own case."""
    from services.advisory_ecosystems import canonical_ecosystem
    eco = canonical_ecosystem(ecosystem) or ''
    name = (name or '').strip()
    namespace = (namespace or '').strip().strip('/')
    if not namespace:
        return name
    if eco == 'npm' and not name.startswith('@'):
        return f"{namespace if namespace.startswith('@') else '@' + namespace}/{name}"
    if eco == 'maven' and ':' not in name:
        return f'{namespace}:{name}'
    if eco in ('go', 'packagist') and not name.startswith(namespace + '/'):
        return f'{namespace}/{name}'
    return name


def sql_package_key(ecosystem_column, name_column, *, fold_crates=False):
    """`component_key` as a SQL expression over an advisory row's ecosystem and package name (both stored canonical /
    as OSV names them): PEP 503 for PyPI, lower case otherwise. OSV names carry no extras and no Package URL split.
    `fold_crates` also makes crates.io's `_` a `-` (the comparison key; the stored key is not folded)."""
    from sqlalchemy import case, func
    branches = [(ecosystem_column == 'pypi', func.lower(func.regexp_replace(name_column, '[-_.]+', '-', 'g')))]
    if fold_crates:
        branches.append((ecosystem_column == 'crates.io', func.replace(func.lower(name_column), '_', '-')))
    return case(*branches, else_=func.lower(name_column))


def rows_from(components):
    """The rows a parsed inventory gives: one per (ecosystem, key, version), first spelling kept. An entry whose key or
    version does not fit the columns, or whose ecosystem is none an inventory carries
    (`advisory_ecosystems.inventory_ecosystem_ok`: a language registry, an OS distribution, `jdk`, `os`), is left out.

    INV-06: an OS package whose name is a known JDK package (`runtime_components.jdk_entry`) also gives its `jdk` row,
    here and nowhere else, so a Trivy and a Syft report of one image agree and a `jdk` entry a parser read itself
    (Syft's JVM component) lands on the same row."""
    from services.advisory_ecosystems import canonical_ecosystem, inventory_ecosystem_ok, is_os_ecosystem
    from services.runtime_components import jdk_entry
    rows, seen = [], set()

    def add(eco, namespace, name, version):
        key = component_key(eco, name, namespace)
        version = (version or '').strip()
        shown = display_name(eco, namespace, name)
        if not key or not version or len(key) > _PACKAGE_MAX or len(version) > _VERSION_MAX:
            return
        identity = (eco, key, version)
        if identity in seen:
            return
        seen.add(identity)
        rows.append({'ecosystem': eco, 'package': key, 'name': shown[:_PACKAGE_MAX], 'version': version})

    for entry in components or ():
        try:
            ecosystem, namespace, name, version = entry
        except (TypeError, ValueError):
            continue
        eco = canonical_ecosystem(ecosystem)
        if not eco or len(eco) > 50 or not inventory_ecosystem_ok(eco):
            continue
        add(eco, namespace, name, version)
        if is_os_ecosystem(eco):
            derived = jdk_entry(name, version)
            if derived:
                add(*derived)
    return rows


def store_scan_components(session, test_id, test_import_id, components) -> int:
    """Keep a report's inventory for its test, in the import's transaction, inside a savepoint: a failure loses the
    list (logged), never the import. Returns how many rows were kept."""
    from sqlalchemy import insert
    from models.native import NativeScanComponent
    rows = [dict(row, test_id=test_id, test_import_id=test_import_id) for row in rows_from(components)]
    if not rows:
        return 0
    try:
        with session.begin_nested():
            for start in range(0, len(rows), INSERT_BATCH_ROWS):
                session.execute(insert(NativeScanComponent), rows[start:start + INSERT_BATCH_ROWS])
    except Exception:
        logger.warning("[IMPORT] The component inventory of test #%s was not kept (%d rows)", test_id, len(rows),
                       exc_info=True)
        return 0
    return len(rows)


def delete_scan_components(session, test_ids) -> int:
    """Delete the lists of `test_ids` in the caller's transaction, oldest test first, `REPLACE_BATCH_ROWS` rows a
    statement, at most `REPLACE_MAX_ROWS` in all (`scan_content_index_service.delete_scan_content`'s shape). Returns
    how many rows went."""
    from sqlalchemy import delete, select
    from models.native import NativeScanComponent
    table = NativeScanComponent.__table__
    removed = 0
    for test_id in sorted(set(test_ids)):
        while removed < REPLACE_MAX_ROWS:
            size = min(REPLACE_BATCH_ROWS, REPLACE_MAX_ROWS - removed)
            batch = select(table.c.id).where(table.c.test_id == test_id).limit(size)
            gone = session.execute(delete(table).where(table.c.id.in_(batch))).rowcount
            removed += gone
            if gone < size:
                break
        if removed >= REPLACE_MAX_ROWS:
            break
    return removed


def stale_cutoff(now=None):
    """The oldest scan date a stream's newest list may have and still count as current: `now` minus
    `scan_stream_service.DEFAULT_STALE_DAYS`, the rule Inventory Watch applies (`inventory_match_service._stale_before`).
    `now` is a naive UTC datetime (the default is the current time)."""
    from datetime import datetime, timedelta, timezone
    from services.scan_stream_service import DEFAULT_STALE_DAYS
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    return (now - timedelta(days=DEFAULT_STALE_DAYS)).date()


def is_stale_date(scan_date, now=None):
    """Whether a list scanned on `scan_date` is stale: older than `stale_cutoff`, or undated (Inventory Watch reads an
    undated list as stale too)."""
    return scan_date is None or scan_date < stale_cutoff(now)


def current_list_tests(session, environment_ids=None, include_stale=True, now=None):
    """{environment id: [test id]}: per stream (environment, scan tool, title, service) the newest test that holds a
    list, by scan date and then by id. A stream's older lists (kept by a run that could not replace them) are not
    read. `environment_ids` narrows it (None is every environment).

    `include_stale` (INV-07): a stream whose newest list is stale (`is_stale_date`) stopped uploading, so what it
    listed may be gone; the pages people read pass `include_stale=False` and do not see it. The default keeps every
    stream, which is what Inventory Watch and the malicious package check need: they evaluate stale lists too (and
    mark them preview-only)."""
    from sqlalchemy import exists, func, select
    from models.native import NativeScanComponent, NativeTest
    query = (select(NativeTest.id, NativeTest.environment_id, NativeTest.scan_date)
             .where(exists().where(NativeScanComponent.test_id == NativeTest.id))
             .distinct(NativeTest.environment_id, NativeTest.scan_tool_id, func.coalesce(NativeTest.title, ''),
                       func.coalesce(NativeTest.service, ''))
             .order_by(NativeTest.environment_id, NativeTest.scan_tool_id, func.coalesce(NativeTest.title, ''),
                       func.coalesce(NativeTest.service, ''), NativeTest.scan_date.desc().nulls_last(),
                       NativeTest.id.desc()))
    if environment_ids is not None:
        ids = sorted({int(e) for e in environment_ids})
        if not ids:
            return {}
        query = query.where(NativeTest.environment_id.in_(ids))
    cutoff = None if include_stale else stale_cutoff(now)
    found = {}
    for test_id, environment_id, scan_date in session.execute(query):
        if cutoff is not None and (scan_date is None or scan_date < cutoff):
            continue
        found.setdefault(environment_id, []).append(test_id)
    return found


def streams_by_freshness(session, environment_ids, now=None):
    """(fresh, stale): `current_list_tests`' streams of the environments, each named (INV-05, the SBOM menu's rows), in
    the order service, scanner, title (case-insensitive). `fresh` is {environment id: [(test id, scanner, title,
    service)]}, the test id being the stream's current list test, the address of its SBOM; `stale` (INV-07) is the
    streams whose newest list is stale, [{environment_id, test_id, scanner, title, service, last_upload (the list's
    scan date, or None)}] in the same order. One SELECT."""
    from sqlalchemy import exists, func, select
    from models.native import NativeScanComponent, NativeScanTool, NativeTest
    ids = sorted({int(e) for e in environment_ids})
    if not ids:
        return {}, []
    query = (select(NativeTest.id, NativeTest.environment_id, NativeScanTool.name, NativeTest.title,
                    NativeTest.service, NativeTest.scan_date)
             .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
             .where(exists().where(NativeScanComponent.test_id == NativeTest.id),
                    NativeTest.environment_id.in_(ids))
             .distinct(NativeTest.environment_id, NativeTest.scan_tool_id, func.coalesce(NativeTest.title, ''),
                       func.coalesce(NativeTest.service, ''))
             .order_by(NativeTest.environment_id, NativeTest.scan_tool_id, func.coalesce(NativeTest.title, ''),
                       func.coalesce(NativeTest.service, ''), NativeTest.scan_date.desc().nulls_last(),
                       NativeTest.id.desc()))
    cutoff = stale_cutoff(now)
    fresh, stale = {}, []
    for test_id, environment_id, scanner, title, service, scan_date in session.execute(query):
        if scan_date is None or scan_date < cutoff:
            stale.append({'environment_id': environment_id, 'test_id': test_id, 'scanner': scanner or '',
                          'title': title or '', 'service': service or '', 'last_upload': scan_date})
        else:
            fresh.setdefault(environment_id, []).append((test_id, scanner or '', title or '', service or ''))
    for streams in fresh.values():
        streams.sort(key=lambda row: (row[3].lower(), row[1].lower(), row[2].lower(), row[0]))
    stale.sort(key=lambda row: (row['environment_id'], row['service'].lower(), row['scanner'].lower(),
                                row['title'].lower(), row['test_id']))
    return fresh, stale


def current_streams(session, environment_ids, include_stale=True, now=None):
    """{environment id: [(test id, scanner, title, service)]}: the streams of `streams_by_freshness`. The default
    returns every stream (INV-05's reader, unchanged); a display reader passes `include_stale=False` (INV-07) and
    gets only the streams whose newest list is no older than the stale threshold. One SELECT."""
    fresh, stale = streams_by_freshness(session, environment_ids, now=now)
    if include_stale:
        for row in stale:
            fresh.setdefault(row['environment_id'], []).append(
                (row['test_id'], row['scanner'], row['title'], row['service']))
        for streams in fresh.values():
            streams.sort(key=lambda row: (row[3].lower(), row[1].lower(), row[2].lower(), row[0]))
    return fresh


def versions_present(session, environment_id, ecosystem, package_key, list_tests=None):
    """The versions of one package (`component_key`) in the environment's current lists, or None when the environment
    holds no list at all (nothing can be said about what is gone). `list_tests` is `current_list_tests`' answer for the
    environment, when the caller has it."""
    from models.native import NativeScanComponent
    tests = list_tests if list_tests is not None else current_list_tests(session, [environment_id]).get(
        environment_id, [])
    if not tests:
        return None
    return {version for (version,) in session.query(NativeScanComponent.version).filter(
        NativeScanComponent.test_id.in_(sorted(tests)), NativeScanComponent.ecosystem == ecosystem,
        NativeScanComponent.package == package_key)}
