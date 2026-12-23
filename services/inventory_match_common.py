"""The parts the component-inventory matchers share (MAL-01 and SBOM-01): one implementation, two callers.

- `version_affected` / `record_affects`: whether an advisory row (or all rows of one advisory for a package) affects a
  version. Unknown (an unreadable version) is never a match. A range-less row with an explicit version list
  (`affected_versions`, SBOM-01-F2) affects exactly those versions; `is_all_versions_row` names the rows that say
  nothing about versions.
- `matched_rows`: the join of the newest component lists (`n_scan_component`) with `n_advisory_intel` on
  (ecosystem, package key), in chunks of tests, restricted by the caller's advisory filter.
- `start_import_check`: the post-import thread pattern (gate read in the importing thread, worker in the background).
- `matchable_ecosystem` / `sql_matchable_ecosystem`: what an inventory row may be matched on (INV-06 K4): the language
  registries, every OS distribution key and `jdk`; never `os`.

MAL-01 (`malicious_package_service`) filters on `MAL-` ids; SBOM-01 (`inventory_match_service`) on rows with a CVE.
Neither module keeps its own copy of these.
"""
import logging
import re
from collections import namedtuple

logger = logging.getLogger(__name__)

#: Component tests per join statement (the bound on one query's input).
CHUNK = 1000
#: The id prefix of OSV's malicious-package records: MAL-01 matches them, Inventory Watch never does (SBOM-01-F2).
MAL_PREFIX = 'MAL-'
#: The language registries both matchers compare (the canonical ecosystems of `advisory_ecosystems`). MAL-01 reads only
#: these (OSV's malicious-package records are registry records). Inventory Watch also matches the OS distribution keys
#: and `jdk` (`matchable_ecosystem`), but only through internal advisories (INV-06 K4).
MATCH_ECOSYSTEMS = frozenset({'npm', 'pypi', 'maven', 'nuget', 'go', 'crates.io', 'rubygems', 'packagist'})


def matchable_ecosystem(value):
    """Whether an inventory row of this ecosystem can be matched (INV-06 K4): a language registry
    (`MATCH_ECOSYSTEMS`), an OS distribution key (`amazon:2023`, or the family alone, `debian`) or `jdk`. The
    distribution row `os` is never matched. `sql_matchable_ecosystem` is the same set in SQL."""
    from services.advisory_ecosystems import JDK, canonical_ecosystem, is_os_ecosystem
    name = canonical_ecosystem(value)
    if not name:
        return False
    return name in MATCH_ECOSYSTEMS or name == JDK or is_os_ecosystem(name)


def sql_matchable_ecosystem(column):
    """`matchable_ecosystem` as a SQL condition on a stored (canonical) ecosystem column."""
    from sqlalchemy import func, or_
    from services.advisory_ecosystems import JDK, OS_ECOSYSTEM_FAMILIES
    return or_(column.in_(sorted(MATCH_ECOSYSTEMS)), column == JDK,
               func.split_part(column, ':', 1).in_(sorted(OS_ECOSYSTEM_FAMILIES)))


#: Which registries a scanner reads (K12: "a scanner that covers the package's ecosystem"). The one place that says so,
#: keyed by the scanner catalogue's normalized name (no spaces, hyphens or case) (`scanner_catalog_service.normalize_scanner_name`). A scanner not
#: listed covers nothing: the conservative answer, because "the scanner had its chance" only counts for a scanner known
#: to look. Dependency-Check's analyzers: Java (Maven), .NET (NuGet), Node (npm), Python (PyPI), Ruby (RubyGems), PHP
#: (Packagist); its Go and Rust analyzers are experimental and off by default. Trivy reads every language registry.
#: CycloneDX SBOMs, Semgrep and the GitLab dependency report are deliberately absent. The keys are also the scanners
#: whose tests should leave a component list (`component_inventory_service.coverage_gap`), so they stay these four.
_DEPENDENCY_CHECK = frozenset({'maven', 'nuget', 'npm', 'pypi', 'rubygems', 'packagist'})
SCANNER_COVERAGE = {
    'trivyscan': MATCH_ECOSYSTEMS,
    'trivy': MATCH_ECOSYSTEMS,
    'dependencycheckscan': _DEPENDENCY_CHECK,
    'dependencycheck': _DEPENDENCY_CHECK,
}

#: INV-06: which scanners read operating-system packages (every OS distribution key) and JDK installations (`jdk`).
#: Trivy and Syft (uploaded as a CycloneDX SBOM) both read the package manager's database. Only Syft sees a JDK
#: unpacked from a tarball (Temurin's images): Trivy reports a JDK only as the rpm or deb that installed it, which is
#: an OS row, so Trivy does not cover `jdk`.
OS_PACKAGES = 'os-packages'
RUNTIME_COVERAGE = {
    'trivyscan': frozenset({OS_PACKAGES}),
    'trivy': frozenset({OS_PACKAGES}),
    'cyclonedxsbom': frozenset({OS_PACKAGES, 'jdk'}),
    'syft': frozenset({OS_PACKAGES, 'jdk'}),
}


def scanner_covers(scanner_name, ecosystem):
    """Whether the scanner (a catalogue name) reads packages of `ecosystem` (canonical): a language registry by
    `SCANNER_COVERAGE`, an OS distribution key or `jdk` by `RUNTIME_COVERAGE`."""
    from services.advisory_ecosystems import JDK, is_os_ecosystem
    from services.scanner_catalog_service import normalize_scanner_name
    if not scanner_name:
        return False
    name = normalize_scanner_name(scanner_name)
    if ecosystem in MATCH_ECOSYSTEMS:
        return ecosystem in SCANNER_COVERAGE.get(name, frozenset())
    kind = JDK if ecosystem == JDK else (OS_PACKAGES if is_os_ecosystem(ecosystem) else None)
    return kind is not None and kind in RUNTIME_COVERAGE.get(name, frozenset())


def listed_versions(value):
    """A row's explicit version list (`n_advisory_intel.affected_versions`, OSV's `affected[].versions`) as a tuple of
    non-empty strings, or None when the row has none."""
    if not isinstance(value, (list, tuple)):
        return None
    versions = tuple(v.strip() for v in value if isinstance(v, str) and v.strip())
    return versions or None


def is_all_versions_row(row):
    """A row that says nothing about versions: no range, no fixed version, no explicit list. MAL-01 reads it as every
    version; Inventory Watch never opens a finding from it (SBOM-01 K4 revised, 2026-10-23)."""
    return (not (row.get('vulnerable_version_range') or '').strip()
            and not (row.get('first_patched_version') or '').strip()
            and not listed_versions(row.get('affected_versions')))


def _equal_version(ecosystem, version, listed):
    """Whether `version` is `listed`: the same text, or equal by the ecosystem's comparator; None if it cannot tell."""
    from services.no_fix_outcome import compare_versions
    if listed == version:
        return True
    cmp = compare_versions(version, listed, ecosystem)
    return None if cmp is None else cmp == 0


def version_affected(ecosystem, version, vulnerable_range, first_patched, affected_versions=None):
    """Whether one advisory row affects `version`: True, False, or None when it cannot be told (never a match).

    A range-less row with an explicit list (`affected_versions`) affects exactly those versions (SBOM-01-F2); one with
    neither a list nor a fixed version affects every version (callers that must not read it so ask
    `is_all_versions_row` first)."""
    from services.no_fix_outcome import compare_versions, version_in_range
    version = (version or '').strip()
    if not version:
        return None
    spec = (vulnerable_range or '').strip()
    fixed = (first_patched or '').strip()
    if not spec:
        listed = listed_versions(affected_versions)
        if listed:
            results = [_equal_version(ecosystem, version, item) for item in listed]
            if True in results:
                return True
            return None if None in results else False
        if not fixed:
            return True                      # introduced 0, never fixed, no list: every version
        cmp = compare_versions(version, fixed, ecosystem)
        return None if cmp is None else cmp < 0
    if spec.startswith('==') and ',' not in spec:
        listed = spec[2:].strip()
        if not listed:
            return None
        return _equal_version(ecosystem, version, listed)
    return version_in_range(version, spec, ecosystem)


def record_affects(ecosystem, version, rows):
    """True when any of a record's rows for the package affects `version`, None when none does and one cannot tell,
    False otherwise. `rows` carry `vulnerable_version_range`, `first_patched_version` and, when the row has one,
    `affected_versions`."""
    results = [version_affected(ecosystem, version, row['vulnerable_version_range'], row['first_patched_version'],
                                row.get('affected_versions'))
               for row in rows]
    if True in results:
        return True
    return None if None in results else False


def row_key(vulnerable_range, first_patched, affected_versions):
    """What makes two rows of one advisory for a package the same for the version judgement (a hashable key)."""
    return (vulnerable_range, first_patched, listed_versions(affected_versions))


def range_text(row):
    """A row's affected versions as a reader sees them: its range, its listed versions, or 'all versions'."""
    spec = (row.get('vulnerable_version_range') or '').strip()
    if spec:
        return spec
    listed = listed_versions(row.get('affected_versions'))
    if listed:
        shown = ', '.join(listed[:10])
        return f'versions {shown}' + (f' and {len(listed) - 10} more' if len(listed) > 10 else '')
    fixed = (row.get('first_patched_version') or '').strip()
    return f'< {fixed}' if fixed else 'all versions'


_MATCH_FIELDS = ('id', 'test_id', 'ecosystem', 'package', 'name', 'version', 'advisory_id', 'cve',
                 'vulnerable_version_range', 'first_patched_version', 'summary', 'advisory_url', 'source',
                 'created_at', 'updated_at', 'published_at', 'affected_versions')
#: A Go import path's major-version element (`/v2`, `/v10`): a different module from the one without it.
_GO_MAJOR = re.compile(r'^v(?:[2-9]|[1-9][0-9]+)$')


class Match(namedtuple('Match', _MATCH_FIELDS)):
    """A (component row, advisory row) pair, with the attributes of the joined rows `matched_rows` reads."""
    __slots__ = ()


def go_module_prefixes(key):
    """The module paths a Go package path can belong to, longest first, each cut at a `/` boundary: `a/b/c` gives
    `a/b` and `a`. A prefix is left out when the element after it is a major-version element (`a/b/v2/c` is never in
    module `a/b`: `a/b/v2` is another module)."""
    parts = key.split('/')
    return ['/'.join(parts[:n]) for n in range(len(parts) - 1, 0, -1) if not _GO_MAJOR.match(parts[n])]


def _row_columns():
    from models.native import NativeAdvisoryIntel, NativeScanComponent
    return (NativeScanComponent.id, NativeScanComponent.test_id, NativeScanComponent.ecosystem,
            NativeScanComponent.package, NativeScanComponent.name, NativeScanComponent.version,
            NativeAdvisoryIntel.advisory_id, NativeAdvisoryIntel.cve,
            NativeAdvisoryIntel.vulnerable_version_range, NativeAdvisoryIntel.first_patched_version,
            NativeAdvisoryIntel.summary, NativeAdvisoryIntel.advisory_url,
            NativeAdvisoryIntel.source, NativeAdvisoryIntel.created_at, NativeAdvisoryIntel.updated_at,
            NativeAdvisoryIntel.published_at, NativeAdvisoryIntel.affected_versions)


def _crates_folded_rows(session, chunk, advisory_filters):
    """crates.io's `-` and `_` are one name. The stored component key keeps the spelling, so the main join misses a
    pair that differs in them; this join compares both sides folded and leaves out the pairs the main join found."""
    from sqlalchemy import and_, func
    from models.native import NativeAdvisoryIntel, NativeScanComponent
    from services.scan_component_service import sql_package_key
    plain = sql_package_key(NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name)
    folded = sql_package_key(NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name, fold_crates=True)
    return (session.query(*_row_columns())
            .join(NativeAdvisoryIntel, and_(NativeAdvisoryIntel.ecosystem == NativeScanComponent.ecosystem,
                                            folded == func.replace(NativeScanComponent.package, '_', '-')))
            .filter(NativeScanComponent.test_id.in_(chunk), NativeScanComponent.ecosystem == 'crates.io',
                    plain != NativeScanComponent.package, *advisory_filters)
            .order_by(NativeScanComponent.id, NativeAdvisoryIntel.id))


def _go_advisory_keys(session, advisory_filters):
    """The distinct package keys of the Go advisory rows `advisory_filters` keep (one scan on the ecosystem)."""
    from models.native import NativeAdvisoryIntel
    from services.scan_component_service import sql_package_key
    key = sql_package_key(NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name)
    return {k for (k,) in session.query(key).filter(NativeAdvisoryIntel.ecosystem == 'go', *advisory_filters)
            .distinct()}


def _go_subpath_rows(session, chunk, advisory_filters, advisory_keys):
    """Go advisories name a package path (`golang.org/x/net/http2`), the inventory lists the module
    (`golang.org/x/net`). A row of an advisory whose path lies below a module of the test's list, cut at a `/`
    (`go_module_prefixes`), is a match for that module at the module's version. The longest module the test lists wins
    and a test that lists the advisory's own path is left to the main join. Worked out here, not in SQL: the work is
    the (few) advisory paths with a listed module in their prefixes, found by set lookups."""
    from models.native import NativeAdvisoryIntel, NativeScanComponent
    from services.scan_component_service import sql_package_key
    components = (session.query(NativeScanComponent.id, NativeScanComponent.test_id, NativeScanComponent.ecosystem,
                                NativeScanComponent.package, NativeScanComponent.name, NativeScanComponent.version)
                  .filter(NativeScanComponent.test_id.in_(chunk), NativeScanComponent.ecosystem == 'go').all())
    by_test = {}
    for component in components:
        by_test.setdefault(component.test_id, {}).setdefault(component.package, []).append(component)
    listed = {package for packages in by_test.values() for package in packages}
    hits = {}
    for key in advisory_keys:
        found = [prefix for prefix in go_module_prefixes(key) if prefix in listed]
        if found:
            hits[key] = found
    if not hits:
        return []
    key_column = sql_package_key(NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name)
    out = []
    names = sorted(hits)
    for start in range(0, len(names), CHUNK):
        rows = (session.query(key_column.label('advisory_key'), *_row_columns()[6:])
                .filter(NativeAdvisoryIntel.ecosystem == 'go', key_column.in_(names[start:start + CHUNK]),
                        *advisory_filters))
        for row in rows:
            for test_id, packages in by_test.items():
                if row.advisory_key in packages:
                    continue                            # the advisory's own path is listed: the main join has it
                module = next((prefix for prefix in hits[row.advisory_key] if prefix in packages), None)
                for component in packages.get(module, ()):
                    out.append(Match(component.id, test_id, component.ecosystem, component.package, component.name,
                                     component.version, *row[1:]))
    out.sort(key=lambda match: (match.id, match.advisory_id))
    return out


def matched_rows(session, test_ids, advisory_filters):
    """(component row, advisory row) pairs of the advisory rows `advisory_filters` (a list of SQLAlchemy conditions on
    `NativeAdvisoryIntel`) keep, for the packages `test_ids`' lists name: same ecosystem (`sql_matchable_ecosystem`:
    a language registry, an OS distribution key or `jdk`; the caller's filter says which advisory rows may name them),
    same package key (`scan_component_service.component_key` / `sql_package_key`). Versions are judged afterwards
    (`record_affects`). Chunked by test, so one statement never carries more than `CHUNK` test ids.

    Three joins, the last two catching misses the first had and never a wrong match:
    - the main join, advisory key = stored component key (indexed on `ix_scan_component_eco_pkg`, unchanged);
    - crates.io: `-` and `_` folded on both sides (`_crates_folded_rows`), for pairs that differ only in them;
    - Go: an advisory path below a listed module matches the module (`_go_subpath_rows`).
    The component row's own package key and version are what every pair carries."""
    from sqlalchemy import and_
    from models.native import NativeAdvisoryIntel, NativeScanComponent
    from services.scan_component_service import sql_package_key
    advisory_key = sql_package_key(NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name)
    ids = sorted(set(test_ids))
    go_keys = None
    for start in range(0, len(ids), CHUNK):
        chunk = ids[start:start + CHUNK]
        rows = (session.query(*_row_columns())
                .join(NativeAdvisoryIntel, and_(NativeAdvisoryIntel.ecosystem == NativeScanComponent.ecosystem,
                                                advisory_key == NativeScanComponent.package))
                .filter(NativeScanComponent.test_id.in_(chunk),
                        sql_matchable_ecosystem(NativeScanComponent.ecosystem),
                        *advisory_filters)
                .order_by(NativeScanComponent.id, NativeAdvisoryIntel.id))
        yield from rows
        yield from _crates_folded_rows(session, chunk, advisory_filters)
        if go_keys is None:
            go_keys = _go_advisory_keys(session, advisory_filters)
        if go_keys:
            yield from _go_subpath_rows(session, chunk, advisory_filters, go_keys)


def start_import_check(app, environment_id, *, gate, run, label, thread_name):
    """After an import whose report kept a component inventory: `run(environment_id)` for that environment, in the
    background (inside an app context); the import does not wait. `gate()` is read first, in the importing thread, so an
    import with nothing to do starts no thread. A failure of either is logged by its class and never reaches the
    import. `label` prefixes the log lines, `thread_name` names the thread."""
    import threading
    from models import db
    if environment_id is None:
        return
    try:
        if not gate():
            return
    except Exception as exc:
        logger.error('%s: the post-import gate could not be read (%s)', label, type(exc).__name__)
        db.session.rollback()
        return
    env = int(environment_id)

    def _worker():
        with app.app_context():
            try:
                run(env)
            except Exception as exc:
                logger.error('%s: post-import pass failed (%s)', label, type(exc).__name__)
                db.session.rollback()

    threading.Thread(target=_worker, daemon=True, name=thread_name).start()
