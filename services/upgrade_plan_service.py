"""services/upgrade_plan_service.py -- "which package to which version closes how many findings" (UPG-01 part 1).

`build(session, project_id, environment_id=None)` reads a Project's (or one Environment's) open package findings and
returns one `UpgradeRow` per component and installed version: the target version (the smallest that fixes every
finding whose fix is known), what that closes by severity and KEV, and what it cannot say. It writes nothing.

- **Input**: robust-active findings (`FindingsService._robust_active_filter`) of the Project's Environments that are
  packages: the stored classification, else the live reading (`issue_rule_service.source_types_of`, nothing is
  written), in `issue_group_service.GROUPABLE_CATEGORIES` ('package', 'os'), or tagged `sca`, `dependency-check` or
  `cyclonedx` (No-Fix's SCA gate). OS packages are in (K4 a).
- **Identity**: `issue_group_service.group_identity` (No-Fix's package reading), so a row is an issue group's
  component and version. A finding with no component name or version is counted in `UpgradePlan.unidentified`.
- **Fix** (`fix_version_source`): the advisory table's `first_patched_version` (feed rows only; an internal advisory
  never counts, K2 a) and the finding's `mitigation` versions; per finding the smallest candidate above the installed
  version (`finding_fix`); per row the highest of those (`highest`). A finding with no candidate is `unknown_fix`; one
  whose every candidate is at or below the installed version is `at_or_below` (UPG-01-F2: a likely false positive,
  counted apart, never in the target or in `unknown_fix`); one whose versions cannot be ordered is `unorderable`, and a row with any such finding has **no target** (a wrong
  target is worse than none) and closes nothing. OS packages are never ordered, see `fix_version_source`.
- **Statements**: batch only. One SELECT for the findings, one for the stored classifications and at most one for
  the live reading of the unclassified, one for the advisory rows: 4 SELECTs however many findings or packages.
- **Packages** (UPG-01-UX): `group_packages(rows)` folds the rows of one package (ecosystem and name, versions lowest first) into one
  `PackageRow` for the page, in memory; the rows, the calculation and the CSV stay one per installed version.
- **Issue links** (part 2, K5 a): `issue_links(session, project_id, rows)` names the open INTG-12 group issue of the
  rows it is given, in one SELECT; nothing opens an issue from here.
"""
from dataclasses import dataclass, field
from types import SimpleNamespace

#: A guard, not a measurement: a scope with more candidate findings than this is not built ("narrow the scope").
MAX_FINDINGS = 5000
#: The most rows a CSV export carries (the route refuses more).
CSV_MAX_ROWS = 20000
#: Tags No-Fix's SCA gate reads as "a package finding".
SCA_TAGS = ('sca', 'dependency-check', 'cyclonedx')


@dataclass
class UpgradeRow:
    """One component at one installed version.

    `target` is None when no finding of the row has a known fix, or when an order could not be read
    (`unorderable` > 0). `closes` ({severity: n}) and `kev` count the findings the target fixes, and are empty and 0
    without a target. `open` counts every finding of the row by severity. `unknown_fix` findings have no fix in any
    source; `unorderable` findings (or all the fixed ones, when their fixes cannot be ordered against each other)
    have versions that cannot be sorted. `at_or_below` findings name only fixes at or below the installed version
    (UPG-01-F2): likely scanner false positives, in no target and not in `unknown_fix`."""
    ecosystem: str | None
    name: str
    installed: str
    target: str | None
    closes: dict
    kev: int
    open: dict
    unknown_fix: int
    unorderable: int
    finding_ids: tuple
    environment_ids: tuple
    os_package: bool = False
    at_or_below: int = 0

    @property
    def closed_total(self):
        return sum(self.closes.values())


@dataclass
class UpgradePlan:
    """The rows (most urgent first), whether the scope was too large to build (`truncated`: no rows), how many
    package findings had no name or version (`unidentified`), and how many findings were read (`scanned`)."""
    rows: list = field(default_factory=list)
    truncated: bool = False
    unidentified: int = 0
    scanned: int = 0


@dataclass
class VersionEntry:
    """One installed version of a package, with its own target (None: no target), its environments and whether
    moving to that target is a major upgrade (`major`: True only when both versions could be read)."""
    row: UpgradeRow
    major: bool = False

    @property
    def installed(self):
        return self.row.installed

    @property
    def target(self):
        return self.row.target


@dataclass
class PackageRow:
    """One package (ecosystem and name) for the page: its installed versions, the highest of their targets as the
    headline `target`, and the sums over the versions. A finding belongs to one version only, so the sums count it
    once. `major` is True when any version's own target is a higher major than that version."""
    ecosystem: str | None
    name: str
    versions: list
    target: str | None
    closes: dict
    kev: int
    unknown_fix: int
    unorderable: int
    open: dict
    finding_ids: tuple
    environment_ids: tuple
    major: bool = False
    at_or_below: int = 0

    @property
    def closed_total(self):
        return sum(self.closes.values())

    @property
    def targets_differ(self):
        """True when the versions' own targets are not all the headline (a chip then names its own)."""
        return any(entry.target != self.target for entry in self.versions)


def _is_major_upgrade(row):
    from services.advisory_ecosystems import canonical_ecosystem
    from services.no_fix_outcome import major_version
    if row.target is None or row.os_package:
        return False
    ecosystem = canonical_ecosystem(row.ecosystem)
    installed, target = major_version(row.installed, ecosystem), major_version(row.target, ecosystem)
    return installed is not None and target is not None and target > installed


def group_packages(rows):
    """[PackageRow] of `rows` (UpgradeRow, already in plan order): one per ecosystem and package, in the order of
    their best row. No query. The headline target is the highest of the versions' targets by the ecosystem's own
    order; when two targets cannot be ordered the first one stands."""
    from services.advisory_ecosystems import canonical_ecosystem
    from services.fix_version_source import highest
    groups = {}
    for row in rows:
        groups.setdefault((canonical_ecosystem(row.ecosystem) or '', row.name), []).append(row)
    packages = []
    for members in groups.values():
        first = members[0]
        ecosystem = next((m.ecosystem for m in members if m.ecosystem), None)
        os_package = any(m.os_package for m in members)
        targets = [m.target for m in members if m.target is not None]
        target = None
        if targets:
            best, ok = highest(targets, canonical_ecosystem(ecosystem), os_package=os_package)
            target = best if ok and best is not None else targets[0]
        closes, opened, kev, unknown, unorderable, at_or_below = {}, {}, 0, 0, 0, 0
        for member in members:
            for key, value in member.closes.items():
                closes[key] = closes.get(key, 0) + value
            for key, value in member.open.items():
                opened[key] = opened.get(key, 0) + value
            kev += member.kev
            unknown += member.unknown_fix
            unorderable += member.unorderable
            at_or_below += member.at_or_below
        entries = [VersionEntry(m, _is_major_upgrade(m)) for m in _by_version(members, canonical_ecosystem(ecosystem))]
        packages.append(PackageRow(
            ecosystem=ecosystem, name=first.name, versions=entries, target=target, closes=closes, kev=kev,
            unknown_fix=unknown, unorderable=unorderable, open=opened,
            finding_ids=tuple(i for m in members for i in m.finding_ids),
            environment_ids=tuple(sorted({e for m in members for e in m.environment_ids})),
            major=any(entry.major for entry in entries), at_or_below=at_or_below))
    return sorted(packages, key=_package_sort_key)


def _by_version(members, ecosystem):
    """`members` with the lowest installed version first, by the ecosystem's own order; two versions that cannot be
    compared keep their plan order (a stable sort)."""
    from functools import cmp_to_key
    from services.no_fix_outcome import compare_versions
    return sorted(members, key=cmp_to_key(lambda a, b: compare_versions(a.installed, b.installed, ecosystem) or 0))


def _package_sort_key(package):
    """The plan's order (`_sort_key`) over the package's sums: KEV, then Critical, High...; no target last."""
    counts = package.closes if package.target is not None else package.open
    return (package.target is None, -(package.kev if package.target is not None else 0),
            tuple(-counts.get(severity, 0) for severity in _severity_order()), package.name.casefold())


def summary(rows):
    """{'packages': n with a target, 'closed': findings they close, 'critical', 'high', 'no_fix': findings with no
    known fix, 'at_or_below': findings that name only a fix at or below the installed version} over every row of the plan (not one page). From the rows already read; no query. A finding is in one
    row, so a package at two versions never counts one twice."""
    from services.advisory_ecosystems import canonical_ecosystem
    packages = {(canonical_ecosystem(row.ecosystem) or '', row.name) for row in rows if row.target is not None}
    return {'packages': len(packages),
            'closed': sum(row.closed_total for row in rows),
            'critical': sum(row.closes.get('Critical', 0) for row in rows),
            'high': sum(row.closes.get('High', 0) for row in rows),
            'no_fix': sum(row.unknown_fix for row in rows),
            'at_or_below': sum(row.at_or_below for row in rows)}


def _severity_order():
    from services.issue_group_service import SEVERITY_ORDER
    return SEVERITY_ORDER


def _candidates(session, project_id, environment_id):
    """[(id, severity, kev, cve, advisory_id, mitigation, name, version, file_path, tags, os_family, os_release,
    environment id)] of the scope's open findings that carry a component name, one query, at most MAX_FINDINGS + 1."""
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeFinding, NativeTest, NativeVulnIntel
    from services.advisory_identity import effective_cve_expr
    from services.findings_service import FindingsService
    # KEV as `threat_intel_service.resolve_intel` reads it: the live row of the CVE, and the finding's own snapshot only
    # when there is none (an import rarely fills it).
    kev = func.coalesce(NativeVulnIntel.kev_listed, NativeFinding.kev_listed)
    query = (session.query(NativeFinding.id, NativeFinding.severity, kev, NativeFinding.cve,
                           NativeFinding.resolved_cve, NativeFinding.advisory_id, NativeFinding.mitigation,
                           NativeFinding.component_name, NativeFinding.component_version, NativeFinding.file_path,
                           NativeFinding.tags, NativeFinding.os_family, NativeFinding.os_release,
                           NativeTest.environment_id)
             .select_from(NativeFinding)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .outerjoin(NativeVulnIntel, NativeVulnIntel.cve == effective_cve_expr())
             .filter(NativeEnvironment.product_id == int(project_id), FindingsService._robust_active_filter(),
                     NativeFinding.component_name.isnot(None), NativeFinding.component_name != ''))
    if environment_id:
        query = query.filter(NativeEnvironment.id == int(environment_id))
    return query.order_by(NativeFinding.id).limit(MAX_FINDINGS + 1).all()


def build(session, project_id, environment_id=None):
    """The `UpgradePlan` of Project `project_id`, or of its Environment `environment_id` (the caller has checked it
    belongs to the Project: `routes.projects._environment_in_project`)."""
    from services.advisory_identity import effective_cve
    from services.advisory_ecosystems import canonical_ecosystem, is_os_ecosystem
    from services.fix_version_source import (AT_OR_BELOW_INSTALLED, AdvisoryIndex, FIXED, UNKNOWN, UNORDERABLE,
                                             advisory_fix_rows, finding_fix, highest, mitigation_fix_versions)
    from services.issue_group_service import GROUPABLE_CATEGORIES, group_identity
    from services.issue_rule_service import source_types_of
    from services.os_identity import is_os_package_finding

    candidates = _candidates(session, project_id, environment_id)
    plan = UpgradePlan(scanned=min(len(candidates), MAX_FINDINGS))
    if len(candidates) > MAX_FINDINGS:
        plan.truncated = True
        return plan
    sources = source_types_of(session, [row[0] for row in candidates])

    findings = []
    for (fid, severity, kev, cve, resolved_cve, advisory_id, mitigation, name, version, file_path, tags, os_family,
         os_release, env_id) in candidates:
        tags = tags or []
        if sources.get(fid) not in GROUPABLE_CATEGORIES and not any(tag in SCA_TAGS for tag in tags):
            continue
        shape = SimpleNamespace(id=fid, component_name=name, component_version=version, file_path=file_path,
                                tags=tags, os_family=os_family, os_release=os_release, description=None)
        identity = group_identity(shape)
        if identity is None:
            plan.unidentified += 1
            continue
        findings.append(SimpleNamespace(
            id=fid, severity=_normal_severity(severity), kev=bool(kev), identity=identity, env_id=env_id,
            os_package=is_os_package_finding(shape) or is_os_ecosystem(identity.ecosystem),
            cve=str(effective_cve(SimpleNamespace(cve=cve, resolved_cve=resolved_cve)) or '').strip().upper() or None,
            advisory_id=str(advisory_id).strip() or None if advisory_id else None,
            mitigation=mitigation))

    index = AdvisoryIndex(advisory_fix_rows(
        session, cves=[f.cve for f in findings if not f.os_package and f.cve],
        advisory_ids=[f.advisory_id for f in findings if not f.os_package and f.advisory_id]))

    groups = {}
    for finding in sorted(findings, key=lambda item: item.id):
        groups.setdefault(finding.identity.key, []).append(finding)

    rows = []
    for members in groups.values():
        first = members[0]
        ecosystem = next((m.identity.ecosystem for m in members if m.identity.ecosystem), None)
        os_package = any(m.os_package for m in members)
        canonical = canonical_ecosystem(ecosystem)
        fixes = []
        for member in members:
            candidates_for = list(mitigation_fix_versions(member.mitigation))
            if not member.os_package:
                for version in index.versions(ecosystem=canonical, package=first.identity.name, cve=member.cve,
                                              advisory_id=member.advisory_id):
                    if version not in candidates_for:
                        candidates_for.append(version)
            fixes.append(finding_fix(first.identity.version, candidates_for, canonical,
                                     os_package=os_package))
        known = [(m, fix) for m, fix in zip(members, fixes) if fix.state == FIXED]
        unorderable = sum(1 for fix in fixes if fix.state == UNORDERABLE)
        unknown = sum(1 for fix in fixes if fix.state == UNKNOWN)
        at_or_below = sum(1 for fix in fixes if fix.state == AT_OR_BELOW_INSTALLED)
        target = None
        if known and not unorderable:
            target, ok = highest([fix.version for _m, fix in known], canonical, os_package=os_package)
            if not ok:
                target, unorderable = None, unorderable + len(known)
        closes, kev = {}, 0
        if target is not None:
            for member, _fix in known:
                closes[member.severity] = closes.get(member.severity, 0) + 1
                kev += 1 if member.kev else 0
        opened = {}
        for member in members:
            opened[member.severity] = opened.get(member.severity, 0) + 1
        rows.append(UpgradeRow(
            ecosystem=ecosystem, name=first.identity.name, installed=first.identity.version, target=target,
            closes=closes, kev=kev, open=opened, unknown_fix=unknown, unorderable=unorderable,
            finding_ids=tuple(m.id for m in members), environment_ids=tuple(sorted({m.env_id for m in members})),
            os_package=os_package, at_or_below=at_or_below))
    plan.rows = sorted(rows, key=_sort_key)
    return plan


def _normal_severity(value):
    from services.issue_group_service import _severity
    return _severity(value)


def _sort_key(row):
    """KEV first, then Critical, High...; rows with no target last (their open findings order them)."""
    counts = row.closes if row.target is not None else row.open
    severities = _severity_order()
    return (row.target is None, -(row.kev if row.target is not None else 0),
            tuple(-counts.get(severity, 0) for severity in severities), row.name.casefold(), row.installed)


def issue_links(session, project_id, rows):
    """{(package name, installed version): IssueLink} for the `rows` that have an open INTG-12 issue group in the
    Project (K5 a: shown, never created). The row's identity is the group's (`issue_group_service.group_key`), so a
    row and a group are the same component and version. One statement for all of `rows`; an empty `rows` issues none.
    Only a linked issue counts (a creating or orphaned link has no issue to open)."""
    from models.dashboard import IssueLink, LINK_LINKED
    from models.native import NativeIssueGroup
    from services.issue_group_service import STATE_OPEN, group_key
    if not rows:
        return {}
    by_key = {group_key(row.name, row.installed): (row.name, row.installed) for row in rows}
    found = (session.query(NativeIssueGroup.group_key, IssueLink)
             .join(IssueLink, IssueLink.group_id == NativeIssueGroup.id)
             .filter(NativeIssueGroup.project_id == int(project_id), NativeIssueGroup.state == STATE_OPEN,
                     NativeIssueGroup.group_key.in_(list(by_key)), IssueLink.link_state == LINK_LINKED)
             .all())
    return {by_key[key]: link for key, link in found if key in by_key}
