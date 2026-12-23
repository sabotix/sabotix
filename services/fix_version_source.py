"""services/fix_version_source.py -- where a finding's "fixed in" version comes from (UPG-01).

One place that says which versions a package finding can be fixed in, shared by the issue group's "Fixed in" line
(`issue_group_service.fixed_in`) and the upgrade plan (`upgrade_plan_service`). Two sources, nothing else:

1. **The advisory table** (`n_advisory_intel.first_patched_version`) for the finding's CVE or advisory id on the same
   package and ecosystem, **feed rows only** (`advisory_intel_sources.feed_rows()`, INV-03: an internal advisory is a
   person's early warning, not a vendor's record, so its "fix" never counts).
2. **The finding's own `mitigation`** (Trivy's `FixedVersion`, CycloneDX's recommendation):
   `utils.helpers.parse_fix_version` when the text is nothing but versions, else `extract_fix_versions` for a fix
   sentence.

Not sources: `fill_fixed_version_placeholder` (display only), `advisory_enrichment_service.widened_ranges` (widens a
range, names no fix; FEED-ENRICH-01 rule 4) and `cpe_fix_boundary` (CPE-02's own check).

**Per finding** (`finding_fix`): the smallest candidate above the installed version, pre-releases skipped. A finding
with no candidate at all has an unknown fix. A finding whose candidates are all at or below the installed version
(each read by the ecosystem's own order) is `AT_OR_BELOW_INSTALLED`: the scanner names a fix the installed version
already has, most likely a version range that does not cover it (a false positive), which is not "no known fix".
Pre-release candidates are skipped; a finding with nothing but pre-releases is unknown. Two versions that cannot be ordered
(`no_fix_outcome.compare_versions` answers None) are "cannot say", never "equal": the finding is `UNORDERABLE` and no
version is invented. **Per package** the target is the highest of its findings' fixes (`highest`).

**OS packages** (Trivy image scans; dpkg and rpm versions are not SemVer): `compare_versions` reads such a string as
SemVer with a pre-release and would give a wrong order, so no order is read at all. One distinct candidate is the
fix; two or more cannot be ordered; two findings with different fixes cannot be ordered either.
"""
import re
from dataclasses import dataclass

from models import db

#: What `finding_fix` says about a finding.
FIXED = 'fixed'
UNKNOWN = 'unknown'
AT_OR_BELOW_INSTALLED = 'at_or_below_installed'
UNORDERABLE = 'unorderable'


def _pypi_normal(name):
    return re.sub(r'[-_.]+', '-', str(name or '')).casefold()


def same_package(advisory_name, name, ecosystem):
    """Whether an advisory row's package is `name`: PyPI names are normalised (PEP 503), the rest compared by
    case-folded text."""
    if ecosystem == 'pypi':
        return _pypi_normal(advisory_name) == _pypi_normal(name)
    return str(advisory_name or '').strip().casefold() == str(name or '').strip().casefold()


# -- source 1: the advisory table ------------------------------------------------------------------------------------

@dataclass(frozen=True)
class AdvisoryFix:
    """One feed row that names a patched version: the identifiers it is read by, the package, the version."""
    cve: str | None
    advisory_id: str | None
    ecosystem: str | None
    package: str
    version: str


def advisory_fix_rows(session, *, cves, advisory_ids):
    """The `AdvisoryFix` rows for `cves` (stored form: upper case) and `advisory_ids`, in ONE query for any number of
    packages. Feed rows only (`feed_rows()`), rows with a patched version only; the caller binds a row to a package."""
    from models.native import NativeAdvisoryIntel as Advisory
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_intel_sources import feed_rows
    cves = sorted({str(value) for value in cves if value})
    advisory_ids = sorted({str(value) for value in advisory_ids if value})
    clauses = []
    if cves:
        clauses.append(Advisory.cve.in_(cves))
    if advisory_ids:
        clauses.append(Advisory.advisory_id.in_(advisory_ids))
    if not clauses:
        return []
    rows = (session.query(Advisory.cve, Advisory.advisory_id, Advisory.ecosystem, Advisory.package_name,
                          Advisory.first_patched_version)
            .filter(db.or_(*clauses), Advisory.first_patched_version.isnot(None), feed_rows())
            .distinct().all())
    found = []
    for cve, advisory_id, ecosystem, package, version in rows:
        version = str(version or '').strip()
        if version:
            found.append(AdvisoryFix(cve=str(cve).strip().upper() if cve else None,
                                     advisory_id=str(advisory_id).strip() if advisory_id else None,
                                     ecosystem=canonical_ecosystem(ecosystem), package=str(package or ''),
                                     version=version))
    return found


class AdvisoryIndex:
    """`advisory_fix_rows` indexed by CVE and by advisory id, so binding a finding to its rows is a lookup."""

    def __init__(self, rows):
        self._by_cve, self._by_advisory = {}, {}
        for row in rows:
            if row.cve:
                self._by_cve.setdefault(row.cve, []).append(row)
            if row.advisory_id:
                self._by_advisory.setdefault(row.advisory_id, []).append(row)

    def versions(self, *, ecosystem, package, cve=None, advisory_id=None):
        """The sorted distinct patched versions the table names for this CVE or advisory id on `package`
        (`ecosystem` is canonical; none, none)."""
        if not ecosystem:
            return []
        found = set()
        for row in (self._by_cve.get(str(cve).strip().upper(), []) if cve else []) + \
                (self._by_advisory.get(str(advisory_id).strip(), []) if advisory_id else []):
            if row.ecosystem == ecosystem and same_package(row.package, package, ecosystem):
                found.add(row.version)
        return sorted(found)


def advisory_fix_versions(session, *, ecosystem, package, cves, advisory_ids):
    """{identifier: [version, ...]} for one package: the patched versions our advisory table (feed rows) gives for
    `cves` and `advisory_ids` on `package` in `ecosystem`. `issue_group_service.fixed_in` reads it."""
    from services.advisory_ecosystems import canonical_ecosystem
    ecosystem = canonical_ecosystem(ecosystem)
    if not ecosystem:
        return {}
    cves = sorted({str(value).strip().upper() for value in cves if value})
    advisory_ids = sorted({str(value).strip() for value in advisory_ids if value})
    index = AdvisoryIndex(advisory_fix_rows(session, cves=cves, advisory_ids=advisory_ids))
    found = {}
    for cve in cves:
        versions = index.versions(ecosystem=ecosystem, package=package, cve=cve)
        if versions:
            found[cve] = versions
    for advisory_id in advisory_ids:
        versions = index.versions(ecosystem=ecosystem, package=package, advisory_id=advisory_id)
        if versions:
            found[advisory_id] = versions
    return found


# -- source 2: the finding's mitigation ------------------------------------------------------------------------------

def mitigation_fix_versions(mitigation):
    """The versions a finding's `mitigation` names, in its own order, without duplicates: the text when it is nothing
    but versions (`parse_fix_version`), else the versions of a fix sentence (`extract_fix_versions`). [] for neither."""
    from utils.helpers import extract_fix_versions, parse_fix_version
    text = parse_fix_version(mitigation) or extract_fix_versions(mitigation)
    if not text:
        return []
    found = []
    for part in str(text).split(','):
        part = part.strip()
        if part and part not in found:
            found.append(part)
    return found


# -- the rule --------------------------------------------------------------------------------------------------------

def order(left, right, ecosystem=None, *, os_package=False):
    """-1, 0, 1, or None for "cannot say". An OS package's versions are never ordered, only found equal."""
    if os_package:
        return 0 if str(left).strip() == str(right).strip() else None
    from services.no_fix_outcome import compare_versions
    return compare_versions(left, right, ecosystem)


@dataclass(frozen=True)
class FindingFix:
    """`state` is FIXED (`version` is the fix), UNKNOWN (no usable candidate), AT_OR_BELOW_INSTALLED (every usable
    candidate is at or below the installed version, so none is a fix to move to) or UNORDERABLE (candidates exist,
    their order against the installed version or each other cannot be read)."""
    state: str
    version: str | None = None


def finding_fix(installed, candidates, ecosystem=None, *, os_package=False):
    """The fix of one finding: the smallest candidate above `installed`, pre-releases skipped.

    OS package: one distinct candidate is the fix (no comparison with the installed version), several are UNORDERABLE.
    Otherwise every candidate is compared with `installed` (None: UNORDERABLE), the ones at or below it and the
    pre-releases are dropped, and the smallest of the rest wins (None between two: UNORDERABLE). With none left,
    AT_OR_BELOW_INSTALLED when a release candidate was at or below `installed`, else UNKNOWN."""
    distinct = []
    for value in candidates or ():
        value = str(value or '').strip()
        if value and value not in distinct:
            distinct.append(value)
    if not distinct:
        return FindingFix(UNKNOWN)
    if os_package:
        return FindingFix(FIXED, distinct[0]) if len(distinct) == 1 else FindingFix(UNORDERABLE)
    from services.no_fix_outcome import is_prerelease
    above, at_or_below = [], False
    for value in distinct:
        if is_prerelease(value, ecosystem):
            continue
        relation = order(value, installed, ecosystem)
        if relation is None:
            return FindingFix(UNORDERABLE)
        if relation > 0:
            above.append(value)
        else:
            at_or_below = True
    if not above:
        return FindingFix(AT_OR_BELOW_INSTALLED if at_or_below else UNKNOWN)
    best = above[0]
    for value in above[1:]:
        relation = order(value, best, ecosystem)
        if relation is None:
            return FindingFix(UNORDERABLE)
        if relation < 0:
            best = value
    return FindingFix(FIXED, best)


def highest(versions, ecosystem=None, *, os_package=False):
    """(version, ok): the highest of `versions`; ok is False when two cannot be ordered (the version is then None).
    No versions: (None, True)."""
    best = None
    for value in versions:
        if best is None:
            best = value
            continue
        relation = order(value, best, ecosystem, os_package=os_package)
        if relation is None:
            return None, False
        if relation > 0:
            best = value
    return best, True
