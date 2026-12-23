"""CPE-02 part 11: a package-level confirmation of a Dependency-Check finding stops the existing automation too.

Dependency-Check matches a CVE to a dependency through NVD's CPE, a product-level guess. Two signals say the CVE
belongs to the package itself, at package level (plan §3, "Eşleşmeyi destekleyen sinyaller"):

- `ossindex_claim`: the report's OSS Index reference names this finding's own package (`component-name`);
- `package_scanner_confirms`: a package-matching scanner (`PACKAGE_MATCHING_SCANNERS`) reports the same CVE for the
  same canonical package in the same project (`NativeEnvironment.product_id`), on an open finding.
- `nvd_cpe_names_package` (ADV-28 part 5): NVD's own CPE data for the CVE (`n_nvd_cve.app_matches`, a row NVD wrote:
  not a scanner row) names a product that is this finding's package (npm: the name, or a scoped name's last part;
  PyPI: the PEP 503 name; Maven: the artifact id, and the scanned file's when it differs) and the finding's version
  is inside that entry's bounds, or cannot be compared with them. A fork the advisories do not name
  (`html-minifier-terser` beside `html-minifier`, CVE-2022-37620) is then not closed on the name.

The CPE check reads them as support for the match. Part 11 makes them one more refusal, added last, in the two
automations that close findings on package-identity grounds: ADV-13's content dismissal (`dismissal_blocker`) and
the AI automatic false positive (`get_auto_fp_gate_status`). It only narrows: a finding without the
`dependency-check` tag, or without either signal, is decided exactly as before.

FEED-ENRICH-01 part 5 adds a fourth signal, for every finding (not only Dependency-Check's), since a name mismatch of
any scanner is closed by the same two automations:
- `advisory_enrichment_names_package`: an advisory enrichment row (`advisory_enrichment_service.confirms_package`)
  names this finding's package for its CVE: a `cpe_package` bridge whose range holds the finding's version (or cannot
  be compared, or states none), or an `alias` of a package the CVE's advisories name. Only ever one more refusal.

Reads local tables only; no network, no writes.
"""

import re

PACKAGE_CONFIRMED = 'package_confirmed'
SIGNALS = ('ossindex_claim', 'package_scanner_confirms', 'nvd_cpe_names_package', 'advisory_enrichment_names_package')
#: CPE product names are compared in the ecosystems whose names the CPE dictionary spells this way.
NVD_NAME_ECOSYSTEMS = ('npm', 'pypi', 'maven')
#: A CPE version that means "any" (`*`) or "not applicable" (`-`).
_ANY_VERSION = ('', '*', '-')
_BOUNDS = (('versionStartIncluding', lambda c: c >= 0), ('versionStartExcluding', lambda c: c > 0),
           ('versionEndIncluding', lambda c: c <= 0), ('versionEndExcluding', lambda c: c < 0))


def _tags(finding):
    tags = getattr(finding, 'tags', None)
    return tags if isinstance(tags, list) else []


def scanner_confirms(session, finding, cve, ecosystem, package):
    """Does a package-matching scanner report `cve` for this canonical package in the finding's project, on an open
    finding? Dependency-Check rows never count (they match by CPE too), and neither does the finding itself."""
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeTest
    from services.cpe_check_service import PACKAGE_MATCHING_SCANNERS, _normal
    test_id = getattr(finding, 'test_id', None)
    if not cve or not ecosystem or not package or test_id is None:
        return False
    project_id = (session.query(NativeEnvironment.product_id)
                  .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                  .filter(NativeTest.id == test_id).scalar())
    if project_id is None:
        return False
    rows = (session.query(NativeFinding.tags, NativeFindingAdvisoryVerdict.ecosystem,
                          NativeFindingAdvisoryVerdict.package_name)
            .join(NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .filter(NativeEnvironment.product_id == project_id, NativeFinding.id != finding.id,
                    func.upper(NativeFinding.cve) == cve, NativeFinding.active.is_(True),
                    NativeFinding.mitigated.is_(None), NativeFinding.false_p.is_(False),
                    NativeFinding.duplicate.is_(False)).all())
    own = _normal(ecosystem, package)
    for tags, row_ecosystem, row_package in rows:
        tags = tags if isinstance(tags, list) else []
        if (any(t in PACKAGE_MATCHING_SCANNERS for t in tags) and 'dependency-check' not in tags
                and (row_ecosystem or '').lower() == ecosystem and _normal(ecosystem, row_package) == own):
            return True
    return False


def package_confirmation(session, finding):
    """The package-level signals that confirm this finding's CVE for its own package, in `SIGNALS` order; empty when
    there are none. The first three are read only for a Dependency-Check finding; the enrichment's for every finding."""
    found = []
    if 'dependency-check' in _tags(finding):
        found.extend(_dependency_check_signals(session, finding))
    if enrichment_names_package(session, finding):
        found.append('advisory_enrichment_names_package')
    return found


def enrichment_names_package(session, finding) -> bool:
    """FEED-ENRICH-01 part 5: does an advisory enrichment row name this finding's package for its CVE or advisory?
    The names are the scanner's package and, for a Maven finding, the scanned file's coordinate (ADV-28)."""
    from services.advisory_enrichment_service import confirms_package
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    keys = [getattr(finding, name, None) for name in ('cve', 'resolved_cve', 'advisory_id')]
    if not any(isinstance(key, str) and key.strip() for key in keys):
        return False
    ecosystem, package, override = resolve_ecosystem_and_package(finding)
    if not ecosystem or not package:
        return False
    names = [package]
    from services.advisory_ecosystems import canonical_ecosystem
    if canonical_ecosystem(ecosystem) == 'maven':
        from services.artifact_identity import differing_identity
        identity = differing_identity(finding)
        if identity is not None and identity.get('package'):
            names.append(identity['package'])
    version = (override or getattr(finding, 'component_version', None) or '').strip()
    return confirms_package(session, keys=keys, ecosystem=ecosystem, names=names, version=version)


def _dependency_check_signals(session, finding):
    """The three Dependency-Check signals (CPE-02 part 11, ADV-28 part 5), in `SIGNALS` order."""
    found = []
    evidence = getattr(finding, 'scanner_evidence', None)
    if isinstance(evidence, dict) and evidence.get('ossindex_claim'):
        found.append('ossindex_claim')
    cve = (getattr(finding, 'cve', None) or '').strip().upper()
    if cve:
        from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
        ecosystem, package, override = resolve_ecosystem_and_package(finding)
        if scanner_confirms(session, finding, cve, ecosystem, package):
            found.append('package_scanner_confirms')
        version = (override or getattr(finding, 'component_version', None) or '').strip()
        if nvd_cpe_names_package(session, finding, cve, ecosystem, package, version):
            found.append('nvd_cpe_names_package')
    return found


def _product_key(name):
    return re.sub(r'[-_.]+', '-', (name or '').replace('\\', '')).strip('-').lower()


def nvd_product_names(finding, ecosystem, package):
    """The CPE product names that would be this finding's package (`_product_key` form)."""
    from services.advisory_ecosystems import canonical_ecosystem
    ecosystem = canonical_ecosystem(ecosystem)
    names = set()
    if not package or ecosystem not in NVD_NAME_ECOSYSTEMS:
        return names
    if ecosystem == 'maven':
        names.add(_product_key(package.split(':')[-1]))
        from services.artifact_identity import differing_identity
        identity = differing_identity(finding)
        if identity is not None:
            names.add(_product_key(identity['package'].split(':')[-1]))
    elif ecosystem == 'npm':
        names.add(_product_key(package))
        if package.startswith('@') and '/' in package:
            names.add(_product_key(package.split('/', 1)[1]))
    else:
        from services.advisory_ecosystems import without_extras
        names.add(_product_key(without_extras(package)))
    names.discard('')
    return names


def _compare(ecosystem, a, b):
    """-1, 0 or 1, or None when the two versions cannot be compared."""
    from services.advisory_content_service import _maven_compare
    a, b = (a or '').replace('\\', '').strip(), (b or '').replace('\\', '').strip()
    if not a or not b:
        return None
    try:
        if ecosystem == 'maven':
            return _maven_compare(a, b)
        from packaging.version import Version
        left, right = Version(a), Version(b)
        return (left > right) - (left < right)
    except Exception:
        return None


def version_within(ecosystem, version, entry):
    """Whether `version` is inside one `app_matches` entry: True, False, or None when it cannot be compared."""
    exact = (entry.get('version') or '').strip()
    unknown = False
    if exact not in _ANY_VERSION:
        cmp = _compare(ecosystem, version, exact)
        if cmp is None:
            unknown = True
        elif cmp != 0:
            return False
    for key, holds in _BOUNDS:
        bound = entry.get(key)
        if not bound:
            continue
        cmp = _compare(ecosystem, version, bound)
        if cmp is None:
            unknown = True
        elif not holds(cmp):
            return False
    return None if unknown else True


def nvd_cpe_names_package(session, finding, cve, ecosystem, package, version) -> bool:
    """ADV-28 part 5: does NVD's CPE data for `cve` name this finding's package at its version (or at a version that
    cannot be compared: unknown is not permission)? A row a scanner wrote (`source` `scanner:...`) is never read; a
    negated node never counts. No row, no signal."""
    from services.advisory_ecosystems import canonical_ecosystem
    from models.native import NativeNvdCve
    ecosystem = canonical_ecosystem(ecosystem)
    names = nvd_product_names(finding, ecosystem, package)
    if not cve or not names or not (version or '').strip():
        return False
    row = session.get(NativeNvdCve, cve)
    if row is None or (row.source or '').startswith('scanner:') or not isinstance(row.app_matches, list):
        return False
    for entry in row.app_matches:
        if not isinstance(entry, dict) or entry.get('negate'):
            continue
        if _product_key(entry.get('product')) not in names:
            continue
        if version_within(ecosystem, version, entry) is not False:
            return True
    return False
