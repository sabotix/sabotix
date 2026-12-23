"""Project-scoped Dependency-Check exports from current, local PyPI evidence.

Reading an export never adjudicates, changes finding state or contacts a remote
advisory service. Stored ADV-03 mismatches are candidates, not permanent grants:
current package identity and local advisory data must still support each rule.
"""
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from sqlalchemy.orm import load_only

from models import db
from models.native import (
    NativeAdvisoryIntel, NativeEnvironment, NativeFinding,
    NativeFindingAdvisoryVerdict, NativeTest,
)
from services.advisory_ecosystems import canonical_ecosystem
from services.advisory_evidence_service import _evaluate_package_match
from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
from services.os_identity import is_os_package_finding
from services.advisory_intel_sources import feed_rows

SUPPRESSION_NAMESPACE = 'https://jeremylong.github.io/DependencyCheck/dependency-suppression.1.3.xsd'
_PACKAGE_NAME = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z')
_CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}\Z')


# The only finding columns this export reads, directly or through `resolve_ecosystem_and_package`
# (component_name, component_version, file_path and tags; the rest is the export's own use). The long text
# columns (description, mitigation, impact, steps, references) are never loaded: a project can hold tens of
# thousands of findings, and a download held every one of them in memory.
_FINDING_COLUMNS = (
    NativeFinding.id, NativeFinding.test_id, NativeFinding.cve,
    NativeFinding.component_name, NativeFinding.component_version,
    NativeFinding.file_path, NativeFinding.tags,
)


def _lean_findings(query):
    return query.options(load_only(*_FINDING_COLUMNS))


def _language_identity(finding):
    """`resolve_ecosystem_and_package` for the export, which accepts the language ecosystem 'pypi' only.

    An OS-package finding resolves to an OS key or to nothing, never to 'pypi'. Its resolution may read the
    description (`os_identity.finding_os`), a column this export does not load, so it is answered here, from
    the tags and the path, with the same non-PyPI result.
    """
    if is_os_package_finding(finding):
        return None, None, None
    return resolve_ecosystem_and_package(finding)


def _pypi_name(value):
    if not isinstance(value, str) or not _PACKAGE_NAME.fullmatch(value.strip()):
        return None
    return re.sub(r'[-_.]+', '-', value.strip()).lower()


def _snapshot_packages(value):
    """ADV-03 persists structured packages, not their Python repr or a string."""
    if not isinstance(value, list) or not value or any(not isinstance(p, dict) for p in value):
        return []
    return sorted({name for p in value
                   if canonical_ecosystem(p.get('ecosystem')) == 'pypi'
                   if (name := _pypi_name(p.get('name')))})


def get_pypi_mismatch_rules_for_project(project_id, session=None, active_only=False):
    """Deduplicate safe (canonical PyPI name, CVE) pairs within one project.

    Default includes already-triaged findings so the next CI run can avoid
    reintroducing them. A human disagreement or conflicting verdict for the
    same pair vetoes its export. active_only uses the shared open-risk filter.
    """
    s = session if session is not None else db.session
    from services.findings_service import FindingsService

    with s.no_autoflush:
        query = _lean_findings(s.query(NativeFindingAdvisoryVerdict, NativeFinding))
        query = (query
                 .join(NativeFinding, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
                 .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                 .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                 .filter(NativeEnvironment.product_id == project_id))
        if active_only:
            query = query.filter(FindingsService._robust_active_filter())
        rows = query.all()
        cves = {(v.cve or '').strip().upper() for v, _ in rows
                if canonical_ecosystem(v.ecosystem) == 'pypi'}
        cves = {cve for cve in cves if _CVE.fullmatch(cve)}
        evidence = {}
        if cves:
            for advisory in s.query(NativeAdvisoryIntel).filter(NativeAdvisoryIntel.cve.in_(cves), feed_rows()).all():
                if canonical_ecosystem(advisory.ecosystem) == 'pypi':
                    evidence.setdefault(advisory.cve, []).append(advisory)
        sibling_ids = {}
        test_ids = {finding.test_id for _, finding in rows}
        # ADV-14: the derived findings the application opened on the named package, open ones only, per
        # (environment, package, CVE): a wrong finding with one is tracked even without a scanner counterpart.
        derived_ids = {}
        environment_of = {}
        if test_ids:
            from services.derived_finding_service import DERIVED_KIND_ADVISORY
            environment_of = dict(s.query(NativeTest.id, NativeTest.environment_id)
                                  .filter(NativeTest.id.in_(test_ids)).all())
            for derived, environment_id in (
                    _lean_findings(s.query(NativeFinding, NativeTest.environment_id))
                    .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                    .filter(NativeTest.environment_id.in_(set(environment_of.values())),
                            NativeFinding.derived_kind == DERIVED_KIND_ADVISORY,
                            FindingsService._robust_active_filter()).all()):
                eco, name, _ = _language_identity(derived)
                if canonical_ecosystem(eco) == 'pypi' and (name := _pypi_name(name)):
                    key = (environment_id, name, (derived.cve or '').strip().upper())
                    derived_ids.setdefault(key, set()).add(derived.id)
        if test_ids:
            for sibling in (_lean_findings(s.query(NativeFinding))
                            .filter(NativeFinding.test_id.in_(test_ids)).all()):
                eco, name, _ = _language_identity(sibling)
                if canonical_ecosystem(eco) == 'pypi' and (name := _pypi_name(name)):
                    key = (sibling.test_id, name, (sibling.cve or '').strip().upper())
                    sibling_ids.setdefault(key, set()).add(sibling.id)

    rules, blocked = {}, set()
    for verdict, finding in rows:
        pkg = _pypi_name(verdict.package_name)
        cve = (verdict.cve or '').strip().upper()
        if canonical_ecosystem(verdict.ecosystem) != 'pypi' or not pkg or cve not in cves:
            continue
        key = (pkg, cve)
        # ADV-09: "agree, keep open" means the finding is the CVE's only record; suppressing it would drop it.
        if verdict.verdict != 'mismatch' or verdict.human_action in ('disagree', 'agree_kept_open'):
            blocked.add(key)
            continue
        eco, current_pkg, _ = _language_identity(finding)
        snapshot_names = _snapshot_packages(verdict.advisory_packages)
        if (canonical_ecosystem(eco) != 'pypi' or _pypi_name(current_pkg) != pkg
                or (finding.cve or '').strip().upper() != cve
                or not snapshot_names or pkg in snapshot_names
                or not isinstance(verdict.advisory_ids, list) or not verdict.advisory_ids):
            continue
        advisories = evidence.get(cve, [])
        names = [_pypi_name(a.package_name) for a in advisories]
        # Malformed or removed evidence is not a reason to suppress anything.
        if not names or any(name is None for name in names):
            continue
        result = _evaluate_package_match('pypi', pkg, [{'name': name} for name in names])
        if not result['machine_verified_package_mismatch']:
            continue
        ids = {a.advisory_id for a in advisories if a.advisory_id}
        if not ids:
            continue
        rule = rules.setdefault(key, {
            'package_name': pkg, 'cve': cve, 'advisory_ids': set(),
            'advisory_packages': set(), 'finding_ids': set(),
            'named_package_finding_ids': set(), 'findings_without_named_package': set(),
            'derived_finding_ids': set(),
        })
        rule['advisory_ids'].update(ids)
        rule['advisory_packages'].update(names)
        rule['finding_ids'].add(finding.id)
        present = set().union(*(sibling_ids.get((finding.test_id, name, cve), set()) for name in names))
        rule['named_package_finding_ids'].update(present)
        tracked = set().union(*(derived_ids.get((environment_of.get(finding.test_id), name, cve), set())
                                for name in names))
        rule['derived_finding_ids'].update(tracked)
        if not present and not tracked:
            rule['findings_without_named_package'].add(finding.id)
    return [{k: sorted(v) if isinstance(v, set) else v for k, v in rule.items()}
            for key, rule in sorted(rules.items()) if key not in blocked]


def _build_pypi_package_url_regex(package_name):
    """Match the exact normalized distribution, never its parent or siblings."""
    name = _pypi_name(package_name)
    if name is None:
        raise ValueError('A valid PyPI distribution name is required')
    parts = [re.escape(part) for part in name.split('-')]
    return r'(?i)^pkg:pypi/' + '[-_.]+'.join(parts) + r'@[^?#]+(?:\?[^#]*)?(?:#.*)?$'


def _xml_text(value):
    """Strip XML 1.0 forbidden controls; ElementTree escapes markup itself."""
    return ''.join(c for c in str(value) if c in '\t\n\r' or
                   '\u0020' <= c <= '\ud7ff' or '\ue000' <= c <= '\ufffd' or
                   '\U00010000' <= c <= '\U0010ffff')


def generate_dependency_check_suppression_xml(project_id, project_name=None,
                                              session=None, active_only=False):
    """Return (XML, rule count, package count, CVE count), without writes.

    Uses the widely supported 1.3 schema; only packageUrl + exact cve rules.
    No broad CPE, wildcard vulnerability or severity-based suppressions.
    """
    rules = get_pypi_mismatch_rules_for_project(project_id, session=session, active_only=active_only)
    root = ET.Element('suppressions', xmlns=SUPPRESSION_NAMESPACE)
    generated = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    for rule in rules:
        node = ET.SubElement(root, 'suppress')
        note = (
            f"Advisory package mismatch: {', '.join(rule['advisory_ids'])} names "
            f"{', '.join(rule['advisory_packages'])}; reported distribution: {rule['package_name']}. "
            f"Project #{project_id}; findings: {', '.join(map(str, rule['finding_ids']))}. "
            f"Generated {generated} UTC from local advisory evidence. "
            f"Named-package findings with the same CVE in the same scans: "
            f"{', '.join(map(str, rule['named_package_finding_ids'])) or 'none'}. "
            f"Derived findings that track this CVE on the named package: "
            f"{', '.join(map(str, rule['derived_finding_ids'])) or 'none'}. "
            f"Source findings with no such counterpart: "
            f"{', '.join(map(str, rule['findings_without_named_package'])) or 'none'}. "
            + ("This does not mean no risk: check the named packages in the same scan."
               if rule['findings_without_named_package'] else
               "Every source finding's risk is tracked on the named package.")
        )
        ET.SubElement(node, 'notes').text = _xml_text(note)
        ET.SubElement(node, 'packageUrl', regex='true').text = _build_pypi_package_url_regex(rule['package_name'])
        ET.SubElement(node, 'cve').text = rule['cve']
    ET.indent(root, space='  ')
    xml = ET.tostring(root, encoding='utf-8', xml_declaration=True).decode('utf-8') + '\n'
    return xml, len(rules), len({r['package_name'] for r in rules}), len({r['cve'] for r in rules})
