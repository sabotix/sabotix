"""INV-02: an environment's component inventory (and, optionally, what people decided about its vulnerabilities) as one
CycloneDX 1.6 JSON document.

Plan: internal plan INV-02. This is the service half; the route calls `export_response`.

What the document says, and what it never says:

- `components[]` is the environment's current lists (`scan_component_service.current_list_tests`): what the scan
  reports listed, not what is installed. `metadata` names the scanners, their versions and the list dates.
  INV-07: a stream whose newest list is older than `scan_stream_service.DEFAULT_STALE_DAYS` stopped uploading and is
  not part of the document (`include_stale=False`); its own SBOM address answers `StreamIsStale`.
- `vulnerabilities[]` (the VEX half, `include_vex`) holds the findings that name a package and carry a CVE or advisory
  id, each with an `analysis` taken from a decision a person made (`decision_of`, `STATE_OF`). An AI assessment never
  produces an `analysis`; only `verified_source == 'human'` makes an open finding `exploitable`; a duplicate is left
  out; a risk acceptance's `proof` and `security_recommendation` (free text a person typed for the record) are never
  exported; `analysis.justification` is never filled (free text is not classified into CycloneDX's vocabulary).
- INV-05: `build_bom(..., stream_test_id=)` is one scan stream's document instead (internal plan INV-05):
  a stream is (environment, scanner, title, service), the same key `current_list_tests` reads; the document holds that
  stream's current list, its scanner, and the stream's own findings and decisions (every test of the stream, so a
  resolved finding of an older test stays). The environment document is unchanged but for `secops:scope=environment`.
- INV-05: `build_bom(..., stream_test_id=)` is one scan stream's document instead (internal plan INV-05):
  a stream is (environment, scanner, title, service), the same key `current_list_tests` reads; the document holds that
  stream's current list, its scanner, and the stream's own findings and decisions (every test of the stream, so a
  resolved finding of an older test stays). The environment document is unchanged but for `secops:scope=environment`.
- Nothing is written: no row, no cache. Every export is a snapshot (`serialNumber` is new each time).

A document over `SBOM_EXPORT_MAX_COMPONENTS` components (or `SBOM_EXPORT_MAX_VULNERABILITIES` entries) is refused
(`ExportTooLarge`), never cut: an incomplete SBOM is not an SBOM.

INV-06: the operating-system packages and runtimes the lists hold are components too (`component_of`), beside the
language packages, which are unchanged: an OS package is a `library` with a `pkg:rpm|deb|apk/<family>/<name>@<version>
?distro=<family>-<release>` Package URL (the epoch, if any, is the `epoch` qualifier), a JDK installation a `platform`
component with `pkg:generic/<vendor>/jdk@<version>`, and the image's distribution (the `os` row) an `operating-system`
component with no Package URL.

Reading it back: `services/parsers/cyclonedx.py` reads the same `(ecosystem, key, version)` set out of it that the
inventory holds (`PURL_TYPE_OF` is the inverse of `parsers/base._PURL_TYPE_TO_ECOSYSTEM`; a test holds them closed).
"""
import json
import re
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timezone
from urllib.parse import quote

SPEC_VERSION = '1.6'
CONTENT_TYPE = 'application/vnd.cyclonedx+json; charset=utf-8'

#: The most components one document lists, and the most vulnerability entries (the inventory's own bound,
#: `BaseScanParser.MAX_LISTED_COMPONENTS`). Over either the export is refused with `TOO_LARGE_MESSAGE`. Code constants:
#: nobody tunes them.
SBOM_EXPORT_MAX_COMPONENTS = 50000
SBOM_EXPORT_MAX_VULNERABILITIES = 50000
TOO_LARGE_MESSAGE = ('This environment is too large to export as one SBOM document. Nothing was truncated; '
                     'no document was produced.')

#: Canonical ecosystem (`advisory_ecosystems.canonical_ecosystem`) -> Package URL type. The inverse of
#: `services/parsers/base._PURL_TYPE_TO_ECOSYSTEM`; `tests/test_inv_02_sbom_export.py` holds the two closed.
PURL_TYPE_OF = {
    'pypi': 'pypi',
    'npm': 'npm',
    'maven': 'maven',
    'nuget': 'nuget',
    'go': 'golang',
    'crates.io': 'cargo',
    'rubygems': 'gem',
    'packagist': 'composer',
}

#: INV-06: the inventory's non-language rows. An OS package's Package URL type comes from its distribution
#: (`advisory_ecosystems.purl_type_of_os_ecosystem`); a JDK and the distribution row have their own component types.
#: Kept apart from `PURL_TYPE_OF`, which `tests/test_inv_02_sbom_export.py` holds the inverse of the parsers' map of.
JDK_COMPONENT_TYPE = 'platform'
OS_COMPONENT_TYPE = 'operating-system'

#: A distribution family (`advisory_ecosystems.os_of_ecosystem`, Trivy's spelling) -> its Package URL namespace, for the
#: ones that differ.
_PURL_NAMESPACE_OF_FAMILY = {'alma': 'almalinux', 'rocky': 'rocky', 'opensuse-leap': 'opensuse',
                             'opensuse-tumbleweed': 'opensuse'}

#: Decision key (`decision_of`) -> (CycloneDX `analysis.state`, `analysis.response` or None). The plan's section 3.
STATE_OF = {
    'open_unverified': ('in_triage', None),
    'open_verified_human': ('exploitable', None),
    'resolved': ('resolved', None),
    'false_positive': ('false_positive', None),
    'risk_accepted_human': ('exploitable', 'will_not_fix'),
    'risk_accepted_no_fix': ('exploitable', 'can_not_fix'),
    'risk_accepted_rule': ('exploitable', 'will_not_fix'),
    'out_of_scope': ('not_affected', None),
}

VEX_POLICY = ('Statements come from decisions people made. An AI assessment never produces one; only a person\'s '
              'verification makes an open finding exploitable; scanner, CI and import verification do not. '
              'Duplicates are omitted. Risk acceptance proof is not exported and no justification field is filled.')

_SEVERITIES = {'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low', 'info': 'info'}


class ExportError(Exception):
    """A refusal the route answers with `status` and the fixed `message` (never exception text)."""
    status = 400
    message = 'The SBOM could not be produced.'

    def __init__(self, message=None):
        super().__init__(message or self.message)
        self.message = message or self.message


class ExportNotFound(ExportError):
    status = 404
    message = 'Environment not found.'


class StreamNotFound(ExportNotFound):
    message = 'Scan stream not found.'


class StreamHasNoList(ExportNotFound):
    message = 'This scan stream has no component list.'


class StreamNotFound(ExportNotFound):
    message = 'Scan stream not found.'


class StreamHasNoList(ExportNotFound):
    message = 'This scan stream has no component list.'


class StreamIsStale(ExportNotFound):
    message = 'This scan stream has not uploaded recently; its component list is not offered.'


class ExportTooLarge(ExportError):
    status = 413
    message = TOO_LARGE_MESSAGE


@dataclass(frozen=True)
class ExportResult:
    body: bytes
    filename: str
    content_type: str
    audit_detail: str
    components: int
    vulnerabilities: int


# -- names ------------------------------------------------------------------------------------------------------------

def slug(text, default):
    """Lower case `[a-z0-9-]`, accents folded to ASCII (Turkish dotless i included), at most 80 characters."""
    text = str(text or '').replace('ı', 'i').replace('İ', 'i')
    text = unicodedata.normalize('NFKD', text).encode('ascii', 'ignore').decode('ascii')
    return re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')[:80].strip('-') or default


def file_name_for(project_name, environment_name, when=None):
    """`<project-slug>--<environment-slug>-<YYYYMMDD>.cdx.json`."""
    when = when or datetime.now(timezone.utc)
    return f'{slug(project_name, "project")}--{slug(environment_name, "environment")}-{when:%Y%m%d}.cdx.json'


def stream_parts(scanner, title, service):
    """The parts of a stream's name: the scanner, the title when it differs from the scanner's name, the service."""
    scanner, title, service = (scanner or '').strip(), (title or '').strip(), (service or '').strip()
    parts = [scanner] if scanner else []
    if title and title.lower() != scanner.lower():
        parts.append(title)
    if service:
        parts.append(service)
    return parts or ['Scan']


def stream_label(scanner, title, service):
    """`Trivy · trivy fs · payments`: what the menu, the file name and the audit line call a scan stream."""
    return ' · '.join(stream_parts(scanner, title, service))


def file_name_for_stream(project_name, environment_name, scanner, title, service, when=None):
    """`<project-slug>--<environment-slug>--<stream-slug>-<YYYYMMDD>.cdx.json`."""
    when = when or datetime.now(timezone.utc)
    stream = '-'.join(slug(part, 'scan') for part in stream_parts(scanner, title, service))
    return (f'{slug(project_name, "project")}--{slug(environment_name, "environment")}--{stream}-{when:%Y%m%d}'
            '.cdx.json')


def stream_parts(scanner, title, service):
    """The parts of a stream's name: the scanner, the title when it differs from the scanner's name, the service."""
    scanner, title, service = (scanner or '').strip(), (title or '').strip(), (service or '').strip()
    parts = [scanner] if scanner else []
    if title and title.lower() != scanner.lower():
        parts.append(title)
    if service:
        parts.append(service)
    return parts or ['Scan']


def stream_label(scanner, title, service):
    """`Trivy · trivy fs · payments`: what the menu, the file name and the audit line call a scan stream."""
    return ' · '.join(stream_parts(scanner, title, service))


def file_name_for_stream(project_name, environment_name, scanner, title, service, when=None):
    """`<project-slug>--<environment-slug>--<stream-slug>-<YYYYMMDD>.cdx.json`."""
    when = when or datetime.now(timezone.utc)
    stream = '-'.join(slug(part, 'scan') for part in stream_parts(scanner, title, service))
    return (f'{slug(project_name, "project")}--{slug(environment_name, "environment")}--{stream}-{when:%Y%m%d}'
            '.cdx.json')


# -- purl -------------------------------------------------------------------------------------------------------------

def _split_name(ecosystem, name):
    """(namespace, name) of a stored display name: npm `@scope/name`, Maven `group:artifact`, Go and Packagist
    `namespace/name` (the namespace may hold slashes); no namespace otherwise."""
    if ecosystem == 'maven' and ':' in name:
        group, _, artifact = name.partition(':')
        return group, artifact
    if ecosystem in ('npm', 'go', 'packagist') and '/' in name:
        namespace, _, last = name.rpartition('/')
        return namespace, last
    return '', name


def purl_of(ecosystem, name, version):
    """The Package URL of a listed package, or None when its ecosystem has no purl type here or name or version is
    empty. `name` is the display name the inventory stores (`n_scan_component.name`). A version keeps `+` and `:` as
    written (Go's `+incompatible`); only what would end the version (`@ / ? #`, blanks) is percent-encoded."""
    from services.advisory_ecosystems import canonical_ecosystem
    eco = canonical_ecosystem(ecosystem)
    ptype = PURL_TYPE_OF.get(eco)
    name = (name or '').strip()
    version = (version or '').strip()
    if not ptype or not name or not version:
        return None
    if eco == 'pypi':
        name = re.sub(r'[-_.]+', '-', name).lower()
    namespace, last = _split_name(eco, name)
    path = '/'.join(quote(part, safe='') for part in [*namespace.split('/'), last] if part != '')
    version = re.sub(r'[@/?#\s]', lambda m: f'%{ord(m.group(0)):02X}', version)
    return f'pkg:{ptype}/{path}@{version}'


def os_purl_of(ecosystem, name, version):
    """The Package URL of an OS package row (`pkg:rpm/amazon/<name>@<version>?distro=amazon-2023`), or None for a
    distribution with no known package manager, or an empty name or version.

    The namespace is the distribution family, the `distro` qualifier is `<family>-<release>` (left out when the key names
    no release); an epoch written in front of the stored version (`1:21.0.12-1.amzn2023`) becomes the `epoch`
    qualifier, so the Package URL's `@` part is the version alone. Qualifiers are in key order, as the spec asks."""
    from services.advisory_ecosystems import os_of_ecosystem, purl_type_of_os_ecosystem
    ptype = purl_type_of_os_ecosystem(ecosystem)
    family, release = os_of_ecosystem(ecosystem)
    name = (name or '').strip()
    version = (version or '').strip()
    if not ptype or not family or not name or not version:
        return None
    epoch = ''
    head, colon, rest = version.partition(':')
    if colon and head.isdigit() and rest:
        epoch, version = head, rest
    version = re.sub(r'[@/?#\s]', lambda m: f'%{ord(m.group(0)):02X}', version)
    namespace = _PURL_NAMESPACE_OF_FAMILY.get(family, family)
    qualifiers = []
    if release:
        qualifiers.append(f'distro={quote(family + "-" + release, safe="")}')
    if epoch and epoch != '0':
        qualifiers.append(f'epoch={epoch}')
    tail = ('?' + '&'.join(qualifiers)) if qualifiers else ''
    return f'pkg:{ptype}/{quote(namespace, safe="")}/{quote(name, safe="")}@{version}{tail}'


def jdk_purl_of(vendor, version):
    """`pkg:generic/<vendor>/jdk@<version>` of a JDK installation row (key = the vendor), or None when either is
    empty."""
    vendor = (vendor or '').strip().lower()
    version = (version or '').strip()
    if not vendor or not version:
        return None
    version = re.sub(r'[@/?#\s]', lambda m: f'%{ord(m.group(0)):02X}', version)
    return f'pkg:generic/{quote(vendor, safe="")}/jdk@{version}'


def component_of(eco, package, name, version):
    """(component, purl or None) of one inventory row, without its properties. A language package is a `library` named
    by its `purl_of` Package URL, as before; INV-06 adds the OS package (`library`, `os_purl_of`), the JDK installation
    (`platform`, `jdk_purl_of`, the vendor as `group`) and the distribution (`operating-system`, no Package URL,
    `name` the family and `version` the release). A row whose Package URL cannot be built has none, and its `bom-ref`
    is `<ecosystem>:<key>@<version>`."""
    from services.advisory_ecosystems import JDK, OS, is_os_ecosystem
    if eco == OS:
        return {'type': OS_COMPONENT_TYPE, 'bom-ref': f'{eco}:{package}@{version}', 'name': name, 'version': version}, None
    if eco == JDK:
        purl = jdk_purl_of(package, version)
        comp = {'type': JDK_COMPONENT_TYPE, 'bom-ref': purl or f'{eco}:{package}@{version}', 'name': 'jdk',
                'version': version}
        if purl:
            comp.update(group=package, purl=purl)
        return comp, purl
    purl = os_purl_of(eco, name, version) if is_os_ecosystem(eco) else purl_of(eco, name, version)
    group, short = _split_name(eco, name) if purl and not is_os_ecosystem(eco) else ('', name)
    comp = {'type': 'library', 'bom-ref': purl or f'{eco}:{package}@{version}', 'name': short, 'version': version}
    if group:
        comp['group'] = group
    if purl:
        comp['purl'] = purl
    return comp, purl


# -- decisions --------------------------------------------------------------------------------------------------------

def decision_of(finding, risk_acceptance=None):
    """The `STATE_OF` key of a finding row, or None when the finding says nothing (a duplicate, or one that is
    inactive without having been mitigated). Precedence: duplicate, false positive, risk acceptance, out of scope,
    mitigated, open. `finding` is anything with the `NativeFinding` flag attributes."""
    if finding.duplicate:
        return None
    if finding.false_p:
        return 'false_positive'
    if finding.risk_accepted:
        origin = getattr(risk_acceptance, 'origin', None)
        if origin == 'no_fix':
            return 'risk_accepted_no_fix'
        if origin == 'auto_rule':
            return 'risk_accepted_rule'
        return 'risk_accepted_human'
    if finding.out_of_scope:
        return 'out_of_scope'
    if finding.mitigated is not None:
        return 'resolved'
    if finding.active:
        from services.verification_service import SOURCE_HUMAN
        return 'open_verified_human' if finding.verified and finding.verified_source == SOURCE_HUMAN \
            else 'open_unverified'
    return None


def _day(value):
    if isinstance(value, datetime):
        return value.date().isoformat()
    return value.isoformat() if isinstance(value, date) else None


def _person(first, last, username):
    return (' '.join(part for part in (first, last) if part) or username or '').strip()


def _detail(key, finding, ra, fp):
    """The `analysis.detail` text of a decision: fixed words plus names and dates, and the false positive's own
    justification. Never a risk acceptance's proof or recommendation."""
    if key == 'open_verified_human':
        day = _day(finding.verified_at)
        return f'Verified by a person on {day}' if day else 'Verified by a person'
    if key == 'resolved':
        day = _day(finding.mitigated)
        return f'Not reported since {day}' if day else None
    if key == 'false_positive':
        text = (fp.justification or '').strip() if fp is not None else ''
        if fp is not None and fp.review_date:
            text = f'{text} (review by {_day(fp.review_date)})'.strip()
        return text or None
    if key == 'out_of_scope':
        return 'Marked out of scope'
    if key.startswith('risk_accepted'):
        if ra is None:
            return 'Risk accepted'
        when = _day(ra.approved_at or ra.created_at)
        until = _day(ra.expiration_date)
        if key == 'risk_accepted_human':
            who = ra.person
            text = 'Risk accepted' + (f' by {who}' if who else '') + (f' on {when}' if when else '')
        else:
            kind = 'upstream has no fix' if key == 'risk_accepted_no_fix' else 'automatic rule'
            text = f'Accepted by rule {ra.name}: {kind}' if ra.name else f'Accepted automatically: {kind}'
        return text + (f' until {until}' if until else '')
    return None


def analysis_of(key, finding, ra=None, fp=None):
    """The CycloneDX `analysis` object for a decision key (never carries `justification`)."""
    state, response = STATE_OF[key]
    analysis = {'state': state}
    if response:
        analysis['response'] = [response]
    detail = _detail(key, finding, ra, fp)
    if detail:
        analysis['detail'] = detail
    return analysis


def _source_of(vuln_id):
    upper = vuln_id.upper()
    if upper.startswith('CVE-'):
        return {'name': 'NVD', 'url': f'https://nvd.nist.gov/vuln/detail/{vuln_id}'}
    if upper.startswith('GHSA-'):
        return {'name': 'GitHub Advisories', 'url': f'https://github.com/advisories/{vuln_id}'}
    return None


def vex_entries(findings, inventory, risk_acceptances, false_positives):
    """The `vulnerabilities[]` list. `findings`: rows with the `FINDING_COLUMNS` attributes, in order; `inventory`:
    `InventoryIndex`; `risk_acceptances` and `false_positives`: {finding id: the decision row chosen for it}.
    A finding with no package name or no CVE/advisory id is not a vulnerability entry here."""
    entries = []
    for finding in findings:
        vuln_id = (finding.cve or finding.resolved_cve or finding.advisory_id or '').strip()
        name = (finding.component_name or '').strip()
        if not vuln_id or not name:
            continue
        ra = risk_acceptances.get(finding.id)
        fp = false_positives.get(finding.id)
        key = decision_of(finding, ra)
        entry = {'bom-ref': f'finding-{finding.id}', 'id': vuln_id}
        source = _source_of(vuln_id)
        if source:
            entry['source'] = source
        severity = _SEVERITIES.get((finding.severity or '').strip().lower())
        rating = {}
        if finding.cvssv3_score is not None:
            rating['score'] = finding.cvssv3_score
        if severity:
            rating['severity'] = severity
        if rating:
            entry['ratings'] = [rating]
        properties = [('secops:finding_id', str(finding.id)),
                      ('secops:component', f'{name}@{finding.component_version or ""}')]
        refs = inventory.refs_for(name, finding.component_version)
        if len(refs) == 1:
            entry['affects'] = [{'ref': refs[0]}]
        else:
            properties.append(('secops:component_ambiguous' if refs else 'secops:component_not_in_inventory',
                               'true'))
        if key is not None:
            entry['analysis'] = analysis_of(key, finding, ra, fp)
        entry['properties'] = [{'name': n, 'value': v} for n, v in properties]
        entries.append(entry)
    return entries


class InventoryIndex:
    """The exported components, looked up by a finding's package name and version."""

    def __init__(self, rows):
        # rows: [(ecosystem, package key, version, bom-ref)]
        self._refs = {}
        self._ecosystems = sorted({row[0] for row in rows})
        for eco, package, version, ref in rows:
            self._refs.setdefault((eco, package, version), ref)

    def refs_for(self, name, version):
        from services.scan_component_service import component_key
        version = (version or '').strip()
        found = []
        for eco in self._ecosystems:
            ref = self._refs.get((eco, component_key(eco, name), version))
            if ref and ref not in found:
                found.append(ref)
        return found


# -- the document -----------------------------------------------------------------------------------------------------

#: What `vex_entries` reads of a finding row.
FINDING_COLUMNS = ('id', 'cve', 'resolved_cve', 'advisory_id', 'severity', 'cvssv3_score', 'component_name',
                   'component_version', 'active', 'mitigated', 'verified', 'verified_source', 'verified_at',
                   'false_p', 'risk_accepted', 'out_of_scope', 'duplicate')


@dataclass
class _DecisionRA:
    origin: object
    status: str
    name: str
    expiration_date: object
    approved_at: object
    created_at: object
    person: str
    id: int


def _environment(session, environment_id, project_id=None):
    from models.native import NativeEnvironment, NativeProduct, NativeProject
    row = (session.query(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id,
                         NativeProject.name, NativeProduct.name)
           .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
           .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id)
           .filter(NativeEnvironment.id == environment_id).first())
    if row is None or (project_id is not None and row[2] != project_id):
        raise ExportNotFound()
    return row


def _scanners(session, test_ids):
    """({test id: (scan date, scanner name, title)}, {test id: scanner version}) of the lists' tests."""
    from models.native import NativeScanTool, NativeTest, NativeTestImport
    tests = {}
    for test_id, scan_date, tool, title in (session.query(NativeTest.id, NativeTest.scan_date, NativeScanTool.name,
                                                         NativeTest.title)
                                            .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
                                            .filter(NativeTest.id.in_(test_ids))):
        tests[test_id] = (scan_date, tool or '', title or '')
    versions = {}
    for test_id, meta in (session.query(NativeTestImport.test_id, NativeTestImport.scan_metadata)
                          .filter(NativeTestImport.test_id.in_(test_ids), NativeTestImport.scan_metadata.isnot(None))
                          .order_by(NativeTestImport.id.desc())):
        version = meta.get('tool_version') if isinstance(meta, dict) else None
        if version and test_id not in versions:
            versions[test_id] = str(version)[:50]
    return tests, versions


def _component_rows(session, test_ids):
    """[(ecosystem, key, version, name, [test ids])] of the lists, one per package and version, in key order. Raises
    `ExportTooLarge` over the bound."""
    from sqlalchemy import func
    from models.native import NativeScanComponent as C
    rows = (session.query(C.ecosystem, C.package, C.version, func.min(C.name), func.array_agg(C.test_id))
            .filter(C.test_id.in_(test_ids))
            .group_by(C.ecosystem, C.package, C.version)
            .order_by(C.ecosystem, C.package, C.version)
            .limit(SBOM_EXPORT_MAX_COMPONENTS + 1).all())
    if len(rows) > SBOM_EXPORT_MAX_COMPONENTS:
        raise ExportTooLarge()
    return rows


def _stream_filter(key):
    """The SQL condition that a test belongs to the stream `key` = (scan tool id or None, title, service): the key
    `current_list_tests` groups by (a missing title or service is the empty string)."""
    from sqlalchemy import func
    from models.native import NativeTest
    tool_id, title, service = key
    return (NativeTest.scan_tool_id.is_not_distinct_from(tool_id), func.coalesce(NativeTest.title, '') == title,
            func.coalesce(NativeTest.service, '') == service)


def _stream_of(session, environment_id, test_id):
    """(key, the stream's current list test, scanner name): the stream of `test_id`, a test of this environment, and
    its newest test that holds a list (the same pick `current_list_tests` makes). Two SELECTs. Raises `StreamNotFound`
    (not a test of this environment), `StreamHasNoList` and `StreamIsStale` (INV-07: its newest list is older than the
    stale threshold, so the menu does not offer it and a typed address gets no document either)."""
    from sqlalchemy import exists
    from services.scan_component_service import is_stale_date
    from models.native import NativeScanComponent, NativeScanTool, NativeTest
    row = (session.query(NativeTest.scan_tool_id, NativeTest.title, NativeTest.service, NativeScanTool.name)
           .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
           .filter(NativeTest.id == test_id, NativeTest.environment_id == environment_id).first())
    if row is None:
        raise StreamNotFound()
    key = (row[0], row[1] or '', row[2] or '')
    listed = (session.query(NativeTest)
              .filter(NativeTest.environment_id == environment_id, *_stream_filter(key),
                      exists().where(NativeScanComponent.test_id == NativeTest.id))
              .order_by(NativeTest.scan_date.desc().nulls_last(), NativeTest.id.desc()).first())
    if listed is None:
        raise StreamHasNoList()
    if is_stale_date(listed.scan_date):
        raise StreamIsStale()
    return key, listed, row[3] or ''


def _findings(session, environment_id, stream_key=None):
    from models.native import NativeFinding, NativeTest
    columns = [getattr(NativeFinding, name) for name in FINDING_COLUMNS]
    rows = (session.query(*columns)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .filter(NativeTest.environment_id == environment_id, NativeFinding.duplicate.is_(False),
                    NativeFinding.component_name.isnot(None), NativeFinding.component_name != '',
                    *(_stream_filter(stream_key) if stream_key else ()))
            .order_by(NativeFinding.id)
            .limit(SBOM_EXPORT_MAX_VULNERABILITIES + 1).all())
    if len(rows) > SBOM_EXPORT_MAX_VULNERABILITIES:
        raise ExportTooLarge()
    return rows


def _chosen_risk_acceptances(session, environment_id, stream_key=None):
    """{finding id: the risk acceptance that explains its flag}: an approved one over a pending or rejected one, an
    unexpired one over an expired one, the newest of those."""
    from models.native import (NativeAppUser, NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                               NativeTest)
    today = date.today()
    rows = (session.query(NativeRiskAcceptanceFinding.finding_id, NativeRiskAcceptance.id, NativeRiskAcceptance.origin,
                          NativeRiskAcceptance.status, NativeRiskAcceptance.name,
                          NativeRiskAcceptance.expiration_date, NativeRiskAcceptance.approved_at,
                          NativeRiskAcceptance.created_at, NativeAppUser.first_name, NativeAppUser.last_name,
                          NativeAppUser.username)
            .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id)
            .join(NativeFinding, NativeFinding.id == NativeRiskAcceptanceFinding.finding_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .outerjoin(NativeAppUser, NativeAppUser.id == NativeRiskAcceptance.owner_id)
            .filter(NativeTest.environment_id == environment_id, NativeFinding.risk_accepted.is_(True),
                    NativeFinding.duplicate.is_(False), *(_stream_filter(stream_key) if stream_key else ())))
    best = {}
    for fid, ra_id, origin, status, name, expires, approved_at, created_at, first, last, username in rows:
        rank = (status == 'approved', expires is None or expires >= today, ra_id)
        if fid not in best or rank > best[fid][0]:
            best[fid] = (rank, _DecisionRA(origin, status, name or '', expires, approved_at, created_at,
                                           _person(first, last, username), ra_id))
    return {fid: value[1] for fid, value in best.items()}


def _chosen_false_positives(session, environment_id, stream_key=None):
    from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding, NativeTest
    rows = (session.query(NativeFalsePositiveFinding.finding_id, NativeFalsePositive)
            .join(NativeFalsePositive, NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
            .join(NativeFinding, NativeFinding.id == NativeFalsePositiveFinding.finding_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .filter(NativeTest.environment_id == environment_id, NativeFinding.false_p.is_(True),
                    NativeFinding.duplicate.is_(False), NativeFalsePositive.retired_at.is_(None),
                    *(_stream_filter(stream_key) if stream_key else ()))
            .order_by(NativeFalsePositive.id))
    return {fid: fp for fid, fp in rows}


def _app_version():
    try:
        from utils.helpers import get_app_version
        return str(get_app_version() or 'unknown')
    except Exception:
        return 'unknown'


def build_bom(session, environment_id, *, include_vex, project_id=None, now=None, stream_test_id=None):
    """The CycloneDX 1.6 document (a dict) of an environment's current inventory, with `vulnerabilities[]` when
    `include_vex`. At most 8 SELECTs for an environment and one more for a stream, none per component or finding.
    `stream_test_id` (INV-05) makes it one scan stream's document: the stream of that test (a test of this
    environment), its current list, its scanner and its own findings. Raises `ExportNotFound` (no such environment,
    or not in `project_id`; `StreamNotFound` and `StreamHasNoList` for a stream) and `ExportTooLarge`. Writes
    nothing."""
    return _build(session, environment_id, include_vex=include_vex, project_id=project_id, now=now,
                  stream_test_id=stream_test_id)[0]


def _build(session, environment_id, *, include_vex, project_id=None, now=None, stream_test_id=None):
    """(the document, {'project', 'environment', 'stream': (scanner, title, service) or None, 'stream_test'})."""
    from services.scan_component_service import current_list_tests
    env_id, env_name, _project_pk, project_name, product_name = _environment(session, environment_id, project_id)
    now = now or datetime.now(timezone.utc)
    stream_key = list_test = scanner = None
    if stream_test_id is None:
        test_ids = sorted(current_list_tests(session, [env_id], include_stale=False).get(env_id, []))
    else:
        stream_key, list_test, scanner = _stream_of(session, env_id, stream_test_id)
        test_ids = [list_test.id]
    tests, versions, rows = {}, {}, []
    if test_ids:
        tests, versions = _scanners(session, test_ids)
        rows = _component_rows(session, test_ids)

    components, index_rows = [], []
    for eco, package, version, name, from_tests in rows:
        comp, _purl = component_of(eco, package, name, version)
        ref = comp['bom-ref']
        listed_by = sorted({tests[t][1] for t in from_tests if t in tests and tests[t][1]})
        comp['properties'] = [{'name': 'secops:ecosystem', 'value': eco}]
        if listed_by:
            comp['properties'].append({'name': 'secops:listed_by', 'value': ', '.join(listed_by)})
        components.append(comp)
        index_rows.append((eco, package, version, ref))

    tools, seen_tools = [], set()
    for test_id in test_ids:
        tool = tests.get(test_id, (None, '', ''))[1]
        entry = (tool, versions.get(test_id, ''))
        if tool and entry not in seen_tools:
            seen_tools.add(entry)
            tools.append({'type': 'application', 'name': tool, **({'version': entry[1]} if entry[1] else {})})
    tools.append({'type': 'application', 'author': 'Sabotix', 'name': 'Sabotix',
                  'version': _app_version()})

    list_dates = sorted({_day(tests[t][0]) for t in test_ids if t in tests and tests[t][0]})
    properties = [('secops:project', project_name), ('secops:environment', env_name),
                  ('secops:environment_id', str(env_id)),
                  ('secops:test_ids', ','.join(str(t) for t in test_ids)),
                  ('secops:list_dates', ','.join(list_dates))]
    if product_name:
        properties.insert(0, ('secops:product', product_name))
    if stream_key is None:
        properties.append(('secops:scope', 'environment'))
        component = {'type': 'application', 'bom-ref': f'environment-{env_id}', 'name': project_name,
                     'version': env_name}
    else:
        # K2 (a): the document describes the software the stream scanned: the service (the project when there is
        # none), at the version the upload named (the environment's name when it named none).
        properties.append(('secops:scope', 'stream'))
        properties.append(('secops:scanner', scanner))
        for name, value in (('secops:stream_title', stream_key[1]), ('secops:service', stream_key[2]),
                            ('secops:branch_tag', list_test.branch_tag), ('secops:commit_hash', list_test.commit_hash)):
            if value:
                properties.append((name, value))
        component = {'type': 'application', 'bom-ref': f'test-{list_test.id}',
                     'name': stream_key[2] or project_name, 'version': list_test.version or env_name}
    component['properties'] = [{'name': n, 'value': v} for n, v in properties]
    vex_properties = [{'name': 'secops:vex', 'value': 'on' if include_vex else 'off'}]
    if include_vex:
        vex_properties.append({'name': 'secops:vex_policy', 'value': VEX_POLICY})
        if stream_key is not None:
            vex_properties.append({'name': 'secops:vex_scope', 'value': 'stream'})
    bom = {
        'bomFormat': 'CycloneDX',
        'specVersion': SPEC_VERSION,
        'serialNumber': f'urn:uuid:{uuid.uuid4()}',
        'version': 1,
        'metadata': {
            'timestamp': now.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'tools': {'components': tools},
            'component': component,
            'properties': vex_properties,
        },
        'components': components,
    }
    if include_vex:
        findings = _findings(session, env_id, stream_key)
        bom['vulnerabilities'] = vex_entries(findings, InventoryIndex(index_rows),
                                             _chosen_risk_acceptances(session, env_id, stream_key),
                                             _chosen_false_positives(session, env_id, stream_key))
    context = {'project': project_name, 'environment': env_name,
               'stream': None if stream_key is None else (scanner, stream_key[1], stream_key[2]),
               'stream_test': None if list_test is None else list_test.id}
    return bom, context


def export_response(environment_id, *, include_vex=True, project_id=None, session=None, stream_test_id=None):
    """What the route returns: the document as UTF-8 JSON bytes, the file name, the content type and the audit
    detail line. Raises `ExportNotFound` / `ExportTooLarge` (each has `.status` and a fixed `.message`).
    `stream_test_id`: a scan stream's document (INV-05); the audit line then ends `, stream=<test id> (<label>)`. The
    route audits: `log_action('sbom_export', 'environment', environment_id, detail=result.audit_detail, actor=...)`."""
    if session is None:
        from models import db
        session = db.session
    now = datetime.now(timezone.utc)
    bom, context = _build(session, environment_id, include_vex=include_vex, project_id=project_id, now=now,
                          stream_test_id=stream_test_id)
    body = json.dumps(bom, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    vulns = len(bom.get('vulnerabilities') or [])
    detail = (f'CycloneDX {SPEC_VERSION}, {len(bom["components"])} components, {vulns} vulnerabilities, '
              f'vex={"on" if include_vex else "off"}')
    if context['stream'] is None:
        filename = file_name_for(context['project'], context['environment'], now)
    else:
        filename = file_name_for_stream(context['project'], context['environment'], *context['stream'], when=now)
        detail += f', stream={context["stream_test"]} ({stream_label(*context["stream"])[:120]})'
    return ExportResult(body=body, filename=filename, content_type=CONTENT_TYPE, audit_detail=detail,
                        components=len(bom['components']), vulnerabilities=vulns)
