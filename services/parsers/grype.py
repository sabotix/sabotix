"""Anchore Grype JSON (`grype <target> -o json`), scan_type `Anchore Grype`.

One finding per entry in `matches[]`: a vulnerability (`vulnerability`) found
in a package (`artifact`). Grype names each vulnerability by the record it
matched: a CVE for OS distributions and NVD, a GHSA for most language
packages. A GHSA never goes into `cve`; its CVE, when Grype lists one under
`relatedVulnerabilities`, does. The advisory id itself stays in the identity,
so two advisories on one package stay two findings (BUG-06).
"""
from . import ParseError
from .base import (OS_PURL_TYPES, BaseScanParser, ParsedFinding, _PURL_TYPE_TO_ECOSYSTEM, load_json_report,
                   parse_purl)
from .fields import as_array as _list, package_tags, text as _text
from .identity import merge_same_identity
from .severity_words import SeverityWords
from services.os_identity import grype_vendor_status, normalize_family, normalize_release, os_from_purl

SCAN_TYPE = 'Anchore Grype'

#: Grype's words (grype/vulnerability/severity.go). "Negligible" is what the
#: distributions call unimportant; like Trivy and DefectDojo it reads as Info.
_SEVERITY = SeverityWords('GrypeParser', {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low',
    'negligible': 'Info', 'unknown': 'Info',
})

#: Syft package types an OS package manager installs. There is one installed
#: version per name, so the version stays out of the identity: a base-image
#: bump that keeps the CVE is the same finding (as Trivy). These carry the
#: `os-package` tag, which keeps them out of No-Fix Auto-RA.
_OS_PACKAGE_TYPES = frozenset({'deb', 'rpm', 'apk', 'alpm', 'portage', 'linux-kernel', 'linux-kernel-module'})
#: The PURL types of OS packages, one list for every parser that reads a PURL (`base.OS_PURL_TYPES`).
_OS_PURL_TYPES = OS_PURL_TYPES

#: Syft package type -> ecosystem, for an artifact without a PURL.
_TYPE_TO_ECOSYSTEM = {
    'python': 'pypi', 'npm': 'npm', 'java-archive': 'maven', 'jenkins-plugin': 'maven',
    'go-module': 'go', 'gem': 'rubygems', 'rust-crate': 'crates.io', 'php-composer': 'packagist',
    'dotnet': 'nuget',
}

#: Grype's fix states that mean no fixed version exists to upgrade to.
_NO_FIX_STATES = frozenset({'not-fixed', 'wont-fix'})


def _report_os(distro):
    """(family, release) of the report's `distro` {name, version} (ADV-23), or (None, None). Grype writes it on every
    report, with empty values for a directory scan."""
    if not isinstance(distro, dict):
        return None, None
    family = normalize_family(distro.get('name'))
    return (family, normalize_release(distro.get('version'))) if family else (None, None)


def _related_cves(related) -> list[str]:
    return sorted({_text(r.get('id')).upper() for r in related if _text(r.get('id')).upper().startswith('CVE-')})


def _cve_of(vuln_id, related) -> str:
    """A record that is a CVE is that CVE. Otherwise the related CVE, but only
    when Grype names exactly one: picking one of several is a guess (ADV-12)."""
    if vuln_id.upper().startswith('CVE-'):
        return vuln_id.upper()
    cves = _related_cves(related)
    return cves[0] if len(cves) == 1 else ''


def _cvss_v3(records) -> float | None:
    """The base score of the first record's CVSS v3 entry, Primary before Secondary."""
    for record in records:
        entries = [e for e in _list(record.get('cvss')) if isinstance(e, dict)
                   and _text(e.get('version')).startswith('3')]
        entries.sort(key=lambda e: _text(e.get('type')).lower() != 'primary')
        for entry in entries:
            metrics = entry.get('metrics')
            if not isinstance(metrics, dict):
                continue
            try:
                return float(metrics.get('baseScore'))
            except (TypeError, ValueError):
                continue
    return None


class GrypeParser(BaseScanParser):

    def _load(self, file_obj) -> dict:
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            raise ParseError(f"{SCAN_TYPE}: {'; '.join(diagnostics) or 'the report is JSON null'}")
        if not isinstance(data, dict) or 'matches' not in data:
            raise ParseError(f'{SCAN_TYPE}: expected an object with a "matches" array (grype -o json)')
        matches = data['matches']
        if matches is None:
            # Go writes a nil slice as null; the descriptor decides whether the run finished.
            data['matches'] = matches = []
        if not isinstance(matches, list):
            raise ParseError(f'{SCAN_TYPE}: "matches" is not an array')
        for index, match in enumerate(matches):
            vuln = match.get('vulnerability') if isinstance(match, dict) else None
            artifact = match.get('artifact') if isinstance(match, dict) else None
            if not isinstance(vuln, dict) or not _text(vuln.get('id')):
                raise ParseError(f'{SCAN_TYPE}: matches[{index}] has no vulnerability.id')
            if not isinstance(artifact, dict) or not _text(artifact.get('name')):
                raise ParseError(f'{SCAN_TYPE}: matches[{index}] has no artifact.name')
        return data

    def describe_report(self, file_obj, filename: str):
        """Grype writes `matches: []` on a clean run, with the same `descriptor`
        (tool name, version, database) as any other run. The descriptor is what
        shows a grype run produced this file and finished; without it the
        findings are read but nothing is closed."""
        try:
            data = self._load(file_obj)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        coverage = {'matches': len(data['matches'])}
        descriptor = data.get('descriptor')
        if not isinstance(descriptor, dict) or _text(descriptor.get('name')).lower() != 'grype':
            return True, None, ['no grype "descriptor": the report does not show a finished grype run'], coverage
        return True, True, [], coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        data = self._load(file_obj)
        tally = _SEVERITY.tally()
        report_os = _report_os(data.get('distro'))
        findings = [self._finding(match, tally, report_os) for match in data['matches']]
        tally.flush(filename)
        return merge_same_identity(findings, SCAN_TYPE, filename)

    def _finding(self, match: dict, tally, report_os=(None, None)) -> ParsedFinding:
        vuln, artifact = match['vulnerability'], match['artifact']
        related = [r for r in _list(match.get('relatedVulnerabilities')) if isinstance(r, dict)]
        vuln_id = _text(vuln.get('id'))
        name, version = _text(artifact.get('name')), _text(artifact.get('version'))
        pkg_type = _text(artifact.get('type')).lower()

        purl = parse_purl(_text(artifact.get('purl')))
        purl_type = purl['type'].lower() if purl else ''
        is_os = pkg_type in _OS_PACKAGE_TYPES or purl_type in _OS_PURL_TYPES
        ecosystem = namespace = ''
        if not is_os:
            ecosystem = _PURL_TYPE_TO_ECOSYSTEM.get(purl_type, '') or _TYPE_TO_ECOSYSTEM.get(pkg_type, '')
            namespace = purl['namespace'] if purl else ''

        locations = sorted({_text(loc.get('path')) for loc in _list(artifact.get('locations'))
                            if isinstance(loc, dict) and _text(loc.get('path'))})
        location = locations[0] if locations else ''

        fix = vuln.get('fix') if isinstance(vuln.get('fix'), dict) else {}
        fixed_in = [_text(v) for v in _list(fix.get('versions')) if _text(v)]
        fix_state = _text(fix.get('state')).lower()
        mitigation = (f"Upgrade {name} to {' or '.join(fixed_in)}."
                      if fixed_in and fix_state not in _NO_FIX_STATES else '')

        description = _text(vuln.get('description')) or next(
            (_text(r.get('description')) for r in related if _text(r.get('description'))), '')
        context = [f"Package: {name} {version} ({pkg_type or purl_type or 'unknown type'})"]
        if ecosystem:
            context.append(f"Ecosystem: {ecosystem}")
        if locations:
            context.append(f"Locations: {', '.join(locations)}")
        if _text(vuln.get('namespace')):
            context.append(f"Matched in: {_text(vuln.get('namespace'))}")
        if fix_state:
            context.append(f"Fix state: {fix_state}")
        if not vuln_id.upper().startswith('CVE-') and len(_related_cves(related)) > 1:
            context.append(f"Related CVEs: {', '.join(_related_cves(related))}")
        description = '\n\n'.join(p for p in (description, '\n'.join(context)) if p)

        refs = []
        for record in [vuln] + related:
            for url in [record.get('dataSource')] + _list(record.get('urls')):
                url = _text(url)
                if url and url not in refs:
                    refs.append(url)

        qualified = name if not namespace or name.startswith(namespace + '/') else f"{namespace}/{name}"
        kind = pkg_type or purl_type
        package_key = qualified if is_os else f"{qualified}@{version}"

        tags = (['grype', 'os-package'] if is_os else ['grype', 'sca']) + package_tags(ecosystem, namespace)
        # ADV-23: the system an OS package came from: the report's `distro`, else the PURL's `distro=` qualifier.
        os_family, os_release = (None, None)
        if is_os:
            os_family, os_release = report_os if report_os[0] else os_from_purl(_text(artifact.get('purl')))

        return ParsedFinding(
            title=f"{name} - {vuln_id}",
            severity=tally.read(vuln.get('severity')),
            description=description,
            mitigation=mitigation,
            refs='\n'.join(refs),
            component_name=name,
            component_version=version,
            file_path=location,
            cve=_cve_of(vuln_id, related),
            cvssv3_score=_cvss_v3([vuln] + related),
            unique_id_from_tool=f"{vuln_id}|{kind}|{package_key}|{location}",
            tags=tags,
            ecosystem=ecosystem,
            purl_namespace=namespace,
            os_family=os_family or '',
            os_release=os_release or '',
            # Grype writes `fix.state` on every match; its words mapped onto Trivy's (`os_identity.GRYPE_FIX_STATES`).
            vendor_fix_status=grype_vendor_status(fix_state) or '',
        )
