"""GitLab security reports: SAST, Dependency Scanning, Container Scanning,
Secret Detection and DAST (`gl-*-report.json`).

The five share one schema (gitlab-org/security-products/security-report-schemas):
`version`, `vulnerabilities[]` with `identifiers[]` and a type-specific
`location`, and a `scan` object stating the report type and whether the run
succeeded. One parser class reads all five; each scan_type gets an instance set
to its report type, and a report of any other type is refused by name rather
than read as this one.

Schema 15 removed `message`, `cve`, `category`, `confidence` and `scanner`
from each vulnerability and made `scan` required; 14 and older still carry
them. Both are read: the title falls back to `message`, the type check to
`category`, and a report without `scan` is read but cannot close anything.

Identity is built from the report's content, never from `vulnerabilities[].id`:
the schema only recommends a UUID there, and a generator that makes a fresh
one per run would re-create every finding. As GitLab does itself, it is the
primary identifier (the first of `identifiers[]`) plus the location.
"""
import os
import re

from . import ParseError
from .base import COVERAGE_VISITED_URLS, BaseScanParser, ParsedFinding, load_json_report
from .fields import as_array as _list, package_tags, text as _text
from .dast_evidence_mask import mask_dast_findings
from .identity import merge_same_identity
from .secrets import redact_secret
from .severity_words import SeverityWords
from .zap import _dast_evidence, normalize_uri
from services.os_identity import os_from_description

#: `scan.type` -> the scan_type that reads it (DefectDojo's names).
SCAN_TYPES = {
    'sast': 'GitLab SAST Report',
    'dependency_scanning': 'GitLab Dependency Scanning Report',
    'container_scanning': 'GitLab Container Scan',
    'secret_detection': 'GitLab Secret Detection Report',
    'dast': 'GitLab DAST Report',
}

_SEVERITY = SeverityWords('GitLabSecurityReportParser', {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'info': 'Info',
    # The schema's word for "the analyzer did not rate it" (`undefined` before
    # 14). Severity is optional since 15, so a missing one means the same.
    'unknown': 'Info', 'undefined': 'Info', '': 'Info',
})

#: Dependency Scanning names the manifest, not the ecosystem.
_MANIFEST_ECOSYSTEM = {
    'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm', 'yarn.lock': 'npm', 'pnpm-lock.yaml': 'npm',
    'package.json': 'npm',
    'requirements.txt': 'pypi', 'requirements.pip': 'pypi', 'requires.txt': 'pypi', 'pipfile': 'pypi',
    'pipfile.lock': 'pypi', 'poetry.lock': 'pypi', 'uv.lock': 'pypi', 'setup.py': 'pypi', 'pipdeptree.json': 'pypi',
    'pom.xml': 'maven', 'build.gradle': 'maven', 'build.gradle.kts': 'maven', 'gradle.lockfile': 'maven',
    'build.sbt': 'maven',
    'go.sum': 'go', 'go.mod': 'go', 'go.graph': 'go',
    'gemfile.lock': 'rubygems', 'gems.locked': 'rubygems',
    'composer.lock': 'packagist',
    'packages.lock.json': 'nuget',
    'cargo.lock': 'crates.io',
}

_SECRET_MITIGATION = 'Revoke and rotate the exposed secret, then remove it from the repository and its history.'


def _line(value):
    try:
        line = int(value)
    except (TypeError, ValueError):
        return None
    return line if line >= 0 else None


def _manifest_ecosystem(path: str) -> str:
    name = os.path.basename(path).lower()
    if name.startswith('requirements') and name.endswith('.txt'):
        return 'pypi'
    return _MANIFEST_ECOSYSTEM.get(name, '')


def _image_repository(image: str) -> str:
    """`registry:5000/team/app:4f1c2d9` and `...app@sha256:…` -> `registry:5000/team/app`.

    A pipeline pushes a new tag (or digest) on every build; in the identity it
    would make every finding new each time.
    """
    reference = image.split('@', 1)[0]
    head, _, last = reference.rpartition('/')
    if ':' in last:
        last = last.split(':', 1)[0]
    return (f"{head}/{last}" if head else last).lower()


def _join_url(hostname: str, path: str) -> str:
    host = hostname.rstrip('/')
    if not path:
        return host
    return host + (path if path.startswith('/') else '/' + path)


def _request_line(request, method, url):
    """`METHOD url` of a GitLab DAST request: the request object's own method and URL, else the finding's."""
    request = request if isinstance(request, dict) else {}
    return f"{(_text(request.get('method')) or method).upper()} {_text(request.get('url')) or url}".strip()


def _exchange(part, first_line):
    """A GitLab DAST `evidence.request` or `.response` as HTTP text (DAST-10): the line, `Name: value` headers, a blank
    line and the body. A string is kept as text. An object with no header and no body adds nothing the finding does not
    already say (method, URL, status), so it is left out."""
    if isinstance(part, str):
        return part
    if not isinstance(part, dict):
        return ''
    headers = [f"{' '.join(_text(h.get('name')).split())}: {' '.join(_text(h.get('value')).split())}"
               for h in _list(part.get('headers')) if isinstance(h, dict) and _text(h.get('name'))]
    body = part.get('body')
    body = body if isinstance(body, str) else ''
    if not headers and not body.strip():
        return ''
    return '\n'.join([first_line, *headers]) + (f'\n\n{body}' if body.strip() else '')


class GitLabSecurityReportParser(BaseScanParser):

    def __init__(self, report_type: str):
        if report_type not in SCAN_TYPES:
            raise ValueError(f'unknown GitLab report type {report_type!r}')
        self.report_type = report_type
        self.scan_type = SCAN_TYPES[report_type]

    # -- reading and checking ------------------------------------------------

    def _load(self, file_obj) -> dict:
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            raise ParseError(f"{self.scan_type}: {'; '.join(diagnostics) or 'the report is JSON null'}")
        if not isinstance(data, dict) or not isinstance(data.get('vulnerabilities'), list):
            raise ParseError(f'{self.scan_type}: expected an object with a "vulnerabilities" array '
                             f'(a GitLab security report)')
        vulnerabilities = data['vulnerabilities']
        # The report type first: a report of another type is refused by name,
        # not for lacking a field its own type never has.
        scan = data.get('scan')
        declared = _text(scan.get('type')).lower() if isinstance(scan, dict) else ''
        if not declared:
            categories = {_text(v.get('category')).lower() for v in vulnerabilities
                          if isinstance(v, dict) and _text(v.get('category'))}
            if len(categories) > 1:
                raise ParseError(f"{self.scan_type}: vulnerabilities of several report types "
                                 f"({', '.join(sorted(categories))}) in one file")
            declared = next(iter(categories), '')
        if declared and declared != self.report_type:
            other = SCAN_TYPES.get(declared)
            hint = f"upload it as scan_type {other!r}" if other else 'no GitLab scan_type here reads it'
            raise ParseError(f"{self.scan_type}: this is a GitLab {declared} report; {hint}.")
        for index, vuln in enumerate(vulnerabilities):
            self._check_vulnerability(index, vuln)
        return data

    def _check_vulnerability(self, index, vuln):
        where = f'{self.scan_type}: vulnerabilities[{index}]'
        if not isinstance(vuln, dict):
            raise ParseError(f'{where} is not an object')
        identifiers = vuln.get('identifiers')
        if (not isinstance(identifiers, list) or not identifiers
                or not all(isinstance(i, dict) and _text(i.get('type')) and _text(i.get('value'))
                           for i in identifiers)):
            raise ParseError(f'{where} has no usable "identifiers" (each needs a type and a value)')
        location = vuln.get('location')
        if not isinstance(location, dict):
            raise ParseError(f'{where} has no "location" object')
        if self.report_type in ('dependency_scanning', 'container_scanning'):
            dependency = location.get('dependency') if isinstance(location.get('dependency'), dict) else {}
            package = dependency.get('package') if isinstance(dependency.get('package'), dict) else {}
            if not _text(package.get('name')):
                raise ParseError(f'{where} has no location.dependency.package.name')
        if self.report_type == 'container_scanning' and not _text(location.get('image')):
            raise ParseError(f'{where} has no location.image')

    def describe_report(self, file_obj, filename: str):
        """`scan.status` states whether the analyzer finished (`success`) or not
        (`failure`). An empty report with status success is a clean run, unlike
        Gitleaks' bare `[]`. A report without `scan` (schema before 15) is read,
        but cannot show the run finished."""
        try:
            data = self._load(file_obj)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        coverage = {'vulnerabilities': len(data['vulnerabilities'])}
        if _text(data.get('version')):
            coverage['schema_version'] = _text(data.get('version'))
        scan = data.get('scan')
        if not isinstance(scan, dict):
            return True, None, ['no "scan" object (schema before 15): the report does not show whether '
                                'the run finished'], coverage
        if isinstance(scan.get('scanned_resources'), list):
            coverage['scanned_resources'] = len(scan['scanned_resources'])
            if self.report_type == 'dast':
                # DAST-03: the pages the run visited, the evidence that a clean prefix was really scanned.
                coverage[COVERAGE_VISITED_URLS] = [
                    _text(r.get('url')) for r in scan['scanned_resources']
                    if isinstance(r, dict) and _text(r.get('type')).lower() == 'url' and _text(r.get('url'))]
        status = _text(scan.get('status')).lower()
        messages = [f"{_text(m.get('level'))}: {_text(m.get('value'))}"
                    for m in _list(scan.get('messages')) if isinstance(m, dict)
                    and (status == 'failure' or _text(m.get('level')).lower() in ('fatal', 'error'))]
        if status == 'success':
            return True, True, messages, coverage
        if status == 'failure':
            return True, False, ['scan.status is "failure": the analyzer did not finish'] + messages, coverage
        return True, None, [f'scan.status {status!r} does not say whether the run finished'] + messages, coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        data = self._load(file_obj)
        tally = _SEVERITY.tally()
        findings = [self._finding(vuln, tally) for vuln in data['vulnerabilities']]
        tally.flush(filename)
        findings = merge_same_identity(findings, self.scan_type, filename)
        # DAST-11: a DAST report's request text is masked once the identity is final.
        return mask_dast_findings(findings) if self.report_type == 'dast' else findings

    # -- one vulnerability ---------------------------------------------------

    def _finding(self, vuln: dict, tally) -> ParsedFinding:
        identifiers = vuln['identifiers']
        primary = identifiers[0]
        primary_key = f"{_text(primary.get('type')).lower()}:{_text(primary.get('value'))}"
        title = (_text(vuln.get('name')) or _text(vuln.get('message')) or _text(primary.get('name'))
                 or primary_key)
        description = _text(vuln.get('description')) or _text(vuln.get('message')) or title
        names = [_text(i.get('name')) or f"{_text(i.get('type'))}:{_text(i.get('value'))}" for i in identifiers]

        refs = []
        for url in [link.get('url') for link in _list(vuln.get('links')) if isinstance(link, dict)] + \
                   [i.get('url') for i in identifiers]:
            url = _text(url)
            if url and url not in refs:
                refs.append(url)

        cves = sorted({_text(i.get('value')).upper() for i in identifiers
                       if _text(i.get('type')).lower() == 'cve' and _text(i.get('value')).upper().startswith('CVE-')})

        fields = dict(
            title=title,
            severity=tally.read(vuln.get('severity')),
            description=f"{description}\n\nIdentifiers: {', '.join(names)}",
            mitigation=_text(vuln.get('solution')),
            refs='\n'.join(refs),
            # Only exactly one CVE is the CVE; with several, choosing is a guess
            # (ADV-12). All of them stay listed under Identifiers.
            cve=cves[0] if len(cves) == 1 else '',
        )
        build = getattr(self, f'_{self.report_type}')
        return ParsedFinding(**build(vuln, vuln['location'], primary_key, identifiers, fields))

    @staticmethod
    def _cwe(identifiers) -> str:
        """The first CWE identifier, as the bare number. SCA findings do not take
        it (OWASP-06): a library's CWE is not a weakness in our code."""
        for identifier in identifiers:
            if _text(identifier.get('type')).lower() == 'cwe':
                number = re.sub(r'^cwe-', '', _text(identifier.get('value')), flags=re.IGNORECASE)
                if number.isdigit():
                    return number
        return ''

    def _sast(self, vuln, location, primary_key, identifiers, fields):
        path, line = _text(location.get('file')), _line(location.get('start_line'))
        return dict(fields, file_path=path, line=line, cwe=self._cwe(identifiers),
                    unique_id_from_tool=f"sast|{primary_key}|{path}|{'' if line is None else line}",
                    tags=['gitlab', 'sast'])

    def _dependency_scanning(self, vuln, location, primary_key, identifiers, fields):
        path = _text(location.get('file'))
        dependency = location['dependency']
        package, version = _text(dependency['package'].get('name')), _text(dependency.get('version'))
        ecosystem = _manifest_ecosystem(path)
        name, namespace = package, ''
        if ecosystem == 'maven' and ('/' in package or ':' in package):
            namespace, artifact = re.split(r'[/:]', package, maxsplit=1)
            name = f"{namespace}:{artifact}"
        elif package.startswith('@') and '/' in package:
            namespace = package.split('/', 1)[0]
        context = f"Package: {package} {version}\nFile: {path}" + (f"\nEcosystem: {ecosystem}" if ecosystem else '')
        tags = ['gitlab', 'sca'] + package_tags(ecosystem, namespace)
        return dict(fields, description=f"{fields['description']}\n{context}", file_path=path,
                    component_name=name, component_version=version, ecosystem=ecosystem,
                    purl_namespace=namespace, tags=tags,
                    # A lockfile can hold one package at several versions, so the version is in.
                    unique_id_from_tool=f"dependency_scanning|{primary_key}|{path}|{package}@{version}")

    def _container_scanning(self, vuln, location, primary_key, identifiers, fields):
        image = _text(location.get('image'))
        dependency = location['dependency']
        package, version = _text(dependency['package'].get('name')), _text(dependency.get('version'))
        context = (f"Image: {image}\nOperating system: {_text(location.get('operating_system'))}\n"
                   f"Package: {package} {version}")
        # Container Scanning reports OS packages unless language scanning is
        # turned on, and does not mark which is which: all are OS packages
        # here, which keeps them out of No-Fix Auto-RA. One installed version
        # per name, so the version is out of the identity (as Trivy): a base
        # image bump that keeps the CVE is the same finding.
        # ADV-23: the system, as the report names it (`debian 12.1`, or `debian:12`).
        os_family, os_release = os_from_description(f"Operating system: {_text(location.get('operating_system'))}")
        return dict(fields, description=f"{fields['description']}\n{context}", file_path=image,
                    component_name=package, component_version=version, tags=['gitlab', 'os-package'],
                    os_family=os_family or '', os_release=os_release or '',
                    unique_id_from_tool=f"container_scanning|{primary_key}|{_image_repository(image)}|{package}")

    def _secret_detection(self, vuln, location, primary_key, identifiers, fields):
        path, line = _text(location.get('file')), _line(location.get('start_line'))
        # `raw_source_code_extract` is the unredacted match. It is never stored;
        # if a generator also copied it into the name or description, it is
        # masked there too.
        raw = _text(vuln.get('raw_source_code_extract'))
        masked = redact_secret(raw) if raw else ''
        title, description = fields['title'], fields['description']
        if len(raw) >= 4:
            title, description = title.replace(raw, masked), description.replace(raw, masked)
        context = f"File: {path}:{'' if line is None else line}" + (f"\nMasked match: {masked}" if masked else '')
        return dict(fields, title=title, description=f"{description}\n{context}", file_path=path, line=line,
                    cwe=self._cwe(identifiers), mitigation=fields['mitigation'] or _SECRET_MITIGATION,
                    unique_id_from_tool=f"secret_detection|{primary_key}|{path}|{'' if line is None else line}",
                    tags=['gitlab', 'secret'])

    def _dast(self, vuln, location, primary_key, identifiers, fields):
        url = _join_url(_text(location.get('hostname')), _text(location.get('path')))
        method, param = _text(location.get('method')).upper(), _text(location.get('param'))
        evidence = vuln.get('evidence') if isinstance(vuln.get('evidence'), dict) else {}
        response = evidence.get('response') if isinstance(evidence.get('response'), dict) else {}
        status = ' '.join(p for p in (_text(response.get('status_code')), _text(response.get('reason_phrase'))) if p)
        context = f"URL: {method} {url}".replace('  ', ' ') + (f"\nParameter: {param}" if param else '')
        return dict(fields, description=f"{fields['description']}\n{context}", file_path=url,
                    cwe=self._cwe(identifiers), endpoint_method=method, endpoint_param=param,
                    dast_evidence=_dast_evidence(url, method, param, evidence=_text(evidence.get('summary')),
                                                 otherinfo=f"Response: {status}" if status else '',
                                                 request=_exchange(evidence.get('request'), _request_line(
                                                     evidence.get('request'), method, url)),
                                                 response=_exchange(evidence.get('response'),
                                                                    f'HTTP {status}'.strip() if status else '')),
                    unique_id_from_tool=f"dast|{primary_key}|{method}|{normalize_uri(url)}|{param}",
                    tags=['gitlab', 'dast'])
