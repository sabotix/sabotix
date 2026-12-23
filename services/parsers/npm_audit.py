"""npm audit JSON from npm 7 and later (`npm audit --json`), scan_type `NPM Audit v7+ Scan`.

`vulnerabilities` maps each affected package to an entry whose `via` lists why
it is affected: an advisory object for the package's own vulnerabilities, or
the name of a dependency it is vulnerable through. Each advisory object is one
finding. A package that is only vulnerable through another package adds none:
its advisories are that package's findings, and the description of each names
what pulls it in (`effects`). Two advisories on one package are two findings
(BUG-06).

npm names no CVE and no installed version here: the advisory is a GHSA (read
from its URL) or, for the few without one, npm's own advisory number.
"""
import re

from . import ParseError
from .base import BaseScanParser, ParsedFinding, load_json_report
from .fields import as_array as _list, package_tags, text as _text
from .identity import merge_same_identity
from .severity_words import SeverityWords

SCAN_TYPE = 'NPM Audit v7+ Scan'

#: npm's words. `moderate` is its medium (BUG-06 found it read as Info).
_SEVERITY = SeverityWords('NpmAuditParser', {
    'critical': 'Critical', 'high': 'High', 'moderate': 'Medium', 'low': 'Low', 'info': 'Info',
})

_GHSA_RE = re.compile(r'GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}', re.IGNORECASE)


def _is_error_report(data) -> bool:
    """npm's own JSON for a failed audit (no lockfile, registry unreachable...)."""
    error = data.get('error')
    return (isinstance(error, dict) and bool(_text(error.get('code')) or _text(error.get('summary')))
            and 'vulnerabilities' not in data)


def _advisory_id(via: dict) -> str:
    match = _GHSA_RE.search(_text(via.get('url')))
    if match:
        return 'GHSA-' + match.group(0)[5:].lower()
    if _text(via.get('source')):
        return f"npm-advisory:{_text(via.get('source'))}"
    return f"npm-advisory:{_text(via.get('url')) or _text(via.get('title'))}"


def _mitigation(fix) -> str:
    if fix is True:
        return 'A fixed version is in range: run `npm audit fix`.'
    if isinstance(fix, dict) and _text(fix.get('name')) and _text(fix.get('version')):
        text = f"Upgrade {_text(fix.get('name'))} to {_text(fix.get('version'))}"
        if fix.get('isSemVerMajor'):
            text += (' (a semver-major upgrade: `npm audit fix --force` installs it; '
                     'check it for breaking changes)')
        return text + '.'
    return ''


class NpmAuditParser(BaseScanParser):

    def _load(self, file_obj) -> dict:
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            raise ParseError(f"{SCAN_TYPE}: {'; '.join(diagnostics) or 'the report is JSON null'}")
        if not isinstance(data, dict):
            raise ParseError(f'{SCAN_TYPE}: expected a JSON object (npm audit --json)')
        if _is_error_report(data):
            return data
        if 'auditReportVersion' not in data:
            if 'advisories' in data:
                raise ParseError(f'{SCAN_TYPE}: this is npm 6 audit output ("advisories"); this parser reads '
                                 f'npm 7 and later (auditReportVersion 2)')
            raise ParseError(f'{SCAN_TYPE}: no "auditReportVersion": not npm audit --json output')
        if data['auditReportVersion'] != 2:
            raise ParseError(f"{SCAN_TYPE}: auditReportVersion {data['auditReportVersion']!r} is not supported "
                             f"(expected 2, npm 7 and later)")
        vulnerabilities = data.get('vulnerabilities')
        if not isinstance(vulnerabilities, dict):
            raise ParseError(f'{SCAN_TYPE}: "vulnerabilities" is not an object')
        for package, entry in vulnerabilities.items():
            if not isinstance(entry, dict) or not isinstance(entry.get('via'), list):
                raise ParseError(f'{SCAN_TYPE}: vulnerabilities[{package!r}] has no "via" array')
            for index, via in enumerate(entry['via']):
                if isinstance(via, str):
                    continue
                if not isinstance(via, dict) or not (_text(via.get('source')) or _text(via.get('url'))
                                                     or _text(via.get('title'))):
                    raise ParseError(f'{SCAN_TYPE}: vulnerabilities[{package!r}].via[{index}] names no advisory')
        return data

    def describe_report(self, file_obj, filename: str):
        """A clean npm 7+ audit is `vulnerabilities: {}` with the `metadata`
        summary every audit writes; the summary is what shows it finished. An
        npm error object is npm's own output for a run that failed."""
        try:
            data = self._load(file_obj)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        if _is_error_report(data):
            error = data['error']
            return True, False, [f"npm audit failed: {_text(error.get('code')) or 'error'}: "
                                 f"{_text(error.get('summary'))}".rstrip(': ')], {}
        coverage = {'packages': len(data['vulnerabilities'])}
        metadata = data.get('metadata')
        if not isinstance(metadata, dict) or not isinstance(metadata.get('vulnerabilities'), dict):
            return True, None, ['no "metadata.vulnerabilities" summary: the report does not show a finished '
                                'audit'], coverage
        return True, True, [], coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        data = self._load(file_obj)
        if _is_error_report(data):
            return []
        tally = _SEVERITY.tally()
        findings = []
        for key, entry in data['vulnerabilities'].items():
            for via in entry['via']:
                if isinstance(via, dict):
                    findings.append(self._finding(key, entry, via, tally))
        tally.flush(filename)
        return merge_same_identity(findings, SCAN_TYPE, filename)

    def _finding(self, key: str, entry: dict, via: dict, tally) -> ParsedFinding:
        package = _text(via.get('name')) or _text(via.get('dependency')) or _text(entry.get('name')) or key
        advisory = _advisory_id(via)
        url = _text(via.get('url'))
        namespace = package.split('/', 1)[0] if package.startswith('@') and '/' in package else ''

        context = [f"Advisory: {advisory}" + (f" ({url})" if url else '')]
        if _text(via.get('range')):
            context.append(f"Vulnerable versions: {_text(via.get('range'))}")
        nodes = sorted(_text(n) for n in _list(entry.get('nodes')) if _text(n))
        if nodes:
            context.append(f"Installed at: {', '.join(nodes)}")
        effects = sorted(_text(e) for e in _list(entry.get('effects')) if _text(e))
        if effects:
            context.append(f"Required by: {', '.join(effects)}")
        context.append('Ecosystem: npm' + (' (direct dependency)' if entry.get('isDirect') else ''))

        cvss = via.get('cvss') if isinstance(via.get('cvss'), dict) else {}
        try:
            score = float(cvss.get('score'))
        except (TypeError, ValueError):
            score = None
        title = _text(via.get('title')) or f"{package} - {advisory}"

        return ParsedFinding(
            title=title,
            severity=tally.read(via.get('severity') or entry.get('severity')),
            description='\n\n'.join((title, '\n'.join(context))),
            mitigation=_mitigation(entry.get('fixAvailable')),
            refs=url,
            component_name=package,
            unique_id_from_tool=f"{advisory}|npm|{package}",
            cvssv3_score=score if score else None,
            tags=['npm-audit', 'sca'] + package_tags('npm', namespace),
            ecosystem='npm',
            purl_namespace=namespace,
        )
