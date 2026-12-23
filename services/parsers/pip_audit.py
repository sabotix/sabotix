"""pip-audit JSON (`pip-audit -f json`), scan_type `pip-audit Scan`.

Current pip-audit writes `{"dependencies": [...], "fixes": [...]}`; before 2.0
it wrote the dependency list alone, and both are read. Each dependency lists
its `vulns` (a PYSEC, GHSA or CVE id, its `aliases`, `fix_versions`), or a
`skip_reason` when pip-audit could not audit it. A GHSA or PYSEC id never goes
into `cve`; a CVE among the aliases does.

pip-audit states no severity at all, so every finding is Medium, as in
DefectDojo and our OSV parser when a record carries none. An environment holds
one version of a package, so the version stays out of the identity: an upgrade
that keeps the advisory is the same finding.
"""
import re

from . import ParseError
from .base import BaseScanParser, ParsedFinding, load_json_report
from .fields import as_array as _list, package_tags, text as _text
from .identity import merge_same_identity

SCAN_TYPE = 'pip-audit Scan'

#: pip-audit's output has no severity field; this is the stated default, not a guess at a word.
DEFAULT_SEVERITY = 'Medium'


def _canonical(name: str) -> str:
    """PEP 503: `Django`, `django` and `DJANGO` are one package."""
    return re.sub(r'[-_.]+', '-', name).lower()


def _is_skipped(dependency: dict) -> bool:
    return bool(_text(dependency.get('skip_reason')))


class PipAuditParser(BaseScanParser):

    def _load(self, file_obj) -> list:
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            raise ParseError(f"{SCAN_TYPE}: {'; '.join(diagnostics) or 'the report is JSON null'}")
        if isinstance(data, dict):
            if 'dependencies' not in data:
                raise ParseError(f'{SCAN_TYPE}: expected {{"dependencies": [...]}} (pip-audit -f json)')
            dependencies = data['dependencies']
        elif isinstance(data, list):
            dependencies = data  # pip-audit before 2.0
        else:
            raise ParseError(f'{SCAN_TYPE}: expected a JSON object or array')
        if not isinstance(dependencies, list):
            raise ParseError(f'{SCAN_TYPE}: "dependencies" is not an array')
        for index, dependency in enumerate(dependencies):
            if not isinstance(dependency, dict) or not _text(dependency.get('name')):
                raise ParseError(f'{SCAN_TYPE}: dependencies[{index}] has no "name"')
            if _is_skipped(dependency):
                continue
            vulns = dependency.get('vulns')
            if not isinstance(vulns, list):
                raise ParseError(f'{SCAN_TYPE}: dependencies[{index}] has neither "vulns" nor "skip_reason"')
            for v_index, vuln in enumerate(vulns):
                if not isinstance(vuln, dict) or not _text(vuln.get('id')):
                    raise ParseError(f'{SCAN_TYPE}: dependencies[{index}].vulns[{v_index}] has no "id"')
        return dependencies

    def describe_report(self, file_obj, filename: str):
        """pip-audit lists every dependency it audited, vulnerable or not. A
        dependency it could not look up (not on PyPI, a local path) carries a
        `skip_reason`: that is a finished run which could not audit that one
        package, reported here by name. A report that audited nothing at all
        does not show a finished audit."""
        try:
            dependencies = self._load(file_obj)
        except ParseError as exc:
            return False, None, [str(exc)], {}
        audited = [d for d in dependencies if not _is_skipped(d)]
        skipped = sorted(_text(d.get('name')) for d in dependencies if _is_skipped(d))
        coverage = {'dependencies': len(audited), 'skipped': len(skipped),
                    'vulnerabilities': sum(len(d['vulns']) for d in audited)}
        diagnostics = []
        if skipped:
            shown = ', '.join(skipped[:10]) + (f' and {len(skipped) - 10} more' if len(skipped) > 10 else '')
            diagnostics.append(f'pip-audit could not audit {len(skipped)} dependenc'
                               f"{'y' if len(skipped) == 1 else 'ies'}: {shown}")
        if not audited:
            return True, None, diagnostics + ['no dependency was audited'], coverage
        return True, True, diagnostics, coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        findings = []
        for dependency in self._load(file_obj):
            if _is_skipped(dependency):
                continue
            for vuln in dependency['vulns']:
                findings.append(self._finding(dependency, vuln))
        return merge_same_identity(findings, SCAN_TYPE, filename)

    def _finding(self, dependency: dict, vuln: dict) -> ParsedFinding:
        name, version = _text(dependency.get('name')), _text(dependency.get('version'))
        vuln_id = _text(vuln.get('id'))
        aliases = sorted({_text(a) for a in _list(vuln.get('aliases')) if _text(a)})
        # An id that is a CVE is that CVE; otherwise a CVE alias only when there
        # is exactly one. Picking one of several is a guess (ADV-12); all stay
        # listed under Aliases.
        cves = sorted({a.upper() for a in aliases if a.upper().startswith('CVE-')})
        cve = vuln_id.upper() if vuln_id.upper().startswith('CVE-') else (cves[0] if len(cves) == 1 else '')
        fixed_in = [_text(v) for v in _list(vuln.get('fix_versions')) if _text(v)]

        context = [f"Package: {name} {version} (pypi)"]
        if aliases:
            context.append(f"Aliases: {', '.join(aliases)}")
        description = '\n\n'.join(p for p in (_text(vuln.get('description')), '\n'.join(context)) if p)

        return ParsedFinding(
            title=f"{name} - {vuln_id}",
            severity=DEFAULT_SEVERITY,
            description=description,
            mitigation=f"Upgrade {name} to a fixed release: {', '.join(fixed_in)}." if fixed_in else '',
            refs=f"https://osv.dev/vulnerability/{vuln_id}",
            component_name=name,
            component_version=version,
            cve=cve,
            unique_id_from_tool=f"{vuln_id}|pypi|{_canonical(name)}",
            tags=['pip-audit', 'sca'] + package_tags('pypi'),
            ecosystem='pypi',
        )
