from typing import List
from . import ParseError, scan_meta
from .base import (BaseScanParser, ParsedFinding, load_json_report_counted, note_unreadable, objects_in,
                   with_undecodable, without_wrong_types)
from .fields import load_json_lenient
from .identity import one_per_identity
from .severity_words import SeverityWords

#: Snyk's severity words. Any other word reads as Info and is counted (PARSE-05);
#: it used to read as Medium, a guess.
_SEVERITY = SeverityWords('SnykParser', {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'info': 'Info',
})

def _snyk_scan_meta(data):
    """RPT-01 part 1: each project's name, package manager and organisation, as `snyk test --json` writes them
    (an object, or an array for a multi-project run). Snyk's own version and the run's time are not in the JSON."""
    items = data if isinstance(data, list) else [data]
    projects = []
    for item in items[:20]:
        if not isinstance(item, dict):
            continue
        entry = {'name': scan_meta.text_of(item.get('projectName') or item.get('displayTargetFile'), 200),
                 'package_manager': scan_meta.text_of(item.get('packageManager'), 50),
                 'org': scan_meta.text_of(item.get('org'), 100)}
        entry = {key: value for key, value in entry.items() if value}
        if entry:
            projects.append(entry)
    return scan_meta.build(projects=projects)


class SnykParser(BaseScanParser):
    def describe_report(self, file_obj, filename: str):
        """Snyk test output always carries a `vulnerabilities` array (empty for a
        clean project) plus project metadata. Multi-project runs emit an array of
        those objects."""
        data, diagnostics, replaced = load_json_report_counted(file_obj)
        verdict = with_undecodable(self._describe(data, diagnostics), replaced)
        if verdict[0] is not False:
            scan_meta.add_to(verdict[3], scan_meta.safe(_snyk_scan_meta, data))
        return verdict

    def _describe(self, data, diagnostics):
        if data is None:
            return False, None, diagnostics, {}

        def _foreign_identifiers(obj):
            # Snyk's `identifiers` is an object ({"CVE": [...], "CWE": [...]}).
            # A list there is another tool's schema (GitLab's security reports),
            # which parse() would crash on.
            vulns = obj.get('vulnerabilities')
            return isinstance(vulns, list) and any(
                isinstance(v, dict) and 'identifiers' in v and not isinstance(v['identifiers'], dict)
                for v in vulns)

        def _looks_like_snyk(obj):
            return isinstance(obj, dict) and not _foreign_identifiers(obj) and (
                'vulnerabilities' in obj
                or {'ok', 'projectName'} & set(obj)
                or 'displayTargetFile' in obj
            )

        # Project metadata every `snyk test --json` result carries. A bare
        # `vulnerabilities` array is not enough to vouch for a finished Snyk run:
        # a clean GitLab report has one too, and would close the stream.
        def _has_project_metadata(obj):
            return bool({'ok', 'projectName', 'packageManager'} & set(obj))

        no_metadata = 'no Snyk project metadata (ok/projectName/packageManager): cannot show the run finished'

        if isinstance(data, list):
            if not data:
                return False, None, ['empty array carries no Snyk project metadata'], {}
            if all(_looks_like_snyk(item) for item in data):
                # PARSE-09 part 1: a project's `vulnerabilities` of another type used to pass here as "present"
                # and raise in parse (a 500); it is refused as the single-project form refuses it.
                for index, item in enumerate(data):
                    if item.get('vulnerabilities') is not None and not isinstance(item['vulnerabilities'], list):
                        return False, None, [f'project {index}: "vulnerabilities" is not a list'], {}
                if all(isinstance(item.get('vulnerabilities'), list) for item in data):
                    if not all(_has_project_metadata(item) for item in data):
                        return True, None, [no_metadata], {'projects': len(data)}
                    return True, True, [], {'projects': len(data)}
                return True, None, [
                    'at least one project reported no "vulnerabilities" array'
                ], {'projects': len(data)}
            return False, None, ['array items are not Snyk project results'], {}

        if isinstance(data, dict) and _foreign_identifiers(data):
            return False, None, ['"identifiers" is not an object: not a Snyk report'], {}
        if not _looks_like_snyk(data):
            return False, None, ['no Snyk markers (vulnerabilities/ok/projectName)'], {}
        vulns = data.get('vulnerabilities')
        if vulns is not None and not isinstance(vulns, list):
            return False, None, ['"vulnerabilities" is not a list'], {}
        if vulns is None:
            # Recognisably Snyk (ok/projectName), but it never reported a
            # vulnerability array — project metadata is not a result set. A null
            # array is none either (PARSE-09 part 1: it raised in parse).
            return True, None, ['no "vulnerabilities" array: project metadata only'], {'projects': 1}
        if not _has_project_metadata(data):
            return True, None, [no_metadata], {'projects': 1, 'vulnerabilities': len(vulns or [])}
        return True, True, [], {'projects': 1, 'vulnerabilities': len(vulns or [])}

    def parse(self, file_obj, filename: str) -> List[ParsedFinding]:
        data = load_json_lenient(file_obj, filename)

        findings = []
        tally = _SEVERITY.tally()

        # Snyk can export as a single dict or a list of dicts (for multi-project)
        if isinstance(data, list):
            for index, project in objects_in(data, ''):
                findings.extend(self._parse_project(project, tally, f'[{index}].'))
        elif isinstance(data, dict):
            findings.extend(self._parse_project(data, tally, ''))

        tally.flush(filename)
        return findings

    def _parse_project(self, data: dict, tally, at: str = '') -> List[ParsedFinding]:
        # PARSE-09 part 1: a value of a type Snyk never writes there is noted and read as absent
        # (base.note_unreadable), which makes the report not complete; it used to raise, a 500 for the import.
        data = without_wrong_types(data, at.rstrip('.'), text=('displayTargetFile', 'path'))
        findings = []
        vulnerabilities = data.get("vulnerabilities", []) or []
        if not isinstance(vulnerabilities, list):
            raise ParseError(f'{at}vulnerabilities is not a list')
        target_file = data.get("displayTargetFile", "") or data.get("path", "")

        for index, vuln in objects_in(vulnerabilities, f'{at}vulnerabilities'):
            where = f'{at}vulnerabilities[{index}]'
            vuln = without_wrong_types(
                vuln, where, text=('packageName', 'title', 'version', 'id', 'description'),
                objects=('identifiers',), numbers=('cvssScore',))
            title = f"{vuln.get('packageName', 'Unknown package')} - {vuln.get('title', 'Snyk issue')}"
            severity = tally.read(vuln.get("severity", "info"))
            
            identifiers = without_wrong_types(vuln.get("identifiers") or {}, f'{where}.identifiers', arrays=('CVE',))
            cve_list = identifiers.get("CVE", []) or []
            cve = cve_list[0] if cve_list else ""
            if not isinstance(cve, str):
                note_unreadable(f'{where}.identifiers.CVE[0]', cve, 'text')
                cve = ""

            description = vuln.get("description", "")
            if not description:
                description = f"Vulnerability in {vuln.get('packageName')}"

            # `fixedIn` is a list of versions; it used to be shown as a Python
            # list ("Upgrade to ['2.0.1']") (PARSE-04).
            fixed_in = vuln.get("fixedIn") or []
            if isinstance(fixed_in, str):
                fixed_in = [fixed_in]
            elif not isinstance(fixed_in, list):
                note_unreadable(f'{where}.fixedIn', fixed_in, 'an array')
                fixed_in = []
            mitigation = f"Upgrade to {', '.join(str(v) for v in fixed_in)}" if fixed_in else ""

            # Refs
            refs = ""
            if vuln.get("references"):
                refs = "\n".join(self._reference_urls(vuln.get("references"), f'{where}.references'))

            findings.append(ParsedFinding(
                title=title,
                severity=severity,
                description=description,
                mitigation=mitigation,
                refs=refs,
                component_name=vuln.get("packageName", ""),
                component_version=vuln.get("version", ""),
                file_path=target_file,
                cve=cve,
                cvssv3_score=vuln.get("cvssScore"),
                # A Snyk id is an advisory: the finding is that advisory in one
                # package version of one project (PARSE-04, D10).
                unique_id_from_tool=f"{vuln.get('id', '')}|{vuln.get('packageName', '')}@{vuln.get('version', '')}"
                                    f"|{target_file}",
                tags=["snyk", "sca"]
            ))

        # Snyk lists a vulnerable package once per dependency path to it.
        return one_per_identity(findings)

    @staticmethod
    def _reference_urls(references, where):
        """The `url` of every reference object; anything else is noted and read as absent."""
        if not isinstance(references, list):
            note_unreadable(where, references, 'an array')
            return []
        urls = []
        for index, reference in objects_in(references, where):
            url = reference.get("url", "")
            if url and not isinstance(url, str):
                note_unreadable(f'{where}[{index}].url', url, 'text')
                continue
            if url:
                urls.append(url)
        return urls
