import re
from typing import List, Optional

from services.advisory_identity import normalize_ghsa_id
from . import ParseError
from .base import (BaseScanParser, ParsedFinding, load_json_report, load_json_report_counted, note_unreadable,
                   parse_purl, with_undecodable, without_wrong_types)
from .severity_words import SeverityWords, severity_from_cvss

_CVSS_VECTOR_RE = re.compile(r'/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]')
_CWE_RE = re.compile(r'\bCWE-(\d+)\b', re.IGNORECASE)

#: The advisory databases' words (`database_specific` / `ecosystem_specific`).
#: NEGLIGIBLE is Low here, as it always was (Trivy reads it as Info).
_SEVERITY = SeverityWords('OSVParser', {
    'critical': 'Critical',
    'high': 'High',
    'moderate': 'Medium',
    'medium': 'Medium',
    'low': 'Low',
    'negligible': 'Low',
    'informational': 'Info',
    'info': 'Info',
})

#: No word and no usable score: Medium, as DefectDojo reads OSV.
_DEFAULT_SEVERITY = 'Medium'


def _parse_cvss_score(score_str: str) -> Optional[float]:
    if not score_str:
        return None
    try:
        return float(score_str)
    except (TypeError, ValueError):
        pass
    return None


def _severity(raw_sev: str, cvss_score: Optional[float], tally) -> str:
    """The advisory's word; failing that its numeric CVSS score; failing that Medium.

    A word the table does not know is passed over like a missing one, and
    counted (PARSE-05).
    """
    if raw_sev:
        severity = _SEVERITY.lookup(raw_sev)
        if severity is not None:
            return severity
        tally.miss(raw_sev)
    rated = severity_from_cvss(cvss_score)
    return rated if rated is not None else _DEFAULT_SEVERITY


#: Top-level keys of the OTHER built-in scanners whose reports also carry a
#: `results` list (PARSE-01 F1). OSV-Scanner's clean run is `{"results": []}`,
#: and so is the empty part of a clean Semgrep JSON or Bandit report, so an
#: empty `results` next to one of these keys is that tool's report, not OSV's.
#:
#: This is a DENYLIST of our own catalog's shapes, chosen over two alternatives:
#: an allowlist of OSV's top-level keys would answer 422 to real OSV output the
#: day OSV-Scanner adds a key, and treating every empty OSV report as "cannot
#: tell" would stop a real clean OSV scan from ever closing (manual-scan phase 05
#: pins that it does). A scanner added to the catalog later that also writes an
#: empty `results` list belongs here.
#:
#: Semgrep: `paths` or `errors` (it always writes both; `version` alone is too
#: generic to decide on). Bandit: `metrics` or `generated_at`.
_FOREIGN_EMPTY_RESULTS_MARKERS = (
    ('Semgrep JSON Report', ('paths', 'errors')),
    ('Bandit Scan', ('metrics', 'generated_at')),
)


def _foreign_markers(data):
    """The other tools' keys present in `data`, as `tool.key` labels."""
    return [f'{tool} "{key}"' for tool, keys in _FOREIGN_EMPTY_RESULTS_MARKERS for key in keys if key in data]


class OSVParser(BaseScanParser):
    def describe_report(self, file_obj, filename: str):
        """Validate whether the file is an OSV-Scanner JSON report and complete.

        An OSV report is an object with a 'results' array. Even when 0 findings are
        found, 'results' is present.
        """
        data, diagnostics, replaced = load_json_report_counted(file_obj)
        return with_undecodable(self._describe(data, diagnostics), replaced)

    def _describe(self, data, diagnostics):
        if data is None:
            return False, None, diagnostics, {}
        if not isinstance(data, dict):
            return False, None, ['top level is not an object'], {}

        if 'results' not in data:
            return False, None, ['missing "results" key — not an OSV-Scanner report'], {}

        results = data['results']
        if not isinstance(results, list):
            return False, None, ['"results" is not a list'], {}
        if not results:
            foreign = _foreign_markers(data)
            if foreign:
                return False, None, [f'empty "results" next to {", ".join(foreign)}: another scanner\'s clean '
                                     f'report, not OSV-Scanner\'s'], {}

        packages_count = 0
        vulns_count = 0
        null_vulnerabilities = []
        for r_idx, r in enumerate(results):
            if not isinstance(r, dict):
                return False, None, [f'results[{r_idx}] is not an object'], {}
            # OSV-Scanner writes a `source` object and a `packages` list for
            # every scanned source. An entry with neither is another tool's
            # `results` (Semgrep JSON, Bandit), which used to read as a complete
            # OSV scan with no findings and could close the stream (PARSE-01).
            if not isinstance(r.get('source'), dict) and not isinstance(r.get('packages'), list):
                return False, None, [f'results[{r_idx}] has neither a "source" object nor a "packages" '
                                     f'list — not an OSV-Scanner result'], {}
            pkgs = r.get('packages', [])
            if not isinstance(pkgs, list):
                return False, None, [f'results[{r_idx}].packages is not a list'], {}
            packages_count += len(pkgs)
            for p_idx, p in enumerate(pkgs):
                if not isinstance(p, dict):
                    return False, None, [f'results[{r_idx}].packages[{p_idx}] is not an object'], {}
                pkg_info = p.get('package')
                # A git source is a package with a commit and an empty name
                # (PARSE-04: it used to reject the whole report).
                if not isinstance(pkg_info, dict) or not (pkg_info.get('name') or pkg_info.get('commit')):
                    return False, None, [f'results[{r_idx}].packages[{p_idx}] has neither a package.name '
                                         f'nor a package.commit'], {}
                vulns = p.get('vulnerabilities')
                if vulns is None and 'vulnerabilities' in p:
                    # OSV-Scanner leaves the key out for a package with none; null is not its output, and
                    # reading it as "none" made a report complete with the package's findings gone (PARSE-09
                    # part 1). Read, not complete.
                    null_vulnerabilities.append(f'results[{r_idx}].packages[{p_idx}]')
                if vulns is not None:
                    if not isinstance(vulns, list):
                        return False, None, [f'results[{r_idx}].packages[{p_idx}].vulnerabilities is not a list'], {}
                    vulns_count += len(vulns)
                    for v_idx, v in enumerate(vulns):
                        if not isinstance(v, dict) or not v.get('id'):
                            return False, None, [f'results[{r_idx}].packages[{p_idx}].vulnerabilities[{v_idx}] missing id'], {}

        coverage = {
            'results': len(results),
            'packages': packages_count,
            'vulnerabilities': vulns_count,
        }
        if null_vulnerabilities:
            more = len(null_vulnerabilities) - 1
            where = null_vulnerabilities[0] + (f' and {more} more' if more else '')
            return True, None, [f'"vulnerabilities" is null in {where}: not evidence the package has none'], coverage
        return True, True, [], coverage

    def parse(self, file_obj, filename: str) -> List[ParsedFinding]:
        # PARSE-09 part 0: what the reader cannot read is refused, never handed back as an empty report.
        data, diagnostics = load_json_report(file_obj)
        if not isinstance(data, dict) or not isinstance(data.get('results'), list):
            raise ParseError(f'{filename}: not an OSV-Scanner report '
                             f'({"; ".join(diagnostics) or "no results list"})')
        results = data['results']

        findings: List[ParsedFinding] = []
        tally = _SEVERITY.tally()

        # PARSE-09 part 1: a value of a type OSV-Scanner never writes there is noted and read as absent
        # (base.note_unreadable), which makes the report not complete; it used to raise, a 500 for the import.
        for r_idx, result in enumerate(results):
            if not isinstance(result, dict):
                continue
            at = f'results[{r_idx}]'
            result = without_wrong_types(result, at, objects=('source',))
            source = without_wrong_types(result.get('source') or {}, f'{at}.source', text=('path',))
            source_path = source.get('path') or ''

            packages = result.get('packages', [])
            if not isinstance(packages, list):
                continue

            for p_idx, pkg_entry in enumerate(packages):
                if not isinstance(pkg_entry, dict):
                    continue
                where_pkg = f'{at}.packages[{p_idx}]'
                pkg = without_wrong_types(pkg_entry.get('package') or {}, f'{where_pkg}.package',
                                          text=('name', 'version', 'ecosystem', 'purl'))
                pkg_name = pkg.get('name') or ''
                pkg_version = pkg.get('version') or ''
                # A git source's "version" is the scanned commit. It is named in
                # the description, never in the identity: every new commit would
                # otherwise re-create the finding.
                commit = '' if pkg_name else str(pkg.get('commit') or '')
                ecosystem = (pkg.get('ecosystem') or '').lower()
                purl = pkg.get('purl') or ''

                purl_namespace = ''
                if purl:
                    parsed_purl = parse_purl(purl)
                    if parsed_purl and isinstance(parsed_purl, dict):
                        purl_namespace = parsed_purl.get('namespace') or ''
                        if not ecosystem and parsed_purl.get('type'):
                            ecosystem = parsed_purl.get('type', '').lower()

                vulns = pkg_entry.get('vulnerabilities', [])
                if not isinstance(vulns, list):
                    continue

                for v_idx, vuln in enumerate(vulns):
                    if not isinstance(vuln, dict):
                        continue
                    where = f'{where_pkg}.vulnerabilities[{v_idx}]'
                    vuln = without_wrong_types(vuln, where, text=('id', 'summary', 'details'),
                                               arrays=('aliases', 'references', 'severity'))

                    vuln_id = (vuln.get('id') or '').strip()
                    aliases = [str(a).strip() for a in vuln.get('aliases', []) or [] if a]

                    # Resolve CVE
                    cve = ''
                    if vuln_id.startswith('CVE-'):
                        cve = vuln_id
                    else:
                        for alias in aliases:
                            if alias.startswith('CVE-'):
                                cve = alias
                                break

                    summary = (vuln.get('summary') or '').strip()
                    details = (vuln.get('details') or '').strip()
                    title = summary or vuln_id or f'{pkg_name} vulnerability'

                    # CWE stays off the finding (OWASP-06): a library's CWE is
                    # not a weakness in our code, and on the finding it would
                    # become an OWASP category. It goes to the CVE record.
                    db_specific = vuln.get('database_specific') or {}
                    cwes = []
                    if isinstance(db_specific, dict) and isinstance(db_specific.get('cwe_ids'), list):
                        cwes = db_specific['cwe_ids']
                    if not cwes:
                        cwes = [f'CWE-{m}' for m in _CWE_RE.findall(details + ' ' + summary)]

                    raw_sev = ''
                    if isinstance(db_specific, dict):
                        raw_sev = db_specific.get('severity') or ''
                    if not raw_sev:
                        eco_specific = vuln.get('ecosystem_specific') or {}
                        if isinstance(eco_specific, dict):
                            raw_sev = eco_specific.get('severity') or ''

                    cvss_score: Optional[float] = None
                    sev_list = vuln.get('severity', [])
                    if isinstance(sev_list, list):
                        for s in sev_list:
                            if isinstance(s, dict):
                                parsed_s = _parse_cvss_score(s.get('score', ''))
                                if parsed_s is not None:
                                    cvss_score = parsed_s
                                    break

                    severity = _severity(raw_sev, cvss_score, tally)

                    refs_list = []
                    for r_ref, ref in enumerate(vuln.get('references', []) or []):
                        if isinstance(ref, dict) and ref.get('url'):
                            if isinstance(ref['url'], str):
                                refs_list.append(ref['url'])
                            else:
                                note_unreadable(f'{where}.references[{r_ref}].url', ref['url'], 'text')
                        elif isinstance(ref, str):
                            refs_list.append(ref)
                    refs = '\n'.join(refs_list)

                    tags = ['sca', 'osv']
                    if ecosystem:
                        tags.append(ecosystem)

                    uid_parts = [vuln_id]
                    if pkg_name:
                        uid_parts.append(pkg_name)
                    if pkg_version:
                        uid_parts.append(pkg_version)
                    if source_path:
                        uid_parts.append(source_path)
                    unique_id = ':'.join(uid_parts)

                    description = details or summary or title
                    if commit:
                        description += f'\n\nScanned git commit: {commit}'

                    findings.append(ParsedFinding(
                        title=title,
                        severity=severity,
                        description=description,
                        component_name=pkg_name,
                        component_version=pkg_version,
                        file_path=source_path,
                        cve=cve,
                        advisory_id=(normalize_ghsa_id(vuln_id)
                                     or next((g for g in map(normalize_ghsa_id, aliases) if g), '')),
                        cvssv3_score=cvss_score,
                        unique_id_from_tool=unique_id,
                        refs=refs,
                        ecosystem=ecosystem,
                        purl_namespace=purl_namespace,
                        tags=tags,
                        cve_record=_cve_record(vuln, vuln_id, cve, summary, details, cwes),
                    ))

        tally.flush(filename)
        return findings


def _cve_record(vuln, vuln_id, cve, summary, details, cwes):
    """CVP-04: the advisory OSV-Scanner embedded in its report, for n_cve_source_record.

    Keyed `osv_scanner:<id>`, apart from the feed's `advisory:<id>` row: this
    text came with an uploaded scan (tenant content), the feed row is platform
    data, and the two must stay separable (CVP-04 review, 2026-09-28). An entry
    whose id is itself a CVE names no advisory and writes nothing.
    """
    from services.parsers.cve_payload import (cvss_entry, cwe_ids, cwe_list_stated, keep_present, parse_datetime,
                                              reference, version_from_vector)
    if not cve or not vuln_id or vuln_id.upper().startswith('CVE-'):
        return None
    cvss = []
    for item in vuln.get('severity') or []:
        if isinstance(item, dict) and str(item.get('type', '')).upper().startswith('CVSS'):
            vector = str(item.get('score') or '')
            entry = cvss_entry(version=version_from_vector(vector, default=str(item.get('type'))[-1:] + '.0'),
                               score=_parse_cvss_score(vector), vector=vector if vector.startswith('CVSS:') else '',
                               provider='osv')
            if entry:
                cvss.append(entry)
    refs = []
    for item in vuln.get('references') or []:
        ref = reference(item.get('url') if isinstance(item, dict) else item,
                        type_=item.get('type', '') if isinstance(item, dict) else '')
        if ref and ref['url'] not in {r['url'] for r in refs}:
            refs.append(ref)
    # FREV-01 D2: a field is sent (even empty) only when the advisory in the report has its key.
    present = {name for name, key, kind in (
        ('title', 'summary', str), ('description', 'details', str), ('cvss', 'severity', list),
        ('reference_links', 'references', list)) if isinstance(vuln.get(key), kind)}
    # CWE-LIST-STATED-01: the CWEs are `database_specific.cwe_ids` (or, without it, those the text names); the list
    # is a statement only when it is readable or empty (`cwe_list_stated`), so unreadable entries never clear a CWE.
    db_specific = vuln.get('database_specific')
    if isinstance(db_specific, dict) and cwe_list_stated(db_specific.get('cwe_ids')):
        present.add('cwe_ids')
    return keep_present({
        'cve': cve,
        'source': f'osv_scanner:{vuln_id}',
        'title': summary,
        'description': details,
        'published_at': parse_datetime(vuln.get('published')),
        'modified_at': parse_datetime(vuln.get('modified')),
        'cvss': cvss,
        'cwe_ids': cwe_ids(cwes),
        'reference_links': refs,
        'extra': {'feed': 'osv-scanner'},
    }, present)
