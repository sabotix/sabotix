import copy
import json
import logging
import re
import defusedxml.ElementTree as ET
from typing import List

from services.advisory_identity import normalize_ghsa_id
from . import ParseError, scan_meta
from .base import (BaseScanParser, ParsedFinding, parse_purl, scanned_artifact, split_archive_name,
                   split_embedded_name,
                   _PURL_TYPE_TO_ECOSYSTEM, list_value, note_missing, note_unreadable, cvss_score_value, objects_in,
                   read_text_counted, with_undecodable, without_bom, without_wrong_types)
from .fields import package_tags
from .severity_words import SeverityWords

logger = logging.getLogger(__name__)

# PARSE-09 part 2: every statement ended in `.+?(?=\.\s|\.+$|$)`: take characters, one at a time, up to a `.` that
# is followed by whitespace, or up to a run of dots that runs to the end of the text, or up to the end. The middle
# alternative looks ahead to the end of the run from every dot of it, so a run of dots took time with the square
# of its length (10,000 dots 0.17 s, 100,000 dots 19 s). The same end, in one pass (_SENTENCE_END):
#   [^\n]                 at least one character, and never a line break (`.+?`)
#   [^.\n]++              characters that are not dots cannot end the statement: taken without a look ahead
#   (?!\.+$)(?:\.(?!\s))++ a run of dots that does not run to the end of the text is taken whole (the `$` test is
#                         made once, where the run is entered, not from each dot), less a last dot that is followed
#                         by whitespace: that dot is where `\.\s` ends the statement
#   (?=\.\s|\.+$|$)      then the statement ends, before that dot or at the end of the text, as before
# The possessive quantifiers (Python 3.11 and later) keep a failed match from trying the same characters again.
# It matches exactly what the lazy form matched, on every text: tests/test_parse_09_regressions.py compares the two
# on every text of a statement and up to six characters of dot, letter, space and line break, and on generated text.
_SENTENCE_END = r'[^\n](?:[^.\n]++|(?!\.+$)(?:\.(?!\s))++)*+(?=\.\s|\.+$|$)'

_FIX_STATEMENT_PATTERNS = [
    re.compile(r'(?:this(?:\s+(?:issue|vulnerability|flaw|bug))?\s+)?(?:is\s+|has been\s+)?(?:fixed|patched|resolved) in\b' + _SENTENCE_END, re.IGNORECASE),
    re.compile(r'(?:all\s+)?users?\s+(?:is|are|should be|should)\s+advised to upgrade\b' + _SENTENCE_END, re.IGNORECASE),
    re.compile(r'users?\s+should upgrade\b' + _SENTENCE_END, re.IGNORECASE),
    re.compile(r'upgrad(?:e|ing)\s+to\b' + _SENTENCE_END, re.IGNORECASE),
    # "Versions 4.1.135.Final and 4.2.15.Final patch the issue." -- the fix
    # statement with the VERSIONS as the subject, so the verb is not followed
    # by "in" and the first pattern above never matched it. GHSA advisory text
    # passed through by Dependency-Check uses this form constantly; every
    # affected netty finding imported with a blank mitigation because of it.
    #
    # PARSE-09 part 1: the separator was `\s*(?:,\s*and|,|and|&)\s*`, where a bare `and` could split a version
    # that already contains it (`1and2` is one version, or two joined by `and`). On text that does not match,
    # every split was tried: 22 versions joined that way took 0.8 s and each one more doubled it. A bare
    # `and` (no whitespace on either side) is left out now; what it matched is a version on its own, so the
    # text matched, and where, is the same (tests/test_parse_09_regressions.py compares the two).
    re.compile(
        r'\bversions?\s+v?\d[\w.+-]*(?:(?:\s*(?:,\s*and|,|&)\s*|\s+and\s*|and\s+)v?\d[\w.+-]*)*\s+'
        r'(?:patch|fix|resolve|address|correct)(?:es|ed)?\b' + _SENTENCE_END,
        re.IGNORECASE),
]
_BEFORE_VERSION_RE = re.compile(
    r'\b[A-Za-z][\w.+-]*(?:\s+[A-Za-z][\w.+-]*){0,3}\s+before\s+v?\d[\w.-]*',
    re.IGNORECASE
)
# "Prior to versions 4.1.135.Final and 4.2.15.Final, ..." -- the same statement
# as "<product> before X" with a different preposition, which _BEFORE_VERSION_RE
# does not know. Kept separate because this form names the versions directly
# (no product prefix to anchor on) and can list several.
_PRIOR_TO_VERSION_RE = re.compile(
    r'\bprior to\s+versions?\s+v?\d[\w.+-]*(?:\s*(?:,\s*and|,|and|&)\s*v?\d[\w.+-]*)*',
    re.IGNORECASE
)
_SOFT_WRAP_RE = re.compile(r'(?<!\n)\n(?!\n)')
_MAX_EXTRACTED_MITIGATION_LEN = 300


def extract_mitigation_from_description(description: str) -> str:
    """Best-effort extraction of a 'fixed in version X' style sentence
    fragment or 'Product before X' statement from a free-text CVE description
    (common in NVD/GHSA advisory text that OWASP Dependency-Check passes through
    verbatim). Returns "" if nothing recognizable is found — NEVER
    guesses, leaves mitigation blank rather than writing garbage."""
    if not description:
        return ""

    text = description.replace('\r\n', '\n').replace('\r', '\n')
    details_idx = text.lower().find('<details>')
    if details_idx != -1:
        text = text[:details_idx]

    normalized = _SOFT_WRAP_RE.sub(' ', text)

    for pattern in _FIX_STATEMENT_PATTERNS:
        m = pattern.search(normalized)
        if m:
            extracted = m.group(0).strip().strip('`').strip().rstrip('.').strip()
            extracted = re.sub(r'\s+', ' ', extracted)
            if extracted and len(extracted) <= _MAX_EXTRACTED_MITIGATION_LEN:
                return extracted

    for fallback_re in (_BEFORE_VERSION_RE, _PRIOR_TO_VERSION_RE):
        m_fallback = fallback_re.search(normalized[:800])
        if m_fallback:
            extracted = m_fallback.group(0).strip().strip('`').strip().rstrip('.').strip()
            extracted = re.sub(r'\s+', ' ', extracted)
            if extracted and len(extracted) <= _MAX_EXTRACTED_MITIGATION_LEN:
                return extracted

    return ""


#: Dependency-Check's words: NVD's (CRITICAL/HIGH/MEDIUM/LOW) and those of the
#: unscored sources (npm audit's `moderate`, BUG-06). Any other word reads as Info
#: and is counted (PARSE-05). BUG-06 still matched a word by what it contained,
#: so "HIGHEST" read as High; that is the error found in ZAP.
_SEVERITY = SeverityWords('DependencyCheckParser', {
    'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'moderate': 'Medium', 'low': 'Low',
    'info': 'Info', 'informational': 'Info', 'none': 'Info',
})


def _severity_before_bug06(word: str) -> str:
    """The severity mapping as it was before BUG-06, kept to recognise its output."""
    word = str(word).lower()
    if "critical" in word: return "Critical"
    if "high" in word: return "High"
    if "medium" in word: return "Medium"
    if "low" in word: return "Low"
    return "Info"


def _previous_mapping_severity(scanner_severity, severity: str) -> str:
    """What an import before BUG-06 stored for this word, when that differs."""
    before = _severity_before_bug06(str(scanner_severity))
    return before if before != severity else ''


_PATH_SEPARATORS_RE = re.compile(r'[\\/]+')


def resolve_embedded_component(file_name: str, file_path: str) -> tuple[str, str] | None:
    """(component, version) of a file Dependency-Check extracted from an archive.

    None when `file_name` does not name an embedded file, and for shaded names
    (PARSE-07 leaves those to their own change). The parser used to split
    `adapter.ear: dom4j-2.1.1.jar` at its last colon, storing the outer archive
    as the component and `" dom4j-2.1.1.jar"` as the version (PARSE-07).

    - An inner archive with a version in its name is that name and version.
    - A version-less inner file in a WebJar takes the WebJar's name and version.
      Only when the path says it is one (`/webjars/<name>/<version>/`): a script
      bundled in any other jar is not that jar's version.
    - Any other inner file is its own name, with no version; none is guessed.

    THIS IS THE SHARED RULE: migration 166 re-keys stored rows with it, from the
    file name it rebuilds out of their columns. So it reads nothing but the file
    name and path, which a stored row still has.
    """
    if '(shaded' in file_name.lower():
        return None
    outer, inner = split_embedded_name(file_name)
    if not outer or not inner:
        return None
    name, version = split_archive_name(inner)
    if version:
        return name, version
    parent_name, parent_version = split_archive_name(outer[-1])
    path = _PATH_SEPARATORS_RE.sub('/', file_path or '')
    if parent_version and f'/webjars/{parent_name}/{parent_version}/' in path:
        return parent_name, parent_version
    return inner, ''


#: `n_finding.title` is VARCHAR(511).
TITLE_MAX_LENGTH = 511


def dependency_check_title(component_name: str, component_version: str, name: str, file_name: str = '') -> str:
    """A Dependency-Check finding's title: the component it is about, then the vulnerability (DC-TITLE-01).

    `nextjs 12.0.1 - CVE-2025-29927`, or `<component> - <name>` without a version. The title used to start with the
    scanned file's name, which for a library found inside a build output is a hashed chunk
    (`main-be90e00a3c0a73d4.js`) or an archive path (`swagger-ui-5.10.3.jar: swagger-ui-bundle.js`) that names no
    library. The file stays in `file_path`.

    When nothing identified a component, `_resolve_component` returns the file name as the component, so the title
    is the file's, as before. `file_name` is the fallback only for a dependency with no component name at all.

    A display label only: no identity reads it (Dependency-Check's dedup is component + version + advisory, and the
    uid is `<file_path>|<name>`). Migration 273 rewrites stored titles with the same shape; keep the two in step.
    """
    label = (component_name or '').strip() or file_name
    version = (component_version or '').strip()
    if label and version:
        label = f'{label} {version}'
    return f'{label} - {name}'[:TITLE_MAX_LENGTH]


def _dc_scan_meta(engine_version, sources, project_name, report_date):
    """RPT-01 part 1: the engine version, the age of the vulnerability data it used (`dataSource`, name and
    timestamp), the project name and the report's date. Evidence only."""
    data_sources = []
    for name, timestamp in sources[:scan_meta.MAX_WARNINGS]:
        name = scan_meta.text_of(name, 100)
        if name:
            data_sources.append({'name': name, 'timestamp': scan_meta.iso_utc(timestamp) or scan_meta.text_of(timestamp, 40)})
    return scan_meta.build(
        tool_version=scan_meta.text_of(engine_version, 50),
        report_generated_at=scan_meta.iso_utc(report_date),
        data_sources=data_sources,
        project_name=scan_meta.text_of(project_name, 200),
    )


def _dc_scan_meta_json(data):
    info = data.get('scanInfo') if isinstance(data.get('scanInfo'), dict) else {}
    project = data.get('projectInfo') if isinstance(data.get('projectInfo'), dict) else {}
    sources = info.get('dataSource') if isinstance(info.get('dataSource'), list) else []
    return _dc_scan_meta(info.get('engineVersion'),
                         [(item.get('name'), item.get('timestamp')) for item in sources if isinstance(item, dict)],
                         project.get('name'), project.get('reportDate'))


def _dc_scan_meta_xml(root):
    def text(*path):
        node = root
        for name in path:
            node = node.find(f'{{*}}{name}') if node is not None else None
        return node.text if node is not None else None

    sources = [(source.findtext('{*}name'), source.findtext('{*}timestamp'))
               for source in root.findall('{*}scanInfo/{*}dataSource')]
    return _dc_scan_meta(text('scanInfo', 'engineVersion'), sources, text('projectInfo', 'name'),
                         text('projectInfo', 'reportDate'))


class DependencyCheckParser(BaseScanParser):
    @staticmethod
    def _package_tags(ecosystem: str, purl_namespace: str) -> list[str]:
        return ['dependency-check', 'sca'] + package_tags(ecosystem, purl_namespace)

    def describe_report(self, file_obj, filename: str):
        """Dependency-Check emits either JSON with a `dependencies` array or an
        `<analysis>` XML document. A report listing dependencies but no
        vulnerabilities is a normal clean result."""
        content, replaced = read_text_counted(file_obj)
        return with_undecodable(self._describe(content.strip()), replaced)

    def _describe(self, content):
        if not content:
            return False, None, ['report is empty'], {}

        if content.startswith('{'):
            try:
                data = json.loads(content)
            except Exception as exc:
                return False, None, [f'not valid JSON: {exc}'], {}
            if not isinstance(data, dict) or 'dependencies' not in data:
                return False, None, ['no "dependencies" key — not a Dependency-Check report'], {}
            deps = data.get('dependencies')
            if not isinstance(deps, list):
                return False, None, ['"dependencies" is not a list'], {}
            if not deps:
                # Dependency-Check reports one entry per file it examined. Zero
                # entries means it examined nothing, which is a scan that found
                # no coverage rather than a project with no vulnerabilities.
                return True, None, ['report lists no dependencies: nothing was analysed'], {'dependencies': 0}
            # A "dependencies" array alone is not Dependency-Check's: pip-audit
            # writes one too, and read as a complete scan it would close the
            # stream. Dependency-Check heads its report with reportSchema,
            # scanInfo and projectInfo, and names every file it examined.
            if not ({'reportSchema', 'scanInfo', 'projectInfo'} & set(data)
                    or all(isinstance(dep, dict) and 'fileName' in dep for dep in deps)):
                return False, None, ['no Dependency-Check markers (reportSchema, scanInfo, projectInfo, '
                                     'or dependencies with fileName) — not a Dependency-Check report'], {}
            return True, True, [], scan_meta.add_to({'dependencies': len(deps)},
                                                    scan_meta.safe(_dc_scan_meta_json, data))

        if content.lstrip().startswith('<'):
            try:
                root = ET.fromstring(content.encode('utf-8'))
            except Exception as exc:
                return False, None, [f'not well-formed XML: {exc}'], {}
            tag = root.tag.split('}')[-1]
            if tag != 'analysis':
                return False, None, [f'XML root is <{tag}>, expected <analysis>'], {}
            deps = root.findall('.//{*}dependency') or root.findall('.//dependency')
            if not deps:
                return True, None, ['<analysis> lists no <dependency>: nothing was analysed'], {'dependencies': 0}
            return True, True, [], scan_meta.add_to({'dependencies': len(deps)},
                                                    scan_meta.safe(_dc_scan_meta_xml, root))

        return False, None, ['payload is neither JSON nor XML'], {}

    def parse(self, file_obj, filename: str) -> List[ParsedFinding]:
        findings = []
        self._unresolved_versions = 0
        self._renamed_from_file = 0
        # MAL-01: Dependency-Check names every dependency it examined, vulnerable or not; each one with a Package URL
        # is kept as the report's component inventory (`BaseScanParser.listed_components`).
        self.start_component_list()
        tally = _SEVERITY.tally()
        
        try:
            # PARSE-09 part 2: one leading byte order mark is ignored, as describe_report ignores it (it used to
            # send a JSON report that starts with one down the XML branch).
            content = without_bom(file_obj.read())
            if isinstance(content, bytes):
                content = content.decode("utf-8", errors="ignore")
            if content.startswith('\ufeff'):
                # A second mark is not one. Left in, the XML parser below would take it for the first (it is given
                # this text's UTF-8 bytes) and read the report that describe_report refuses.
                raise ParseError(f'{filename}: not well-formed XML: the report starts with two byte order marks')
            
            if content.strip().startswith("{"):
                # JSON Format
                try:
                    data = json.loads(content)
                except ValueError as exc:
                    raise ParseError(f'{filename}: not valid JSON: {exc}') from exc
                if not isinstance(data, dict):
                    raise ParseError(f'{filename}: top level is not a Dependency-Check report object')
                dependencies = data.get("dependencies", [])
                if not isinstance(dependencies, list):
                    raise ParseError(f'{filename}: "dependencies" is not a list')
                # PARSE-09 part 1: an entry or a value of a type Dependency-Check never writes there is noted
                # and read as absent (base.note_unreadable), which makes the report not complete; it used to
                # raise, a 500 for the import.
                for dep_index, dep in objects_in(dependencies, 'dependencies'):
                    at = f'dependencies[{dep_index}]'
                    dep = without_wrong_types(dep, at, text=('fileName', 'filePath'), arrays=('packages',))
                    if not dep.get('fileName') and not dep.get('filePath'):
                        # Dependency-Check names every file it examined. An entry that names none (`{}`) is no
                        # dependency it reported, clean or not; one with a filePath only still is (PARSE-02).
                        note_missing(at, 'names no file (no fileName or filePath)')
                    # A pretty-printed report puts the text on its own indented
                    # line; the path and identity must not carry it (PARSE-04).
                    file_name = str(dep.get("fileName") or "").strip()
                    file_path = str(dep.get("filePath", file_name) or "").strip()
                    packages = dep.get("packages") or []
                    purl = self._first_package_id(packages, f'{at}.packages')
                    component_name, component_version, ecosystem, purl_namespace = self._resolve_component(
                        file_name, purl, file_path)
                    self.note_listed_component(ecosystem, purl_namespace, component_name, component_version)
                    dep_evidence = safe_evidence(dependency_evidence_json, dep)
                    identity = (ecosystem, purl_namespace, component_name)

                    vulns = list_value(dep.get("vulnerabilities", []), f'{at}.vulnerabilities', null_is_empty=False)
                    for vuln_index, vuln in objects_in(vulns, f'{at}.vulnerabilities'):
                        where = f'{at}.vulnerabilities[{vuln_index}]'
                        vuln = without_wrong_types(vuln, where, text=('name', 'description', 'notes', 'source'),
                                                   arrays=('cwes', 'references'))
                        name = vuln.get("name", "") or ""
                        scanner_severity = vuln.get("severity", "Info")
                        severity = tally.read(scanner_severity)
                        description = vuln.get("description", "")
                        cvss_score = None

                        cvss_v3 = vuln.get("cvssv3")
                        if isinstance(cvss_v3, dict):
                            cvss_score = cvss_v3.get("baseScore")
                            if cvss_score:
                                cvss_score = cvss_score_value(cvss_score, f'{where}.cvssv3.baseScore')
                        if not cvss_score:
                            # FREV-01 (review C2): a vulnerability the source scored only in CVSS 4.0 (OSS Index did
                            # for uri-js) had no score, and priority fell back to its categorical severity. Same
                            # 0-10 scale, same field; v3 still wins when it has a score.
                            cvss_v4 = vuln.get("cvssv4")
                            if isinstance(cvss_v4, dict) and cvss_v4.get("baseScore"):
                                cvss_score = cvss_score_value(cvss_v4.get("baseScore"), f'{where}.cvssv4.baseScore')

                        mitigation = extract_mitigation_from_description(description)

                        findings.append(ParsedFinding(
                            title=dependency_check_title(component_name, component_version, name, file_name),
                            severity=severity,
                            description=description,
                            mitigation=mitigation,
                            refs=vuln.get("notes", ""),
                            component_name=component_name,
                            component_version=component_version,
                            file_path=file_path,
                            cve=name if name.startswith("CVE-") else "",
                            advisory_id=normalize_ghsa_id(name) or "",
                            # No `cwe` on the finding (OWASP-06): a library's CWE
                            # is not a weakness in our code; it goes to the CVE
                            # record below. The old read of a non-existent "cwe"
                            # key never set it anyway (the report has "cwes").
                            cvssv3_score=float(cvss_score) if cvss_score else None,
                            unique_id_from_tool=f"{file_path}|{name}",
                            tags=self._package_tags(ecosystem, purl_namespace),
                            ecosystem=ecosystem,
                            purl_namespace=purl_namespace,
                            cve_record=_cve_record_json(vuln, name, where),
                            scanner_severity=str(scanner_severity or ''),
                            previous_mapping_severity=_previous_mapping_severity(scanner_severity, severity),
                            scanner_evidence=(None if dep_evidence is None else safe_evidence(
                                _json_finding_evidence, dep_evidence, vuln, name, identity)),
                        ))
            else:
                # XML Format
                try:
                    root = ET.fromstring(content)
                except Exception as exc:
                    # describe_report reads the bytes with U+FFFD for what is not UTF-8, this with the bytes
                    # dropped, so a file it accepted can still fail here (PARSE-09 part 0 found the same in
                    # Fortify). The uploader's own file: a ParseError, not a 500.
                    raise ParseError(f'{filename}: not well-formed XML: {exc}') from exc
                # OWASP Dependency-Check's XML output always declares a default
                # namespace (xmlns="https://jeremylong.github.io/DependencyCheck/
                # dependency-check.X.Y.xsd"), which makes every unqualified
                # findall()/findtext() below match nothing — every real
                # dependency-check XML report parsed to 0 findings, silently,
                # with no error (confirmed against a real 545KB report). Strip
                # namespaces so the existing bare-tag lookups work regardless
                # of the schema version declared.
                for elem in root.iter():
                    if isinstance(elem.tag, str) and '}' in elem.tag:
                        elem.tag = elem.tag.split('}', 1)[1]

                for dep in root.findall(".//dependency"):
                    file_name = (dep.findtext("fileName") or "").strip()
                    file_path = dep.findtext("filePath")
                    file_path = (file_name if file_path is None else file_path).strip()
                    purl = None
                    identifiers = dep.find("identifiers")
                    if identifiers is not None:
                        # Real reports put <package> straight under <identifiers>;
                        # DefectDojo's sample nests it one level deeper (PARSE-07, D2).
                        pkg_elem = identifiers.find(".//package")
                        if pkg_elem is not None:
                            purl = pkg_elem.findtext("id")
                    component_name, component_version, ecosystem, purl_namespace = self._resolve_component(
                        file_name, purl, file_path)
                    self.note_listed_component(ecosystem, purl_namespace, component_name, component_version)
                    dep_evidence = safe_evidence(dependency_evidence_xml, dep)
                    identity = (ecosystem, purl_namespace, component_name)

                    for vuln in dep.findall(".//vulnerability"):
                        name = vuln.findtext("name", "")
                        scanner_severity = vuln.findtext("severity", "Info")
                        severity = tally.read(scanner_severity)
                        description = vuln.findtext("description", "")

                        cvss_v3 = vuln.find(".//cvssV3")
                        cvss_score = None
                        if cvss_v3 is not None:
                            score_str = cvss_v3.findtext("baseScore")
                            if score_str: cvss_score = cvss_score_value(score_str, f'{file_path}: cvssV3/baseScore')
                        if not cvss_score:
                            # FREV-01 (review C2): CVSS 4.0 only; see the JSON path.
                            cvss_v4 = vuln.find(".//cvssV4")
                            score_str = cvss_v4.findtext("baseScore") if cvss_v4 is not None else None
                            if score_str:
                                cvss_score = cvss_score_value(score_str, f'{file_path}: cvssV4/baseScore')

                        mitigation = extract_mitigation_from_description(description)

                        findings.append(ParsedFinding(
                            title=dependency_check_title(component_name, component_version, name, file_name),
                            severity=severity,
                            description=description,
                            mitigation=mitigation,
                            refs=vuln.findtext("notes", ""),
                            component_name=component_name,
                            component_version=component_version,
                            file_path=file_path,
                            cve=name if name.startswith("CVE-") else "",
                            advisory_id=normalize_ghsa_id(name) or "",
                            # No `cwe` on the finding (OWASP-06); see the JSON path.
                            cvssv3_score=cvss_score,
                            unique_id_from_tool=f"{file_path}|{name}",
                            tags=self._package_tags(ecosystem, purl_namespace),
                            ecosystem=ecosystem,
                            purl_namespace=purl_namespace,
                            cve_record=_cve_record_xml(vuln, name),
                            scanner_severity=str(scanner_severity or ''),
                            previous_mapping_severity=_previous_mapping_severity(scanner_severity, severity),
                            scanner_evidence=(None if dep_evidence is None else safe_evidence(
                                _xml_finding_evidence, dep_evidence, vuln, name, identity)),
                        ))
        except Exception as e:
            # Used to swallow this silently and return [] — the caller
            # (routes/api_v2.py's import-scan endpoint) already turns a
            # raised exception into a proper 400 with the real reason, but a
            # silently empty result looks exactly like "0 vulnerabilities
            # found" to the CI job, with nothing in any log to explain why.
            logger.error(f"DependencyCheckParser failed to parse {filename}: {e}")
            raise

        if self._unresolved_versions:
            # These are the rows that will carry an empty component_version and
            # therefore cannot match the same dependency parsed any other way.
            # Silence is what let the previous instance of this run for a month.
            logger.info(
                f"DependencyCheckParser: {self._unresolved_versions} dependency entr"
                f"{'y' if self._unresolved_versions == 1 else 'ies'} in {filename} carried "
                f"no PURL and no parseable version; their identity has no version component.")
        if self._renamed_from_file:
            # ADV-28-F1: not a diagnostic (nothing is lost), but a count a reader of the import log can check against
            # the findings whose name a reimport corrected.
            logger.info(
                f"[IMPORT] Dependency-Check: {self._renamed_from_file} dependency name(s) in {filename} taken from "
                f"the scanned file instead of the scanner's package id.")
        if tally.unrecognised:
            # Such a row reads as Info, and is no longer silent: "moderate" was
            # read as Info this way, unseen, until BUG-06. The line is the parser's
            # own, as BUG-06 wrote it, so the log that measures PARSE-05's C11 in
            # production reads the same before and after it.
            counts = ', '.join(f"{word!r}: {n}" for word, n in sorted(tally.unrecognised.items()))
            logger.warning("DependencyCheckParser: severity words in %r that no mapping recognises were read "
                           "as Info (%s).", filename, counts)
            tally.unrecognised.clear()
        return findings

    @staticmethod
    def _first_package_id(packages, where):
        """The first package's `id` (its Package URL), or None. A package or an id of another type is noted."""
        if not packages:
            return None
        first = packages[0]
        if not isinstance(first, dict):
            note_unreadable(f'{where}[0]', first, 'an object')
            return None
        package_id = first.get("id")
        if package_id is not None and not isinstance(package_id, str):
            note_unreadable(f'{where}[0].id', package_id, 'text')
            return None
        return package_id

    def _resolve_component(self, file_name: str, purl: str | None,
                           file_path: str = '') -> tuple[str, str, str, str]:
        """Derive (component_name, component_version, ecosystem, purl_namespace) for a dependency.

        fileName's format isn't consistent across Dependency-Check's own
        analyzers — sometimes it's a bare package name ("hono"), sometimes
        "name:version" ("reportlab:4.5.1"), sometimes an archive whose version
        is in the filename ("tomcat-embed-core-11.0.24.jar"), sometimes a file
        extracted from an archive ("app.ear: dom4j-2.1.1.jar", see
        `resolve_embedded_component`), depending on which analyzer matched it.
        The report's own Package URL identifier (packages[].id in JSON,
        identifiers/package/id in XML — "pkg:pypi/reportlab@4.5.1") reliably
        separates the two, so prefer that.

        Getting this wrong is not cosmetic: Dependency-Check's dedup identity is
        component_name + component_version + cve, so a name with the version
        baked into it never matches the same dependency parsed any other way.
        The upgraded copy is recorded as a new finding and the old one is never
        closed — for as long as the row exists.
        """
        if purl:
            parsed = parse_purl(purl)
            if parsed:
                ecosystem = _PURL_TYPE_TO_ECOSYSTEM.get(parsed['type'], '')
                name, version = parsed['name'], parsed['version']
                if parsed['type'] == 'maven':
                    # ADV-28-F1: Dependency-Check writes the purl of the first artifact it matched in a group and
                    # version on every jar of it. The scanned jar's own artifact id beats it; the purl still gives
                    # the group (the collapse stays inside one group, ADV-28 part 1).
                    renamed = scanned_artifact(file_name, name, version or '')
                    if renamed is not None:
                        name, version = renamed
                        self._renamed_from_file += 1
                return name, version, ecosystem, parsed['namespace']

        # Before "name:version": an embedded name has colons too, and splitting
        # it at the last one made the outer archive the component (PARSE-07).
        embedded = resolve_embedded_component(file_name, file_path)
        if embedded is not None:
            name, version = embedded
            if not version:
                self._unresolved_versions += 1
            return name, version, '', ''

        if ':' in file_name:
            name, _, version = file_name.rpartition(':')
            if name and version:
                return name, version, '', ''

        name, version = split_archive_name(file_name)
        if version:
            return name, version, '', ''

        # Nothing here identifies a version. Staying as we are is the honest
        # outcome — a guessed version would be worse than an absent one, since
        # it would key a real identity off a fabricated value — but it is also
        # the shape that produced this whole defect, so it is counted rather
        # than passed over in silence.
        self._unresolved_versions += 1
        return file_name, '', '', ''


# ---------------------------------------------------------------------------
# CVP-04: the CVE-level data in a Dependency-Check report
# ---------------------------------------------------------------------------

#: Dependency-Check spells CVSS metrics out; a vector is built from them.
_V3_METRICS = (('AV', 'attackVector'), ('AC', 'attackComplexity'), ('PR', 'privilegesRequired'),
               ('UI', 'userInteraction'), ('S', 'scope'), ('C', 'confidentialityImpact'),
               ('I', 'integrityImpact'), ('A', 'availabilityImpact'))
_V2_METRICS = (('AV', 'accessVector'), ('AC', 'accessComplexity'), ('Au', ('authentication', 'authenticationr')),
               ('C', 'confidentialityImpact'), ('I', 'integrityImpact'), ('A', 'availabilityImpact'))
_METRIC_VALUES = {
    'NETWORK': 'N', 'ADJACENT_NETWORK': 'A', 'ADJACENT': 'A', 'LOCAL': 'L', 'PHYSICAL': 'P',
    'LOW': 'L', 'HIGH': 'H', 'MEDIUM': 'M', 'NONE': 'N', 'REQUIRED': 'R', 'UNCHANGED': 'U', 'CHANGED': 'C',
    'SINGLE': 'S', 'MULTIPLE': 'M', 'PARTIAL': 'P', 'COMPLETE': 'C',
}


def _metric(data, key):
    keys = key if isinstance(key, tuple) else (key,)
    for k in keys:
        value = data.get(k)
        if value not in (None, ''):
            return _METRIC_VALUES.get(str(value).strip().upper())
    return None


def _vector(data, metrics, prefix):
    parts = []
    for short, key in metrics:
        value = _metric(data, key)
        if value is None:
            return ''
        parts.append(f"{short}:{value}")
    return prefix + '/'.join(parts)


def _cve_record_payload(name, *, description, source, cvss, cwes, references, present=()):
    """`present` names the fields the report carried (FREV-01 D2): they replace the stored value even when empty.

    `extra` (the description provider) travels with the description: a report that sends a description without a
    provider must not leave an earlier "nvd" label on it.
    """
    from services.parsers.cve_payload import keep_present
    if not name.startswith("CVE-"):
        return None
    provider = (source or '').strip().lower()
    present = set(present)
    if 'description' in present:
        present.add('extra')
    return keep_present({
        'cve': name,
        'source': 'dependency_check',
        'description': (description or '').strip(),
        'cvss': cvss,
        'cwe_ids': cwes,
        'reference_links': references,
        # Dependency-Check states whose record it read ("NVD", "OSSINDEX", ...);
        # NVD text ranks first (CVP-00 decision 6).
        'extra': {'description_provider': provider} if provider else None,
    }, present)


#: Text values of a Dependency-Check CVSS block, for `_cvss_entries`.
_CVSS_TEXT_KEYS = ('vectorString', 'baseSeverity', 'severity', 'source')


def _cvss_entries(v3, v4, v2, *, score_key3='baseScore', score_key2='score', where=''):
    from services.parsers.cve_payload import cvss_entry, provider_from_nvd_source
    v3, v4, v2 = (without_wrong_types(block, f'{where}.{name}', text=_CVSS_TEXT_KEYS) if isinstance(block, dict)
                  else block for block, name in ((v3, 'cvssv3'), (v4, 'cvssv4'), (v2, 'cvssv2')))
    out = []
    if isinstance(v4, dict):
        entry = cvss_entry(version=v4.get('version') or '4.0', score=v4.get('baseScore'),
                           vector=v4.get('vectorString') or '', provider=provider_from_nvd_source(v4.get('source')),
                           severity=v4.get('baseSeverity') or '')
        if entry:
            out.append(entry)
    if isinstance(v3, dict):
        version = str(v3.get('version') or '3.1')
        vector = v3.get('vectorString') or _vector(v3, _V3_METRICS, f"CVSS:{version}/")
        entry = cvss_entry(version=version, score=v3.get(score_key3), vector=vector,
                           provider=provider_from_nvd_source(v3.get('source')), severity=v3.get('baseSeverity') or '')
        if entry:
            out.append(entry)
    if isinstance(v2, dict):
        vector = v2.get('vectorString') or _vector(v2, _V2_METRICS, '')
        entry = cvss_entry(version=v2.get('version') or '2.0', score=v2.get(score_key2), vector=vector,
                           provider=provider_from_nvd_source(v2.get('source')), severity=v2.get('severity') or '')
        if entry:
            out.append(entry)
    return out


def _references(items):
    from services.parsers.cve_payload import reference
    out = []
    for item in items or []:
        url = item.get('url') if isinstance(item, dict) else None
        # "name" carries NVD's reference tags, comma-separated.
        tags = [t.strip() for t in str(item.get('name') or '').split(',')] if isinstance(item, dict) else []
        ref = reference(url, tags=tags)
        if ref and ref['url'] not in {r['url'] for r in out}:
            out.append(ref)
    return out


def _cve_record_json(vuln, name, where=''):
    from services.parsers.cve_payload import cwe_ids
    return _cve_record_payload(
        name, description=vuln.get("description", ""), source=vuln.get("source", ""),
        cvss=_cvss_entries(vuln.get("cvssv3"), vuln.get("cvssv4"), vuln.get("cvssv2"), where=where),
        cwes=cwe_ids(vuln.get("cwes")), references=_references(vuln.get("references")),
        present=_present_json(vuln))


def _present_json(vuln):
    """The CVE record fields a Dependency-Check JSON vulnerability entry carries (FREV-01 D2)."""
    from services.parsers.cve_payload import cwe_list_stated
    present = set()
    if isinstance(vuln.get("description"), str):
        present.add('description')
    if any(isinstance(vuln.get(key), dict) for key in ("cvssv3", "cvssv4", "cvssv2")):
        present.add('cvss')
    if cwe_list_stated(vuln.get("cwes")):
        present.add('cwe_ids')
    if isinstance(vuln.get("references"), list):
        present.add('reference_links')
    return present


def _xml_block(vuln, tag):
    elem = vuln.find(tag)
    if elem is None:
        return None
    return {child.tag: (child.text or '').strip() for child in elem}


def _cve_record_xml(vuln, name):
    from services.parsers.cve_payload import cwe_ids
    cwes = [c.text for c in vuln.findall("./cwes/cwe")] + [c for c in [vuln.findtext("cwe")] if c]
    references = [{child.tag: (child.text or '').strip() for child in ref} for ref in vuln.findall("./references/reference")]
    return _cve_record_payload(
        # CPE-02 part 2: Dependency-Check writes the source as an attribute (`<vulnerability source="NVD">`, required
        # by its 4.x schema); reading only a `<source>` child left every XML import without a description provider.
        name, description=vuln.findtext("description", ""), source=_xml_vulnerability_source(vuln) or "",
        cvss=_cvss_entries(_xml_block(vuln, "cvssV3"), _xml_block(vuln, "cvssV4"), _xml_block(vuln, "cvssV2")),
        cwes=cwe_ids(cwes), references=_references(references),
        present=_present_xml(vuln))


def _present_xml(vuln):
    """The CVE record fields a Dependency-Check XML `<vulnerability>` carries (FREV-01 D2): its element exists (for
    the CWEs, and states something readable: `cwe_list_stated`)."""
    from services.parsers.cve_payload import cwe_list_stated
    present = set()
    if vuln.find("description") is not None:
        present.add('description')
    if any(vuln.find(tag) is not None for tag in ("cvssV3", "cvssV4", "cvssV2")):
        present.add('cvss')
    if vuln.find("cwes") is not None or vuln.find("cwe") is not None:
        raw = [c.text for c in vuln.findall("./cwes/cwe")] + [c for c in [vuln.findtext("cwe")] if c]
        if cwe_list_stated(raw):
            present.add('cwe_ids')
    if vuln.find("references") is not None:
        present.add('reference_links')
    return present



# ---------------------------------------------------------------------------
# CPE-02: how Dependency-Check matched a vulnerability to a dependency
# ---------------------------------------------------------------------------
#
# Plan: internal plan CPE-02, §1. Read into `ParsedFinding.scanner_evidence`, which no
# hash, dedup field, tag or title reads (tests/parser_identity_lock.py, NOT_LOCKED_FIELDS). The reading below never
# calls note_unreadable, note_missing or without_wrong_types: each of those makes the report incomplete
# (scan_complete=None), and evidence that cannot be read is simply left out. Lists are sorted (Dependency-Check keeps
# vulnerableSoftware in a HashSet, so its order means nothing) and capped.

EVIDENCE_VERSION = 1
MAX_DEPENDENCY_CPES = 10
MAX_PURLS = 5
MAX_MATCHED = 3
MAX_REPO_HINTS = 3
MAX_OSSINDEX_OTHER = 3
MAX_CVE_MATCHES = 200
MAX_CVE_PRODUCTS = 50
BOUND_KEYS = ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding')
_CONFIDENCE_ORDER = {'HIGHEST': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
#: Evidence sources whose values may name the dependency's own repository (`pom` url/scm, the jar manifest). A hint
#: only: shown, never taken as the package's declared repository (plan §1, `repo_hints`).
_REPO_HINT_SOURCES = ('pom', 'manifest')
_HEX = re.compile(r'^[0-9a-f]+$')


def _text(value):
    """`value` stripped when it is text, else None."""
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return None


def _confidence(value):
    value = _text(value)
    return value.upper() if value else None


def _is_true(value) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == 'true')


def _dicts(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _cpe_item(raw, confidence):
    from services.parsers.cpe import parse_cpe, is_synthetic
    fields = parse_cpe(raw)
    if fields is None:
        return None
    item = {'cpe': raw.strip(), 'vendor': fields['vendor'], 'product': fields['product'],
            'version': fields['version'], 'part': fields['part']}
    if confidence:
        item['confidence'] = confidence
    if is_synthetic(fields):
        item['synthetic'] = True
    return item


def _sorted_unique(items, key):
    seen, out = set(), []
    for item in sorted(items, key=key):
        marker = repr(sorted(item.items())) if isinstance(item, dict) else item
        if marker not in seen:
            seen.add(marker)
            out.append(item)
    return out


def _by_confidence(item):
    return (_CONFIDENCE_ORDER.get(item.get('confidence') or '', 9), item.get('cpe') or item.get('id') or '')


def _digests(sha1, sha256):
    out = {}
    for key, value, length in (('sha1', sha1, 40), ('sha256', sha256, 64)):
        value = (_text(value) or '').lower()
        if len(value) == length and _HEX.match(value):
            out[key] = value
    return out


def _repo_hints(evidence):
    """Repository URLs among (source, name, value) evidence, as `host/org/repo`, sorted and capped."""
    from services.parsers.cpe import repo_url
    hints = set()
    for source, _name, value in evidence:
        if (source or '').strip().lower() in _REPO_HINT_SOURCES:
            repo = repo_url(value)
            if repo:
                hints.add(repo)
    return sorted(hints)[:MAX_REPO_HINTS]


def _dependency_part(cpes, purls, evidence, digests):
    cpes = _sorted_unique([c for c in cpes if c], key=_by_confidence)
    purls = _sorted_unique(purls, key=_by_confidence)
    return {'dependency_cpes': cpes[:MAX_DEPENDENCY_CPES], 'purls': purls[:MAX_PURLS],
            'repo_hints': _repo_hints(evidence), 'file_digests': digests}


def dependency_evidence_json(dep):
    """The dependency-level evidence of a JSON report's dependency entry (its CPEs, purls, repository hints, digests)."""
    cpes = [_cpe_item(_text(item.get('id')), _confidence(item.get('confidence')))
            for item in _dicts(dep.get('vulnerabilityIds')) if _text(item.get('id'))]
    purls = [{'id': _text(item.get('id')), **({'confidence': _confidence(item.get('confidence'))}
                                              if _confidence(item.get('confidence')) else {})}
             for item in _dicts(dep.get('packages')) if _text(item.get('id'))]
    evidence = []
    collected = dep.get('evidenceCollected')
    if isinstance(collected, dict):
        for entries in collected.values():
            evidence.extend((_text(e.get('source')), _text(e.get('name')), _text(e.get('value')))
                            for e in _dicts(entries))
    return _dependency_part(cpes, purls, evidence, _digests(dep.get('sha1'), dep.get('sha256')))


def dependency_evidence_xml(dep):
    """The same for an XML report's `<dependency>` (namespaces already stripped).

    CPEs come from `identifiers//vulnerabilityIds/id` and the old schema's `identifier[@type='cpe']/name` (a CPE 2.2
    URI); `suppressedVulnerabilityIds` are not read. Digests are the dependency's own `<sha1>`/`<sha256>`, not those of
    its related dependencies.
    """
    cpes, purls = [], []
    identifiers = dep.find('identifiers')
    if identifiers is not None:
        for elem in identifiers.iter('vulnerabilityIds'):
            raw = _text(elem.findtext('id'))
            if raw:
                cpes.append(_cpe_item(raw, _confidence(elem.get('confidence'))))
        for elem in identifiers.iter('identifier'):
            if (elem.get('type') or '').strip().lower() == 'cpe':
                raw = _text(elem.findtext('name'))
                if raw:
                    cpes.append(_cpe_item(raw, _confidence(elem.get('confidence'))))
        for elem in identifiers.iter('package'):
            raw = _text(elem.findtext('id'))
            if raw:
                confidence = _confidence(elem.get('confidence'))
                purls.append({'id': raw, **({'confidence': confidence} if confidence else {})})
    evidence = []
    collected = dep.find('evidenceCollected')
    if collected is not None:
        evidence = [(_text(e.findtext('source')), _text(e.findtext('name')), _text(e.findtext('value')))
                    for e in collected.iter('evidence')]
    return _dependency_part(cpes, purls, evidence, _digests(dep.findtext('sha1'), dep.findtext('sha256')))


def _software_entry(criteria, attributes):
    """A vulnerableSoftware entry: the parsed CPE with its four bounds, or None when the CPE cannot be read.

    The old schema's `allPreviousVersion='true'` reads as `versionEndIncluding` the CPE's own version.
    """
    from services.parsers.cpe import parse_cpe, is_synthetic
    criteria = _text(criteria)
    fields = parse_cpe(criteria)
    if fields is None:
        return None
    entry = {'cpe': criteria, 'part': fields['part'], 'vendor': fields['vendor'], 'product': fields['product'],
             'version': fields['version']}
    for key in BOUND_KEYS:
        value = _text(attributes.get(key))
        if value:
            entry[key] = value
    if _is_true(attributes.get('allPreviousVersion')) and 'versionEndIncluding' not in entry \
            and fields['version'] not in ('*', '-', ''):
        entry['versionEndIncluding'] = fields['version']
    if is_synthetic(fields):
        entry['synthetic'] = True
    if (_text(attributes.get('vulnerable')) or '').lower() == 'false':
        entry['vulnerable'] = False
    entry['_matched'] = _is_true(attributes.get('vulnerabilityIdMatched'))
    return entry


def _software_json(vuln):
    out = []
    for item in _dicts(vuln.get('vulnerableSoftware')):
        software = item.get('software')
        if isinstance(software, dict):
            entry = _software_entry(software.get('id'), software)
            if entry:
                out.append(entry)
    return out


def _software_xml(vuln):
    out = []
    container = vuln.find('vulnerableSoftware')
    if container is None:
        return out
    for elem in container.findall('software'):
        entry = _software_entry(elem.text, elem.attrib)
        if entry:
            out.append(entry)
    return out


def _entry_key(entry):
    return (entry.get('vendor', ''), entry.get('product', ''), entry.get('version', ''),
            tuple(entry.get(k, '') for k in BOUND_KEYS), entry.get('cpe', ''))


def _cve_matches(name, entries):
    """The CVE's application entries as this report states them (NVD source only): vulnerable, not synthetic,
    part `a`; sorted, at most MAX_CVE_MATCHES with `truncated`; the distinct products, at most MAX_CVE_PRODUCTS, and
    how many there are. Kept apart from the finding by the import (Parça 3), for `n_nvd_cve`'s scanner fallback."""
    from services.parsers.cpe import vendor_product
    apps = [{k: v for k, v in e.items() if k not in ('_matched', 'part')}
            for e in entries if e['part'] == 'a' and not e.get('synthetic') and e.get('vulnerable') is not False]
    apps = _sorted_unique(apps, key=_entry_key)
    products = sorted({vendor_product(e) for e in apps})
    return {'cve': name, 'entries': apps[:MAX_CVE_MATCHES], 'truncated': len(apps) > MAX_CVE_MATCHES,
            'products': products[:MAX_CVE_PRODUCTS], 'product_count': len(products)}


def _ossindex_claims(references, identity):
    """(claim, others) from the OSS Index references' `component-type`/`component-name` parameters.

    A claim names the finding's own package (`identity`: ecosystem, namespace, name from its purl); a component that
    names another package goes to `others`, shown only. The reference existing is no claim by itself.
    """
    from urllib.parse import parse_qs, urlsplit
    from .base import _PURL_TYPE_TO_ECOSYSTEM
    claim, others = None, set()
    ecosystem, namespace, package = identity
    own = None
    if ecosystem and package:
        own = (ecosystem, _normal_package(ecosystem, f'{namespace}/{package}' if namespace else package))
    for ref in references:
        if (ref.get('source') or '').strip().upper() != 'OSSINDEX':
            continue
        url = _text(ref.get('url'))
        if not url:
            continue
        try:
            params = parse_qs(urlsplit(url).query)
        except ValueError:
            continue
        ctype = _text((params.get('component-type') or [''])[0])
        cname = _text((params.get('component-name') or [''])[0])
        if not ctype or not cname:
            continue
        ctype = ctype.lower()
        c_ecosystem = _PURL_TYPE_TO_ECOSYSTEM.get(ctype, ctype)
        if own and (c_ecosystem, _normal_package(c_ecosystem, cname)) == own:
            claim = {'type': ctype, 'name': cname}
        else:
            others.add((ctype, cname))
    other_list = [{'type': t, 'name': n} for t, n in sorted(others)][:MAX_OSSINDEX_OTHER]
    return claim, other_list


def _normal_package(ecosystem, name):
    """The one spelling of a package name to compare identities by: PEP 503 for PyPI, lower case elsewhere. An
    identity comparison (the same package), never a similarity measure."""
    name = name.strip().lower()
    if ecosystem == 'pypi':
        # A requirement's PEP 508 extras stay in Dependency-Check's purl (`googleapis-common-protos[grpc]`); the
        # OSS Index claim names the project.
        from services.advisory_ecosystems import without_extras
        return re.sub(r'[-_.]+', '-', without_extras(name))
    return name


def finding_evidence(dependency, *, name, source, software, references, identity):
    """`ParsedFinding.scanner_evidence` for one vulnerability of one dependency (EVIDENCE_VERSION 1).

    `source` is the vulnerability's source as written (`NVD`, `OSSINDEX`, …) or None when the report does not say
    (the old schema): unknown, which the CPE check may evaluate but never refute on.
    """
    source = (_text(source) or '').upper() or None
    matched = _sorted_unique([{k: v for k, v in e.items() if k != '_matched'} for e in software if e['_matched']],
                             key=_entry_key)
    evidence = {'v': EVIDENCE_VERSION, 'vuln_source': source, **dependency,
                'matched': matched[:MAX_MATCHED], 'matched_known': bool(matched)}
    if not evidence['file_digests']:
        del evidence['file_digests']
    claim, others = _ossindex_claims(references, identity)
    if claim:
        evidence['ossindex_claim'] = claim
    if others:
        evidence['ossindex_other'] = others
    if source == 'NVD' and isinstance(name, str) and name.startswith('CVE-'):
        evidence['cve_matches'] = _cve_matches(name, software)
    return evidence


def safe_evidence(build, *args, **kwargs):
    """`build(*args, **kwargs)`, or None when the evidence cannot be read: evidence never fails an import."""
    try:
        return build(*args, **kwargs)
    except Exception as exc:   # noqa: BLE001 — evidence is optional; the finding itself is read as before
        logger.debug('Dependency-Check evidence left out: %s', type(exc).__name__)
        return None


def _xml_vulnerability_source(vuln):
    """The `source` of an XML `<vulnerability>`: its attribute, else a `<source>` child; None when neither says."""
    return _text(vuln.get('source')) or _text(vuln.findtext('source'))


def _xml_references(vuln):
    return [{child.tag: (child.text or '').strip() for child in ref} for ref in vuln.findall('./references/reference')]


def _json_finding_evidence(dep_evidence, vuln, name, identity):
    return finding_evidence(dep_evidence, name=name, source=vuln.get('source'), software=_software_json(vuln),
                            references=_dicts(vuln.get('references')), identity=identity)


def _xml_finding_evidence(dep_evidence, vuln, name, identity):
    return finding_evidence(dep_evidence, name=name, source=_xml_vulnerability_source(vuln),
                            software=_software_xml(vuln), references=_xml_references(vuln), identity=identity)


# -- what the import stores (CPE-02 part 3) ---------------------------------------------------------------------------

#: Keys of `scanner_evidence` that describe the CVE, not this finding: the import keeps them off the finding row.
CVE_LEVEL_KEYS = ('cve_matches',)
#: At most this many distinct file digests when several rows of one import land on one finding (`file_digests_all`).
MAX_FILE_DIGESTS = 5
_LIST_ORDER = {
    'dependency_cpes': (_by_confidence, MAX_DEPENDENCY_CPES),
    'purls': (_by_confidence, MAX_PURLS),
    'matched': (_entry_key, MAX_MATCHED),
    'repo_hints': (None, MAX_REPO_HINTS),
    'ossindex_other': (lambda item: (item.get('type', ''), item.get('name', '')), MAX_OSSINDEX_OTHER),
}


#: The lists `finding_evidence` always writes, empty or not.
_ALWAYS_LISTED = ('dependency_cpes', 'purls', 'matched', 'repo_hints')


def evidence_for_storage(evidence):
    """A copy of `evidence` without its CVE-level keys, or None when there is nothing a finding can store."""
    if not isinstance(evidence, dict):
        return None
    return {k: copy.deepcopy(v) for k, v in evidence.items() if k not in CVE_LEVEL_KEYS}


def _digest_set(evidence):
    out = []
    for digests in [evidence.get('file_digests')] + list(evidence.get('file_digests_all') or []):
        if isinstance(digests, dict) and digests and digests not in out:
            out.append(digests)
    return out


def merge_evidence(first, second):
    """One finding's evidence from two rows of the same import (stored form, `evidence_for_storage`).

    Lists are joined, sorted and capped as the parser does. A `vuln_source` the rows disagree on is None (unknown,
    which never refutes). Different file digests are all kept, in `file_digests_all`: the rows are different files,
    and a check that compares digests must see each. An OSS Index claim from either row stays (it supports the match;
    keeping it is the cautious side).
    """
    if not isinstance(first, dict):
        return second
    if not isinstance(second, dict):
        return first
    merged = dict(first)
    for key, value in second.items():
        if key not in merged:
            merged[key] = value
    merged['v'] = max(first.get('v') or 0, second.get('v') or 0)
    if first.get('vuln_source') != second.get('vuln_source'):
        merged['vuln_source'] = None
    for key, (order, cap) in _LIST_ORDER.items():
        items = list(first.get(key) or []) + list(second.get(key) or [])
        if not items:
            if key in _ALWAYS_LISTED:
                merged[key] = []
            else:
                merged.pop(key, None)
            continue
        if order is None:
            merged[key] = sorted(set(items))[:cap]
        else:
            merged[key] = _sorted_unique(items, key=order)[:cap]
    merged['matched_known'] = bool(merged['matched'])
    claims = sorted((c for c in (first.get('ossindex_claim'), second.get('ossindex_claim')) if c),
                    key=lambda c: (c.get('type', ''), c.get('name', '')))
    if claims:
        merged['ossindex_claim'] = claims[0]
    digests = _digest_set(first) + [d for d in _digest_set(second) if d not in _digest_set(first)]
    digests = sorted(digests, key=lambda d: (d.get('sha256', ''), d.get('sha1', '')))
    merged.pop('file_digests', None)
    merged.pop('file_digests_all', None)
    if digests:
        merged['file_digests'] = digests[0]
        if len(digests) > 1:
            merged['file_digests_all'] = digests[:MAX_FILE_DIGESTS]
    return merged
