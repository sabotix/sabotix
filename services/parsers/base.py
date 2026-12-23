from dataclasses import dataclass, field
from abc import ABC, abstractmethod
from contextlib import contextmanager
from contextvars import ContextVar
import logging
import math
import re
from urllib.parse import unquote

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Scan classes: what a report's findings are ABOUT
# ---------------------------------------------------------------------------
# A scanner run is scoped to one or more classes of result. Trivy is why this
# exists: one tool scans five unrelated things, and `--scanners license`
# produces a report that describes licences and nothing else. "Findings this
# report did not mention are gone" is only sound *within the classes the report
# actually scanned* — otherwise a licence-only run reads as "no vulnerabilities
# any more" and mitigates every open vulnerability in the stream.
CLASS_VULNERABILITY = 'vulnerability'
CLASS_LICENSE = 'license'
CLASS_SECRET = 'secret'
CLASS_MISCONFIGURATION = 'misconfiguration'

#: (class, tag) a stored finding carries to name its scan class. The parsers
#: write these tags, and import-time classification reads them, so a finding's
#: class is the same fact read from either direction.
_CLASS_TAGS = (
    (CLASS_LICENSE, 'license'),
    (CLASS_SECRET, 'secret'),
    (CLASS_MISCONFIGURATION, 'misconfig'),
)


def scan_class_from_tags(tags):
    """The scan class a stored finding belongs to, read from its own tags.

    Defaults to `vulnerability`: a package/OS finding from a scanner that tags
    nothing beyond its own name is still a vulnerability, and that is the only
    class the parsers other than Trivy produce.
    """
    lowered = {str(tag).strip().lower() for tag in (tags or [])}
    for class_name, tag in _CLASS_TAGS:
        if tag in lowered:
            return class_name
    return CLASS_VULNERABILITY


#: `coverage` key a `describe_report` implementation uses to declare which scan
#: classes its report describes. Carried inside `coverage` rather than as a fifth
#: return value so the long-standing 4-tuple contract — and every parser written
#: against it — stays intact.
COVERAGE_SCANNED_CLASSES = 'scanned_classes'

#: `coverage` key a DAST `describe_report` uses to hand over the URLs its report says the run visited (DAST-03). It is
#: lifted out of `coverage` into `ScanParseResult.visited_urls`, so the list itself never travels in `coverage`.
COVERAGE_VISITED_URLS = 'visited_urls'

#: A pipeline's own declaration of which scanners it ran, mapped to our classes.
#: Trivy's `--scanners` words come first because that is what a CI job already
#: has in hand to send. `rbac` is `trivy k8s`'s own scanner (its default is
#: `vuln,misconfig,secret,rbac`); its results are misconfigurations of Roles and
#: ClusterRoles, so it names that class (PARSE-12).
_DECLARED_SCOPE_TOKENS = {
    'vuln': CLASS_VULNERABILITY,
    'vulnerability': CLASS_VULNERABILITY,
    'license': CLASS_LICENSE,
    'licence': CLASS_LICENSE,
    'secret': CLASS_SECRET,
    'config': CLASS_MISCONFIGURATION,
    'misconfig': CLASS_MISCONFIGURATION,
    'misconfiguration': CLASS_MISCONFIGURATION,
    'rbac': CLASS_MISCONFIGURATION,
}


def scan_scope_from_declaration(value):
    """Normalize a caller-declared scanner scope into a set of scan classes.

    This is the *trusted* half of the close-old contract. A Trivy report cannot
    state which scanners ran: the finding arrays are `omitempty`, so a clean
    vulnerability scan and a licence-only scan are both "no Vulnerabilities
    key", and a licence run with `--list-all-pkgs` even carries `Packages`. The
    job knows; the file does not. So the caller may declare it.

    ``value`` may be a string (``"vuln,license"``), a list, or ``None``.

    Returns ``None`` when the caller declared nothing — "said nothing", which
    leaves the report's own evidence as the only authority. Otherwise a
    frozenset of classes: empty means the declaration named no class we
    recognize, which closes nothing rather than everything.
    """
    if value is None:
        return None
    if isinstance(value, str):
        tokens = [token for token in re.split(r'[,\s]+', value) if token]
    else:
        tokens = [str(token) for token in value if str(token).strip()]
    if not tokens:
        return frozenset()

    classes = set()
    for token in tokens:
        mapped = _DECLARED_SCOPE_TOKENS.get(token.strip().lower())
        if mapped is None:
            # Ignored, never guessed at. A typo in a CI job must narrow what is
            # closed, not widen it — and it must be visible in the log rather
            # than silently reading as "no scope was declared".
            logger.warning(
                "Declared scan scope token %r is not recognized — ignoring it; "
                "a typo here closes fewer classes, never more", token)
            continue
        classes.add(mapped)
    return frozenset(classes)


def _scanned_classes_from_coverage(coverage):
    """Lift a parser's declared scan classes out of `coverage`; None if silent."""
    declared = (coverage or {}).get(COVERAGE_SCANNED_CLASSES)
    if declared is None:
        return None
    return frozenset(declared)


@dataclass
class ParsedFinding:
    title: str
    severity: str          # Critical / High / Medium / Low / Info
    description: str
    mitigation: str = ""
    steps_to_reproduce: str = ""
    refs: str = ""
    component_name: str = ""
    component_version: str = ""
    file_path: str = ""
    line: int | None = None
    cve: str = ""
    # ADV-12: the scanner's GitHub advisory id when it reported the vulnerability under one (`GHSA-…`, canonical form
    # via advisory_identity.normalize_ghsa_id). Import resolves a CVE from it only while `cve` is empty; not dedup.
    advisory_id: str = ""
    cwe: str = ""
    cvssv3_score: float | None = None
    unique_id_from_tool: str = ""
    tags: list[str] = field(default_factory=list)
    ecosystem: str = ""       # canonical OSV name ('pypi','npm','maven','nuget','go',...)|'' (unknown)
    purl_namespace: str = ""  # maven group id, npm scope, etc.
    # Where a DAST finding was observed. A web scanner reports the same rule
    # against every request it fires, so the rule alone is not the finding's
    # identity — the request is. These are separate fields rather than prose in
    # the description because dedup has to read them.
    endpoint_method: str = ""  # HTTP method, e.g. 'POST'
    endpoint_param: str = ""   # the parameter the alert fired on
    # License findings only (Trivy `--scanners license`). Trivy states the
    # licence's own category and how confident it is, which is better evidence
    # than re-deriving a category from the licence name in a template.
    license_category: str = ""
    # The licence's own name as Trivy writes it (LIC-01), matched against the organisation's policy.
    license_name: str = ""
    license_confidence: float | None = None
    # DAST request/evidence fields. Stored as structured data so templates do
    # not scrape the prose description and reimports can refresh the evidence.
    dast_evidence: dict | None = None
    # The scanner's own per-finding confirmation (Trufflehog `Verified`: the
    # credential was checked live). None when the scanner makes no such claim.
    verified: bool | None = None
    # CVP-04: what the report says about the CVE itself (dates, every CVSS with
    # its vector, CWE ids, references), for n_cve_source_record. Separate from
    # the finding's own columns, which it never changes; not part of dedup.
    # Only known scanner parsers set it (see services/parsers/cve_payload.py).
    cve_record: dict | None = None
    # BUG-06: the scanner's own severity word, and — only when a parser's mapping
    # was corrected for that word — the severity the old mapping produced. The
    # import reads the second to tell "we misread it before" from a real rescore:
    # a stored severity equal to it is our correction, not the scanner's change.
    scanner_severity: str = ""
    previous_mapping_severity: str = ""
    # SAST-05: the line-independent identity of a SAST finding (`sast_common.sast_identity`), or "" when the report
    # does not carry the flagged line's text. Import uses it only when the tool's id and the hash find nothing.
    sast_identity: str = ""
    # PARSE-08: the tool's own suppression of this result, or None when it states none. Set by the SARIF parser
    # (`suppressions`) and, in part 2, by Gosec (`#nosec`, `suppressions`), Semgrep JSON (`is_ignored`) and Checkov
    # (`skipped_checks`). `{'state': 'suppressed'|'under_review'|'rejected'|'unrecognised', 'kinds', 'statuses',
    # 'justification', 'guid'}`; build it with `sarif.suppression_of`. State, not identity: no hash or dedup field
    # reads it, and a suppressed result gets the identity it has when it is not suppressed.
    suppression: dict | None = None
    # ADV-23: an OS package's distribution and release (`os_identity.normalize_family`/`normalize_release`), '' when
    # the report does not say or the package is a library. State, not identity.
    os_family: str = ""
    os_release: str = ""
    # ADV-23: the distribution's own fix status (`os_identity.VENDOR_FIX_STATUSES`). None: this parser never states
    # one (a reimport leaves the stored value alone). '': the parser reads statuses and this report states none for
    # the finding (a reimport clears the stored value). State, not identity.
    vendor_fix_status: str | None = None
    # CPE-02: how the scanner matched this vulnerability to this package (Dependency-Check: its CPEs and their
    # confidence, the NVD entries it matched, the vulnerability's source, an OSS Index claim, file digests; and, under
    # `cve_matches`, the CVE's NVD application entries, which the import keeps apart). Fortify: `{'fortify': {...}}`,
    # the inputs of its Priority Order and its InstanceSeverity (fortify-severity-priority). Evidence only: no hash,
    # dedup field, tag or title reads it, and an unreadable part is left out without touching `scan_complete`.
    scanner_evidence: dict | None = None

    def __post_init__(self):
        # CVSS-FINITE: whatever parser built the finding, a CVSS score that is NaN, infinite or outside 0..10 is
        # not stored. Trivy and Dependency-Check clean theirs earlier, under the report's own path; this is the net
        # for every other parser. A value that is no number at all is left to the parser that set it.
        score = self.cvssv3_score
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            self.cvssv3_score = cvss_score_value(score, 'cvssv3_score')


#: `scanner_evidence` keys under which one scanner keeps its own evidence (`{'fortify': {...}}`). Dependency-Check's
#: CPE-02 evidence is the one flat dict; it is merged by `owasp_dep_check.merge_evidence`, whose list and digest
#: branches are written for its keys only. A namespaced dict describes one row's rating, so two rows of one import on
#: one finding are not merged: the import keeps the evidence of the row whose severity the finding takes.
NAMESPACED_EVIDENCE_KEYS = frozenset({'fortify'})


def report_line_number(value):
    """A line number out of a report's text or number: the int, or None when it is not a plain run of at most nine
    digits. `str.isdigit()` is not enough: `int()` raises ValueError on more than 4300 digits and on digits such as
    "\u00b2" that `isdigit()` accepts (PARSE-DIGITS)."""
    text = str(value) if value else ''
    return int(text) if text.isdecimal() and len(text) <= 9 else None


def is_namespaced_evidence(evidence) -> bool:
    """Whether `evidence` is kept under scanner keys (`NAMESPACED_EVIDENCE_KEYS`), not Dependency-Check's flat dict."""
    return isinstance(evidence, dict) and bool(evidence) and set(evidence) <= NAMESPACED_EVIDENCE_KEYS


# Report-level status codes, reported alongside the findings.
SCAN_OK = 'ok'                          # well-formed, complete report
SCAN_FORMAT_INVALID = 'format_invalid'  # not this scanner's format at all
SCAN_INCOMPLETE = 'incomplete'          # this scanner's format, but the run did not finish
SCAN_UNKNOWN = 'unknown'                # the parser cannot vouch for either
SCAN_LEGACY = 'legacy'                  # imported before this contract existed;
                                        # succeeded, but never checked for completeness


@dataclass
class ScanParseResult:
    """What a parser knows about a report, not just what it found in one.

    An empty finding list is ambiguous on its own: a clean scan and a `{}`
    payload (or another scanner's JSON handed to the wrong parser) both parse to
    zero findings. Treating the second as the first is what lets a broken CI job
    silently close every open finding in a scan stream. So a parser reports
    *whether the report was even its own format* and *whether the run it
    describes finished*, separately from the findings.

    `format_valid` / `scan_complete` are tri-state: True, False, or None for "the
    parser cannot tell". None is not permission — see `may_close_old`.
    """
    findings: list = field(default_factory=list)
    format_valid: bool | None = None
    scan_complete: bool | None = None
    diagnostics: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    #: The scan classes this report authoritatively describes, when the parser
    #: can say. `None` means the parser makes no such claim (every parser except
    #: Trivy today) and the close-old step stays un-scoped, exactly as before.
    #: A non-empty set restricts closing to findings of those classes; an empty
    #: set is "this report named no classes", which also stays un-scoped —
    #: Trivy's `"Results": null` clean report is authoritative about the whole
    #: run, and narrowing it to nothing would silently stop closing on every
    #: real clean scan.
    scanned_classes: frozenset | None = None
    #: DAST-03: the URLs the report itself says the run visited, as written (GitLab DAST's `scan.scanned_resources`).
    #: `None` is "the report carries no such evidence", which is not the same as an empty list. The raw list is kept
    #: whatever the run's status; `dast_route_service.visit_evidence` uses it only when `may_close_old` holds.
    visited_urls: tuple | None = None
    #: MAL-01: every package the report says the scanned target has, vulnerable or not, as `(ecosystem, namespace,
    #: name, version)` tuples (`BaseScanParser.listed_components`). `None` is "this report lists no inventory" (every
    #: parser but Dependency-Check, CycloneDX and Trivy with `Packages`), which is not the same as an empty list. Kept
    #: only for a report of the parser's own format read without a problem and not reported unfinished
    #: (`parse_report`): the malicious package check reads a package missing from it as gone.
    components: tuple | None = None

    @property
    def may_close_old(self) -> bool:
        """Whether this report has the authority to close findings it did not
        report. Only a report we positively know is well-formed AND complete
        does; unknown never does."""
        return self.format_valid is True and self.scan_complete is True

    @property
    def status(self) -> str:
        if self.format_valid is False:
            return SCAN_FORMAT_INVALID
        if self.scan_complete is False:
            return SCAN_INCOMPLETE
        if self.format_valid is None or self.scan_complete is None:
            return SCAN_UNKNOWN
        return SCAN_OK


class BaseScanParser(ABC):
    #: IAV-11: True for a parser that reads its findings' file paths through `sast_common.source_path` or
    #: `repository_relative_path`, so an upload's `source_root` is removed from them. Elsewhere the field changes
    #: nothing, and the v3 import says so in a warning.
    reads_source_paths = False

    @abstractmethod
    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        """Parse the input file object and return a list of ParsedFinding objects."""
        pass

    #: MAL-01: the most packages one report's inventory may list. Over it the report keeps no inventory at all (all or
    #: nothing: a cut list would read as packages gone). A code constant: nobody tunes it.
    MAX_LISTED_COMPONENTS = 50000

    def listed_components(self):
        """MAL-01: the packages the last `parse` saw listed, as `(ecosystem, namespace, name, version)` tuples, or None
        when this parser keeps no inventory. A parser that does sets `self._listed_components` (a list) in `parse`,
        through `note_listed_component`."""
        listed = getattr(self, '_listed_components', None)
        if not listed or getattr(self, '_listed_overflow', False):
            # An empty list is no inventory: a report that listed nothing (an analysis that examined nothing) cannot
            # show that any package is gone.
            return None
        return tuple(listed)

    def start_component_list(self):
        """MAL-01: begin the inventory of one `parse` (called at its start by a parser that keeps one)."""
        self._listed_components = []
        self._listed_seen = set()
        self._listed_overflow = False

    def note_listed_component(self, ecosystem, namespace, name, version):
        """MAL-01: one package the report lists. Only a package with a known ecosystem, a name and a version is kept;
        the inventory never fails a parse (a value of another type is skipped here, its finding reads it as before)."""
        listed = getattr(self, '_listed_components', None)
        if listed is None or self._listed_overflow:
            return
        try:
            entry = tuple(str(value or '').strip() for value in (ecosystem, namespace, name, version))
        except Exception:
            return
        if not (entry[0] and entry[2] and entry[3]) or entry in self._listed_seen:
            return
        if len(listed) >= self.MAX_LISTED_COMPONENTS:
            self._listed_overflow = True
            return
        self._listed_seen.add(entry)
        listed.append(entry)

    def describe_report(self, file_obj, filename: str):
        """(format_valid, scan_complete, diagnostics, coverage) for this report.

        The default is deliberately "I don't know", which denies close-old
        authority rather than assuming it. Every parser this app ships
        overrides it; the default exists so a parser added later fails closed
        instead of inheriting permission it was never audited for.
        """
        return None, None, [f"{type(self).__name__} does not report format validation"], {}

    def parse_report(self, file_obj, filename: str) -> ScanParseResult:
        """Validate first, then parse. A payload that is not this scanner's
        format is never parsed at all — there is nothing meaningful to read out
        of it, and parsing it would only produce a convincing-looking empty
        result."""
        try:
            file_obj.seek(0)
        except Exception:
            pass
        from .severity_words import not_collected
        with not_collected():   # PARSE-06: the parse below counts its words; validation must not as well
            format_valid, scan_complete, diagnostics, coverage = self.describe_report(file_obj, filename)
        try:
            file_obj.seek(0)
        except Exception:
            pass

        # Out of `coverage` before anything returns: coverage may be stored, a URL list must never be (DAST-03).
        visited = (coverage or {}).pop(COVERAGE_VISITED_URLS, None)
        if format_valid is False:
            return ScanParseResult(findings=[], format_valid=False, scan_complete=scan_complete,
                                   diagnostics=list(diagnostics), coverage=coverage)

        with collect_read_problems() as problems:
            findings = self.parse(file_obj, filename)
        diagnostics = list(diagnostics)
        if problems.count:
            # PARSE-09 part 1: a value the parse could not read was read as absent. The findings are kept, but
            # the report is no evidence of what is gone, so it closes nothing.
            diagnostics.append(problems.diagnostic())
            if scan_complete is True:
                scan_complete = None
        # What the parse has to say that does not touch completeness (`note_diagnostic`) follows.
        diagnostics.extend(problems.notes)
        # MAL-01: the inventory only from a report of this parser's format, read without a problem, and not reported
        # unfinished. A pure SBOM (no vulnerabilities, `scan_complete` None) still lists every package it has.
        components = None
        if format_valid is True and scan_complete is not False and not problems.count:
            try:
                components = self.listed_components()
            except Exception:
                logger.warning("%s: the component inventory of %r was not kept", type(self).__name__, filename,
                               exc_info=True)
                components = None
        return ScanParseResult(findings=findings, format_valid=format_valid,
                               scan_complete=scan_complete, diagnostics=diagnostics,
                               coverage=coverage,
                               scanned_classes=_scanned_classes_from_coverage(coverage),
                               visited_urls=tuple(visited) if visited is not None else None,
                               components=components)


# ---------------------------------------------------------------------------
# PARSE-09 part 1: values a parse could not read
# ---------------------------------------------------------------------------

#: How many unreadable values a diagnostic names; the rest are counted.
_PROBLEM_EXAMPLES = 3
#: How much of one example's path is shown; a report's own keys are part of it.
_PROBLEM_PATH_CHARS = 80
#: The most a `note_diagnostic` line shows. A caller bounds what it puts into the line; this is the net under it.
_NOTE_CHARS = 400


def json_type(value) -> str:
    """The JSON type of `value`, as a diagnostic names it."""
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'a boolean'
    if isinstance(value, (int, float)):
        return 'a number'
    if isinstance(value, str):
        return 'text'
    if isinstance(value, list):
        return 'an array'
    if isinstance(value, dict):
        return 'an object'
    return type(value).__name__


def _printable(text: str, limit: int) -> str:
    clean = ''.join(ch if ch.isprintable() else '?' for ch in str(text))
    return clean if len(clean) <= limit else clean[:limit - 3] + '...'


class ReadProblems:
    """What one `parse` could not read (PARSE-09 part 1).

    A value of a type the report format never uses there (a number where an object belongs, an array for a
    name) used to raise AttributeError or TypeError inside the parser, which the import answers with a 500.
    Such a value is now read as absent and noted here: the finding keeps what could be read, and
    `parse_report` makes the report not complete (`scan_complete=None`) with one diagnostic, so nothing is
    closed on its word. It is the rule of decision K3 (c) for bytes the decoder had to replace, applied to
    values.
    """

    def __init__(self):
        self.count = 0
        self.examples = []
        #: Lines for the import's diagnostics that are not problems: they say nothing about completeness
        #: (`note_diagnostic`).
        self.notes = []

    def add_note(self, text: str) -> None:
        line = _printable(text, _NOTE_CHARS)
        if line not in self.notes:
            self.notes.append(line)

    def note(self, where: str, what: str) -> None:
        self.count += 1
        if len(self.examples) < _PROBLEM_EXAMPLES:
            self.examples.append(f'{_printable(where, _PROBLEM_PATH_CHARS)} {what}')

    def diagnostic(self) -> str:
        shown = '; '.join(self.examples)
        more = self.count - len(self.examples)
        if more > 0:
            shown += f'; {more} more'
        return (f'{self.count} value{"s" if self.count != 1 else ""} could not be read ({shown}); '
                f'findings are imported but nothing is closed')


_READ_PROBLEMS: ContextVar = ContextVar('parser_read_problems', default=None)


@contextmanager
def collect_read_problems():
    """Collect what the parse inside this block could not read; `parse_report` opens one around `parse`."""
    problems = ReadProblems()
    token = _READ_PROBLEMS.set(problems)
    try:
        yield problems
    finally:
        _READ_PROBLEMS.reset(token)


def note_unreadable(where: str, value, expected: str) -> None:
    """Note that the value at `where` is not `expected` and was read as absent.

    Outside `parse_report` (a direct `parse` call) there is no collector and the note is dropped; the finding
    is read the same way either way.
    """
    problems = _READ_PROBLEMS.get()
    if problems is not None:
        problems.note(where, f'is {json_type(value)}, expected {expected}')


def note_missing(where: str, what: str) -> None:
    """Note a part of the report that is not there although the format always writes it."""
    problems = _READ_PROBLEMS.get()
    if problems is not None:
        problems.note(where, what)


def note_diagnostic(text: str) -> None:
    """Add a line to the report's diagnostics, and change nothing else about it (PARSE-09 part 2).

    For something the import should be told that does not make the report any less complete: the findings are
    all read, and what the report may close is what it was. (A value the parse could not read is a problem, not a
    note: `note_unreadable` makes the report not complete.) Said once however often it is noted, printable and
    bounded. Outside `parse_report` there is no collector and the line is dropped, like a problem.
    """
    problems = _READ_PROBLEMS.get()
    if problems is not None:
        problems.add_note(text)


def list_value(value, where: str, null_is_empty: bool = True):
    """A value that should be an array: itself; [] when it is null (absent); [], noted, otherwise.

    `null_is_empty=False` for an array of findings the tool never writes as null: there, null is noted too, or
    a report whose array was nulled would read as complete with nothing in it.
    """
    if isinstance(value, list):
        return value
    if value is not None or not null_is_empty:
        note_unreadable(where, value, 'an array')
    return []


def object_value(value, where: str):
    """A value that should be an object: itself; {} when it is null (absent); {}, noted, otherwise."""
    if isinstance(value, dict):
        return value
    if value is not None:
        note_unreadable(where, value, 'an object')
    return {}


def objects_in(items, where: str):
    """(index, item) for every item of `items` that is an object; every other item is noted and skipped."""
    for index, item in enumerate(items):
        if isinstance(item, dict):
            yield index, item
        else:
            note_unreadable(f'{where}[{index}]', item, 'an object')


def number_value(value, where: str):
    """A value that should be a number (or its text): as float; None when null; None, noted, when unreadable.

    Text that is not a number is unreadable too. A boolean is not a number here.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        note_unreadable(where, value, 'a number')
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        note_unreadable(where, value, 'a number')
        return None
    if not math.isfinite(number):
        # json.loads accepts NaN and Infinity, and float('1e999') is inf. NaN sorts above every number in PostgreSQL
        # and poisons every comparison, so it is no more readable than text that is not a number (CVSS-FINITE).
        note_unreadable(where, value, 'a finite number')
        return None
    return number


#: The CVSS base score's scale (FIRST): v2, v3.x and v4 all score 0.0 to 10.0.
CVSS_SCORE_RANGE = (0.0, 10.0)


def cvss_score_value(value, where: str):
    """A CVSS base score: `number_value`, and only within 0..10. None when null; None, noted, when unreadable.

    For a field that is a CVSS score, never for another number (an EPSS value, a count): a score outside the scale
    is a misreading, and the finding is kept without it (CVSS-FINITE).
    """
    number = number_value(value, where)
    if number is None:
        return None
    low, high = CVSS_SCORE_RANGE
    if not low <= number <= high:
        note_unreadable(where, value, 'a CVSS score from 0 to 10')
        return None
    return number


def _is_text(value):
    return isinstance(value, str)


def _is_object(value):
    return isinstance(value, dict)


def _is_array(value):
    return isinstance(value, list)


def _is_integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def without_wrong_types(entry: dict, where: str, *, text=(), objects=(), arrays=(), integers=(), numbers=()):
    """`entry`, or a copy of it without the keys whose value has a type the format never uses there.

    Each such key is noted (`note_unreadable`) and left out, so the code that reads the entry takes it exactly
    as it takes an absent key; null is left as it is. An entry with nothing wrong is returned itself, so a
    well-formed report reads exactly as before (PARSE-09 part 1: its identities do not change).
    """
    wrong = []
    for keys, accepts, expected in ((text, _is_text, 'text'), (objects, _is_object, 'an object'),
                                    (arrays, _is_array, 'an array'), (integers, _is_integer, 'an integer'),
                                    (numbers, _is_number, 'a number')):
        for key in keys:
            value = entry.get(key)
            if value is not None and not accepts(value):
                wrong.append((key, value, expected))
    if not wrong:
        return entry
    clean = dict(entry)
    for key, value, expected in wrong:
        note_unreadable(f'{where}.{key}' if where else str(key), value, expected)
        del clean[key]
    return clean


# ---------------------------------------------------------------------------
# Validation helpers shared by the concrete parsers
# ---------------------------------------------------------------------------

#: U+FFFD, what the tolerant decode puts where a byte sequence is not UTF-8, and its UTF-8 bytes.
_REPLACEMENT = '\N{REPLACEMENT CHARACTER}'
_REPLACEMENT_UTF8 = _REPLACEMENT.encode('utf-8')


#: The UTF-8 byte order mark. RFC 8259 (section 8.1) does not let a writer put one in front of JSON and lets a
#: reader ignore it; Windows tools write one anyway (PowerShell's `Out-File`, Notepad). PARSE-09 part 2.
UTF8_BOM = b'\xef\xbb\xbf'
_BOM_TEXT = UTF8_BOM.decode('utf-8')


def without_bom(content):
    """`content`, bytes or text, without the one UTF-8 byte order mark it may start with.

    Exactly one, and only at the very start: a second one, or one after whitespace, is not a byte order mark
    and stays, so the JSON or XML that follows refuses it as it refuses any stray character. Whatever is not bytes
    or text is returned as it is. Every reader that decodes a report itself calls this before it decodes
    (`read_text_counted` does, for the parsers that read through it), so a report reads the same with the mark.
    """
    if isinstance(content, (bytes, bytearray)):
        return content[len(UTF8_BOM):] if content.startswith(UTF8_BOM) else content
    if isinstance(content, str) and content.startswith(_BOM_TEXT):
        return content[len(_BOM_TEXT):]
    return content


def read_text(file_obj) -> str:
    """Whole report as text, tolerating bytes and undecodable input; a leading UTF-8 byte order mark is ignored."""
    return read_text_counted(file_obj)[0]


def read_text_counted(file_obj):
    """(text, replaced): `read_text`, and how many byte sequences its decode could not read.

    `replaced` counts the U+FFFD the decode put in, not a U+FFFD the tool wrote itself (valid UTF-8 bytes
    EF BF BD, which decode to exactly one U+FFFD each). A report with replaced bytes is still read, but it
    cannot be complete (PARSE-09 part 0, decision K3 (c)). One leading UTF-8 byte order mark is taken off before
    the decode (`without_bom`): it is not a byte the decode replaced, and JSON must not see it as text.
    """
    content = without_bom(file_obj.read())
    if isinstance(content, (bytes, bytearray)):
        text = content.decode('utf-8', errors='replace')
        return text, text.count(_REPLACEMENT) - content.count(_REPLACEMENT_UTF8)
    return content or '', 0


def undecodable_diagnostic(replaced: int) -> str:
    """The diagnostic of a report whose decode replaced `replaced` byte sequences with U+FFFD."""
    return (f'{replaced} byte sequence{"s" if replaced != 1 else ""} could not be decoded as UTF-8 '
            f'(read as U+FFFD); findings are imported but nothing is closed')


def with_undecodable(verdict, replaced: int):
    """`describe_report`'s verdict for a report whose decode replaced `replaced` byte sequences (K3 (c)).

    A report that is still readable is read, but it is not complete: a replaced byte may have been part of a
    key or an identity. Part 0 applied this to CycloneDX, Gitleaks and Trufflehog; PARSE-09 part 1 to the other
    legacy parsers that read through `read_text` (Trivy, Snyk, SARIF, OSV, Dependency-Check).
    """
    format_valid, scan_complete, diagnostics, coverage = verdict
    if not replaced or format_valid is False:
        return verdict
    return (format_valid, None if scan_complete is True else scan_complete,
            list(diagnostics) + [undecodable_diagnostic(replaced)], coverage)


def load_json_report(file_obj):
    """(data, diagnostics). `data` is None when the payload is not JSON at all."""
    data, diagnostics, _replaced = load_json_report_counted(file_obj)
    return data, diagnostics


def load_json_report_counted(file_obj):
    """(data, diagnostics, replaced): `load_json_report`, and `read_text_counted`'s count of replaced bytes."""
    text, replaced = read_text_counted(file_obj)
    if not text.strip():
        return None, ['report is empty'], replaced
    try:
        import json as _json
        return _json.loads(text), [], replaced
    except Exception as exc:
        return None, [f'not valid JSON: {exc}'], replaced


# ---------------------------------------------------------------------------
# PURL parsing utility
# ---------------------------------------------------------------------------
_PURL_RE = re.compile(r'^pkg:(?P<type>[^/]+)/(?P<name>.+)@(?P<version>[^@/?#]+)')

#: PURL type -> canonical advisory ecosystem (OSV name, lowercased; see
#: services/advisory_ecosystems.py). Values must be what `n_advisory_intel`
#: stores, or the advisory judge compares against an ecosystem that never
#: appears there (ADV-08).
_PURL_TYPE_TO_ECOSYSTEM = {
    'pypi': 'pypi',
    'npm': 'npm',
    'maven': 'maven',
    'nuget': 'nuget',
    'golang': 'go',
    'cargo': 'crates.io',
    'gem': 'rubygems',
    'composer': 'packagist',
}

#: PURL types of the packages an operating system's package manager installs: `deb` (Debian, Ubuntu), `rpm` (the RPM
#: distributions), `apk` (Alpine), `alpm` (Arch) and Gentoo's `portage` (what Syft writes) and `ebuild` (what the Grype
#: parser has always read). purl-spec registers the first four. Such a package has no upstream in a language
#: registry, which is why none is in `_PURL_TYPE_TO_ECOSYSTEM`, and a parser tags its finding `os-package`, not `sca`.
OS_PURL_TYPES = frozenset({'deb', 'rpm', 'apk', 'alpm', 'portage', 'ebuild'})

#: The type of a PURL, read from the front of the text alone: a PURL with no `@version` is still a PURL of that type
#: (`parse_purl` wants the version to read the rest).
_PURL_TYPE_RE = re.compile(r'pkg:/{0,2}([A-Za-z][A-Za-z0-9.+-]*)/', re.IGNORECASE)


def is_os_purl(purl) -> bool:
    """Is `purl` the PURL of an OS package (`OS_PURL_TYPES`)? False for anything else, text that is no PURL included."""
    match = _PURL_TYPE_RE.match(purl) if isinstance(purl, str) else None
    return bool(match) and match.group(1).lower() in OS_PURL_TYPES


#: Trivy `Results[].Type` -> ecosystem, for a vulnerability without a PURL.
#: Names are Trivy's LangType constants (pkg/fanal/types/const.go, checked
#: 2026-09-27). Types absent here (conda, conan, cocoapods, swift, pub, hex,
#: julia, javascript, bitnami) are left unknown rather than guessed.
_TRIVY_TYPE_TO_ECOSYSTEM = {
    **dict.fromkeys(('npm', 'yarn', 'pnpm', 'bun', 'node-pkg'), 'npm'),
    **dict.fromkeys(('pip', 'pipenv', 'poetry', 'uv', 'pylock', 'python-pkg'), 'pypi'),
    **dict.fromkeys(('jar', 'pom', 'gradle', 'sbt', 'maven'), 'maven'),
    **dict.fromkeys(('nuget', 'dotnet-core', 'packages-props'), 'nuget'),
    **dict.fromkeys(('gomod', 'gobinary'), 'go'),
    **dict.fromkeys(('cargo', 'rustbinary'), 'crates.io'),
    **dict.fromkeys(('bundler', 'gemspec'), 'rubygems'),
    **dict.fromkeys(('composer', 'composer-vendor'), 'packagist'),
}

#: Archive suffixes whose filenames follow the `name-version` convention.
_ARCHIVE_SUFFIXES = ('.jar', '.war', '.ear', '.aar')

#: What the first segment of a version has to look like. A leading digit alone
#: is not enough: `3d` in `foo-3d-renderer-1.0.jar` starts with one and is part
#: of the NAME. Requiring either a dotted number (`11.0.24`, `31.1`,
#: `4.1.100.Final`) or a bare integer (`junit-4.jar`) keeps that case out while
#: still admitting every ordinary Maven version.
_VERSION_HEAD = re.compile(r'^\d+(?:\.\d+)+[A-Za-z0-9.]*$|^\d+$')


def split_archive_name(file_name: str) -> tuple[str, str]:
    """Split `tomcat-embed-core-11.0.24.jar` into ('tomcat-embed-core', '11.0.24').

    Returns `(file_name, '')` whenever the filename does not identify a version
    UNAMBIGUOUSLY. A guessed version would be worse than an absent one: dedup
    keys a real identity off this value, so a fabricated one silently splits a
    dependency's history in two — the very failure this function exists to end.

    THIS FUNCTION IS THE SHARED RULE. The parser uses it for new imports and the
    backfill migration uses it for existing rows; if they split differently, the
    migration would write identities the parser can never reproduce, which is
    the defect it is meant to repair, moved one layer down.

    Ambiguity is refused rather than resolved by preference. `foo-2-api-1.0.jar`
    could be `foo` at `2-api-1.0` or `foo-2-api` at `1.0`, and the filename
    alone does not say which — `log4j-1.2-api-2.17.1.jar` is a real artifact of
    exactly that shape. So a split is only made when EXACTLY ONE segment can
    begin the version; two candidates mean the name is not evidence.

    Where a single candidate exists, everything from it onward is the version,
    so Maven qualifiers survive intact: `guava-31.1-jre.jar` gives
    ('guava', '31.1-jre'), not ('guava-31.1', 'jre').
    """
    stem = file_name
    for suffix in _ARCHIVE_SUFFIXES:
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    else:
        return file_name, ''

    segments = stem.split('-')
    candidates = [index for index in range(1, len(segments))
                  if _VERSION_HEAD.match(segments[index])]
    if len(candidates) != 1:
        return file_name, ''

    index = candidates[0]
    name = '-'.join(segments[:index])
    version = '-'.join(segments[index:])
    if not name or not version:
        return file_name, ''
    return name, version



def split_embedded_name(file_name: str) -> tuple[list[str], str]:
    """(outer archives, inner file) of a Dependency-Check file name.

    Dependency-Check's ArchiveAnalyzer names a file it extracted
    `"<parent file name>: <file name>"`, so a jar in a war in an ear is
    `app.ear: web.war: x.jar`. Only a `": "` outside parentheses separates: a
    shaded name, `x.jar (shaded: g:a:1)`, carries one inside. A name without a
    separator is `([], file_name)`.
    """
    parts, depth, start, i = [], 0, 0, 0
    while i < len(file_name):
        char = file_name[i]
        if char == '(':
            depth += 1
        elif char == ')':
            depth = max(0, depth - 1)
        elif depth == 0 and file_name.startswith(': ', i):
            parts.append(file_name[start:i].strip())
            start = i = i + 2
            continue
        i += 1
    parts.append(file_name[start:].strip())
    return parts[:-1], parts[-1]


_FILE_PATH_SEPARATORS_RE = re.compile(r'[\\/]')


def scanned_file_name(file_name_or_path) -> str:
    """The file a scanner read: the last element of a path, and of a Dependency-Check name for a file it extracted
    from an archive (`outer.ear: inner.jar`) the inner file."""
    name = _FILE_PATH_SEPARATORS_RE.split((file_name_or_path or '').strip())[-1]
    return split_embedded_name(name)[1].strip()


def same_release(file_version: str, scanner_version: str) -> bool:
    """Whether a version read from a file name is the scanner's version: equal (case-insensitive), or the scanner's
    version followed by a classifier (`4.1.100.Final-linux-x86_64` is `4.1.100.Final`)."""
    file, scanner = (file_version or '').lower(), (scanner_version or '').lower()
    return file == scanner or (bool(scanner) and file.startswith(scanner + '-'))


def scanned_artifact(file_name_or_path, scanner_artifact: str, scanner_version: str) -> tuple[str, str] | None:
    """ADV-28-F1: (artifact, version) of the Maven archive a scanner read, when it is another artifact than the one
    the scanner named; None when the file gives no identity or is the scanner's artifact.

    Dependency-Check gives every jar of one group and version the Package URL of the first artifact it matched there
    (`spring-webmvc-7.0.7.jar` reported as `spring-core`). The binding rule (ADV-28, 2026-10-14) is that the artifact
    in the file name beats the scanner's name. THIS IS THE SHARED RULE: the parser renames with it and
    `services/artifact_identity.py` reads stored rows with the same pieces, so the two cannot split differently.

    - only a `.jar`, `.war`, `.ear` or `.aar` that `split_archive_name` splits without doubt; an ambiguous name
      (`log4j-1.2-api-2.17.1.jar`) and a shaded one give no identity;
    - artifact ids are compared whole, case-insensitive, never by prefix (`netty-codec` is not `netty-codec-dns`);
    - only a different artifact renames (user decision K1, 2026-10-16). Its version is the scanner's when the file's
      is the same release (`same_release`), else the file's.
    """
    file_name = scanned_file_name(file_name_or_path)
    if '(shaded' in file_name.lower() or not file_name.lower().endswith(_ARCHIVE_SUFFIXES):
        return None
    artifact, version = split_archive_name(file_name)
    if not version or not scanner_artifact or artifact.lower() == scanner_artifact.lower():
        return None
    return artifact, (scanner_version if same_release(version, scanner_version) else version)


def parse_purl(purl: str) -> dict | None:
    """Returns {'type', 'namespace', 'name', 'version'} or None if purl doesn't match."""
    m = _PURL_RE.match(purl or "")
    if not m:
        return None
    name_full = m.group('name')
    namespace, _, name = name_full.rpartition('/')
    return {'type': m.group('type'), 'namespace': unquote(namespace), 'name': unquote(name), 'version': m.group('version')}
