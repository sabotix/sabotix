import html
import io
import math
import re
import zipfile
from typing import Dict, List, Optional
import defusedxml.ElementTree as ET
from . import ParseError
from .base import BaseScanParser, ParsedFinding, _printable, note_diagnostic, read_text
from .sast_common import sast_identity
from . import scan_meta

# Matches "CWE ID 79", "CWE ID 079", or an indexed list entry like
# "[2] CWE ID 079" -- Fortify's altcategoryCWE Group text can be either,
# and can list multiple comma-separated entries.
_CWE_RE = re.compile(r'CWE ID (\d+)')
_PCI_REQUIREMENT_RE = re.compile(r'(?<![\d.])\d+(?:\.\d+)*(?![\d.]*\d)')
#: A rule's PCI list is short; a longer one is cut (a finding carries at most this many requirement tags).
PCI_REQUIREMENT_TAG_LIMIT = 8


def _pci_requirements(text):
    """The requirement numbers of an `altcategoryPCI4.0.1` value, in order, without repeats.

    The rules write "Requirement 6.2.4" or "Requirement 3.3.2, 3.3.3, 3.5.1, 6.2.4" or "Requirement 6.2.4, Requirement
    4.2.1"; the word is dropped and every dotted number is a requirement. Text that holds no number gives nothing."""
    found = []
    for number in _PCI_REQUIREMENT_RE.findall((text or '').replace('Requirement', ' ')):
        if number not in found:
            found.append(number)
    return found[:PCI_REQUIREMENT_TAG_LIMIT]

# Fortify's Abstract/Explanation/Recommendations text is templated XML
# (<Content><Paragraph>...<Replace key="X"/>...</Paragraph></Content>), not
# plain text. The template belongs to the rule; the values belong to each
# Vulnerability, so it is rendered once per finding (_render_template).
#
# PARSE-09 part 1: the <Paragraph>, <AltParagraph>, <Replace .../> and tag
# patterns used to be regular expressions that backtracked on an unclosed
# tag: 8,000 unclosed <Paragraph> took 2.2 s, once per finding. They are read
# by the scanners below now (_tag_spans, _replace_tags, _strip_tags), each in
# one pass, each with exactly the result of the expression it replaced (the
# expression is quoted in its docstring; tests/test_parse_09_regressions.py
# compares them on generated templates).
# Innermost first: the body may not open another IfDef/IfNotDef.
_IFDEF_RE = re.compile(
    r'<(IfDef|IfNotDef)\s+var="([^"]*)"\s*>((?:(?!<If(?:Not)?Def[\s>]).)*?)</\1>', re.S)
#: One pass resolves every innermost IfDef, so nesting N deep takes N passes over the template. Real templates
#: need one (108 in the samples, 2026-09-30); past this many the tags are left for _clean_rich_text to strip.
_IFDEF_MAX_PASSES = 16
# A filled value is parked as \x00<n>\x00 while the markup is stripped, so a
# value that looks like a tag (`List<String>`) survives the cleaning.
_SLOT_RE = re.compile(r'\x00(\d+)\x00')
_WHITESPACE_RE = re.compile(r'[ \t]+')
#: RPT-05: the inline tags a rendered description keeps (`<b>`, `<code>`), parked as control characters while every
#: other tag is stripped and the text is unescaped, then written back around the escaped text.
_INLINE_MARKS = (('<b>', '\x01'), ('</b>', '\x02'), ('<code>', '\x03'), ('</code>', '\x04'))
_INLINE_HTML = {mark: tag for tag, mark in _INLINE_MARKS}
_BLANK_LINES_RE = re.compile(r'\n{2,}')

#: K5 (PARSE-09 part 1): an FPR member is read only if it unpacks to at most FPR_MAX_MEMBER_BYTES, and one read
#: of an FPR unpacks at most FPR_MAX_TOTAL_BYTES in all. Code constants. The size is the one the archive states,
#: checked before reading, and a member is read in chunks and never past it: an FPR over either is refused.
FPR_MAX_MEMBER_BYTES = 1024 ** 3
FPR_MAX_TOTAL_BYTES = 2 * 1024 ** 3
_READ_CHUNK = 1024 * 1024


class ArchiveLimitError(ParseError):
    """An FPR that unpacks to more than the K5 limits: a zip bomb, or an archive that claims to be one."""


class _Archive:
    """An FPR's members, read within the K5 limits, each at most once."""

    def __init__(self, zf):
        self.zf = zf
        self.names = frozenset(zf.namelist())
        self.unpacked = 0
        #: file path -> its lines in the src-archive (or None), for the snippet and the SAST-05 line text.
        self.lines_by_path = {}
        #: source member -> why it could not be read, for the members the parse looked up and could not unpack.
        self.unreadable = {}

    def note_unreadable(self) -> None:
        """One line in the import's diagnostics for the source members that could not be read (PARSE-09 part 2).

        Says how many, and why the first one failed. Not a problem in the `note_unreadable` (module) sense: the
        findings are all read and the report is as complete as it was; what is missing is the snippet, and the code
        line a SAST-05 identity is made of when the FVDL has no snippet of its own, for the files in those members.
        """
        if not self.unreadable:
            return
        count = len(self.unreadable)
        reason = _printable(next(iter(self.unreadable.values())), 100)
        note_diagnostic(f'{count} src-archive member{"s" if count != 1 else ""} could not be read ({reason}); '
                        f'source snippets and SAST-05 relocation data for the files they hold are missing for this '
                        f'import')

    def read(self, name) -> bytes:
        info = self.zf.getinfo(name)
        if info.file_size > FPR_MAX_MEMBER_BYTES:
            raise ArchiveLimitError(f'FPR member {name!r} unpacks to {info.file_size} bytes, above the limit '
                                    f'of {FPR_MAX_MEMBER_BYTES}')
        if self.unpacked + info.file_size > FPR_MAX_TOTAL_BYTES:
            raise ArchiveLimitError(f'FPR members unpack to more than {FPR_MAX_TOTAL_BYTES} bytes in all')
        chunks, size = [], 0
        with self.zf.open(info) as member:
            while True:
                chunk = member.read(_READ_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > info.file_size:
                    # zipfile stops at the stated size; this keeps that promise if it ever does not.
                    raise ArchiveLimitError(f'FPR member {name!r} unpacks to more than the '
                                            f'{info.file_size} bytes it states')
                chunks.append(chunk)
        self.unpacked += size
        return b''.join(chunks)


def _tag_spans(text: str, open_tag: str, close_tag: str):
    """(start, end, body) of each `<open>body</close>`, left to right: `re.finditer(open + '(.*?)' + close,
    text, re.S)`. An open tag with no close tag after it has none after any later one either, so the scan
    stops there."""
    start, open_len, close_len = 0, len(open_tag), len(close_tag)
    while True:
        opening = text.find(open_tag, start)
        if opening < 0:
            return
        closing = text.find(close_tag, opening + open_len)
        if closing < 0:
            return
        yield opening, closing + close_len, text[opening + open_len:closing]
        start = closing + close_len


def _replace_spans(text: str, spans, replacement) -> str:
    """`text` with each (start, end, value) span replaced by `replacement(value)`."""
    out, last = [], 0
    for start, end, value in spans:
        out.append(text[last:start])
        out.append(replacement(value))
        last = end
    out.append(text[last:])
    return ''.join(out)


def _replace_tags(text: str):
    """(start, end, key) of each `<Replace key="..." .../>`: `re.finditer(r'<Replace\\s+key="([^"]*)"[^>]*?/>',
    text)`, in one pass. After the key, the tag ends at the first `>`, which must follow a `/`; the first `>`
    is found once for all the tags before it."""
    start, size, first_gt = 0, len(text), -2
    while True:
        opening = text.find('<Replace', start)
        if opening < 0:
            return
        at = opening + len('<Replace')
        key_at = at
        while key_at < size and text[key_at].isspace():
            key_at += 1
        if key_at == at or not text.startswith('key="', key_at):
            start = opening + 1
            continue
        key_start = key_at + len('key="')
        key_end = text.find('"', key_start)
        if key_end < 0:
            return
        if first_gt < key_end + 1:
            first_gt = text.find('>', key_end + 1)
        if first_gt < 0:
            return
        if first_gt - 1 > key_end and text[first_gt - 1] == '/':
            yield opening, first_gt + 1, text[key_start:key_end]
            start = first_gt + 1
        else:
            start = opening + 1


def _strip_tags(text: str) -> str:
    """`re.sub(r'<[^>]+>', ' ', text)` in one pass: each `<` up to the first `>` after it, when there is at least
    one character between them."""
    out, start, first_gt = [], 0, -2
    while True:
        opening = text.find('<', start)
        if opening < 0:
            break
        if first_gt < opening + 1:
            first_gt = text.find('>', opening + 1)
        if first_gt < 0:
            break
        if first_gt == opening + 1:
            out.append(text[start:opening + 1])
            start = opening + 1
            continue
        out.append(text[start:opening])
        out.append(' ')
        start = first_gt + 1
    out.append(text[start:])
    return ''.join(out)

# Trace actions that name a function. `Return`, `Assign`, `Read` and
# `TaintChange` do not, so they never supply a *Function value.
_CALL_ACTIONS = frozenset({'InCall', 'OutCall', 'InOutCall'})

_CODE_LANG_BY_EXT = {
    'py': 'python', 'js': 'javascript', 'jsx': 'javascript',
    'ts': 'typescript', 'tsx': 'typescript', 'go': 'go',
    'java': 'java', 'c': 'c', 'cpp': 'cpp', 'h': 'c',
    'hpp': 'cpp', 'cs': 'csharp', 'php': 'php', 'rb': 'ruby',
    'rs': 'rust', 'swift': 'swift', 'kt': 'kotlin', 'scala': 'scala',
    'sh': 'bash', 'bash': 'bash', 'vue': 'vue', 'sql': 'sql',
    'html': 'html', 'xml': 'xml', 'json': 'json', 'yaml': 'yaml',
    'yml': 'yaml', 'groovy': 'groovy', 'gradle': 'groovy',
}

# -- Severity: Fortify Priority Order (internal plan, K1 = (c)+(d), 2026-10-04) -----
#
# OpenText Fortify Audit Workbench User Guide 25.2.0, Appendix A "Static Analysis Results Prioritization" (pp. 140-141)
# and the 25.4.0 page "Estimating impact and likelihood with input from rules and analysis":
#
#     likelihood = accuracy x confidence x probability, scaled back to Fortify's 0.1-5.0 range (/ 25)
#     Critical: impact >= 2.5 and likelihood >= 2.5     High: impact >= 2.5 and likelihood < 2.5
#     Medium:   impact <  2.5 and likelihood >= 2.5     Low:  impact <  2.5 and likelihood < 2.5
#
# Impact, Probability and Accuracy are the rule's <MetaInfo><Group> values; Confidence is the issue's own
# <InstanceInfo><Confidence>. Fortify's folders, its PDF report and Audit Workbench all show this priority. The legacy
# InstanceSeverity (the 4/3/2/1 thresholds below) is the fallback when an input is missing (K1), and Fortify Low is our
# Low (K4): Info is left for a severity that cannot be read at all.

#: "high values for impact and likelihood as those at 2.5 and above".
FORTIFY_PRIORITY_HIGH = 2.5
#: Fortify "limits values of impact, accuracy, confidence, and probability to a decimal range of from 0.1 to 5.0".
_PRIORITY_INPUT_RANGE = (0.1, 5.0)
#: The likelihood is rounded to this many decimals before it is compared, so a product that is 2.5 on paper is not
#: 2.4999999999999996 in floating point.
_LIKELIHOOD_DECIMALS = 6

#: `scanner_evidence['fortify']['source']`: where the finding's severity came from.
SOURCE_PRIORITY_ORDER = 'priority_order'
SOURCE_INSTANCE_SEVERITY = 'instance_severity_fallback'
FORTIFY_EVIDENCE_VERSION = 1
#: The four inputs, in the order of the guide's example table (Impact, Accuracy, Confidence, Probability).
PRIORITY_INPUTS = ('impact', 'accuracy', 'confidence', 'probability')


def _priority_input(value) -> Optional[float]:
    """One priority input as Fortify uses it: a finite number, limited to 0.1-5.0; None when absent or unreadable."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(str(value).strip()) if isinstance(value, str) else float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    low, high = _PRIORITY_INPUT_RANGE
    return min(max(number, low), high)


def fortify_priority(impact, accuracy, confidence, probability):
    """Fortify Priority Order for one issue: `(priority, likelihood)`, or None when an input is missing.

    Pure: the four values as the FVDL writes them (text or numbers). Each is limited to 0.1-5.0 as Fortify does; a
    missing, non-numeric, NaN or infinite one makes the priority unknowable, and the caller falls back.
    """
    values = [_priority_input(v) for v in (impact, accuracy, confidence, probability)]
    if None in values:
        return None
    impact_v, accuracy_v, confidence_v, probability_v = values
    likelihood = round(accuracy_v * confidence_v * probability_v / 25.0, _LIKELIHOOD_DECIMALS)
    if impact_v >= FORTIFY_PRIORITY_HIGH:
        priority = 'Critical' if likelihood >= FORTIFY_PRIORITY_HIGH else 'High'
    else:
        priority = 'Medium' if likelihood >= FORTIFY_PRIORITY_HIGH else 'Low'
    return priority, likelihood


def instance_severity_rating(value):
    """The legacy reading of Fortify's Severity (InstanceSeverity, else DefaultSeverity): `(severity, number)`.

    The thresholds the parser used before the Priority Order (>= 4.0 Critical, >= 3.0 High, >= 2.0 Medium, >= 1.0
    Low, below that Info; NaN and negative Info, infinity Critical). `number` is the value when it is a finite number,
    else None. Text that is not a number is Info (the substring match on words is gone: no real FVDL has one).
    """
    if value is None or not str(value).strip():
        return 'Info', None
    try:
        number = float(str(value).strip())
    except ValueError:
        return 'Info', None
    if number >= 4.0:
        severity = 'Critical'
    elif number >= 3.0:
        severity = 'High'
    elif number >= 2.0:
        severity = 'Medium'
    elif number >= 1.0:
        severity = 'Low'
    else:
        severity = 'Info'
    return severity, (number if math.isfinite(number) else None)


def format_fortify_number(value) -> str:
    """A priority value the way Fortify prints it: one decimal at least, two at most ("4.0", "0.6", "1.68")."""
    text = f'{float(value):.2f}'
    return text[:-1] if text.endswith('0') else text


#: `filters/scan-policy-<name>.txt` inside an .fpr: the scan policy the run was started with, when the command line
#: does not name it.
_POLICY_MEMBER = re.compile(r'^filters/scan-policy-(.+)\.txt$')


def _child(element, *path):
    """The first descendant along `path` (local names, namespace-agnostic), or None."""
    for name in path:
        if element is None:
            return None
        element = element.find(f'{{*}}{name}')
    return element


def _child_text(element, *path):
    found = _child(element, *path)
    return scan_meta.text_of(found.text) if found is not None else None


def _fvdl_scan_meta(root, policy_files=()):
    """RPT-01 part 1: the scan's own record from an FVDL root (`<CreatedTS>`, `<Build>`, `<EngineData>`).

    Read: engine version, rule packs (name, version, id, SKU), files and lines of code, the build label, the scan
    time, the scan policy and the categories it hides (`FilterResult`), the command line (secrets masked), the
    engine's warnings, the host's name and platform. The machine's user name (`MachineInfo/Username`) is never read
    (K7). Properties and the per-file list are not kept: hundreds of lines nobody reads in a report.
    """
    build = _child(root, 'Build')
    engine = _child(root, 'EngineData')

    written = _child(root, 'WriteDate')
    created = _child(root, 'CreatedTS')
    generated = None
    if written is not None and written.get('date') and (written.text or '').strip():
        generated = scan_meta.iso_utc(f"{written.get('date')}T{written.text.strip()}")
    if generated is None and created is not None and created.get('date') and created.get('time'):
        generated = scan_meta.iso_utc(f"{created.get('date')}T{created.get('time')}")

    lines = None
    if build is not None:
        for loc in build.findall('{*}LOC'):
            value = scan_meta.int_of(loc.text)
            if value is not None and (loc.get('type') == 'Line Count' or lines is None):
                lines = value
    scan_time = _child(build, 'ScanTime')

    rulepacks = []
    if engine is not None:
        for pack in engine.findall('{*}RulePacks/{*}RulePack')[:scan_meta.MAX_RULEPACKS]:
            entry = {'name': _child_text(pack, 'Name'), 'version': _child_text(pack, 'Version'),
                     'id': _child_text(pack, 'RulePackID'), 'sku': _child_text(pack, 'SKU')}
            entry = {key: value for key, value in entry.items() if value}
            if entry:
                rulepacks.append(entry)
    versions = [pack['version'] for pack in rulepacks if pack.get('version')]
    ruleset = versions[0] if versions and len(set(versions)) == 1 else None

    arguments = []
    if engine is not None:
        arguments = [scan_meta.text_of(a.text) for a in engine.findall('{*}CommandLine/{*}Argument')]
    arguments = scan_meta.redact_arguments([a for a in arguments if a][:scan_meta.MAX_COMMAND_ARGS])
    policy = None
    for index, argument in enumerate(arguments[:-1]):
        if argument in ('-scan-policy', '--scan-policy'):
            policy = scan_meta.text_of(arguments[index + 1], 100)
            break
    scan_filter = None
    for index, argument in enumerate(arguments[:-1]):
        if argument in ('-filter', '--filter'):
            scan_filter = scan_meta.text_of(arguments[index + 1].replace('\\', '/').rsplit('/', 1)[-1], 100)
            break
    if policy is None:
        for member in policy_files:
            matched = _POLICY_MEMBER.match(member)
            if matched:
                policy = scan_meta.text_of(matched.group(1), 100)
                break

    categories, warnings, warnings_count = [], [], 0
    # RPT-05: a scan whose `<Errors>` element holds nothing had zero warnings, and that is stored as 0; only a report
    # with no `<Errors>` element at all leaves the count out (the engine said nothing about it).
    errors_read = engine is not None and engine.find('{*}Errors') is not None
    if engine is not None:
        categories = [c for c in (scan_meta.text_of(e.text, 200)
                                  for e in engine.findall('{*}FilterResult/{*}Category')) if c]
        for error in engine.findall('{*}Errors/{*}Error'):
            warnings_count += 1
            if len(warnings) < scan_meta.MAX_WARNINGS:
                message = scan_meta.text_of(error.text)
                warnings.append(f"{error.get('code')}: {message}" if error.get('code') and message else message)
    machine = _child(engine, 'MachineInfo')

    return scan_meta.build(
        tool_version=_child_text(engine, 'EngineVersion'),
        ruleset_version=ruleset,
        rulepacks=rulepacks,
        report_generated_at=generated,
        scan_duration_s=scan_meta.int_of(scan_time.get('value')) if scan_time is not None else None,
        files_scanned=scan_meta.int_of(_child_text(build, 'NumberFiles')),
        loc=lines,
        source_base_path=_child_text(build, 'SourceBasePath'),
        build_label=_child_text(build, 'BuildID'),
        scan_policy=policy,
        scan_filter=scan_filter,
        filtered_categories=categories[:scan_meta.MAX_CATEGORIES],
        command_line=arguments,
        warnings_count=warnings_count if errors_read else None,
        warnings=[w for w in warnings if w],
        report_uuid=_child_text(root, 'UUID'),
        format_version=scan_meta.text_of(root.get('version'), 20),
        machine={'hostname': _child_text(machine, 'Hostname'), 'platform': _child_text(machine, 'Platform')},
    )


class FortifyParser(BaseScanParser):
    def describe_report(self, file_obj, filename: str):
        """An .fpr is a ZIP containing audit.fvdl; a bare .fvdl is that XML
        directly. A scan with no <Vulnerability> elements is a valid clean
        result, but a ZIP with no .fvdl member is a broken artifact, not a
        clean scan."""
        content = file_obj.read()
        if not content:
            return False, None, ['report is empty'], {}
        if isinstance(content, str):
            content = content.encode('utf-8', errors='replace')

        policy_files = []
        if zipfile.is_zipfile(io.BytesIO(content)):
            try:
                with zipfile.ZipFile(io.BytesIO(content)) as zf:
                    names = [n for n in zf.namelist() if n.endswith('.fvdl')]
                    if not names:
                        return False, None, ['ZIP archive contains no .fvdl member'], {}
                    policy_files = [n for n in zf.namelist() if _POLICY_MEMBER.match(n)]
                    payload = _Archive(zf).read(names[0])
            except ArchiveLimitError:
                # K5: refused as a ParseError (the import answers 400), not read as some other format.
                raise
            except Exception as exc:
                return False, None, [f'unreadable ZIP archive: {exc}'], {}
        else:
            payload = content

        try:
            root = ET.fromstring(payload)
        except Exception as exc:
            return False, None, [f'FVDL is not well-formed XML: {exc}'], {}

        tag = root.tag.split('}')[-1]
        if tag != 'FVDL':
            return False, None, [f'XML root is <{tag}>, expected <FVDL>'], {}
        tags = {e.tag.split('}')[-1] for e in root.iter()}
        vulns = [e for e in root.iter() if e.tag.split('}')[-1] == 'Vulnerability']
        # FVDL records what the engine actually analysed in <Build> (the source
        # files and LOC it walked) and <EngineData> (the rulepacks it ran). An
        # FVDL root with neither is a shell: well-formed, and no evidence a scan
        # covered anything.
        if not ({'Build', 'EngineData'} & tags):
            return True, None, ['FVDL has no <Build>/<EngineData>: no scan coverage recorded'], {
                'vulnerabilities': len(vulns)}
        # RPT-01 part 1: what the run says about itself (engine, rule packs, files, LOC, policy). Evidence only.
        coverage = scan_meta.add_to({'vulnerabilities': len(vulns)},
                                    scan_meta.safe(_fvdl_scan_meta, root, policy_files))
        return True, True, [], coverage

    def parse(self, file_obj, filename: str) -> List[ParsedFinding]:
        findings = []

        content = file_obj.read()
        if not content:
            return findings

        # Try reading as ZIP (.fpr)
        if zipfile.is_zipfile(io.BytesIO(content)):
            try:
                zip_file = zipfile.ZipFile(io.BytesIO(content))
            except Exception as exc:
                raise ParseError(f'{filename}: unreadable ZIP archive: {exc}') from exc
            with zip_file as zf:
                archive = _Archive(zf)
                fvdl_file = None
                for name in zf.namelist():
                    if name.endswith(".fvdl"):
                        fvdl_file = name
                        break

                src_archive_map: Dict[str, str] = {}
                if "src-archive/index.xml" in archive.names:
                    try:
                        idx_root = ET.fromstring(archive.read("src-archive/index.xml"))
                        for entry in idx_root.findall("entry"):
                            k = entry.get("key")
                            v = entry.text
                            if k and v:
                                src_archive_map[k.strip()] = v.strip()
                    except ArchiveLimitError:
                        raise
                    except Exception as exc:
                        # PARSE-09 part 2: this used to pass without a word. The findings do not depend on the
                        # index, so they are kept and the report is as complete as it was. The snippets, and the line
                        # text that a SAST-05 identity is made of when the FVDL has no snippet of its own, come from
                        # the source archive it names: the import is told they are missing.
                        note_diagnostic(f'src-archive/index.xml could not be read '
                                        f'({_printable(f"{type(exc).__name__}: {exc}", 100)}); source snippets and '
                                        f'SAST-05 relocation data from the source archive are missing for this import')

                if fvdl_file:
                    try:
                        fvdl = archive.read(fvdl_file)
                    except ParseError:
                        raise
                    except Exception as exc:
                        # A corrupt member (bad CRC, broken deflate stream) used to escape as a 500.
                        raise ParseError(f'{filename}: FPR member {fvdl_file!r} cannot be read: {exc}') from exc
                    findings = self._parse_fvdl(fvdl, zf=archive, src_archive_map=src_archive_map)
                    archive.note_unreadable()
                    return findings

        # Otherwise assume directly XML/FVDL content. PARSE-09 part 2: the XML parser is given the bytes as they
        # are, which is what describe_report gives it (and what the FPR path above gives it for its member). It used
        # to be given a copy decoded as UTF-8 with the bytes that are not UTF-8 dropped: the same bytes for a UTF-8
        # FVDL (every fixture and every real report declares UTF-8), and another document for an FVDL in another
        # encoding, which describe_report read as declared and `parse` could not (or read without its characters).
        return self._parse_fvdl(content)

    def _archive_lines(self, zf, src_archive_map: Dict[str, str], file_path: str) -> Optional[List[str]]:
        """The lines of `file_path` in the FPR's src-archive, or None when the archive does not hold it.

        `zf` is the parse's `_Archive`: each source file is read once however many findings it has (it was
        read twice per finding), within the K5 limits.
        """
        if not (zf and src_archive_map and file_path):
            return None
        if file_path in zf.lines_by_path:
            return zf.lines_by_path[file_path]
        lines = None
        clean_path = file_path.lstrip("./")
        member_name = src_archive_map.get(clean_path) or src_archive_map.get(file_path)
        if not member_name:
            for k, v in src_archive_map.items():
                if k.endswith(clean_path) or clean_path.endswith(k):
                    member_name = v
                    break
        if member_name and member_name in zf.names:
            try:
                lines = zf.read(member_name).decode('utf-8', errors='replace').splitlines()
            except ArchiveLimitError:
                raise
            except Exception as exc:
                # This file has no snippet. The import is told, once, how many members that happened to
                # (`_Archive.note_unreadable`); the findings themselves are kept.
                lines = None
                zf.unreadable.setdefault(member_name, f'{type(exc).__name__}: {exc}')
        zf.lines_by_path[file_path] = lines
        return lines

    def _flagged_line_text(self, location, line, snippet_map, zf, src_archive_map, file_path) -> str:
        """SAST-05: the text of the line Fortify flagged, for the line-independent identity.

        First the FVDL's own <Snippet> the SourceLocation points at (it is there without a source bundle, and in a
        bare .fvdl upload), then the FPR's src-archive. Empty when neither has it.
        """
        if not line:
            return ""
        snippet = snippet_map.get(location.get('snippet')) if location is not None else None
        if snippet is not None:
            start, text = snippet
            lines = text.splitlines()
            if start is not None and 0 <= line - start < len(lines):
                return lines[line - start]
        lines = self._archive_lines(zf, src_archive_map, file_path)
        if lines and 1 <= line <= len(lines):
            return lines[line - 1]
        return ""

    def _extract_source_snippet(self, zf, src_archive_map: Dict[str, str],
                                file_path: str, line: Optional[int]) -> str:
        """Extract a 5-10 line slice surrounding `line` from Fortify's src-archive in the FPR."""
        if not (zf and src_archive_map and file_path and line):
            return ""

        # The same member lookup (with its suffix-match fallback) and decode as _archive_lines, read once.
        lines = self._archive_lines(zf, src_archive_map, file_path)
        if lines is None:
            return ""

        try:
            total_lines = len(lines)
            if line > total_lines or line < 1:
                return ""

            start_line = max(1, line - 4)
            end_line = min(total_lines, line + 4)
            snippet_lines = []
            for ln in range(start_line, end_line + 1):
                marker = ">> " if ln == line else "   "
                snippet_lines.append(f"{marker}{ln:4d}: {lines[ln - 1]}")
            return "\n".join(snippet_lines)
        except Exception:
            return ""

    def _build_description(self, raw_description: str, snippet_text: str,
                           file_path: str, line: Optional[int], is_html: bool = False) -> str:
        """Render finding description with safe HTML-escaped vulnerable code block. `is_html`: `raw_description` is
        already the escaped HTML `_render_template(rich=True)` writes (paragraphs and code blocks), not plain text."""
        body = (raw_description or '') if is_html else f"<p>{html.escape(raw_description or '')}</p>"
        if not (snippet_text and file_path):
            return body if is_html else html.escape(raw_description or '')

        ext = file_path.rsplit('.', 1)[-1].lower() if '.' in file_path else ''
        code_lang = _CODE_LANG_BY_EXT.get(ext, '')
        lang_attr = f' class="language-{code_lang}"' if code_lang else ''
        line_info = f":{line}" if line else ""
        return (
            f"{body}\n\n"
            f"<h4>Vulnerable Code (<code>{html.escape(file_path)}{html.escape(line_info)}</code>)</h4>\n"
            # The finding's own code is marked: since RPT-05 the rule's examples are `<pre><code>` blocks too, and the
            # AI review must send this one, not the first example (`_extract_snippet_from_description`).
            f"<pre class=\"scanner-snippet\"><code{lang_attr}>{html.escape(snippet_text)}</code></pre>"
        )

    def _derive_title(self, category: str, cwe: str, file_path: str, line: Optional[int]) -> str:
        """Derive standard finding title: CWE-ID: Category (file:line)."""
        loc = f" ({file_path}:{line})" if (file_path and line) else (f" ({file_path})" if file_path else "")
        if cwe:
            return f"CWE-{cwe}: {category}{loc}"
        return f"{category}{loc}"

    def _parse_fvdl(self, xml_content: bytes, zf=None, src_archive_map=None) -> List[ParsedFinding]:
        findings = []
        try:
            root = ET.fromstring(xml_content)
        except Exception as exc:
            # PARSE-09 part 0: this used to return []. describe_report parses a bare FVDL's bytes in their declared
            # encoding, while `parse` re-decodes them as UTF-8 first, so a file describe_report called complete
            # could read here as no findings at all. An FVDL this cannot read is refused, never a clean scan.
            raise ParseError(f'FVDL is not well-formed XML: {exc}') from exc

        def local(tag: str) -> str:
            return tag.split('}')[-1]

        def get_text(elem, tag_name, default=""):
            if elem is None:
                return default
            for child in elem.iter():
                if local(child.tag) == tag_name:
                    return child.text or default
            return default

        def find_child(elem, tag_name):
            if elem is None:
                return None
            for child in elem.iter():
                if local(child.tag) == tag_name:
                    return child
            return None

        # Index metadata by Rule GUID / id.
        # Fortify's real FVDL has two different <Rule> shapes sharing the same
        # ClassID/GUID space: a lightweight reference keyed by a "ruleID"
        # attribute (no metadata), and the actual rulepack definition keyed
        # by a plain "id" attribute, carrying <MetaInfo><Group name="..."> elements.
        rule_meta_map: Dict[str, Dict[str, str]] = {}
        for rule in root.iter():
            if local(rule.tag) != 'Rule':
                continue
            rule_id = rule.get('id') or rule.get('ruleID')
            if not rule_id:
                continue
            meta = rule_meta_map.setdefault(rule_id, {})
            for group in rule.iter():
                if local(group.tag) == 'Group':
                    g_name = group.get('name')
                    g_val = (group.text or '').strip()
                    if g_name and g_val and g_val != 'None':
                        meta[g_name] = g_val

        # Index Description blocks by classID. These are raw templates: every
        # instance of the class fills them with its own values.
        description_map = {}
        for desc in root.iter():
            if local(desc.tag) != 'Description':
                continue
            class_id = desc.get('classID')
            if not class_id:
                continue
            description_map[class_id] = {
                'abstract': get_text(desc, 'Abstract'),
                'explanation': get_text(desc, 'Explanation'),
                'recommendations': get_text(desc, 'Recommendations'),
            }

        # Dataflow traces reference shared nodes (<NodeRef id="N"/>) kept once
        # in <UnifiedNodePool>.
        node_pool = {}
        for pool in root.iter():
            if local(pool.tag) != 'UnifiedNodePool':
                continue
            for node in pool:
                if local(node.tag) == 'Node' and node.get('id') is not None:
                    node_pool[node.get('id')] = node

        # SAST-05: <Snippets><Snippet id="…"> with StartLine and Text, which SourceLocation@snippet points at.
        snippet_map = {}
        for snippet in root.iter():
            if local(snippet.tag) != 'Snippet' or not snippet.get('id'):
                continue
            start_text = get_text(snippet, 'StartLine')
            try:
                start = int(start_text)
            except (TypeError, ValueError):
                start = None
            snippet_map[snippet.get('id')] = (start, get_text(snippet, 'Text'))

        # Parse Issues
        unreadable_severity = unreadable_inputs = 0
        for issue in root.iter():
            if local(issue.tag) != 'Vulnerability':
                continue

            class_info = find_child(issue, 'ClassInfo')
            class_id = get_text(class_info, 'ClassID')
            v_type = get_text(class_info, 'Type')
            v_sub = get_text(class_info, 'Subtype')
            category = f"{v_type} - {v_sub}" if v_sub else (v_type or "Unknown")

            rule_meta = rule_meta_map.get(class_id, {})

            # 1. CWE Extraction (primary CWE + secondary CWEs in tags)
            cwe = ""
            all_cwes = []
            if 'altcategoryCWE' in rule_meta:
                cwe_matches = _CWE_RE.findall(rule_meta['altcategoryCWE'])
                if cwe_matches:
                    cwe = cwe_matches[0].lstrip('0') or cwe_matches[0]
                    all_cwes = [c.lstrip('0') or c for c in cwe_matches]

            # 2. Description & Mitigation
            desc_info = description_map.get(class_id)
            abstract = explanation = ""
            if desc_info:
                values = self._replacement_values(issue, node_pool)
                abstract = self._render_template(desc_info['abstract'], values, rich=True)
                explanation = self._render_template(desc_info['explanation'], values, rich=True)
            if abstract or explanation:
                # RPT-05: HTML that keeps the rule's paragraphs and code examples (<pre>), not flattened prose.
                raw_description = "\n\n".join(p for p in (abstract, explanation) if p)
                mitigation = self._render_template(desc_info['recommendations'], values, rich=True)
                description_is_html = True
            else:
                raw_description = f"Fortify finding of type {category}"
                mitigation = ""
                description_is_html = False

            # 3. Source location
            file_path = ""
            line = None
            primary_location = None
            for loc in issue.iter():
                if local(loc.tag) == 'SourceLocation' and loc.get('path'):
                    primary_location = loc
                    file_path = loc.get('path', "")
                    line_str = loc.get('line', "")
                    if line_str:
                        try:
                            line = int(line_str)
                        except ValueError:
                            pass
                    break

            # 4. Code Snippet Extraction from FPR src-archive
            snippet_text = self._extract_source_snippet(zf, src_archive_map, file_path, line)
            description = self._build_description(raw_description, snippet_text, file_path, line,
                                                  is_html=description_is_html)

            # 5. Title Derivation
            title = self._derive_title(category, cwe, file_path, line)

            # 6. Severity: Fortify Priority Order; the legacy InstanceSeverity thresholds when an input is missing.
            f_severity = get_text(issue, "InstanceSeverity") or get_text(issue, "DefaultSeverity") or None
            legacy_severity, legacy_value = instance_severity_rating(f_severity)
            if f_severity is not None and f_severity.strip() and legacy_value is None:
                unreadable_severity += 1
            instance_info = find_child(issue, 'InstanceInfo')
            raw_inputs = {
                'impact': rule_meta.get('Impact'),
                'accuracy': rule_meta.get('Accuracy'),
                'confidence': get_text(instance_info, 'Confidence').strip() or None,
                'probability': rule_meta.get('Probability'),
            }
            inputs = {name: _priority_input(value) for name, value in raw_inputs.items()}
            if any(raw_inputs[name] is not None and inputs[name] is None for name in PRIORITY_INPUTS):
                unreadable_inputs += 1
            priority = fortify_priority(*(raw_inputs[name] for name in PRIORITY_INPUTS))
            evidence = {'v': FORTIFY_EVIDENCE_VERSION, **inputs,
                        'instance_severity': legacy_value, 'instance_severity_rating': legacy_severity}
            if priority is not None:
                severity, evidence['likelihood'] = priority
                evidence.update(source=SOURCE_PRIORITY_ORDER, priority=severity)
            else:
                severity = legacy_severity
                evidence.update(source=SOURCE_INSTANCE_SEVERITY, priority=None, likelihood=None,
                                missing=[name for name in PRIORITY_INPUTS if inputs[name] is None])

            # 7. Unique ID (InstanceID with fallback)
            unique_id = get_text(issue, "InstanceID", "")
            if not unique_id:
                unique_id = f"{class_id}|{file_path}|{line}"

            # 7b. SAST-05: identity independent of the line number. The enclosing function keeps one line text
            # that occurs in two functions of a file (two `return jsonify(payload)`) two identities.
            unified = next((e for e in issue.iter() if local(e.tag) == 'Unified'), None)
            context_elem = next((e for e in unified if local(e.tag) == 'Context'), None) if unified is not None else None
            function = (next((e for e in context_elem if local(e.tag) == 'Function'), None)
                        if context_elem is not None else None)
            context = ''
            if function is not None and function.get('name'):
                context = '.'.join(part for part in (function.get('enclosingClass'), function.get('name')) if part)
            identity = sast_identity(
                'fortify', class_id, file_path,
                self._flagged_line_text(primary_location, line, snippet_map, zf, src_archive_map, file_path),
                context)

            # 8. Tags Collection (OWASP 2025, 2021, API 2023, CWE Top 25, PCI)
            tags = ["fortify", "sast"]

            # Additional CWE tags
            for c_id in all_cwes:
                tag_cwe = f"CWE-{c_id}"
                if tag_cwe not in tags:
                    tags.append(tag_cwe)

            # OWASP Top 10 2025
            if "altcategoryOWASP2025" in rule_meta:
                for code in re.findall(r"\b(A\d+)\b", rule_meta["altcategoryOWASP2025"]):
                    t = f"OWASP-{code.upper()}:2025"
                    if t not in tags:
                        tags.append(t)

            # OWASP Top 10 2021
            if "altcategoryOWASP2021" in rule_meta:
                for code in re.findall(r"\b(A\d+)\b", rule_meta["altcategoryOWASP2021"]):
                    t = f"OWASP-{code.upper()}:2021"
                    if t not in tags:
                        tags.append(t)

            # OWASP API Security Top 10 2023
            if "altcategoryOWASPAPITop102023" in rule_meta:
                for code in re.findall(r"\b(API\d+)\b", rule_meta["altcategoryOWASPAPITop102023"]):
                    t = f"OWASP-{code.upper()}:2023"
                    if t not in tags:
                        tags.append(t)

            # MITRE CWE Top 25
            if any(k in rule_meta for k in ("altcategoryCWETop252025", "altcategoryCWETop252024", "altcategoryCWETop252023")):
                if "CWE-Top25" not in tags:
                    tags.append("CWE-Top25")

            # Regulatory Standards (PCI DSS)
            if "altcategoryPCI4.0.1" in rule_meta:
                if "PCI-4.0.1" not in tags:
                    tags.append("PCI-4.0.1")
                # RPT-07: the requirements the rule names ("Requirement 3.3.2, 3.3.3, 6.2.4"), one tag each. Tags are
                # not a dedup input (uid and hash_code do not read them).
                for number in _pci_requirements(rule_meta["altcategoryPCI4.0.1"]):
                    t = f"PCI-4.0.1:{number}"
                    if t not in tags:
                        tags.append(t)

            # 9. References
            all_refs = []
            if cwe:
                all_refs.append(f"https://cwe.mitre.org/data/definitions/{cwe}.html")
            if "CWE-Top25" in tags:
                all_refs.append("https://cwe.mitre.org/top25/archive/2025/2025_top25_weaknesses.html")
            refs = "\n".join(all_refs)

            findings.append(ParsedFinding(
                title=title,
                severity=severity,
                description=description,
                mitigation=mitigation,
                refs=refs,
                file_path=file_path,
                line=line,
                cwe=cwe,
                unique_id_from_tool=unique_id,
                tags=tags,
                sast_identity=identity,
                scanner_evidence={'fortify': evidence},
            ))

        # Said once per report, never per finding; neither makes the report any less complete (`note_diagnostic`).
        def findings_carry(count):
            return f'{count} Fortify finding{"s carry" if count != 1 else " carries"}'

        if unreadable_severity:
            note_diagnostic(f'{findings_carry(unreadable_severity)} an InstanceSeverity that is not a number; read '
                            f'as Info unless the rule metadata gives a Fortify priority')
        if unreadable_inputs:
            note_diagnostic(f'{findings_carry(unreadable_inputs)} an Impact, Accuracy, Confidence or Probability '
                            f'that is not a number; the severity comes from InstanceSeverity instead of the Fortify '
                            f'priority')
        return findings

    def _replacement_values(self, issue, node_pool) -> Dict[str, str]:
        """The values one Vulnerability supplies for its class's template.

        Fortify writes them into <ReplacementDefinitions> when it has them;
        those win. Otherwise they are read off the analysis trace, the way
        Fortify's own viewers derive them: the primary (isDefault) node is
        PrimaryLocation/PrimaryCall, the first and last nodes of the primary
        trace are the dataflow source and sink. A key with no value is absent,
        never an empty string, so the template falls back to its generic text.
        """
        def local(tag: str) -> str:
            return tag.split('}')[-1]

        def children(elem, tag_name):
            return [c for c in elem if local(c.tag) == tag_name] if elem is not None else []

        def first_child(elem, tag_name):
            found = children(elem, tag_name)
            return found[0] if found else None

        values: Dict[str, str] = {}

        def put_location(prefix, path, line):
            if path:
                values[f'{prefix}.file'] = path.replace('\\', '/').rsplit('/', 1)[-1]
            if line:
                values[f'{prefix}.line'] = str(line)

        def node_location(prefix, node):
            loc = first_child(node, 'SourceLocation')
            if loc is not None:
                put_location(prefix, loc.get('path'), loc.get('line'))

        def call_name(node, actions=_CALL_ACTIONS):
            action = first_child(node, 'Action')
            if action is None or action.get('type') not in actions:
                return None
            name = (action.text or '').split('(', 1)[0].strip()
            return f'{name}()' if name else None

        unified = next((e for e in issue.iter() if local(e.tag) == 'Unified'), None)
        function = first_child(first_child(unified, 'Context'), 'Function')
        if function is not None and function.get('name'):
            values['EnclosingFunction.name'] = f"{function.get('name')}()"

        # Only the top-level trace: nested <Reason><Trace> blocks describe how
        # a call propagated taint, not where the finding is.
        primary = first_child(first_child(unified, 'Trace'), 'Primary')
        nodes = []          # (node, is_default)
        for entry in children(primary, 'Entry'):
            node = first_child(entry, 'Node')
            if node is None:
                ref = first_child(entry, 'NodeRef')
                node = node_pool.get(ref.get('id')) if ref is not None else None
                is_default = ref is not None and ref.get('isDefault') == 'true'
            else:
                is_default = node.get('isDefault') == 'true'
            if node is not None:
                nodes.append((node, is_default))

        if nodes:
            primary_node = next((n for n, d in nodes if d), nodes[-1][0])
            node_location('PrimaryLocation', primary_node)
            primary_call = call_name(primary_node, actions={'InCall'})
            if primary_call:
                values['PrimaryCall.name'] = primary_call
            for prefix, node in (('Source', nodes[0][0]), ('Sink', nodes[-1][0])):
                node_location(f'{prefix}Location', node)
                name = call_name(node)
                if name:
                    values[f'{prefix}Function'] = name

        for defs in issue.iter():
            if local(defs.tag) != 'ReplacementDefinitions':
                continue
            for d in defs:
                key = d.get('key')
                if not key:
                    continue
                if local(d.tag) == 'Def' and d.get('value'):
                    values[key] = d.get('value')
                elif local(d.tag) == 'LocationDef':
                    put_location(key, d.get('path'), d.get('line'))
        return values

    def _render_template(self, raw: str, values: Dict[str, str], rich: bool = False) -> str:
        """Fill one class template with one Vulnerability's values.

        `rich=False` (the default) returns plain text. `rich=True` (RPT-05) returns HTML that keeps the structure the
        rule's text carries: a `<p>` per paragraph, `<b>` and `<code>` inline, and every `<pre>` block (the rule's
        code examples) as `<pre><code>` with its lines and indentation. Everything in it is escaped.

        - <IfDef var="X"> keeps its body only when X has a value; <IfNotDef>
          only when it does not.
        - A <Paragraph> is printed filled when every key in it has a value;
          otherwise its <AltParagraph> (Fortify's generic sentence) is printed
          instead, and with neither the paragraph is left out. Never both.
        - An unresolved key is never printed as "[X]".
        """
        if not raw:
            return ""
        text = raw
        for _ in range(_IFDEF_MAX_PASSES):
            rendered = _IFDEF_RE.sub(
                lambda m: m.group(3) if ((m.group(2) in values) == (m.group(1) == 'IfDef')) else '',
                text)
            if rendered == text:
                break
            text = rendered

        slots: List[str] = []

        def park(key):
            slots.append(values[key])
            return f'\x00{len(slots) - 1}\x00'

        def fill(fragment):
            tags = list(_replace_tags(fragment))
            if any(key not in values for _, _, key in tags):
                return None
            return _replace_spans(fragment, tags, park)

        def without_alternatives(fragment):
            return _replace_spans(fragment, _tag_spans(fragment, '<AltParagraph>', '</AltParagraph>'),
                                  lambda _body: '')

        def paragraph(body):
            filled = fill(without_alternatives(body))
            if filled is not None:
                return filled
            for _start, _end, alt in _tag_spans(body, '<AltParagraph>', '</AltParagraph>'):
                filled = fill(alt)
                if filled is not None:
                    return filled
            return ''

        text = _replace_spans(text, _tag_spans(text, '<Paragraph>', '</Paragraph>'), paragraph)
        text = without_alternatives(text)
        # A key outside any paragraph has no generic sentence to fall back to:
        # filled when known, dropped when not.
        text = _replace_spans(text, _replace_tags(text), lambda key: park(key) if key in values else '')
        if rich:
            return _SLOT_RE.sub(lambda m: html.escape(slots[int(m.group(1))]), self._rich_html(text))
        return _SLOT_RE.sub(lambda m: slots[int(m.group(1))], self._clean_rich_text(text))

    def _rich_html(self, raw: str) -> str:
        """RPT-05: rendered template markup as HTML: paragraphs, inline `<b>`/`<code>`, and each `<pre>` block as a
        code block with its line structure and indentation (`_clean_rich_text` strips lines and collapses spaces,
        which flattened the rule's code examples into prose). Blocks are separated by a blank line."""
        if not raw:
            return ""
        blocks, position = [], 0
        for start, end, body in _tag_spans(raw, '<pre>', '</pre>'):
            blocks.extend(self._rich_paragraphs(raw[position:start]))
            code = self._rich_code(body)
            if code:
                blocks.append(code)
            position = end
        blocks.extend(self._rich_paragraphs(raw[position:]))
        return "\n\n".join(blocks)

    def _rich_paragraphs(self, chunk: str) -> List[str]:
        """`<p>` elements for a stretch of prose: blank lines separate paragraphs, a single newline is a `<br>`."""
        text = chunk
        for tag, mark in _INLINE_MARKS:
            text = text.replace(tag, mark)
        text = html.unescape(_strip_tags(text))
        text = _WHITESPACE_RE.sub(' ', text)
        text = "\n".join(line.strip() for line in text.splitlines())
        paragraphs = []
        for block in _BLANK_LINES_RE.split(text):
            block = block.strip()
            for opening, closing in (('\x01', '\x02'), ('\x03', '\x04')):
                if block.count(opening) != block.count(closing):
                    block = block.replace(opening, '').replace(closing, '')
            if not block.translate({ord(m): None for m in _INLINE_HTML}).strip():
                continue
            body = html.escape(block).replace('\n', '<br>\n')
            for mark, tag in _INLINE_HTML.items():
                body = body.replace(mark, tag)
            paragraphs.append(f'<p>{body}</p>')
        return paragraphs

    def _rich_code(self, body: str) -> str:
        """A `<pre><code>` block from a `<pre>` body: leading and trailing blank lines and trailing spaces dropped,
        the indentation of every line kept. Empty when there is no code."""
        text = html.unescape(_strip_tags(body)).replace('\r\n', '\n').replace('\r', '\n')
        lines = [line.rstrip() for line in text.split('\n')]
        while lines and not lines[0]:
            lines.pop(0)
        while lines and not lines[-1]:
            lines.pop()
        if not lines:
            return ""
        return f"<pre><code>{html.escape(chr(10).join(lines))}</code></pre>"

    def _clean_rich_text(self, raw: str) -> str:
        """Strips rendered template markup down to a readable string."""
        if not raw:
            return ""
        text = _strip_tags(raw)
        text = html.unescape(text)
        text = _WHITESPACE_RE.sub(' ', text)
        text = "\n".join(line.strip() for line in text.splitlines())
        text = re.sub(r'\n{3,}', '\n\n', text).strip()
        return text
