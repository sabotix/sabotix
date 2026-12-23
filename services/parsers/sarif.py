import re
from typing import List
from . import ParseError, scan_meta
from .base import (BaseScanParser, ParsedFinding, load_json_report, load_json_report_counted, note_unreadable,
                   object_value, objects_in, with_undecodable, without_wrong_types)
from .fields import load_json_lenient
from services.standards_data import is_supported_owasp_tag
from .identity import one_per_identity
from .sast_common import code_block_description
from .sast_common import repository_relative_path as _repository_relative_path
from .sast_common import sast_identity
# The one-pass parentheses function moved to sast_common (PARSE-09 part 2): `rule_title` needs it too.
from .sast_common import without_parentheses as _without_parentheses
from .severity_words import SeverityWords


def _dedup(values):
    """Deduplicate preserving first-seen order.

    set() would do the deduplicating but not the preserving: tag order would
    then differ between two imports of the same report, churning the stored
    JSON and the badge order on every re-scan.
    """
    seen = set()
    out = []
    for v in values:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


_CWE_DEFINITION_URL = re.compile(r"cwe\.mitre\.org/data/definitions/(\d+)", re.IGNORECASE)


def _cwe_from_relationships(relationships):
    """The CWE number a rule relates to through the SARIF CWE taxonomy (§3.53), or ''."""
    for rel in relationships if isinstance(relationships, list) else []:
        target = rel.get("target") if isinstance(rel, dict) else None
        if not isinstance(target, dict):
            continue
        component = target.get("toolComponent") if isinstance(target.get("toolComponent"), dict) else {}
        m = re.fullmatch(r"CWE-(\d+)", str(target.get("id") or ""), re.IGNORECASE)
        if m and str(component.get("name") or "").upper() == "CWE":
            return m.group(1)
    return ""


#: SARIF levels (§3.27.10) -> our severities. "none" is informational.
_LEVELS = SeverityWords('SARIFParser', {'error': 'High', 'warning': 'Medium', 'note': 'Low', 'none': 'Info'})

#: A rule's `properties.problem.severity` (CodeQL), read when neither the result
#: nor its rule states a level. `error` is Critical here, as it always was;
#: `warning` and `recommendation` are Medium, the value they used to reach as the
#: default (PARSE-05 kept every mapping it found).
_PROBLEM_SEVERITY = SeverityWords('SARIFParser', {
    'critical': 'Critical', 'error': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low',
    'warning': 'Medium', 'recommendation': 'Medium',
})

#: SARIF 2.1.0 §3.27.10: a result with no level anywhere is a "warning".
_DEFAULT_SEVERITY = 'Medium'

#: SARIF result kinds that report the absence of a problem (SARIF 2.1.0 §3.27.9).
_NOT_A_PROBLEM = frozenset({'pass', 'notApplicable'})

#: PARSE-08: suppression states (see `suppression_of`). Only SUPPRESSED is a suppression; the rest import as today.
SUPPRESSED = 'suppressed'
UNDER_REVIEW = 'under_review'
REJECTED = 'rejected'
UNRECOGNISED = 'unrecognised'

_SUPPRESSION_KINDS = ('inSource', 'external')
_JUSTIFICATION_MAX = 1000


def _one_line(value, limit):
    """Whitespace, newlines included, folded to single spaces, then cut at `limit` characters."""
    return ' '.join(str(value).split())[:limit] if isinstance(value, str) else ''


def suppression_of(result):
    """The suppression a SARIF result carries, or None when it carries none (PARSE-08).

    SARIF 2.1.0 §3.27.23: `suppressions` absent, null or not an array means nothing is known and the result is not
    suppressed; an empty array means it is not suppressed. Otherwise the Microsoft SARIF SDK's rule
    (`Result.TryIsSuppressed`): any suppression `underReview` or `rejected` means the result is not suppressed;
    `accepted` or no status means it is. `rejected` wins over `underReview`. A status word the spec does not
    have is not read as acceptance (`unrecognised`): an unreadable decision must not close a finding.
    `justification` is the developer's text (§3.35): one line, at most 1000 characters, data only.
    """
    entries = result.get('suppressions') if isinstance(result, dict) else None
    if not isinstance(entries, list):
        return None
    entries = [entry for entry in entries if isinstance(entry, dict)]
    if not entries:
        return None
    statuses = [entry.get('status') for entry in entries]
    if 'rejected' in statuses:
        state = REJECTED
    elif 'underReview' in statuses:
        state = UNDER_REVIEW
    elif any(status not in (None, 'accepted') for status in statuses):
        state = UNRECOGNISED
    else:
        state = SUPPRESSED
    kinds = [kind for kind in _SUPPRESSION_KINDS if any(entry.get('kind') == kind for entry in entries)]
    justification = next((text for text in (_one_line(entry.get('justification'), _JUSTIFICATION_MAX)
                                            for entry in entries) if text), '')
    guid = next((_one_line(entry.get('guid'), 100) for entry in entries if _one_line(entry.get('guid'), 100)), '')
    return {
        'state': state,
        'kinds': kinds,
        'statuses': _dedup(_one_line(status, 30) if status is not None else 'none' for status in statuses),
        'justification': justification,
        'guid': guid,
    }


def _suppression_counts(runs):
    """{state: number of results} over every result that is a finding (kind not pass/notApplicable)."""
    counts = {}
    for run in runs:
        results = run.get('results') if isinstance(run, dict) else None
        for res in results if isinstance(results, list) else []:
            if not isinstance(res, dict):
                continue
            # A `kind` that is not text reads as absent ("fail"), as the parse loop reads it (PARSE-09 part 1);
            # an object or an array here raised TypeError (unhashable) before.
            kind = res.get('kind')
            if isinstance(kind, str) and kind in _NOT_A_PROBLEM:
                continue
            suppression = suppression_of(res)
            if suppression is not None:
                counts[suppression['state']] = counts.get(suppression['state'], 0) + 1
    return counts


def _merged_suppressions(findings, unplaced):
    """One suppression per merged identity: suppressed only when every row of that identity is (PARSE-08).

    `one_per_identity` keeps one row per tool id; a row the developer did not suppress must keep the merged
    finding open, whichever row it keeps.
    """
    merged = {}
    for finding in findings:
        uid = finding.unique_id_from_tool
        if not uid or id(finding) in unplaced:
            continue
        if uid not in merged:
            merged[uid] = finding.suppression
            continue
        current = merged[uid]
        if current is None or current['state'] != SUPPRESSED:
            continue
        if finding.suppression is None or finding.suppression['state'] != SUPPRESSED:
            merged[uid] = finding.suppression
    return merged


# ---------------------------------------------------------------------------
# PARSE-09 part 1: reading values of the wrong type
# ---------------------------------------------------------------------------

#: A rule's objects that hold text, and the text keys inside each.
_RULE_TEXT_OBJECTS = (('help', ('markdown', 'text')), ('shortDescription', ('text',)), ('fullDescription', ('text',)))


def _clean_rule(rule: dict, where: str) -> dict:
    """`rule` with every value of a type SARIF never has there taken out (noted); itself when nothing is."""
    rule = without_wrong_types(rule, where, text=('id', 'helpUri', 'name'),
                               objects=('properties',) + tuple(key for key, _ in _RULE_TEXT_OBJECTS))
    nested = {}
    for key, texts in _RULE_TEXT_OBJECTS:
        value = rule.get(key)
        if isinstance(value, dict):
            clean = without_wrong_types(value, f'{where}.{key}', text=texts)
            if clean is not value:
                nested[key] = clean
    if nested:
        rule = {**rule, **nested}
    return rule


def _physical_location(location, where: str) -> dict:
    """A result location's `physicalLocation`, with every value of a type SARIF never has there taken out
    (noted); {} when it has none."""
    if not isinstance(location, dict):
        note_unreadable(where, location, 'an object')
        return {}
    at = f'{where}.physicalLocation'
    physical = object_value(location.get("physicalLocation"), at)
    physical = without_wrong_types(physical, at, objects=('artifactLocation', 'region'))
    artifact = without_wrong_types(physical.get("artifactLocation") or {}, f'{at}.artifactLocation', text=('uri',))
    region = without_wrong_types(physical.get("region") or {}, f'{at}.region', integers=('startLine', 'endLine'),
                                 objects=('snippet',))
    snippet = without_wrong_types(region.get("snippet") or {}, f'{at}.region.snippet', text=('text',))
    if snippet is not region.get("snippet"):
        region = {**region, 'snippet': snippet}
    if artifact is not physical.get("artifactLocation") or region is not physical.get("region"):
        physical = {**physical, 'artifactLocation': artifact, 'region': region}
    return physical


# ---------------------------------------------------------------------------
# A rule's help text: mitigation and references (PARSE-09 part 1, decision K4)
# ---------------------------------------------------------------------------
# The regular expressions these functions replace backtracked on long runs of `#`, whitespace or `[`, or on any
# line without the text they looked for, which made them quadratic in the length of a help line: 16,000
# characters took 1.1 s, and the help was read once per result. Each function gives exactly the regex's result
# (tests/test_parse_09_regressions.py compares them on generated text), in one pass.

#: Help text past this many characters is not read (K4). A code constant: it only bounds the mitigation text.
MAX_HELP_CHARS = 20_000

_DIAMOND = '\N{GEM STONE}'
_PRO_LINK = re.compile(r'sg\.run/pro', re.IGNORECASE)
_REFERENCES_WORD = re.compile(r'References:?', re.IGNORECASE)
_REFERENCES_COLON = re.compile(r'References:', re.IGNORECASE)
_REFERENCES_TAG = re.compile(r'<(?:b|strong)>References:?</(?:b|strong)>', re.IGNORECASE)
_REFERENCES_START = re.compile(r'[<#\n]')
_PLAIN_URL = re.compile(r'(https?://[^\s\)]+)')


def _strip_diamond_promos(text: str) -> str:
    """`re.sub(r'#*\\s*💎.*?(?:\\n|$)', '', text, flags=re.IGNORECASE)`: every Semgrep Pro promotion line.

    A match starts at the run of `#` and whitespace (line breaks included) right before a 💎, never before
    where the previous match ended, and ends after the line break that follows the 💎, or at the end.
    """
    out, start, size = [], 0, len(text)
    while True:
        at = text.find(_DIAMOND, start)
        if at < 0:
            out.append(text[start:])
            return ''.join(out)
        begin = at
        while begin > start and text[begin - 1].isspace():
            begin -= 1
        while begin > start and text[begin - 1] == '#':
            begin -= 1
        out.append(text[start:begin])
        end = text.find('\n', at)
        start = size if end < 0 else end + 1


def _drop_pro_link_lines(text: str) -> str:
    """`re.sub(r'.*?sg\\.run/pro.*?(?:\\n|$)', '', text, flags=re.IGNORECASE)`: every line naming sg.run/pro,
    with its line break. Lines end at `\\n` only, as `.` does."""
    out, start, size = [], 0, len(text)
    while start < size:
        end = text.find('\n', start)
        stop = size if end < 0 else end + 1
        if not _PRO_LINK.search(text, start, stop):
            out.append(text[start:stop])
        start = stop
    return ''.join(out)


def _next_references_heading(text: str, start: int):
    """(start, end) of the first match at or after `start` of
    `<(?:b|strong)>References:?</(?:b|strong)>|#+\\s*References:?|(?:\\n\\s*References:)` (IGNORECASE), or None.

    The three alternatives begin with `<`, `#` and a line break, so at most one can match at a position. A run of
    `#`, or a line break with the whitespace after it, reaches the word from every position in it or from none,
    so a run is judged once and skipped.
    """
    size = len(text)
    at = start
    while True:
        found = _REFERENCES_START.search(text, at)
        if found is None:
            return None
        at = found.start()
        char = text[at]
        if char == '<':
            tag = _REFERENCES_TAG.match(text, at)
            if tag:
                return at, tag.end()
            at += 1
            continue
        if char == '#':
            word_at = at
            while word_at < size and text[word_at] == '#':
                word_at += 1
            while word_at < size and text[word_at].isspace():
                word_at += 1
            word = _REFERENCES_WORD.match(text, word_at)
            if word:
                return at, word.end()
            at = word_at
            continue
        word_at = at + 1
        while word_at < size and text[word_at].isspace():
            word_at += 1
        word = _REFERENCES_COLON.match(text, word_at)
        if word:
            return at, word.end()
        at = word_at


def _split_references(text: str):
    """(text before the first References heading, the text from it to the next one or None without a heading):
    the two parts the parser read of `re.split(<the heading pattern>, text, flags=re.IGNORECASE)`."""
    first = _next_references_heading(text, 0)
    if first is None:
        return text, None
    second = _next_references_heading(text, first[1])
    return text[:first[0]], text[first[1]:second[0] if second else len(text)]


def _markdown_link_url(line: str):
    """`re.search(r'\\[.*?\\]\\((https?://[^\\s\\)]+)\\)', line).group(1)`, or None.

    The match starts at the first `[`; from there the first `](http(s)://...)` whose address runs to a `)`
    wins. An address runs to the first whitespace or `)`; that stop is found once for all the candidates
    before it.
    """
    first = line.find('[')
    if first < 0:
        return None
    size, stop, at = len(line), -1, first + 1
    while True:
        close = line.find('](', at)
        if close < 0:
            return None
        begin = close + 2
        for scheme in ('https://', 'http://'):
            if line.startswith(scheme, begin):
                body = begin + len(scheme)
                if stop < body:
                    stop = body
                    while stop < size and not (line[stop].isspace() or line[stop] == ')'):
                        stop += 1
                if body < stop < size and line[stop] == ')':
                    return line[begin:stop]
                break
        at = close + 1


def help_guidance(raw_help):
    """(mitigation, reference URLs) from a rule's help text, Semgrep Pro promotion taken out."""
    mitigation, extracted_refs = "", []
    if not raw_help:
        return mitigation, extracted_refs
    # Strip Semgrep Pro promotional ads (e.g. 💎 Enable cross-file analysis and Pro rules for free at sg.run/pro)
    cleaned_help = _drop_pro_link_lines(_strip_diamond_promos(raw_help[:MAX_HELP_CHARS]))

    # Split out References section
    head, ref_part = _split_references(cleaned_help)
    mitigation = head.strip()
    if ref_part is not None:
        for r_line in ref_part.splitlines():
            # Markdown link: [text](url), else a plain URL
            url = _markdown_link_url(r_line)
            if url is None:
                m_plain = _PLAIN_URL.search(r_line)
                url = m_plain.group(1) if m_plain else None
            if url is not None:
                u = url.strip()
                if u not in extracted_refs:
                    extracted_refs.append(u)
    return mitigation, extracted_refs


def _sarif_scan_meta(runs):
    """RPT-01 part 1: the first run's driver (`version` or `semanticVersion`), the earliest `startTimeUtc` and the
    latest `endTimeUtc` of every invocation, and the run's `automationDetails.id`. Evidence only."""
    driver = {}
    for run in runs:
        if isinstance(run, dict) and isinstance(run.get('tool'), dict) and isinstance(run['tool'].get('driver'), dict):
            driver = run['tool']['driver']
            break
    started, finished = [], []
    for run in runs:
        invocations = run.get('invocations') if isinstance(run, dict) else None
        for invocation in invocations if isinstance(invocations, list) else []:
            if not isinstance(invocation, dict):
                continue
            begin = scan_meta.iso_utc(invocation.get('startTimeUtc'))
            end = scan_meta.iso_utc(invocation.get('endTimeUtc'))
            if begin:
                started.append(begin)
            if end:
                finished.append(end)
    automation = None
    for run in runs:
        details = run.get('automationDetails') if isinstance(run, dict) else None
        if isinstance(details, dict) and scan_meta.text_of(details.get('id'), 200):
            automation = scan_meta.text_of(details.get('id'), 200)
            break
    started_at, finished_at = (min(started) if started else None), (max(finished) if finished else None)
    duration = None
    if started_at and finished_at:
        from datetime import datetime
        fmt = '%Y-%m-%dT%H:%M:%SZ'
        duration = max(0, int((datetime.strptime(finished_at, fmt) - datetime.strptime(started_at, fmt)).total_seconds()))
    return scan_meta.build(
        tool_version=scan_meta.text_of(driver.get('semanticVersion') or driver.get('version'), 50),
        scan_started_at=started_at,
        scan_finished_at=finished_at,
        scan_duration_s=duration,
        automation_id=automation,
    )


class SARIFParser(BaseScanParser):

    reads_source_paths = True    # IAV-11: `source_root` applies

    def describe_report(self, file_obj, filename: str):
        """SARIF is self-identifying: $schema/version plus a runs array. `{}` has
        none of that and is not an empty SARIF log — it is not SARIF."""
        data, diagnostics, replaced = load_json_report_counted(file_obj)
        return with_undecodable(self._describe(data, diagnostics), replaced)

    def _describe(self, data, diagnostics):
        if data is None:
            return False, None, diagnostics, {}
        if not isinstance(data, dict):
            return False, None, ['top level is not a SARIF log object'], {}

        runs = data.get('runs')
        if runs is None:
            return False, None, ['no "runs" key — not a SARIF log'], {}
        if not isinstance(runs, list):
            return False, None, ['"runs" is not a list'], {}

        # A SARIF run may legitimately carry zero results. What it may not do is
        # claim it failed: invocations[].executionSuccessful == false means the
        # tool did not finish, so its (possibly empty) result set says nothing
        # about what still exists.
        if not runs:
            return True, None, ['SARIF log contains no runs'], {'runs': 0, 'results': 0}

        diagnostics = []
        complete = True
        for idx, run in enumerate(runs):
            if not isinstance(run, dict):
                return False, None, [f'run {idx} is not an object'], {}
            # SARIF requires run.tool.driver. A run object without it is not a
            # SARIF run — `{"runs": [{}]}` parses as a log and produces zero
            # results, which is exactly the shape that must not read as a clean
            # scan.
            tool = run.get('tool')
            if not isinstance(tool, dict) or not isinstance(tool.get('driver'), dict):
                return False, None, [f'run {idx} has no tool.driver — not a SARIF run'], {}
            # `results` is optional in SARIF, and its ABSENCE explicitly means
            # "no results are available", not "the tool found nothing". Only a
            # present array is a statement about what exists.
            if 'results' not in run:
                complete = None if complete is not False else False
                diagnostics.append(f'run {idx} omits "results": no result set was reported')
            elif not isinstance(run.get('results'), list):
                return False, None, [f'run {idx} "results" is not a list'], {}
            invocations = run.get('invocations') or []
            if not isinstance(invocations, list):
                # PARSE-09 part 1: it raised TypeError (a 500). Unreadable, it cannot show the run succeeded.
                complete = None if complete is not False else False
                diagnostics.append(f'run {idx} "invocations" is not a list')
                invocations = []
            for inv in invocations:
                if isinstance(inv, dict) and inv.get('executionSuccessful') is False:
                    complete = False
                    reason = ''
                    notes = inv.get('toolExecutionNotifications')
                    for note in (notes if isinstance(notes, list) else []):
                        message = note.get('message') if isinstance(note, dict) else None
                        text = message.get('text') if isinstance(message, dict) else None
                        if text and isinstance(text, str):
                            reason = f': {text}'
                            break
                    diagnostics.append(f'run {idx} reports executionSuccessful=false{reason}')

        detected_tools = []
        for run in runs:
            if isinstance(run, dict):
                d_name = run['tool']['driver'].get('name', '')
                d_name = d_name.strip() if isinstance(d_name, str) else ''
                if d_name:
                    if 'semgrep' in d_name.lower():
                        d_name = 'Semgrep'
                    if d_name not in detected_tools:
                        detected_tools.append(d_name)

        tool_name = detected_tools[0] if detected_tools else None
        coverage = {'runs': len(runs),
                    'results': sum(len(r.get('results') or []) for r in runs if isinstance(r, dict)),
                    'tool_name': tool_name}
        # PARSE-08: how many results the tool itself suppressed, into the import's diagnostics (S4 reads it there).
        suppressions = _suppression_counts(runs)
        if suppressions:
            coverage['suppressions'] = dict(sorted(suppressions.items()))
            text = (f"{sum(suppressions.values())} SARIF results carry suppressions (accepted or no status "
                    f"{suppressions.get(SUPPRESSED, 0)}, underReview {suppressions.get(UNDER_REVIEW, 0)}, "
                    f"rejected {suppressions.get(REJECTED, 0)}")
            if suppressions.get(UNRECOGNISED):
                text += f", unrecognised status {suppressions[UNRECOGNISED]}"
            diagnostics.append(text + ")")
        scan_meta.add_to(coverage, scan_meta.safe(_sarif_scan_meta, runs))
        return True, complete, diagnostics, coverage

    @classmethod
    def detect_tool_name(cls, file_obj) -> str | None:
        """Inspect a SARIF file/stream to identify the scanner driver (e.g. Semgrep)."""
        try:
            pos = file_obj.tell() if hasattr(file_obj, 'tell') else None
            try:
                data, _ = load_json_report(file_obj)
                if isinstance(data, dict):
                    runs = data.get("runs", [])
                    if runs and isinstance(runs, list):
                        for r in runs:
                            if isinstance(r, dict):
                                driver = r.get("tool", {}).get("driver", {})
                                if isinstance(driver, dict):
                                    name = driver.get("name", "").strip()
                                    if name:
                                        if "semgrep" in name.lower():
                                            return "Semgrep"
                                        return name
            finally:
                if pos is not None and hasattr(file_obj, 'seek'):
                    file_obj.seek(pos)
        except Exception:
            pass
        return None

    @staticmethod
    def driver_names(file_obj) -> list[str]:
        """Every run's `tool.driver.name`, in order, blank for a run without one.

        `detect_tool_name` above stops at the first named run, which is enough
        for v2's attribution but not for the v3 rule that every run in one file
        must belong to the same scanner. Reads from the start of the file;
        unreadable input gives an empty list; the position is restored either way.
        """
        names = []
        pos = file_obj.tell() if hasattr(file_obj, 'tell') else None
        try:
            if hasattr(file_obj, 'seek'):
                file_obj.seek(0)
            data, _ = load_json_report(file_obj)
            runs = data.get("runs") if isinstance(data, dict) else None
            for run in runs if isinstance(runs, list) else []:
                driver = run.get("tool", {}).get("driver", {}) if isinstance(run, dict) else {}
                name = driver.get("name", "") if isinstance(driver, dict) else ""
                names.append(name.strip() if isinstance(name, str) else "")
        except Exception:
            names = []
        finally:
            if pos is not None and hasattr(file_obj, 'seek'):
                file_obj.seek(pos)
        return names

    def parse(self, file_obj, filename: str) -> List[ParsedFinding]:
        data = load_json_lenient(file_obj, filename)
        if not isinstance(data, dict):
            raise ParseError(f'{filename}: top level is not a SARIF log object')

        findings, unplaced = [], set()
        tally = _LEVELS.tally()
        runs = data.get("runs", [])
        if not isinstance(runs, list):
            raise ParseError(f'{filename}: "runs" is not a list')
        # A rule's help text is the same for each of its results: read once (PARSE-09 part 1, K4).
        guidance_by_help = {}

        # PARSE-09 part 1: an entry or a value of a type SARIF never has there is noted and read as absent
        # (base.note_unreadable), which makes the report not complete; it used to raise, a 500 for the import.
        for run_index, run in objects_in(runs, 'runs'):
            at = f'runs[{run_index}]'
            rules_map = {}
            tool = run.get("tool") if isinstance(run.get("tool"), dict) else {}
            driver = without_wrong_types(tool.get("driver") if isinstance(tool.get("driver"), dict) else {},
                                         f'{at}.tool.driver', text=('name',), arrays=('rules',))
            driver_name = (driver.get("name") or "").strip()
            is_semgrep = "semgrep" in driver_name.lower()
            rules = driver.get("rules", []) or []
            
            for rule_index, rule in objects_in(rules, f'{at}.tool.driver.rules'):
                rule = _clean_rule(rule, f'{at}.tool.driver.rules[{rule_index}]')
                rules_map[rule.get("id")] = rule

            results = run.get("results", []) or []
            for result_index, res in objects_in(results, f'{at}.results'):
                where = f'{at}.results[{result_index}]'
                res = without_wrong_types(res, where, text=('ruleId', 'correlationGuid', 'kind'),
                                          objects=('message', 'fingerprints'), arrays=('locations',))
                # SARIF `kind`: "pass" means the rule ran and found no problem,
                # "notApplicable" that it did not apply; neither is a finding.
                # Absent means "fail" (PARSE-04, D12).
                if res.get("kind") in _NOT_A_PROBLEM:
                    continue
                rule_id = res.get("ruleId", "") or ""
                rule_def = rules_map.get(rule_id, {})
                properties = rule_def.get("properties") or {}
                
                file_path = ""
                line = None
                end_line = None
                snippet_text = ""
                locations = res.get("locations") or []
                if locations:
                    loc = _physical_location(locations[0], f'{where}.locations[0]')
                    artifact_loc = loc.get("artifactLocation") or {}
                    file_path = _repository_relative_path(artifact_loc.get("uri", ""))
                    
                    region = loc.get("region") or {}
                    line = region.get("startLine")
                    end_line = region.get("endLine")
                    snippet_text = (region.get("snippet") or {}).get("text", "")

                message = without_wrong_types(res.get("message") or {}, f'{where}.message', text=('text',))
                message_text = message.get("text", "")
                title = self._derive_title(rule_id, rule_def, properties, message_text, file_path=file_path, line=line)

                severity = self._normalize_severity(res.get("level"), rule_def, tally)
                raw_description = message_text or (rule_def.get("fullDescription") or {}).get("text", "") or title

                description = self._build_description(
                    raw_description, snippet_text, file_path, line, end_line)

                # Extract CWE (support properties.cwe, properties.tags, and helpUri)
                cwe = ""
                if "cwe" in properties:
                    cwe_prop = properties["cwe"]
                    if isinstance(cwe_prop, list) and cwe_prop:
                        m = re.search(r"CWE-(\d+)", str(cwe_prop[0]), re.IGNORECASE)
                        if m: cwe = m.group(1)
                    elif isinstance(cwe_prop, str):
                        m = re.search(r"CWE-(\d+)", cwe_prop, re.IGNORECASE)
                        if m: cwe = m.group(1)

                prop_tags = properties.get("tags", [])
                if not cwe and isinstance(prop_tags, list):
                    for t in prop_tags:
                        m = re.search(r"CWE-(\d+)", str(t), re.IGNORECASE)
                        if m:
                            cwe = m.group(1)
                            break

                help_uri = rule_def.get("helpUri", "")
                if not cwe and help_uri:
                    m = re.search(r"CWE-(\d+)", help_uri, re.IGNORECASE)
                    if m: cwe = m.group(1)
                # Fallbacks, after every source above (PARSE-04): the rule's
                # relationship to the CWE taxonomy, and a cwe.mitre.org link.
                # Flawfinder states the CWE only this way.
                if not cwe:
                    cwe = _cwe_from_relationships(rule_def.get("relationships"))
                if not cwe and isinstance(help_uri, str):
                    m = _CWE_DEFINITION_URL.search(help_uri)
                    if m: cwe = m.group(1)

                # Tags collection
                tags = ["sarif", "sast"]
                if is_semgrep:
                    tags.append("semgrep")
                    precision = str(properties.get('precision') or '').strip().lower()
                    if precision:
                        tags.append(f"semgrep-precision:{precision}")
                if isinstance(prop_tags, list):
                    for t in prop_tags:
                        t_str = str(t).strip()
                        if is_semgrep and t_str.lower() == 'security':
                            tags.append('security')
                        if "owasp" in t_str.lower():
                            owasp_m = re.match(r"(OWASP-[A-Z0-9]+:\d+)", t_str, re.IGNORECASE)
                            if owasp_m:
                                # Only editions we hold a catalog for. Category
                                # numbers are reused with different meanings
                                # between editions, so a tag we cannot resolve
                                # does not sit there harmlessly -- it matches
                                # the same-numbered category of an edition we
                                # DO have. Semgrep emits OWASP-A01:2017
                                # (Injection) alongside the correct
                                # OWASP-A03:2021/OWASP-A05:2025, and that 2017
                                # tag was landing those findings on the 2025
                                # Broken Access Control page.
                                owasp_tag = owasp_m.group(1).upper()
                                if is_supported_owasp_tag(owasp_tag):
                                    tags.append(owasp_tag)
                            else:
                                tags.append(t_str[:50])

                # Extract Mitigation & Remediation guidance, stripping promo and extracting references
                help_obj = rule_def.get("help") or {}
                raw_help = help_obj.get("markdown", "") or help_obj.get("text", "")
                if raw_help not in guidance_by_help:
                    guidance_by_help[raw_help] = help_guidance(raw_help)
                mitigation, extracted_refs = guidance_by_help[raw_help]

                # References: combine help_uri and extracted refs (deduplicated)
                all_refs = []
                if help_uri and help_uri not in all_refs:
                    all_refs.append(help_uri)
                for er in extracted_refs:
                    if er not in all_refs:
                        all_refs.append(er)
                refs = "\n".join(all_refs)

                # Extract unique tool ID
                unique_id = res.get("correlationGuid", "")
                fingerprints = res.get("fingerprints", {})
                if not unique_id and fingerprints:
                    fingerprints = without_wrong_types(fingerprints, f'{where}.fingerprints',
                                                       text=('matchBasedId/v1', 'matchBasedId'))
                    fp_val = fingerprints.get("matchBasedId/v1") or fingerprints.get("matchBasedId")
                    if fp_val and "requires login" not in fp_val.lower():
                        unique_id = fp_val
                if not unique_id and file_path:
                    unique_id = f"{rule_id}|{file_path}|{line}"

                # SAST-05: identity independent of the line number, from the region's own text. Semgrep OSS writes
                # "requires login" there instead of code; that is no line text, and gives no identity.
                identity_text = '' if 'requires login' in (snippet_text or '').lower() else snippet_text
                identity = sast_identity('sarif', rule_id, file_path, identity_text)

                finding = ParsedFinding(
                    title=title[:510],
                    severity=severity,
                    description=description,
                    mitigation=mitigation,
                    refs=refs,
                    file_path=file_path,
                    line=line,
                    cwe=cwe,
                    unique_id_from_tool=unique_id or rule_id,
                    tags=_dedup(tags),
                    sast_identity=identity,
                    suppression=suppression_of(res),
                )
                if not unique_id:
                    unplaced.add(id(finding))
                findings.append(finding)

        # Merge only results that name a place (a location or the tool's own
        # fingerprint). Without either, the identity is the bare rule id, and two
        # such results are not "the same issue at the same place" (PARSE-04, D9).
        tally.flush(filename)
        merged_suppressions = _merged_suppressions(findings, unplaced)
        kept = one_per_identity(findings, keep_all=lambda f: id(f) in unplaced)
        for finding in kept:
            if finding.unique_id_from_tool in merged_suppressions and id(finding) not in unplaced:
                finding.suppression = merged_suppressions[finding.unique_id_from_tool]
        return kept

    def _normalize_severity(self, level, rule_def: dict, tally) -> str:
        # SARIF 2.1.0 §3.27.10: a result without `level` takes its rule's
        # defaultConfiguration.level. Semgrep and CodeQL put the level there
        # only; it used to be skipped, so every such result read as Medium
        # (PARSE-04, organizer decision D14). Then CodeQL's problem.severity,
        # then the spec default. A word no table knows is passed over like a
        # missing one, and counted (PARSE-05).
        default_configuration = rule_def.get("defaultConfiguration")
        rule_level = default_configuration.get("level") if isinstance(default_configuration, dict) else None
        properties = rule_def.get("properties")
        problem = properties.get("problem") if isinstance(properties, dict) else None
        problem_severity = problem.get("severity") if isinstance(problem, dict) else None
        for words, candidate in ((_LEVELS, level), (_LEVELS, rule_level), (_PROBLEM_SEVERITY, problem_severity)):
            if candidate is None or not str(candidate).strip():
                continue
            severity = words.lookup(candidate)
            if severity is not None:
                return severity
            tally.miss(candidate)
        return _DEFAULT_SEVERITY

    def _build_description(self, raw_description: str, snippet_text: str,
                           file_path: str, line, end_line) -> str:
        """HTML description with the snippet escaped; see `sast_common.code_block_description`."""
        return code_block_description(raw_description, snippet_text, file_path, line, end_line)

    def _derive_title(self, rule_id: str, rule_def: dict, properties: dict, message_text: str, file_path: str = "", line: int | None = None) -> str:
        """Derive an industry-standard finding title: CWE-ID: Vulnerability Name (file:line)."""
        tags = properties.get("tags", []) if isinstance(properties.get("tags"), list) else []
        cwe_id = None
        cwe_name = ""

        # 1. Extract CWE ID & name from tags (e.g. CWE-601: URL Redirection... ('Open Redirect'))
        for t in tags:
            m = re.match(r"CWE-(\d+):\s*(.+)", str(t))
            if m:
                cwe_id = m.group(1)
                full_title = m.group(2).strip()
                m_alias = re.search(r"\(\'([^\']+)\'\)", full_title)
                if m_alias:
                    cwe_name = m_alias.group(1).strip()
                else:
                    cwe_name = _without_parentheses(full_title).strip()
                break

        # Check properties.cwe if tag didn't provide ID
        if not cwe_id and "cwe" in properties:
            cwe_prop = properties["cwe"]
            cwe_val = cwe_prop[0] if isinstance(cwe_prop, list) and cwe_prop else str(cwe_prop)
            m = re.search(r"CWE-(\d+)", str(cwe_val), re.I)
            if m:
                cwe_id = m.group(1)

        # 2. Rule slug from rule_id
        parts = [p for p in rule_id.split(".") if p]
        slug = parts[-1] if parts else ""
        slug_title = slug.replace("-", " ").replace("_", " ").strip().title()
        for acr in ["Xss", "Csrf", "Url", "Sql", "Html", "Ssl", "Tls", "Api", "Jwt", "Xml", "Xxe"]:
            slug_title = re.sub(rf"\b{acr}\b", acr.upper(), slug_title, flags=re.IGNORECASE)

        # 3. Determine core vulnerability name
        short_desc = ((rule_def.get("shortDescription") or {}).get("text") or "").strip()
        if short_desc and not short_desc.lower().startswith("semgrep finding:") and len(short_desc) <= 50:
            core_name = short_desc
        elif cwe_name:
            core_name = cwe_name
        elif slug_title and 3 <= len(slug_title) <= 50:
            core_name = slug_title
        elif message_text:
            core_name = re.split(r"(?<=[.!?])\s+", message_text.strip())[0][:50]
        else:
            core_name = rule_def.get("name") or rule_id or "Security Finding"

        # 4. Prefix with CWE ID if available
        prefix = f"CWE-{cwe_id}: {core_name}" if cwe_id else core_name

        # 5. Suffix with file + line if available
        if file_path:
            loc = f"{file_path}:{line}" if line else file_path
            return f"{prefix} ({loc})"

        return prefix
