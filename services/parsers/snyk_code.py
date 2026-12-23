"""Snyk Code's SARIF output (`snyk code test --sarif`), scan type "Snyk Code Scan" (PARSE-13).

A SARIF reader that knows Snyk's own fields. It is a `SARIFParser` for the report checks (structure, `runs`,
`executionSuccessful`, PARSE-08's suppression counts) and differs where Snyk does. The generic parser is untouched:
a Snyk Code report under `scan_type=SARIF` reads exactly as before.

Shape (Snyk CLI 1.13xx; `github.com/snyk/code-client-go/sarif` is the Go model)::

    {"runs": [{"tool": {"driver": {"name": "SnykCode", "rules": [{"id": "javascript/Sqli",
                "shortDescription": {"text": "SQL Injection"}, "defaultConfiguration": {"level": "error"},
                "help": {"markdown": "## Details ... ## Best practices for prevention ..."},
                "properties": {"categories": ["Security", "InTest"], "cwe": ["CWE-89"], "precision": ...}}]}},
               "results": [{"ruleId", "ruleIndex", "level", "message": {"text"}, "locations": [...],
                            "fingerprints": {"0", "1", "identity", "snyk/asset/finding/v1", ...},
                            "codeFlows": [...], "suppressions": [...],
                            "properties": {"priorityScore", "priorityScoreFactors", "isAutofixable",
                                           "snykPolicy/v1"}}],
               "properties": {"coverage": [{"lang", "files", "isSupported", "type": "SUPPORTED|FAILED_PARSING"}]}}]}

Decisions (plan: internal plan PARSE-13):

- **Severity is the SARIF `level`** (K2 = a, user decision 2026-09-30): error High, warning Medium, note Low.
  Snyk's priority score (0-1000) goes into the description and never decides the severity; on Snyk's own sample
  174 of 204 findings are `note` (Low) and 17 `warning` (Medium), where the score's band would call many Medium.
  `snykPolicy/v1` (a severity override an organisation set in Snyk) is shown in the description, not applied.
- **Identity is Snyk's own id, not the line** (K4; `identity` first by the organizer's decision, 2026-09-30). The
  first of `identity`, `snyk/asset/finding/v1` (or `.../assets/...`), fingerprint `0` a result carries, written with
  its source (`snyk-identity:`, `snyk-asset:`, `fp0:`); a result with none is keyed by rule, file and line (`loc:`).
  `identity` is on every result of the CLI samples; the asset id is on 2 of 11 results of Snyk's goof data, and
  there one value sits on two different findings; fingerprint `0` moved with the line in every one of the 7 results
  that moved between the two DefectDojo samples. `snyk/org/project/finding/v1` is not used: it belongs to one
  project and branch, and a stream takes every branch. Fingerprint `1` is a similarity sketch that many findings
  share (26 groups in the 206-result sample), so it is no identity. The hash field is this id alone.
  An id shared by results at different places identifies none of them: those results keep their id plus a place
  digest, so two issues never merge.
- **A run that could not parse files is not complete** (K3 = a, the Gosec/Bandit precedent): `FAILED_PARSING`
  entries in `run.properties.coverage` mean findings in those files are unknown, so the report closes nothing.
  A coverage list that names no analysed file is not a clean scan either.
- **Ignored results** (`--include-ignores`, or Snyk's report flow) carry `suppressions`; they go through
  PARSE-08's path (`scanner_suppression_service`). Snyk's ignore is `external` (kept in Snyk, not in the source),
  and its API spells the review status `state` where the CLI writes `status`; both are read. The category
  (`wont-fix`, `not-vulnerable`, `temporary-ignore`), the expiry and who ignored it (the name only: K5, the
  e-mail is never read) go into the reason text. `underReview` and `rejected` are not ignores (SARIF SDK rule).
- Only driver `SnykCode` is a Snyk Code report: another tool's SARIF is refused (`format_valid=False`), which is
  what keeps its clean run from reading as "complete, nothing found" and closing a stream.

Report text is data: every field is type-checked, bounded, and HTML-escaped where it becomes markup.
"""
import hashlib
import html
import io
import json
import re

from . import ParseError
from .base import ParsedFinding, read_text
from .fields import as_array as _list
from .identity import collapse_same_identity
from .report_reading import bounded
from .sarif import SARIFParser, SUPPRESSED, suppression_of
from .sast_common import as_list, cwe_number, source_path
from .severity_words import SeverityWords

#: K2 = (a). SARIF 2.1.0 §3.27.10 levels; Snyk writes error, warning and note.
_LEVELS = SeverityWords('SnykCodeParser', {'error': 'High', 'warning': 'Medium', 'note': 'Low', 'none': 'Info'})

#: A result with no level anywhere is a "warning" (SARIF 2.1.0 §3.27.10).
_DEFAULT_SEVERITY = 'Medium'

#: SARIF result kinds that report the absence of a problem (§3.27.9); neither is a finding.
_NOT_A_PROBLEM = frozenset({'pass', 'notApplicable'})

#: K4: (prefix, fingerprint keys), in the order the first source a result has a value for is its identity.
#: `identity` leads (organizer decision 2026-09-30): it is on every result of the CLI samples, where the asset id is
#: sparse and, in Snyk's own goof data, shared by two findings. Snyk's documentation writes `assets`, its Go model
#: `asset`; both are read.
_UID_SOURCES = (
    ('snyk-identity', ('identity',)),
    ('snyk-asset', ('snyk/asset/finding/v1', 'snyk/assets/finding/v1')),
    ('fp0', ('0',)),
)

#: n_finding.unique_id_from_tool is String(500).
_UID_LIMIT = 450

_MESSAGE_LIMIT = 4000
_MITIGATION_LIMIT = 4000
_JUSTIFICATION_LIMIT = 1000

_PREVENTION = re.compile(r'(best practices for prevention|remediation|how to fix|recommendations?)\b', re.IGNORECASE)
_REFERENCES = re.compile(r'references?\b', re.IGNORECASE)
_URL = re.compile(r'https?://[^\s)<>\]"\']+')


# ---------------------------------------------------------------------------------------------------------------
# Small readers: a report field of the wrong type is skipped, never an exception
# ---------------------------------------------------------------------------------------------------------------

def _dict(value):
    return value if isinstance(value, dict) else {}


def _text(value):
    """Text only, trimmed: a number or a boolean is '' here (`fields.text` reads them as '5' and 'False')."""
    return value.strip() if isinstance(value, str) else ''


def _one_line(value, limit):
    """Whitespace, newlines included, folded to single spaces, then cut at `limit` characters."""
    return ' '.join(value.split())[:limit] if isinstance(value, str) else ''


def _int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _digest(text, length=12):
    return hashlib.sha256(str(text).encode('utf-8', errors='replace')).hexdigest()[:length]


def _loads(text):
    """(data, diagnostics); data is None when the text is not JSON."""
    if not text.strip():
        return None, ['report is empty']
    try:
        return json.loads(text), []
    except (ValueError, RecursionError) as exc:     # a document nested too deep is refused, not a 500
        return None, [f'not valid JSON: {type(exc).__name__}']


#: The driver names of a Snyk Code report, as the scanner catalog matches a driver (`_driver_match`): case, spaces and
#: hyphens do not count, and a longer name that starts with one does. Snyk's API, the CLI's newer flow and the
#: DefectDojo samples write `SnykCode`. One fixture in Snyk's CLI repository (`test-sarif-no-null-fields.json`) names
#: the driver `snyk-cli` instead; it is refused for now (plan PARSE-13, open question), and accepting it means adding
#: `snykcli` here and `snyk-cli` to the catalog row's drivers.
_DRIVER_PREFIXES = ('snykcode',)


def _is_snyk_code_driver(name):
    return re.sub(r'[\s\-_]+', '', name).lower().startswith(_DRIVER_PREFIXES)


def _not_snyk_code(data):
    """Why `data` is not a Snyk Code report, or '' when every run's driver is Snyk Code's."""
    for index, run in enumerate(_list(_dict(data).get('runs'))):
        name = _dict(_dict(_dict(run).get('tool')).get('driver')).get('name')
        if isinstance(name, str) and _is_snyk_code_driver(name):
            continue
        shown = repr(_one_line(name, 60)) if _text(name) else 'a driver with no readable name'
        return (f'run {index} comes from {shown}, not from Snyk Code (tool.driver.name "SnykCode"); '
                f'upload another tool\'s SARIF under its own scan type')
    return ''


# ---------------------------------------------------------------------------------------------------------------
# Coverage (K3)
# ---------------------------------------------------------------------------------------------------------------

def _coverage(data):
    """(files analysed, {language: files that failed to parse}) over every run, or None when no run has a list."""
    analysed, failed, present = 0, {}, False
    for run in _list(_dict(data).get('runs')):
        entries = _dict(_dict(run).get('properties')).get('coverage')
        if not isinstance(entries, list):
            continue
        present = True
        for entry in entries:
            entry = _dict(entry)
            files = _int(entry.get('files')) or 0
            kind = _text(entry.get('type')).upper()
            if kind == 'FAILED_PARSING':
                if files > 0:
                    language = _one_line(entry.get('lang'), 40) or 'unknown language'
                    failed[language] = failed.get(language, 0) + files
            elif entry.get('isSupported') is True or kind == 'SUPPORTED':
                analysed += max(files, 0)
    return (analysed, failed) if present else None


# ---------------------------------------------------------------------------------------------------------------
# A result
# ---------------------------------------------------------------------------------------------------------------

def _date(value):
    text = _one_line(value, 40)
    match = re.match(r'\d{4}-\d{2}-\d{2}', text)
    return match.group(0) if match else text[:20]


def _ignore_note(entry):
    """`wont-fix, expires 2026-12-31, ignored 2026-09-01 by Jane Doe: <justification>`, whatever part is there.

    The ignorer's e-mail is not read (K5); the name is written into the reason only.
    """
    properties = _dict(entry.get('properties'))
    bits = []
    category = _one_line(properties.get('category'), 40)
    if category:
        bits.append(category)
    expires = _date(properties.get('expiration'))
    if expires:
        bits.append(f'expires {expires}')
    who = _one_line(_dict(properties.get('ignoredBy')).get('name'), 80)
    on = _date(properties.get('ignoredOn'))
    if who or on:
        bits.append('ignored' + (f' {on}' if on else '') + (f' by {who}' if who else ''))
    head = ', '.join(bits)
    text = _one_line(entry.get('justification'), _JUSTIFICATION_LIMIT)
    return f'{head}: {text}' if head and text else (head or text)


def _suppression(result):
    """PARSE-08's suppression of this result, read the Snyk way; None when it carries none."""
    entries = [entry for entry in _list(result.get('suppressions')) if isinstance(entry, dict)]
    if not entries:
        return None
    normalised = []
    for entry in entries:
        # The API writes `state`; the CLI `status`. An empty one is no status (SARIF: accepted).
        status = _text(entry.get('status')) or _text(entry.get('state')) or None
        # Snyk keeps an ignore in its own policy, not in the source: external unless the report says otherwise.
        kind = entry.get('kind') if entry.get('kind') in ('inSource', 'external') else 'external'
        normalised.append({**entry, 'status': status, 'kind': kind})
    found = suppression_of({'suppressions': normalised})
    if found is None:
        return None
    notes = [note for note in (_ignore_note(entry) for entry in entries) if note]
    found['justification'] = _one_line(' | '.join(notes), _JUSTIFICATION_LIMIT)
    return found


def _combine(current, incoming):
    """One finding, several rows: suppressed only when every row is; the first row that is not wins."""
    if current is None or current['state'] != SUPPRESSED:
        return current
    if incoming is None or incoming['state'] != SUPPRESSED:
        return incoming
    return current


def _bounded_uid(uid):
    if len(uid) <= _UID_LIMIT:
        return uid
    return f"{uid.split(':', 1)[0]}:sha256:{hashlib.sha256(uid.encode('utf-8', errors='replace')).hexdigest()}"


def _identity(result, rule_id, path, line, message):
    """K4: Snyk's own id, written with its source; the place only when the result has no id."""
    fingerprints = _dict(result.get('fingerprints'))
    for prefix, keys in _UID_SOURCES:
        for key in keys:
            value = _text(fingerprints.get(key))
            if value:
                return _bounded_uid(f'{prefix}:{value}')
    if path or line is not None:
        return _bounded_uid(f'loc:{rule_id}|{path}|{line}')
    return _bounded_uid(f'loc:{rule_id}|msg:{_digest(message, 16)}')


def _headings(markdown):
    """[(line index, heading level, heading text)] of a Markdown text, in one linear pass."""
    headings = []
    for index, line in enumerate(markdown.splitlines()):
        stripped = line.strip()
        if not stripped.startswith('#'):
            continue
        level = len(stripped) - len(stripped.lstrip('#'))
        if 1 <= level <= 6:
            headings.append((index, level, stripped[level:].strip().rstrip('#').strip()))
    return headings


def _section(markdown, wanted):
    """The body under the first heading `wanted` matches, up to the next heading of the same or a higher level."""
    lines = markdown.splitlines()
    headings = _headings(markdown)
    for position, (index, level, text) in enumerate(headings):
        if not wanted.match(text):
            continue
        end = len(lines)
        for next_index, next_level, _ in headings[position + 1:]:
            if next_level <= level:
                end = next_index
                break
        return '\n'.join(lines[index + 1:end]).strip()
    return ''


def _help_markdown(rule):
    help_block = _dict(rule.get('help'))
    for key in ('markdown', 'text'):
        if isinstance(help_block.get(key), str) and help_block[key].strip():
            return help_block[key]
    return ''


def _references(rule, markdown):
    refs = []
    for candidate in [_text(rule.get('helpUri'))] + _URL.findall(_section(markdown, _REFERENCES)):
        if candidate.startswith(('http://', 'https://')) and candidate[:500] not in refs:
            refs.append(candidate[:500])
    return '\n'.join(refs[:20])


def _flow_steps(result):
    """The longest data flow of the result, in steps."""
    steps = 0
    for flow in _list(result.get('codeFlows')):
        for thread in _list(_dict(flow).get('threadFlows')):
            steps = max(steps, len(_list(_dict(thread).get('locations'))))
    return steps


def _facts(result, properties):
    """The sentence of Snyk's own ratings: priority score and its factors, autofix, data flow, severity policy."""
    facts = []
    score = _int(properties.get('priorityScore'))
    if score is not None:
        factors = [_one_line(_dict(factor).get('type'), 40) for factor in _list(properties.get('priorityScoreFactors'))
                   if isinstance(factor, dict) and factor.get('label') is not False]
        factors = [name for name in factors if name][:8]
        facts.append(f'Priority score {score}' + (f' ({", ".join(factors)})' if factors else ''))
    if properties.get('isAutofixable') is True:
        facts.append('Autofix: available')
    elif properties.get('isAutofixable') is False:
        facts.append('Autofix: not available')
    steps = _flow_steps(result)
    if steps:
        facts.append(f'Data flow: {steps} step{"" if steps == 1 else "s"}')
    policy = _dict(properties.get('snykPolicy/v1'))
    now, was = _one_line(policy.get('severity'), 20), _one_line(policy.get('originalSeverity'), 20)
    if now:
        facts.append(f'Snyk severity policy: {now}' + (f' (was {was})' if was else ''))
    return facts


class SnykCodeParser(SARIFParser):

    def describe_report(self, file_obj, filename: str):
        """The SARIF checks, then Snyk Code's own: every run's driver, and the coverage (K3).

        Complete when SARIF says so and the coverage shows files were analysed and none failed to parse.
        """
        text = read_text(file_obj)
        data, diagnostics = _loads(text)
        if data is None:
            return False, None, diagnostics, {}
        try:
            valid, complete, notes, coverage = super().describe_report(io.StringIO(text), filename)
        except (AttributeError, TypeError, ValueError, KeyError, IndexError):
            # The generic checks assume well-typed nested values; a report that breaks them is refused, not a 500.
            return False, None, ['not a readable SARIF log: a field has an unexpected type'], {}
        if valid is not True:
            return valid, complete, notes, coverage
        foreign = _not_snyk_code(data)
        if foreign:
            return False, None, [foreign], {}

        notes = list(notes)
        seen = _coverage(data)
        if seen is not None:
            analysed, failed = seen
            coverage['files_analysed'] = analysed
            if failed:
                coverage['failed_parsing'] = dict(failed)
                top = sorted(failed.items(), key=lambda item: (-item[1], item[0]))[:5]
                notes.append(f'Snyk Code could not parse {sum(failed.values())} file(s) '
                             f'({", ".join(f"{lang} {count}" for lang, count in top)}): findings in them are '
                             f'unknown, so this report closes nothing')
            elif analysed == 0:
                notes.append('Snyk Code coverage lists no analysed file: nothing shows the run looked at any source')
            if (failed or analysed == 0) and complete is True:
                complete = None
        return True, complete, notes, coverage

    def parse(self, file_obj, filename: str):
        data, diagnostics = _loads(read_text(file_obj))
        if data is None:
            raise ParseError(f'{filename}: {"; ".join(diagnostics)}')
        runs = _dict(data).get('runs')
        if not isinstance(runs, list):
            raise ParseError(f'{filename}: not a SARIF log (no "runs" list)')
        foreign = _not_snyk_code(data)
        if foreign:
            raise ParseError(f'{filename}: {foreign}')

        tally = _LEVELS.tally()
        findings, places = [], {}
        for run in runs:
            rules = _list(_dict(_dict(_dict(run).get('tool')).get('driver')).get('rules'))
            by_id = {}
            for rule in rules:
                rule_id = _text(_dict(rule).get('id'))
                if rule_id and rule_id not in by_id:
                    by_id[rule_id] = rule
            for result in _list(_dict(run).get('results')):
                if not isinstance(result, dict):
                    continue
                kind = result.get('kind')
                if isinstance(kind, str) and kind in _NOT_A_PROBLEM:
                    continue
                finding, place = self._finding(result, by_id, rules, tally)
                findings.append(finding)
                places[id(finding)] = place
        tally.flush(filename)

        # An id shared by results at different places identifies none of them: keep the places apart.
        groups = {}
        for finding in findings:
            groups.setdefault(finding.unique_id_from_tool, []).append(finding)
        for uid, group in groups.items():
            if len({places[id(finding)] for finding in group}) > 1:
                for finding in group:
                    finding.unique_id_from_tool = _bounded_uid(f'{uid}|{_digest("|".join(map(str, places[id(finding)])))}')

        # One finding per id (an issue Snyk reports twice on one line), ignored only when every row is.
        combined = {}
        for finding in findings:
            uid = finding.unique_id_from_tool
            combined[uid] = _combine(combined[uid], finding.suppression) if uid in combined else finding.suppression
        kept = collapse_same_identity(findings)
        for finding in kept:
            finding.suppression = combined[finding.unique_id_from_tool]
        return kept

    def _finding(self, result, by_id, rules, tally):
        """(ParsedFinding, place) of one result; the place is (rule, file, line), the key of the id check."""
        rule_id = _text(result.get('ruleId'))
        rule = by_id.get(rule_id)
        if rule is None:
            index = _int(result.get('ruleIndex'))
            rule = rules[index] if index is not None and 0 <= index < len(rules) else {}
        rule = _dict(rule)
        rule_properties = _dict(rule.get('properties'))
        properties = _dict(result.get('properties'))

        locations = _list(result.get('locations'))
        physical = _dict(_dict(locations[0]).get('physicalLocation')) if locations else {}
        uri = _dict(physical.get('artifactLocation')).get('uri')
        path = source_path(uri) if isinstance(uri, str) else ''
        line = _int(_dict(physical.get('region')).get('startLine'))
        line = line if line is not None and line >= 1 else None

        message = _one_line(_dict(result.get('message')).get('text'), _MESSAGE_LIMIT)
        cwe = next((number for number in (cwe_number(label) for label in as_list(rule_properties.get('cwe')))
                    if number), '')
        name = (_one_line(_dict(rule.get('shortDescription')).get('text'), 300) or _one_line(rule.get('name'), 300)
                or rule_id.rsplit('/', 1)[-1] or re.split(r'(?<=[.!?])\s+', message)[0][:120] or 'Snyk Code issue')
        title = f'CWE-{cwe}: {name}' if cwe else name

        severity = self._severity(result, rule, tally)
        facts = _facts(result, properties)
        parts = [f'<p>{html.escape(message or name)}</p>']
        if facts:
            parts.append(f'<p>{html.escape(". ".join(facts))}.</p>')
        if rule_id:
            parts.append(f'<p>Rule: <code>{html.escape(rule_id)}</code></p>')

        tags = ['snyk-code', 'sast']
        if 'intest' in {str(category).strip().lower() for category in as_list(rule_properties.get('categories'))}:
            tags.append('snyk-code:in-test')

        markdown = _help_markdown(rule)
        finding = ParsedFinding(
            title=title[:510],
            severity=severity,
            description=''.join(parts),
            mitigation=bounded(_section(markdown, _PREVENTION), _MITIGATION_LIMIT),
            refs=_references(rule, markdown),
            file_path=path,
            line=line,
            cwe=cwe,
            unique_id_from_tool=_identity(result, rule_id, path, line, message),
            tags=tags,
            suppression=_suppression(result),
        )
        return finding, (rule_id, path, line)

    def _severity(self, result, rule, tally):
        """K2: the result's `level`, else its rule's default level, else SARIF's default. A word no table knows is
        passed over like a missing one, and counted (PARSE-05)."""
        for candidate in (result.get('level'), _dict(rule.get('defaultConfiguration')).get('level')):
            if candidate is None or not str(candidate).strip():
                continue
            severity = _LEVELS.lookup(candidate)
            if severity is not None:
                return severity
            tally.miss(candidate)
        return _DEFAULT_SEVERITY
