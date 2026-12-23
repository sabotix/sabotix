"""Gosec's JSON output (`gosec -fmt=json ./...`), scan type "Gosec Scanner".

Shape (gosec 2.x)::

    {"Golang errors": {"<file>": [{"line", "column", "error"}]},
     "Issues": [{"severity", "confidence", "cwe": {"id", "url"}, "rule_id": "G201",
                 "details", "file", "code", "line": "42" | "20-22", "column",
                 "nosec", "suppressions"}],
     "Stats": {"files", "lines", "nosec", "found"}, "GosecVersion": "2.21.4"}

Gosec reports absolute file paths (the checkout directory of the machine that
ran it). They are kept as reported, apart from the manual-scan runner's own
checkout root and the directory a v3 upload names in `source_root` (IAV-11):
another prefix cannot be told apart from a real directory.

Suppressions (PARSE-08, part 2). gosec leaves an issue out of the report when a
`#nosec` (or `//gosec:disable`) annotation covers it, unless it is asked to list
it: `-track-suppressions` (gosec 2.9.4, 2021-12-09, and later) writes
`suppressions: [{"kind": "inSource" | "external", "justification": "..."}]`, the
SARIF shape (`external` is a rule excluded with `-exclude`, justification
"Globally suppressed."); `-show-ignored` alone writes `nosec: true` and no
detail. Such an issue is a finding that carries its suppression, and the import
makes it a false positive. A report made without either flag has no suppressed
issue in it, so there is nothing to read; `-nosec` makes gosec ignore the
annotations and report everything.
"""
import html

from . import ParseError
from .severity_words import SeverityWords
from .base import BaseScanParser, ParsedFinding, load_json_report
from .sarif import SUPPRESSED, suppression_of
from .identity import one_per_identity_keeping_suppressed
from .sast_common import (GOSEC_NUMBERED_LINE, code_block_description, cwe_number, flagged_numbered_text,
                          sast_identity, source_path)

_SEVERITY = SeverityWords('GosecParser', {'high': 'High', 'medium': 'Medium', 'low': 'Low'})


def _is_issue(item):
    return (isinstance(item, dict) and isinstance(item.get('rule_id'), str) and item.get('rule_id')
            and isinstance(item.get('file'), str) and 'severity' in item)


def _line_span(value):
    """(start, end) from gosec's `"42"` or `"20-22"`; (None, None) when unreadable."""
    parts = str(value or '').split('-', 1)
    try:
        start = int(parts[0])
    except ValueError:
        return None, None
    try:
        end = int(parts[1]) if len(parts) > 1 else start
    except ValueError:
        end = start
    return start, end


def _suppression(item):
    """What gosec records about suppressing this issue, or None (PARSE-08, part 2).

    `suppressions` is read by the SARIF rule (`sarif.suppression_of`): gosec writes no status, so a listed
    suppression is an accepted one. `nosec: true` without a `suppressions` list (`-show-ignored` alone) can only be
    a `#nosec` annotation: `inSource`, no justification. Anything else, a `suppressions` that is not a list of
    objects included, is no suppression: a decision we cannot read does not close a finding.
    """
    found = suppression_of({'suppressions': item.get('suppressions')})
    if found is None and item.get('nosec') is True:
        found = suppression_of({'suppressions': [{'kind': 'inSource'}]})
    return found


def _flagged_code(item, line, end_line):
    """The flagged lines' text out of gosec's `code` (SAST-05). gosec 2.x numbers each line (``27: <text>``) and
    prints the neighbours too; an older run writes the flagged line alone, with no number. A snippet that is not
    numbered up to the flagged line is taken whole, a numbered one without that line gives nothing."""
    code = item.get('code')
    if not isinstance(code, str) or not code.strip():
        return ''
    rows = [row for row in code.splitlines() if row.strip()]
    if rows and all(GOSEC_NUMBERED_LINE.match(row) for row in rows):
        return flagged_numbered_text(code, line, end_line, GOSEC_NUMBERED_LINE)
    return code


class GosecParser(BaseScanParser):

    reads_source_paths = True    # IAV-11: `source_root` applies

    def describe_report(self, file_obj, filename: str):
        """Complete when gosec wrote its `Stats` and no package failed to build.
        A `Golang errors` entry is a package gosec could not type-check, and it
        skips analysing it, so findings there are unknown."""
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            return False, None, diagnostics, {}
        if not isinstance(data, dict):
            return False, None, ['top level is not a gosec report object'], {}
        issues = data.get('Issues')
        if not isinstance(issues, list):
            return False, None, ['no "Issues" list — not a gosec report'], {}
        foreign = [i for i, item in enumerate(issues) if not _is_issue(item)]
        if foreign:
            return False, None, [f'Issues {foreign[:5]} are not gosec issues (rule_id/file/severity)'], {}

        coverage = {'issues': len(issues), 'tool_name': 'Gosec'}
        # PARSE-08: how many issues gosec itself suppressed, into the import's diagnostics. A note, not a doubt
        # about the run: it changes neither completeness nor what a complete report may close.
        notes = []
        suppressed = sum(1 for item in issues if _suppression(item) is not None)
        if suppressed:
            coverage['suppressions'] = {SUPPRESSED: suppressed}
            notes.append(f'{suppressed} gosec issues carry suppressions '
                         f'(#nosec annotations or rules excluded for the run)')
        golang_errors = data.get('Golang errors')
        if isinstance(golang_errors, dict) and golang_errors:
            names = ', '.join(sorted(golang_errors)[:5])
            return True, None, [f'gosec could not build {len(golang_errors)} file(s): {names}'] + notes, coverage
        if not isinstance(data.get('Stats'), dict):
            return True, None, ['no "Stats": no evidence the run finished'] + notes, coverage
        return True, True, notes, coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        data, diagnostics = load_json_report(file_obj)
        if not isinstance(data, dict) or not isinstance(data.get('Issues'), list):
            raise ParseError(f'{filename}: not a gosec report ({"; ".join(diagnostics) or "no Issues list"})')

        tally = _SEVERITY.tally()
        findings = []
        for item in data['Issues']:
            # `#nosec` or an external suppression: the developer has recorded a decision on this line, and gosec
            # itself does not count it as found. It is still a finding, carrying that decision (PARSE-08): the
            # import makes it a false positive, and reopens it when a later report no longer suppresses it.
            if not _is_issue(item):
                continue
            findings.append(self._finding(item, tally))
        tally.flush(filename)
        return one_per_identity_keeping_suppressed(findings)

    def _finding(self, item, tally) -> ParsedFinding:
        rule_id = item['rule_id']
        file_path = source_path(item['file'])
        line, end_line = _line_span(item.get('line'))
        details = str(item.get('details') or rule_id)

        cwe = item.get('cwe') if isinstance(item.get('cwe'), dict) else {}
        refs = [str(cwe['url'])] if cwe.get('url') else []
        refs.append(f'https://securego.io/docs/rules/{rule_id.lower()}.html')

        description = code_block_description(details, str(item.get('code') or ''), file_path, line, end_line)
        description += f"<p>Rule: <code>{html.escape(rule_id)}</code></p>"

        tags = ['sast', 'gosec']
        confidence = str(item.get('confidence') or '').strip().lower()
        if confidence:
            tags.append(f'gosec-confidence:{confidence}')

        return ParsedFinding(
            title=f'{rule_id}: {details}'[:510],
            severity=tally.read(item.get('severity')),
            description=description,
            refs='\n'.join(refs),
            file_path=file_path,
            line=line,
            cwe=cwe_number(cwe.get('id')),
            unique_id_from_tool=f'{rule_id}|{file_path}|{line}',
            tags=tags,
            sast_identity=sast_identity('gosec', rule_id, file_path, _flagged_code(item, line, end_line)),
            suppression=_suppression(item),
        )
