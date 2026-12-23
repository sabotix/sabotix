"""Bandit's JSON output (`bandit -r . -f json`), scan type "Bandit Scan".

Shape (Bandit 1.7/1.8)::

    {"errors": [{"filename", "reason"}], "generated_at": "...",
     "metrics": {"_totals": {...}, "<file>": {...}},
     "results": [{"test_id": "B602", "test_name", "filename", "line_number",
                  "line_range", "issue_severity", "issue_confidence",
                  "issue_cwe": {"id", "link"}, "issue_text", "code", "more_info"}]}
"""
import html

from . import ParseError
from .severity_words import SeverityWords
from .base import BaseScanParser, ParsedFinding, load_json_report
from .identity import one_per_identity
from .sast_common import (BANDIT_NUMBERED_LINE, code_block_description, cwe_number, flagged_numbered_text,
                          sast_identity, source_path)

#: Bandit's three levels, plus UNDEFINED, which it writes for a plugin that set
#: no severity; that is "no rating", read as Info on purpose.
_SEVERITY = SeverityWords('BanditParser', {
    'high': 'High', 'medium': 'Medium', 'low': 'Low', 'undefined': 'Info',
})


def _is_result(item):
    return (isinstance(item, dict) and isinstance(item.get('test_id'), str) and item.get('test_id')
            and isinstance(item.get('filename'), str) and 'issue_severity' in item)


class BanditParser(BaseScanParser):

    reads_source_paths = True    # IAV-11: `source_root` applies

    def describe_report(self, file_obj, filename: str):
        """Complete when Bandit wrote its `metrics` totals and reported no file it
        failed to read. An `errors` entry is a file Bandit could not parse (a
        syntax error, an encoding it could not read): findings in that file are
        unknown, so the run may not close them."""
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            return False, None, diagnostics, {}
        if not isinstance(data, dict):
            return False, None, ['top level is not a Bandit report object'], {}
        results = data.get('results')
        if not isinstance(results, list):
            return False, None, ['no "results" list — not a Bandit report'], {}
        foreign = [i for i, item in enumerate(results) if not _is_result(item)]
        if foreign:
            return False, None, [f'results {foreign[:5]} are not Bandit issues (test_id/filename/issue_severity)'], {}

        coverage = {'results': len(results)}
        errors = data.get('errors') if isinstance(data.get('errors'), list) else []
        if errors:
            names = ', '.join(source_path(e.get('filename')) for e in errors[:5] if isinstance(e, dict))
            return True, None, [f'Bandit could not scan {len(errors)} file(s): {names}'], coverage
        metrics = data.get('metrics')
        if not isinstance(metrics, dict) or not isinstance(metrics.get('_totals'), dict):
            return True, None, ['no metrics totals: no evidence the run finished'], coverage
        return True, True, [], coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        data, diagnostics = load_json_report(file_obj)
        if not isinstance(data, dict) or not isinstance(data.get('results'), list):
            raise ParseError(f'{filename}: not a Bandit report ({"; ".join(diagnostics) or "no results list"})')

        tally = _SEVERITY.tally()
        findings = []
        for item in data['results']:
            if not _is_result(item):
                continue
            # One test reported twice on one line is one issue to fix, as in
            # the Semgrep and gosec parsers (PARSE-04).
            findings.append(self._finding(item, tally))
        tally.flush(filename)
        return one_per_identity(findings)

    def _finding(self, item, tally) -> ParsedFinding:
        test_id = item['test_id']
        file_path = source_path(item['filename'])
        line = item.get('line_number') if isinstance(item.get('line_number'), int) else None
        line_range = item.get('line_range') if isinstance(item.get('line_range'), list) else []
        end_line = line_range[-1] if line_range and isinstance(line_range[-1], int) else None
        text = str(item.get('issue_text') or item.get('test_name') or test_id)

        issue_cwe = item.get('issue_cwe') if isinstance(item.get('issue_cwe'), dict) else {}
        refs = [str(r) for r in (item.get('more_info'), issue_cwe.get('link')) if r]

        description = code_block_description(text, str(item.get('code') or ''), file_path, line, end_line)
        description += (f"<p>Test: <code>{html.escape(test_id)}</code> "
                        f"<code>{html.escape(str(item.get('test_name') or ''))}</code></p>")

        tags = ['sast', 'bandit']
        confidence = str(item.get('issue_confidence') or '').strip().lower()
        if confidence:
            tags.append(f'bandit-confidence:{confidence}')

        return ParsedFinding(
            title=f'{test_id}: {text}'[:510],
            severity=tally.read(item.get('issue_severity')),
            description=description,
            refs='\n'.join(refs),
            file_path=file_path,
            line=line,
            cwe=cwe_number(issue_cwe.get('id')),
            # Bandit has no fingerprint of its own: the test, the file and the
            # line are the identity, as DefectDojo's dedupe fields also are.
            unique_id_from_tool=f'{test_id}|{file_path}|{line}',
            tags=tags,
            # SAST-05: `code` is the flagged lines with their neighbours, each behind its number; the flagged
            # `line_range` is read without the numbers.
            sast_identity=sast_identity(
                'bandit', test_id, file_path,
                flagged_numbered_text(item.get('code'), line, end_line, BANDIT_NUMBERED_LINE)),
        )
