"""Semgrep's own JSON output (`semgrep scan --json`), scan type "Semgrep JSON Report".

The SARIF output of the same tool goes through `SARIFParser` under "Semgrep";
this is the other format DefectDojo accepts, so a pipeline that uploads
`--json` to DefectDojo uploads it here unchanged.

Shape (Semgrep 1.x)::

    {"version": "1.95.0", "errors": [...], "paths": {"scanned": [...]},
     "results": [{"check_id", "path", "start": {"line", "col"}, "end": {...},
                  "extra": {"message", "severity", "metadata": {"cwe", "owasp",
                            "references", "confidence", ...},
                            "fingerprint", "lines", "fix", "is_ignored"}}]}

Without a Semgrep login, `fingerprint` and `lines` read "requires login".

Suppressions (PARSE-08, part 2). `extra.is_ignored` is true for a match that a
`nosemgrep` comment covers. Semgrep's default `--json` leaves such matches out
altogether (checked with 1.95.0 and 1.178.0), so a default report has nothing to
read; `--disable-nosem` keeps them, and Semgrep 1.95.0 then marks them
`is_ignored: true`, while 1.178.0 keeps them and writes no `is_ignored` (they
read as open findings). A match marked ignored is a finding that carries an
`inSource` suppression, and the import makes it a false positive; the comment
has no justification of its own. The SARIF output of the same tool writes every
`nosemgrep` match as a `suppressions` entry and is the format to prefer.
"""
import html

from . import ParseError, scan_meta
from .severity_words import SeverityWords
from .base import BaseScanParser, ParsedFinding, load_json_report
from .sarif import SUPPRESSED, suppression_of
from .identity import one_per_identity_keeping_suppressed
from .sast_common import (as_list, code_block_description, cwe_number, owasp_tags, rule_title, sast_identity,
                          source_path)

#: Semgrep rule severities. ERROR/WARNING/INFO are the classic levels (INFO is
#: `note` in Semgrep's SARIF, which the SARIF parser reads as Low); CRITICAL..LOW
#: are the newer ones. INVENTORY and EXPERIMENT mark rules that describe the
#: code rather than a weakness in it, so they are Info on purpose.
_SEVERITY = SeverityWords('SemgrepJsonParser', {
    'critical': 'Critical',
    'error': 'High', 'high': 'High',
    'warning': 'Medium', 'medium': 'Medium',
    'info': 'Low', 'low': 'Low',
    'inventory': 'Info', 'experiment': 'Info',
})

#: What Semgrep writes in place of data a logged-out run does not get.
_REQUIRES_LOGIN = 'requires login'


def _real(value):
    text = str(value or '').strip()
    return '' if not text or text.lower() == _REQUIRES_LOGIN else text


def _is_result(item):
    return (isinstance(item, dict) and isinstance(item.get('check_id'), str) and item.get('check_id')
            and isinstance(item.get('path'), str)
            and isinstance(item.get('start'), dict) and isinstance(item.get('extra'), dict))


def _suppression(item):
    """The `nosemgrep` ignore of one match, or None (PARSE-08, part 2): `extra.is_ignored` exactly true.

    Only a real boolean true counts; a missing key, `false`, null or any other value is an open finding.
    """
    if item['extra'].get('is_ignored') is True:
        return suppression_of({'suppressions': [{'kind': 'inSource'}]})
    return None


def _semgrep_scan_meta(data, errors):
    """RPT-01 part 1: the report's top-level `version` (Semgrep's own), how many paths it scanned
    (`paths.scanned`) and its errors as warnings. Evidence only.

    RPT-05 follow-up: a report that carries an `errors` list, even an empty one, had that many warnings, and zero is
    stored as 0 (the scan report then prints "None reported"); only a report with no `errors` list leaves the count
    out."""
    paths = data.get('paths') if isinstance(data.get('paths'), dict) else {}
    scanned = paths.get('scanned')
    warnings = []
    for error in errors[:scan_meta.MAX_WARNINGS]:
        if isinstance(error, dict):
            message = scan_meta.text_of(error.get('message') or error.get('long_msg') or error.get('type'))
            if message:
                warnings.append(f"{str(error.get('level', 'warn')).lower()}: {message}")
    return scan_meta.build(
        tool_version=scan_meta.text_of(data.get('version'), 50),
        paths_scanned=len(scanned) if isinstance(scanned, list) else scan_meta.int_of(scanned),
        warnings_count=len(errors) if isinstance(data.get('errors'), list) else None,
        warnings=warnings,
    )


class SemgrepJsonParser(BaseScanParser):

    reads_source_paths = True    # IAV-11: `source_root` applies

    def describe_report(self, file_obj, filename: str):
        """A Semgrep report is an object whose `results` are Semgrep matches.

        Complete when Semgrep also wrote its `paths` block (it always does on a
        finished run) and no error of level `error`: those are configuration or
        rule failures, after which the result set says nothing about the code.
        A `warn` error is one file Semgrep could not parse; the run still covered
        the rest, as the SARIF parser also treats it.
        """
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            return False, None, diagnostics, {}
        if not isinstance(data, dict):
            return False, None, ['top level is not a Semgrep report object'], {}
        results = data.get('results')
        if not isinstance(results, list):
            return False, None, ['no "results" list — not a Semgrep JSON report'], {}
        foreign = [i for i, item in enumerate(results) if not _is_result(item)]
        if foreign:
            return False, None, [f'results {foreign[:5]} are not Semgrep matches (check_id/path/start/extra)'], {}

        errors = data.get('errors') if isinstance(data.get('errors'), list) else []
        fatal = [e for e in errors if isinstance(e, dict) and str(e.get('level', '')).lower() == 'error']
        coverage = {'results': len(results), 'errors': len(errors), 'tool_name': 'Semgrep'}
        scan_meta.add_to(coverage, scan_meta.safe(_semgrep_scan_meta, data, errors))
        # PARSE-08: how many matches a nosemgrep comment covers, into the import's diagnostics. A note, not a
        # doubt about the run: it changes neither completeness nor what a complete report may close.
        notes = []
        ignored = sum(1 for item in results if _suppression(item) is not None)
        if ignored:
            coverage['suppressions'] = {SUPPRESSED: ignored}
            notes.append(f'{ignored} Semgrep results carry suppressions (nosemgrep, is_ignored)')
        if fatal:
            return True, None, [f'Semgrep reported {len(fatal)} error-level error(s): '
                                f'{str(fatal[0].get("message", ""))[:200]}'] + notes, coverage
        if not isinstance(data.get('paths'), dict):
            return True, None, ['no "paths" block: no evidence the run finished'] + notes, coverage
        return True, True, notes, coverage

    def parse(self, file_obj, filename: str) -> list[ParsedFinding]:
        data, diagnostics = load_json_report(file_obj)
        if not isinstance(data, dict) or not isinstance(data.get('results'), list):
            raise ParseError(f'{filename}: not a Semgrep JSON report ({"; ".join(diagnostics) or "no results list"})')

        tally = _SEVERITY.tally()
        findings = []
        for item in data['results']:
            # A match a nosemgrep comment covers (`is_ignored`) is still a finding, carrying that decision
            # (PARSE-08): the import makes it a false positive, and reopens it when a later report no longer
            # has the ignore.
            if not _is_result(item):
                continue
            # Two matches of one rule on one line are one issue to fix; Semgrep
            # reports them separately only because their columns differ.
            findings.append(self._finding(item, tally))

        tally.flush(filename)
        return one_per_identity_keeping_suppressed(findings)

    def _finding(self, item, tally) -> ParsedFinding:
        extra = item['extra']
        metadata = extra.get('metadata') if isinstance(extra.get('metadata'), dict) else {}
        check_id = item['check_id']
        file_path = source_path(item['path'])
        line = item['start'].get('line') if isinstance(item['start'].get('line'), int) else None
        end_line = item.get('end', {}).get('line') if isinstance(item.get('end'), dict) else None

        cwe_labels = as_list(metadata.get('cwe'))
        cwe = next((cwe_number(label) for label in cwe_labels if cwe_number(label)), '')

        message = str(extra.get('message') or '')
        description = code_block_description(message, _real(extra.get('lines')), file_path, line, end_line)
        description += f"<p>Rule: <code>{html.escape(check_id)}</code></p>"

        fingerprint = _real(extra.get('fingerprint'))
        unique_id = f'{check_id}|{fingerprint}' if fingerprint else f'{check_id}|{file_path}|{line}'

        tags = ['sast', 'semgrep']
        confidence = str(metadata.get('confidence') or '').strip().lower()
        if confidence:
            tags.append(f'semgrep-confidence:{confidence}')
        category = str(metadata.get('category') or '').strip().lower()
        if category:
            tags.append(category)
        tags += owasp_tags(as_list(metadata.get('owasp')))

        refs = as_list(metadata.get('references'))
        fix = extra.get('fix')

        return ParsedFinding(
            title=rule_title(check_id, cwe_labels, message)[:510],
            severity=tally.read(extra.get('severity')),
            description=description,
            mitigation=f'Suggested fix: {fix}' if isinstance(fix, str) and fix.strip() else '',
            refs='\n'.join(str(r) for r in refs if r),
            file_path=file_path,
            line=line,
            cwe=cwe,
            unique_id_from_tool=unique_id,
            tags=tags,
            # SAST-05: from the matched text; "requires login" is no text (`_real`), and gives no identity.
            sast_identity=sast_identity('semgrep_json', check_id, file_path, _real(extra.get('lines'))),
            suppression=_suppression(item),
        )
