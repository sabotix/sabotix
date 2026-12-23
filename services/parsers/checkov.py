"""Checkov JSON (`checkov -o json`): IaC misconfigurations. DefectDojo scan_type "Checkov Scan".

Checkov writes one report object per framework it ran (terraform, kubernetes,
dockerfile, ...), or a list of them when it ran several, or a bare summary
when it found nothing to evaluate. A report carries `results.failed_checks`
(the findings), `passed_checks`, `skipped_checks` (checks a `checkov:skip`
comment, or a platform suppression, switched off) and a `summary` with counts.

Identity: check id + file + resource. The resource (`aws_s3_bucket.data`,
`Deployment.default.web`) is where the check failed, and it does not move when
lines are added above it. Where one check fails more than once on the same
resource (a Dockerfile's `RUN` lines), the start line tells the rows apart.

Severity: open-source Checkov leaves `severity` null; the value comes from the
Prisma Cloud platform with an API key. A failed check with no severity reads as
**Medium**, as DefectDojo reads it (organizer decision, 2026-09-29), and those
rows are counted in one INFO line per import. It gives IaC findings Medium's SLA.

Suppressions (PARSE-08, part 2). A skipped check is a finding that carries its
suppression, and the import makes it a false positive; it gets the identity it
has when it fails. `failed_checks` are identified exactly as before, whatever
`skipped_checks` holds: a skipped check that shares its check id, file and
resource with another row takes the start line as its tell-apart, as a failed
one does, and never changes a failed check's identity. Skipped entries the
parser cannot read (not a list, not an object, no `check_id`) are left out; they
never made a report invalid.
"""
import logging
from collections import Counter

from . import ParseError
from .base import ParsedFinding, load_json_report
from .identity import collapse_same_identity
from .report_reading import ReportRead, SinglePassParser, disambiguate
from .sarif import SUPPRESSED, suppression_of
from .severity_words import SeverityWords

logger = logging.getLogger(__name__)

_SEVERITY = SeverityWords('CheckovParser', {
    'critical': 'Critical',
    'high': 'High',
    'medium': 'Medium',
    'low': 'Low',
    'info': 'Info',
})

#: What a failed check with no stated severity reads as (see the module docstring).
MISSING_SEVERITY = 'Medium'

_SUMMARY_KEYS = frozenset({'passed', 'failed', 'skipped', 'parsing_errors', 'resource_count'})
_TAGS = ('checkov', 'iac', 'misconfig')


def _count(summary, key):
    value = summary.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _is_bare_summary(obj):
    return 'checkov_version' in obj and _SUMMARY_KEYS <= set(obj)


def _line_suffix(finding):
    """What tells rows of one check, file and resource apart: `L<start line>`."""
    return f'L{finding.line if finding.line is not None else ""}'


def _suppression(check):
    """The skip of one `skipped_checks` entry (PARSE-08, part 2).

    Read as Checkov's own SARIF output reads it (`checkov/common/output/sarif.py`): the `suppress_comment` is the
    justification, and the kind is `external` when the record has `vulnerability_details` (a software-composition
    suppression, set by a flag or on the platform) and `inSource` otherwise, for a `checkov:skip=<id>:<reason>`
    comment. Checkov writes "No comment provided" when a skip states no reason (`suppress_comment` is in every
    release checked, from 1.0.60 of 2019-12-16 to 3.3.21); it is kept as written. Checkov states no status.
    """
    result = check.get('check_result') if isinstance(check.get('check_result'), dict) else {}
    entry = {'kind': 'external' if check.get('vulnerability_details') else 'inSource'}
    if isinstance(result.get('suppress_comment'), str):
        entry['justification'] = result['suppress_comment']
    return suppression_of({'suppressions': [entry]})


class CheckovParser(SinglePassParser):
    def _read(self, file_obj, filename, *, log):
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            raise ParseError('; '.join(diagnostics))
        reports = data if isinstance(data, list) else [data]
        if not reports:
            raise ParseError('an empty JSON list holds no Checkov report')

        tally = _SEVERITY.tally()
        findings, skipped_findings, notes = [], [], []
        missing_severity = 0
        evaluated = 0
        complete = True
        for index, report in enumerate(reports):
            if not isinstance(report, dict):
                raise ParseError(f'item {index} is {type(report).__name__}, not a Checkov report object')
            if _is_bare_summary(report):
                summary, failed, skipped, check_type = report, [], [], ''
            else:
                results = report.get('results')
                if 'check_type' not in report or not isinstance(results, dict):
                    raise ParseError('no "check_type" and "results" — not a Checkov report')
                failed = results.get('failed_checks') or []
                if not isinstance(failed, list):
                    raise ParseError('"results.failed_checks" is not a list')
                # PARSE-08: read leniently. `skipped_checks` was never read before, so what is wrong with it
                # must not turn a report that imported fine into a rejected one.
                skipped = results.get('skipped_checks')
                skipped = skipped if isinstance(skipped, list) else []
                summary = report.get('summary')
                check_type = str(report.get('check_type') or '')

            if not isinstance(summary, dict):
                complete = False
                notes.append(f'the {check_type or "Checkov"} report has no summary, so its coverage is unknown')
            else:
                errors = _count(summary, 'parsing_errors') or 0
                if errors:
                    complete = False
                    notes.append(f'Checkov could not parse {errors} file(s) for {check_type or "a framework"}; '
                                 f'findings in them are unknown, so this report cannot close findings')
                evaluated += sum(_count(summary, k) or 0 for k in ('passed', 'failed', 'skipped'))

            for check in failed:
                if not isinstance(check, dict) or not str(check.get('check_id') or '').strip():
                    raise ParseError('a failed check has no "check_id" — not a Checkov report')
                severity_word = check.get('severity')
                if severity_word in (None, ''):
                    missing_severity += 1
                    severity = MISSING_SEVERITY
                else:
                    severity = tally.read(severity_word)
                findings.append(_finding(check, check_type, severity))

            for check in skipped:
                if not isinstance(check, dict) or not str(check.get('check_id') or '').strip():
                    continue
                # A skipped check reads its severity as a failed one does, but it is not a failed check: it is
                # not counted in the "no severity" line below, which is about findings.
                severity_word = check.get('severity')
                severity = MISSING_SEVERITY if severity_word in (None, '') else tally.read(severity_word)
                skipped_findings.append(_finding(check, check_type, severity, suppression=_suppression(check)))

        if complete and evaluated == 0:
            complete = False
            notes.append('Checkov evaluated nothing: no resources were checked')

        # Identity. A skipped check shares its check id, file and resource with another row only when that row is
        # one more instance of the same check (a Dockerfile's RUN lines), so `shared` is counted before the
        # failed rows are told apart. The failed rows are identified exactly as they were before skipped checks
        # were read; a skipped one then gets the identity it has as a failed check: the short one when it is
        # alone, the start line added when it is not. A skipped row equal to a failed one is that same issue: the
        # failed one stays.
        shared = Counter(f.unique_id_from_tool for f in findings + skipped_findings)
        findings = disambiguate(findings, _line_suffix)
        suppressed_rows = len(skipped_findings)
        for finding in skipped_findings:
            if shared[finding.unique_id_from_tool] > 1:
                finding.unique_id_from_tool = f'{finding.unique_id_from_tool}|{_line_suffix(finding)}'
        failed_identities = {f.unique_id_from_tool for f in findings}
        skipped_findings = [f for f in collapse_same_identity(skipped_findings)
                            if f.unique_id_from_tool not in failed_identities]
        coverage = {'reports': len(reports), 'failed_checks': len(findings), 'checks_evaluated': evaluated,
                    'tool_name': 'Checkov'}
        if suppressed_rows:
            # A note, not a doubt about the run: it changes neither completeness nor what a complete report may close.
            coverage['suppressions'] = {SUPPRESSED: suppressed_rows}
            notes.append(f'{suppressed_rows} Checkov checks carry suppressions (skipped_checks)')
        findings += skipped_findings
        if log:
            tally.flush(filename)
            if missing_severity:
                logger.info('CheckovParser: %d failed checks in %r carried no severity; read as %s.',
                            missing_severity, filename, MISSING_SEVERITY)
        return ReportRead(
            findings=findings, format_valid=True, scan_complete=True if complete else None,
            diagnostics=notes, coverage=coverage)


def _finding(check, check_type, severity, suppression=None):
    check_id = str(check.get('check_id')).strip()
    file_path = str(check.get('file_path') or check.get('repo_file_path') or '').strip()
    resource = str(check.get('resource') or '').strip()
    lines = check.get('file_line_range')
    start = lines[0] if isinstance(lines, list) and lines and isinstance(lines[0], int) else None
    end = lines[-1] if isinstance(lines, list) and lines and isinstance(lines[-1], int) else None

    title = str(check.get('check_name') or check_id).strip()
    parts = [f"**Check:** {check_id}" + (f" ({check['bc_check_id']})" if check.get('bc_check_id') else '')]
    if check_type:
        parts.append(f"**Framework:** {check_type}")
    if resource:
        parts.append(f"**Resource:** {resource}")
    if start is not None:
        parts.append(f"**Lines:** {start}-{end}" if end not in (None, start) else f"**Line:** {start}")
    text = check.get('description') or check.get('short_description')
    if text:
        parts.append('')
        parts.append(str(text))

    identity = [check_id, file_path, resource] if resource else [check_id, file_path]
    return ParsedFinding(
        title=title,
        severity=severity,
        description='\n'.join(parts),
        refs=str(check.get('guideline') or '').strip(),
        file_path=file_path,
        line=start,
        unique_id_from_tool='|'.join(identity),
        tags=list(_TAGS),
        suppression=suppression,
    )
