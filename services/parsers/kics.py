"""KICS JSON (`kics scan --report-formats json`): IaC misconfigurations. DefectDojo scan_type "KICS Scan".

One `queries[]` entry per query that fired, with one `files[]` entry per place
it fired. The report states what it covered: `files_scanned`,
`files_failed_to_scan` and `queries_failed_to_execute`.

Identity: query id + file + KICS's own `similarity_id`, which KICS computes
from the query, the file and the search key (not the line) precisely so a
result can be followed across scans. Without it, the search key stands in.
KICS can report several results under one similarity id on one line (four
wildcards in one RBAC rule block): only their expected/actual values say which
field is meant, so those rows get a short hash of the two values.

Class: a misconfiguration, except KICS's "Secret Management" queries, which
find hard-coded secrets and are secret findings.
"""
from . import ParseError
from .base import ParsedFinding, load_json_report
from .report_reading import ReportRead, SinglePassParser, disambiguate, short_hash
from .severity_words import SeverityWords

_SEVERITY = SeverityWords('KICSParser', {
    'critical': 'Critical',
    'high': 'High',
    'medium': 'Medium',
    'low': 'Low',
    'info': 'Info',
    # KICS's lowest level, below INFO.
    'trace': 'Info',
})

_KICS_KEYS = ('kics_version', 'files_scanned', 'total_counter', 'severity_counters', 'queries_total')
_SECRET_CATEGORY = 'secret management'


def _count(data, key):
    value = data.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _cwe(value):
    text = str(value or '').strip().upper().removeprefix('CWE-')
    return text if text.isdigit() else ''


class KICSParser(SinglePassParser):
    def _read(self, file_obj, filename, *, log):
        data, diagnostics = load_json_report(file_obj)
        if data is None:
            raise ParseError('; '.join(diagnostics))
        if not isinstance(data, dict) or not any(k in data for k in _KICS_KEYS):
            raise ParseError('no KICS run counters (kics_version, files_scanned, ...) — not a KICS report')
        queries = data.get('queries')
        if not isinstance(queries, list):
            raise ParseError('"queries" is not a list — not a KICS report')

        tally = _SEVERITY.tally()
        findings = []
        suffix = {}
        for query in queries:
            if not isinstance(query, dict) or not isinstance(query.get('files'), list):
                raise ParseError('a query has no "files" list — not a KICS report')
            severity = tally.read(query.get('severity'))
            for item in query['files']:
                if not isinstance(item, dict):
                    raise ParseError('a query result is not an object — not a KICS report')
                finding = _finding(query, item, severity)
                suffix[id(finding)] = short_hash(
                    f"{item.get('expected_value') or ''}|{item.get('actual_value') or ''}")
                findings.append(finding)
        findings = disambiguate(findings, lambda f: suffix[id(f)])

        notes = []
        scanned = _count(data, 'files_scanned')
        complete = True
        if scanned is None:
            complete = False
            notes.append('the report does not say how many files KICS scanned')
        elif scanned == 0:
            complete = False
            notes.append('KICS scanned no files')
        for counter in ('files_failed_to_scan', 'queries_failed_to_execute'):
            failed = _count(data, counter) or 0
            if failed:
                complete = False
                notes.append(f'{counter} = {failed}: part of the code was not checked, '
                             f'so this report cannot close findings')
        if log:
            tally.flush(filename)
        return ReportRead(findings=findings, format_valid=True, scan_complete=True if complete else None,
                          diagnostics=notes,
                          coverage={'files_scanned': scanned or 0, 'results': len(findings)})


def _finding(query, item, severity):
    query_id = str(query.get('query_id') or '').strip()
    name = str(query.get('query_name') or query_id or 'KICS finding').strip()
    file_name = str(item.get('file_name') or '').strip()
    line = item.get('line') if isinstance(item.get('line'), int) and item.get('line') >= 0 else None
    similarity = str(item.get('similarity_id') or '').strip()
    anchor = similarity or str(item.get('search_key') or '').strip()
    category = str(query.get('category') or '').strip()

    parts = [str(query.get('description') or '').strip()]
    for label, value in (('Platform', query.get('platform')), ('Category', category),
                         ('Resource', ' '.join(str(v) for v in (item.get('resource_type'), item.get('resource_name'))
                                               if v)),
                         ('Issue type', item.get('issue_type')), ('Search key', item.get('search_key')),
                         ('Actual value', item.get('actual_value')), ('Expected value', item.get('expected_value'))):
        if value:
            parts.append(f'**{label}:** {value}')
    mitigation = str(item.get('remediation') or '').strip() or str(item.get('expected_value') or '').strip()

    klass = 'secret' if category.lower() == _SECRET_CATEGORY else 'misconfig'
    return ParsedFinding(
        title=name,
        severity=severity,
        description='\n'.join(p for p in parts if p),
        mitigation=mitigation,
        refs=str(query.get('query_url') or '').strip(),
        file_path=file_name,
        line=line,
        cwe=_cwe(query.get('cwe')),
        unique_id_from_tool='|'.join([query_id or name, file_name, anchor]),
        tags=['kics', 'iac', klass],
    )
