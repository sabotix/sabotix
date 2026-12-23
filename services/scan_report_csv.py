"""RPT-02 part 1: the findings of a scan report as a CSV file, drawn from the same data the PDF is drawn from.

`render(data, language)` is the CSV counterpart of `scan_report_service.render_pdf`: it takes the JSON-safe dict
`collect_for` returned (no new query, no second read of the database), so the file, the PDF and the data snapshot hash
all describe one read. The format is the row's (`n_scan_report.format`), never the data's.

What a file holds, by kind
    * environment report: one row per finding;
    * comparison (delta): one row per finding with its `bucket` (new, fixed, changed, ongoing, not seen and still
      open, or removed from the records since the baseline) and its state at the baseline;
    * project and portfolio report: one row per environment (the PDF's environment table: scanners, last scan,
      open and total findings per severity, risk level, the categories with most open findings). The ranked
      "riskiest findings" tables of that document are not in the CSV (it is a summary document).

Dialect (RPT-02 K2 (a)): comma, UTF-8 with a byte-order mark (Excel opens Turkish characters correctly only then),
CRLF line ends, RFC 4180 quoting (`QUOTE_MINIMAL`, a newline inside a cell stays inside the quotes), ISO 8601 dates,
a decimal point, an empty cell for an empty value (no "N/A"). There is no preamble: the first line is the header,
because a title line above the table breaks it in a spreadsheet. The report number is in every row instead, and the
report page shows the file's SHA-256, which is the SHA-256 of these bytes (BOM included).

Text from a scanner, a CI upload or a person goes through `utils.csv_safe.safe_cell`, so a cell that starts with
`=`, `+`, `-`, `@`, a tab or a carriage return is stored as text and never read as a formula. Headers and enumerated
values (severity, state, bucket, risk level) are written in the report's language; the stored values stay raw in the
data.
"""
import csv
import io

from flask_babel import force_locale, gettext

from models.native import NativeScanReport
from services.locale_service import default_locale, enum_label, normalize_locale
from utils.csv_safe import safe_cell

#: UTF-8 with a byte-order mark.
ENCODING = 'utf-8-sig'
LINE_TERMINATOR = '\r\n'
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')


class CsvRenderError(Exception):
    """The data is not a report this module can write. Not a `LocalizedError`: it is a bug, so the queue retries it."""


# -- cell helpers -----------------------------------------------------------------------------------------------------

def _join(values, separator='+'):
    return separator.join(str(v) for v in values or [] if v not in (None, ''))


def _yes_no(value):
    return gettext('Yes') if value else gettext('No')


def _paragraphs(items):
    """A list of paragraphs (the justification, as `_plain` makes it) as one cell, paragraphs on their own lines."""
    if isinstance(items, str):
        return items
    return '\n'.join(str(p) for p in items or [] if p)


def _segments_text(segments):
    """Scanner text as the report keeps it (paragraphs and code blocks) as plain text: paragraphs separated by a blank
    line, a code block as its caption and its lines."""
    parts = []
    for segment in segments or []:
        if not isinstance(segment, dict):
            continue
        if segment.get('kind') == 'code':
            block = [segment['caption']] if segment.get('caption') else []
            block += [str(line) for line in segment.get('lines') or []]
            if block:
                parts.append('\n'.join(block))
        elif segment.get('text'):
            parts.append(str(segment['text']))
    return '\n\n'.join(parts)


def _number(value):
    """A stored number as itself (a float keeps its decimal point whatever the locale), a missing one as empty."""
    return '' if value is None else value


# -- the columns --------------------------------------------------------------------------------------------------------

def _bucket_labels():
    return {'new': gettext('New'), 'fixed': gettext('Fixed'), 'changed': gettext('Changed'),
            'ongoing': gettext('Ongoing'), 'unseen_open': gettext('Not seen, still open'),
            'removed': gettext('Removed')}


def _finding_columns(data, *, comparison):
    """`[(header, cell function of (row))]` of the finding table, in the order the file has them. The compliance
    columns exist only when the report was asked to map them (RPT-07), the three text columns only when the report
    has its detail section (K3 (a): then they are filled for every row, not only for the first 300)."""
    scope = data.get('scope') or {}
    options = data.get('options') or {}
    report_no = (data.get('document') or {}).get('report_no') or ''
    buckets = _bucket_labels() if comparison else {}

    def state(row):
        return enum_label(row.get('state'), 'finding_state') if row.get('state') else ''

    def risk_acceptance(key):
        return lambda row: (row.get('risk_acceptance') or {}).get(key)

    columns = [
        (gettext('Report no'), lambda row: report_no),
        (gettext('Product'), lambda row: scope.get('product')),
        (gettext('Project'), lambda row: scope.get('project')),
        (gettext('Environment'), lambda row: scope.get('environment')),
    ]
    if comparison:
        columns.append((gettext('Comparison'), lambda row: buckets.get(row.get('bucket'), row.get('bucket'))))
    columns += [
        (gettext('Scanner'), lambda row: row.get('tool')),
        (gettext('Finding ID'), lambda row: row.get('id')),
        (gettext('Scanner finding ID'), lambda row: row.get('scanner_id')),
        (gettext('Severity'), lambda row: enum_label(row.get('severity'), 'severity')),
        (gettext('Fortify priority'),
         lambda row: enum_label((row.get('fortify') or {}).get('folder'), 'severity')),
        (gettext('Title'), lambda row: row.get('title')),
        (gettext('Category'), lambda row: row.get('category')),
        (gettext('CWE'), lambda row: row.get('cwe')),
        (gettext('CVE'), lambda row: row.get('cve')),
        (gettext('Known exploited (KEV)'), lambda row: _yes_no(row.get('kev'))),
        (gettext('EPSS'), lambda row: _number(row.get('epss'))),
        (gettext('State'), state),
    ]
    if comparison:
        columns.append((gettext('State at baseline'),
                        lambda row: enum_label(row.get('baseline_state'), 'finding_state')
                        if row.get('baseline_state') else ''))
    columns += [
        (gettext('Location'), lambda row: row.get('location')),
        (gettext('Line'), lambda row: _number(row.get('line'))),
        (gettext('Component'), lambda row: row.get('component')),
        (gettext('Component version'), lambda row: row.get('component_version')),
        (gettext('OWASP Top 10 2025'), lambda row: _join(row.get('owasp_2025'))),
        (gettext('OWASP API Top 10 2023'), lambda row: _join(row.get('owasp_api'))),
        (gettext('First seen'), lambda row: row.get('first_seen')),
        (gettext('Closed on'), lambda row: row.get('closed_on')),
        (gettext('Risk accepted until'), risk_acceptance('expires')),
        (gettext('Risk accepted by'), risk_acceptance('approved_by')),
        (gettext('False positive justification'),
         lambda row: _paragraphs((row.get('false_positive') or {}).get('justification'))),
        (gettext('Priority'), lambda row: _number(row.get('priority'))),
        (gettext('Risk level'), lambda row: enum_label(row.get('risk_level'), 'risk_level')
         if row.get('risk_level') else ''),
    ]
    if options.get('compliance'):
        columns += [
            (gettext('PCI DSS'),
             lambda row: _join([m.get('req') for m in (row.get('compliance') or {}).get('pci') or []], ';')),
            (gettext('ISO 27001'),
             lambda row: _join([m.get('ctrl') for m in (row.get('compliance') or {}).get('iso') or []], ';')),
        ]
    if options.get('detail'):
        columns += [
            (gettext('Description'), lambda row: _segments_text((row.get('text') or {}).get('description'))),
            (gettext('Recommendation'), lambda row: _segments_text((row.get('text') or {}).get('recommendation'))),
            (gettext('References'), lambda row: '\n'.join((row.get('text') or {}).get('references') or [])),
        ]
    return columns


def _removed_row(row):
    """A finding the baseline listed and the records have lost since (deleted, or merged as a duplicate): its row as
    the comparison has it, with the baseline's state as the baseline state and no state now."""
    return {**row, 'bucket': 'removed', 'baseline_state': row.get('state'), 'state': None}


def _finding_table(data, *, comparison):
    columns = _finding_columns(data, comparison=comparison)
    rows = list(data.get('findings') or [])
    if comparison:
        rows += [_removed_row(r) for r in data.get('baseline_removed') or []]
    header = [name for name, _cell in columns]
    body = [[cell(row) for _name, cell in columns] for row in rows]
    return header, body


def _portfolio_table(data):
    report_no = (data.get('document') or {}).get('report_no') or ''
    scope = data.get('scope') or {}
    no_run = gettext('No scan run')
    risks = {'none': gettext('No open risk')}
    header = [gettext('Report no'), gettext('Product'), gettext('Project'), gettext('Environment'),
              gettext('Environment type'), gettext('Scanners'), gettext('Last scan')]
    for severity in SEVERITIES:
        label = enum_label(severity, 'severity')
        header.append(gettext('%(severity)s (open)', severity=label))
        header.append(gettext('%(severity)s (total)', severity=label))
    header += [gettext('Risk level'), gettext('Categories with most open findings (OWASP Top 10 2025)')]
    types = {'ci_cd': gettext('CI/CD'), 'pentest': gettext('Pentest')}
    body = []
    for env in data.get('environments') or []:
        counts = env['counts']
        scanners = '; '.join(
            ' '.join(str(p) for p in (s.get('tool'), s.get('tool_version')) if p)
            for s in env.get('streams') or [] if s.get('tool'))
        # A project report names its product in the scope, a portfolio report is the product itself.
        row = [report_no, scope.get('product'), env.get('project'), env.get('name'),
               types.get(env.get('type'), env.get('type')), scanners, env.get('scan_date_to')]
        for severity in SEVERITIES:
            row += [counts['matrix'][severity]['open'], counts['by_severity'][severity]]
        risk = no_run if env.get('no_run') else (
            risks.get(env['risk']) or enum_label(env['risk'], 'severity'))
        row += [risk, _join([c['code'] for c in env.get('owasp_top3') or []])]
        body.append(row)
    return header, body


def table(data):
    """`(header, rows)` of the report's CSV, in the language active now (the caller sets it). Raises
    `CsvRenderError` for data of a kind this module does not know."""
    if not isinstance(data, dict):
        raise CsvRenderError('The report data is not a dict.')
    kind = data.get('kind') or NativeScanReport.KIND_ENVIRONMENT
    if kind == NativeScanReport.KIND_ENVIRONMENT:
        return _finding_table(data, comparison=False)
    if kind == NativeScanReport.KIND_DELTA:
        return _finding_table(data, comparison=True)
    if kind in (NativeScanReport.KIND_PROJECT, NativeScanReport.KIND_PORTFOLIO):
        return _portfolio_table(data)
    raise CsvRenderError(f'No CSV layout for a {kind!r} report.')


def render(data, language):
    """The report as CSV bytes (UTF-8 with BOM, CRLF), written in `language`. Never None; the size limit is the
    caller's, as it is for the PDF."""
    language = normalize_locale(language) or default_locale()
    with force_locale(language):
        header, rows = table(data)
    out = io.StringIO(newline='')
    writer = csv.writer(out, delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL, lineterminator=LINE_TERMINATOR)
    writer.writerow(header)
    for row in rows:
        writer.writerow([safe_cell(cell) for cell in row])
    return out.getvalue().encode(ENCODING)
