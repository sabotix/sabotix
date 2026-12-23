"""AUD-01 part 2: sections 1.2 "Scope and methodology" and 1.3 "How this report supports an audit" of every scan report.

Two halves, kept apart on purpose.

`collect_scope_statement` is the data half. The four collectors (environment, comparison, project, portfolio) put its
result into `data['scope_statement']` (snapshot schema 6), so the snapshot hash covers what the report says it
scanned and what it did not. It holds codes, dates and names only; no sentence is stored, so a wording change is not
a data change. What was left out is the coverage matrix's own verdict (`services/coverage_service.py`, the one the Scan
coverage page and its COV-UX-01 "Why?" use), read once per report for the environments in scope.

`build` is the words half. It turns the view of a report into the two sections as plain blocks (`label`, `p`, `ul`,
`table`), already translated into the report's language. The PDF template and the Word writer both draw those same
blocks, so the two files say the same thing. The wording is fixed (owner decision K7, K11): the sections are always
printed, and no option turns them off.

Nothing here claims more than the report is. The sections say "can be used as evidence"; they never say a report
passes an audit, and they say what the report is not (a certification, an ASV scan, a penetration test) and that the
seal is not a qualified electronic seal.
"""
import logging
from datetime import date, datetime

from flask_babel import gettext

from services.compliance_mapping import EVIDENCE, EVIDENCE_NAMES, EVIDENCE_SCHEME_LABELS
from services.locale_service import enum_label, format_ldate

logger = logging.getLogger(__name__)

#: At most this many "not scanned" lines are printed; the rest is counted ("and N more").
GAP_LINES_MAX = 40

FMT_PDF, FMT_DOCX = 'pdf', 'docx'


# -- the data half ------------------------------------------------------------------------------------------------

def _iso(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return str(value)[:10] or None


def _stream_version(stream):
    """The version a stream's scanner reported: the portfolio's `tool_version`, an environment stream's scan metadata,
    else a manual scan's `scanner_version` (the order `scan_report_service.scanner_summary` uses)."""
    version = (stream.get('tool_version') or (stream.get('scan_metadata') or {}).get('tool_version')
               or (stream.get('manual_scan') or {}).get('scanner_version'))
    return str(version)[:60] if version else None


def _scanners(streams):
    """Each distinct scanner of an environment once, in the order its first stream appears: the newest version any of
    its streams recorded and the date of its newest scan."""
    order, found = [], {}
    for stream in streams or []:
        tool = stream.get('tool')
        if not tool:
            continue
        if tool not in found:
            order.append(tool)
            found[tool] = {'tool': tool, 'version': None, 'scan_date': None}
        entry = found[tool]
        entry['version'] = entry['version'] or _stream_version(stream)
        day = _iso(stream.get('scan_date'))
        if day and (entry['scan_date'] is None or day > entry['scan_date']):
            entry['scan_date'] = day
    return [found[tool] for tool in order]


def _coverage_rows(session, environments):
    """{environment id: coverage matrix row} for `environments`, plus the freshness window and the expected categories;
    None when the coverage check cannot be read (logged; the report then says so instead of claiming nothing is
    missing). One statement for the matrix (the matrix rolls the session back itself when it fails)."""
    from services import coverage_service as cov
    ids = [e.id for e in environments]
    if not ids:
        return {}, None, []
    try:
        freshness, expected = cov.read_coverage_policy()          # one settings query, handed to the matrix below
        scope = ({'environment_id': ids[0]} if len(ids) == 1
                 else {'product_ids': sorted({e.product_id for e in environments})})
        matrix = cov.get_scan_coverage_matrix(session, include_environments=True, raise_errors=True,
                                              freshness_days=freshness, expected_categories=expected, **scope)
    except Exception:
        logger.warning('scan report: the coverage check could not be read for the scope statement', exc_info=True)
        return None, None, None
    rows = {item['environment_id']: item for item in matrix if item.get('environment_id') in ids}
    return rows, freshness, [c for c in cov.CATEGORIES if c in set(expected)]


def _gaps(row, expected):
    """The expected categories an environment has no current scan in, with what the coverage matrix says about each
    (COV-UX-01: stale, failed, only legacy imports, or nothing at all)."""
    gaps = []
    for category in expected:
        cs = ((row or {}).get('category_status') or {}).get(category)
        status = cs['status'] if cs else 'none'
        if status == 'current':
            continue
        detail = ((cs or {}).get('env_detail') or [{}])[0]
        gaps.append({'category': category, 'status': status,
                     'last_success': _iso((cs or {}).get('last_success_at')),
                     'attempt_status': (cs or {}).get('last_attempt_status') if status == 'failed' else None,
                     'attempt_at': _iso((cs or {}).get('last_attempt_at')) if status == 'failed' else None,
                     'legacy_at': _iso(detail.get('legacy_at')) if status == 'unverified' else None})
    return gaps


def collect_scope_statement(session, environments, streams_by_environment):
    """`data['scope_statement']`: for each environment of the report, the scanners (with version and last scan date)
    and the expected categories without a current scan, as the coverage matrix judges them now. `environments` are
    `NativeEnvironment` rows; `streams_by_environment` maps an environment id to the stream dicts the report holds for
    it (an environment report's `_stream_row`s, a portfolio record's light streams). `coverage` is False when the
    coverage check could not be read."""
    rows, freshness, expected = _coverage_rows(session, environments)
    records = []
    for env in environments:
        scanners = _scanners(streams_by_environment.get(env.id))
        records.append({
            'id': env.id, 'project': env.product.name if env.product else None, 'name': env.name,
            'scanners': scanners, 'no_run': not scanners,
            'gaps': _gaps(rows.get(env.id), expected) if rows is not None else [],
        })
    return {'coverage': rows is not None, 'freshness_days': freshness, 'expected': expected or [],
            'environments': records}


# -- the words half -----------------------------------------------------------------------------------------------

def _day(value):
    """An ISO date as the report's language writes it; '' when missing."""
    if not value:
        return ''
    try:
        return format_ldate(date.fromisoformat(str(value)[:10]), 'yMMMd')
    except ValueError:
        return str(value)


def _label_of(record):
    return f"{record['project']} › {record['name']}" if record.get('project') else record['name']


def _scanner_line(entry):
    text = entry['tool'] + (f" {entry['version']}" if entry.get('version') else '')
    return f"{text} ({_day(entry['scan_date'])})" if entry.get('scan_date') else text


def _gap_reason(gap, days):
    """One sentence for one gap, in the words the Scan coverage page's "Why?" uses (same catalogue entries)."""
    status = gap['status']
    if status == 'stale':
        return gettext('The last successful scan, %(date)s, is older than %(days)s days.',
                       date=_day(gap['last_success']), days=days)
    if status == 'failed':
        return gettext('The latest attempt was refused or incomplete (%(result)s) on %(date)s.',
                       result=gap['attempt_status'] or '', date=_day(gap['attempt_at']))
    if status == 'unverified':
        return gettext('Only imports from before the completeness check exist (legacy), so none is verified as a '
                       'complete scan.')
    return gettext('No scan of this category exists in this environment.')


def _scanned_blocks(data, statement):
    blocks = []
    environments = statement['environments']
    scanned = [e for e in environments if not e['no_run']]
    scope = data.get('scope') or {}
    blocks.append({'t': 'label', 'text': gettext('What was scanned')})
    sentence = gettext('Environments in this report: %(n)s. With at least one scan: %(scanned)s.',
                       n=len(environments), scanned=len(scanned))
    if scope.get('scan_date_from') and scope.get('scan_date_to'):
        sentence += ' ' + gettext('Scan dates: %(first)s to %(last)s.', first=_day(scope['scan_date_from']),
                                  last=_day(scope['scan_date_to']))
    blocks.append({'t': 'p', 'text': sentence})
    blocks.append({'t': 'table',
                   'header': [gettext('Environment'), gettext('Scanner, version and last scan')],
                   'widths': (6.0, 11.8),
                   'rows': [[_label_of(e), '\n'.join(_scanner_line(s) for s in e['scanners'])
                             if e['scanners'] else gettext('No scan run')] for e in environments]})
    if scope.get('scanner'):
        blocks.append({'t': 'p', 'text': gettext('This report lists the findings of one scanner only: %(tool)s.',
                                                 tool=scope['scanner'])})
    return blocks


def _listing_sentence(data):
    options = data.get('options') or {}
    parts = []
    if options.get('min_severity'):
        parts.append(gettext('minimum severity %(severity)s', severity=enum_label(options['min_severity'], 'severity')))
    if options.get('states'):
        parts.append(gettext('states: %(states)s',
                             states=', '.join(enum_label(s, 'finding_state') for s in options['states'])))
    return gettext('Findings listed: %(what)s.', what='; '.join(parts)) if parts else None


def _not_scanned_blocks(statement):
    blocks = [{'t': 'label', 'text': gettext('What was not scanned')}]
    if not statement['coverage']:
        blocks.append({'t': 'p', 'text': gettext('The coverage check could not be read when this report was generated, '
                                                 'so this report does not say what was left out.')})
        return blocks
    days = statement['freshness_days']
    lines = []
    for env in statement['environments']:
        label = _label_of(env)
        if env['no_run']:
            lines.append(gettext('%(env)s: no scan run.', env=label))
            continue
        for gap in env['gaps']:
            lines.append(gettext('%(env)s, %(category)s: %(reason)s', env=label, category=gap['category'],
                                 reason=_gap_reason(gap, days)))
    if not lines:
        blocks.append({'t': 'p', 'text': gettext(
            'Every environment in this report has a current scan in every category the coverage policy expects (a '
            'scan is current when a verified scan finished within the last %(days)s days).', days=days)})
        return blocks
    blocks.append({'t': 'p', 'text': gettext(
        'These environments or categories have no current scan under the coverage policy (expected: %(categories)s; a '
        'scan is current when a verified scan finished within the last %(days)s days). This report says nothing '
        'about them.', categories=', '.join(statement['expected']) or '-', days=days)})
    shown = lines[:GAP_LINES_MAX]
    if len(lines) > len(shown):
        shown.append(gettext('… and %(n)s more.', n=len(lines) - len(shown)))
    blocks.append({'t': 'ul', 'items': shown})
    return blocks


def _method_blocks():
    return [
        {'t': 'label', 'text': gettext('Methodology')},
        {'t': 'ul', 'items': [
            gettext('The findings come from automated scanners, listed above with their versions. A finding is a '
                    "scanner's result; this report does not state that a person verified it."),
            gettext('Each finding is ranked by severity and, when it has a CVE, by threat intelligence (EPSS and the '
                    'CISA Known Exploited Vulnerabilities catalogue).'),
            gettext('AI review reads a false-positive or risk-acceptance decision against the evidence and writes an '
                    'assessment on the finding. It can reopen a finding whose decision it finds unsupported; it never '
                    'closes one.'),
            gettext('A finding leaves the open state only by a person\'s decision (a false positive with its reason, '
                    'or a risk acceptance approved by a second person), by an automatic rule an administrator turned '
                    'on (automatic risk acceptance, awaiting-fix acceptance, the advisory content check), or when a later '
                    'scan no longer reports it.'),
        ]},
        {'t': 'label', 'text': gettext('Limitations')},
        {'t': 'p', 'text': gettext(
            'This report is not a penetration test, an ASV external scan or a manual code review. It covers only what '
            'the listed scanners found, on the listed dates, in the listed environments.')},
    ]


def scope_section(data):
    """Section 1.2. `data['scope_statement']` is absent from a snapshot of schema 5 or less; the fixed text still
    prints, with a line that says the scope was not recorded."""
    statement = data.get('scope_statement')
    blocks = []
    if statement:
        blocks += _scanned_blocks(data, statement)
        listing = _listing_sentence(data)
        if listing:
            blocks.append({'t': 'p', 'text': listing})
        blocks += _not_scanned_blocks(statement)
    else:
        blocks.append({'t': 'p', 'text': gettext('The scanners and environments of this report were not recorded in its '
                                                 'data.')})
    blocks += _method_blocks()
    return {'number': '1.2', 'title': gettext('Scope and methodology'), 'blocks': blocks}


def _origin_item(seal, site, fmt):
    if fmt == FMT_DOCX:
        return gettext('Origin and integrity: this Word file is an editable copy and is not sealed. Its SHA-256 is '
                       'stored when it is generated, and the verification page recognises the file only as it was '
                       'issued. As evidence, use the PDF of the same report.')
    if seal:
        return gettext('Origin and integrity: this PDF is electronically sealed on behalf of %(site)s (certificate '
                       '%(cn)s). The seal shows that %(site)s issued the file and that it has not changed since. It is '
                       'not a qualified electronic seal. The SHA-256 of the file is stored with the report number and '
                       'can be checked at the verification address.', site=site, cn=seal.get('subject_cn') or '')
    return gettext('Origin and integrity: this PDF is not sealed. Its SHA-256 is stored when it is generated and can '
                   'be checked at the verification address, with the report number. That shows the file is as it was '
                   'issued; it does not show who issued it.')


def _exceptions_item(kind):
    if kind in ('project', 'portfolio'):
        return gettext('Managed exceptions: this report counts the risk acceptances and false positives of each '
                       'environment. Who decided, when and why is in the environment reports.')
    return gettext('Managed exceptions: risk acceptances and false positives are listed with the person who decided, '
                   'the date and the reason, in the details of each finding when the detail section is included.')


def audit_section(view, fmt=FMT_PDF):
    """Section 1.3, always printed (K11). `view` is the report's view (`_view`, `_view_delta`, portfolio `view`)."""
    data = view.get('data') or {}
    document = view.get('doc') or {}
    kind = data.get('kind') or 'environment'
    site = view.get('site_name') or ''
    supports = [
        _origin_item(document.get('seal'), site, fmt),
        gettext('Scope: section 1.2 lists the environments, scanners, versions and dates, and what was left out.'),
        gettext('Continuity: this report shows one point in time. For a period, keep the reports generated on a '
                'schedule; each has its own number and data snapshot.'),
        _exceptions_item(kind),
    ]
    letter = (view.get('appendix') or {}).get('compliance') if kind == 'environment' else None
    if letter:
        supports.append(gettext('Control mapping: Appendix %(letter)s relates the findings to the controls of two '
                                'standards. It is informative and is not a statement that a requirement is met.',
                                letter=letter))
    elif kind == 'environment':
        supports.append(gettext('Control mapping: this report was generated without the control-mapping appendix.'))
    absent = [
        gettext('A certification or an audit opinion. It does not show that an information security management '
                'system or any standard is met.'),
        gettext('An ASV external scan (PCI DSS 11.3.2).'),
        gettext('A penetration test (PCI DSS 11.4) or an independent test a regulator requires.'),
        gettext('A qualified electronic seal. This report carries none.'),
    ]
    return {'number': '1.3', 'title': gettext('How this report supports an audit'), 'blocks': [
        {'t': 'p', 'text': gettext('This report can be used as evidence of the vulnerability scanning and the handling of '
                                   'findings it records. It is one piece of evidence, not an audit result.')},
        {'t': 'label', 'text': gettext('What this report can show')},
        {'t': 'ul', 'items': supports},
        {'t': 'label', 'text': gettext('What this report does not show')},
        {'t': 'ul', 'items': absent},
    ]}


def build(view, fmt=FMT_PDF):
    """Both sections for `view`, in the language the caller has set (`force_locale`)."""
    return [scope_section(view.get('data') or {}), audit_section(view, fmt)]


def what_you_get(*, signing_on):
    """The "What you get" panel of the report request forms (AUD-01 part 3, plan 4.5): the controls a report can be
    used as evidence for, read from `compliance_mapping.EVIDENCE` (the one list the report's Appendix B prints too, in
    the same order), and whether a PDF is sealed now (`signing_on`: `scan_report_signing.is_configured()`, which reads
    no key). Names are translated at call time, in the reader's language. The panel makes no other claim than the
    report's own section 1.3 does."""
    return {
        'evidence': [{'scheme': scheme, 'code': code,
                      'scheme_label': gettext(EVIDENCE_SCHEME_LABELS.get(scheme, scheme)),
                      'name': gettext(EVIDENCE_NAMES[scheme][code]) if code in EVIDENCE_NAMES.get(scheme, {}) else ''}
                     for scheme, code in EVIDENCE],
        'sealed': bool(signing_on),
    }
