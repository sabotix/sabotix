"""SAST-06: Fortify InstanceIDs, on the finding page, in the exports and as a fortify-filter.txt fragment.

Fortify's filter file (`sourceanalyzer -filter <file>`) takes one item per line: a category, a rule id or an
issue's InstanceID, the 32-hex `<InstanceID>` of the FPR's audit.fvdl. Lines starting with `#` are comments
(Fortify Static Code Analyzer 23.1.0 help, "Filter File Example"). The parser stores the InstanceID as
`unique_id_from_tool`; when the FVDL has none it stores `class_id|file|line` instead, which no filter accepts, so
only a 32-hex value counts as an instance id here.

Reading an export never changes a finding and never contacts anything.

`fortify_priority_detail` (internal plan) reads back what the parser recorded about a
finding's severity, the inputs of Fortify's Priority Order, for the same finding page and JSON export.
"""
import re
from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.orm import load_only

from models import db
from models.native import (
    NativeEnvironment, NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
    NativeScanTool, NativeTest,
)

_INSTANCE_ID = re.compile(r'[0-9A-Fa-f]{32}\Z')
# Every vertical whitespace and control character Python treats as a line break, plus the rest of C0/C1: a comment
# must stay one line, or the text after the break would be read as a filter item.
_BREAKS = re.compile(r'[\x00-\x1f\x7f-\x9f  ]+')
_COMMENT_FIELD_MAX = 300


def is_fortify_tool(tool_name):
    """The scan tool rows Fortify imports are filed under ("Fortify Scan", "Fortify", "Fortify (FPR)")."""
    return 'fortify' in (tool_name or '').lower()


def fortify_instance_id(tool_name, unique_id_from_tool):
    """The finding's Fortify InstanceID, or None: not Fortify, no id, or the `class_id|file|line` fallback key."""
    if not is_fortify_tool(tool_name):
        return None
    value = (unique_id_from_tool or '').strip()
    return value if _INSTANCE_ID.fullmatch(value) else None


_SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
_PRIORITY_SOURCES = ('priority_order', 'instance_severity_fallback')
_PRIORITY_NUMBERS = ('impact', 'accuracy', 'confidence', 'probability', 'likelihood', 'instance_severity')


def _evidence_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if number == number and abs(number) != float('inf') else None


def fortify_priority_detail(tool_name, scanner_evidence, *, formatted=False):
    """What the parser recorded about a Fortify finding's severity (fortify-severity-priority), or None.

    None when the finding is not Fortify's or was imported before the parser recorded it (the next FPR import fills
    it in). `source` is `priority_order` (the severity is Fortify Priority Order) or `instance_severity_fallback` (an
    input was missing; `missing` names them). Numbers are floats or None; `formatted=True` turns them into the text
    Fortify prints ("4.0", "0.6", "1.68") for the finding page. Only known keys and types are passed on: the column is
    data an import wrote, read back.
    """
    if not is_fortify_tool(tool_name) or not isinstance(scanner_evidence, dict):
        return None
    stored = scanner_evidence.get('fortify')
    if not isinstance(stored, dict) or stored.get('source') not in _PRIORITY_SOURCES:
        return None
    detail = {'source': stored['source']}
    for key in ('priority', 'instance_severity_rating'):
        detail[key] = stored.get(key) if stored.get(key) in _SEVERITIES else None
    for key in _PRIORITY_NUMBERS:
        detail[key] = _evidence_number(stored.get(key))
    missing = stored.get('missing')
    detail['missing'] = [m for m in missing if m in _PRIORITY_NUMBERS] if isinstance(missing, list) else []
    if detail['source'] == 'priority_order' and (detail['priority'] is None or detail['likelihood'] is None):
        return None
    if formatted:
        from services.parsers.fortify import format_fortify_number
        for key in _PRIORITY_NUMBERS:
            if detail[key] is not None:
                detail[key] = format_fortify_number(detail[key])
    return detail


def one_line(value, limit=_COMMENT_FIELD_MAX):
    """Text for a `#` comment: no line breaks or control characters, whitespace collapsed, bounded."""
    text = ' '.join(_BREAKS.sub(' ', str(value or '')).split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + '…'


def _category(finding):
    """The title without its ` (file:line)` suffix: the parser builds it as `CWE-n: Category (file:line)`."""
    title = finding.title or ''
    if not finding.file_path:
        return title
    for suffix in (f' ({finding.file_path}:{finding.line})', f' ({finding.file_path})'):
        if title.endswith(suffix):
            return title[:-len(suffix)]
    m = re.search(r' \(' + re.escape(finding.file_path) + r':\d+\)\Z', title)
    if m:
        return title[:m.start()]
    return title


def _location(finding):
    if not finding.file_path:
        return 'no file'
    return f'{finding.file_path}:{finding.line}' if finding.line else finding.file_path


# What the export reads of a finding: `_category` and `_location` (title, file_path, line), `_is_open` (the six
# state flags), the grouping (unique_id_from_tool) and the id. Not the long text columns.
_FINDING_COLUMNS = (
    NativeFinding.id, NativeFinding.title, NativeFinding.file_path, NativeFinding.line,
    NativeFinding.unique_id_from_tool, NativeFinding.active, NativeFinding.mitigated,
    NativeFinding.false_p, NativeFinding.duplicate, NativeFinding.out_of_scope,
    NativeFinding.risk_accepted,
)


def _fortify_project_findings(session, project_id):
    return (session.query(NativeFinding)
            .options(load_only(*_FINDING_COLUMNS))
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
            .filter(NativeEnvironment.product_id == project_id,
                    func.lower(NativeScanTool.name).contains('fortify'),
                    NativeFinding.duplicate.isnot(True))
            .order_by(NativeFinding.id)
            .all())


def _is_open(finding):
    return bool(finding.active and not finding.mitigated and not finding.false_p and not finding.duplicate
                and not finding.out_of_scope and not finding.risk_accepted)


def collect_fortify_filter_entries(project_id, session=None):
    """The project's Fortify findings grouped by InstanceID, and the ones that have none. Three queries.

    An id goes into the filter only when every finding carrying it in this project is a false positive (or gone):
    the file filters it in every branch that uses it, so an id still open or risk accepted elsewhere is held back.
    """
    from services.findings_service import FindingsService
    s = session if session is not None else db.session
    with s.no_autoflush:
        findings = _fortify_project_findings(s, project_id)
        triaged = [f.id for f in findings if f.false_p or f.risk_accepted]
        fp_decisions = FindingsService(s).false_positive_decisions(triaged) if triaged else {}
        ra_of = {}
        if triaged:
            for finding_id, ra in (s.query(NativeRiskAcceptanceFinding.finding_id, NativeRiskAcceptance)
                                   .join(NativeRiskAcceptance,
                                         NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id)
                                   .filter(NativeRiskAcceptanceFinding.finding_id.in_(triaged),
                                           NativeRiskAcceptance.status == 'approved')
                                   .order_by(NativeRiskAcceptance.created_at.desc())
                                   .all()):
                ra_of.setdefault(finding_id, ra)

    by_id, without_id = {}, {'false_positive': 0, 'risk_accepted': 0}
    for f in findings:
        iid = fortify_instance_id('fortify', f.unique_id_from_tool)
        if iid is None:
            if f.false_p:
                without_id['false_positive'] += 1
            elif f.risk_accepted:
                without_id['risk_accepted'] += 1
            continue
        by_id.setdefault(iid, []).append(f)

    false_positive, risk_accepted, held_back = [], [], []
    for iid, group in sorted(by_id.items()):
        open_ = [f for f in group if _is_open(f)]
        fps = [f for f in group if f.false_p]
        ras = [f for f in group if f.risk_accepted and not f.false_p]
        if not fps and not ras:
            continue
        entry = {'instance_id': iid, 'findings': fps or ras, 'open': open_, 'risk_accepted': ras,
                 'decisions': {f.id: fp_decisions.get(f.id, []) for f in fps},
                 'acceptances': {f.id: ra_of.get(f.id) for f in ras}}
        if open_:
            held_back.append(entry)
        elif ras:
            risk_accepted.append(entry)
        else:
            false_positive.append(entry)
    return {'false_positive': false_positive, 'risk_accepted': risk_accepted, 'held_back': held_back,
            'without_instance_id': without_id}


def _fp_comment(finding, decisions):
    decision = decisions[0] if decisions else None
    who = (decision or {}).get('decided_by') or 'unknown'
    when = ((decision or {}).get('decided_at') or '')[:10] or 'unknown date'
    why = (decision or {}).get('justification') or 'no justification recorded'
    return (f'# {one_line(_category(finding))} | {one_line(_location(finding))} | finding #{finding.id} | '
            f'false positive by {one_line(who, 120)} on {when} | {one_line(why)}')


def _ra_comment(finding, ra):
    detail = (f'risk acceptance #{ra.id}, expires {ra.expiration_date.isoformat() if ra.expiration_date else "never"}'
              if ra is not None else 'risk accepted')
    return f'# {one_line(_category(finding))} | {one_line(_location(finding))} | finding #{finding.id} | {detail}'


def generate_fortify_filter(project_id, project_name=None, session=None):
    """Return (text, counts) of a fortify-filter.txt fragment, without writes.

    counts: false_positive (filter lines), risk_accepted (commented out), held_back (commented out),
    without_instance_id_false_positive, without_instance_id_risk_accepted.
    """
    entries = collect_fortify_filter_entries(project_id, session=session)
    generated = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')
    missing = entries['without_instance_id']
    counts = {
        'false_positive': len(entries['false_positive']),
        'risk_accepted': len(entries['risk_accepted']),
        'held_back': len(entries['held_back']),
        'without_instance_id_false_positive': missing['false_positive'],
        'without_instance_id_risk_accepted': missing['risk_accepted'],
    }
    lines = [
        '# fortify-filter.txt fragment from Sabotix (SAST-06).',
        f'# Project: {one_line(project_name or "")} (#{project_id}). Generated {generated} UTC.',
        '# Lines starting with # are comments; every other line filters one issue by its Fortify InstanceID.',
        '# Order: mark the finding false positive in Sabotix FIRST, then add its line here. A filtered issue',
        '# is missing from the next FPR, and an open finding that is missing from a scan is closed as mitigated.',
        '# A false positive is never closed that way.',
        f'# False positive, filtered below: {counts["false_positive"]} instance ID(s).',
        f'# Risk accepted, commented out: {counts["risk_accepted"]}. Still open in this project, held back: '
        f'{counts["held_back"]}.',
        f'# Without a Fortify instance ID, cannot be filtered by id: {missing["false_positive"]} false positive, '
        f'{missing["risk_accepted"]} risk accepted (imported before the instance ID was stored).',
    ]
    lines += ['#', '# == False positive =='] if entries['false_positive'] else []
    for entry in entries['false_positive']:
        for finding in entry['findings']:
            lines.append(_fp_comment(finding, entry['decisions'].get(finding.id, [])))
        lines.append(entry['instance_id'])
    if entries['risk_accepted']:
        lines += ['#', '# == Risk accepted: commented out ==',
                  '# A risk acceptance is a real issue accepted for a time. Filtered, it would be missing from every',
                  '# later scan and closed as mitigated once the acceptance ends. Not recommended; remove the leading',
                  '# "# " from an id only if you mean to hide the issue for good.']
        for entry in entries['risk_accepted']:
            for finding in entry['risk_accepted']:
                lines.append(_ra_comment(finding, entry['acceptances'].get(finding.id)))
            lines.append('# ' + entry['instance_id'])
    if entries['held_back']:
        lines += ['#', '# == Held back: the same instance ID is still open in this project ==',
                  '# The filter would hide those open findings too. Triage them first.']
        for entry in entries['held_back']:
            open_ids = ', '.join(f'#{f.id}' for f in entry['open'])
            lines.append(f'# {one_line(_category(entry["findings"][0]))} | '
                         f'{one_line(_location(entry["findings"][0]))} | open: {open_ids}')
            lines.append('# ' + entry['instance_id'])
    return '\n'.join(lines) + '\n', counts
