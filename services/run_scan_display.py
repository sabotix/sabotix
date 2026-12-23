"""RUNSCAN-02: how a Run scan stream reads on screen (display only).

A Run scan import is stored under the stream identity `Manual Scan (<scanner>)` with service `manual-scan`
(`manual_scan_callback_service.manual_scan_test_title`). That identity stays exactly as it is: renaming it would orphan
every stream already in the database, and the lifecycle, the exports and the API all key on it. Owner decision K2
(internal plan): where a person reads the stream, show the scanner's normal name, as a CI stream
of that tool would read, plus a small "Run scan" badge that says who triggered the run and links to its scan page.

The rules, in one place:

* `run_scan_scanner(title)`: the scanner inside a `Manual Scan (<scanner>)` title, else None.
* `display_stream_title(title, tool_name)`: that stream's title for a reader. A `Manual Scan (<scanner>)` title reads as
  the scan tool's name (`tool_name`, the `n_scan_tool` row the page already shows) or, without one, the scanner inside
  the title. Any other title (a CI stream's, a DAST definition's `DAST <name>`) is shown as stored.
* An import is a Run scan import when its `import_channel` is `manual_scan_callback`, or (imports older than the
  channel column) it carries the `manual-scan` tag.
* `attach_run_scan(session, rows)`: adds `is_run_scan`, `run_scan` (the badge facts: job id and the tooltip text, None
  when the job cannot be found) and `display_title` to the import dicts of `FindingsService._import_stats` and to the
  finding page's observation dicts. It reads the jobs in one statement, and none when no row is a Run scan.

Nothing here changes what is stored, filtered, grouped or exported.
"""
import re

from flask_babel import gettext

#: Same string as `manual_scan_callback_service.manual_scan_test_title` builds; only read here, never written.
_RUN_SCAN_TITLE = re.compile(r'^Manual Scan \((.+)\)$')
#: The tag every Run scan import carries (`manual_scan_callback_service`).
RUN_SCAN_TAG = 'manual-scan'


def run_scan_scanner(title):
    """The scanner named by a `Manual Scan (<scanner>)` stream title, or None for any other title."""
    match = _RUN_SCAN_TITLE.match((title or '').strip())
    return match.group(1).strip() if match else None


def display_stream_title(title, tool_name=None):
    """The title of a stream for a reader (see the module docstring). Pure: no database, no request."""
    scanner = run_scan_scanner(title)
    if scanner is None:
        return title
    return (tool_name or '').strip() or scanner


def is_run_scan_import(import_channel, tags=None):
    """True for an import made by a Run scan job."""
    from services.scan_stream_service import MANUAL_SCAN_CHANNEL
    return import_channel == MANUAL_SCAN_CHANNEL or RUN_SCAN_TAG in (tags or [])


def trigger_text(job, definition_name=None):
    """The badge's tooltip: the scan, who started it (a person, an API token, a schedule) and the definition it ran
    from. Eager gettext on purpose: the text carries a person's name and a LazyString would be rendered unescaped."""
    requester_id = str(job.requested_by_id or '')
    actor = job.requested_by_actor_type
    if requester_id.startswith('schedule:') or (actor == 'system' and not requester_id.startswith('api:')):
        text = gettext('Scan #%(id)s, started by a schedule.', id=job.id)
    elif actor == 'api_token' or requester_id.startswith('api:'):
        if job.requested_by_token_prefix:
            text = gettext('Scan #%(id)s, started by API token %(prefix)s...', id=job.id,
                           prefix=job.requested_by_token_prefix)
        else:
            text = gettext('Scan #%(id)s, started by an API token.', id=job.id)
    else:
        who = (job.requested_by_name or job.requested_by_email or '').strip()
        text = (gettext('Scan #%(id)s, started by %(name)s.', id=job.id, name=who) if who
                else gettext('Scan #%(id)s.', id=job.id))
    if definition_name:
        text += ' ' + gettext('Definition: %(name)s.', name=definition_name)
    return text


def run_scan_info(session, import_ids):
    """`{import id: {'job_id', 'title'}}` for the imports a Run scan job produced (manual_scan_report links them), in
    two statements at most. An id with no job (an import older than the link) is simply absent."""
    ids = {i for i in import_ids if i}
    if not ids:
        return {}
    from models.manual_scan import ManualScanJob, ManualScanReport, ScanDefinition
    pairs = (session.query(ManualScanReport.result_test_import_id, ManualScanJob)
             .join(ManualScanJob, ManualScanJob.id == ManualScanReport.job_id)
             .filter(ManualScanReport.result_test_import_id.in_(ids))
             .order_by(ManualScanReport.id).all())
    definition_ids = {job.definition_id for _, job in pairs if job.definition_id}
    names = dict(session.query(ScanDefinition.id, ScanDefinition.name)
                 .filter(ScanDefinition.id.in_(definition_ids)).all()) if definition_ids else {}
    return {import_id: {'job_id': job.id, 'title': trigger_text(job, names.get(job.definition_id))}
            for import_id, job in pairs}


def attach_run_scan(session, rows, *, id_key='id', channel_key='import_channel', manual_key='is_manual_scan',
                    title_key='test_title', tool_key='scan_type'):
    """Add the display facts to import dicts (see the module docstring); returns `rows`. A row that is not a Run scan
    import gets `is_run_scan` False and keeps its title as stored. `display_title` is always set."""
    pending = []
    for row in rows:
        row['is_run_scan'] = bool(is_run_scan_import(row.get(channel_key)) or row.get(manual_key))
        row['run_scan'] = None
        row['display_title'] = row.get(title_key)
        if row['is_run_scan']:
            row['display_title'] = display_stream_title(row.get(title_key), row.get(tool_key))
            # The name the coverage panel and the import history print (a CI stream's is its title or its tool).
            row['display_name'] = row['display_title'] or row.get(tool_key)
            pending.append(row)
    info = run_scan_info(session, [r.get(id_key) for r in pending])
    for row in pending:
        row['run_scan'] = info.get(row.get(id_key))
    return rows


def attach_run_scan_observations(session, observations):
    """The same facts for a finding's observation dicts (`FindingsService.get_finding_observations`), which name their
    import (`test_import_id`) but carry no channel: an observation is a Run scan one when a Run scan job produced its
    import (one statement for the page) or, without that link, when its stored title is a `Manual Scan (<scanner>)` one."""
    info = run_scan_info(session, [o.get('test_import_id') for o in observations])
    for obs in observations:
        obs['run_scan'] = info.get(obs.get('test_import_id'))
        obs['is_run_scan'] = bool(obs['run_scan']) or run_scan_scanner(obs.get('test_title')) is not None
        obs['display_title'] = (display_stream_title(obs.get('test_title'), obs.get('tool_name'))
                                if obs['is_run_scan'] else obs.get('test_title'))
    return observations


def attach_run_scan_streams(rows, *, title_key='test_title', service_key='service', tool_key='tool_name',
                            label_key='label'):
    """`is_run_scan` and `display_label` for stream rows that carry a title and a service but no import (the project
    page's late streams). Decided from the stored title alone, so there is no job to link: the badge is the plain one.
    `display_label` is the row's `label` with the `Manual Scan (<scanner>)` title read as the scanner's name."""
    for row in rows:
        row['is_run_scan'] = run_scan_scanner(row.get(title_key)) is not None
        row['display_label'] = row.get(label_key)
        if row['is_run_scan']:
            name = display_stream_title(row.get(title_key), row.get(tool_key))
            row['display_label'] = ' / '.join(p for p in (name, row.get(service_key)) if p)
    return rows
