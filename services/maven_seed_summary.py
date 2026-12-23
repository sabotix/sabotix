"""INT-09-MVN-SEEDS step 4: the parent POMs and BOMs missing across recent incomplete scans, once each.

An incomplete feed-mode Trivy scan stores the coordinates its project declared and the scanner database volume's Maven
repository lacked (`manual_scan_task.maven_missing_parents`, `{"coordinates": [...], "total": n}`). An administrator who
fills the updater's `MAVEN_POM_SEEDS` wants the union of those lists, not one scan page at a time. The Job Health card
reads this summary.

The query is bounded (code constants: nobody tunes 30 days or 50 rows): the delivered tasks that finished in the last
`WINDOW_DAYS` days, newest first, at most `ROW_LIMIT` rows. The counting is Python over those rows. Coordinates are
repository text; each one is checked again with the callback's plain-coordinate rule before it can reach a copy line,
because the line is pasted into a ConfigMap whose reader refuses the whole run on one malformed seed.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from models.manual_scan import ManualScanJob, ManualScanTask
from services.scan_diagnostics_service import maven_plain_coordinate

#: Scans that finished within this many days are counted.
WINDOW_DAYS = 30
#: At most this many task rows are read.
ROW_LIMIT = 500
#: At most this many coordinates are listed (and put into the copy line).
TOP_COORDINATES = 50


def _naive_utc(moment):
    if moment is not None and moment.tzinfo is not None:
        return moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment


def missing_parents_summary(session, now=None):
    """The card's data, or None when no recent scan names a missing parent or BOM.

    `{'rows': [{'coordinate', 'scans', 'projects', 'last_seen'}], 'seed_line': 'g:a:v,g:a:v', 'distinct': n,
    'scans': n}`: `rows` is the top `TOP_COORDINATES` by number of scans (ties: the later last-seen, then the
    coordinate), `seed_line` is exactly those coordinates joined with `,` (the separator the updater accepts), `distinct`
    is how many different coordinates the rows named before the cut and `scans` how many task rows were read.
    """
    moment = _naive_utc(now) if now is not None else datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff = moment - timedelta(days=WINDOW_DAYS)
    column = ManualScanTask.maven_missing_parents
    # A task retried to a clean result stores None, which the JSON type writes as a JSON `null`, not an SQL NULL:
    # `json_typeof` keeps those rows out of the 500 the limit allows.
    statement = (
        select(ManualScanTask.id, ManualScanTask.finished_at, column, ManualScanJob.project_id)
        .join(ManualScanJob, ManualScanJob.id == ManualScanTask.job_id)
        .where(ManualScanTask.status == ManualScanTask.STATUS_SUCCEEDED,
               ManualScanTask.finished_at.is_not(None),
               ManualScanTask.finished_at >= cutoff,
               func.json_typeof(column) == 'object')
        .order_by(ManualScanTask.finished_at.desc(), ManualScanTask.id.desc())
        .limit(ROW_LIMIT))
    found = {}
    scans = 0
    for _task_id, finished_at, stored, project_id in session.execute(statement):
        coordinates = stored.get('coordinates') if isinstance(stored, dict) else None
        if not isinstance(coordinates, list):
            continue
        valid = {text for text in coordinates if maven_plain_coordinate(text) is not None}
        if not valid:
            continue
        scans += 1
        for coordinate in valid:
            entry = found.setdefault(coordinate, {'scans': 0, 'projects': set(), 'last_seen': None})
            entry['scans'] += 1
            if project_id is not None:
                entry['projects'].add(project_id)
            if finished_at is not None and (entry['last_seen'] is None or finished_at > entry['last_seen']):
                entry['last_seen'] = finished_at
    if not found:
        return None
    # Three stable passes, least significant first: coordinate, later last-seen, more scans.
    floor = datetime.min
    ranked = sorted(found.items(), key=lambda item: item[0])
    ranked.sort(key=lambda item: item[1]['last_seen'] or floor, reverse=True)
    ranked.sort(key=lambda item: item[1]['scans'], reverse=True)
    top = ranked[:TOP_COORDINATES]
    rows = [{'coordinate': coordinate, 'scans': entry['scans'], 'projects': len(entry['projects']),
             'last_seen': entry['last_seen']} for coordinate, entry in top]
    return {'rows': rows, 'seed_line': ','.join(row['coordinate'] for row in rows), 'distinct': len(found),
            'scans': scans}
