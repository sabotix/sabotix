"""RPT-02 part 3: scan report file retention (decisions K6, K7 and K8, all (a), user 2026-10-09; defaults 2026-10-24).

An administrator sets `SCAN_REPORT_FILE_RETENTION_DAYS` (Settings, Mail, "Scan reports"): 90 days by default, 0 keeps
every file, otherwise 30 to 3650. `SCAN_REPORT_KEEP_LATEST` (3 by default, 0 to 50) is the floor: the latest files of
each report scope are never removed for their age. The daily `scan_report_maintenance_job` (`services/schedule.py`,
04:20 Turkey time) removes the bytes of every `ready` report that is older than the retention and not one of the
latest `keep` files of its scope:

    ranked = SELECT id, generated_at, row_number() OVER (PARTITION BY <scope key> ORDER BY generated_at DESC, id DESC)
             FROM n_scan_report WHERE status = 'ready' AND pruned_at IS NULL AND pdf_data IS NOT NULL ...
    SELECT id FROM ranked WHERE generated_at < <cutoff> AND rn > <keep> ORDER BY generated_at, id LIMIT <batch>
    SELECT id FROM n_scan_report WHERE id IN (<those>) AND <held and old> FOR UPDATE SKIP LOCKED   -- lock them
    UPDATE n_scan_report SET pdf_data = NULL, snapshot_data = NULL, snapshot_schema = NULL, pruned_at = <now>
    WHERE id IN (<the locked ids>)
      AND status = 'ready' AND pruned_at IS NULL AND generated_at < <cutoff> AND pdf_data IS NOT NULL

Report scope (`scope_key`), the key a file's rank is counted in. It is a text built from the row's own columns, so one
statement ranks every scope at once (set-based: the number of statements does not grow with the number of scopes):

    schedule:<schedule_id>|<format>                               a scheduled report counts under its schedule
    pack:p=<sorted project ids>;e=<sorted environment ids>|zip    an evidence pack: the project and environment set its
                                                                  request froze in `scope_json` (not the period)
    project:<project_id>|<format>                                 a project report
    portfolio:<product_type_id>|<format>                          a portfolio report
    <kind>:<environment_id>:<scan_tool_id>|<format>               an environment report (kind `environment`) and, the
                                                                  same way, a comparison (kind `delta`: its baseline is
                                                                  always a report or run of the same environment, so
                                                                  there is no "pair": one comparison scope per
                                                                  environment and scanner stream)

The scanner stream (`scan_tool_id`, as the revision counts it) and the file format are part of the key: a PDF and a Word
file of one request are two rows, and the Word file must not use up the floor of the PDFs. Only rows that still hold a
file are ranked (`ready`, not pruned, bytes present): a row already pruned keeps its record and hash and counts for
nothing. "Latest" is by `generated_at`, the id breaking a tie. `keep` 0 is age only (the plain query, no window). A
schedule that was deleted leaves its reports with `schedule_id` NULL: they fall into their environment's scope. An
evidence pack whose frozen scope cannot be read is a scope of its own.

What stays, forever (K7 a): the row, `report_no`, `revision`, `pdf_sha256`, `snapshot_sha256`, `size_bytes`, `counts`,
`options`, `format`, the requester, the times and every audit row. So "was SR-2026-000123 issued, who asked for it, what
was its hash" is answered for good, and the verification page still says match or mismatch for a copy someone holds.
A report that was downloaded or verified is not kept longer (K8 a). Queued, running, failed and unchanged rows are
never touched (the first two are work, the last two have no file).

Topology: two pods x four workers may each run the job. The day is claimed first
(`claim_date`); a run that loses it does nothing and records nothing. Inside the run each batch is the choosing
SELECT, the locking SELECT and the conditional UPDATE above, committed together with its audit row
(`commit_audited_transaction`, `system_actor('scan_report_retention')`): a removal and its record are one fact. The
batch is locked `SKIP LOCKED` and the UPDATE repeats the age condition, so even two runs that both got past the claim
remove each file once. A worker that dies mid-batch rolls that batch back; the next day's run picks it up. The run
stops after `SCAN_REPORT_PRUNE_MAX_SECONDS` and leaves the rest for the next day. A failed statement rolls the
transaction back and the exception reaches `job_run` (the run is recorded as failed), never swallowed.

Readers: download and preview answer 410 for a removed file (`routes/reports.py`), the report page says when it was
removed, and `scan_report_jobs.previous_ready` skips a removed report, so a schedule whose data did not change draws a
new PDF instead of pointing at a file that is gone.

The space comes back through autovacuum (TOAST); there is no VACUUM FULL. The limits are code constants (SET-02: nobody
tunes them). Plan: internal plan RPT-02, sections 3.3 and Part 3.
"""
import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import Integer, case, cast, func, select, update
from sqlalchemy.dialects.postgresql import aggregate_order_by

logger = logging.getLogger(__name__)

#: The setting, its "off" value and the range it takes when on (K6 a).
SETTING_KEY = 'SCAN_REPORT_FILE_RETENTION_DAYS'
RETENTION_OFF = 0
RETENTION_MIN_DAYS = 30
RETENTION_MAX_DAYS = 3650

#: The floor: how many of the latest files of each report scope an age never removes (0: none held back).
KEEP_LATEST_KEY = 'SCAN_REPORT_KEEP_LATEST'
KEEP_LATEST_MAX = 50

#: The `job_run` / daily-claim name (and the audit actor), and the timetable id of the nightly job.
JOB_NAME = 'scan_report_retention'
JOB_ID = 'scan_report_maintenance_job'

#: Reports one transaction removes the files of.
SCAN_REPORT_PRUNE_BATCH = 100
#: A run starts no batch after this; what is left waits for the next day.
SCAN_REPORT_PRUNE_MAX_SECONDS = 300

#: The audit action of one batch.
AUDIT_ACTION = 'scan_report_files_pruned'


def _model():
    from models.native import NativeScanReport
    return NativeScanReport


def _naive_utc(moment):
    if moment.tzinfo is None:
        return moment
    return moment.astimezone(timezone.utc).replace(tzinfo=None)


def valid_days(value):
    """Whether `value` is a retention the setting accepts: 0 (off) or 30 to 3650 days."""
    return value == RETENTION_OFF or RETENTION_MIN_DAYS <= value <= RETENTION_MAX_DAYS


def valid_keep(value):
    """Whether `value` is a floor the setting accepts: a whole number from 0 to 50."""
    return value is not None and 0 <= value <= KEEP_LATEST_MAX


def parse_days(raw):
    """The number of days `raw` (a stored or posted value) means, or None when it is not a whole number."""
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return None


def retention_days():
    """The retention in force: the setting (database, else environment, else the registry default, 90).

    A value the setting would refuse (not a number, below 30 but not 0, above 3650: only an environment variable can
    hold one) reads as off, with a warning in the log. Removing files is not undone, so an unreadable value removes
    nothing.
    """
    from services import setting_registry as registry
    spec = registry.spec_for(SETTING_KEY)
    text, source = registry.current(spec)
    days = parse_days(text)
    if days is None or not valid_days(days):
        logger.warning('Scan report retention: %s from the %s is not 0 or %d-%d days; no report file is removed.',
                       SETTING_KEY, source, RETENTION_MIN_DAYS, RETENTION_MAX_DAYS)
        return RETENTION_OFF
    return days


def keep_latest():
    """The floor in force (database, else environment, else the registry default, 3), or None when the value is not a
    whole number from 0 to 50 (only an environment variable can hold one). None means "do not prune": a floor nobody
    can read must not fall back to a smaller one."""
    from services import setting_registry as registry
    spec = registry.spec_for(KEEP_LATEST_KEY)
    text, source = registry.current(spec)
    keep = parse_days(text)
    if not valid_keep(keep):
        logger.warning('Scan report retention: %s from the %s is not a whole number from 0 to %d; no report file is '
                       'removed.', KEEP_LATEST_KEY, source, KEEP_LATEST_MAX)
        return None
    return keep


def cutoff_for(days, now=None):
    """The `generated_at` before which a ready report's file is removed (naive UTC, as the column holds)."""
    moment = _naive_utc(now or datetime.now(timezone.utc))
    return moment - timedelta(days=days)


def _candidate_conditions(cutoff):
    model = _model()
    return (model.status == model.STATUS_READY, model.pruned_at.is_(None), model.generated_at.isnot(None),
            model.generated_at < cutoff, model.pdf_data.isnot(None))


def _held_conditions():
    """The rows that still hold a file: the rows a floor counts."""
    model = _model()
    return (model.status == model.STATUS_READY, model.pruned_at.is_(None), model.generated_at.isnot(None),
            model.pdf_data.isnot(None))


def _id_set(key):
    """The ids of the JSON array `scope_json[key]`, sorted as numbers and joined with commas (a correlated scalar
    subquery over `json_array_elements_text`; only evaluated for the rows of an evidence pack)."""
    model = _model()
    elements = func.json_array_elements_text(model.scope_json[key]).table_valued('value')
    return (select(func.coalesce(func.string_agg(elements.c.value, aggregate_order_by(
        ',', cast(elements.c.value, Integer))), ''))
            .select_from(elements).correlate(model).scalar_subquery())


def scope_key():
    """The report scope of a row, as one text (see the module docstring). Built from columns only, so the window
    function ranks every scope in one statement."""
    model = _model()

    def is_array(key):
        return func.json_typeof(model.scope_json[key]) == 'array'

    # `concat` reads a NULL as empty, so a row without a scanner stream or a portfolio needs no coalesce.
    pack = case((is_array('project_ids') & is_array('environment_ids'),
                 func.concat('pack:p=', _id_set('project_ids'), ';e=', _id_set('environment_ids'))),
                else_=func.concat('pack-row:', model.id))
    key = case((model.schedule_id.isnot(None), func.concat('schedule:', model.schedule_id)),
               (model.kind == model.KIND_EVIDENCE_PACK, pack),
               (model.kind == model.KIND_PROJECT, func.concat('project:', model.project_id)),
               (model.kind == model.KIND_PORTFOLIO, func.concat('portfolio:', model.product_type_id)),
               else_=func.concat(model.kind, ':', model.environment_id, ':', model.scan_tool_id))
    return func.concat(key, '|', model.format)


def _candidate_ids(cutoff, keep):
    """A SELECT of the ids a run may remove, oldest first: the held files generated before `cutoff` that are not
    among the latest `keep` of their scope. `keep` 0 is age only (no window)."""
    model = _model()
    if not keep:
        return (select(model.id).where(*_candidate_conditions(cutoff))
                .order_by(model.generated_at.asc(), model.id.asc()))
    rank = func.row_number().over(partition_by=scope_key(),
                                  order_by=(model.generated_at.desc(), model.id.desc())).label('rn')
    ranked = select(model.id.label('id'), model.generated_at.label('generated_at'), rank).where(
        *_held_conditions()).subquery()
    return (select(ranked.c.id).where(ranked.c.generated_at < cutoff, ranked.c.rn > keep)
            .order_by(ranked.c.generated_at.asc(), ranked.c.id.asc()))


def count_candidates(session, cutoff, keep=0):
    """How many ready reports still hold a file a run would remove: generated before `cutoff` and not among the
    latest `keep` of their scope."""
    return session.execute(
        select(func.count()).select_from(_candidate_ids(cutoff, keep).order_by(None).subquery())).scalar_one()


def candidates(session, cutoff, limit=SCAN_REPORT_PRUNE_BATCH, keep=0):
    """`(id, report_no)` of the oldest ready reports whose file would be removed, oldest first."""
    model = _model()
    ids = _candidate_ids(cutoff, keep).limit(limit).subquery()
    return [tuple(row) for row in session.execute(
        select(model.id, model.report_no).where(model.id.in_(select(ids.c.id)))
        .order_by(model.generated_at.asc(), model.id.asc())).all()]


def _lock_batch(session, cutoff, batch, keep=0):
    """The ids of the oldest `batch` candidates, row-locked until the caller's transaction ends; a row another
    transaction holds is skipped (`SKIP LOCKED`), so two runs never wait for or take the same row.

    Two statements, neither a subquery of the UPDATE: inside `UPDATE ... WHERE id IN (SELECT ... LIMIT n FOR UPDATE
    SKIP LOCKED)` PostgreSQL may run the subquery again for each row it checks, skips the rows the same UPDATE has
    just changed, and so removes more than `n` (measured: a batch of 2 removed 5). With a floor the choice needs a
    window function, and PostgreSQL refuses `FOR UPDATE` in a query that has one: so the first statement chooses the
    ids, the second locks the ones that are still held and old. A file another transaction removed in between is
    simply not locked; a report that arrived in between only changes what the next run takes."""
    model = _model()
    ids = [row_id for (row_id,) in session.execute(_candidate_ids(cutoff, keep).limit(batch)).all()]
    if not ids:
        return []
    return [row_id for (row_id,) in session.execute(
        select(model.id).where(model.id.in_(ids), *_candidate_conditions(cutoff))
        .order_by(model.generated_at.asc(), model.id.asc())
        .with_for_update(skip_locked=True)).all()]


def _prune_statement(ids, cutoff, stamp):
    """The UPDATE of one locked batch. It repeats the condition: a row someone else pruned in between is not touched
    twice."""
    model = _model()
    return (update(model)
            .where(model.id.in_(ids), *_candidate_conditions(cutoff))
            .values(pdf_data=None, snapshot_data=None, snapshot_schema=None, pruned_at=stamp)
            .returning(model.id, model.report_no, model.generated_at)
            .execution_options(synchronize_session=False))


def _audit_target(rows):
    first, last = rows[0][1], rows[-1][1]
    return first if first == last else f'{first}..{last}'


def prune(session=None, *, days, keep=0, now=None, outcome=None, batch=SCAN_REPORT_PRUNE_BATCH,
          max_seconds=SCAN_REPORT_PRUNE_MAX_SECONDS, monotonic=time.monotonic):
    """Remove the files of the ready reports generated more than `days` days before `now` that are not among the latest
    `keep` of their report scope, in batches of `batch`, until none is left or `max_seconds` have passed. Each batch is
    committed with its audit row. Returns the counts, and reports them on `outcome` (a `job_run` JobOutcome). `days`
    must be on (30 to 3650) and `keep` 0 to 50: the caller decided. `keep` defaults to 0 (age only); the nightly job
    passes the setting."""
    from models import db
    from utils.audit import commit_audited_transaction, system_actor
    if not days or not valid_days(days):
        raise ValueError(f'scan report retention: {days!r} is not a retention to prune with')
    if not isinstance(keep, int) or not valid_keep(keep):
        raise ValueError(f'scan report retention: {keep!r} is not a number of files to keep')
    session = session if session is not None else db.session
    moment = now or datetime.now(timezone.utc)
    stamp = _naive_utc(moment)
    cutoff = cutoff_for(days, moment)
    stats = {'pruned': 0, 'batches': 0, 'cutoff': cutoff, 'days': days, 'keep': keep, 'first': None, 'last': None,
             'stopped_by_time': False}
    started = monotonic()
    actor = system_actor(JOB_NAME)
    kept = f'; the latest {keep} of each report are kept' if keep else ''
    while True:
        if monotonic() - started >= max_seconds:
            stats['stopped_by_time'] = True
            break
        try:
            ids = _lock_batch(session, cutoff, batch, keep)
            rows = sorted(session.execute(_prune_statement(ids, cutoff, stamp)).all(),
                          key=lambda row: (row[2], row[0])) if ids else []
        except Exception:
            session.rollback()
            raise
        if not rows:
            session.rollback()
            break
        numbers = [row[1] for row in rows]
        commit_audited_transaction(
            AUDIT_ACTION, target_type='scan_report', target_id=_audit_target(rows),
            detail=(f'{len(rows)} report files removed after the retention period ({days} days; generated before '
                    f'{cutoff:%Y-%m-%d %H:%M} UTC{kept}). The rows, numbers and SHA-256 values are kept: '
                    + ', '.join(numbers)),
            session=session, actor=actor)
        stats['pruned'] += len(rows)
        stats['batches'] += 1
        stats['first'] = stats['first'] or numbers[0]
        stats['last'] = numbers[-1]
    try:
        stats['remaining'] = count_candidates(session, cutoff, keep)
    finally:
        session.rollback()  # end the read transaction (and clear a failed count)
    if outcome is not None:
        outcome.report(succeeded=stats['pruned'], processed=stats['pruned'])
    logger.info('Scan report retention: %(pruned)s report files removed in %(batches)s batches (%(days)s days, '
                'latest %(keep)s of each report kept, generated before %(cutoff)s UTC); %(remaining)s left for the '
                'next run.', stats)
    return stats


def run_daily(session=None, *, now=None):
    """The 04:20 job (`scan_report_maintenance_job`). Off (the retention at 0, or a floor nobody can read): returns
    before the claim and records nothing. On: the day's claim (`claim_date`), then `prune` inside `job_run`. None when
    off or when another worker or pod has today's run."""
    from models import db
    from services.job_claim_service import claim_date, utc_now
    from services.job_health_service import job_run
    days = retention_days()
    keep = keep_latest()
    if not days or keep is None:
        return None
    s = session if session is not None else db.session
    moment = now or utc_now()
    aware = moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)
    if not claim_date(s, JOB_NAME, aware.astimezone(timezone.utc).date()):
        logger.info('Scan report retention: another worker has run today.')
        return None
    with job_run(JOB_NAME) as outcome:
        return prune(s, days=days, keep=keep, now=aware, outcome=outcome)


def _shown_keep():
    """The floor the confirmation counts with: the one in force, the default when it cannot be read."""
    from services import setting_registry as registry
    keep = keep_latest()
    return keep if keep is not None else registry.spec_for(KEEP_LATEST_KEY).default


def _removal_text(count, cutoff, keep):
    from flask_babel import ngettext
    from services.locale_service import format_ldate
    from services.schedule import ZONE, clock
    when = format_ldate(cutoff.replace(tzinfo=timezone.utc).astimezone(ZONE), 'yMMMd')
    if keep:
        return ngettext('The next run (%(time)s) removes the file of %(num)d report generated before %(date)s, '
                        'except the latest %(keep)d of each report. This cannot be undone; the report rows, '
                        'numbers and SHA-256 values stay.',
                        'The next run (%(time)s) removes the files of %(num)d reports generated before %(date)s, '
                        'except the latest %(keep)d of each report. This cannot be undone; the report rows, '
                        'numbers and SHA-256 values stay.',
                        count, time=clock(JOB_ID), date=when, keep=keep)
    return ngettext('The next run (%(time)s) removes the file of %(num)d report generated before %(date)s. This '
                    'cannot be undone; the report rows, numbers and SHA-256 values stay.',
                    'The next run (%(time)s) removes the files of %(num)d reports generated before %(date)s. This '
                    'cannot be undone; the report rows, numbers and SHA-256 values stay.',
                    count, time=clock(JOB_ID), date=when)


def confirm_text(new_value):
    """What the settings page's confirmation step says a change to `new_value` (the retention) does (setting_registry
    `confirm_text`; it receives the posted text). On: how many report files the next run removes, counted now with the
    floor in force. Off: no file is removed from then on. None for a value the save will refuse (the static warning is
    shown)."""
    from flask_babel import gettext
    from models import db
    days = parse_days(new_value)
    if days is None or not valid_days(days):
        return None
    if days == RETENTION_OFF:
        return gettext('Report files are kept again from the next run on. Files already removed do not come back.')
    keep = _shown_keep()
    cutoff = cutoff_for(days)
    return _removal_text(count_candidates(db.session, cutoff, keep), cutoff, keep)


def confirm_text_keep_latest(new_value):
    """The confirmation of a change to `SCAN_REPORT_KEEP_LATEST` (`new_value` is the posted text): how many report
    files the next run removes with that floor and the retention in force. While the retention is off nothing is
    removed by age whatever the floor. None for a value the save will refuse."""
    from flask_babel import gettext
    from models import db
    keep = parse_days(new_value)
    if not valid_keep(keep):
        return None
    days = retention_days()
    if not days:
        return gettext('Report files are not removed for their age while the retention above is 0, so this number '
                       'changes nothing yet.')
    cutoff = cutoff_for(days)
    return _removal_text(count_candidates(db.session, cutoff, keep), cutoff, keep)
