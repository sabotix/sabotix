"""RPT-04: scheduled scan reports: the schedule (part 1) and its daily dispatch (part 2).

A schedule (`NativeScanReportSchedule`) asks for the report of one Environment, and optionally one scanner stream,
every week or every month. The time of day is not the schedule's: the nightly job that turns due schedules into queue
rows runs at the time the timetable gives it (`schedule.py`, `scan_report_schedule_job`, 07:45 Turkey time), so a
schedule picks only the day (a weekday, or a day of the month from 1 to 28).

This module holds
    * `next_slot`: the first slot after a moment, a pure function of the cadence, the day and the clock;
    * `validate` and the single writer (`create`, `update`, `set_enabled`, `delete`): every change is audited in the
      same transaction (`log_action(..., commit=False)`);
    * `recipients`: who a scheduled report's e-mail goes to;
    * the dispatch (part 2): `run_daily` takes the day's claim (`claim_date`) and records the run (`job_run`), and
      `run_due` claims each due row by a conditional UPDATE on its `next_run_at` and puts a report in the queue
      (`scan_report_service.enqueue(..., schedule=...)`).

Recipients are the people who can open the report (RPT-01 K1), nobody else: a link to a report someone cannot open
tells them it exists. So: the project's `owner` grantees (the four grant sources, highest level wins:
`access_service.get_all_grantees_for_project`) and the person who created the schedule, minus whoever turned this off.
A per-project notification preference wins over the global one; `disabled` leaves, and `custom` with the reports box
unticked leaves (`NativeUserNotificationPref.custom_reports`, read for the first time here). The old product manager
and technical contact fields are not read: without an owner grant they cannot open the report. Administrators without a
grant are not recipients.
"""
import logging
from datetime import datetime, time, timedelta, timezone

from sqlalchemy import func
from sqlalchemy import update as sql_update   # `update` is this module's writer below
from sqlalchemy.exc import IntegrityError

from models import db
from models.dashboard import User
from models.native import (
    NativeEnvironment, NativeScanReportSchedule, NativeScanTool, NativeUserNotificationPref,
)
from services import schedule as timetable
from services.access_service import _rank, get_all_grantees_for_project
from services.scan_report_service import RUN_IMPORT, ScanReportError, normalize_options, resolve_scope
from utils.errors import AdminInputError, LocalizedError, N_, log_internal_error
from utils.roles import is_read_only

logger = logging.getLogger(__name__)

CADENCES = NativeScanReportSchedule.CADENCES
CADENCE_WEEKLY = NativeScanReportSchedule.CADENCE_WEEKLY
CADENCE_MONTHLY = NativeScanReportSchedule.CADENCE_MONTHLY

#: The `job_run` / daily-claim name and the timetable id of the nightly job (part 2 registers it).
JOB_NAME = 'scan_report_schedule'
JOB_ID = 'scan_report_schedule_job'

#: Rows the dispatch reads in one run (part 2). Code, not a setting: nobody tunes it.
SCAN_REPORT_SCHEDULE_DUE_LIMIT = 200
#: 29 to 31 are refused so February needs no rule.
SCAN_REPORT_SCHEDULE_MAX_DAY_OF_MONTH = 28

#: Who gets a scheduled report's e-mail is whoever may open the report. `routes/reports.py` holds the same level for
#: its endpoints (`SCAN_REPORT_ACCESS_LEVEL`); a test pins the two to one value.
RECIPIENT_ACCESS_LEVEL = 'owner'

#: Reasons `recipients()['skipped']` gives.
SKIP_NO_EMAIL = 'no_email'
SKIP_DISABLED = 'notifications_disabled'
SKIP_REPORTS_OFF = 'reports_off'
#: Review 086 R1: a deactivated person gets no report e-mail, and the creator only while they may still open it.
SKIP_DEACTIVATED = 'deactivated'
SKIP_NO_ACCESS = 'no_access'
#: KC-03: a manager gets the weekly manager report only, whatever grant they still hold.
SKIP_READ_ONLY_ROLE = 'read_only_role'
_SECURITY_ROLES = ('admin', 'sec_admin')


def _deactivated(user):
    return getattr(user, 'role', None) == 'deactivated'


def _read_only(user):
    return is_read_only(user)


def creator_may_open(user, schedule):
    """Whether the schedule's creator may still open its reports: admin and sec_admin, or a grant at
    RECIPIENT_ACCESS_LEVEL on the schedule's project now (direct, team or portfolio), the rule the report's own
    endpoints apply. A deactivated person never may."""
    if user is None or _deactivated(user):
        return False
    if getattr(user, 'role', None) in _SECURITY_ROLES:
        return True
    minimum = _rank(RECIPIENT_ACCESS_LEVEL)
    return any(uid == user.id and _rank(level) >= minimum
               for uid, level in get_all_grantees_for_project(schedule.project_id))


# -- the slot -------------------------------------------------------------------------------------------------------

def send_time():
    """The time of day a due schedule is dispatched, from the timetable (never typed here)."""
    hour, minute = (int(part) for part in timetable.clock(JOB_ID).split(':'))
    return time(hour, minute)


def _aware_utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _month_after(year, month):
    return (year + 1, 1) if month == 12 else (year, month + 1)


def next_slot(cadence, weekday, day_of_month, after, *, at=None):
    """The first dispatch slot strictly after `after`, as naive UTC.

    `after` is a datetime (naive means UTC). The slot is on the schedule's day at `at` (default `send_time()`) in the
    timetable's zone, Turkey time with no daylight saving: 07:45 there is 04:45 UTC. A slot exactly at `after` is not
    "after": the next one is returned, which is what a claimed slot needs to move on. Refusals are `AdminInputError`.
    """
    at = at or send_time()
    zone = timetable.ZONE
    local_after = _aware_utc(after).astimezone(zone)

    def at_day(day):
        return datetime(day.year, day.month, day.day, at.hour, at.minute, tzinfo=zone)

    if cadence == CADENCE_WEEKLY:
        if isinstance(weekday, bool) or not isinstance(weekday, int) or not 0 <= weekday <= 6:
            raise AdminInputError(N_('A weekly report needs a weekday.'))
        today = local_after.date()
        candidate = at_day(today + timedelta(days=(weekday - today.weekday()) % 7))
        if candidate <= local_after:
            candidate = at_day(candidate.date() + timedelta(days=7))
    elif cadence == CADENCE_MONTHLY:
        if (isinstance(day_of_month, bool) or not isinstance(day_of_month, int)
                or not 1 <= day_of_month <= SCAN_REPORT_SCHEDULE_MAX_DAY_OF_MONTH):
            raise AdminInputError(N_('A monthly report needs a day of the month from 1 to %(max)d.'),
                                  max=SCAN_REPORT_SCHEDULE_MAX_DAY_OF_MONTH)
        year, month = local_after.year, local_after.month
        candidate = at_day(local_after.date().replace(day=day_of_month))
        if candidate <= local_after:
            year, month = _month_after(year, month)
            candidate = at_day(local_after.date().replace(year=year, month=month, day=day_of_month))
    else:
        raise AdminInputError(N_('A report schedule is weekly or monthly.'))
    return candidate.astimezone(timezone.utc).replace(tzinfo=None)


# -- validation -----------------------------------------------------------------------------------------------------

def _whole(value):
    """`value` as an int, or None when it is empty; ValueError when it is not a whole number."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, bool):
        raise ValueError(value)
    return int(str(value).strip())


def validate(form, *, session=None, environment=None, exclude_id=None, language=None):
    """The schedule a form asks for, checked, as a dict of column values (plus `environment`).

    `form` is any mapping with `cadence`, `weekday`, `day_of_month`, optionally `environment_id`, `project_id` and
    `scan_tool_id`, and the report options of the report form (`normalize_options`). A single run is refused: a
    schedule always reports the latest run or the current state. `environment` fixes the environment (an edit);
    otherwise it is read from `environment_id`. `exclude_id` is the schedule being edited (its own row is not a
    duplicate). Refusals are `AdminInputError` (or `ScanReportError` from the report options): written for the person.
    """
    s = session if session is not None else db.session
    cadence = form.get('cadence')
    cadence = cadence.strip().lower() if isinstance(cadence, str) else None
    if cadence not in CADENCES:
        raise AdminInputError(N_('A report schedule is weekly or monthly.'))
    weekday = day_of_month = None
    try:
        if cadence == CADENCE_WEEKLY:
            weekday = _whole(form.get('weekday'))
        else:
            day_of_month = _whole(form.get('day_of_month'))
        environment_id = _whole(form.get('environment_id'))
        project_id = _whole(form.get('project_id'))
        scan_tool_id = _whole(form.get('scan_tool_id'))
    except ValueError:
        raise AdminInputError(N_('A number in the form is not a whole number.')) from None
    if cadence == CADENCE_WEEKLY:
        if weekday is None or not 0 <= weekday <= 6:
            raise AdminInputError(N_('A weekly report needs a weekday.'))
    elif day_of_month is None or not 1 <= day_of_month <= SCAN_REPORT_SCHEDULE_MAX_DAY_OF_MONTH:
        raise AdminInputError(N_('A monthly report needs a day of the month from 1 to %(max)d.'),
                              max=SCAN_REPORT_SCHEDULE_MAX_DAY_OF_MONTH)

    if environment is None and environment_id is not None:
        environment = s.get(NativeEnvironment, environment_id)
    if environment is None:
        raise AdminInputError(N_('The environment does not exist.'))
    if environment.product_id is None:
        raise AdminInputError(N_('This environment is not linked to a project.'))
    if project_id is not None and project_id != environment.product_id:
        raise AdminInputError(N_('The environment does not belong to this project.'))

    raw = dict(form)
    if language and not raw.get('language'):
        raw['language'] = language
    if raw.get('run') == RUN_IMPORT or raw.get('test_import_id'):
        raise AdminInputError(N_('A schedule reports the latest run or the current state, not one chosen run.'))
    scan_tool = None
    if scan_tool_id is not None:
        scan_tool = s.get(NativeScanTool, scan_tool_id)
        if scan_tool is None:
            raise AdminInputError(N_('The scanner does not exist.'))
    raw['scan_tool_id'] = scan_tool_id
    # Same checks as a manual request (the scanner has a stream here, the choices are known ones).
    scope = resolve_scope(environment, scan_tool, None, raw, session=s)
    options = scope.options
    options['test_import_id'] = None

    stream = scan_tool.id if scan_tool is not None else None
    taken = (s.query(NativeScanReportSchedule.id)
             .filter(NativeScanReportSchedule.environment_id == environment.id,
                     func.coalesce(NativeScanReportSchedule.scan_tool_id, 0) == (stream or 0),
                     NativeScanReportSchedule.cadence == cadence))
    if exclude_id is not None:
        taken = taken.filter(NativeScanReportSchedule.id != exclude_id)
    if taken.first() is not None:
        raise AdminInputError(N_('This environment already has a %(cadence)s schedule for this scanner.'),
                              cadence=cadence)
    return {'environment': environment, 'environment_id': environment.id, 'project_id': environment.product_id,
            'scan_tool_id': stream, 'cadence': cadence, 'weekday': weekday, 'day_of_month': day_of_month,
            'options': options}


# -- the single writer ----------------------------------------------------------------------------------------------

def _cadence_text(row):
    if row.cadence == CADENCE_WEEKLY:
        return f'weekly, weekday {row.weekday}'
    return f'monthly, day {row.day_of_month}'


def _summary(row):
    environment = row.environment
    where = f'{environment.product.name}/{environment.name}' if environment is not None and environment.product \
        else f'environment {row.environment_id}'
    return f'{where} ({_cadence_text(row)}; scanner {row.scan_tool_id or "all"})'


def _audit(s, action, row, user, extra=''):
    from utils.audit import human_actor, log_action
    log_action(action, target_type='scan_report_schedule', target_id=row.id,
               detail=_summary(row) + extra, session=s, commit=False, actor=human_actor(user))


def _is_unique_violation(error):
    original = getattr(error, 'orig', None)
    pgcode = getattr(original, 'pgcode', None)
    if pgcode is not None:
        return pgcode == '23505'
    return type(original).__name__ == 'UniqueViolation'


def _apply(row, checked):
    row.project_id = checked['project_id']
    row.scan_tool_id = checked['scan_tool_id']
    row.cadence = checked['cadence']
    row.weekday = checked['weekday']
    row.day_of_month = checked['day_of_month']
    row.options = checked['options']


def create(form, user, *, session=None, now=None):
    """Validate, insert, audit (`scan_report_schedule_created`), commit. Returns the row. The unique index is the
    second defence against two requests that both passed `validate`: its violation is the same refusal."""
    s = session if session is not None else db.session
    now = now or datetime.now(timezone.utc)
    checked = validate(form, session=s)
    row = NativeScanReportSchedule(environment_id=checked['environment_id'], enabled=True, created_by_id=user.id)
    _apply(row, checked)
    row.next_run_at = next_slot(row.cadence, row.weekday, row.day_of_month, now)
    try:
        with s.begin_nested():
            s.add(row)
            s.flush()
        _audit(s, 'scan_report_schedule_created', row, user)
        s.commit()
    except IntegrityError as exc:
        s.rollback()
        if not _is_unique_violation(exc):
            raise
        raise AdminInputError(N_('This environment already has a %(cadence)s schedule for this scanner.'),
                              cadence=checked['cadence']) from None
    except Exception:
        s.rollback()
        raise
    return row


def update(row, form, user, *, session=None, now=None):
    """Change a schedule (the environment stays), recompute its next slot, audit (`scan_report_schedule_updated`),
    commit. A disabled schedule stays disabled."""
    s = session if session is not None else db.session
    now = now or datetime.now(timezone.utc)
    checked = validate(form, session=s, environment=row.environment, exclude_id=row.id)
    try:
        _apply(row, checked)
        row.next_run_at = next_slot(row.cadence, row.weekday, row.day_of_month, now)
        row.updated_by_id = user.id
        row.last_error = None
        row.last_error_i18n = None
        _audit(s, 'scan_report_schedule_updated', row, user)
        s.commit()
    except IntegrityError as exc:
        s.rollback()
        if not _is_unique_violation(exc):
            raise
        raise AdminInputError(N_('This environment already has a %(cadence)s schedule for this scanner.'),
                              cadence=checked['cadence']) from None
    except Exception:
        s.rollback()
        raise
    return row


def set_enabled(row, enabled, user, *, session=None, now=None):
    """Turn a schedule on or off (`scan_report_schedule_enabled` / `_disabled`). Turning off leaves `next_run_at` as
    it is (the dispatch filters on `enabled` as well); turning on moves a slot that has passed to the next one, so
    nothing that was missed while it was off is sent late."""
    s = session if session is not None else db.session
    now = now or datetime.now(timezone.utc)
    enabled = bool(enabled)
    try:
        row.enabled = enabled
        row.updated_by_id = user.id
        if enabled and (row.next_run_at is None or _aware_utc(row.next_run_at) <= _aware_utc(now)):
            row.next_run_at = next_slot(row.cadence, row.weekday, row.day_of_month, now)
        _audit(s, 'scan_report_schedule_enabled' if enabled else 'scan_report_schedule_disabled', row, user)
        s.commit()
    except Exception:
        s.rollback()
        raise
    return row


def delete(row, user, *, session=None):
    """Delete a schedule (`scan_report_schedule_deleted`). Its reports stay: `schedule_id` becomes NULL and `origin`
    still says they were scheduled."""
    s = session if session is not None else db.session
    try:
        _audit(s, 'scan_report_schedule_deleted', row, user)
        s.delete(row)
        s.commit()
    except Exception:
        s.rollback()
        raise


# -- recipients -----------------------------------------------------------------------------------------------------

def _preferences(s, user_ids, project_id):
    """{user_id: the preference row that applies}: the project's own, else the global default."""
    rows = (s.query(NativeUserNotificationPref)
            .filter(NativeUserNotificationPref.user_id.in_(user_ids),
                    (NativeUserNotificationPref.product_id == project_id)
                    | NativeUserNotificationPref.product_id.is_(None))
            .all())
    chosen = {}
    for pref in rows:
        current = chosen.get(pref.user_id)
        if current is None or (current.product_id is None and pref.product_id is not None):
            chosen[pref.user_id] = pref
    return chosen


def recipients(session, schedule):
    """Who the schedule's report e-mail goes to now: `{'emails': [...], 'skipped': [{'email', 'reason'}]}`.

    The project's owner grantees plus the creator while the creator may still open the report (`creator_may_open`),
    one address once (case-insensitive), sorted. Deactivated people are left out (review 086 R1). `skipped` names the
    people who would have been recipients but are not, with the reason (`SKIP_*`); the schedule page shows it. Read at
    send time, so a grant, a deactivation or a preference changed since the schedule was made counts.
    """
    s = session if session is not None else db.session
    minimum = _rank(RECIPIENT_ACCESS_LEVEL)
    user_ids = [uid for uid, level in get_all_grantees_for_project(schedule.project_id) if _rank(level) >= minimum]
    creator_only = schedule.created_by_id and schedule.created_by_id not in user_ids
    if creator_only:
        user_ids.append(schedule.created_by_id)
    if not user_ids:
        return {'emails': [], 'skipped': []}
    users = {u.id: u for u in s.query(User).filter(User.id.in_(user_ids)).all()}
    prefs = _preferences(s, list(users), schedule.project_id)
    emails, seen, skipped = [], set(), []
    for user_id in sorted(users):
        user = users[user_id]
        address = (user.email or '').strip()
        label = address or user.name or user.id
        if _deactivated(user):
            skipped.append({'email': label, 'reason': SKIP_DEACTIVATED})
            continue
        if _read_only(user):
            skipped.append({'email': label, 'reason': SKIP_READ_ONLY_ROLE})
            continue
        if creator_only and user_id == schedule.created_by_id and not creator_may_open(user, schedule):
            skipped.append({'email': label, 'reason': SKIP_NO_ACCESS})
            continue
        if not address:
            skipped.append({'email': label, 'reason': SKIP_NO_EMAIL})
            continue
        pref = prefs.get(user_id)
        if pref is not None and pref.level == 'disabled':
            skipped.append({'email': address, 'reason': SKIP_DISABLED})
            continue
        if pref is not None and pref.level == 'custom' and not pref.custom_reports:
            skipped.append({'email': address, 'reason': SKIP_REPORTS_OFF})
            continue
        if address.lower() in seen:
            continue
        seen.add(address.lower())
        emails.append(address)
    emails.sort(key=str.lower)
    return {'emails': emails, 'skipped': skipped}


def creator_email(session, schedule):
    """Where a failed scheduled report's e-mail goes (K4 a): the schedule's creator, nobody else. None when the creator
    is gone, deactivated, may no longer open the project's reports (review 086 R1), holds a read-only role (KC-03), has no address, or turned these
    e-mails off the way `recipients` reads it."""
    s = session if session is not None else db.session
    if not schedule.created_by_id:
        return None
    user = s.get(User, schedule.created_by_id)
    if not creator_may_open(user, schedule) or _read_only(user):
        return None
    address = (getattr(user, 'email', None) or '').strip()
    if not address:
        return None
    pref = _preferences(s, [user.id], schedule.project_id).get(user.id)
    if pref is not None and (pref.level == 'disabled' or (pref.level == 'custom' and not pref.custom_reports)):
        return None
    return address


# -- the dispatch (part 2) ------------------------------------------------------------------------------------------
#
# Two pods x four workers may each run a scheduler, and the boot lock can race. Two layers keep
# a slot from becoming two reports:
#   1. the day: `run_daily` takes `claim_date(JOB_NAME, <UTC date>)`; a run that loses does nothing and records no
#      Job Health row;
#   2. the row: `claim_slot` moves `next_run_at` from the slot it read to the next one in one conditional UPDATE, and
#      only the run whose UPDATE changed the row (rowcount 1) enqueues. The UPDATE stays uncommitted until the report
#      row is written, so the claim and the report commit together: a worker that dies in between leaves the slot due,
#      and the next day's run takes it (a day late, never lost, never twice). A second UPDATE on the same row waits for
#      the first one's row lock and then finds `next_run_at` moved (rowcount 0).

class ScheduleDispatchError(LocalizedError):
    """Why a claimed slot put no report in the queue; stored on the schedule (`last_error`, `last_error_i18n`)."""


def _naive_utc(value):
    return _aware_utc(value).replace(tzinfo=None)


def _keep_updated_at():
    # `updated_at`/`updated_by_id` are the edit trail of a person; the dispatch's own writes must not move them
    # (the column's `onupdate` would, for any UPDATE that does not name it).
    return {'updated_at': NativeScanReportSchedule.updated_at}


def claim_slot(session, schedule_id, slot, following, now):
    """Take the due slot `slot` of schedule `schedule_id`: `next_run_at` moves to `following` only if it still is
    `slot` and the schedule is enabled. True when this call changed the row. Not committed: the caller commits it with
    the report row (or the reason there is none), or rolls it back."""
    model = NativeScanReportSchedule
    result = session.execute(
        sql_update(model)
        .where(model.id == schedule_id, model.enabled.is_(True), model.next_run_at == slot)
        .values(next_run_at=following, last_run_at=now, **_keep_updated_at())
        .execution_options(synchronize_session=False))
    return result.rowcount == 1


def _record_error(session, schedule_id, error):
    """Write `error` (a LocalizedError) on the schedule, or clear it (None). The caller commits."""
    model = NativeScanReportSchedule
    session.execute(
        sql_update(model).where(model.id == schedule_id)
        .values(last_error=str(error)[:2000] if error is not None else None,
                last_error_i18n=error.i18n if error is not None else None, **_keep_updated_at())
        .execution_options(synchronize_session=False))


def _refusal(schedule, environment):
    """Why a claimed schedule cannot be reported now, or None. Checked in the claim's transaction."""
    if environment is None:
        return ScheduleDispatchError(N_('The environment does not exist; no report was made.'))
    if environment.product_id != schedule.project_id:
        return ScheduleDispatchError(N_('The environment was moved to another project; no report was made.'))
    if (environment.status or 'active') != 'active':
        return ScheduleDispatchError(N_('The environment is not active; no report was made.'))
    if (schedule.options or {}).get('scan_tool_id') and schedule.scan_tool_id is None:
        # The stream's scanner was deleted (`ON DELETE SET NULL`): reporting every scanner instead would widen what
        # the recipients receive without anyone choosing it.
        return ScheduleDispatchError(N_("The schedule's scanner no longer exists; no report was made."))
    return None


def refusal_of(schedule):
    """Why `schedule` cannot be reported now, or None: the dispatch's own reasons (an environment that is gone,
    moved to another project or not active; a scanner stream whose scanner was deleted). "Run now" asks the same."""
    return _refusal(schedule, schedule.environment)


def scope_of(schedule, session=None):
    """The report scope a schedule asks for, built the one way the dispatch and "Run now" both use: the schedule's
    environment and scanner, its options, never a chosen run. Raises `ScanReportError` when the pieces no longer fit."""
    from services import scan_report_service
    options = dict(schedule.options or {})
    options['test_import_id'] = None
    return scan_report_service.resolve_scope(schedule.environment, schedule.scan_tool, None, options,
                                             session=session if session is not None else db.session)


def run_now(schedule, user, session=None):
    """Queue a report of `schedule` now, for `user` ("Run now" on the schedules page): `requested_by` the person,
    `origin='scheduled'`, `schedule_id` set, so its e-mail goes to the schedule's recipients like a dispatched one.
    The slot (`next_run_at`) does not move. Refused with the dispatch's reason (`ScheduleDispatchError`) or the
    report's (`ScanReportError`); the per-person pending limit and the rate limit are the route's, as on the request
    form. Returns the committed report."""
    from services import scan_report_service
    s = session if session is not None else db.session
    reason = refusal_of(schedule)
    if reason is not None:
        raise reason
    return scan_report_service.enqueue(scope_of(schedule, s), user=user, session=s, schedule=schedule)


def _dispatch(session, schedule_id, slot, now):
    """Claim one due slot and enqueue its report. Returns 'queued', 'skipped' (claimed, nothing to report: the
    schedule says why), 'failed' (claimed, refused or broken: the schedule says why) or 'lost' (not ours)."""
    from services import scan_report_service
    s = session
    schedule = s.get(NativeScanReportSchedule, schedule_id, populate_existing=True)
    if schedule is None or not schedule.enabled or schedule.next_run_at != slot:
        s.rollback()
        return 'lost'
    try:
        following = next_slot(schedule.cadence, schedule.weekday, schedule.day_of_month, now)
    except AdminInputError:
        # Only `validate` writes these columns; a row it would refuse stops (no next slot) and says why.
        following, broken = None, ScheduleDispatchError(N_('The schedule is not valid; edit it and save its day '
                                                           'again.'))
    else:
        broken = None
    if not claim_slot(s, schedule_id, slot, following, now):
        s.rollback()
        return 'lost'
    try:
        refusal = broken or _refusal(schedule, schedule.environment)
        if refusal is not None:
            _record_error(s, schedule_id, refusal)
            s.commit()
            logger.info('Scan report schedule #%s: %s', schedule_id, refusal)
            return 'failed' if broken is not None else 'skipped'
        _record_error(s, schedule_id, None)
        try:
            scope = scope_of(schedule, s)
            report = scan_report_service.enqueue(scope, session=s, schedule=schedule)
        except LocalizedError as refusal:
            # Raised before anything was written (the row cap, no scan run, a scope that no longer fits): the claim
            # is still open in this transaction, and commits with the reason.
            _record_error(s, schedule_id, refusal)
            s.commit()
            logger.info('Scan report schedule #%s: %s', schedule_id, refusal)
            return 'failed'
    except Exception as exc:
        s.rollback()   # the claim goes with it: the slot stays due and the next day's run tries again
        reference = log_internal_error('SCAN_REPORT_SCHEDULE', exc)
        try:
            _record_error(s, schedule_id, ScheduleDispatchError(
                N_('The scheduled report could not be queued (reference %(reference)s).'), reference=reference))
            s.commit()
        except Exception:
            s.rollback()
        return 'failed'
    logger.info('Scan report schedule #%s: %s queued.', schedule_id, report.report_no)
    return 'queued'


def run_due(session=None, *, now=None, outcome=None):
    """Put a report in the queue for every enabled schedule whose slot has come: at most
    `SCAN_REPORT_SCHEDULE_DUE_LIMIT` rows, the oldest slot first. Returns the counts and reports them on `outcome`
    (a `job_run` JobOutcome): processed = slots claimed, succeeded = reports queued, failed = refusals and errors,
    skipped = schedules whose environment cannot be reported now."""
    from services.job_claim_service import utc_now
    s = session if session is not None else db.session
    now = _naive_utc(now or utc_now())
    model = NativeScanReportSchedule
    due = (s.query(model.id, model.next_run_at)
           .filter(model.enabled.is_(True), model.next_run_at.isnot(None), model.next_run_at <= now)
           .order_by(model.next_run_at.asc(), model.id.asc())
           .limit(SCAN_REPORT_SCHEDULE_DUE_LIMIT).all())
    s.rollback()
    stats = {'due': len(due), 'claimed': 0, 'queued': 0, 'skipped': 0, 'failed': 0}
    for schedule_id, slot in due:
        result = _dispatch(s, schedule_id, slot, now)
        if result == 'lost':
            continue
        stats['claimed'] += 1
        stats[result] += 1
    if outcome is not None:
        outcome.report(processed=stats['claimed'], succeeded=stats['queued'], failed=stats['failed'],
                       skipped=stats['skipped'])
    if len(due) >= SCAN_REPORT_SCHEDULE_DUE_LIMIT:
        logger.warning('Scan report schedules: %d due rows read, the limit; the rest wait for the next run.', len(due))
    logger.info('Scan report schedules: %(due)s due, %(claimed)s claimed, %(queued)s queued, %(skipped)s skipped, '
                '%(failed)s failed.', stats)
    return stats


def run_daily(session=None, *, now=None):
    """The 07:45 job (`scan_report_schedule_job`): the day's claim, then `run_due` inside `job_run`. None when another
    worker or pod has today's run (nothing is recorded then)."""
    from services.job_claim_service import claim_date, utc_now
    from services.job_health_service import job_run
    s = session if session is not None else db.session
    moment = now or utc_now()
    if not claim_date(s, JOB_NAME, _aware_utc(moment).date()):
        logger.info('Scan report schedules: another worker has run today.')
        return None
    with job_run(JOB_NAME) as outcome:
        return run_due(s, now=moment, outcome=outcome)
