"""The scheduler's timetable (OPS-02 R15): every scheduled job's trigger is written here, and only here.

`app.py` registers each job with the trigger `TIMETABLE` gives it (`trigger_of`). Text that says when a job runs takes
the time from here: Python labels through `clock()`, templates through the `schedule_clock()` Jinja global. Job Health
takes each recorded job's cadence from here (`recorded_cadences`), and judges whether it is overdue by the slots it
had here (`last_fire`, `last_weekly_slot`; OPS-05). tests/test_ops_02_timetable.py holds the rest of the code to it:
the scheduler registers exactly these jobs, and no translatable text states a clock time of its own.

Times are in the scheduler's zone, `TIMEZONE`: Turkey, UTC+3 all year, no daylight saving.

- Every daily and weekly job runs at 03:00 or later (user decision S2). From 03:00 the UTC date, which the date
  claims and the application's "today" use, is the Turkish date too: a risk acceptance that ends on day D expires in
  the 03:05 run of D+1.
- No job is fixed to 01:00-02:59 (`CLOCK_CHANGE_HOURS`): zones with daylight saving change their clocks then, and a
  cron job there runs twice or not at all on those nights (plan section 2.6.3).
- The jobs that run through the day sit on fixed minutes that are not multiples of five (R10): a deploy no longer
  moves them, no two of them start together, and none starts with a daily job, which all start on a multiple of five.

Plan: internal plan OPS-02.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, time, timedelta
from functools import lru_cache
from zoneinfo import ZoneInfo

TIMEZONE = 'Europe/Istanbul'
ZONE = ZoneInfo(TIMEZONE)

MINUTE = 60
DAY = 86400
WEEK = 7 * DAY

#: [start, end) hours, local time, that no job and no weekly report time may be fixed to: daylight saving changes.
CLOCK_CHANGE_HOURS = (1, 3)

#: How late a cron run may start and still run (R9; APScheduler's own default is one second), and how late a weekly
#: report may still go out after its time. Every job with fixed hours starts at 03:00 or later, so an hour keeps a late
#: run on the UTC date its claim is keyed by.
MISFIRE_GRACE_SECONDS = 3600


@dataclass(frozen=True)
class Cron:
    """A job fixed to the wall clock: APScheduler CronTrigger fields, in TIMEZONE."""
    minute: str
    hour: str = '*'
    day_of_week: str = '*'
    #: The job_run names the job records; Job Health takes their cadence from here.
    runs: tuple = ()
    #: Seconds between two runs of its work, when that is not the trigger's own (a second pass; a check that sends
    #: once a week).
    every: int | None = None

    def trigger(self):
        return 'cron', {'minute': self.minute, 'hour': self.hour, 'day_of_week': self.day_of_week}


@dataclass(frozen=True)
class Every:
    """A loop that looks for work every `seconds`; the claims and leases of the work decide who does it."""
    seconds: int
    runs: tuple = ()
    every: int | None = None

    def trigger(self):
        return 'interval', {'seconds': self.seconds}


TIMETABLE = {
    # --- loops: how often they look for work ---------------------------------------------------------------------
    'pending_notifications_job': Every(5, runs=('process_pending_notifications',)),
    'ai_review_jobs_job': Every(MINUTE, runs=('ai_review_jobs',)),
    'ai_review_catchup_job': Every(MINUTE, runs=('ai_review_catchup',)),
    'scan_schedule_dispatch_job': Every(MINUTE, runs=('scan_schedule_dispatch',)),
    # The claim, not the tick, sets how often it works: MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS, 120 by default.
    'manual_scan_reconcile_job': Every(MINUTE, runs=('manual_scan_reconcile',), every=120),
    # INTG-02 part B: the issue trackers' delivery queue (services/issue_delivery_service.py). Each run claims its
    # minute, then delivers at the trackers' pace for at most RUN_BUDGET_SECONDS, so it ends before the next tick.
    'issue_delivery_job': Every(MINUTE, runs=('issue_delivery',)),
    # ISSUE-EVENTS-01 part C: the issue rules' hints (services/issue_rule_service.py `run_issue_rule_hints`). A scan
    # import (and a reopen) queues one hint per Project in the lifecycle outbox, claimable a minute later; each run
    # claims its minute, then runs the rules covering each hinted Project. `issue_rules_job` below stays the sweep.
    'issue_rule_hints_job': Every(MINUTE, runs=('issue_rule_hints',)),
    # INTG-09 part D: the inbound webhooks' hints (services/integrations/webhooks/service.py). The endpoint only
    # queues; each run claims its minute and reads the issues the hints name for at most WEBHOOK_RUN_BUDGET_SECONDS.
    'webhook_dispatch_job': Every(MINUTE, runs=('webhook_dispatch',)),
    # RPT-01 part 3 (K3): the scan report queue (services/scan_report_jobs.py). Each run claims at most two reports
    # row by row (an atomic UPDATE and a lease, not a time window) and renders them one after the other.
    'scan_report_jobs_job': Every(MINUTE, runs=('scan_report_jobs',)),
    # OPS-03: the scheduler's own liveness. It records a moment in memory and refreshes the leader record in the cache
    # (services/scheduler_runtime.py: tick); no database row, so nothing for Job Health to list. A pool whose threads
    # are all taken stops it, and the scheduler process's /health turns 503 after WATCHDOG_STALE_SECONDS.
    'scheduler_watchdog_job': Every(30),

    # --- through the day, on fixed minutes (R10) -----------------------------------------------------------------
    'db_connection_watch_job': Cron('1-59/5', runs=('db_connection_watch',)),
    'take_snapshot_job': Cron('2,17,32,47', runs=('take_snapshot',)),
    'refresh_renovate_job': Cron('3,13,23,33,43,53', runs=('renovate_refresh',)),
    # S3: hourly, as before, but only between 08:00 and 18:00; each project is still warned at most once a day.
    'stale_scan_check_job': Cron('4', hour='8-17', runs=('stale_scan_check',)),
    'keycloak_sync_job': Cron('7,22,37,52', runs=('keycloak_sync_job',)),
    'issue_sync_job': Cron('8,28,48', runs=('issue_sync',)),
    # INTG-09 part A1 (K33 a): the tracker poll reads each connection's linked issues every 10 minutes
    # (services/tracker_poll_service.py), on minutes no other job through the day sits on (R10).
    'tracker_poll_job': Cron('9,19,29,39,49,59', runs=('tracker_poll',)),
    # INTG-12 part A (K56 a): the issue rules (services/issue_rule_service.py) look for findings to open issues for
    # every 20 minutes, on minutes no other job through the day sits on (R10). The engine only stages obligations in
    # the issue delivery queue; the run returns before its claim while ISSUE_RULES_ENABLED is off or no rule is on.
    # Since ISSUE-EVENTS-01 it is the safety net and the age-in path (a rule's `min_age_days`); `issue_rule_hints_job`
    # above reacts to a scan import within a minute.
    'issue_rules_job': Cron('14,34,54', runs=('issue_rules',)),
    # LOGIN-05: the unauthenticated sign-in probe (services/login_probe.py), every LOGIN_PROBE_INTERVAL_MINUTES (15),
    # on minutes no other job through the day sits on (R10).
    'login_probe_job': Cron('12,27,42,57', runs=('login_probe',)),
    # S4: each weekly report's day and time are Mail settings. A save lands in any worker and the scheduler lives in
    # one, so this checks every five minutes whether a report is due and claims its week before it sends
    # (report_service.claim_weekly_report). A change applies from the next check, without a restart.
    'weekly_reports_job': Cron('*/5', runs=('weekly_manager_report', 'weekly_developer_report'), every=WEEK),

    # --- the night: every job at 03:00 or later (S2) ---------------------------------------------------------------
    'ra_expiration_check_job': Cron('5', hour='3', runs=('ra_expiration_check_job',)),
    'sla_outcome_freeze_job': Cron('35', hour='3', runs=('sla_outcome_freeze',)),
    # PERF-2c: aggregate newly closed ISO weeks before the weekly source retention pass can remove old snapshots.
    'snapshot_rollup_job': Cron('10', hour='4', runs=('snapshot_weekly_rollup',)),
    # RPT-02 part 3 (K6-K8 a): scan report file retention (services/scan_report_retention.py). Off (the setting 0; the
    # default is 90 days) it returns before its claim; on, it claims the day and removes the files of ready reports
    # older than the setting except the latest SCAN_REPORT_KEEP_LATEST of each report scope, in batches that each
    # commit with their audit row. RPT-02 part 4's metadata backfill is its own job at 04:30.
    'scan_report_maintenance_job': Cron('20', hour='4', runs=('scan_report_retention',)),
    # RPT-02 part 4 (K9 a): scan metadata of old manual scan imports, read afterwards from their stored receipts
    # (services/scan_metadata_backfill.py). Returns before its day's claim while no import is left to fill, which is
    # every day once the last receipt from before migration 215 is pruned (about 2026-11-07).
    'scan_metadata_backfill_job': Cron('30', hour='4', runs=('scan_metadata_backfill',)),
    'prune_snapshots_job': Cron('0', hour='5', day_of_week='sun', runs=('prune_job_runs',)),
    # S1, R3: the threat intel chain (services/intel_chain_service.py), its steps one after the other: the intel feed
    # download (INT-03; conditional, on only with its switch), EPSS and KEV, the advisory download with its sweeps
    # (verdicts, ADV-14's derived findings (conditional), content), the cross-ecosystem advisory rule (ADV-29;
    # conditional; it reads the rows those sweeps wrote), the kernel header rule (ADV-25; conditional), the malicious
    # package check (MAL-01; conditional; it reads the records the download stored), Inventory Watch (SBOM-01;
    # conditional; the same component lists against every advisory with a CVE), the
    # NVD records of the CPE check and the CPE check itself (CPE-02; both conditional), the pip extras CPE rule
    # (CPE-EXTRAS-02; conditional; it reads the CPE check's results), No-Fix, the automatic risk acceptance rules. The 06:15 pass runs only what a restart kept from starting at 05:15: a step that took its daily
    # claim does not run again.
    'intel_chain_job': Cron('15', hour='5,6', every=DAY, runs=(
        'intel_feed_fetch', 'vuln_intel_fetch', 'advisory_intel_fetch', 'advisory_verdict_sweep',
        'advisory_derived_sweep', 'advisory_content_sweep', 'cross_ecosystem_auto_fp', 'kernel_header_auto_fp',
        'malicious_package_sweep', 'inventory_match_sweep',
        'cpe_nvd_sync',
        'cpe_check_sweep', 'pip_extras_auto_fp', 'no_fix_auto_ra', 'auto_risk_acceptance', 'nvd_cve_content_sync')),
    'parser_health_job': Cron('20', hour='6', runs=('parser_health',)),
    'review_case_sweep_job': Cron('30', hour='6', runs=('review_case_sweep',)),
    'scan_stream_auto_adopt_job': Cron('45', hour='6', runs=('scan_stream_auto_adopt', 'scan_stream_auto_close')),
    'stream_upload_health_job': Cron('15', hour='7', runs=('upload_rejection_prune', 'upload_health_digest')),
    # RPT-04 (K5 a): scheduled scan reports. One run a day claims the day, then each due schedule row by its own
    # conditional UPDATE, and puts its report in the queue (services/scan_report_schedule_service.py: run_daily). A
    # schedule picks only the weekday or the day of the month; this is the time of day for all of them.
    'scan_report_schedule_job': Cron('45', hour='7', runs=('scan_report_schedule',)),
    'sla_breach_digest_job': Cron('0', hour='9', runs=('sla_digest',)),
    # PROD-05-C2: the daily e-mail to the administrators while the installation has no valid licence
    # (services/licence_lock_mail_service.py). One of licence_gate.LICENCE_EXEMPT_JOBS: it runs while locked and returns
    # before its claim when the installation is open or SECOPS_LICENCE_REQUIRED is off, which is every day on ours.
    'licence_lock_mail_job': Cron('30', hour='8', runs=('licence_lock_mail',)),
    # TOK-SELF-01: the e-mail to an API token's creator 14 days and 1 day before it expires
    # (services/self_service_token_service.py run_expiry_notices). It claims the day, then each notice by a conditional
    # UPDATE on the token, so a rerun or a second worker never sends one twice.
    'api_token_expiry_notice_job': Cron('40', hour='8', runs=('api_token_expiry_notice',)),
}

#: A Monday 00:00 the calculations below start from; any week gives the same answers (no daylight saving).
_REFERENCE_WEEK = datetime(2026, 10, 5, tzinfo=ZONE)


def trigger_of(job_id):
    """(APScheduler trigger name, its fields) for `scheduler.task(name, id=job_id, **fields)`."""
    return TIMETABLE[job_id].trigger()


def _cron_trigger(slot):
    from apscheduler.triggers.cron import CronTrigger
    _kind, fields = slot.trigger()
    return CronTrigger(timezone=ZONE, **fields)


def fire_times(job_id, start, end):
    """When a Cron job fires in [start, end), as APScheduler computes it."""
    trigger = _cron_trigger(TIMETABLE[job_id])
    found, previous, now = [], None, start
    while True:
        nxt = trigger.get_next_fire_time(previous, now)
        if nxt is None or nxt >= end:
            return found
        found.append(nxt)
        previous, now = nxt, nxt + timedelta(microseconds=1)


@lru_cache(maxsize=None)
def cadence(job_id) -> int:
    """Seconds between two runs of a job's work: its own `every`, else its interval, else the shortest gap between
    two of its fire times in a week."""
    slot = TIMETABLE[job_id]
    if slot.every:
        return slot.every
    if isinstance(slot, Every):
        return slot.seconds
    days = 2 if slot.day_of_week == '*' else 15      # two fires of a weekly job
    times = fire_times(job_id, _REFERENCE_WEEK, _REFERENCE_WEEK + timedelta(days=days))
    return int(min((later - earlier).total_seconds() for earlier, later in zip(times, times[1:])))


def recorded_cadences() -> dict:
    """{job_run name: cadence in seconds} for every name a timetable job records."""
    return {name: cadence(job_id) for job_id, slot in TIMETABLE.items() for name in slot.runs}


def tick_of(run_name) -> int:
    """How often the loop that records `run_name` ticks, in seconds."""
    (slot,) = [slot for slot in TIMETABLE.values() if run_name in slot.runs and isinstance(slot, Every)]
    return slot.seconds


def job_of(run_name):
    """The id of the timetable job that records `run_name`; None for a name no scheduled job records (on demand)."""
    return next((job_id for job_id, slot in TIMETABLE.items() if run_name in slot.runs), None)


def last_fire(job_id, moment):
    """The latest time a Cron job fires at or before `moment`, as APScheduler computes it: the slot Job Health judges
    (OPS-05). The search widens from twice the job's cadence (at least an hour) to 16 times that, so a job that runs
    through the day finds its slot at once, and a night without slots is crossed; None past that."""
    span = timedelta(seconds=max(2 * cadence(job_id), 3600))
    for _widen in range(5):
        found = fire_times(job_id, moment - span, moment + timedelta(microseconds=1))
        if found:
            return found[-1]
        span *= 2
    return None


# -- the startup catch-up (OPS-03 part 4, decision K12 a) -----------------------------------------------------------

#: How long after the scheduler starts a catch-up run begins: past the stop grace of the process it replaces (gunicorn's
#: 30 seconds, the scheduler process's 25), so the old process's last job has ended or been killed before the new one
#: looks at the day's claims, and after the startup runs (5 and 10 seconds).
CATCH_UP_DELAY_SECONDS = 60


def now():
    """The scheduler's clock in TIMEZONE (a test replaces it)."""
    return datetime.now(ZONE)


def catches_up(job_id) -> bool:
    """Whether a restart may run this job at once: a job fixed to hours of the day (`hour` is not '*') that runs at
    most once a day. Not the hourly stale scan check (missing one hour loses no day), the weekly reports (`hour='*'`;
    their own check is due for MISFIRE_GRACE_SECONDS after their time) or the loops."""
    slot = TIMETABLE[job_id]
    return isinstance(slot, Cron) and slot.hour != '*' and cadence(job_id) >= DAY


def catch_up_time(job_id, moment=None):
    """When a job starts at boot because its latest slot passed at most MISFIRE_GRACE_SECONDS ago; None otherwise.

    A restart or a deploy at 05:40 used to lose the day's 05:15 run: the new scheduler's first fire was the next slot.
    The run this returns is a run like any other; the job's per-run claim decides whether it
    does any work, so a slot the old scheduler did run is not run twice. The grace is the cron misfire grace, so a late
    run stays on the UTC date its claim is keyed by (every fixed hour is 03:00 or later).
    """
    if not catches_up(job_id):
        return None
    moment = moment or now()
    last = last_fire(job_id, moment)
    if last is None or (moment - last).total_seconds() > MISFIRE_GRACE_SECONDS:
        return None
    return moment + timedelta(seconds=CATCH_UP_DELAY_SECONDS)


@lru_cache(maxsize=None)
def clock(job_id) -> str:
    """'HH:MM', the first time of day a job with fixed hours fires: what a label says."""
    (first, *_rest) = fire_times(job_id, _REFERENCE_WEEK, _REFERENCE_WEEK + timedelta(days=7))
    return f'{first:%H:%M}'


# -- the weekly reports (S4) ----------------------------------------------------------------------------------------

WEEKDAYS = ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun')


def weekly_slot(weekday: int, at: time, now: datetime):
    """(the Monday of `now`'s week, this week's `weekday` at `at`), both in TIMEZONE. `weekday` is 0 for Monday."""
    local = now.astimezone(ZONE)
    monday = local.date() - timedelta(days=local.weekday())
    return monday, datetime.combine(monday + timedelta(days=weekday), at, tzinfo=ZONE)


def due_weekly_slot(weekday: int, at: time, now: datetime, late: int = MISFIRE_GRACE_SECONDS):
    """(Monday, due moment) when this week's slot has come, at most `late` seconds ago; else None.

    The week is the scheduler's (Turkey time), so a Monday 00:30 report belongs to the week it opens, not to the UTC
    week of the Sunday evening it is in UTC. A slot more than `late` ago waits for next week: a change to a time that
    has passed, or a scheduler that was down for longer, does not send a report in the middle of the week.
    """
    monday, due = weekly_slot(weekday, at, now)
    if due <= now < due + timedelta(seconds=late):
        return monday, due
    return None


def next_weekly_run(weekday: int, at: time, now: datetime) -> datetime:
    """The next time a weekly slot comes, in TIMEZONE (what the Mail settings page shows)."""
    _monday, due = weekly_slot(weekday, at, now)
    return due if due > now else due + timedelta(days=7)


def last_weekly_slot(weekday: int, at: time, moment: datetime):
    """(Monday, slot) of the latest weekly slot at or before `moment`, in TIMEZONE: the one Job Health judges a
    weekly report by (OPS-05)."""
    monday, due = weekly_slot(weekday, at, moment)
    return (monday, due) if due <= moment else weekly_slot(weekday, at, moment - timedelta(days=7))


def hhmm(at: time) -> str:
    """'HH:MM' for a time of day: the form a schedule setting is stored in."""
    return f'{at:%H:%M}'


def in_clock_change_hours(at: time) -> bool:
    start, end = CLOCK_CHANGE_HOURS
    return start <= at.hour < end


def clock_change_hours_text():
    """('01:00', '02:59'): the hours `in_clock_change_hours` refuses, as a message names them."""
    start, end = CLOCK_CHANGE_HOURS
    return f'{start:02d}:00', f'{end - 1:02d}:59'
