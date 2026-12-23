import logging
import time
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from flask_babel import gettext
from sqlalchemy import func
from models import db, ScheduledJobRun, AuditWriteFailure, Migration

from services import schedule as _schedule
from services import job_claim_service as _claims
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

# A job missing from this list is on the panel only while it has a run from the last 24 hours, and can never show
# as overdue. Add every job_run() name a schedule produces, and say how it behaves: a cadence in
# JOB_EXPECTED_INTERVAL_SECONDS (for a scheduled job: list the name in its timetable entry's `runs`,
# services/schedule.py), CONDITIONAL_JOBS (records a run only when there is work or its switch is on), or
# BOOT_ONLY_JOBS, below. tests/test_job_health.py reads the code and fails when a name is missing from here, or is
# not exactly one of the three. A loop that ticks every few seconds or minutes and is usually idle also goes in
# HEARTBEAT_JOBS (OPS-02), with the heartbeat as its cadence. A job that has a cadence but records nothing while its
# switch is off (the intel chain's first three steps) stays on its cadence and is left out of `job_overdue` only
# while the switch is off: intel_chain_service.step_is_switched_off decides.
KNOWN_DAILY_JOBS = [
    'vuln_intel_fetch',
    'advisory_intel_fetch',
    'take_snapshot',
    'snapshot_weekly_rollup',
    'stale_scan_check',
    'sla_digest',
    'process_pending_notifications',
    'auto_risk_acceptance',
    'no_fix_auto_ra',
    'ai_review_jobs',
    'ai_review_catchup',
    'review_case_sweep',
    'weekly_manager_report',
    'weekly_developer_report',
    'ra_expiration_check_job',
    'keycloak_sync_job',
    'prune_job_runs',
    'manual_scan_reconcile',
    'scan_schedule_dispatch',
    'advisory_verdict_sweep',
    'sla_outcome_freeze',
    'settings_meaning_check',
    'parser_health',
    'upload_rejection_prune',
    'upload_health_digest',
    'advisory_content_sweep',
    'scan_stream_auto_adopt',
    'scan_stream_auto_close',
    'db_connection_watch',
    'intel_feed_apply',
    'issue_sync',
    'issue_delivery',
    'issue_rule_hints',
    'tracker_poll',
    'issue_rules',
    'webhook_dispatch',
    'renovate_refresh',
    'intel_feed_fetch',
    'intel_feed_check',
    'advisory_derived_sweep',
    'kernel_header_auto_fp',
    'cross_ecosystem_auto_fp',
    'cpe_nvd_sync',
    'cpe_check_sweep',
    'nvd_cve_content_sync',
    'pip_extras_auto_fp',
    'malicious_package_sweep',
    'inventory_match_sweep',
    'login_probe',
    'scan_report_jobs',
    'scan_report_schedule',
    'scan_report_retention',
    'scan_metadata_backfill',
    'licence_lock_mail',
    # TOK-SELF-01: daily, on its timetable cadence (services/schedule.py); it records a run every day it claims, sent
    # notices or not, so it is not a conditional job.
    'api_token_expiry_notice',
]

# Jobs that run once when the scheduler starts, not on a cadence: never overdue
# and never double-fired, however long the pod has been up.
BOOT_ONLY_JOBS = {'settings_meaning_check'}

# Jobs that record a run only when there is work to do or their switch is on, so a day without a run is not a
# fault. They are listed, so the panel shows the last run they made, but are never overdue: a cadence in
# JOB_EXPECTED_INTERVAL_SECONDS would call them overdue on every day they had nothing to do (production,
# 2026-09-30: 1, 6 and 5 runs in the last 8 days for the three below). A job is here or has a cadence, never both.
# The reason is for whoever edits this list; the panel does not show it.
CONDITIONAL_JOBS = {
    'advisory_content_sweep': 'runs only when the content check is on or a finding it auto-dismissed needs review',
    'scan_stream_auto_adopt': 'runs only while SCAN_STREAM_AUTO_ADOPT_ENABLED is on',
    'scan_stream_auto_close': 'runs only while SCAN_STREAM_AUTO_CLOSE_ENABLED is on, after adoption when that is '
                              'on too (stream-10 K6: no longer tied to the adoption switch)',
    'intel_feed_apply': 'runs only when an admin uploads an intel feed package (INT-02), never on a schedule',
    'renovate_refresh': 'runs only while RENOVATE_REFRESH_ENABLED is on (AIR-05, off by default)',
    # INT-03 K18: on a cadence the download would read Overdue every day in every installation whose feed is off
    # (ours included); while the feed is on, a run that keeps failing shows on the Intel feed card and the admin band.
    'intel_feed_fetch': 'runs only while INTEL_FEED_ENABLED is on (INT-03; the first step of the intel chain)',
    'intel_feed_check': 'runs only when an admin presses Check now on the Intel feed card (INT-03)',
    # ADV-14 phase 5: in the intel chain between the verdict and content sweeps; returns before its claim while its
    # switch is off and no derived finding it made is left (derived_finding_service.sweep_needed).
    'advisory_derived_sweep': 'runs only while ADV_DERIVED_FINDINGS_ENABLED is on or a derived finding it made is not '
                              'withdrawn (ADV-14)',
    # ADV-25: an intel chain step that returns before its claim while its switch is off and nothing it closed is
    # still closed (kernel_header_fp_service.pass_needed).
    'kernel_header_auto_fp': 'runs only while OS_KERNEL_HEADER_AUTO_FP_ENABLED is on or a finding it closed is '
                             'still closed (ADV-25)',
    # ADV-29: an intel chain step that returns before its claim while its switch is off and nothing it closed is
    # still closed (cross_ecosystem_fp_service.pass_needed).
    'cross_ecosystem_auto_fp': 'runs only while ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED is on or a finding it closed is '
                               'still closed (ADV-29)',
    'cpe_nvd_sync': 'runs only while CPE_NVD_FETCH_ENABLED is on (CPE-02; a step of the intel chain)',
    'cpe_check_sweep': 'runs only while CPE_CHECK_ENABLED is on or a finding it closed needs review (CPE-02; a step '
                       'of the intel chain)',
    # CVP-11 C: the intel chain's last step; returns before its claim while its switch is off.
    'nvd_cve_content_sync': 'runs only while NVD_CVE_CONTENT_SYNC_ENABLED is on (CVP-11; the last step of the '
                            'intel chain)',
    # CPE-EXTRAS-02: an intel chain step right after cpe_check_sweep that returns before its claim while its switch is
    # off and nothing it closed is still closed (pip_extras_fp_service.pass_needed).
    'pip_extras_auto_fp': 'runs only while CPE_EXTRAS_AUTO_FP_ENABLED is on or a finding it closed is still closed '
                          '(CPE-EXTRAS-02; a step of the intel chain)',
    # MAL-01: an intel chain step right after the advisory fetch that returns before its claim while its switch is off
    # and no finding it opened is left (malicious_package_service.pass_needed).
    'malicious_package_sweep': 'runs only while MALICIOUS_PACKAGE_FINDINGS_ENABLED is on or a malicious package '
                               'finding it opened is not withdrawn (MAL-01; a step of the intel chain)',
    # SBOM-01: an intel chain step right after malicious_package_sweep that returns before its claim while its switch
    # is off and no Inventory Watch finding is left (inventory_match_service.pass_needed).
    'inventory_match_sweep': 'runs only while INVENTORY_MATCH_FINDINGS_ENABLED is on or an Inventory Watch finding '
                             'is not withdrawn (SBOM-01; a step of the intel chain)',
    # RPT-01 part 3: the minute loop reads first whether a report is queued, a lease expired or an e-mail is owed
    # (scan_report_jobs.has_work), and records a run only then. Reports are requested by hand, so most days have none.
    'scan_report_jobs': 'runs only when a scan report is queued, a lease expired or an e-mail is owed (RPT-01)',
    # RPT-02 part 3: returns before its daily claim while SCAN_REPORT_FILE_RETENTION_DAYS is 0 (on by default since
    # 2026-10-24: 90 days, the latest SCAN_REPORT_KEEP_LATEST files of each report always kept).
    'scan_report_retention': 'runs only while SCAN_REPORT_FILE_RETENTION_DAYS is not 0 (RPT-02; 90 days by default)',
    # RPT-02 part 4: returns before its claim while no manual scan receipt has an import without scan metadata
    # (scan_metadata_backfill.has_work); after about 2026-11-07 that is every day.
    'scan_metadata_backfill': 'runs only while a stored manual scan report belongs to an import without scan '
                              'metadata (RPT-02)',
    # INTG-12 part A: returns before its claim while the installation switch is off (the default) or no rule is on
    # (issue_rule_service.rules_needed), so an installation without rules never shows it overdue.
    'issue_rules': 'runs only while ISSUE_RULES_ENABLED is on and at least one issue rule is enabled (INTG-12)',
    # PROD-05-C2: returns before its claim while SECOPS_LICENCE_REQUIRED is off (always on our installation) or the
    # installation has a valid licence (services/licence_lock_mail_service.py).
    'licence_lock_mail': 'runs only while SECOPS_LICENCE_REQUIRED is on and the installation has no valid licence '
                         '(PROD-05-C2)',
}

# INT-03 K18: jobs a person starts (an upload, "Check now"), never the scheduler, so a scheduler race cannot
# double-fire them and two runs close together are two actions. A subset of CONDITIONAL_JOBS (the test checks that),
# each with its own window in DOUBLE_FIRE_WINDOW_SECONDS: half the 3600-second fallback would flag a snapshot and its
# delta applied minutes apart, or two checks after each other.
ON_DEMAND_JOBS = {'intel_feed_apply', 'intel_feed_check'}
#: Two runs of an on-demand job closer together than this still read as one action started twice.
ON_DEMAND_DOUBLE_FIRE_SECONDS = 30

# OPS-02 R6: loops that tick every few seconds or every minute and usually find nothing to do. The 5-second
# notification loop wrote 77% of all runs (120,829 in 7 days in production, about 4 statements and 2 commits per idle
# tick), and a day's runs passed the panel's 24-hour read limit. For these, `job_run` records a run only when the tick
# did work (the body reported a non-zero count) or raised, plus one heartbeat run (status `idle`) per
# HEARTBEAT_SECONDS per process while the loop finds nothing, so the panel still shows it alive. The value is the
# loop's tick in seconds, from the timetable (services/schedule.py). Their cadence in JOB_EXPECTED_INTERVAL_SECONDS is
# the heartbeat. Double-fire detection compares heartbeats against half the heartbeat, and every run against half the
# tick: work runs come whenever there is work, much closer together than half the heartbeat.
HEARTBEAT_SECONDS = 300
HEARTBEAT_JOBS = {name: _schedule.tick_of(name) for name in (
    'process_pending_notifications', 'ai_review_jobs', 'ai_review_catchup', 'scan_schedule_dispatch',
    'issue_delivery', 'issue_rule_hints', 'webhook_dispatch')}

# Each job's cadence in seconds, taken from the timetable that registers it (OPS-02 R15: services/schedule.py,
# TIMETABLE's `runs` and `every`), so the panel and the scheduler cannot disagree. Double-fire detection scales its
# threshold off of this instead of a single fixed cutoff, since a fixed cutoff is either meaningless for sub-minute
# jobs (process_pending_notifications runs every 5s, so any fixed threshold >=5s flags every single run pair) or too
# lenient for daily jobs (a real duplicate hours apart would go unnoticed). A conditional job has no cadence, and a
# heartbeat loop's cadence is the heartbeat.
JOB_EXPECTED_INTERVAL_SECONDS = {
    name: HEARTBEAT_SECONDS if name in HEARTBEAT_JOBS else seconds
    for name, seconds in _schedule.recorded_cadences().items()
    if name not in CONDITIONAL_JOBS
}
DEFAULT_EXPECTED_INTERVAL_SECONDS = 3600  # fallback for jobs not listed above

# Double-fire window for a job whose legitimate runs come closer together than half its cadence (or half the
# fallback, for a job without one). Keys are listed jobs; the test checks that.
DOUBLE_FIRE_WINDOW_SECONDS = {
    # On demand (ON_DEMAND_JOBS): a snapshot and its delta are applied minutes apart by design, which half the
    # 3600-second fallback would flag as a possible double fire. Two applies within 30 seconds still are one.
    **{name: ON_DEMAND_DOUBLE_FIRE_SECONDS for name in ON_DEMAND_JOBS},
    # Conditional, so no cadence: half the fallback would flag its 10-minute runs. Half of 10 minutes.
    'renovate_refresh': 300,
}

# A process can disappear after writing the initial ``running`` row (worker
# restart, pod eviction, OOM kill), leaving no context-manager ``finally`` to
# close it.  Keep this separate from the schedule cadence: a daily job should
# not be allowed to appear running for a whole day after it has died.
JOB_MAX_RUNTIME_SECONDS = {
    'vuln_intel_fetch': 2 * 3600,
    'take_snapshot': 3600,
    'stale_scan_check': 2 * 3600,
    'sla_digest': 2 * 3600,
    'process_pending_notifications': 15 * 60,
    'auto_risk_acceptance': 2 * 3600,
    # NOFIX-BOUNDS-01: the sweep reads for at most 60 minutes from its start (`_SWEEP_BUDGET_SECONDS`); its last page's
    # requests, the digest and the legacy revalidation end well inside two hours. A `running` row older than that is a
    # dead worker, the same two hours after which the next run gives its `checking` rows back
    # (`_CHECKING_RECOVERY_SECONDS`). tests/test_nofix_bounds_01.py pins the three together.
    'no_fix_auto_ra': 2 * 3600,
    'ai_review_catchup': 15 * 60,
    'review_case_sweep': 2 * 3600,
    'ai_review_jobs': 30 * 60,
    'weekly_manager_report': 3600,
    'weekly_developer_report': 3600,
    'ra_expiration_check_job': 3600,
    'keycloak_sync_job': 3600,
    'prune_job_runs': 3600,
    'manual_scan_reconcile': 30 * 60,
    'scan_schedule_dispatch': 30 * 60,
    # INTG-02 part B: a run takes work for RUN_BUDGET_SECONDS (45 s) and ends its last unit after that.
    'issue_delivery': 15 * 60,
    # ISSUE-EVENTS-01 part C: a run serves at most HINT_BATCH (20) hints and starts none after HINT_RUN_BUDGET_SECONDS
    # (45 s); the longest it can run is the last Project's rules.
    'issue_rule_hints': 15 * 60,
    # INTG-09 part A1: a run polls connections for POLL_RUN_BUDGET_SECONDS (120 s) and ends its last connection after
    # that; the next run is 10 minutes later.
    'tracker_poll': 10 * 60,
    # INTG-12 part A: a run reads at most RULES_RUN_BUDGET_SECONDS (60 s) of rules, and stages, never calls a tracker.
    'issue_rules': 15 * 60,
    # INTG-09 part D: a run reads the issues the queued webhooks name for WEBHOOK_RUN_BUDGET_SECONDS (45 s) and ends
    # its last hint after that.
    'webhook_dispatch': 5 * 60,
    # INT-02: one apply of an uploaded intel feed package. On demand, so conditional in KNOWN_DAILY_JOBS.
    'intel_feed_apply': 2 * 3600,
    # INT-03: a download run starts no request after 100 minutes and a blob in flight has its own deadline
    # (intel_feed_client, K13), then applies what it has.
    'intel_feed_fetch': 2 * 3600,
    'intel_feed_check': 2 * 3600,
    # LOGIN-05: five requests of at most LOGIN_PROBE_TIMEOUT_SECONDS (5 s) each.
    'login_probe': 15 * 60,
    # RPT-01: at most SCAN_REPORT_BATCH (2) renders, each well inside its 600-second lease, and their e-mails.
    'scan_report_jobs': 30 * 60,
    # RPT-04: at most SCAN_REPORT_SCHEDULE_DUE_LIMIT (200) row claims and queue rows; no PDF is drawn here.
    'scan_report_schedule': 10 * 60,
    # RPT-02 part 3: no batch starts after SCAN_REPORT_PRUNE_MAX_SECONDS (300 s); a batch is one UPDATE of 100 rows.
    'scan_report_retention': 15 * 60,
    # RPT-02 part 4: no receipt is started after SCAN_METADATA_BACKFILL_MAX_SECONDS (120 s).
    'scan_metadata_backfill': 30 * 60,
}
DEFAULT_MAX_RUNTIME_SECONDS = 2 * 3600

# OPS-05: a job is overdue when a slot its schedule says was due has passed, plus a grace, and no success covers it.
# The schedule is the timetable the scheduler runs (services/schedule.py), or the Mail settings for the weekly reports.
# It was the time since the last success against max(26 hours, 1.2 x the cadence), so a 5-second loop and an hourly job
# were overdue only after a day: a stopped scheduler did not show for a day (app.py describes a 9-hour outage nobody
# saw), and a weekly report whose day moved later showed Overdue until it ran again.

#: How long after its fire time a cron job's run may take to end. The longest: the intel chain's last step ends about
#: 19 minutes after the chain starts at the production maximum (EPSS and KEV 569 s, the advisory download with its
#: sweeps 551 s, No-Fix 33 s); a weekly report goes out at the first five-minute check after its time and took 247 s
#: at the most.
RUN_ALLOWANCE_SECONDS = 30 * 60

#: How long after its slot a cron job or a weekly report is judged: its run may start up to the misfire grace late
#: (MISFIRE_GRACE_SECONDS; also how late a weekly report still goes out), and then takes its time. 90 minutes.
OVERDUE_GRACE_SECONDS = _schedule.MISFIRE_GRACE_SECONDS + RUN_ALLOWANCE_SECONDS

#: An interval loop (TIMETABLE `Every`) is overdue after this many of its cycles without a success: its heartbeat for a
#: HEARTBEAT_JOBS loop (3 x 300 s = 15 minutes), else how often it works (the reconcile: 3 x 120 s = 6 minutes).
#: - A stopped scheduler shows on the heartbeat loops 9 to 15 minutes after it stopped: 15 minutes after the last
#:   heartbeat, and heartbeats come 300 to 360 seconds apart (the first tick a heartbeat or more after the last one
#:   writes the next).
#: - A deploy moves the scheduler to another worker or pod. A 1-minute heartbeat loop then goes up to 13 minutes plus
#:   the handover without a run: up to 6 minutes left of the old scheduler's heartbeat, 1 minute to the new scheduler's
#:   first tick (an interval job first runs one interval after the scheduler starts), and up to 6 minutes to its first
#:   heartbeat (that first tick only starts the clock, `_heartbeat_due`). 2 minutes remain for the handover, which
#:   takes up to 15 seconds after a release and 75 seconds when the holder died without releasing it (60-second lease,
#:   15-second retry). The reconcile runs on the new scheduler's first tick: under 2 minutes, then 1 minute and the
#:   handover, so 3 minutes remain.
#: - A rollout can move the scheduler twice (first to the other old pod, which stops once the second new pod is
#:   ready). The two handovers and the middle scheduler's time then share those 2 minutes when the move falls just
#:   before a heartbeat, and about 5 minutes when it falls mid-heartbeat.
LOOP_OVERDUE_CYCLES = 3

#: The weekly reports: their day and time are Mail settings (OPS-02 S4), and their slot comes from there.
WEEKLY_REPORT_JOBS = frozenset(_schedule.TIMETABLE['weekly_reports_job'].runs)


def _reconcile_interval(settings):
    from services.manual_scan_service import ManualScanSettings
    return ManualScanSettings(settings).reconcile_interval_seconds


#: A loop whose work cadence is a setting: its claim, not its tick, decides how often it works, and an admin can set it
#: longer than the timetable's (MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS, up to an hour). Its cycle is the longer one.
LOOP_CYCLE_SETTINGS = {'manual_scan_reconcile': _reconcile_interval}


#: A run whose work partly failed. Not 'success' — that would report a worker
#: which failed half its jobs as healthy — and not 'failed' either, which would
#: hide that the other half went through.
STATUS_PARTIAL = 'partial'

#: A heartbeat run of a HEARTBEAT_JOBS loop: it ran, and found nothing to do.
STATUS_IDLE = 'idle'

#: The statuses of a run that did what it had to: a heartbeat is as much a sign of life as a success.
SUCCESS_STATUSES = ('success', STATUS_IDLE)


class JobOutcome:
    """What the job's body actually did, as opposed to whether it threw.

    `job_run` decided success on one question: did an exception escape? For a
    worker that catches its own per-item errors and returns counts, the answer
    is always No — so a run that failed every single job it claimed was
    recorded as a success, and the health panel showed green while nothing was
    getting done. Dispatching work is not completing it.

    The body reports what happened through this object; the status is derived
    from that and from the exception, not from the exception alone.
    """

    __slots__ = ('succeeded', 'failed', 'skipped', 'processed', 'detail', '_reported')

    def __init__(self):
        self.succeeded = 0
        self.failed = 0
        self.skipped = 0
        self.processed = None
        self.detail = None
        self._reported = False

    def report(self, succeeded=0, failed=0, skipped=0, processed=None):
        """Record the outcome of a unit of work. Additive across calls."""
        self._reported = True
        self.succeeded += int(succeeded or 0)
        self.failed += int(failed or 0)
        self.skipped += int(skipped or 0)
        if processed is not None:
            self.processed = (self.processed or 0) + int(processed)
        return self

    def note(self, detail):
        """Text for the panel: beside the counts of a partial or failed run (which part failed), or as the Note of a
        successful run (`ScheduledJobRun.info_note`). Written by the job for Job Health: fixed names and classes only,
        never an exception's text or a value."""
        self.detail = str(detail) if detail else None
        return self

    @property
    def reported(self) -> bool:
        return self._reported

    def did_work(self) -> bool:
        """Whether the body reported anything done: a non-zero count or `processed`."""
        return bool(self.succeeded or self.failed or self.skipped or self.processed)

    def status(self, raised: bool) -> str:
        """The status this run should be recorded with.

        An exception is still decisive. Beyond that: nothing reported means the
        old contract (the body either threw or it worked). Failures with no
        successes is a failed run; failures alongside successes is partial —
        which is neither of the two answers the old code could give.
        """
        if raised:
            return 'failed'
        if not self._reported or self.failed == 0:
            return 'success'
        return 'failed' if self.succeeded == 0 else STATUS_PARTIAL

    def summary(self) -> str:
        text = (f'{self.succeeded} succeeded, {self.failed} failed, '
                f'{self.skipped} skipped')
        return f'{text}; {self.detail}' if self.detail else text


class JobHealthMessage(Exception):
    """An exception whose text is written for the Job Health panel: no values, no credentials.

    `job_run` stores it as the run's error as it is. Any other exception is stored as its class and a reference,
    with the text in the log under that reference (SEC-10, as `AuditWriteFailure` already does). Raise a subclass
    only with text composed for Job Health, never with another exception's text.
    """


def _error_text(job_name, exc):
    """A failed run's error for the panel. SEC-10: like AuditWriteFailure it names the class, and the text stays in
    the log under a reference; a JobHealthMessage is written for the panel and is stored as it is."""
    if isinstance(exc, JobHealthMessage):
        return str(exc) or exc.__class__.__name__
    reference = log_internal_error(f'SCHEDULED_JOB {job_name}', exc)
    return f'{exc.__class__.__name__} (reference {reference})'


def _finish(record, outcome, run_failed, error_msg, finished):
    record.finished_at = finished
    record.status = outcome.status(run_failed)
    if run_failed and error_msg:
        record.error = error_msg[:2000]
    elif outcome.reported and outcome.failed:
        # A partial or failed run has no exception to quote, so
        # the counts ARE the error message.
        record.error = outcome.summary()[:2000]
    elif outcome.detail and record.status in SUCCESS_STATUSES:
        # A run that succeeded may still have something to say (a registry that answered 401, rules skipped as
        # invalid). It is stored in the same column, as information: `ScheduledJobRun.info_note` reads it for a
        # success status and `failure_text` never returns it, so the panel does not show it as an error.
        record.error = outcome.detail[:2000]
    if outcome.processed is not None:
        record.items_processed = outcome.processed


def _run_host():
    """'<host>:<pid>' of this process for `ScheduledJobRun.host` (OPS-03, migration 200): which pod and process ran it."""
    try:
        from services.scheduler_runtime import identity
        return identity()[:255]
    except Exception:
        return None


@contextmanager
def job_run(job_name: str, items_processed: int = None):
    """Record a scheduled job's execution status, duration and errors.

    Yields a `JobOutcome`; call `.report(...)` on it with what the work actually
    produced. A body that reports nothing keeps the previous behaviour exactly:
    success unless it raised.

    A job in HEARTBEAT_JOBS is recorded only when the tick did work or raised,
    plus a heartbeat while it finds nothing (`_heartbeat_job_run`).

    Bookkeeping failures are swallowed so scheduled execution is never broken by
    logging errors.
    """
    if job_name in HEARTBEAT_JOBS:
        with _heartbeat_job_run(job_name, items_processed) as outcome:
            yield outcome
        return

    now = datetime.now(timezone.utc)
    run_record = None

    try:
        run_record = ScheduledJobRun(
            job_name=job_name,
            started_at=now,
            status='running',
            items_processed=items_processed,
            host=_run_host(),
        )
        db.session.add(run_record)
        db.session.commit()
    except Exception as init_err:
        db.session.rollback()
        logger.warning(f"[JOB_HEALTH] Failed to record job start for '{job_name}': {init_err}")

    run_failed = False
    error_msg = None
    outcome = JobOutcome()

    try:
        yield outcome
    except Exception as exc:
        run_failed = True
        error_msg = _error_text(job_name, exc)
        raise exc
    finally:
        try:
            finished = datetime.now(timezone.utc)
            if run_record and run_record.id:
                record = db.session.get(ScheduledJobRun, run_record.id)
                if record:
                    _finish(record, outcome, run_failed, error_msg, finished)
                    db.session.commit()
        except Exception as final_err:
            db.session.rollback()
            logger.warning(f"[JOB_HEALTH] Failed to record job completion for '{job_name}': {final_err}")


#: When this process last recorded a run of each HEARTBEAT_JOBS loop, on `_monotonic()`'s clock. Per process on
#: purpose: a second scheduler keeps a heartbeat of its own, and that is what shows it in the double-fire check.
_heartbeat_clock = {}


def _monotonic():
    return time.monotonic()


def _heartbeat_due(job_name, now):
    """HEARTBEAT_SECONDS after this process last recorded the loop. A process's first tick only starts the clock: a
    scheduler that takes over from another must not record a heartbeat next to the last one's and read as a double
    fire."""
    return now - _heartbeat_clock.setdefault(job_name, now) >= HEARTBEAT_SECONDS


@contextmanager
def _heartbeat_job_run(job_name, items_processed=None):
    """`job_run` for a HEARTBEAT_JOBS loop: the run is written once, when the tick ends, and only when it did work
    (a non-zero count in its `JobOutcome`) or raised, or a heartbeat is due; an idle tick costs no statement here.

    Written at the end rather than as a `running` row at the start, so an idle tick writes nothing at all. The price:
    a worker killed in the middle of a tick leaves no row for the panel to mark failed. These loops hand their work
    out under leases and claims, so the next tick picks up what a killed one left.
    """
    started = datetime.now(timezone.utc)
    outcome = JobOutcome()
    run_failed = False
    error_msg = None
    try:
        yield outcome
    except Exception as exc:
        run_failed = True
        error_msg = _error_text(job_name, exc)
        raise
    finally:
        now = _monotonic()
        worked = run_failed or outcome.did_work()
        if worked or _heartbeat_due(job_name, now):
            _heartbeat_clock[job_name] = now
            try:
                if run_failed:
                    db.session.rollback()   # the body's transaction may have died with it
                record = ScheduledJobRun(job_name=job_name, started_at=started, items_processed=items_processed,
                                         host=_run_host())
                _finish(record, outcome, run_failed, error_msg, datetime.now(timezone.utc))
                if not worked:
                    record.status = STATUS_IDLE
                db.session.add(record)
                db.session.commit()
            except Exception as record_err:
                db.session.rollback()
                logger.warning(f"[JOB_HEALTH] Failed to record a run of '{job_name}': {record_err}")


#: How long one pruning pass may run for, and how many rows it may remove.
#: A batched loop is not a bounded one: `while True` with a per-batch LIMIT
#: bounds each statement and nothing else, so a deployment with years of
#: backlog holds the maintenance slot until it happens to finish.
PRUNE_MAX_SECONDS = 60
PRUNE_MAX_ROWS = 200_000


def prune_old_job_runs(days: int = 90, batch_size: int = 5000,
                       max_seconds: int = PRUNE_MAX_SECONDS,
                       max_rows: int = PRUNE_MAX_ROWS) -> int:
    """Delete ScheduledJobRun records older than `days`, within a run budget.

    Batched AND bounded. The batch size limits one statement; `max_seconds` and
    `max_rows` limit the pass. Stopping early is safe and is the point: the
    remaining rows are older than the cutoff on the next run too, so the next
    pass continues where this one stopped rather than starting from a position
    it has to re-derive. Deleting oldest-first makes that ordering real instead
    of incidental.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    started = datetime.now(timezone.utc)
    total_deleted = 0

    try:
        while True:
            if total_deleted >= max_rows:
                logger.info("[JOB_HEALTH] Prune stopped at the %s-row budget; the rest is "
                            "still older than the cutoff and is taken next run.", max_rows)
                break
            if (datetime.now(timezone.utc) - started).total_seconds() >= max_seconds:
                logger.info("[JOB_HEALTH] Prune stopped at the %ss budget after %s row(s); "
                            "continues next run.", max_seconds, total_deleted)
                break
            # Subquery limit for batch deletion
            subq = (
                db.session.query(ScheduledJobRun.id)
                .filter(ScheduledJobRun.started_at < cutoff)
                # Oldest first, so a pass that runs out of budget leaves the
                # NEWER remainder behind and the next pass resumes rather than
                # picking an arbitrary slice each time.
                .order_by(ScheduledJobRun.started_at.asc())
                .limit(min(batch_size, max(1, max_rows - total_deleted)))
                .all()
            )
            if not subq:
                break
            ids_to_del = [r[0] for r in subq]
            deleted = (
                db.session.query(ScheduledJobRun)
                .filter(ScheduledJobRun.id.in_(ids_to_del))
                .delete(synchronize_session=False)
            )
            db.session.commit()
            total_deleted += deleted
            if deleted < batch_size:
                break
        logger.info(f"[JOB_HEALTH] Pruned {total_deleted} old job run record(s) older than {days} days.")
    except Exception as e:
        db.session.rollback()
        logger.warning(f"[JOB_HEALTH] Pruning old job runs failed: {e}")

    return total_deleted


def _has_close_pair(runs, threshold_seconds):
    """Whether two consecutive runs (newest first) started less than `threshold_seconds` apart."""
    def started(run):
        return run.started_at.replace(tzinfo=timezone.utc) if run.started_at.tzinfo is None else run.started_at
    return any(abs((started(newer) - started(older)).total_seconds()) < threshold_seconds
               for newer, older in zip(runs, runs[1:]))


# -- overdue (OPS-05) ------------------------------------------------------------------------------------------------

def _aware(moment):
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment


def _success_time(run):
    """When a successful run ended (its start, for a row without an end), aware UTC; None without a run."""
    if run is None:
        return None
    return _aware(run.finished_at or run.started_at)


def _claim_period(job_id, fire):
    """[start, end) of the claim a daily or weekly job's run at `fire` takes, in UTC: its UTC date, or that date's
    week (job_claim_service `claim_date` with `utc_today()`, `week_start`). A run anywhere in it is the period's run:
    the intel chain's second pass, or a manual run earlier that day, takes the same claim. None for a job that runs
    several times a day, whose runs each cover the slots up to their own time."""
    seconds = _schedule.cadence(job_id)
    if seconds < _schedule.DAY:
        return None
    day = fire.astimezone(timezone.utc).date()
    days = 1
    if seconds >= _schedule.WEEK:
        day, days = _claims.week_start(day), 7
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    return start, start + timedelta(days=days)


def _cron_overdue(job_id, last_success_at, now, installed_at=None):
    """(overdue, due) for a job the timetable fixes to the clock: the latest slot at least OVERDUE_GRACE_SECONDS ago,
    covered by a success at or after it, or anywhere in its claim period (a daily or weekly job). A period with a later
    pass than that slot (the intel chain's second pass, which runs the steps a restart kept from starting in the first)
    is judged after its last pass, so until then the period before is the one due. `due` is the slot as a label says
    it: the period's first fire time, not a second pass's. For a job with no success, a latest slot from before
    `installed_at` is not judged: nothing was there to run it."""
    due = _schedule.last_fire(job_id, now - timedelta(seconds=OVERDUE_GRACE_SECONDS))
    if due is None:
        return False, None
    period = _claim_period(job_id, due)
    if period is None:
        if _before_installation(due, last_success_at, installed_at):
            return False, None
        return last_success_at is None or last_success_at < due, due
    start, end = period
    if _schedule.fire_times(job_id, due + timedelta(microseconds=1), end):
        due = _schedule.last_fire(job_id, start - timedelta(microseconds=1))
        if due is None:
            return False, None
        start, end = _claim_period(job_id, due)
    # `due` is the period's latest pass here: one after the installation is a slot the job could have taken.
    if _before_installation(due, last_success_at, installed_at):
        return False, None
    first = _schedule.fire_times(job_id, start, end)[0]
    return last_success_at is None or last_success_at < start, first


def _loop_cycle(job_name, settings):
    """Seconds between two successes of an interval loop: the heartbeat, or how often it works."""
    if job_name in HEARTBEAT_JOBS:
        return HEARTBEAT_SECONDS
    cycle = JOB_EXPECTED_INTERVAL_SECONDS.get(job_name, DEFAULT_EXPECTED_INTERVAL_SECONDS)
    setting = LOOP_CYCLE_SETTINGS.get(job_name)
    if setting is not None:
        try:
            cycle = max(cycle, int(setting(settings)))
        except Exception as e:
            logger.warning("[JOB_HEALTH] Could not read the cadence setting of '%s': %s", job_name, e)
    return cycle


def _loop_overdue(job_name, last_success_at, now, settings, installed_at=None):
    """(overdue, due) for an interval loop: LOOP_OVERDUE_CYCLES of its cycles without a success. A loop that never
    succeeded gets the same number of cycles from `installed_at`, when that is known."""
    if last_success_at is None and installed_at is None:
        return True, None
    since = last_success_at or installed_at
    due = since + timedelta(seconds=LOOP_OVERDUE_CYCLES * _loop_cycle(job_name, settings))
    return now > due, due if last_success_at is not None else None


def _weekly_report_overdue(job_name, last_success_at, now, settings, schedule_changes, installed_at=None):
    """(overdue, due) for a weekly report: its latest slot by the current Mail settings, at least OVERDUE_GRACE_SECONDS
    ago, and no success in that slot's week (the report's claim, Turkey time: `claim_weekly_report`). A report sent
    earlier that week, before its day or time changed, is the week's report. A slot from before the setting's last
    change is not judged: the report followed the old slot then, and a slot moved to a time already past that week is
    skipped until the next week by design. So a slot moved later, or earlier, is judged from its first time on. A
    report never sent is not judged by a slot from before `installed_at`."""
    from services.report_service import weekly_report_slot
    weekday, at = weekly_report_slot(settings, job_name)
    monday, due = _schedule.last_weekly_slot(weekday, at, now - timedelta(seconds=OVERDUE_GRACE_SECONDS))
    changed = schedule_changes.get(job_name)
    if changed is not None and changed > due:
        return False, None
    if _before_installation(due, last_success_at, installed_at):
        return False, None
    week = datetime(monday.year, monday.month, monday.day, tzinfo=_schedule.ZONE)
    return last_success_at is None or last_success_at < week, due


def _before_installation(due, last_success_at, installed_at):
    """Whether a slot cannot count against a job that never succeeded, because the installation did not exist yet."""
    return last_success_at is None and installed_at is not None and due < installed_at


def _installed_at():
    """When this installation's database first applied a migration (aware UTC), or None when that cannot be read.
    An upgrade and a restored dump keep the earlier rows, so an older installation reads as old."""
    try:
        first = db.session.query(func.min(Migration.applied_at)).scalar()
    except Exception as e:
        db.session.rollback()
        logger.warning("[JOB_HEALTH] Could not read when this installation started: %s", e)
        return None
    return None if first is None else _aware(first)


def _switched_off(job_name, settings):
    """Whether `job_name` is an intel chain step that does nothing while its switch is off, so that it records no run
    (`intel_chain_service.step_is_switched_off`: the switch each of the first three steps returns on, and No-Fix's
    tracked acceptances), or the sign-in probe without a Keycloak client (LOGIN-05: tests, local development). A read
    that fails leaves the step judged by its schedule: a false Overdue is better than a missing one."""
    from services.intel_chain_service import step_is_switched_off
    try:
        if job_name == 'login_probe':
            from services.login_probe import probe_switched_off
            return probe_switched_off(settings)
        return step_is_switched_off(job_name, settings, db.session)
    except Exception as e:
        db.session.rollback()
        logger.warning("[JOB_HEALTH] Could not tell whether '%s' is switched off: %s", job_name, e)
        return False


def job_overdue(job_name, last_success_at, now, settings, schedule_changes=None, installed_at=None):
    """(overdue, due) for one job at `now`: whether a slot its schedule says was due passed, plus the grace, with no
    success covering it; and when that success was due (the slot, or for a loop the end of its window). `due` is
    None where the rule has none: a job that is never overdue, a slot not judged yet, a loop that never succeeded.

    Never overdue: BOOT_ONLY_JOBS, CONDITIONAL_JOBS (their switch, or the work, decides whether they run at all), a
    name no timetable job records (on demand), and an intel chain step whose switch is off (`_switched_off`: it makes
    no run while it is, and its switches are off until an admin turns them on). Such a step is judged by its cadence
    again once the switch is on. `last_success_at` is aware; `schedule_changes` is
    report_service.weekly_report_schedule_changes(). `installed_at` (aware, `_installed_at`) only matters for a job
    with no success: a slot from before it does not count; None judges as if the installation had always been there."""
    if job_name in BOOT_ONLY_JOBS or job_name in CONDITIONAL_JOBS:
        return False, None
    if _switched_off(job_name, settings):
        return False, None
    if job_name in WEEKLY_REPORT_JOBS:
        return _weekly_report_overdue(job_name, last_success_at, now, settings, schedule_changes or {},
                                      installed_at)
    job_id = _schedule.job_of(job_name)
    if job_id is None:
        return False, None
    if isinstance(_schedule.TIMETABLE[job_id], _schedule.Every):
        return _loop_overdue(job_name, last_success_at, now, settings, installed_at)
    return _cron_overdue(job_id, last_success_at, now, installed_at)


def _shown(moment):
    """A moment as the panel's texts give it: the scheduler's zone, with its offset ('Thu, Oct 1, 05:15 +03')."""
    from services.locale_service import format_ldate
    local = moment.astimezone(_schedule.ZONE)
    return f"{format_ldate(local, 'MMMEdHm')} {local:%Z}".strip()


def overdue_reason(due, last_success_at):
    """Why a job is overdue, for the badge's title. Times come from the schedule (the slot) and the run; no text here
    states a time of its own (tests/test_ops_02_timetable.py)."""
    if last_success_at is None:
        return gettext('No successful run recorded.')
    return gettext('Due %(due)s; last success %(last)s.', due=_shown(due), last=_shown(last_success_at))


def _settings_service():
    from flask import current_app
    from services.settings_service import SettingsService
    return current_app.config.get('SETTINGS_SERVICE') or SettingsService(current_app._get_current_object())


def _latest_runs_by_job(job_names, statuses=None):
    """`{job_name: newest ScheduledJobRun}` for the named jobs, optionally only runs with one of `statuses`, in one
    DISTINCT ON statement (PostgreSQL). A job with no such run has no entry."""
    if not job_names:
        return {}
    query = db.session.query(ScheduledJobRun).filter(ScheduledJobRun.job_name.in_(list(job_names)))
    if statuses is not None:
        query = query.filter(ScheduledJobRun.status.in_(statuses))
    rows = (
        query.distinct(ScheduledJobRun.job_name)
        .order_by(ScheduledJobRun.job_name, ScheduledJobRun.started_at.desc(), ScheduledJobRun.id.desc())
        .all()
    )
    return {r.job_name: r for r in rows}


def get_scheduled_jobs_health(now=None, settings=None):
    """
    Retrieves health status summary for all known scheduled jobs:
    - Last run status & time
    - Duration
    - Items processed
    - Overdue warning and its reason (`job_overdue`, OPS-05: a slot the schedule says was due passed, plus a grace, with
      no success covering it; for an interval loop, a few of its cycles without a success; never for BOOT_ONLY_JOBS or
      CONDITIONAL_JOBS, nor for an intel chain step while its switch is off)
    - Double-fire detection (overlapping execution windows in last 24h)
    - 7-day execution count (computed via DB aggregation to prevent memory bloat)

    `now` defaults to the scheduled jobs' clock (job_claim_service.utc_now); `settings` to the app's SettingsService.
    """
    now = now or _claims.utc_now()
    settings = settings or _settings_service()
    try:
        from services.report_service import weekly_report_schedule_changes
        schedule_changes = weekly_report_schedule_changes(db.session)
    except Exception as e:
        db.session.rollback()
        logger.warning(f"[JOB_HEALTH] Could not read when the weekly report schedule changed: {e}")
        schedule_changes = {}
    installed_at = _installed_at()
    cutoff_7d = now - timedelta(days=7)
    cutoff_24h = now - timedelta(hours=24)

    # Compute 7-day counts per job via DB group_by rather than pulling all rows into memory
    counts_7d_rows = (
        db.session.query(ScheduledJobRun.job_name, func.count(ScheduledJobRun.id))
        .filter(ScheduledJobRun.started_at >= cutoff_7d)
        .group_by(ScheduledJobRun.job_name)
        .all()
    )
    counts_7d_map = {name: count for name, count in counts_7d_rows}

    # Fetch last 24h runs for double-fire & recent run analysis (bounded limit)
    runs_24h_all = (
        db.session.query(ScheduledJobRun)
        .filter(ScheduledJobRun.started_at >= cutoff_24h)
        .order_by(ScheduledJobRun.started_at.desc())
        .limit(20000)
        .all()
    )

    # Group runs by job_name
    job_map = {}
    for j in KNOWN_DAILY_JOBS:
        job_map[j] = []

    for r in runs_24h_all:
        if r.job_name not in job_map:
            job_map[r.job_name] = []
        job_map[r.job_name].append(r)

    # The latest run (for a job with none in 24 h) and the latest success (for a job with none among its 24 h runs)
    # come from one DISTINCT ON statement each, not one `.first()` per known job (95 statements on the panel).
    latest_run_by_job = _latest_runs_by_job([name for name, runs in job_map.items() if not runs])
    latest_success_by_job = _latest_runs_by_job(
        [name for name, runs in job_map.items() if not any(r.status in SUCCESS_STATUSES for r in runs)],
        statuses=SUCCESS_STATUSES)

    summary = []
    for job_name, runs in job_map.items():
        last_run = runs[0] if runs else None

        # If no runs in last 24h, take the latest single run from history
        if not last_run:
            last_run = latest_run_by_job.get(job_name)

        # Reap orphaned ``running`` records.
        if last_run and last_run.status == 'running' and last_run.started_at:
            started = last_run.started_at.replace(tzinfo=timezone.utc) if last_run.started_at.tzinfo is None else last_run.started_at
            max_runtime = JOB_MAX_RUNTIME_SECONDS.get(job_name, DEFAULT_MAX_RUNTIME_SECONDS)
            if (now - started).total_seconds() > max_runtime:
                runtime_label = (
                    f'{max_runtime // 3600}h'
                    if max_runtime % 3600 == 0
                    else f'{max_runtime // 60}m'
                )
                last_run.status = 'failed'
                last_run.finished_at = now
                last_run.error = f'Job exceeded the {runtime_label} runtime limit; marked stale after worker termination.'
                try:
                    db.session.commit()
                except Exception as stale_err:
                    db.session.rollback()
                    logger.warning(f"[JOB_HEALTH] Failed to close stale run for '{job_name}': {stale_err}")

        # Find latest success
        last_success = next((r for r in runs if r.status in SUCCESS_STATUSES), None)
        if not last_success and last_run and last_run.status in SUCCESS_STATUSES:
            last_success = last_run
        elif not last_success:
            last_success = latest_success_by_job.get(job_name)

        runs_count_7d = counts_7d_map.get(job_name, len(runs))

        expected_interval = JOB_EXPECTED_INTERVAL_SECONDS.get(job_name, DEFAULT_EXPECTED_INTERVAL_SECONDS)
        last_success_at = _success_time(last_success)
        try:
            is_overdue, due = job_overdue(job_name, last_success_at, now, settings, schedule_changes, installed_at)
        except Exception as e:
            # A schedule that cannot be read (a broken setting) must not take the panel down with it.
            logger.warning(f"[JOB_HEALTH] Could not judge whether '{job_name}' is overdue: {e}")
            is_overdue, due = False, None
        overdue_text = overdue_reason(due, last_success_at) if is_overdue else None

        # Check for possible double-fire in last 24h.
        double_fire_threshold_sec = DOUBLE_FIRE_WINDOW_SECONDS.get(job_name, max(2, expected_interval / 2))
        runs_24h = [r for r in runs if (r.started_at.replace(tzinfo=timezone.utc) if r.started_at.tzinfo is None else r.started_at) >= cutoff_24h]

        if job_name in BOOT_ONLY_JOBS:
            possible_double_fire = False
        elif job_name in HEARTBEAT_JOBS:
            # One scheduler's heartbeats are a heartbeat apart, and any two of its runs at least a tick apart; a
            # second scheduler writes heartbeats of its own. Work runs alone come whenever there is work.
            heartbeats = [r for r in runs_24h if r.status == STATUS_IDLE]
            possible_double_fire = (_has_close_pair(heartbeats, HEARTBEAT_SECONDS / 2)
                                    or _has_close_pair(runs_24h, max(2, HEARTBEAT_JOBS[job_name] / 2)))
        else:
            possible_double_fire = _has_close_pair(runs_24h, double_fire_threshold_sec)

        duration_sec = None
        if last_run and last_run.finished_at and last_run.started_at:
            start_t = last_run.started_at.replace(tzinfo=timezone.utc) if last_run.started_at.tzinfo is None else last_run.started_at
            end_t = last_run.finished_at.replace(tzinfo=timezone.utc) if last_run.finished_at.tzinfo is None else last_run.finished_at
            duration_sec = round((end_t - start_t).total_seconds(), 2)

        # OPS-03: the processes that recorded this job in the last 24 hours; a double fire from two processes names
        # both. Runs from before migration 200 carry no host.
        hosts_24h = sorted({r.host for r in runs_24h if r.host})

        summary.append({
            'job_name': job_name,
            'hosts_24h': hosts_24h,
            'last_run': last_run,
            'last_success': last_success,
            'duration_sec': duration_sec,
            'runs_count_7d': runs_count_7d,
            'is_overdue': is_overdue,
            'overdue_reason': overdue_text,
            'possible_double_fire': possible_double_fire,
            'all_recent_runs': runs[:5] if runs else ([last_run] if last_run else [])
        })

    return summary


def get_audit_write_health(hours=24):
    """Recent best-effort audit losses for the operator health panel."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    query = db.session.query(AuditWriteFailure).filter(
        AuditWriteFailure.occurred_at >= cutoff)
    return {
        'window_hours': hours,
        'count': query.count(),
        'latest': query.order_by(AuditWriteFailure.occurred_at.desc()).first(),
    }


#: Names listed on the settings encryption card; the counts are always complete.
SETTINGS_ENCRYPTION_NAME_LIMIT = 10


def get_settings_encryption_health():
    """SEC-24 part A3: the Job Health card for the settings encryption key and the secret rows of `system_setting`.

    Not a job: nothing runs on a schedule, so it has no `job_run()` name and no entry in the registration lists above.
    It is read when the page is drawn, from the environment's key and the rows (`settings_secrets_service.inventory`),
    and carries names, counts and reason codes only, never a value, a stored text or key material. The route builds it
    for `admin` alone. None when it cannot be read (the page still draws, without the card).
    """
    from services import settings_secrets_service as secrets_service
    try:
        inv = secrets_service.inventory(db.session)
    except Exception as exc:
        log_internal_error('JOB_HEALTH_SETTINGS_ENCRYPTION', exc)
        db.session.rollback()
        return None
    limit = SETTINGS_ENCRYPTION_NAME_LIMIT
    key = inv.key
    if key.current == 'malformed' or inv.unreadable:
        tone = 'warn'
    elif key.current == 'present':
        tone = 'ok'
    else:
        tone = 'muted'
    return {
        'state': key.current, 'tone': tone, 'kid': key.current_kid,
        'previous_state': key.previous, 'previous_kid': key.previous_kid,
        'sealed': inv.sealed, 'previous_key': inv.previous_key,
        'pending': len(inv.pending), 'unreadable': len(inv.unreadable),
        'pending_names': inv.pending[:limit], 'pending_more': max(0, len(inv.pending) - limit),
        'unreadable_rows': inv.unreadable[:limit], 'unreadable_more': max(0, len(inv.unreadable) - limit),
        # The previous key is still configured and no row needs it: it can be removed at the next restart.
        'previous_removable': key.previous == 'present' and inv.previous_key == 0,
    }
