"""RUNNER-01 part 1.3: handing a scan job to a pull runner (`request_job`, plan 4.2, 5.2, 7.4).

A runner asks; the answer is one job (201) or none (204). Production keeps the direct path: while
`MANUAL_SCAN_DISPATCH_MODE` is `direct` (the default) no runner is given a job, whatever it reports.

**The order of a request** (each step answers 204 and stops): a paused runner; a contract outside the range this
dashboard speaks (`contract_range`, the answer names it in `CONTRACT_HEADER`); scanning switched off; `direct` mode; a
locked installation (`licence_gate.locked`, an unreadable licence counts as locked). Then the candidates.

**Candidates.** One statement selects at most `CANDIDATE_LIMIT` job ids, oldest first, `FOR UPDATE SKIP LOCKED`:
queued or failed, no cancel request, the lease free or expired, and the routing rule of plan 5.2 in SQL (the job's
derived tags within the runner's tags, `run_untagged` for an untagged job, every task's scanner among the runner's
scanners, a feed-mode job only for a runner reporting the `volume` data mode, and, F9, no job that reads a data
component a runner announcing its components lacks). Each candidate is then locked again on
its own (the commits of a refusal or of the claim release every row lock of the transaction) and checked again in
Python with the same rule (`runner_can_take`, which also reads a snapshot without the key through the live settings).
A concurrent request skips a row this one holds; the claim (`claim_job_for_dispatch`, a conditional UPDATE) is the
last word. Two requests therefore never get the same job.

**A candidate** goes through `scan_runner_service.prepare_dispatch` without a Kubernetes client: every gate of today
(scanning on, status, cancel, refused login, policy exclusion, the installation-wide concurrency limit, the DAST host
list, the clone credential), the claim, the attempt, `dispatching`, the Environment's slot and the task reset. The
direct path's three Kubernetes checks (namespace, cluster access, callback address) are not applied (plan 4.2 step 5).
A refused candidate gets the result it gets today and the next one is tried. A failed job with no retry left is
dead-lettered first (`ms.dead_letter_exhausted`), as the direct sweep does.

**The won job** (plan 4.2 step 6): the job credential is issued in the open transaction, the answer is built
(`scan_job_plan.build_plan`: the refusals `_submit` makes when it builds the Job, the secrets read now), the `runner_*`
columns and the acknowledgement lease (`RUNNER_ACK_SECONDS`) are written, and one commit takes all of it with the audit
row `manual_scan_leased` (`commit_audited_transaction`, `system_actor('scan_runner')`). A refusal while the answer is
built fails the job as `_submit` would (`scan_runner_service._fail`), and the next candidate is tried.

The answer holds secrets: it is returned to the route and nowhere else (no log line, no snapshot, no audit detail).

**Part 1.4: the job calls** (plan 4.4, 4.5, 4.6, 4.9). The state report (`update_job`) and the trace (`append_trace`)
are authorized by the job credential of the attempt (`authorize_job_call`; the same row the report upload takes), never
by the runner token. One rule for both: the credential belongs to this job and its current attempt, has not expired,
and is not revoked (a revocation by a cancel request does not count: the runner must still be told `canceling` and
confirm); the attempt was leased to a runner. Every refusal is the same 403 body, so a job id says nothing about
whether the job exists. Each accepted call locks the job row, acknowledges the lease (`leased` -> `running`) and moves
it `RUNNER_LEASE_SECONDS` ahead. The state report then writes what the runner said and calls
`scan_runner_service.reconcile_job` for the job at once: the decision is reconciliation's, as for a Kubernetes Job,
and there is no second decision path.
"""
import hmac
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, exists, false, func, or_, select

from models import db
from models.manual_scan import ManualScanCredential, ManualScanJob, ManualScanTask
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services import runner_protocol as protocol
from services import scan_job_plan
from services import scan_runner_registry as registry
from utils.audit import commit_audited_transaction, log_action, system_actor
from utils.errors import N_

logger = logging.getLogger(__name__)

#: Plan 4.2 step 4: a request looks at no more job rows than this.
CANDIDATE_LIMIT = 10
#: Plan 4.6: a lease nobody acknowledged (the 201 was lost) expires this long after it was given.
RUNNER_ACK_SECONDS = protocol.RUNNER_ACK_SECONDS
#: Plan 4.6: every accepted job call (state report, trace, report upload) moves the lease this far ahead.
RUNNER_LEASE_SECONDS = protocol.RUNNER_LEASE_SECONDS
#: Plan 4.6: an unacknowledged lease gives its attempt back to the budget at most this many times per job.
UNACKED_LEASE_REFUNDS = 2
#: Snapshot keys (not secrets): how many attempts an unacknowledged lease gave back, and the step names of the
#: attempt the runner holds (the only stage names its state report and trace may use).
UNACKED_REFUNDS_KEY = 'runner_unacked_refunds'
RUNNER_STEPS_KEY = 'runner_steps'

#: Plan 4.4: the sentence a person reads for each fixed failure word a runner may report. Nothing the runner writes
#: itself reaches a page or an audit row; a stage's reason is masked and cut before it is stored.
RUNNER_FAILURE_SENTENCES = {
    protocol.REASON_RUNNER_REFUSED: N_('The runner refused this scan: it breaks a rule of the runner.'),
    protocol.REASON_EXECUTOR_ERROR: N_('The runner could not start this scan.'),
    protocol.REASON_STEP_FAILED: N_('A step of this scan ended with an error.'),
    protocol.REASON_TIMEOUT: N_('The scan ran past its time limit on the runner and was stopped.'),
    protocol.REASON_DESTINATION_REFUSED: N_('The runner refused the scan target: its address is private or local, '
                                            'and this runner may not reach such addresses.'),
    protocol.REASON_RUNNER_SHUTDOWN: N_('The runner was shut down before the scan finished.'),
}
#: A runner that reported `failed` without one of the words above.
RUNNER_FAILED_UNSAID = N_('The runner reported that this scan failed.')
#: A runner that reported `cancelled` when nobody asked for a cancel.
RUNNER_CANCELLED_UNASKED = N_('The runner stopped this scan without a cancel request.')
#: Plan 4.6: an acknowledged lease that ran out.
RUNNER_LOST = N_('The runner stopped reporting.')
#: Plan 4.6: a lease nobody acknowledged; the job waits for the next runner.
RUNNER_NOT_ACKNOWLEDGED = N_('No runner confirmed that it started this scan; it waits for a runner again.')
#: Plan 4.6: a job no runner took before its deadline.
RUNNER_QUEUE_EXPIRED = N_('No runner took this scan before its deadline.')

#: The answer headers (plan 4.1, 4.2), named in `runner_protocol`: the installation's feed mode on every answer of a
#: request with a valid token, and the contract range when the runner's is outside it.
FEED_MODE_HEADER = protocol.HEADER_FEED_MODE
CONTRACT_HEADER = protocol.HEADER_CONTRACT_RANGE

ACTION_LEASED = 'manual_scan_leased'
ACTION_REGISTERED = 'scan_runner_registered'
ACTOR_NAME = 'scan_runner'
TARGET_JOB = 'manual_scan_job'

#: `system_id` (plan 4.1): the runner process's own id, 1 to 64 characters.
SYSTEM_ID_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$')

#: The reasons a request ends without a job (for the caller's log and the tests; never shown to a person).
NO_JOB_REASONS = ('paused', 'contract', 'disabled', 'direct_mode', 'licence', 'no_candidate', 'concurrency_limit')

_RACE_REASON = 'lease held by another worker'
_LIMIT_REASON = 'concurrency limit reached'
_DISABLED_REASON = 'manual scanning is disabled'


@dataclass
class LeaseAnswer:
    """What `request_job` decided: `status` 201 (with `body`, the job answer), 204 or 409, the headers, and a reason."""
    status: int
    reason: str
    headers: dict
    job_id: object = None
    #: The job answer of plan 4.3. Holds secrets: kept out of the repr, so logging the object never prints them.
    body: object = field(default=None, repr=False)


def contract_range():
    """(lowest, highest) runner contract this dashboard answers (plan 4.10: the current one and the one before)."""
    current = protocol.CONTRACT
    return max(1, current - 1), current


def contract_supported(contract):
    low, high = contract_range()
    return isinstance(contract, int) and not isinstance(contract, bool) and low <= contract <= high


def feed_mode_flag(settings=None):
    """'1' when the installation is in intel feed mode, else '0' (plan 7.4 rule 4). Read strictly: a setting that
    cannot be read counts as on (`ManualScanSettings.feed_mode`), so a runner is never told it may download."""
    settings = settings or ms.get_settings()
    try:
        return '1' if settings.feed_mode else '0'
    except Exception:
        logger.warning('Runner lease: the feed mode could not be read; answering that it is on.', exc_info=True)
        return '1'


def valid_system_id(value):
    return isinstance(value, str) and bool(SYSTEM_ID_PATTERN.match(value))


def effective_tags(runner, info):
    """The runner's tags as routing reads them: the tags an administrator gave it, of those the tags its executor says
    it serves (`features.tags_supported`, when the runner reports it: an `in-process` runner tagged `dast` before it can
    run ZAP is not given a DAST job it would refuse), and an `in-process` runner's `build-sandbox` tag never counts
    (plan 5.2, 7.3: the build sandbox runs only as a pod)."""
    tags = set(runner.tag_list or [])
    supported = _features(info).get(protocol.FEATURE_TAGS_SUPPORTED)
    if isinstance(supported, list):
        tags &= set(supported)
    if (info or {}).get(protocol.INFO_EXECUTOR) == protocol.EXECUTOR_IN_PROCESS:
        tags.discard(scan_job_plan.TAG_BUILD_SANDBOX)
    return tags


def _features(info):
    return (info or {}).get(protocol.INFO_FEATURES) or {}


def _scanners(info):
    return set((_features(info).get(protocol.FEATURE_SCANNERS) or {}).keys())


def _volume_runner(info):
    return _features(info).get(protocol.FEATURE_SCANNER_DATA) == protocol.SCANNER_DATA_VOLUME


def runner_can_take(job, runner, info, settings=None):
    """The routing rule of plan 5.2 for one job (no scope: every runner is the installation's): tags; scanners (a runner
    lists only the scanners it can run as it is configured, so a job it would refuse for its scanner data is never
    leased to it); data mode; the volumes the runner must supply from its own configuration
    (`scan_job_plan.provided_volumes`, each one listed in `features.volumes`); and (F9) the data components the job
    reads from the runner, each announced in `features.scanner_data_updated` when the runner announces any
    (`scan_job_plan.missing_data_components`; presence only, never the time)."""
    tags = scan_job_plan.job_tags(job)
    if tags:
        if not tags <= effective_tags(runner, info):
            return False
    elif not runner.run_untagged:
        return False
    if not {task.scanner for task in job.tasks} <= _scanners(info):
        return False
    if scan_job_plan.needs_scanner_data_volume(job, settings) and not _volume_runner(info):
        return False
    supplied = _features(info).get(protocol.FEATURE_VOLUMES)
    supplied = set(supplied) if isinstance(supplied, list) else set()
    if not scan_job_plan.provided_volumes(job, settings) <= supplied:
        return False
    # F9: a runner that announces which data components it holds gets a job only when it announces every component
    # the job's scanners read from its data; one that announces none is routed as before.
    if scan_job_plan.missing_data_components(job, info, settings):
        return False
    return True


def _naive(moment):
    return ms.as_utc(moment).replace(tzinfo=None)


def _claimable(now):
    return (ManualScanJob.status.in_([ms.QUEUED, ms.FAILED]),
            ManualScanJob.cancel_requested_at.is_(None),
            or_(ManualScanJob.lease_expires_at.is_(None), ManualScanJob.lease_expires_at < _naive(now)))


def _has_task(*conditions):
    return exists().where(ManualScanTask.job_id == ManualScanJob.id, *conditions)


def _routing_conditions(runner, info):
    """Plan 5.2 in SQL, so a runner is not starved by jobs it may not take. Never stricter than `runner_can_take`."""
    tags = effective_tags(runner, info)
    scanners = sorted(_scanners(info))
    dast = ManualScanJob.kind == 'dast'
    sandbox = or_(_has_task(ManualScanTask.scanner == 'Dependency-Check'),
                  and_(_has_task(ManualScanTask.scanner == 'Trivy'),
                       ManualScanJob.config_snapshot['build_nuget_registries'].is_not(None)))
    conditions = [~_has_task(ManualScanTask.scanner.not_in(scanners))]
    if scan_job_plan.TAG_DAST not in tags:
        conditions.append(ManualScanJob.kind != 'dast')
    if scan_job_plan.TAG_BUILD_SANDBOX not in tags:
        conditions.append(~sandbox)
    if not runner.run_untagged:
        conditions.append(or_(dast, sandbox))
    if not _volume_runner(info):
        # A job frozen in feed mode is for a `volume` runner only (plan 7.4 rule 3). A snapshot without the key (or
        # with a frozen volume) is left to `runner_can_take`, which reads it as the argument builders do.
        conditions.append(or_(ManualScanJob.config_snapshot['feed_mode'].as_string().is_(None),
                              ManualScanJob.config_snapshot['feed_mode'].as_string() != 'true'))
    conditions.extend(_data_component_conditions(info))
    return conditions


def _data_component_conditions(info):
    """F9 in SQL, so a runner that lacks a component is not starved by the oldest jobs that read it (they are left out
    here, not only by `runner_can_take`). Never stricter than `scan_job_plan.missing_data_components`: a job is left
    out only when Python would leave it out too. A `cache` runner reads its data for every scanner that keeps one (and
    never announces a scanner it lacks the data of, so the `scanners` condition already does this); a `volume` runner
    only when the job froze a volume (`pvc/...`; a value Python cannot read counts as frozen there, so the SQL is the
    laxer side), and Dependency-Check only in feed mode. A NULL (no key) never leaves a job out."""
    held = scan_job_plan.announced_components(info)
    if held is None:
        return []
    lacking = sorted(scanner for scanner, components in protocol.SCANNER_DATA_COMPONENTS.items()
                     if not set(components) <= held)
    if not lacking:
        return []
    mode = scan_job_plan.runner_scanner_data(info)
    if mode == protocol.SCANNER_DATA_CACHE:
        return [~_has_task(ManualScanTask.scanner.in_(lacking))]
    if mode != protocol.SCANNER_DATA_VOLUME:
        return []
    snapshot = ManualScanJob.config_snapshot
    frozen = func.coalesce(snapshot['scanner_db_volume'].as_string().like('pvc/%'), false())
    feed = func.coalesce(snapshot['feed_mode'].as_string() == 'true', false())
    conditions = []
    mounted = [scanner for scanner in lacking if scanner in k8s.DB_SCANNERS]
    if mounted:
        conditions.append(~and_(frozen, _has_task(ManualScanTask.scanner.in_(mounted))))
    if 'Dependency-Check' in lacking:
        conditions.append(~and_(frozen, feed, _has_task(ManualScanTask.scanner == 'Dependency-Check')))
    return conditions


def candidate_ids(session, runner, info, *, now, limit=CANDIDATE_LIMIT):
    """At most `limit` job ids this runner may take, oldest first, each row locked `FOR UPDATE SKIP LOCKED` in the
    session's open transaction (a row another request holds is skipped, not waited for)."""
    if not _scanners(info):
        return []
    stmt = (select(ManualScanJob.id)
            .where(*_claimable(now), *_routing_conditions(runner, info))
            .order_by(ManualScanJob.id.asc())
            .limit(limit)
            .with_for_update(skip_locked=True, of=ManualScanJob))
    return list(session.execute(stmt).scalars())


def _lock(session, job_id, now):
    """The job, locked by this transaction and read fresh, while it is still claimable; None when another request
    holds it or it changed."""
    stmt = (select(ManualScanJob).where(ManualScanJob.id == job_id, *_claimable(now))
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True))
    return session.execute(stmt).scalars().first()


def _licence_locked(session):
    from services import licence_gate
    try:
        return licence_gate.locked(session) is not None
    except Exception:
        session.rollback()
        logger.error('Runner lease: the licence could not be read; no job is handed out.', exc_info=True)
        return True


def record_contact(runner, *, info, system_id, remote_addr, now=None):
    """`touch_contact` (it commits, so it is called before and outside a lease's transaction), and on the runner's
    first contact the audit row `scan_runner_registered` (plan 5.5). The first contact is the one write that finds
    `last_contact_at` empty; the conditional UPDATE makes it one row however many workers race."""
    first = runner.last_contact_at is None
    written = registry.touch_contact(runner, remote_addr=remote_addr, info=info, now=now)
    if first and written:
        clean = registry.sanitize_info(info) if info is not None else {}
        log_action(ACTION_REGISTERED, target_type=registry.AUDIT_TARGET, target_id=str(runner.id),
                   detail=(f"Runner '{runner.name}' made its first contact; system_id={system_id}; "
                           f"version={clean.get('version') or '-'}; executor={clean.get('executor') or '-'}; "
                           f"addr={remote_addr or '-'}"),
                   actor=system_actor(ACTOR_NAME))
    return written


def _no_job(reason, headers):
    return LeaseAnswer(status=protocol.STATUS_NO_JOB, reason=reason, headers=headers)


def request_job(runner, info, *, system_id, remote_addr, session=None, settings=None, now=None):
    """Plan 4.2: hand this runner at most one job. `info` is the sanitized info of this request; `runner` a resolved,
    not deleted runner whose contact the caller has already recorded. Returns a `LeaseAnswer`."""
    session = session or db.session
    settings = settings or ms.get_settings()
    now = now or ms._now()
    headers = {FEED_MODE_HEADER: feed_mode_flag(settings)}

    if runner.paused:
        return _no_job('paused', headers)
    if not contract_supported((info or {}).get(protocol.INFO_CONTRACT)):
        low, high = contract_range()
        headers[CONTRACT_HEADER] = f'{low}-{high}'
        return _no_job('contract', headers)
    if not settings.enabled:
        return _no_job('disabled', headers)
    if settings.dispatch_mode != ms.DISPATCH_MODE_RUNNER:
        return _no_job('direct_mode', headers)
    if _licence_locked(session):
        return _no_job('licence', headers)

    from services import scan_runner_service as runner_service
    owner = f'runner:{runner.id}:{system_id}'
    race_lost = False
    ids = candidate_ids(session, runner, info, now=now)
    for job_id in ids:
        job = _lock(session, job_id, now)
        if job is None:
            race_lost = True                        # another request holds it or took it since the selection
            continue
        if not runner_can_take(job, runner, info, settings):
            continue
        if job.status == ms.FAILED and not ms.retry_available(job):
            # The direct sweep's rule for a parked job with no attempt left, applied before any claim.
            ms.dead_letter_exhausted(session, job, now=now)
            session.commit()
            continue
        prepared = runner_service.prepare_dispatch(session, job, settings=settings, now=now, owner=owner,
                                                   k8s_client=None)
        if isinstance(prepared, dict):
            # A refusal (its side effects already committed by `prepare_dispatch`, as on the direct path) or a lost
            # claim. Anything still pending (an attempt increment after a failed `advance_to`) is discarded here: the
            # committed claim keeps the job until its lease expires, as a crash at that point would.
            session.rollback()
            reason = prepared.get('reason')
            if reason == _LIMIT_REASON:
                return _no_job('concurrency_limit', headers)
            if reason == _DISABLED_REASON:
                return _no_job('disabled', headers)
            if reason == _RACE_REASON:
                race_lost = True
            continue
        answer = _hand_over(session, prepared, runner, info, system_id=system_id, remote_addr=remote_addr,
                            settings=settings, now=now, headers=headers)
        if answer is not None:
            return answer
    if race_lost:
        return LeaseAnswer(status=protocol.STATUS_LEASE_RACE, reason='race', headers=headers)
    return _no_job('no_candidate', headers)


def _hand_over(session, prepared, runner, info, *, system_id, remote_addr, settings, now, headers):
    """Plan 4.2 step 6 for a prepared job: the answer and one commit, or None when the job was refused meanwhile."""
    from services import scan_runner_service as runner_service
    job = prepared.job
    try:
        _, raw_token = ms.issue_callback_credential(session, job, settings=settings, now=now, commit=False)
        body = scan_job_plan.build_plan(job, info, session=session, settings=settings, callback_token=raw_token,
                                        clone_token=prepared.clone_token,
                                        clone_auth_scheme=prepared.clone_auth_scheme,
                                        contract=(info or {}).get(protocol.INFO_CONTRACT))
    except ms.ManualScanError as exc:
        # The refusal `_submit` gives while it builds the Job: the job fails with the same sentence.
        runner_service._fail(session, job, exc, now=now)
        return None
    except Exception:
        session.rollback()
        raise

    job.runner_id = runner.id
    job.runner_system_id = system_id
    job.runner_leased_at = _naive(now)
    job.runner_state = protocol.STATE_LEASED
    job.runner_failure_reason = None
    # Part 1.4: the stage names this attempt may report (the answer's step names: container names, not secrets), and a
    # timeline of its own (the runner's stage records replace the previous attempt's).
    job.config_snapshot = dict(job.config_snapshot or {},
                               **{RUNNER_STEPS_KEY: [step[protocol.STEP_NAME]
                                                     for step in body.get(protocol.JOB_STEPS) or []]})
    job.stage_timeline = None
    job.lease_owner = f'runner:{runner.id}:{system_id}'
    # Naive UTC, the column's form (the claim's own write is aware on the shared path; observation 4 of part 1.3a).
    job.lease_expires_at = _naive(now + timedelta(seconds=RUNNER_ACK_SECONDS))
    commit_audited_transaction(
        ACTION_LEASED, target_type=TARGET_JOB, target_id=str(job.id),
        detail=(f'runner={runner.id} {runner.name} system_id={system_id} addr={remote_addr or "-"} '
                f'attempt={job.attempt}'),
        session=session, actor=system_actor(ACTOR_NAME))
    logger.info('Manual scan job %s: attempt %s leased to runner %s', job.id, job.attempt, runner.id)
    return LeaseAnswer(status=protocol.STATUS_JOB, reason='leased', headers=headers, job_id=job.id, body=body)


# -- Part 1.4: the job calls (plan 4.4, 4.5, 4.6, 4.9) ------------------------------------------------------------------

#: A stage record's exit code is stored only inside this range (a process exit code or a signal number).
_EXIT_CODE_BOUND = 2 ** 31
_IMAGE_REF = re.compile(r'^[^\s@]{1,400}@sha256:[0-9a-f]{64}$')


class JobCallRefused(Exception):
    """A job call that is not accepted. `status` and `code` make the answer (`{"error": code}`); `unknown_token` says
    the token matched no credential at all (the route counts it as an authentication failure of the address);
    `job` is the locked job when it was resolved (its answer headers apply), else None."""

    def __init__(self, status, code, *, unknown_token=False, job=None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.unknown_token = unknown_token
        self.job = job


@dataclass
class JobCallAnswer:
    """What a job call answers: the status, the headers (plan 4.1: `Job-Status`, the trace interval and, for the
    trace, `Range`) and a body (None for an empty one)."""
    status: int
    headers: dict
    body: object = None


def _forbidden(*, unknown_token=False):
    return JobCallRefused(protocol.STATUS_FORBIDDEN, protocol.ERROR_FORBIDDEN, unknown_token=unknown_token)


def job_headers(job):
    """Plan 4.1: on every answer of the state report and the trace: `Job-Status` (`canceling` once a cancel was asked
    for, plan 4.8) and the trace interval."""
    status = protocol.JOB_STATUS_CANCELING if job.cancel_requested_at is not None else protocol.JOB_STATUS_RUNNING
    return {protocol.HEADER_JOB_STATUS: status,
            protocol.HEADER_TRACE_INTERVAL: str(protocol.TRACE_UPDATE_INTERVAL_SECONDS)}


def _revoked_by_cancel(credential, job):
    """A credential revoked by the cancel request of its job (`cancel_manual_scan` revokes at the moment it records the
    request): the runner must still hear `canceling` and confirm, so its job calls keep working (plan 4.8). Its report
    upload does not: `authorize_delivery` reads the revocation as before."""
    if credential.revoked_at is None or job.cancel_requested_at is None:
        return False
    return ms.as_utc(credential.revoked_at) >= ms.as_utc(job.cancel_requested_at)


#: Part 4.4a, finding F7: the statuses the report upload of a runner's attempt can put its job in while that runner is
#: still in its last step: parked for a retry (`failed`, `ms.refresh_job_status` once every task failed) or ended at
#: once (`dead_letter`: a refused scan login, a refused API document, a project exclusion). See `_ended_by_own_upload`.
ENDED_BY_OWN_UPLOAD = frozenset({ms.FAILED, ms.DEAD_LETTER})


def _ended_by_own_upload(job, now):
    """The job of the attempt a runner holds was failed by that attempt's own report upload, and the attempt's lease
    has not run out yet (F7). The runner's trace and its final state report are then still taken, so a scan that fails
    within seconds keeps its log; nothing else changes (`update_job`, `append_trace`).

    Why these conditions are exactly "its own upload": every other path that parks or ends a runner's job clears
    `lease_expires_at` (the reconciliation's failed, deadline, lost-lease and unacknowledged branches) or follows a
    cancel request (its own rule, `_revoked_by_cancel`), and a new attempt changes `job.attempt` (the credential check
    refuses the old one). Only the stored lease counts, not the restart grace of `runner_lease_live`, and the lease is
    not renewed by these calls: the window ends at most `RUNNER_LEASE_SECONDS` after the upload (which renewed it last),
    which is also when the job may be leased again (`_claimable`)."""
    if job.status not in ENDED_BY_OWN_UPLOAD or not ms.runner_attempt(job):
        return False
    if job.cancel_requested_at is not None or job.runner_state in protocol.FINAL_STATES:
        return False
    expires = ms.as_utc(job.lease_expires_at)
    return expires is not None and expires >= now


def _revoked_by_own_end(credential, job, now):
    """A credential revoked when its job went to `dead_letter` from the attempt's own upload (F7): `apply_transition`
    revokes it with the job's end (`finished_at`), so a revocation earlier than the end is not this one."""
    if credential.revoked_at is None or job.status != ms.DEAD_LETTER or job.finished_at is None:
        return False
    if ms.as_utc(credential.revoked_at) < ms.as_utc(job.finished_at):
        return False
    return _ended_by_own_upload(job, now)


def authorize_job_call(session, job_id, raw_token, *, now):
    """`(job, credential)` for a job call with the job token `raw_token`: the job row locked for this transaction and
    read fresh. Raises `JobCallRefused` (403) for a token of another job, of an earlier attempt, expired, revoked other
    than by the cancel request or by the dead letter the attempt's own upload caused (`_revoked_by_own_end`), or of a
    job no runner was given; the same 403 whether or not the job exists."""
    if not isinstance(raw_token, str) or not raw_token.strip() or len(raw_token) > 512:
        raise _forbidden(unknown_token=True)
    target = ms.hash_callback_token(raw_token)
    credential = session.query(ManualScanCredential).filter_by(token_hash=target).first()
    if credential is None or not hmac.compare_digest(credential.token_hash, target):
        raise _forbidden(unknown_token=True)
    if credential.job_id != job_id:
        raise _forbidden()
    job = session.execute(select(ManualScanJob).where(ManualScanJob.id == job_id)
                          .with_for_update().execution_options(populate_existing=True)).scalars().first()
    if job is None:
        raise _forbidden()
    expires = ms.as_utc(credential.expires_at)
    if expires is None or expires <= now:
        raise _forbidden()
    if credential.revoked_at is not None and not _revoked_by_cancel(credential, job) \
            and not _revoked_by_own_end(credential, job, now):
        raise _forbidden()
    if credential.attempt is None or int(credential.attempt) != int(job.attempt or 0):
        raise _forbidden()
    if not ms.runner_attempt(job):
        raise _forbidden()
    return job, credential


def step_names(job):
    """The stage names the attempt a runner holds may report: the step names of its job answer (recorded at the lease),
    else every step name a job of its kind and scanners can have."""
    recorded = (job.config_snapshot or {}).get(RUNNER_STEPS_KEY) if isinstance(job.config_snapshot, dict) else None
    if isinstance(recorded, list) and recorded:
        return frozenset(name for name in recorded if isinstance(name, str))
    from services import k8s_scan_job_service as k8s
    names = {'checkout', 'uploader', k8s.BUILD_SANDBOX_CONTAINER, k8s.RUNNER_TOOLS_CONTAINER,
             k8s.ZAP_HOME_SEED_CONTAINER}
    for task in job.tasks:
        names.add(k8s.SCANNER_CONTAINER_NAMES.get(task.scanner, f'scanner-{k8s._slug(task.scanner)}'))
    return frozenset(names)


#: The statuses a runner job reaches by its own reports: the last upload's import ends the job
#: (`ms.refresh_job_status`) while its runner is still in its last step. That runner's remaining calls of the attempt
#: (its uploader's trace, its stage records, its final state) are taken, without effect on the job's status and without
#: renewing a lease; otherwise every successful scan would end with a 403 the runner reads as "the job was taken away".
ENDED_BY_REPORTS = frozenset({ms.SUCCEEDED, ms.PARTIAL_SUCCESS})


def _ended_by_reports(job):
    """The job of the attempt a runner was given ended by its reports, and that runner has not said its final state."""
    return (ms.runner_attempt(job) and job.status in ENDED_BY_REPORTS
            and job.runner_state not in protocol.FINAL_STATES)


def _accepts_job_calls(job, now):
    """`(accepted, held)`: whether the runner's job call is taken, and whether it still holds the job (lease). A job
    its reports ended (`_ended_by_reports`) or its own upload failed (`_ended_by_own_upload`, F7) is not held: its
    calls are taken without renewing the lease and without effect on the job's status."""
    held = ms.runner_holds(job)
    return held or _ended_by_reports(job) or _ended_by_own_upload(job, now), held


def _renew(job, credential, now):
    """Plan 4.6: an accepted job call acknowledges the lease (`leased` -> `running`) and moves it ahead."""
    if job.runner_state == protocol.STATE_LEASED:
        job.runner_state = protocol.STATE_RUNNING
    job.lease_expires_at = _naive(now + timedelta(seconds=RUNNER_LEASE_SECONDS))
    last = ms.as_utc(credential.last_used_at)
    if last is None or (now - last).total_seconds() > 60:
        credential.last_used_at = now


def renew_lease_on_delivery(job, *, now):
    """Plan 4.6: the report upload of a runner's attempt (endpoint 6) moves the lease ahead like the other job calls.
    Nothing for a job no runner holds. No commit: the upload's own commit takes it."""
    if ms.runner_holds(job) and job.runner_state not in protocol.FINAL_STATES:
        job.lease_expires_at = _naive(now + timedelta(seconds=RUNNER_LEASE_SECONDS))


def _stage_time(value):
    """An RFC 3339 time as the timeline stores it (`2026-12-20T10:01:50Z`, the form a pod's status has); None for
    anything else."""
    if not isinstance(value, str) or not value or len(value) > protocol.STAGE_TIME_MAX_CHARS:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00').replace('z', '+00:00'))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _stage_record(record):
    """One stage record of a state report, cleaned (plan 4.4): times parsed as RFC 3339, the exit code an integer, the
    reason masked (`redact_log`) and cut at `STAGE_REASON_MAX_CHARS`. A value of the wrong kind is dropped."""
    from services.scan_log_service import redact_log
    clean = {}
    for key in protocol.STAGE_KEYS:
        if key not in record:
            continue
        value = record[key]
        if key == 'exit_code':
            if isinstance(value, int) and not isinstance(value, bool) and -_EXIT_CODE_BOUND < value < _EXIT_CODE_BOUND:
                clean[key] = value
            elif value is None:
                clean[key] = None
        elif key == 'reason':
            text = redact_log(value)[:protocol.STAGE_REASON_MAX_CHARS] if isinstance(value, str) else ''
            clean[key] = text or None
        else:
            clean[key] = _stage_time(value)
    return clean


def _refuse_body(job, code=protocol.ERROR_INVALID_STATE):
    return JobCallRefused(protocol.STATUS_BAD_REQUEST, code, job=job)


def _read_update(job, body):
    """`(state, failure_reason, stages, images)` of a state report body, checked (400 `JobCallRefused` otherwise)."""
    state = body.get(protocol.FIELD_STATE)
    if state not in protocol.STATES:
        raise _refuse_body(job)
    reason = body.get(protocol.FIELD_FAILURE_REASON)
    if reason is not None and reason not in protocol.FAILURE_REASONS:
        raise _refuse_body(job)
    if state != protocol.STATE_FAILED:
        reason = None
    names = step_names(job)
    stages = body.get(protocol.FIELD_STAGES)
    if stages is None:
        stages = {}
    if not isinstance(stages, dict) or any(not isinstance(v, dict) for v in stages.values()):
        raise _refuse_body(job)
    if set(stages) - names:
        raise _refuse_body(job, protocol.ERROR_INVALID_STAGE)
    images = body.get(protocol.FIELD_IMAGES)
    if images is None:
        images = {}
    if not isinstance(images, dict):
        raise _refuse_body(job)
    if set(images) - names:
        raise _refuse_body(job, protocol.ERROR_INVALID_STAGE)
    images = {name: ref for name, ref in images.items()
              if isinstance(ref, str) and len(ref) <= protocol.IMAGE_REF_MAX_CHARS and _IMAGE_REF.match(ref)}
    return state, reason, {name: _stage_record(record) for name, record in stages.items()}, images


def _merge_timeline(job, stages):
    """The reported stages over the attempt's stored ones (`stage_timeline`, the pod timeline's form), and the job's and
    tasks' start times taken from them (`apply_timeline_start_times`). Returns whether the timeline changed."""
    from services.scan_log_service import apply_timeline_start_times
    if not stages:
        return False
    current = job.stage_timeline if isinstance(job.stage_timeline, dict) else {}
    merged = {name: dict(entry) for name, entry in current.items() if isinstance(entry, dict)}
    for name, record in stages.items():
        entry = merged.get(name) or {'started_at': None, 'finished_at': None, 'exit_code': None, 'reason': None}
        entry.update(record)
        merged[name] = entry
    apply_timeline_start_times(job, merged)
    if merged == current:
        return False
    job.stage_timeline = merged
    return True


def update_job(session, job_id, body, *, settings=None, now=None):
    """Plan 4.4: the state report `PUT /jobs/<id>`. `body` is the parsed JSON object (the job token in `token`).

    Order: the credential and the lock (`authorize_job_call`, 403); the body (400); the repeat rule of plan 4.9 (the
    final state already recorded, again: 200 without effect; another state after a final one: 403); a job the runner no
    longer holds (the lease was taken back, the job ended) other than one its reports ended (`ENDED_BY_REPORTS`) or its
    own upload failed while the attempt's lease stands (`_ended_by_own_upload`, F7): 403. Then, in one transaction:
    `runner_state` and `runner_failure_reason`, the stage records into `stage_timeline`, the images into the tasks
    (`scan_runner_service.record_runtime_images`), the lease renewed (only while the runner holds the job); and
    `reconcile_job` for this job, whose commit takes all of it (a decision path that returns without committing is
    committed here), except for a job its own upload failed. Returns a `JobCallAnswer`."""
    from services import scan_runner_service as runner_service
    settings = settings or ms.get_settings()
    now = now or ms._now()
    job, credential = authorize_job_call(session, job_id, body.get(protocol.FIELD_TOKEN), now=now)
    state, reason, stages, images = _read_update(job, body)
    if job.runner_state in protocol.FINAL_STATES:
        if state == job.runner_state:
            answer = JobCallAnswer(protocol.STATUS_OK, job_headers(job), {})
            session.rollback()
            return answer
        raise _forbidden()
    accepted, held = _accepts_job_calls(job, now)
    if not accepted:
        raise _forbidden()
    # F7: a job its own upload failed records what the runner says (state, stage records, images) and nothing more:
    # no reconciliation, so no status, task, slot or retry decision follows from this call.
    own_end = not held and _ended_by_own_upload(job, now)

    if held:
        _renew(job, credential, now)
    _merge_timeline(job, stages)
    if images:
        runner_service.record_runtime_images(job, images)
    if state != protocol.STATE_RUNNING:
        job.runner_state = state
        job.runner_failure_reason = reason
    job.updated_at = _naive(now)
    session.flush()
    if not own_end:
        runner_service.reconcile_job(session, job, settings=settings, now=now)
    session.commit()
    return JobCallAnswer(protocol.STATUS_OK, job_headers(job), {})


def append_trace(session, job_id, raw_token, *, stage, content_range, read_data, settings=None, now=None):
    """Plan 4.5: the trace `PATCH /jobs/<id>/trace?stage=<name>`. `read_data()` returns the body (bytes); it is called
    after the token was checked and may raise `JobCallRefused` (413).

    Order: the credential and the lock (403); a job the runner no longer holds, unless its reports ended it or its own
    upload failed it within the attempt's lease (`_ended_by_own_upload`, F7) (403); the stage name, one of the attempt's steps (400 `invalid_stage`); the body, not empty, its `Content-Range` well formed
    and as long as the body (400 `invalid_range`). Then, in one transaction: the lease acknowledged and renewed (while
    the runner holds the job), the chunk applied
    (`scan_log_service.append_runner_trace`: masked before it is stored) and one commit. The answer is 202 (appended, a
    repeat, or past the stage limit) or 416 (another offset), each with `Range: 0-<bytes held>`."""
    from services.scan_log_service import append_runner_trace
    settings = settings or ms.get_settings()
    now = now or ms._now()
    job, credential = authorize_job_call(session, job_id, raw_token, now=now)
    accepted, held = _accepts_job_calls(job, now)
    if not accepted:
        raise _forbidden()
    if not isinstance(stage, str) or stage not in step_names(job):
        raise _refuse_body(job, protocol.ERROR_INVALID_STAGE)
    try:
        data = read_data()
    except JobCallRefused as refused:
        refused.job = job                       # a 413 carries the job's answer headers too
        raise
    if not data:
        raise _refuse_body(job, protocol.ERROR_INVALID_REQUEST)
    parsed = protocol.parse_content_range(content_range)
    if parsed is None or parsed[1] - parsed[0] + 1 != len(data):
        raise _refuse_body(job, protocol.ERROR_INVALID_RANGE)

    if held:
        _renew(job, credential, now)
    outcome, received = append_runner_trace(session, job, attempt=job.attempt, stage=stage, first=parsed[0],
                                            data=data, settings=settings, secrets=[raw_token])
    headers = dict(job_headers(job), **{protocol.HEADER_RANGE: protocol.range_value(received)})
    session.commit()
    if outcome == 'mismatch':
        return JobCallAnswer(protocol.STATUS_RANGE_MISMATCH, headers,
                             {protocol.FIELD_ERROR: protocol.ERROR_RANGE_MISMATCH})
    return JobCallAnswer(protocol.STATUS_ACCEPTED, headers, None)
