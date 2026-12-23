"""
services/ai_review_jobs.py — durable queue for AI review work.

An AI review used to be a daemon thread plus a row stuck at
`verdict='pending'`. A pod restart took the thread with it and left the row
orphaned: nothing knew work had been promised, so nothing retried it and
nothing reported it missing. Every import also opened its own worker pool and
every retry click spawned its own thread, so a busy hour could put an unbounded
number of concurrent model calls in flight.

This module keeps the work in the database instead: identified, leased,
attempt-bounded, and recoverable by whichever worker is alive.

Deliberately not a new broker. The queue is a table and the claim is a
conditional UPDATE with a rowcount check — the same primitive
`ScheduledJobClaim` and the lifecycle outbox already use.
"""
import hashlib
import logging
import os
import socket
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

# Long enough for a slow model call plus a source fetch, short enough that a
# dead worker's job is picked up in the same shift.
DEFAULT_LEASE_SECONDS = 900

# Bounded, and capped. A provider that is down comes back; a job that has
# failed this many times needs a person, not more traffic.
BACKOFF_SCHEDULE = (60, 300, 1800)
MAX_ATTEMPTS = len(BACKOFF_SCHEDULE)


def live_statuses():
    """The job states that still owe an answer — the complement of terminal.

    STATUS_FAILED belongs here: it is a retryable failure waiting out its
    backoff, and _claimable() picks it up again the moment next_attempt_at
    comes due. Reading it as "finished" is what made the orphan watchdog
    resolve reviews whose job was still going to run (the last backoff is
    1800s, long enough for the review row to age past a 30-minute cutoff
    while the retry was still legitimately scheduled).

    Terminal, and therefore absent: SUCCEEDED, DEAD_LETTER, SUPERSEDED and
    MANUAL_REVIEW — none of them will run again without an explicit
    `requeue()`.

    One definition, because this set is consulted from two modules; when the
    copies drifted, one of them decided a job was finished while the queue
    still had it.
    """
    from models.dashboard import AIReviewJob
    return [AIReviewJob.STATUS_QUEUED, AIReviewJob.STATUS_RUNNING, AIReviewJob.STATUS_FAILED]

# Ceiling on concurrent model calls for the whole deployment. Configurable,
# with a safe default: the previous behaviour was one pool per import plus one
# thread per retry click, which is no ceiling at all.
CONCURRENCY_SETTING = 'AI_REVIEW_MAX_CONCURRENT_JOBS'
DEFAULT_MAX_CONCURRENT_JOBS = 6

# Fixed key for the deployment-wide capacity lock. Any constant works as long as
# every worker uses the same one; this is the low 63 bits of a hash of the name
# so it cannot collide with an unrelated advisory lock chosen by hand.
CAPACITY_LOCK_KEY = int.from_bytes(
    hashlib.sha256(b'ai_review_jobs.capacity').digest()[:8], 'big') % (2 ** 63)


@contextmanager
def capacity_gate(session):
    """Serialize slot reservation for the whole deployment, then commit.

    The old comment claimed the scalar `in_flight < cap` subquery inside the
    claim UPDATE made reservation atomic because it was "ONE statement". It does
    not. Each UPDATE takes a row lock on ITS OWN row, and two workers claiming
    two DIFFERENT jobs never contend for the same row. Under READ COMMITTED both
    evaluate the subquery against a snapshot in which the other's claim is not
    yet committed, both read one free slot, and both take it. One statement is
    not one lock.

    What is missing is something the two workers actually share. On PostgreSQL a
    transaction-scoped advisory lock is exactly that and needs no extra table:
    the first worker holds it, the second blocks until the first COMMITs, and by
    then the first claim is visible to the second's count. SQLite has a single
    writer per database, so the same ordering falls out of the engine.

    The gate owns the transaction boundary because the lock is released by the
    COMMIT — reserving inside the gate and committing outside it would give the
    lock away before the reservation was durable.
    """
    from sqlalchemy import text
    from models.dashboard import AIReviewJob

    session.execute(text('SELECT pg_advisory_xact_lock(:key)'),
                    {'key': CAPACITY_LOCK_KEY})

    try:
        yield
        session.commit()
    except Exception:
        session.rollback()
        raise


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def worker_identity():
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def max_concurrent_jobs():
    """Deployment-wide cap on in-flight AI review jobs."""
    try:
        from flask import current_app
        from services.settings_service import SettingsService
        settings = (current_app.config.get('SETTINGS_SERVICE') if current_app else None) or SettingsService()
        return max(1, int(settings.get(CONCURRENCY_SETTING, str(DEFAULT_MAX_CONCURRENT_JOBS))))
    except Exception:
        return DEFAULT_MAX_CONCURRENT_JOBS


#: Bumped when the fields below change, so old jobs are not mistaken for jobs
#: identified under the current contract.
FINGERPRINT_VERSION = 'v2'

#: Every finding attribute that reaches the model, in a fixed order. The first
#: version covered title/severity/path/line/cve/component/description only, so
#: the single most decision-relevant field — whether a fix is known to exist —
#: could change completely and produce the SAME job identity, silently reusing
#: an answer given about different evidence. Advisory and source-revision
#: context are here for the same reason.
_FINGERPRINT_FIELDS = (
    'title', 'severity', 'file_path', 'line', 'cve', 'cwe',
    'component_name', 'component_version',
    'mitigation', 'impact', 'refs', 'description',
)


def evidence_fingerprint(finding, *, prompt_version=None, model_hint=None,
                         advisory_ids=None):
    """What the model would actually be shown, reduced to a comparison key.

    Part of the job's identity: re-asking about the same decision over the same
    evidence is the same job, but the same decision over CHANGED evidence is a
    genuinely different question and deserves its own job rather than silently
    reusing the old answer.

    Deliberately hashes each field WHOLE. The first version truncated the
    description to 2000 characters, so a change past that point was invisible to
    the identity even though the model would have been shown a bounded slice
    that could well include it.
    """
    if finding is None:
        return ''
    parts = [FINGERPRINT_VERSION]
    for field in _FINGERPRINT_FIELDS:
        value = getattr(finding, field, None)
        parts.append(f"{field}={'' if value is None else value}")
    # The revision the source would be read from. A review of the same finding
    # against a different commit is a review of different code.
    test = getattr(finding, 'test', None)
    parts.append(f"commit={getattr(test, 'commit_hash', '') or ''}")
    parts.append(f"branch={getattr(test, 'branch_tag', '') or ''}")
    parts.append(f"advisories={','.join(sorted(str(a) for a in (advisory_ids or [])))}")
    parts.append(f"prompt={prompt_version or ''}")
    parts.append(f"model={model_hint or ''}")
    return hashlib.sha256("|".join(parts).encode('utf-8')).hexdigest()


def evidence_still_current(session, job_id, finding=None, **fingerprint_kwargs):
    """Is this job's evidence still what the finding actually carries?

    Checked before the outbound call and again before anything is applied. A
    fingerprint computed once at enqueue time proves nothing about the moment
    the verdict lands: between the two, a rescan can change the fix evidence,
    the component version or the scanned commit, and a verdict formed on the old
    picture would then be applied to the new one.

    Returns True only for a job whose stored fingerprint still matches. A job or
    finding that has gone away is not current.
    """
    from models.dashboard import AIReviewJob
    from models.native import NativeFinding

    job = session.get(AIReviewJob, job_id) if job_id is not None else None
    if job is None:
        return False
    if finding is None:
        finding = session.get(NativeFinding, job.finding_id)
    if finding is None:
        return False
    if not job.evidence_fingerprint:
        # A job recorded before the identity carried evidence. Unknown, and
        # unknown is not "still current".
        return False
    return job.evidence_fingerprint == evidence_fingerprint(finding, **fingerprint_kwargs)


def enqueue(session, *, finding_id, flow, review_id=None, decision_ref='',
            evidence_fingerprint='', user_email=None, user_name=None, user_note='',
            is_sec_admin=False, prompt_version=None, model_hint=None, commit=True):
    """Record the work durably. Returns (job, created).

    The identity is (finding, flow, decision_ref, evidence_fingerprint): asking
    the same question twice yields one job, while a NEW decision on the same
    finding is a different job rather than something that overwrites the old
    one's row.
    """
    from models.dashboard import AIReviewJob

    existing = (session.query(AIReviewJob)
                .filter_by(finding_id=finding_id, flow=flow,
                           decision_ref=decision_ref or '',
                           evidence_fingerprint=evidence_fingerprint or '')
                .first())
    if existing is not None:
        # Re-queueing a job that already finished is an explicit act; see
        # `requeue`. Here it simply means "already known".
        return existing, False

    job = AIReviewJob(
        finding_id=finding_id, flow=flow, review_id=review_id,
        decision_ref=decision_ref or '', evidence_fingerprint=evidence_fingerprint or '',
        user_email=user_email, user_name=user_name, user_note=user_note or '',
        is_sec_admin=bool(is_sec_admin), prompt_version=prompt_version, model_hint=model_hint,
        status=AIReviewJob.STATUS_QUEUED, attempts=0, next_attempt_at=_now(),
    )
    session.add(job)
    if commit:
        session.commit()
    return job, True


def supersede_open_jobs(session, finding_id, flow, *, keep_job_id=None, reason='a newer decision replaced it'):
    """Mark this finding's other open jobs for the same flow as superseded.

    The old code DELETED any pending AIReview row for the finding before
    inserting its own, so a newer decision destroyed the record that an older
    review was ever asked for. Superseding keeps the audit trail: the question
    was asked, and then it stopped being the current question.
    """
    from sqlalchemy import update
    from models.dashboard import AIReviewJob

    conditions = [AIReviewJob.finding_id == finding_id,
                  AIReviewJob.flow == flow,
                  AIReviewJob.status.in_(live_statuses())]
    if keep_job_id is not None:
        conditions.append(AIReviewJob.id != keep_job_id)

    result = session.execute(
        update(AIReviewJob).where(*conditions)
        .values(status=AIReviewJob.STATUS_SUPERSEDED, updated_at=_now(),
                finished_at=_now(), last_error=reason,
                lease_owner=None, lease_expires_at=None)
    )
    session.commit()
    return result.rowcount


def _claimable(now):
    """The one definition of "this job may be picked up right now".

    Used by both the candidate SELECT and the claiming UPDATE. When those two
    drifted apart, the read decided eligibility and the write only re-checked
    the status.
    """
    from sqlalchemy import or_
    from models.dashboard import AIReviewJob

    return or_(
        AIReviewJob.status.in_([AIReviewJob.STATUS_QUEUED, AIReviewJob.STATUS_FAILED])
        & or_(AIReviewJob.next_attempt_at.is_(None), AIReviewJob.next_attempt_at <= now),
        (AIReviewJob.status == AIReviewJob.STATUS_RUNNING)
        & AIReviewJob.lease_expires_at.isnot(None)
        & (AIReviewJob.lease_expires_at <= now),
    )


def claim_batch(session, *, owner=None, limit=None, lease_seconds=DEFAULT_LEASE_SECONDS, now=None):
    """Claim due jobs, up to the deployment-wide concurrency ceiling.

    An expired lease is claimable again: a worker that died mid-review must not
    strand the job. That also means a review can run twice — the outbound call
    is re-checked against the current decision before anything is applied (see
    ai_review_service), so a duplicate run costs a model call, not a wrong
    verdict.
    """
    from sqlalchemy import update, or_, select, func
    from models.dashboard import AIReviewJob

    owner = owner or worker_identity()
    now = now or _now()

    # The ceiling belongs to the deployment and comes from SettingsService.
    # `limit` is how much of it THIS batch is willing to take, never a way to
    # raise it: `cap = ... if limit is None else limit` let any caller passing
    # limit=20 run twenty concurrent model calls against a configured cap of one.
    cap = max_concurrent_jobs()

    in_flight = (
        select(func.count())
        .select_from(AIReviewJob)
        .where(AIReviewJob.status == AIReviewJob.STATUS_RUNNING,
               or_(AIReviewJob.lease_expires_at.is_(None),
                   AIReviewJob.lease_expires_at > now))
        .scalar_subquery()
    )
    lease_until = now + timedelta(seconds=lease_seconds)
    claimed_ids = []

    # Counting free slots and taking them has to happen under one shared lock,
    # or two workers claiming two different jobs both count the same free slot.
    # See capacity_gate: the gate commits on the way out, which is what releases
    # the lock, so everything reserved here is durable before anyone else counts.
    with capacity_gate(session):
        running = (session.query(AIReviewJob)
                   .filter(AIReviewJob.status == AIReviewJob.STATUS_RUNNING,
                           or_(AIReviewJob.lease_expires_at.is_(None),
                               AIReviewJob.lease_expires_at > now))
                   .count())
        budget = max(0, cap - running)
        if limit is not None:
            budget = min(budget, max(0, int(limit)))
        if budget == 0:
            logger.info("AI Review jobs: at the concurrency ceiling (%d in flight, cap %d); "
                        "claiming nothing.", running, cap)
        else:
            candidates = (
                session.query(AIReviewJob.id)
                .filter(_claimable(now))
                .order_by(AIReviewJob.next_attempt_at.asc().nullsfirst(), AIReviewJob.id.asc())
                .limit(budget)
                .all()
            )
            for (job_id,) in candidates:
                result = session.execute(
                    update(AIReviewJob)
                    # The SAME predicate the candidate SELECT used, due time
                    # included. The write used to check only the status, so a
                    # failed job that another worker had just pushed into a
                    # backoff could still be claimed here — the read had seen it
                    # as due, and nothing rechecked that at the moment of the
                    # write.
                    .where(AIReviewJob.id == job_id,
                           _claimable(now),
                           in_flight < cap)
                    .values(status=AIReviewJob.STATUS_RUNNING, lease_owner=owner,
                            lease_expires_at=lease_until, updated_at=now)
                )
                if result.rowcount == 1:
                    claimed_ids.append(job_id)
                else:
                    # Either somebody else took this job, or the deployment
                    # filled up while we worked through the candidate list.
                    logger.debug("AI Review jobs: job #%s was not claimable (cap %d).",
                                 job_id, cap)

    return [session.get(AIReviewJob, job_id) for job_id in claimed_ids]


def claim_job(session, job_id, *, owner=None, lease_seconds=DEFAULT_LEASE_SECONDS, now=None):
    """Claim ONE known job, under the same deployment ceiling as claim_batch.

    Used by the interactive path: the caller has just enqueued a specific job
    and wants to run it now. Returns the owner string on success, None when the
    job is gone, already taken, or the deployment is at its ceiling — in which
    case the scheduled worker will pick it up, which is the point of the queue.
    """
    from sqlalchemy import update, or_, select, func
    from models.dashboard import AIReviewJob

    owner = owner or worker_identity()
    now = now or _now()
    cap = max_concurrent_jobs()
    lease_until = now + timedelta(seconds=lease_seconds)
    in_flight = (
        select(func.count())
        .select_from(AIReviewJob)
        .where(AIReviewJob.status == AIReviewJob.STATUS_RUNNING,
               or_(AIReviewJob.lease_expires_at.is_(None),
                   AIReviewJob.lease_expires_at > now))
        .scalar_subquery()
    )
    # Same shared lock as the batch claim. An interactive claim and a worker
    # batch competing for the last slot is exactly the race the gate exists for.
    with capacity_gate(session):
        result = session.execute(
            update(AIReviewJob)
            # The SAME eligibility the batch claim uses, backoff included.
            .where(AIReviewJob.id == job_id,
                   _claimable(now),
                   in_flight < cap)
            .values(status=AIReviewJob.STATUS_RUNNING, lease_owner=owner,
                    lease_expires_at=lease_until, updated_at=now)
        )
        claimed = result.rowcount == 1
    return owner if claimed else None


def hold_for_mutation(session, job_id, owner, *, lease_seconds=DEFAULT_LEASE_SECONDS, now=None):
    """Re-assert the lease AS A WRITE, immediately before applying a verdict.

    Reading `lease_owner` is a SELECT and proves only what was true when it ran.
    Between that read and the mutation the lease can expire and the job be
    reclaimed, so the worker whose verdict is about to be applied is no longer
    the worker that owns the decision.

    This is an UPDATE, so it takes the job row's lock; a competing `claim_batch`
    or `claim_job` UPDATE on the same row must wait for our COMMIT. Holding it
    across the mutation gives the decision a single owner for its duration. It
    also re-stamps the lease, so a long mutation does not have the lease expire
    underneath it.

    Returns True only when the caller still legitimately holds the job: RUNNING,
    same owner, and a lease that has not expired. An expired lease is not
    authority even when nobody has reclaimed the job yet — the recovery path may
    already be treating it as abandoned.
    """
    from sqlalchemy import update
    from models.dashboard import AIReviewJob

    if job_id is None or not owner:
        return True
    now = now or _now()
    result = session.execute(
        update(AIReviewJob)
        .where(AIReviewJob.id == job_id,
               AIReviewJob.status == AIReviewJob.STATUS_RUNNING,
               AIReviewJob.lease_owner == owner,
               AIReviewJob.lease_expires_at.isnot(None),
               AIReviewJob.lease_expires_at > now)
        .values(lease_expires_at=now + timedelta(seconds=lease_seconds), updated_at=now)
    )
    return result.rowcount == 1


def _finish(session, job_id, status, *, owner=None, error=None, now=None, commit=True):
    """Finish a RUNNING job (this owner's, when one is named). Returns whether it matched.

    `commit=False` leaves the commit to the caller, so the job's end and the review row it owns are written in one
    transaction (AI-MISSING-ROWS-01): the caller commits when this matched and rolls back when it did not."""
    from sqlalchemy import update
    from models.dashboard import AIReviewJob

    now = now or _now()
    conditions = [AIReviewJob.id == job_id, AIReviewJob.status == AIReviewJob.STATUS_RUNNING]
    if owner is not None:
        conditions.append(AIReviewJob.lease_owner == owner)
    result = session.execute(
        update(AIReviewJob).where(*conditions)
        .values(status=status, finished_at=now, updated_at=now,
                lease_owner=None, lease_expires_at=None,
                last_error=(str(error)[:2000] if error else None))
    )
    if commit:
        session.commit()
    return result.rowcount == 1


def mark_succeeded(session, job_id, *, owner=None, now=None, commit=True):
    from models.dashboard import AIReviewJob
    return _finish(session, job_id, AIReviewJob.STATUS_SUCCEEDED, owner=owner, now=now, commit=commit)


def mark_manual_review(session, job_id, *, owner=None, reason=None, now=None, commit=True):
    """Terminal by RESULT, not by failure.

    A truncated or under-evidenced response is a real answer: it says the
    evidence cannot settle the question. Retrying it automatically just spends
    money to be told the same thing, so it ends here and a person can retry it
    explicitly if they think something has changed.
    """
    from models.dashboard import AIReviewJob
    return _finish(session, job_id, AIReviewJob.STATUS_MANUAL_REVIEW,
                   owner=owner, error=reason, now=now, commit=commit)


def mark_failed(session, job_id, error, *, owner=None, now=None):
    """A retryable failure: provider outage, timeout, transient error.

    Returns the resulting status, or None if this worker no longer owned it.
    """
    from sqlalchemy import update
    from models.dashboard import AIReviewJob

    now = now or _now()
    job = session.get(AIReviewJob, job_id)
    if job is None:
        return None

    attempts = (job.attempts or 0) + 1
    if attempts >= MAX_ATTEMPTS:
        status, next_at = AIReviewJob.STATUS_DEAD_LETTER, None
    else:
        status = AIReviewJob.STATUS_FAILED
        next_at = now + timedelta(seconds=BACKOFF_SCHEDULE[min(attempts, MAX_ATTEMPTS - 1)])

    conditions = [AIReviewJob.id == job_id, AIReviewJob.status == AIReviewJob.STATUS_RUNNING]
    if owner is not None:
        conditions.append(AIReviewJob.lease_owner == owner)
    result = session.execute(
        update(AIReviewJob).where(*conditions)
        .values(status=status, attempts=attempts, next_attempt_at=next_at,
                last_error=str(error)[:2000], updated_at=now,
                finished_at=(now if next_at is None else None),
                lease_owner=None, lease_expires_at=None)
    )
    session.commit()
    if result.rowcount != 1:
        return None
    if status == AIReviewJob.STATUS_DEAD_LETTER:
        logger.error("AI Review jobs: giving up on job #%s for finding #%s after %d attempts: %s",
                     job_id, job.finding_id, attempts, error)
    return status


def reopen_review_for_retry(session, job, *, now=None):
    """Put this job's own review row back to 'pending' for a retry attempt.

    A failed model call resolves the job's pending AIReview row to 'failed'
    (`_mark_review_failed`, so the page stops spinning) and then `mark_failed`
    schedules the retry. The reviewer refuses to run unless its row is still
    'pending' (`_still_owns_pending_review`), so without this step the retry
    would be skipped before any provider call, counted as a success and the
    dead letter could never be reached.

    Conditional UPDATE: only a row that is still 'failed' and is this job's own
    (id, finding, flow and, when the job names one, decision) is touched. A row
    that moved on (a newer decision, a verdict, a licence stop) is left alone,
    and so is a finding that already has another pending row for the flow.

    Returns True when a row was moved back to pending.
    """
    from sqlalchemy import update
    from models.dashboard import AIReview

    if job is None or not job.review_id or not (job.attempts or 0) > 0:
        return False

    other_pending = (session.query(AIReview.id)
                     .filter(AIReview.finding_id == job.finding_id,
                             AIReview.status_type == job.flow,
                             AIReview.verdict == 'pending',
                             AIReview.id != job.review_id)
                     .first())
    if other_pending is not None:
        return False

    conditions = [AIReview.id == job.review_id,
                  AIReview.finding_id == job.finding_id,
                  AIReview.status_type == job.flow,
                  AIReview.verdict == 'failed']
    if job.decision_ref:
        conditions.append(AIReview.decision_ref == job.decision_ref)
    result = session.execute(
        update(AIReview).where(*conditions)
        .values(verdict='pending', reasoning='AI Review retry in progress...')
    )
    session.commit()
    return result.rowcount == 1


def requeue(session, job_id, *, now=None):
    """Explicit, human-initiated retry of a terminal job.

    Covers both the dead letter (the cause was fixed) and the manual-review
    result (something about the evidence changed). Never automatic — that is
    the whole point of those two states.
    """
    from sqlalchemy import update
    from models.dashboard import AIReviewJob

    now = now or _now()
    result = session.execute(
        update(AIReviewJob)
        .where(AIReviewJob.id == job_id,
               AIReviewJob.status.in_([AIReviewJob.STATUS_DEAD_LETTER,
                                       AIReviewJob.STATUS_MANUAL_REVIEW]))
        .values(status=AIReviewJob.STATUS_QUEUED, attempts=0, next_attempt_at=now,
                updated_at=now, finished_at=None, last_error=None)
    )
    session.commit()
    return result.rowcount == 1


def requeue_stopped(session, job_id, *, now=None):
    """Queue again a succeeded job whose run was stopped before anything was asked (AI-REASK-01-F1).

    A run the licence's AI review limit or the AI gateway's pause stopped ends 'skipped', so `run_job` files the job
    as succeeded although its row still owes an answer. The catch-up sweep decides that
    (`ai_review_service._sweep_requeues_finished_job`) and calls this; nothing else does. Conditional on SUCCEEDED, so
    a job that moved on in between is left alone. Does not commit: the sweep commits its whole tick.

    Returns True when the job was queued again.
    """
    from sqlalchemy import update
    from models.dashboard import AIReviewJob

    now = now or _now()
    result = session.execute(
        update(AIReviewJob)
        .where(AIReviewJob.id == job_id, AIReviewJob.status == AIReviewJob.STATUS_SUCCEEDED)
        .values(status=AIReviewJob.STATUS_QUEUED, attempts=0, next_attempt_at=now,
                updated_at=now, finished_at=None, last_error=None,
                lease_owner=None, lease_expires_at=None)
    )
    return result.rowcount == 1


#: "Not given": `reopen_for_new_question` keeps the stored value of a context field its caller did not name.
_KEEP = object()


def reopen_for_new_question(session, job_id, *, review_id, user_email=_KEEP, user_name=_KEEP,
                            user_note=_KEEP, is_sec_admin=_KEEP, now=None):
    """Re-point a known job at a freshly asked question, and make it runnable.

    `enqueue` keys a job on (finding, flow, decision_ref, evidence_fingerprint).
    When a person asks for a review of the same decision a second time without
    the evidence having changed, all four match, so enqueue returns the existing
    job rather than creating one. The caller has meanwhile written a new pending
    AIReview row, and the job it gets back is usually terminal, so dispatching
    it does nothing: the claim refuses a job that is not queued. The new row
    then sits on "AI Review is evaluating context..." forever, which is what a
    re-review request looked like from the UI.

    Three things have to happen for the re-ask to actually run:

    - the job's `review_id` must move to the new row, because that is the row
      the worker writes its verdict into.
    - the question's own context (the note, who asked, the sec_admin
      exemption) must replace the stored one. The note is part of the prompt
      and the exemption decides whether a flagged verdict may revert. Keeping
      the old ones judged the earlier question again and filed the answer on
      the new row (AI-REASK-01, finding 236792: a second false positive with a
      new justification was judged on the first one's justification, the
      cached answer came back word for word and the finding was reverted).
      A false-positive decision has its own `decision_ref` (`fp:<bundle id>`),
      so a NEW decision is a new job; this covers the same decision asked again
      with different words. A field the caller does not name keeps its stored
      value.
    - a job in a terminal state must go back to queued. `requeue` covers the
      dead letter and the manual-review result; a re-ask also legitimately
      reaches a succeeded or superseded job, and a person asking again IS the
      explicit act those states are waiting for.

    A job that is still queued only needs the rebinding. One that is RUNNING is
    left in flight, because resetting a leased job would race its worker. Its
    run carries the question it started with (its own review row, note and
    exemption), so its answer cannot land on the new row: that row was not the
    one it owns. `run_job` sees the rebinding when the run ends and puts the job
    back to queued instead of finishing it (`requeue_after_reask`), so the new
    question runs next, with its own context.

    Returns True when the caller should dispatch.
    """
    from models.dashboard import AIReviewJob

    now = now or _now()
    job = session.get(AIReviewJob, job_id)
    if job is None:
        return False

    job.review_id = review_id
    if user_email is not _KEEP:
        job.user_email = user_email
    if user_name is not _KEEP:
        job.user_name = user_name
    if user_note is not _KEEP:
        job.user_note = user_note or ''
    if is_sec_admin is not _KEEP:
        job.is_sec_admin = bool(is_sec_admin)
    job.updated_at = now

    if job.status == AIReviewJob.STATUS_RUNNING:
        session.commit()
        return False

    if job.status != AIReviewJob.STATUS_QUEUED:
        job.status = AIReviewJob.STATUS_QUEUED
        job.attempts = 0
        job.next_attempt_at = now
        job.finished_at = None
        job.last_error = None

    session.commit()
    return True


def requeue_after_reask(session, job_id, *, owner, ran_for_review_id, now=None):
    """A run ended after its job was re-pointed at a newer question: queue the job again instead of finishing it.

    `reopen_for_new_question` leaves a RUNNING job in flight and only rebinds it. The run that was in flight answered
    the question it was dispatched for (`ran_for_review_id`); the job now names another review row and the context
    that row was asked with, and nobody has run that yet. Finishing the job (succeeded, failed, manual review) would
    leave the new row pending until the watchdog failed it.

    Conditional on this worker still holding the lease and the job still naming another row, so a reclaimed job is
    left to its new owner. The in-flight run may have resolved the new row to 'failed' (`_mark_review_failed` takes the
    finding's pending row of the flow); it is moved back to pending, because that failure was the old question's.

    Returns True when the job was queued again.
    """
    from sqlalchemy import update
    from models.dashboard import AIReview, AIReviewJob

    now = now or _now()
    result = session.execute(
        update(AIReviewJob)
        .where(AIReviewJob.id == job_id,
               AIReviewJob.lease_owner == owner,
               AIReviewJob.status == AIReviewJob.STATUS_RUNNING,
               AIReviewJob.review_id.isnot(None),
               AIReviewJob.review_id != ran_for_review_id)
        .values(status=AIReviewJob.STATUS_QUEUED, attempts=0, next_attempt_at=now,
                updated_at=now, finished_at=None, last_error=None,
                lease_owner=None, lease_expires_at=None)
        .returning(AIReviewJob.review_id, AIReviewJob.finding_id, AIReviewJob.flow)
    )
    row = result.first()
    if row is None:
        session.commit()
        return False
    review_id, finding_id, flow = row
    session.execute(
        update(AIReview)
        .where(AIReview.id == review_id, AIReview.finding_id == finding_id,
               AIReview.status_type == flow, AIReview.verdict == 'failed')
        .values(verdict='pending', reasoning='AI Review is evaluating context...')
    )
    session.commit()
    return True


def escalate_stale_jobs(session, *, older_than_days=3, now=None):
    """Send unresolved work outside the catch-up window to the manual backlog.

    The sweep only discovers findings from the last three days, so anything
    still unresolved past that boundary would otherwise sit queued forever with
    nobody looking. Moving it to a terminal, visible state is the honest
    outcome: it is a backlog item, not an in-flight job.
    """
    from sqlalchemy import update
    from models.dashboard import AIReviewJob

    now = now or _now()
    cutoff = now - timedelta(days=older_than_days)
    result = session.execute(
        update(AIReviewJob)
        .where(AIReviewJob.status.in_([AIReviewJob.STATUS_QUEUED, AIReviewJob.STATUS_FAILED]),
               AIReviewJob.created_at < cutoff)
        .values(status=AIReviewJob.STATUS_MANUAL_REVIEW, updated_at=now, finished_at=now,
                last_error=f"unresolved for more than {older_than_days} days; "
                           f"moved to the manual backlog",
                lease_owner=None, lease_expires_at=None)
    )
    session.commit()
    if result.rowcount:
        logger.info("AI Review jobs: escalated %d job(s) older than %d days to manual review.",
                    result.rowcount, older_than_days)
    return result.rowcount


def job_stats(session):
    from sqlalchemy import func
    from models.dashboard import AIReviewJob
    rows = (session.query(AIReviewJob.status, func.count(AIReviewJob.id))
            .group_by(AIReviewJob.status).all())
    return {status: count for status, count in rows}
