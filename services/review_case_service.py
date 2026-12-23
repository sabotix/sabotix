"""
services/review_case_service.py — the manual review queue.

Several kinds of work needed a person and reached nobody:

- an AI review that came back ``needs_review`` was written to a row that no
  list, filter or notification ever surfaced;
- an AI review job that exhausted its retries sat in ``dead_letter`` with no
  queue in front of it;
- ``NativeFalsePositive.review_date`` was described in the model as an "optional
  re-review reminder" and reminded no one: the only code that read it was an
  ``is_under_review`` property nothing called, whose logic was backwards
  anyway (it returned True while the date was still in the *future*);
- a verification made against evidence that has since been replaced stayed
  silently true;
- ``NativeFinding.under_review`` was a boolean no code path ever set to True,
  so ``FindingsService``'s "needs triage" filter matched on a column that was
  always False.

A review case is that work made explicit and addressable: a finding, a reason, a
scope, an owner, a due date, and a resolution. `under_review` is now *derived*
from open cases rather than being an independent flag, which is what stops it
drifting out of agreement with the queue again.

Idempotency is by ``case_key``. The same condition seen on ten sweeps is one
case; a materially different condition (a new review date, a new evidence
fingerprint) produces a different key and therefore a new case, so resolving one
does not suppress the next.
"""
import logging
from datetime import date, datetime, timezone
from typing import Iterable, Optional

from flask_babel import lazy_gettext
from sqlalchemy import func, update
from sqlalchemy.orm import selectinload

logger = logging.getLogger(__name__)

# Re-exported so callers do not have to import the model for a constant.
TYPE_NEEDS_REVIEW = 'ai_needs_review'
TYPE_AI_FAILED = 'ai_failed'
TYPE_FP_REVIEW_DUE = 'fp_review_due'
TYPE_STALE_VERIFICATION = 'stale_verification'
TYPE_MISSING_SOURCE = 'missing_source'
TYPE_RA_REVALIDATION_DUE = 'ra_revalidation_due'
# Lifecycle-15: an Auto-RA's evidence has gone stale and the registry cannot
# refresh it — a person must decide with fresh information.
TYPE_NO_FIX_STALE_EVIDENCE = 'no_fix_stale_evidence'
# NOFIX-REV-01-F2: the automatic no-fix check could not decide a finding by the time its retries reached the backoff cap.
TYPE_NO_FIX_UNDECIDED = 'no_fix_undecided'
# SBOM-01 (K12): an Inventory Watch finding that two runs of a scanner reading
# its ecosystem did not confirm -- a person decides whether it stands
# (services/inventory_match_service.py).
TYPE_INVENTORY_UNCONFIRMED = 'inventory_unconfirmed'

CASE_TYPES = (
    TYPE_NEEDS_REVIEW, TYPE_AI_FAILED, TYPE_FP_REVIEW_DUE,
    TYPE_STALE_VERIFICATION, TYPE_MISSING_SOURCE, TYPE_RA_REVALIDATION_DUE,
    TYPE_NO_FIX_STALE_EVIDENCE, TYPE_INVENTORY_UNCONFIRMED, TYPE_NO_FIX_UNDECIDED,
)

#: Shown on /review-queue and on an audit row's detail (I18N-06); the stored value is the key.
CASE_TYPE_LABELS = {
    TYPE_NEEDS_REVIEW: lazy_gettext('AI could not decide'),
    TYPE_AI_FAILED: lazy_gettext('AI review failed'),
    TYPE_FP_REVIEW_DUE: lazy_gettext('False positive re-review due'),
    TYPE_STALE_VERIFICATION: lazy_gettext('Verification evidence changed'),
    TYPE_MISSING_SOURCE: lazy_gettext('Reviewed without source'),
    TYPE_RA_REVALIDATION_DUE: lazy_gettext('Risk acceptance needs revalidation'),
    TYPE_NO_FIX_STALE_EVIDENCE: lazy_gettext('Awaiting-fix evidence is stale'),
    TYPE_NO_FIX_UNDECIDED: lazy_gettext('Awaiting-fix check could not decide'),
    TYPE_INVENTORY_UNCONFIRMED: lazy_gettext('Inventory Watch finding not confirmed by the scanner'),
}

# How long an opened case gets before it is overdue, per type. A due date is
# what makes a queue a queue rather than a list.
DEFAULT_DUE_DAYS = {
    TYPE_NEEDS_REVIEW: 14,
    TYPE_AI_FAILED: 7,
    TYPE_STALE_VERIFICATION: 30,
    TYPE_MISSING_SOURCE: 14,
    TYPE_RA_REVALIDATION_DUE: 7,
    TYPE_NO_FIX_STALE_EVIDENCE: 7,
    TYPE_NO_FIX_UNDECIDED: 14,
    TYPE_INVENTORY_UNCONFIRMED: 14,
}


class ReviewCaseError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def product_id_for_finding(session, finding) -> Optional[int]:
    """The project a finding belongs to, via environment — never via engagement."""
    test = getattr(finding, 'test', None)
    environment = getattr(test, 'environment', None)
    return getattr(environment, 'product_id', None)


def build_case_key(case_type, finding_id, source_ref=None) -> str:
    """Stable address for a case. Same condition → same key → one case."""
    return f"{case_type}:{int(finding_id)}:{source_ref or ''}"


def fp_review_source_ref(bundle_id, review_date) -> str:
    """The one `source_ref` of a false-positive re-review case: the decision and its date.

    The mark path (`finding_state_service`) and the nightly sweep both use it, so the
    same decision on the same date is one case whichever of them sees it first.
    """
    return f"fp:{int(bundle_id)}:{review_date.isoformat()}"


def legacy_fp_review_source_ref(review_date) -> str:
    """The date-only `source_ref` the mark path used before `fp_review_source_ref`.

    Cases stored under it are not rewritten; the sweep recognises them so a decision
    that already has one is not given a second case on its due day.
    """
    return review_date.isoformat()


def open_case(session, finding_id, case_type, reason, *, detail=None, source_ref=None,
              owner_id=None, due_date=None, product_id=None, commit=False):
    """Open (or refresh) the case for one condition. Idempotent on its key.

    Returns the case. An already-open case has its reason/detail refreshed and
    its owner filled in if it had none — it is not duplicated and its due date is
    not pushed back, because the clock started when the condition first appeared.

    A case whose key was already resolved is NOT reopened: the condition it
    described was dealt with. A genuinely recurring condition carries a
    different `source_ref` and therefore a different key.

    Stages into the caller's transaction by default so a case can be opened in
    the same commit as the decision that caused it.
    """
    from models.native import NativeFinding, NativeReviewCase

    if case_type not in CASE_TYPES:
        raise ReviewCaseError(f"Unknown review case type '{case_type}'.")

    finding = session.get(NativeFinding, finding_id)
    if finding is None:
        raise ReviewCaseError(f"Finding #{finding_id} does not exist.")

    key = build_case_key(case_type, finding_id, source_ref)
    existing = session.query(NativeReviewCase).filter(NativeReviewCase.case_key == key).first()
    if existing is not None:
        if existing.is_open:
            existing.reason = reason or existing.reason
            if detail:
                existing.detail = detail
            if owner_id and not existing.owner_id:
                existing.owner_id = owner_id
            existing.updated_at = _now()
            session.add(existing)
            if commit:
                session.commit()
        return existing

    if due_date is None:
        days = DEFAULT_DUE_DAYS.get(case_type)
        if days is not None:
            from datetime import timedelta
            due_date = date.today() + timedelta(days=days)

    values = {
        'finding_id': finding_id,
        'product_id': (product_id if product_id is not None
                       else product_id_for_finding(session, finding)),
        'case_type': case_type,
        'case_key': key,
        'reason': reason or '',
        'detail': detail,
        'source_ref': source_ref,
        'owner_id': owner_id,
        'due_date': due_date,
        'status': NativeReviewCase.STATUS_OPEN,
        'created_at': _now(),
    }
    # INSERT ... ON CONFLICT DO NOTHING on the unique `case_key`.
    #
    # Query-then-insert is not idempotent under concurrency, and cases are
    # opened from more than one place: the scheduled sweeps AND the AI review
    # path, in different processes. Two of them reaching the same condition at
    # once would otherwise raise IntegrityError and fail whichever caller lost —
    # for the AI path, that means failing a review because a queue row already
    # existed.
    session.execute(_insert_case_ignoring_conflicts(session, values))
    case = (session.query(NativeReviewCase)
            .filter(NativeReviewCase.case_key == key).first())
    _apply_under_review(session, finding, True)
    if commit:
        session.commit()
    logger.info("Review case opened: %s for finding #%s", key, finding_id)
    return case


def _insert_case_ignoring_conflicts(session, values):
    """An INSERT that treats an existing case as already opened."""
    from models.native import NativeReviewCase

    from sqlalchemy.dialects.postgresql import insert as _insert
    return _insert(NativeReviewCase).values(values).on_conflict_do_nothing(
        index_elements=['case_key'])


def resolve_case(session, case_id, *, resolution, actor_id=None, actor=None,
                 status=None, commit=False):
    """Close one case with a stated resolution, and re-derive `under_review`.

    Returns the case, or None when it does not exist or was already closed —
    resolving twice is not an error, it just does nothing the second time.
    """
    from models.native import NativeFinding, NativeReviewCase

    case = session.get(NativeReviewCase, case_id)
    if case is None or not case.is_open:
        return None
    target = status or NativeReviewCase.STATUS_RESOLVED
    if target not in (NativeReviewCase.STATUS_RESOLVED, NativeReviewCase.STATUS_DISMISSED):
        from flask_babel import gettext
        raise ReviewCaseError(gettext("'%(status)s' is not a closing status.", status=target))

    now = _now()
    # A conditional UPDATE that still requires the case to be OPEN, so two
    # people closing the same case at once produce one winner and one "already
    # closed" — read/modify/write would have let the second silently overwrite
    # the first person's resolution and actor.
    result = session.execute(
        update(NativeReviewCase)
        .where(NativeReviewCase.id == case_id,
               NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES))
        .values(status=target, resolution=resolution, resolved_by_id=actor_id,
                resolved_at=now, updated_at=now)
    )
    if result.rowcount != 1:
        return None
    session.expire(case)

    # The audit entry belongs to the same transaction as the closure. Written
    # afterwards, a crash between them leaves a case closed with no record of
    # who closed it or why.
    try:
        from utils.audit import log_action, system_actor
        audit_actor = actor or system_actor('Review case automation')
        audit_entry = log_action(
            'review_case_resolved', target_type='review_case', target_id=case_id,
            detail=(f"{target}: {resolution}" if resolution else target),
            session=session, commit=False, actor=audit_actor)
        # These reads can autoflush the staged audit INSERT. Keep them inside
        # the owned transaction's rollback boundary, not just commit() itself.
        finding = session.get(NativeFinding, case.finding_id)
        if finding is not None:
            _apply_under_review(session, finding, has_open_cases(session, case.finding_id))
        if commit:
            session.commit()
    except Exception as exc:
        # The closure and its audit entry are one fact, not two. Swallowing the
        # audit failure here left a case marked resolved — by nobody, for no
        # stated reason — and a log line is not an audit record: it is not
        # queryable, not attributable and not retained on the same terms. So the
        # whole thing fails, and the case stays open for a retry.
        logger.error("Review case %s not closed: its audit entry failed: %s", case_id, exc)
        if commit:
            session.rollback()
        raise

    if commit:
        from utils.audit import forward_audit
        forward_audit(audit_entry)
    # With commit=False the surrounding transaction owns both commit and
    # post-commit delivery. AUDIT-05 replaces this hand-off with a durable
    # outbox; forwarding before that outer commit would publish a rolled-back
    # decision.
    return case


def _case_exists(session, case_type, finding_id, source_ref=None) -> bool:
    from models.native import NativeReviewCase
    key = build_case_key(case_type, finding_id, source_ref)
    return session.query(NativeReviewCase.id).filter(
        NativeReviewCase.case_key == key).first() is not None


def fp_review_case_exists(session, finding_id, bundle_id, review_date) -> bool:
    """Whether the decision already has its re-review case, under either key format."""
    return (_case_exists(session, TYPE_FP_REVIEW_DUE, finding_id,
                         fp_review_source_ref(bundle_id, review_date))
            or legacy_fp_review_case_exists(session, finding_id, review_date))


def legacy_fp_review_case_exists(session, finding_id, review_date) -> bool:
    """Whether a case stored under the old date-only key exists for the finding and date."""
    return _case_exists(session, TYPE_FP_REVIEW_DUE, finding_id,
                        legacy_fp_review_source_ref(review_date))


def assign_case(session, case_id, *, owner_id, actor=None, due_date=None, commit=False):
    """Give one case an owner (and optionally a due date).

    A queue without assignment is a list. Only FP-sourced cases inherited an
    owner, so "Assigned to me" was empty for almost every kind of work — the
    case existed and still reached nobody in particular.

    Authorization belongs to the caller, against the case's OWN product; this
    only records the decision and audits it.
    """
    from models.native import NativeReviewCase

    case = session.get(NativeReviewCase, case_id)
    if case is None:
        return None
    if not case.is_open:
        from flask_babel import gettext
        raise ReviewCaseError(gettext('A closed case cannot be reassigned.'))

    previous = case.owner_id
    case.owner_id = owner_id
    if due_date is not None:
        case.due_date = due_date
    case.updated_at = _now()
    session.add(case)

    try:
        from utils.audit import log_action, system_actor
        audit_actor = actor or system_actor('Review case automation')
        audit_entry = log_action(
            'review_case_assigned', target_type='review_case', target_id=case_id,
            detail=(f"owner {previous or 'unassigned'} → {owner_id or 'unassigned'}"
                    + (f", due {due_date}" if due_date else '')),
            session=session, commit=False, actor=audit_actor)
    except Exception as exc:
        # Same contract as resolve_case: who a case was handed to is exactly the
        # kind of fact the audit trail exists for, so an assignment that cannot
        # be recorded does not happen.
        logger.error("Review case %s not reassigned: its audit entry failed: %s", case_id, exc)
        if commit:
            session.rollback()
        raise

    if commit:
        try:
            session.commit()
        except Exception:
            session.rollback()
            raise
        from utils.audit import forward_audit
        forward_audit(audit_entry)
    return case


def legacy_actor_evidence(session, audit_entry):
    """Return attributable evidence for an old anonymous review-case event.

    This is deliberately read-only and conservative. A resolved case may name
    a NativeAppUser in ``resolved_by_id``; that supports displaying the native
    user's stored name/email with its source, but it does not establish the
    user's historical dashboard role. Assignment cases have no equivalent
    stored actor and therefore return no evidence.
    """
    from models.native import NativeReviewCase

    if (getattr(audit_entry, 'action', None) != 'review_case_resolved'
            or getattr(audit_entry, 'actor_type', 'anonymous') != 'anonymous'
            or not getattr(audit_entry, 'target_id', None)):
        return None
    try:
        case_id = int(audit_entry.target_id)
    except (TypeError, ValueError):
        return None
    case = session.get(NativeReviewCase, case_id)
    user = getattr(case, 'resolved_by', None) if case is not None else None
    if user is None:
        return None
    full_name = ' '.join(filter(None, (
        getattr(user, 'first_name', None), getattr(user, 'last_name', None))))
    return {
        'source': 'review_case.resolved_by_id',
        'name': full_name or getattr(user, 'username', None) or getattr(user, 'email', None),
        'email': getattr(user, 'email', None),
        'role': None,
    }


def supersede_cases(session, finding_id, case_type, *, keep_source_ref=None,
                    reason='the condition this case described no longer applies',
                    commit=False):
    """Close cases whose condition has been overtaken by a newer one.

    A verification re-made against new evidence, or a job requeued and finished,
    leaves its old case describing something that is no longer true. Left open it
    is noise in a queue people are meant to trust, and closing it silently loses
    the fact that it was ever raised — so it is DISMISSED with a stated reason,
    not deleted.
    """
    from models.native import NativeFinding, NativeReviewCase

    conditions = [NativeReviewCase.finding_id == finding_id,
                  NativeReviewCase.case_type == case_type,
                  NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES)]
    if keep_source_ref is not None:
        conditions.append(NativeReviewCase.source_ref != keep_source_ref)

    now = _now()
    result = session.execute(
        update(NativeReviewCase).where(*conditions)
        .values(status=NativeReviewCase.STATUS_DISMISSED, resolution=reason,
                resolved_at=now, updated_at=now)
    )
    if result.rowcount:
        finding = session.get(NativeFinding, finding_id)
        if finding is not None:
            _apply_under_review(session, finding, has_open_cases(session, finding_id))
    if commit:
        session.commit()
    return result.rowcount


def dismiss_fp_review_cases_for_bundle(session, bundle, *, actor=None) -> int:
    """`dismiss_fp_review_cases_for_bundles` for one bundle."""
    return dismiss_fp_review_cases_for_bundles(session, [bundle], actor=actor)


def dismiss_fp_review_cases_for_bundles(session, bundles, *, actor=None, chunk_size=500) -> int:
    """Dismiss every open re-review case of false positive bundles that were just withdrawn.

    A withdrawn decision has nothing left to re-review (the nightly sweep already skips a retired
    bundle), so a case still open for it is noise in a queue people are meant to trust. Each one goes
    through `resolve_case` as DISMISSED ("no longer applicable"), which stages its audit row in the
    CALLER's transaction and lets a failure propagate: the withdrawal, its audit row and these closures
    commit together or not at all. Nothing here commits. The caller has already retired the bundles (set
    `retired_at`, flushed or executed), which is what keeps them out of the "still covered" check below.

    Matched by key: `fp:<bundle>:<any date>` (the current form; a moved review date leaves older cases
    under older dates), and the legacy date-only key of a bundle's current review date for its linked
    findings. The legacy key names no bundle, so it is left alone for a finding that another decision in
    force with the same review date still covers. Cases of other bundles and cases that are already
    closed are not touched. The number of statements does not grow with the number of bundles (it follows
    the number of chunks); closing a case costs its own statements. Returns how many cases were closed.
    """
    from sqlalchemy import String, cast, func
    from models.native import (NativeFalsePositive, NativeFalsePositiveFinding,
                               NativeReviewCase)

    by_id = {int(b.id): b for b in bundles}
    ids = sorted(by_id)
    case_ids = set()
    for start in range(0, len(ids), chunk_size):
        part = ids[start:start + chunk_size]
        base = (NativeReviewCase.case_type == TYPE_FP_REVIEW_DUE,
                NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES))
        # Current key form: the bundle id is the second `:`-separated part of the source_ref.
        case_ids.update(row[0] for row in session.query(NativeReviewCase.id).filter(
            *base, NativeReviewCase.source_ref.like('fp:%'),
            func.split_part(NativeReviewCase.source_ref, ':', 2).in_([str(i) for i in part])).all())

        # Legacy key form: (finding, review date) pairs of these bundles.
        pairs = {(finding_id, by_id[bundle_id].review_date)
                 for bundle_id, finding_id in session.query(
                     NativeFalsePositiveFinding.false_positive_id, NativeFalsePositiveFinding.finding_id)
                 .filter(NativeFalsePositiveFinding.false_positive_id.in_(part)).all()
                 if by_id[bundle_id].review_date is not None}
        if not pairs:
            continue
        finding_ids = sorted({finding_id for finding_id, _ in pairs})
        covered = {(finding_id, review_date)
                   for finding_id, review_date in session.query(
                       NativeFalsePositiveFinding.finding_id, NativeFalsePositive.review_date)
                   .join(NativeFalsePositive,
                         NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
                   .filter(NativeFalsePositive.retired_at.is_(None),
                           NativeFalsePositive.id.notin_(ids),
                           NativeFalsePositive.review_date.isnot(None),
                           NativeFalsePositiveFinding.finding_id.in_(finding_ids)).all()}
        wanted = {(finding_id, legacy_fp_review_source_ref(review_date))
                  for finding_id, review_date in pairs - covered}
        if not wanted:
            continue
        case_ids.update(
            case_id for case_id, finding_id, source_ref in session.query(
                NativeReviewCase.id, NativeReviewCase.finding_id, NativeReviewCase.source_ref)
            .filter(*base, NativeReviewCase.finding_id.in_(finding_ids),
                    NativeReviewCase.source_ref.in_({ref for _, ref in wanted})).all()
            if (finding_id, source_ref) in wanted)

    closed = 0
    for case_id in sorted(case_ids):
        case = session.get(NativeReviewCase, case_id)
        bundle_label = ''
        if case is not None and case.source_ref and case.source_ref.startswith('fp:'):
            bundle_label = f" #{case.source_ref.split(':')[1]}"
        if resolve_case(
                session, case_id,
                resolution=(f"Decision withdrawn: the false positive bundle{bundle_label} was withdrawn, "
                            "so there is nothing left to re-review."),
                actor=actor, status=NativeReviewCase.STATUS_DISMISSED, commit=False) is not None:
            closed += 1
    return closed


def has_open_cases(session, finding_id) -> bool:
    from models.native import NativeReviewCase
    return session.query(NativeReviewCase.id).filter(
        NativeReviewCase.finding_id == finding_id,
        NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES),
    ).first() is not None


def sync_under_review_flag(session, finding_id, commit=False):
    """Re-derive `NativeFinding.under_review` from the queue."""
    from models.native import NativeFinding
    finding = session.get(NativeFinding, finding_id)
    if finding is None:
        return None
    _apply_under_review(session, finding, has_open_cases(session, finding_id))
    if commit:
        session.commit()
    return bool(finding.under_review)


def _apply_under_review(session, finding, value):
    if bool(finding.under_review) != bool(value):
        finding.under_review = bool(value)
        session.add(finding)


# ---------------------------------------------------------------------------
# Sweeps — turn implicit conditions into cases
# ---------------------------------------------------------------------------

REVIEW_CASE_SWEEP_JOB_NAME = 'review_case_sweep'


def claim_daily_sweep_slot(session, today=None, job_name=REVIEW_CASE_SWEEP_JOB_NAME):
    """Atomic per-run claim, so exactly one process runs today's sweep.

    The startup scheduler lock is not this: it decides which PROCESS owns the
    scheduler, and it can be held by two pods briefly during a rollover — which
    is the window in which both would run the sweep. This is the repo's
    canonical per-run guard (the same conditional UPDATE + rowcount the Auto-RA
    daily job uses), and it is what makes the run itself singular.
    """
    from datetime import date as _date
    from models import db, ScheduledJobClaim
    from sqlalchemy.exc import IntegrityError

    today = today or _date.today()
    result = session.execute(
        db.update(ScheduledJobClaim)
        .where(ScheduledJobClaim.job_name == job_name,
               db.or_(ScheduledJobClaim.last_run_date.is_(None),
                      ScheduledJobClaim.last_run_date != today))
        .values(last_run_date=today)
    )
    if result.rowcount > 0:
        session.commit()
        return True
    session.rollback()

    if session.query(ScheduledJobClaim).filter_by(job_name=job_name).first():
        return False
    try:
        session.add(ScheduledJobClaim(job_name=job_name, last_run_date=today))
        session.commit()
        return True
    except IntegrityError:
        session.rollback()
        return False


def run_daily_sweeps(session, today=None, already_claimed=False):
    """Today's review-case sweeps, once, bounded, in one place.

    Returns None when another process already claimed today's run. The scheduled
    job (app.py) claims first, before it opens its Job Health record, so a process
    that loses the claim reports no run; it then passes `already_claimed=True`.
    It calls this rather than listing the producers itself: its own list left the
    risk-acceptance producer out, which therefore never ran (BUG-07).
    """
    if not already_claimed and not claim_daily_sweep_slot(session, today=today):
        logger.info("Review cases: today's sweep is already claimed by another process.")
        return None
    fp = sync_due_false_positive_reviews(session, today=today)
    jobs = sync_failed_ai_jobs(session)
    stale = sync_stale_verifications(session)
    ra = sync_due_risk_acceptance_revalidations(session, today=today)
    session.commit()
    return {'false_positives': fp, 'ai_jobs': jobs, 'stale_verifications': stale,
            'risk_acceptances': ra}


#: How long before an acceptance runs out somebody should be looking at it.
#: An acceptance that expires tonight and reaches the queue tomorrow was never
#: revalidated, it just lapsed.
RA_REVALIDATION_LEAD_DAYS = 14

#: Where the rotating acceptance sweep left off. A composite position, not an id:
#: one acceptance can link many findings, so a cursor keyed on the acceptance
#: alone would stall inside a single large bundle.
RA_SWEEP_CURSOR_SETTING = 'REVIEW_CASE_RA_SWEEP_CURSOR'


def _ra_cursor_parts(raw):
    """(expiration, ra_id, finding_id) or None for "start from the beginning"."""
    if not raw:
        return None
    try:
        expires, ra_id, finding_id = raw.split('|')
        return date.fromisoformat(expires), int(ra_id), int(finding_id)
    except (ValueError, AttributeError):
        return None


def sync_due_risk_acceptance_revalidations(session, today=None, limit=None, commit=False):
    """Open a case for every approved acceptance that is running out.

    An acceptance is a decision with an end date: somebody said "not now, and
    here is until when". When the date passes, the expiry job flips the finding
    back — but nobody was ever asked whether the reasoning still holds, so the
    revalidation the expiry date exists to force never happened. The queue is
    where that question belongs, and it has to arrive BEFORE the date, not after.

    Walks the due set in bounded slices from a PERSISTED cursor, wrapping around
    at the end. The first version took `ORDER BY expiration, id LIMIT n` on every
    run, which is the same mistake the stale-verification sweep started with: as
    long as the earliest-expiring slice is still due, the acceptances behind it
    never reach the queue at all. A bound without a cursor is a permanently
    truncated sweep.

    The cursor is (expiration, acceptance id, finding id), not an acceptance id.
    One acceptance can link hundreds of findings and would otherwise fill every
    batch by itself, and the sweep would never leave it.

    Deliberately only `approved` acceptances. A pending one is already somebody's
    open work, and a rejected one is not in force.

    Not active-only, for the same reason as the false-positive sweep: an
    acceptance's whole effect is that the finding is inactive.

    The key carries the expiration date, so extending an acceptance opens a fresh
    case for the new date instead of being swallowed by the resolved one.
    """
    from datetime import timedelta
    from sqlalchemy import and_, or_
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding

    today = today or date.today()
    horizon = today + timedelta(days=RA_REVALIDATION_LEAD_DAYS)
    slice_size = int(limit or SWEEP_BATCH_LIMIT)

    def _due(after):
        query = (session.query(NativeRiskAcceptance, NativeRiskAcceptanceFinding.finding_id)
                 .join(NativeRiskAcceptanceFinding,
                       NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
                 .filter(NativeRiskAcceptance.expiration_date.isnot(None),
                         NativeRiskAcceptance.expiration_date <= horizon,
                         NativeRiskAcceptance.status == 'approved'))
        if after is not None:
            expires, ra_id, finding_id = after
            query = query.filter(or_(
                NativeRiskAcceptance.expiration_date > expires,
                and_(NativeRiskAcceptance.expiration_date == expires,
                     or_(NativeRiskAcceptance.id > ra_id,
                         and_(NativeRiskAcceptance.id == ra_id,
                              NativeRiskAcceptanceFinding.finding_id > finding_id))),
            ))
        return (query.order_by(NativeRiskAcceptance.expiration_date.asc(),
                               NativeRiskAcceptance.id.asc(),
                               NativeRiskAcceptanceFinding.finding_id.asc())
                .limit(slice_size).all())

    after = _ra_cursor_parts(_read_text_cursor(session, RA_SWEEP_CURSOR_SETTING))
    rows = _due(after)
    wrapped = False
    if not rows and after is not None:
        # End of the set. Start again, so a shrinking or fully-cased tail does
        # not leave the sweep parked forever.
        wrapped = True
        after = None
        rows = _due(None)

    opened = 0
    last = None
    for ra, finding_id in rows:
        last = (ra.expiration_date, ra.id, finding_id)
        source_ref = f"ra:{ra.id}:{ra.expiration_date.isoformat()}"
        existed = _case_exists(session, TYPE_RA_REVALIDATION_DUE, finding_id, source_ref)
        lapsed = ra.expiration_date < today
        open_case(
            session, finding_id, TYPE_RA_REVALIDATION_DUE,
            reason=(f"Risk acceptance '{ra.name}' "
                    + (f"expired on {ra.expiration_date}"
                       if lapsed else f"expires on {ra.expiration_date}")
                    + ". Confirm the reasoning still holds before it lapses."),
            detail=ra.security_recommendation or ra.notes,
            source_ref=source_ref,
            # The person who owns the acceptance is the person who has to
            # re-argue it. Falling back to its creator, then to nobody, which
            # the queue shows as unassigned rather than pretending an owner.
            owner_id=ra.owner_id or ra.created_by_id,
            due_date=ra.expiration_date,
        )
        if not existed:
            opened += 1

    if last is not None and len(rows) == slice_size:
        position = f"{last[0].isoformat()}|{last[1]}|{last[2]}"
    else:
        # The slice was not full, so this pass reached the end of the due set.
        position = ''
    _write_cursor(session, RA_SWEEP_CURSOR_SETTING, position,
                  description='Rotating position of the risk-acceptance revalidation sweep')

    if commit:
        session.commit()
    return {'due': len(rows), 'cases': opened, 'cursor': position, 'wrapped': wrapped}


def sync_due_false_positive_reviews(session, today=None, limit=None, commit=False):
    """Open a case for every false positive whose re-review date has arrived.

    Deliberately does NOT skip findings that are no longer active. A false
    positive's whole effect is that the finding is inactive, so filtering on
    `active` would hide exactly the records this reminder exists for — which is
    why the reminder reached nobody in the first place.

    The key carries the review date, so moving the date forward creates a fresh
    case rather than being swallowed by the resolved one.

    Only a bundle in force is due for re-review. A retired bundle is a decision
    a person already withdrew: its record stays, links and review date included,
    and asking somebody to re-review it would put a decision nobody holds back
    in the queue. Filtered in the query, so withdrawn decisions do not use up
    the bounded slice either.
    """
    from sqlalchemy import String, cast, exists, or_
    from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeReviewCase

    today = today or date.today()
    # A decision that already has a case (open or resolved, under the current key or the
    # date-only key the mark path used to write) is not due again: `open_case` would only
    # refresh it, and a row that stays in this query uses up the bounded slice for good.
    # Without this, once 500 decisions in force were due, no newer one ever got a case.
    review_day = cast(NativeFalsePositive.review_date, String)
    finding_ref = cast(NativeFalsePositiveFinding.finding_id, String)
    prefix = f"{TYPE_FP_REVIEW_DUE}:"
    current_key = func.concat(prefix, finding_ref, ':fp:',
                              cast(NativeFalsePositive.id, String), ':', review_day)
    legacy_key = func.concat(prefix, finding_ref, ':', review_day)
    already_cased = exists().where(or_(NativeReviewCase.case_key == current_key,
                                       NativeReviewCase.case_key == legacy_key))
    # Bounded like every other sweep. `.all()` here was an unbounded read of
    # every overdue false positive in the deployment; the oldest due dates are
    # the ones that have waited longest, so that is the order to work in.
    rows = (session.query(NativeFalsePositive, NativeFalsePositiveFinding.finding_id)
            .join(NativeFalsePositiveFinding,
                  NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
            .filter(NativeFalsePositive.review_date.isnot(None),
                    NativeFalsePositive.review_date <= today,
                    NativeFalsePositive.retired_at.is_(None),
                    ~already_cased)
            .order_by(NativeFalsePositive.review_date.asc(), NativeFalsePositive.id.asc())
            .limit(int(limit or SWEEP_BATCH_LIMIT))
            .all())

    opened = 0
    for fp, finding_id in rows:
        source_ref = fp_review_source_ref(fp.id, fp.review_date)
        existed = fp_review_case_exists(session, finding_id, fp.id, fp.review_date)
        open_case(
            session, finding_id, TYPE_FP_REVIEW_DUE,
            reason=f"False positive '{fp.name}' was due for re-review on {fp.review_date}.",
            detail=fp.justification,
            source_ref=source_ref,
            owner_id=fp.owner_id or fp.created_by_id,
            due_date=fp.review_date,
        )
        if not existed:
            opened += 1
    if commit:
        session.commit()
    return {'due': len(rows), 'cases': opened}


#: Ceiling on one scheduled staleness sweep. A deployment can hold hundreds of
#: thousands of verified findings; a sweep that loads them all is an outage, not
#: a queue. Work is done in bounded slices, oldest ids first.
STALE_SWEEP_LIMIT = 2000

#: Ceiling on every other sweep's read. An outage can make any of these sets
#: very large at once, and reading one of them whole is an outage of its own.
SWEEP_BATCH_LIMIT = 500


#: Where the rotating stale-verification sweep left off, so successive runs walk
#: the whole set instead of re-reading the same prefix forever.
STALE_SWEEP_CURSOR_SETTING = 'REVIEW_CASE_STALE_SWEEP_CURSOR'


def _read_cursor(session, setting_key, default=0):
    """The persisted position of a rotating sweep. Never raises."""
    try:
        from models import SystemSetting
        row = session.get(SystemSetting, setting_key)
        return int(row.value) if row and row.value else default
    except Exception:
        return default


def _write_cursor(session, setting_key, value, description=None):
    """Remember where to resume. A lost cursor only repeats work, never skips it."""
    try:
        from models import SystemSetting
        row = session.get(SystemSetting, setting_key)
        if row is None:
            session.add(SystemSetting(key=setting_key, value=str(value),
                                      description=description or ''))
        else:
            row.value = str(value)
        session.commit()
    except Exception as exc:  # pragma: no cover
        logger.warning("Review cases: could not persist sweep cursor %s: %s",
                       setting_key, exc)


def _read_text_cursor(session, setting_key, default=''):
    """A rotating sweep position that is not a single integer. Never raises."""
    try:
        from models import SystemSetting
        row = session.get(SystemSetting, setting_key)
        return (row.value or default) if row else default
    except Exception:
        return default


def sync_stale_verifications(session, finding_ids=None, limit=None, commit=False):
    """Open a case for each verified finding whose evidence has since changed.

    Scoped by `finding_ids` when given. Otherwise it walks the verified set in
    bounded slices from a PERSISTED cursor, wrapping around at the end.

    The first version read `ORDER BY id LIMIT 2000` on every run, so a
    deployment with more than one slice of verified findings re-read the same
    prefix forever: a stale finding sitting just past a fresh prefix was never
    examined at all. A bound without a cursor is not a bounded sweep, it is a
    permanently truncated one.
    """
    from models.native import NativeFinding
    from services.verification_service import freshness, evidence_fingerprint, STALE, UNKNOWN

    query = session.query(NativeFinding).filter(NativeFinding.verified.is_(True))
    slice_size = int(limit or STALE_SWEEP_LIMIT)
    cursor = None
    if finding_ids is not None:
        ids = [int(i) for i in finding_ids]
        if not ids:
            return {'checked': 0, 'cases': 0, 'cursor': None}
        query = query.filter(NativeFinding.id.in_(ids))
    else:
        cursor = _read_cursor(session, STALE_SWEEP_CURSOR_SETTING)
        query = (query.filter(NativeFinding.id > cursor)
                 .order_by(NativeFinding.id.asc()).limit(slice_size))

    checked = opened = 0
    last_id = cursor or 0
    rows = query.all()
    for finding in rows:
        checked += 1
        last_id = finding.id
        state = freshness(finding)
        if state not in (STALE, UNKNOWN):
            continue
        current = evidence_fingerprint(finding) or 'none'
        reason = ('The evidence this verification was made against has been replaced.'
                  if state == STALE else
                  'This finding is verified but nothing recorded what it was verified against.')
        source_ref = f"evidence:{current[:32]}"
        if not _case_exists(session, TYPE_STALE_VERIFICATION, finding.id, source_ref):
            opened += 1
        open_case(session, finding.id, TYPE_STALE_VERIFICATION, reason=reason,
                  detail=f"verified_source={finding.verified_source or 'unknown'}, "
                         f"verified_at={finding.verified_at or 'unknown'}",
                  source_ref=source_ref)
    if commit:
        session.commit()
    if cursor is not None:
        # A short slice means the end of the set: start again from the top next
        # run, so the sweep rotates rather than stopping at the tail.
        next_cursor = 0 if len(rows) < slice_size else last_id
        _write_cursor(session, STALE_SWEEP_CURSOR_SETTING, next_cursor,
                      'Rotating cursor for the stale-verification review sweep')
    return {'checked': checked, 'cases': opened, 'cursor': cursor}


def sync_failed_ai_jobs(session, limit=None, commit=False):
    """Open a case for each AI review job that exhausted its retries.

    ``manual_review`` is a successful model outcome saying the supplied
    evidence was insufficient.  That path opens ``ai_needs_review`` at the
    decision point.  Treating it as a failed execution created a second,
    misleading ``ai_failed`` case saying the model "gave up after 0 attempts".
    Only ``dead_letter`` means execution retries were exhausted.

    The cleanup block also dismisses those legacy duplicate cases so deploying
    the fix repairs the queue instead of merely preventing new noise.
    """
    from models.dashboard import AIReviewJob
    from models.native import NativeReviewCase

    slice_size = int(limit or SWEEP_BATCH_LIMIT)

    repaired = 0
    stale_cases = (session.query(NativeReviewCase)
                   .join(AIReviewJob,
                         NativeReviewCase.source_ref == func.concat('job:', AIReviewJob.id))
                   .filter(NativeReviewCase.case_type == TYPE_AI_FAILED,
                           NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES),
                           AIReviewJob.status == AIReviewJob.STATUS_MANUAL_REVIEW)
                   .order_by(NativeReviewCase.id.asc())
                   .limit(slice_size)
                   .all())
    for case in stale_cases:
        if resolve_case(
                session, case.id,
                status=NativeReviewCase.STATUS_DISMISSED,
                resolution=('Dismissed automatically: the AI job completed with an '
                            'insufficient-evidence result; it did not exhaust execution retries.')):
            repaired += 1

    # Bounded, oldest first. An outage can park thousands of jobs here at once
    # and reading them all in one transaction is an outage of its own.
    # Jobs that already have a case, and jobs whose finding is gone, are not
    # candidates: a dead-letter job is never deleted, so a row that stays in this
    # query would use up the slice for good and no newer job would ever be reached.
    from sqlalchemy import String, cast, exists
    from models.native import NativeFinding
    job_key = func.concat(f"{TYPE_AI_FAILED}:", cast(AIReviewJob.finding_id, String),
                          ':job:', cast(AIReviewJob.id, String))
    already_cased = exists().where(NativeReviewCase.case_key == job_key)
    finding_exists = exists().where(NativeFinding.id == AIReviewJob.finding_id)
    jobs = (session.query(AIReviewJob)
            .filter(AIReviewJob.status == AIReviewJob.STATUS_DEAD_LETTER,
                    finding_exists, ~already_cased)
            .order_by(AIReviewJob.id.asc())
            .limit(slice_size)
            .all())
    opened = 0
    for job in jobs:
        source_ref = f"job:{job.id}"
        try:
            existed = _case_exists(session, TYPE_AI_FAILED, job.finding_id, source_ref)
            open_case(
                session, job.finding_id, TYPE_AI_FAILED,
                reason=f"AI review gave up after {job.attempts} attempt(s) ({job.status}).",
                detail=job.last_error,
                source_ref=source_ref,
            )
            if not existed:
                opened += 1
        except ReviewCaseError:
            # The finding was deleted out from under a job; nothing to queue.
            continue
    if commit:
        session.commit()
    return {'jobs': len(jobs), 'cases': opened, 'repaired': repaired}


# ---------------------------------------------------------------------------
# Reading the queue
# ---------------------------------------------------------------------------

def list_cases(session, *, product_ids: Optional[Iterable[int]] = None, case_types=None,
               status='open', owner_id=None, overdue_only=False, limit=200, offset=0,
               with_finding=False, with_owner=False):
    """The queue, scope-filtered.

    `with_finding` / `with_owner` load the page's findings (and owners) in one extra statement each, instead of one
    lazy load per row; the review queue page reads both for every case it lists.

    `product_ids=None` means unrestricted and is only correct for an admin.
    Every scoped caller must pass the ids it resolved; an empty collection
    returns nothing rather than everything, so a scope that resolved to nothing
    can never widen into a full listing.
    """
    from models.native import NativeReviewCase

    if product_ids is not None:
        ids = [int(p) for p in product_ids]
        if not ids:
            return []

    query = session.query(NativeReviewCase)
    if with_finding:
        query = query.options(selectinload(NativeReviewCase.finding))
    if with_owner:
        query = query.options(selectinload(NativeReviewCase.owner))
    if product_ids is not None:
        query = query.filter(NativeReviewCase.product_id.in_(ids))
    if status == 'open':
        query = query.filter(NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES))
    elif status and status != 'all':
        query = query.filter(NativeReviewCase.status == status)
    if case_types:
        query = query.filter(NativeReviewCase.case_type.in_(list(case_types)))
    if owner_id is not None:
        query = query.filter(NativeReviewCase.owner_id == owner_id)
    if overdue_only:
        query = query.filter(NativeReviewCase.due_date.isnot(None),
                             NativeReviewCase.due_date < date.today())

    query = query.order_by(NativeReviewCase.due_date.is_(None),
                           NativeReviewCase.due_date.asc(),
                           NativeReviewCase.id.asc())
    return query.limit(max(1, int(limit))).offset(max(0, int(offset))).all()


def count_cases(session, *, product_ids=None, case_types=None, status='open',
                owner_id=None, overdue_only=False):
    """How many cases the SAME filter matches, for paging.

    A page size with no total is a list that silently ends: the 201st case
    existed and nothing in the interface said so.
    """
    from models.native import NativeReviewCase

    if product_ids is not None:
        ids = [int(p) for p in product_ids]
        if not ids:
            return 0

    query = session.query(NativeReviewCase)
    if product_ids is not None:
        query = query.filter(NativeReviewCase.product_id.in_(ids))
    if status == 'open':
        query = query.filter(NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES))
    elif status and status != 'all':
        query = query.filter(NativeReviewCase.status == status)
    if case_types:
        query = query.filter(NativeReviewCase.case_type.in_(list(case_types)))
    if owner_id is not None:
        query = query.filter(NativeReviewCase.owner_id == owner_id)
    if overdue_only:
        query = query.filter(NativeReviewCase.due_date.isnot(None),
                             NativeReviewCase.due_date < date.today())
    return query.count()


def queue_summary(session, *, product_ids: Optional[Iterable[int]] = None) -> dict:
    """Counts per case type for the same scope the listing uses."""
    from sqlalchemy import func
    from models.native import NativeReviewCase

    if product_ids is not None:
        ids = [int(p) for p in product_ids]
        if not ids:
            return {'total': 0, 'overdue': 0, 'by_type': {}}

    base = session.query(NativeReviewCase).filter(
        NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES))
    if product_ids is not None:
        base = base.filter(NativeReviewCase.product_id.in_(ids))

    # One statement (MCON-07 step 6): the overdue count is the same rows' count filtered, summed over the types.
    from sqlalchemy import and_
    overdue_case = and_(NativeReviewCase.due_date.isnot(None), NativeReviewCase.due_date < date.today())
    rows = (base.with_entities(NativeReviewCase.case_type, func.count(NativeReviewCase.id),
                               func.count(NativeReviewCase.id).filter(overdue_case))
            .group_by(NativeReviewCase.case_type).all())
    by_type = {case_type: n for case_type, n, _overdue in rows}
    overdue = sum(n_overdue for _case_type, _n, n_overdue in rows)
    return {'total': sum(by_type.values()), 'overdue': overdue, 'by_type': by_type}


# ---------------------------------------------------------------------------
# AI-NONREPO-01: open missing-source cases for a path that is no repository file
# ---------------------------------------------------------------------------

#: The resolution note the owner's one-time close writes on every case (fixed, so the audit rows read alike).
NONREPO_CLOSE_RESOLUTION = ('Closed: the finding path is not a file of the repository (an image layer or a package '
                            'cache), so there is no source to supply (AI-NONREPO-01).')


class CountMismatch(ValueError):
    """The cases the rule selects are not the number the owner read in the dry run."""

    def __init__(self, found: int, expected: Optional[int]):
        super().__init__(f'the rule selects {found} case(s), the expected count is {expected}')
        self.found = found
        self.expected = expected


def missing_source_not_in_repository_cases(session) -> list:
    """The open `missing_source` cases whose finding path `services.source_path_service` calls not repository source,
    oldest first. The repository is not looked up, so a `/builds/...` path (which needs it) is never selected."""
    from models.native import NativeFinding, NativeReviewCase
    from services.source_path_service import is_repository_source

    rows = (session.query(NativeReviewCase, NativeFinding.file_path)
            .join(NativeFinding, NativeFinding.id == NativeReviewCase.finding_id)
            .filter(NativeReviewCase.case_type == TYPE_MISSING_SOURCE,
                    NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES),
                    NativeFinding.file_path.isnot(None), NativeFinding.file_path != '')
            .order_by(NativeReviewCase.id).all())
    return [(case, path) for case, path in rows if not is_repository_source(path)]


def close_missing_source_not_in_repository(session, actor, actor_id, expected, *, apply: bool) -> list:
    """Select those cases; refuse (`CountMismatch`) when their number is not `expected`; with `apply`, resolve each with
    the fixed note and its own audit row naming `actor` (`resolve_case`). Nothing is committed: the caller commits all
    of it or none. An `expected` of None never matches, so apply cannot run without the owner's count."""
    from models.native import NativeReviewCase

    rows = missing_source_not_in_repository_cases(session)
    if apply and expected is None:
        raise CountMismatch(len(rows), expected)
    if expected is not None and len(rows) != expected:
        raise CountMismatch(len(rows), expected)
    if apply:
        for case, _path in rows:
            resolve_case(session, case.id, resolution=NONREPO_CLOSE_RESOLUTION, actor_id=actor_id, actor=actor,
                         status=NativeReviewCase.STATUS_DISMISSED, commit=False)
        session.flush()
    return rows
