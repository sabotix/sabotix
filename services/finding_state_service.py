"""
Finding State Service (Lifecycle 10).

Provides a single, transactional, authoritative lifecycle state transition engine
for all vulnerability findings (observed, mitigated, false positive, risk accepted,
duplicate, out of scope, verified, expiration, manual edits).

Ensures:
1. Validated state transition matrix (never leaving findings in inconsistent states).
2. Atomic multi-table updates (finding flags, junction links, notes, lifecycle events, audit).
3. Immutable lifecycle events recorded in `n_finding_lifecycle_event` (outbox source for Task 11).
4. Synchronous or deferred downstream triggers (GitLab issue sync, AI review).
5. Centralized expiration and unlink logic respecting multiple active decisions.
"""
from __future__ import annotations
import json
import logging
import os
from datetime import datetime, timezone, date, timedelta
from typing import Any, Dict, List, Optional, Tuple

from models import db
from models.native import (
    NativeFinding,
    NativeFindingLifecycleEvent,
    NativeFalsePositive,
    NativeFalsePositiveFinding,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeRiskAcceptanceRevision,
    NativeAppUser,
    NativeEnvironment,
    NativeProject,
    NativeTest,
)
from models.dashboard import AuditLog, ScheduledJobClaim, User
from services.sla_service import SLAService
from utils.display_name import split_display_name
from utils.audit import AuditActor, build_audit_entry, log_action, system_actor
from flask_babel import gettext


class StateMessage(str):
    """A result message for the person who asked (translated), carrying a machine code for the caller.

    Callers branch on ``.code`` ('ok', 'not_found', 'not_member', 'not_active'), never on the text: the text is in
    the viewer's language (I18N-06). The audit rows these functions write have their own English detail.
    """

    def __new__(cls, text, code='ok'):
        obj = super().__new__(cls, text)
        obj.code = code
        return obj

logger = logging.getLogger(__name__)

RA_EXPIRATION_JOB_NAME = "ra_expiration"


class MissingAuditActor(TypeError):
    """A status change was requested without naming who made it."""


def _require_audit_actor(actor: Optional[AuditActor], what: str) -> AuditActor:
    """The principal a finding-state decision is audited as (AUDIT-08).

    ``what`` names the decision for the error and the warning, e.g.
    ``"finding #12 status change"``.

    Every caller names one: routes ``human_actor(current_user)``, jobs
    ``system_actor('<job>')``, API paths ``api_token_actor(token)``. The row used
    to be labelled from whether an email was passed, which logged every admin as
    ``user`` and a bot with an email as a person.

    A caller that names nobody is a bug. Under the test runner it raises, so the
    call site is found before it ships. In a running deployment it is recorded
    as ``system_actor('unknown')`` with a warning instead: refusing would turn a
    missed call site into a failed status change for the user.
    """
    if actor is not None:
        if not isinstance(actor, AuditActor):
            raise MissingAuditActor(
                "actor must be an AuditActor from human_actor/system_actor/api_token_actor, "
                f"not {type(actor).__name__}.")
        return actor
    if os.environ.get("PYTEST_CURRENT_TEST"):
        raise MissingAuditActor(f"{what} was requested without an audit actor.")
    logger.warning("%s requested without an audit actor; audited as system 'unknown'.", what)
    return system_actor("unknown")


def claim_daily_ra_expiration_slot(session, today: Optional[date] = None, job_name: str = RA_EXPIRATION_JOB_NAME) -> bool:
    """Atomically claim the slot for running today's RA expiration check.

    Uses UPDATE ... WHERE / INSERT-and-catch pattern to guarantee exactly-once
    execution across multiple Gunicorn workers.
    """
    today = today or date.today()
    result = session.execute(
        db.update(ScheduledJobClaim)
        .where(
            ScheduledJobClaim.job_name == job_name,
            db.or_(ScheduledJobClaim.last_run_date == None, ScheduledJobClaim.last_run_date != today),
        )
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
    except Exception:
        session.rollback()
        return False


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_user_id(
    session,
    email: Optional[str] = None,
    name: Optional[str] = None,
    dojo_service=None,
    commit: bool = True,
) -> Optional[int]:
    """Resolve a NativeAppUser.id safely without violating transaction boundaries.

    When commit is False, we strictly avoid calling helper methods that commit internally.
    """
    if not email:
        return None
    from services.findings_service import find_native_user_by_email
    # KC-02: matched by e-mail only. `name` is the display name; it used to be matched against
    # n_app_user.username too, which attributed one person's action to another of the same name.
    user = find_native_user_by_email(session, email)
    if user:
        return user.id

    if commit and dojo_service is not None and hasattr(dojo_service, "resolve_auth_user_id"):
        try:
            return dojo_service.resolve_auth_user_id(email, email, display_name=name)
        except Exception:
            pass

    # If committing is allowed and user doesn't exist, create one in session
    if commit:
        try:
            first_name, last_name = split_display_name(name, email)
            new_user = NativeAppUser(
                username=email[:150],
                email=email,
                first_name=first_name,
                last_name=last_name,
            )
            session.add(new_user)
            session.flush()
            return new_user.id
        except Exception:
            pass

    return None


def _resolve_dashboard_user_id(session, email: Optional[str] = None, actor_id: Optional[Any] = None) -> Optional[str]:
    """Resolve a valid dashboard_user.id for AuditLog foreign key compliance.

    audit_log.user_id has a foreign key to dashboard_user.id (Keycloak UUID/string).
    Passing NativeAppUser.id (integer) causes a ForeignKeyViolation in PostgreSQL.
    """
    if not session:
        return None
    # 1. If actor_id is provided and already exists in dashboard_user, use it
    if actor_id:
        try:
            str_id = str(actor_id)
            if session.query(User.id).filter(User.id == str_id).first():
                return str_id
        except Exception:
            pass
    # 2. If email is provided, lookup dashboard_user.id by email (LOGIN-07-F1: ignoring case; F2: the exact match
    #    first, then the lowest id, the row the sign-in picks)
    if email:
        try:
            from services.user_identity import find_by_email
            u = find_by_email(session, email)
            if u:
                return u.id
        except Exception:
            pass
    return None


#: Which outbox destinations each lifecycle event owes a delivery to. An event
#: type that is not listed creates no outbox obligation — silence has to be a
#: deliberate choice here rather than an accident of nobody having wired a
#: producer.
#:
#: Lifecycle events feed issue-tracker status sync ('issue', drained by
#: issue_delivery_job). E-mail and chat notifications have their own direct
#: pipelines (pending_notification for scan digests, risk_approval_service for
#: risk-acceptance decisions, analytics for SLA and stale digests; an expired
#: risk acceptance sends no e-mail or chat today, only the tracker sync),
#: so no 'email' or 'chat' outbox rows are staged. Expiry records
#: 'ra_expired_reopened' and syncs the tracker directly, so it is omitted here
#: to avoid a duplicate tracker update.
LIFECYCLE_EVENT_DESTINATIONS = {
    'reopened': ('issue',),
    'mitigated': ('issue',),
    'risk_accepted': ('issue',),
    'false_positive': ('issue',),
    'out_of_scope': ('issue',),
    'duplicate': ('issue',),
}

#: ISSUE-EVENTS-01 part C: the events after which a finding is open again, so an issue rule may now match it.
#: `record_lifecycle_event` queues the issue rules' hint for the finding's Project for these (not for the closing
#: events), through `issue_rule_service.queue_hints`.
RULE_HINT_EVENT_TYPES = ('reopened', 'ra_expired_reopened')


def record_lifecycle_event(
    session,
    finding_id: int,
    event_type: str,
    *,
    old_state: Optional[str] = None,
    new_state: Optional[str] = None,
    actor_id: Optional[int] = None,
    actor_email: Optional[str] = None,
    actor_name: Optional[str] = None,
    decision_ref: Optional[str] = None,
    reason: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    destinations: Optional[list] = None,
) -> NativeFindingLifecycleEvent:
    """Record an immutable lifecycle event AND its delivery obligations.

    Both in the current transaction, deliberately. The event row said what
    happened and nothing said anyone had to be told: the outbox existed but no
    producer ever wrote to it, so "the database records this change" and
    "somebody will hear about it" were still two separate facts that a rollback
    or a crash could separate. Now they commit together or not at all.

    `destinations` names the delivery obligations this event creates. Pass an
    empty list for an event nobody needs to hear about; omitting it uses the
    default set for this event type. Consuming the obligations is task 16's
    work — this is the producer half.
    """
    payload_str = json.dumps(payload, default=str) if payload else None
    evt = NativeFindingLifecycleEvent(
        finding_id=finding_id,
        event_type=event_type,
        old_state=old_state,
        new_state=new_state,
        actor_id=actor_id,
        actor_email=actor_email,
        actor_name=actor_name,
        decision_ref=decision_ref,
        reason=reason,
        payload_json=payload_str,
        created_at=_now(),
    )
    session.add(evt)
    session.flush()

    targets = LIFECYCLE_EVENT_DESTINATIONS.get(event_type, ()) if destinations is None \
        else tuple(destinations)
    if targets:
        from services import outbox_service
        outbox_service.enqueue(
            session,
            event_type=event_type,
            # The event ROW id, not the finding and not the timestamp. Two
            # reopen events for the same finding are two obligations; keying on
            # (finding, event_type) would silently collapse them into one and
            # the second reopen would never be delivered. `destination` splits
            # the same event's obligations, so a failing chat webhook cannot
            # cause the email that already went out to be sent again.
            event_key=f"finding_lifecycle:{evt.id}",
            destinations=targets,
            aggregate_type='finding',
            aggregate_id=finding_id,
            payload={
                'event_id': evt.id,
                'finding_id': finding_id,
                'event_type': event_type,
                'old_state': old_state,
                'new_state': new_state,
                'decision_ref': decision_ref,
                'reason': reason,
                'actor_email': actor_email,
                'actor_name': actor_name,
                'occurred_at': evt.created_at,
                'detail': payload or {},
            },
        )

    # ISSUE-EVENTS-01 part C: a finding that comes back to open may be one an issue rule now matches (no link, no
    # earlier decision); the rules look at its Project within about a minute instead of at the next sweep. A hint per
    # Project and minute, not per finding, so it is not one of LIFECYCLE_EVENT_DESTINATIONS (those rows are per finding
    # and retired when the finding has no link). `queue_hints` never raises: its statements run in a savepoint.
    if event_type in RULE_HINT_EVENT_TYPES:
        from services import issue_rule_service
        issue_rule_service.queue_hints(session, finding_ids=[finding_id], reason=event_type)

    # Lifecycle-15: a settled No-Fix tracking decision is not an unchangeable
    # verdict. Any state change that flows through this recorder (reopen,
    # mitigate, false positive, risk acceptance, edit, ...) invalidates the
    # automation's tracking row so the next sweep re-decides it against the
    # new facts. Best-effort and in-transaction: a revalidation problem must
    # never break a human state transition.
    try:
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        revalidate_tracking_for_finding(
            session, finding_id, reason=f'lifecycle event: {event_type}')
    except Exception:
        logger.warning(
            "No-Fix tracking revalidation failed for finding #%s after %s",
            finding_id, event_type, exc_info=True)
    return evt


def live_false_positive_bundles(session, finding_id, exclude_ids=None):
    """The false-positive decisions still in force for this finding.

    Retired bundles do not count. Neither does the bundle a caller is currently
    withdrawing, which is what `exclude_ids` is for.
    """
    query = (
        session.query(NativeFalsePositive)
        .join(NativeFalsePositiveFinding,
              NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
        .filter(NativeFalsePositiveFinding.finding_id == finding_id,
                NativeFalsePositive.retired_at.is_(None))
    )
    if exclude_ids:
        query = query.filter(~NativeFalsePositive.id.in_(list(exclude_ids)))
    return query.all()


def false_positive_bundle_in_force(session, finding_id):
    """The bundle a false-positive decision on this finding is recorded on when one is already in force: the oldest
    live one. None when there is none, and then the transition creates one.

    `transition_finding_status` reuses it instead of creating a second bundle, and `mark_false_positive` names it and
    hands it to its caller; both ask here, so the caller gets the bundle the decision was recorded on. A retired
    bundle is a withdrawn decision and is never the answer: reusing it would bring the decision back under a new
    justification, and renaming it would rewrite the record of what was withdrawn.
    """
    return (
        session.query(NativeFalsePositive)
        .join(NativeFalsePositiveFinding,
              NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
        .filter(NativeFalsePositiveFinding.finding_id == finding_id,
                NativeFalsePositive.retired_at.is_(None))
        .order_by(NativeFalsePositive.id)
        .first()
    )


def resolve_false_positive_flag(session, finding, exclude_ids=None, had_bundle=None):
    """What `false_p` should be after a bundle is withdrawn.

    The bug this replaces: the caller set `finding.false_p = False` and THEN
    asked `compute_effective_finding_state`, which reads that same flag. So the
    question "is this still a false positive?" was answered with the answer the
    caller had just written, and a finding covered by a SECOND, untouched false
    positive was reopened on the strength of the first one being withdrawn.

    The remaining decisions have to be resolved, not derived from the one being
    removed.

    The other half, and the reason this is not simply "count the junction rows":
    a false positive set by the plain status toggle has NO bundle at all. For
    such a finding, "no bundle" means "no record of the bundle", not "no
    decision" — so the flag is only cleared when this finding actually had a
    bundle and none is left. Absence of a bundle is absence of evidence.
    """
    exclude_ids = set(exclude_ids or ())
    if live_false_positive_bundles(session, finding.id, exclude_ids):
        return True
    if had_bundle is None:
        had_bundle = (
            session.query(NativeFalsePositiveFinding.finding_id)
            .filter(NativeFalsePositiveFinding.finding_id == finding.id)
            .first() is not None
        )
    if not had_bundle:
        # Flag-only decision; this operation was never about it.
        return bool(finding.false_p)
    return False


def compute_effective_finding_state(finding: NativeFinding, session=None) -> Dict[str, Any]:
    """Compute whether a finding should be active or closed based on all active decisions."""
    session = session or db.session
    today = date.today()

    # 1. Check still-valid Risk Acceptances
    active_ras = (
        session.query(NativeRiskAcceptance)
        .join(
            NativeRiskAcceptanceFinding,
            NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
        )
        .filter(
            NativeRiskAcceptanceFinding.finding_id == finding.id,
            NativeRiskAcceptance.status == "approved",
        )
        .all()
    )
    valid_ra = None
    for ra in active_ras:
        if ra.expiration_date is None or ra.expiration_date >= today:
            valid_ra = ra
            break

    is_risk_accepted = valid_ra is not None

    # 2. Check False Positives
    is_fp = bool(finding.false_p)

    # 3. Check Mitigated
    is_mitigated = finding.mitigated is not None

    # 4. Check Out of scope / Duplicate
    is_out_of_scope = bool(finding.out_of_scope)
    is_duplicate = bool(finding.duplicate)

    # Effective Active
    is_active = not (is_risk_accepted or is_fp or is_mitigated or is_out_of_scope or is_duplicate)

    return {
        "active": is_active,
        "risk_accepted": is_risk_accepted,
        "false_p": is_fp,
        "mitigated": is_mitigated,
        "out_of_scope": is_out_of_scope,
        "duplicate": is_duplicate,
        "valid_ra_id": valid_ra.id if valid_ra else None,
    }


# Display order when more than one flag is set: a human decision explains the
# state better than the rescan that happened to follow it, so a finding that was
# dismissed and later also stopped being reported reads "False positive".
_STATE_DISPLAY = (
    ('false_p', 'false_positive', 'False positive', 'var(--ink-3)'),
    ('risk_accepted', 'risk_accepted', 'Risk accepted', 'var(--sev-medium)'),
    ('duplicate', 'duplicate', 'Duplicate', 'var(--ink-3)'),
    ('out_of_scope', 'out_of_scope', 'Out of scope', 'var(--ink-3)'),
    ('mitigated_date', 'fixed', 'Fixed', 'var(--ok)'),
)


def describe_finding_state(finding: Dict[str, Any]) -> Dict[str, str]:
    """The one status a reader should see first, from the finding-detail dict.

    `finding['active']` is the robust-active flag, so every closed state used
    to collapse into one grey "Inactive" and the page never said *why* a
    finding was closed — the first question anyone arriving at it asks.
    """
    for flag, key, label, dot in _STATE_DISPLAY:
        if finding.get(flag):
            return {'key': key, 'label': label, 'dot': dot}
    if finding.get('active'):
        return {'key': 'open', 'label': 'Open', 'dot': 'var(--sev-high)'}
    return {'key': 'closed', 'label': 'Closed', 'dot': 'var(--ink-3)'}


def _commit_state_version(session, finding_id: int, seen_version: int) -> bool:
    """Bump the finding's state version, but only if nobody else already did.

    A conditional UPDATE with a rowcount check — the same primitive this
    repository uses for every other claim. One row matched means the state this
    transition was decided against is still the state on disk; zero means
    another transition committed in between and this decision was made about a
    finding that no longer looks that way.

    Why a version rather than re-checking the flags: by the time a transition
    reaches its commit it has already flushed its own changes (the lifecycle
    event and the bundle writes force a flush), so the row on disk already
    carries the NEW flags. Comparing them to the pre-state would fail every
    time, concurrency or not. The version is only ever written HERE, so it still
    holds whatever the last committed transition left — which is precisely the
    thing worth comparing.
    """
    with session.no_autoflush:
        result = session.execute(
            db.update(NativeFinding)
            .where(NativeFinding.id == finding_id,
                   NativeFinding.state_version == seen_version)
            .values(state_version=seen_version + 1)
            .execution_options(synchronize_session=False)
        )
    return result.rowcount == 1


def _state_label(f) -> str:
    """The one state name a lifecycle event records for a finding (anything with the six flags will do: the set-based
    transitions in `false_positive_service` ask it of a row, not an entity)."""
    if f.active:
        return "active"
    if f.false_p:
        return "false_positive"
    if f.risk_accepted:
        return "risk_accepted"
    if f.mitigated is not None:
        return "mitigated"
    if f.out_of_scope:
        return "out_of_scope"
    if f.duplicate:
        return "duplicate"
    return "closed"


def _lock_finding(session, finding_id: int):
    """Read one finding under a row lock, so a transition cannot be interleaved.

    `SELECT ... FOR UPDATE`, which the tests below now exercise for real:
    DB-01 moved the suite onto PostgreSQL, so the lock is no longer skipped and
    what they prove is the locking behaviour, not just the contract a stale
    write is refused under.
    """
    query = session.query(NativeFinding).filter(NativeFinding.id == finding_id)
    return query.with_for_update().first()


def transition_finding_status(
    session,
    finding_id: int,
    status_type: str,
    value: bool,
    *,
    actor: Optional[AuditActor] = None,
    actor_email: Optional[str] = None,
    actor_name: Optional[str] = None,
    reason: Optional[str] = None,
    decision_ref: Optional[str] = None,
    review_date: Optional[date] = None,
    verified_source: Optional[str] = None,
    expected_active: Optional[bool] = None,
    dojo_service=None,
    commit: bool = True,
    lifecycle_destinations: Optional[list] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Transactional state transition for single finding status changes.
    Applies the state transition matrix, syncs junction models, records lifecycle events & audit.
    Supports optimistic concurrency via expected_active.

    ``actor`` is who the audit row names (see ``_require_audit_actor``).
    ``actor_email``/``actor_name`` only resolve the app user that owns notes and
    FP/RA bundles; they no longer decide the audited role.

    ``lifecycle_destinations`` overrides which delivery obligations the lifecycle event creates (see
    ``record_lifecycle_event``); None keeps the event type's default set. Only a caller that has already settled the
    destination itself passes it (the cutover stream close moves the issue link to the finding's twin instead of
    closing the issue).
    """
    audit_actor = _require_audit_actor(actor, f"Finding #{finding_id} status change")
    # Take the finding's ROW LOCK before reading anything off it. Centralising
    # the transition was not a concurrency guarantee: `session.get` followed by a
    # Python comparison is read-then-write, and two requests could both read
    # `active=True`, both decide their transition was valid, and both write. The
    # loser's decision silently replaced the winner's.
    #
    # A locking read serialises them on the row itself, so the second one waits
    # for the first to commit and then sees what it actually did. It needs no
    # cooperation from the caller, which matters because the production routes do
    # not pass `expected_active` at all — the check that existed only ran for
    # callers who opted into it.
    finding = _lock_finding(session, finding_id)
    if not finding:
        return False, f"Finding #{finding_id} not found."
    # The version this decision is being made against. The commit below requires
    # it to still be current.
    seen_version = int(finding.state_version or 0)

    # Optimistic concurrency, for callers that DO state what they expected. Now
    # evaluated under the row lock, so it is a real precondition rather than a
    # comparison against a value that may already be stale.
    if expected_active is not None and finding.active != expected_active:
        return False, f"Concurrent state modification detected (expected active={expected_active}, found {finding.active})."

    actor_id = _resolve_user_id(session, actor_email, actor_name, dojo_service, commit=commit)

    old_state = _state_label(finding)
    old_flags = {
        "active": finding.active,
        "false_p": finding.false_p,
        "risk_accepted": finding.risk_accepted,
        "mitigated": finding.mitigated.isoformat() if finding.mitigated else None,
        "verified": finding.verified,
        "out_of_scope": finding.out_of_scope,
        "duplicate": finding.duplicate,
    }

    if status_type == "false_p":
        event_type = "false_positive" if value else "reopened"
        if value:
            # Idempotency: a decision already in force is reused, not doubled.
            # Never a retired bundle (see false_positive_bundle_in_force).
            fp_bundle = false_positive_bundle_in_force(session, finding_id)
            finding.false_p = True
            finding.active = False
            # A false positive is not a verified finding; drop the provenance
            # with the flag rather than leaving an actor attached to it.
            from services.verification_service import clear_verification
            clear_verification(session, finding)

            if fp_bundle is not None:
                if review_date:
                    fp_bundle.review_date = review_date
                decision_ref = decision_ref or f"fp:{fp_bundle.id}"
            else:
                fp_bundle = NativeFalsePositive(
                    name=f"FP for Finding #{finding_id}",
                    justification=reason or "Marked as False Positive",
                    review_date=review_date,
                    owner_id=actor_id,
                    created_by_id=actor_id,
                    created_at=_now(),
                )
                session.add(fp_bundle)
                session.flush()
                session.add(NativeFalsePositiveFinding(false_positive_id=fp_bundle.id, finding_id=finding_id))
                decision_ref = decision_ref or f"fp:{fp_bundle.id}"

            # If review_date is set, register/refresh a review case
            if review_date:
                try:
                    from services.review_case_service import (
                        open_case, legacy_fp_review_case_exists, fp_review_source_ref, TYPE_FP_REVIEW_DUE)
                    # A case an older release stored under the date-only key counts: a second
                    # one for the same decision would leave the finding under review after the
                    # first is resolved.
                    if not legacy_fp_review_case_exists(session, finding_id, review_date):
                        open_case(
                            session,
                            finding_id,
                            TYPE_FP_REVIEW_DUE,
                            f"False positive review due on {review_date.isoformat()}",
                            source_ref=fp_review_source_ref(fp_bundle.id, review_date),
                            due_date=review_date,
                            owner_id=actor_id,
                            commit=False,
                        )
                except Exception as ex:
                    logger.warning(f"Could not open review case for FP #{finding_id}: {ex}")
        else:
            # Un-marking a false positive is a decision about the DECISIONS, not
            # just about a flag. Clearing the flag while leaving live bundles in
            # place left the two disagreeing, and the next resolver run would
            # close the finding again on the strength of a bundle a person had
            # just said was wrong. So the covering bundles are withdrawn — with
            # their record kept — and the flag is then resolved from what is
            # left, which may include a bundle this caller does not own.
            withdrawn_bundles = list(live_false_positive_bundles(session, finding_id))
            for bundle in withdrawn_bundles:
                bundle.retired_at = _now()
                bundle.retired_by_id = actor_id
                bundle.retired_reason = reason or 'The false positive decision was withdrawn.'
            session.flush()
            # A withdrawn decision has nothing left to re-review: its open re-review cases close in
            # this same transaction, audit rows included (a failure here fails the withdrawal).
            from services.review_case_service import dismiss_fp_review_cases_for_bundle
            for bundle in withdrawn_bundles:
                dismiss_fp_review_cases_for_bundle(session, bundle, actor=audit_actor)
            finding.false_p = resolve_false_positive_flag(session, finding)
            if finding.false_p:
                # Nothing left to clear: a flag-only decision with no bundle.
                finding.false_p = False
            # Recompute effective active status
            eff = compute_effective_finding_state(finding, session=session)
            finding.active = eff["active"]
            finding.risk_accepted = eff["risk_accepted"]
            finding.mitigated = finding.mitigated if eff["mitigated"] else None
            finding.out_of_scope = eff["out_of_scope"]
            finding.duplicate = eff["duplicate"]

    elif status_type == "risk_accepted":
        event_type = "risk_accepted" if value else "reopened"
        finding.risk_accepted = value
        if value:
            finding.active = False
        else:
            eff = compute_effective_finding_state(finding, session=session)
            finding.active = eff["active"]
            finding.risk_accepted = eff["risk_accepted"]

    elif status_type == "active":
        event_type = "reopened" if value else "mitigated"
        if not value:
            finding.mitigated = _now()
            finding.active = False
        else:
            finding.mitigated = None
            eff = compute_effective_finding_state(finding, session=session)
            finding.active = eff["active"]
            finding.risk_accepted = eff["risk_accepted"]
            finding.false_p = eff["false_p"]
            finding.out_of_scope = eff["out_of_scope"]
            finding.duplicate = eff["duplicate"]

    elif status_type == "verified":
        event_type = f"status_{status_type}_{'set' if value else 'unset'}"
        # Setting the flag alone left no record of who verified, when, or
        # against what evidence — so a verification survived the replacement of
        # the code and the scan it was made about. Route both directions
        # through verification_service so the provenance travels with the flag.
        from services.verification_service import (
            record_verification, clear_verification, SOURCE_HUMAN,
        )
        if value:
            record_verification(session, finding, source=verified_source or SOURCE_HUMAN,
                                actor_id=actor_id)
        else:
            clear_verification(session, finding)

    elif status_type == "out_of_scope":
        event_type = "out_of_scope" if value else "reopened"
        finding.out_of_scope = value
        eff = compute_effective_finding_state(finding, session=session)
        finding.active = eff["active"]

    elif status_type == "duplicate":
        event_type = "duplicate" if value else "reopened"
        finding.duplicate = value
        eff = compute_effective_finding_state(finding, session=session)
        finding.active = eff["active"]

    else:
        return False, f"Unknown status_type '{status_type}'."

    new_state = _state_label(finding)

    # Record lifecycle event
    record_lifecycle_event(
        session,
        finding_id,
        event_type=event_type,
        old_state=old_state,
        new_state=new_state,
        actor_id=actor_id,
        actor_email=actor_email,
        actor_name=actor_name,
        decision_ref=decision_ref,
        reason=reason,
        payload={"old_flags": old_flags, "status_type": status_type, "value": value},
        destinations=lifecycle_destinations,
    )
    if status_type == "false_p" and not value and old_flags["false_p"]:
        # ADV-13: a person undoing the advisory content check's closure is ADV-06's disagreement signal.
        from services.advisory_content_service import note_false_positive_withdrawn
        note_false_positive_withdrawn(session, finding_id, audit_actor)
        # ADV-29: the same for the cross-ecosystem advisory rule's closures.
        from services.cross_ecosystem_fp_service import note_false_positive_withdrawn as note_cross_ecosystem_withdrawn
        note_cross_ecosystem_withdrawn(session, finding_id, audit_actor)

    # Note if reason provided
    if reason:
        from models.native import NativeNote
        note = NativeNote(
            entry=f"Status change ({status_type}={'True' if value else 'False'}): {reason}",
            date=_now(),
            author_id=actor_id,
            private=False,
            finding_id=finding_id,
        )
        session.add(note)

    # Audit log: the named principal, with its own role and actor type.
    session.add(build_audit_entry(
        "status_change",
        target_type="finding",
        target_id=finding_id,
        detail=f"Set {status_type} to {value} for finding #{finding_id}. Reason: {reason or 'none'}",
        actor=audit_actor,
    ))

    # The state this transition was decided against must still be the state on
    # disk. The row lock above already serialises two concurrent transitions;
    # the version check adds what the lock cannot give — protection for a
    # caller whose read happened long before it called in.
    if not _commit_state_version(session, finding_id, seen_version):
        session.rollback()
        return False, (f"Concurrent state modification detected for finding #{finding_id}; "
                       "nothing was changed.")

    if commit:
        try:
            session.commit()
        except Exception as e:
            session.rollback()
            logger.exception(f"Failed to transition finding #{finding_id} status: {e}")
            return False, f"Database commit failed: {e}"

    return True, None


def expire_risk_acceptances(
    session,
    *,
    today: Optional[date] = None,
    dojo_service=None,
    dry_run: bool = False,
    actor: Optional[AuditActor] = None,
) -> Dict[str, Any]:
    """
    Centralized, authoritative evaluation and reactivation for expired Risk Acceptances.
    Applies reactivate_expired and restart_sla_expired policies without deleting historical records.

    Each expired bundle gets one ``ra_expired`` audit row naming ``actor`` (the
    scheduled job passes its own ``system_actor``). A dry run writes nothing
    and needs no actor.
    """
    today = today or date.today()
    audit_actor = None if dry_run else _require_audit_actor(actor, "Risk Acceptance expiry")

    expired_ras = (
        session.query(NativeRiskAcceptance)
        .filter(
            NativeRiskAcceptance.expiration_date < today,
            NativeRiskAcceptance.status == "approved",
        )
        .all()
    )

    stats = {
        "expired_ras_found": len(expired_ras),
        "findings_reopened": 0,
        "findings_kept_closed": 0,
        "sla_restarted": 0,
        "reopened_finding_ids": [],
        "issue_updates": [],  # (finding_id, new_due_str)
    }

    for ra in expired_ras:
        reopened_before = stats["findings_reopened"]
        if not dry_run:
            # Tur 5 (R2): the container's current state moves to 'expired';
            # its approved revision — the historical terms somebody approved —
            # is NOT rewritten. The end of the acceptance is a fact about the
            # container, not an edit of the historical approval.
            ra.status = "expired"

        findings = list(ra.findings)
        for f in findings:
            # Check if covered by another valid approved RA or FP or mitigation
            eff = compute_effective_finding_state(f, session=session)
            if not eff["risk_accepted"]:
                # No other approved RA covers it
                f.risk_accepted = False

            if not getattr(ra, "reactivate_expired", True):
                stats["findings_kept_closed"] += 1
                continue

            if eff["risk_accepted"] or eff["false_p"] or eff["mitigated"] or eff["out_of_scope"] or eff["duplicate"]:
                # Another decision keeps it closed
                stats["findings_kept_closed"] += 1
                continue

            # Reopen finding
            if dry_run:
                stats["findings_reopened"] += 1
                continue

            f.risk_accepted = False
            f.active = True
            stats["findings_reopened"] += 1
            stats["reopened_finding_ids"].append(f.id)

            new_due = None
            if getattr(ra, "restart_sla_expired", False):
                prod_id = None
                if f.test and f.test.environment:
                    prod_id = f.test.environment.product_id
                f.sla_expiration_date = SLAService.deadline_for_finding(
                    f, prod_id, base_date=today, session=session)
                f.sla_start_date = today
                if f.sla_expiration_date is not None:
                    new_due = f.sla_expiration_date.isoformat()
                    stats["sla_restarted"] += 1

            stats["issue_updates"].append((f.id, new_due))

            record_lifecycle_event(
                session,
                f.id,
                event_type="ra_expired_reopened",
                old_state="closed",
                new_state="active",
                decision_ref=f"ra:{ra.id}",
                reason=f"Risk Acceptance #{ra.id} expired on {ra.expiration_date.isoformat()}",
                payload={"ra_id": ra.id, "new_sla_due": new_due},
            )

        if not dry_run:
            reopened = stats["findings_reopened"] - reopened_before
            session.add(build_audit_entry(
                "ra_expired",
                target_type="risk_acceptance",
                target_id=ra.id,
                detail=(f"Risk Acceptance #{ra.id} ('{ra.name}') expired on "
                        f"{ra.expiration_date.isoformat()}; {reopened} finding(s) reopened"),
                actor=audit_actor,
            ))

    if not dry_run and len(expired_ras) > 0:
        session.commit()

        # Trigger async issue updates post-commit
        for fid in stats["reopened_finding_ids"]:
            try:
                from utils.async_sync import trigger_finding_sync
                trigger_finding_sync(fid)
            except Exception:
                pass

        try:
            from services.issue_sync_service import sync_risk_acceptance_issue_comment
            for fid, new_due in stats["issue_updates"]:
                msg = "🔓 **Risk Acceptance expired** — finding is active again."
                if new_due:
                    msg += f" SLA restarted, new due date: **{new_due}**."
                sync_risk_acceptance_issue_comment(fid, msg, due_date=new_due)
        except Exception:
            pass

    return stats


def manual_expire_risk_acceptance(
    session,
    ra_id: int,
    actor_email: Optional[str] = None,
    actor_name: Optional[str] = None,
    actor: Optional[AuditActor] = None,
) -> Tuple[bool, str, List[int]]:
    """
    Manually expire a Risk Acceptance bundle.
    Appends the expiry as its own revision (the approved revision's terms are
    immutable history), marks the container 'expired', and uses effective
    finding state computation to only reopen findings not covered by another
    approved RA, FP, or mitigation. Idempotent: a second call is a no-op.
    """
    audit_actor = _require_audit_actor(actor, f"Manual expiry of Risk Acceptance #{ra_id}")
    ra = session.get(NativeRiskAcceptance, ra_id)
    if not ra:
        return False, StateMessage(gettext("Risk Acceptance #%(id)s not found.", id=ra_id), 'not_found'), []

    today = date.today()
    if ra.status != "approved" or (ra.expiration_date and ra.expiration_date < today):
        return False, StateMessage(gettext("Risk Acceptance #%(id)s is not active/approved or already expired.", id=ra_id), 'not_active'), []

    # Tur 5 (R2): the expiry is its own decision, appended as a revision — the
    # approved revision's terms (including its expiration_date) are history and
    # are never rewritten to express it. `effective_revision` resolves the end
    # of the acceptance from the appended record, so the container state, the
    # effective finding state and the audit trail all move together, while the
    # historical approval stays exactly as it was approved.
    from services.risk_approval_service import record_expiration
    actor_id = _resolve_user_id(session, actor_email, actor_name, commit=True)
    record_expiration(session, ra, actor_id=actor_id,
                      reason='Manually expired by an operator.')
    ra.status = "expired"

    reopened_fids = []
    issue_due_updates = []

    for f in list(ra.findings):
        eff = compute_effective_finding_state(f, session=session)
        if not eff["risk_accepted"]:
            f.risk_accepted = False

        if getattr(ra, "reactivate_expired", True) and eff["active"]:
            f.active = True
            reopened_fids.append(f.id)
            new_due = None
            if getattr(ra, "restart_sla_expired", False):
                prod_id = f.test.environment.product_id if (f.test and f.test.environment) else None
                f.sla_expiration_date = SLAService.deadline_for_finding(
                    f, prod_id, base_date=today, session=session)
                f.sla_start_date = today
                if f.sla_expiration_date is not None:
                    new_due = f.sla_expiration_date.isoformat()
            issue_due_updates.append((f.id, new_due))

            record_lifecycle_event(
                session,
                f.id,
                event_type="ra_expired_reopened",
                old_state="closed",
                new_state="active",
                actor_email=actor_email,
                actor_name=actor_name,
                decision_ref=f"ra:{ra.id}",
                reason=f"Risk Acceptance #{ra.id} manually expired",
                payload={"ra_id": ra.id, "new_sla_due": new_due},
            )

    session.add(build_audit_entry(
        "manual_expire",
        target_type="risk_acceptance",
        target_id=ra_id,
        detail=f"Manually expired Risk Acceptance bundle #{ra_id} ('{ra.name}')",
        actor=audit_actor,
    ))
    session.commit()

    for fid in reopened_fids:
        try:
            from utils.async_sync import trigger_finding_sync
            trigger_finding_sync(fid)
        except Exception:
            pass

    try:
        from services.issue_sync_service import sync_risk_acceptance_issue_comment
        for fid, new_due in issue_due_updates:
            msg = "🔓 **Risk Acceptance manually expired** — finding is active again."
            if new_due:
                msg += f" SLA restarted, new due date: **{new_due}**."
            sync_risk_acceptance_issue_comment(fid, msg, due_date=new_due)
    except Exception:
        pass

    return True, StateMessage(gettext("Risk Acceptance '%(name)s' manually expired.", name=ra.name)), reopened_fids


def delete_risk_acceptance_bundle(
    session,
    ra_id: int,
    actor_email: Optional[str] = None,
    actor_name: Optional[str] = None,
    actor: Optional[AuditActor] = None,
) -> Tuple[bool, str]:
    """
    Safely retire or revoke a Risk Acceptance bundle while preserving historical audit trail.
    Re-evaluates effective state for all linked findings so other closures remain intact.
    """
    audit_actor = _require_audit_actor(actor, f"Revocation of Risk Acceptance #{ra_id}")
    ra = session.get(NativeRiskAcceptance, ra_id)
    if not ra:
        return False, StateMessage(gettext("Risk Acceptance #%(id)s not found.", id=ra_id), 'not_found')

    linked_findings = list(ra.findings)
    ra_name = ra.name
    reopened_fids = []

    # Resolved BEFORE anything is mutated: this helper commits, and committing
    # halfway through would leave the bundle revoked with its history, findings
    # and audit entry still unwritten.
    actor_native_id = _resolve_user_id(session, actor_email, actor_name, commit=True)

    ra.status = "revoked"

    # The revocation is APPENDED, never written over the approval it ends.
    # This used to flip every 'approved'/'pending' revision to 'revoked' in
    # place, which made the container and its history agree by destroying the
    # older of the two: the record that somebody approved these terms, on that
    # date, over that scope, was gone. A bundle's current status is a question
    # about the newest record, not permission to edit the oldest one.
    # `effective_revision()` now resolves what binds from the revocation record,
    # so nothing has to be rewritten for the two to agree.
    try:
        from services.risk_approval_service import record_revocation
        record_revocation(session, ra, actor_id=actor_native_id,
                          reason=f"Risk Acceptance bundle #{ra_id} was revoked")
    except ImportError:  # pragma: no cover - defensive
        pass

    for f in linked_findings:
        eff = compute_effective_finding_state(f, session=session)
        f.risk_accepted = eff["risk_accepted"]
        if eff["active"] and not f.active:
            f.active = True
            reopened_fids.append(f.id)
            record_lifecycle_event(
                session,
                f.id,
                event_type="reopened",
                old_state="risk_accepted",
                new_state="active",
                actor_email=actor_email,
                actor_name=actor_name,
                decision_ref=f"ra:{ra_id}",
                reason=f"Risk Acceptance #{ra_id} was revoked",
            )

    actor_id = actor_native_id
    session.add(build_audit_entry(
        "revoke_bundle",
        target_type="risk_acceptance",
        target_id=ra_id,
        detail=f"Revoked Risk Acceptance bundle #{ra_id} ('{ra_name}')",
        actor=audit_actor,
    ))
    session.commit()

    for fid in reopened_fids:
        try:
            from utils.async_sync import trigger_finding_sync
            trigger_finding_sync(fid)
        except Exception:
            pass

    return True, StateMessage(gettext("Risk Acceptance '%(name)s' revoked successfully.", name=ra_name))


def remove_finding_from_risk_acceptance(
    session,
    ra_id: int,
    finding_id: int,
    actor_email: Optional[str] = None,
    actor_name: Optional[str] = None,
    actor: Optional[AuditActor] = None,
    commit: bool = True,
) -> Tuple[bool, str]:
    """
    Remove a single finding from a Risk Acceptance bundle.
    Re-evaluates finding's effective status without breaking independent closures.

    ``commit=False`` leaves the removal in the caller's transaction (RETRO-01's undo runs each finding in a
    savepoint); the caller then commits and runs the issue sync itself.
    """
    audit_actor = _require_audit_actor(actor, f"Removal of finding #{finding_id} from Risk Acceptance #{ra_id}")
    ra = session.get(NativeRiskAcceptance, ra_id)
    if not ra:
        return False, StateMessage(gettext("Risk Acceptance #%(id)s not found.", id=ra_id), 'not_found')

    finding = session.get(NativeFinding, finding_id)
    if not finding:
        return False, StateMessage(gettext("Finding #%(id)s not found.", id=finding_id), 'not_found')

    deleted_count = session.query(NativeRiskAcceptanceFinding).filter_by(
        risk_acceptance_id=ra_id,
        finding_id=finding_id,
    ).delete()

    if deleted_count == 0:
        return False, StateMessage(gettext("Finding #%(id)s is not part of this Risk Acceptance bundle.", id=finding_id), 'not_member')

    session.flush()
    eff = compute_effective_finding_state(finding, session=session)
    finding.risk_accepted = eff["risk_accepted"]
    reopened = False
    if eff["active"] and not finding.active:
        finding.active = True
        reopened = True
        record_lifecycle_event(
            session,
            finding.id,
            event_type="reopened",
            old_state="risk_accepted",
            new_state="active",
            actor_email=actor_email,
            actor_name=actor_name,
            decision_ref=f"ra:{ra_id}",
            reason=f"Removed from Risk Acceptance #{ra_id}",
        )

    actor_id = _resolve_user_id(session, actor_email, actor_name, commit=commit)
    session.add(build_audit_entry(
        "remove_finding_from_ra",
        target_type="risk_acceptance",
        target_id=ra_id,
        detail=f"Removed finding #{finding_id} from Risk Acceptance bundle #{ra_id}",
        actor=audit_actor,
    ))
    if not commit:
        return True, StateMessage(gettext("Finding #%(id)s removed from Risk Acceptance.", id=finding_id))
    session.commit()

    if reopened:
        try:
            from utils.async_sync import trigger_finding_sync
            trigger_finding_sync(finding_id)
        except Exception:
            pass

    return True, StateMessage(gettext("Finding #%(id)s removed from Risk Acceptance.", id=finding_id))


def delete_false_positive_bundle(
    session,
    fp_id: int,
    actor_email: Optional[str] = None,
    actor_name: Optional[str] = None,
    actor: Optional[AuditActor] = None,
    reason: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Withdraw a False Positive bundle, keeping its decision record.

    Recomputes each linked finding from the decisions that REMAIN — it does not
    reopen a finding protected by another false positive, an active RA, a
    mitigation or a duplicate/out-of-scope flag.
    """
    audit_actor = _require_audit_actor(actor, f"Withdrawal of False Positive bundle #{fp_id}")
    fp = session.get(NativeFalsePositive, fp_id)
    if not fp:
        return False, StateMessage(gettext("False Positive bundle #%(id)s not found.", id=fp_id), 'not_found')

    if fp.retired_at is not None:
        return False, StateMessage(gettext("False Positive bundle #%(id)s was already withdrawn.", id=fp_id), 'not_active')

    linked_findings = [junction.finding for junction in fp.findings if junction.finding]
    fp_name = fp.name

    # Retire, do not delete. The container and its links are the record of who
    # called this a false positive and why; an audit line saying a bundle was
    # deleted does not say what the bundle said.
    actor_id = _resolve_user_id(session, actor_email, actor_name, commit=False)
    fp.retired_at = datetime.now(timezone.utc)
    fp.retired_by_id = actor_id
    fp.retired_reason = reason or 'The false positive bundle was withdrawn.'
    session.flush()
    # The bundle's open re-review cases are moot now. Closed here, before the commit below, so the
    # withdrawal, its audit row and these closures are one transaction.
    from services.review_case_service import dismiss_fp_review_cases_for_bundle
    dismiss_fp_review_cases_for_bundle(session, fp, actor=audit_actor)

    for f in linked_findings:
        # Resolve what is LEFT, rather than deriving the answer from the
        # decision being withdrawn. A finding covered by a second, untouched
        # false positive stays closed.
        f.false_p = resolve_false_positive_flag(session, f, exclude_ids={fp_id})
        eff = compute_effective_finding_state(f, session=session)
        f.active = eff["active"]
        f.risk_accepted = eff["risk_accepted"]
        record_lifecycle_event(
            session,
            f.id,
            event_type="reopened" if eff["active"] else "status_update",
            old_state="false_positive",
            new_state="active" if eff["active"] else "closed",
            actor_email=actor_email,
            actor_name=actor_name,
            decision_ref=f"fp:{fp_id}",
            reason=f"False Positive bundle #{fp_id} withdrawn",
        )
        if not f.false_p:
            from services.advisory_content_service import note_false_positive_withdrawn
            note_false_positive_withdrawn(session, f.id, audit_actor)
            # ADV-29: the same for the cross-ecosystem advisory rule's closures.
            from services.cross_ecosystem_fp_service import (
                note_false_positive_withdrawn as note_cross_ecosystem_withdrawn)
            note_cross_ecosystem_withdrawn(session, f.id, audit_actor)

    session.add(build_audit_entry(
        "retire_bundle",
        target_type="false_positive",
        target_id=fp_id,
        detail=f"Withdrew FP bundle #{fp_id} ('{fp_name}'); the decision record is retained",
        actor=audit_actor,
    ))
    session.commit()

    return True, StateMessage(gettext("False Positive bundle withdrawn: '%(name)s'.", name=fp_name))


def remove_finding_from_false_positive(
    session,
    fp_id: int,
    finding_id: int,
    actor_email: Optional[str] = None,
    actor_name: Optional[str] = None,
    actor: Optional[AuditActor] = None,
) -> Tuple[bool, str]:
    """
    Remove a finding from a False Positive bundle.
    Re-evaluates effective state so that other active decisions keep it closed if applicable.

    Refused for a withdrawn (retired) bundle, as withdrawing it again is: its links are the record of which findings
    the withdrawn decision covered. Removing one erased that, and wrote a lifecycle event taking the finding "out of"
    a false positive that was no longer in force.
    """
    audit_actor = _require_audit_actor(actor, f"Removal of finding #{finding_id} from False Positive bundle #{fp_id}")
    fp = session.get(NativeFalsePositive, fp_id)
    if not fp:
        return False, StateMessage(gettext("False Positive bundle #%(id)s not found.", id=fp_id), 'not_found')

    if fp.retired_at is not None:
        return False, StateMessage(gettext("False Positive bundle #%(id)s was already withdrawn.", id=fp_id), 'not_active')

    finding = session.get(NativeFinding, finding_id)
    if not finding:
        return False, StateMessage(gettext("Finding #%(id)s not found.", id=finding_id), 'not_found')

    deleted_count = session.query(NativeFalsePositiveFinding).filter_by(
        false_positive_id=fp_id,
        finding_id=finding_id,
    ).delete()

    if deleted_count == 0:
        return False, StateMessage(gettext("Finding #%(id)s is not part of this False Positive bundle.", id=finding_id), 'not_member')

    session.flush()
    # Same matrix as withdrawing a whole bundle: resolve what is LEFT. Writing
    # False here and then asking compute_effective_finding_state — which reads
    # that flag — reopened a finding still covered by another false positive.
    # `had_bundle=True` because the junction row was just deleted: without it the
    # resolver would see no link at all and read this as a flag-only decision it
    # has no business clearing.
    finding.false_p = resolve_false_positive_flag(session, finding, exclude_ids={fp_id},
                                                  had_bundle=True)
    eff = compute_effective_finding_state(finding, session=session)
    finding.active = eff["active"]
    finding.risk_accepted = eff["risk_accepted"]

    record_lifecycle_event(
        session,
        finding.id,
        event_type="reopened" if eff["active"] else "status_update",
        old_state="false_positive",
        new_state="active" if eff["active"] else "closed",
        actor_email=actor_email,
        actor_name=actor_name,
        decision_ref=f"fp:{fp_id}",
        reason=f"Removed from False Positive bundle #{fp_id}",
    )
    if not finding.false_p:
        from services.advisory_content_service import note_false_positive_withdrawn
        note_false_positive_withdrawn(session, finding.id, audit_actor)
        # ADV-29: the same for the cross-ecosystem advisory rule's closures.
        from services.cross_ecosystem_fp_service import note_false_positive_withdrawn as note_cross_ecosystem_withdrawn
        note_cross_ecosystem_withdrawn(session, finding.id, audit_actor)

    actor_id = _resolve_user_id(session, actor_email, actor_name, commit=True)
    session.add(build_audit_entry(
        "remove_finding_from_fp",
        target_type="false_positive",
        target_id=fp_id,
        detail=f"Removed finding #{finding_id} from FP bundle #{fp_id}",
        actor=audit_actor,
    ))
    session.commit()

    return True, StateMessage(gettext("Finding #%(id)s removed from False Positive bundle.", id=finding_id))


def find_inconsistent_finding_flags(session, limit: int = 1000, project_ids=None) -> List[Dict[str, Any]]:
    """
    Read-only detector for findings with contradictory or inconsistent status flags.
    (e.g., active=True but mitigated is set, or active=True and false_p=True).
    Does NOT mutate data; returns structured diagnostics for audit.

    `project_ids` (TOK-01): only findings of these projects, filtered before the limit; None means all.
    """
    from sqlalchemy import or_, and_

    query = session.query(NativeFinding).filter(
        or_(
            and_(NativeFinding.active == True, NativeFinding.mitigated != None),
            and_(NativeFinding.active == True, NativeFinding.false_p == True),
            and_(NativeFinding.active == True, NativeFinding.risk_accepted == True),
            and_(NativeFinding.active == True, NativeFinding.out_of_scope == True),
            and_(NativeFinding.active == True, NativeFinding.duplicate == True),
        )
    ).order_by(NativeFinding.id.asc())
    if project_ids is not None:
        from services.findings_service import findings_of_projects
        query = query.filter(findings_of_projects(project_ids))

    if limit:
        query = query.limit(limit)

    results = []
    for f in query.all():
        results.append({
            "id": f.id,
            "title": f.title,
            "severity": f.severity,
            "active": f.active,
            "mitigated": f.mitigated.isoformat() if f.mitigated else None,
            "false_p": f.false_p,
            "risk_accepted": f.risk_accepted,
            "out_of_scope": f.out_of_scope,
            "duplicate": f.duplicate,
            "date": f.date.isoformat() if f.date else None,
        })
    return results
