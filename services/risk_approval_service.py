"""
Risk Acceptance approval / dual-control workflow.

Every path that can risk-accept a finding (single, bulk, free-text
new/edit-bundle, or the Auto Risk Acceptance rule engine) goes through
this module so eligibility, self-approval blocking, and cross-product
scoping are enforced in exactly one place instead of being duplicated
(and drifting) across routes.

Creating a request never touches NativeFinding.risk_accepted/.active —
only approve_request() (human) and create_pre_approved() (a pre-vetted
automated rule) do that.
"""
import logging
import time
from datetime import date, datetime, timezone

from flask_babel import gettext

from utils.errors import LocalizedError, N_

logger = logging.getLogger(__name__)

APPROVAL_LEVELS = ['viewer', 'developer', 'maintainer', 'owner']


def _now():
    return datetime.now(timezone.utc)


def _resolve_user_native_id(user, session=None):
    """Look up (never create) the NativeAppUser row matching a logged-in user's email.

    LOGIN-07-F1: ignoring case, like `resolve_native_user_id` that records the requester. A case-sensitive lookup
    here returned None for an approver whose stored e-mail differed only in case, and the self-approval block
    (`approver_native_id == author_id`) then never matched.
    """
    from models import db
    from services.findings_service import find_native_user_by_email
    session = session or db.session
    if not user or not getattr(user, 'email', None):
        return None
    row = find_native_user_by_email(session, user.email)
    return row.id if row else None


class RequesterUnresolved(LocalizedError):
    """LOGIN-07-F3: the requester's n_app_user row could not be found or created, so no request is recorded.

    A request has to name its real author: the self-approval block compares that id with the approver's. The text is
    fixed and carries only the log reference; the cause is in the log under the same reference."""


def _requester_native_id(dojo_service, requester):
    """The requester's n_app_user id, or `RequesterUnresolved` (logged under a reference). Never a fallback id."""
    native_id = dojo_service.resolve_native_user_id(requester.email, display_name=requester.name)
    if native_id is None:
        import uuid
        reference = uuid.uuid4().hex[:12]
        logger.error("[RA_REQUESTER_UNRESOLVED] [correlation_id=%s] no n_app_user id for dashboard user %s; the risk "
                     "acceptance request was not created", reference, getattr(requester, 'id', None))
        raise RequesterUnresolved(N_('Your account could not be identified, so the risk acceptance request was not '
                                     'saved. Try again; if it happens again, give an administrator the reference '
                                     '%(reference)s.'), reference=reference)
    return native_id


def _same_person_by_email(session, user, native_id):
    """Whether `user` (a dashboard user) and the n_app_user row `native_id` have the same normalised e-mail."""
    from models.native import NativeAppUser
    from services.user_identity import normalize_email
    mine = normalize_email(getattr(user, 'email', None))
    if not mine or native_id is None:
        return False
    row = session.get(NativeAppUser, native_id)
    return row is not None and normalize_email(row.email) == mine


def _product_id_for_finding(finding, session=None):
    """Resolve a finding's Project (NativeProject) id.

    Goes through NativeEnvironment.product_id directly. The old chain via
    NativeEnvironment.project_id -> NativeEngagement.product_id silently
    returns None for every environment created after the engagement/environment
    merge, which made this function — and therefore every access and approver
    check built on it — fail closed on all current data. The engagement lookup
    is kept only as a fallback for legacy rows whose product_id was never
    populated.
    """
    from models import db
    from models.native import NativeTest, NativeEnvironment, NativeEngagement
    session = session or db.session
    nt = session.get(NativeTest, finding.test_id)
    if not nt:
        return None
    ne = session.get(NativeEnvironment, nt.environment_id)
    if not ne:
        return None
    if ne.product_id is not None:
        return ne.product_id
    if ne.project_id is not None:
        eng = session.get(NativeEngagement, ne.project_id)
        if eng:
            return eng.product_id
    return None


def _product_ids_for_ra(ra, session=None):
    pids = set()
    for f in ra.findings:
        pid = _product_id_for_finding(f, session=session)
        if pid is not None:
            pids.add(pid)
    return pids


# ---------------------------------------------------------------------------
# Revisions — an approved decision is immutable; a change is a new revision
# ---------------------------------------------------------------------------

REVISION_TERM_FIELDS = ('name', 'proof', 'security_recommendation',
                        'expiration_date', 'reactivate_expired', 'restart_sla_expired')


def _next_revision_no(session, ra_id):
    from models.native import NativeRiskAcceptanceRevision
    from sqlalchemy import func as sa_func
    current = session.query(sa_func.max(NativeRiskAcceptanceRevision.revision_no)) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id).scalar()
    return (current or 0) + 1


def latest_pending_revision(session, ra_id):
    """The revision awaiting a decision, if any. At most one is ever open."""
    from models.native import NativeRiskAcceptanceRevision
    return session.query(NativeRiskAcceptanceRevision) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id,
                NativeRiskAcceptanceRevision.status == 'pending') \
        .order_by(NativeRiskAcceptanceRevision.revision_no.desc()).first()


#: Terminal revision statuses that are DECISIONS. A decision is a historical
#: fact about who decided what, when, and over which scope: it is never edited
#: in place, whatever happens to the bundle afterwards.
DECIDED_REVISION_STATUSES = ('approved', 'rejected', 'superseded', 'revoked')

#: A revocation is recorded as its own appended revision, not by overwriting the
#: approval it ends. The approval really did happen.
REVISION_STATUS_REVOKED = 'revoked'

#: A manual expiration is likewise its own appended revision: the acceptance
#: really was approved with those terms, and ending it early is a later,
#: different decision. The approved revision's dates and scope are never edited
#: in place to express it (Tur 5, R2).
REVISION_STATUS_EXPIRED = 'expired'

#: An open request that will never be decided, because the bundle it belongs to
#: was revoked underneath it. Distinct from 'rejected': nobody rejected it.
REVISION_STATUS_WITHDRAWN = 'withdrawn'


def latest_revocation_revision(session, ra_id):
    """The revocation record on this bundle, if it has one."""
    from models.native import NativeRiskAcceptanceRevision
    return session.query(NativeRiskAcceptanceRevision) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id,
                NativeRiskAcceptanceRevision.status == REVISION_STATUS_REVOKED) \
        .order_by(NativeRiskAcceptanceRevision.revision_no.desc()).first()


def latest_expiration_revision(session, ra_id):
    """The manual-expiration record on this bundle, if it has one."""
    from models.native import NativeRiskAcceptanceRevision
    return session.query(NativeRiskAcceptanceRevision) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id,
                NativeRiskAcceptanceRevision.status == REVISION_STATUS_EXPIRED) \
        .order_by(NativeRiskAcceptanceRevision.revision_no.desc()).first()


def effective_revision(session, ra_id):
    """The approved revision currently in force — the terms that actually bind,
    regardless of any pending revision sitting on top of it.

    A revocation or a manual expiration ends it, and that is resolved HERE
    rather than by rewriting the approval. The bundle row and its revision
    history are two readers of the same decision, and the old code made them
    agree by overwriting the older one: `status='approved'` was flipped to
    'revoked'/'rejected' in place, and `expiration_date` was backdated on the
    approved row itself — so the record of a decision somebody actually made,
    with its actor, date and scope snapshot, was destroyed to express a later,
    different decision. The current state is a question about the newest
    record, not a licence to edit the oldest.
    """
    from models.native import NativeRiskAcceptanceRevision
    approved = session.query(NativeRiskAcceptanceRevision) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id,
                NativeRiskAcceptanceRevision.status == 'approved') \
        .order_by(NativeRiskAcceptanceRevision.revision_no.desc()).first()
    if approved is None:
        return None
    terminal = latest_terminal_decision_revision(session, ra_id)
    if terminal is not None and terminal.revision_no > approved.revision_no:
        return None
    return approved


def latest_terminal_decision_revision(session, ra_id):
    """The newest revocation OR manual-expiration record on this bundle."""
    from models.native import NativeRiskAcceptanceRevision
    return session.query(NativeRiskAcceptanceRevision) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id,
                NativeRiskAcceptanceRevision.status.in_(
                    (REVISION_STATUS_REVOKED, REVISION_STATUS_EXPIRED))) \
        .order_by(NativeRiskAcceptanceRevision.revision_no.desc()).first()


def record_expiration(session, ra, *, actor_id=None, reason=None):
    """Append the manual expiration of `ra` as a new revision. Idempotent.

    Tur 5 (R2): the old manual expiry rewrote `effective_revision`'s approved
    row in place — an approval valid until 2026-10-07 became, retroactively,
    one that ended 2026-09-06. That is the same immutability violation the
    revocation path fixed: the approval happened, with those terms, and the
    expiry is a separate decision. The appended revision snapshots the terms
    that WERE in force, and `effective_revision` resolves the end of the
    acceptance from it without touching the approved row.

    Returns the expiration revision, or None when the model is unavailable.
    """
    try:
        from models.native import NativeRiskAcceptanceRevision
    except ImportError:  # pragma: no cover - defensive
        return None

    ra_id = ra.id if hasattr(ra, 'id') else ra
    existing = latest_expiration_revision(session, ra_id)
    prior = effective_revision(session, ra_id)
    if existing is not None and prior is None:
        # Already expired and nothing has been approved since. Expiring twice
        # must not append a second record of the same event.
        return existing

    source = prior or (ra if hasattr(ra, 'status') else None)
    scope = []
    if prior is not None:
        scope = prior.finding_ids or []
    elif hasattr(ra, 'findings'):
        scope = [f.id for f in ra.findings]

    rev = NativeRiskAcceptanceRevision(
        risk_acceptance_id=ra_id,
        revision_no=_next_revision_no(session, ra_id),
        status=REVISION_STATUS_EXPIRED,
        name=getattr(source, 'name', None),
        proof=getattr(source, 'proof', None),
        security_recommendation=getattr(source, 'security_recommendation', None),
        # The date this DECISION was taken — not a backdated term. The approved
        # revision keeps the date it was approved with.
        expiration_date=date.today(),
        reactivate_expired=bool(getattr(source, 'reactivate_expired', False)),
        restart_sla_expired=bool(getattr(source, 'restart_sla_expired', False)),
        decided_by_id=actor_id,
        decided_at=_now(),
        decision_reason=reason or 'Manually expired by an operator.',
    )
    rev.set_finding_ids(scope)
    session.add(rev)

    open_requests = session.query(NativeRiskAcceptanceRevision) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id,
                NativeRiskAcceptanceRevision.status == 'pending') \
        .all()
    for pending in open_requests:
        pending.status = REVISION_STATUS_WITHDRAWN
        pending.decided_at = _now()
        pending.decision_reason = reason or 'The acceptance was expired before this was decided.'

    session.flush()
    return rev


def record_revocation(session, ra, *, actor_id=None, reason=None):
    """Append the revocation of `ra` as a new revision. Idempotent.

    Snapshots the terms and scope that were in force, so the history says what
    was revoked and not merely that something was. Any still-open request is
    closed as 'withdrawn' — an undecided request cannot survive the bundle, and
    calling it 'rejected' would attribute a decision nobody made.

    Returns the revocation revision, or None when the model is unavailable.
    """
    try:
        from models.native import NativeRiskAcceptanceRevision
    except ImportError:  # pragma: no cover - defensive
        return None

    ra_id = ra.id if hasattr(ra, 'id') else ra
    existing = latest_revocation_revision(session, ra_id)
    prior = effective_revision(session, ra_id)
    if existing is not None and prior is None:
        # Already revoked and nothing has been approved since. Revoking twice
        # must not append a second record of the same event.
        return existing

    source = prior or (ra if hasattr(ra, 'status') else None)
    scope = []
    if prior is not None:
        scope = prior.finding_ids or []
    elif hasattr(ra, 'findings'):
        scope = [f.id for f in ra.findings]

    rev = NativeRiskAcceptanceRevision(
        risk_acceptance_id=ra_id,
        revision_no=_next_revision_no(session, ra_id),
        status=REVISION_STATUS_REVOKED,
        name=getattr(source, 'name', None),
        proof=getattr(source, 'proof', None),
        security_recommendation=getattr(source, 'security_recommendation', None),
        expiration_date=getattr(source, 'expiration_date', None),
        reactivate_expired=bool(getattr(source, 'reactivate_expired', False)),
        restart_sla_expired=bool(getattr(source, 'restart_sla_expired', False)),
        decided_by_id=actor_id,
        decided_at=_now(),
        decision_reason=reason,
    )
    rev.set_finding_ids(scope)
    session.add(rev)

    open_requests = session.query(NativeRiskAcceptanceRevision) \
        .filter(NativeRiskAcceptanceRevision.risk_acceptance_id == ra_id,
                NativeRiskAcceptanceRevision.status == 'pending') \
        .all()
    for pending in open_requests:
        pending.status = REVISION_STATUS_WITHDRAWN
        pending.decided_at = _now()
        pending.decision_reason = reason or 'The acceptance was revoked before this was decided.'

    session.flush()
    return rev


def _record_revision(session, ra, requester_native_id, finding_ids, terms=None, status='pending'):
    """Append a revision row snapshotting the terms + scope being requested."""
    from models.native import NativeRiskAcceptanceRevision
    terms = terms or {}
    rev = NativeRiskAcceptanceRevision(
        risk_acceptance_id=ra.id,
        revision_no=_next_revision_no(session, ra.id),
        status=status,
        name=terms.get('name', ra.name),
        proof=terms.get('proof', ra.proof),
        security_recommendation=terms.get('security_recommendation', ra.security_recommendation),
        expiration_date=terms.get('expiration_date', ra.expiration_date),
        reactivate_expired=bool(terms.get('reactivate_expired', ra.reactivate_expired)),
        restart_sla_expired=bool(terms.get('restart_sla_expired', ra.restart_sla_expired)),
        requested_by_id=requester_native_id,
        requested_at=_now(),
    )
    rev.set_finding_ids(finding_ids)
    session.add(rev)
    session.flush()
    return rev


# Decision origin, recorded on the row rather than inferred from its name.
# Imported from threat_intel_service so there is exactly one vocabulary.
from services.threat_intel_service import (  # noqa: E402
    RA_ORIGIN_HUMAN, RA_ORIGIN_AUTO_RULE,
)


def _acceptance_blocker(finding, already_accepted_ids=()):
    """Why `finding` can no longer be risk-accepted, or None if it still can.

    A finding already accepted under an earlier revision of the same bundle is
    not "closed" for this purpose — re-approving it in a wider revision is a
    no-op, not a silent acceptance of something that was triaged away.
    """
    if finding is None:
        return 'no longer exists'
    if finding.id in already_accepted_ids and finding.risk_accepted:
        return None
    if finding.false_p:
        return 'marked false positive since the request'
    if finding.duplicate:
        return 'marked duplicate since the request'
    if finding.out_of_scope:
        return 'marked out of scope since the request'
    if finding.mitigated is not None:
        return 'mitigated since the request'
    if not finding.active:
        return 'closed since the request'
    return None


def _remaining_acceptance(session, finding_id, excluding_ra_id):
    """A still-valid approved acceptance covering `finding_id`, or None.

    Deliberately answers ONLY the risk-acceptance question. `risk_accepted` is
    a statement about acceptance coverage and nothing else — a false positive
    or a mitigation is a different decision and must not keep the flag of an
    acceptance that no longer covers the finding alive.
    """
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
    from datetime import date as date_

    others = (session.query(NativeRiskAcceptance)
              .join(NativeRiskAcceptanceFinding,
                    NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
              .filter(NativeRiskAcceptanceFinding.finding_id == finding_id,
                      NativeRiskAcceptance.id != excluding_ra_id,
                      NativeRiskAcceptance.status == 'approved')
              .all())
    for ra in others:
        if ra.expiration_date is None or ra.expiration_date >= date_.today():
            return ra
    return None


def _non_acceptance_closure(finding):
    """Why `finding` stays closed regardless of any acceptance, or None."""
    if finding.false_p:
        return 'marked false positive'
    if finding.mitigated is not None:
        return 'mitigated'
    if finding.out_of_scope:
        return 'marked out of scope'
    if finding.duplicate:
        return 'marked duplicate'
    return None


def _release_finding_from_bundle(session, ra_id, finding_id):
    """Unlink one finding from this bundle and recompute its effective state.

    Two independent questions, and conflating them was the bug: `risk_accepted`
    follows ONLY from whether some still-valid acceptance covers the finding,
    while `active` follows from every closing decision together. The first
    version returned early whenever anything else kept the finding closed, so a
    finding that was both false-positived and dropped from its last acceptance
    kept `risk_accepted=True` while no acceptance covered it at all — and would
    have looked accepted again the moment the false positive was withdrawn.

    Returns (reopened, reason): `reopened` is whether the finding went back to
    active; `reason` names what still holds it closed. Staged into the caller's
    transaction — never commits on its own.
    """
    from models.native import NativeFinding, NativeRiskAcceptanceFinding

    session.query(NativeRiskAcceptanceFinding).filter_by(
        risk_acceptance_id=ra_id, finding_id=finding_id).delete()

    finding = session.get(NativeFinding, finding_id)
    if finding is None:
        return False, 'no longer exists'

    still_accepted = _remaining_acceptance(session, finding_id, ra_id)
    other_closure = _non_acceptance_closure(finding)

    finding.risk_accepted = still_accepted is not None
    finding.active = not (finding.risk_accepted or other_closure)

    if finding.active:
        return True, None
    if still_accepted is not None:
        return False, f'still accepted under risk acceptance #{still_accepted.id}'
    return False, other_closure


def scope_product_ids(session, finding_ids):
    """(product_ids, unresolved_finding_ids) for an explicit finding scope."""
    from models.native import NativeFinding
    pids, unresolved = set(), []
    for fid in finding_ids:
        finding = session.get(NativeFinding, fid)
        pid = _product_id_for_finding(finding, session=session) if finding else None
        if pid is None:
            unresolved.append(fid)
        else:
            pids.add(pid)
    return pids, unresolved


def authorize_scope(user, session, finding_ids, min_level='developer'):
    """Split `finding_ids` into (allowed, skipped) by per-project access.

    Checked per finding against ITS OWN project — never once against the
    bundle's pre-existing scope, which is how a finding from a project the
    caller has no rights over would otherwise ride along on a bundle they do.
    """
    from models.native import NativeFinding
    from services.access_service import get_project_access_level
    allowed, skipped = [], []
    min_idx = APPROVAL_LEVELS.index(min_level)
    for fid in finding_ids:
        finding = session.get(NativeFinding, fid)
        if not finding:
            skipped.append((fid, 'not found'))
            continue
        pid = _product_id_for_finding(finding, session=session)
        if pid is None:
            skipped.append((fid, 'project could not be resolved'))
            continue
        if user.role in ('admin', 'sec_admin'):
            allowed.append(fid)
            continue
        level = get_project_access_level(user, pid)
        level_idx = APPROVAL_LEVELS.index(level) if level in APPROVAL_LEVELS else -1
        if level_idx < min_idx:
            skipped.append((fid, 'insufficient access'))
            continue
        allowed.append(fid)
    return allowed, skipped


def get_required_approval_level(product_id, session=None):
    """Minimum access level required to approve a request touching this product.
    Absence of a per-product override means 'maintainer' applies."""
    from models import db
    from models.native import NativeRiskApprovalConfig
    session = session or db.session
    cfg = session.query(NativeRiskApprovalConfig).filter_by(product_id=product_id).first()
    return cfg.min_approver_level if cfg else 'maintainer'


def resolve_eligible_approver_emails(ra, session=None):
    """Candidate recipients for a 'needs your approval' notification: every
    user with direct or team-based membership on a product this bundle
    covers, plus every admin/sec_admin, filtered down to who is_eligible_approver()
    actually says can act on THIS request (so the requester and anyone who
    fails the per-product configured level are correctly excluded)."""
    from models import db, User
    from models.native import NativeProjectMember, NativeTeamMember, NativeProjectTeam
    from services.access_service import is_deactivated
    session = session or db.session

    product_ids = _product_ids_for_ra(ra, session=session)
    candidate_user_ids = set()
    for pid in product_ids:
        for m in session.query(NativeProjectMember).filter_by(product_id=pid).all():
            candidate_user_ids.add(m.user_id)
        team_ids = [t.team_id for t in session.query(NativeProjectTeam).filter_by(product_id=pid).all()]
        if team_ids:
            for tm in session.query(NativeTeamMember).filter(NativeTeamMember.team_id.in_(team_ids)).all():
                candidate_user_ids.add(tm.user_id)

    for u in session.query(User).filter(User.role.in_(['admin', 'sec_admin'])).all():
        candidate_user_ids.add(u.id)

    emails = set()
    for uid in candidate_user_ids:
        u = session.get(User, uid)
        if not u or is_deactivated(u):
            # ACCESS-R2: a deactivated account is asked for nothing (the access resolvers already refuse it a level).
            continue
        eligible, _ = is_eligible_approver(u, ra, session=session)
        if eligible:
            emails.add(u.email)
    return list(emails)


def is_eligible_approver(user, ra, session=None, product_ids=None, requested_by_id=None):
    """Returns (eligible: bool, reason_if_not: str).

    Order matters: self-approval is blocked first, unconditionally, even
    for admin/sec_admin — separation of duties is the entire point of
    this feature. Only after that does the admin/sec_admin bypass apply,
    then the per-product configured level (fail-closed across every
    product a cross-product bundle covers).

    `product_ids` overrides the bundle's *current* links with an explicit scope —
    used when approving a revision, whose scope may be wider than what the
    bundle covered when the previous decision was made. Approving a revision
    must be checked against the scope being approved, never the older one.
    `requested_by_id` likewise overrides who counts as "self" for the
    self-approval block, so the author of THIS revision cannot approve it even
    if someone else opened the original bundle.
    """
    from models import db
    from services.access_service import get_project_access_level
    session = session or db.session

    approver_native_id = _resolve_user_native_id(user, session=session)
    author_id = requested_by_id if requested_by_id is not None else ra.created_by_id
    # LOGIN-07-F3: the e-mail too, not only the id: a request recorded under another n_app_user row of the same
    # person (a duplicate row, an old fallback id) is still their own.
    is_own = author_id is not None and (approver_native_id == author_id
                                        or _same_person_by_email(session, user, author_id))
    return _decide_eligibility(
        user, is_own,
        product_ids_fn=lambda: (product_ids if product_ids is not None
                                else _product_ids_for_ra(ra, session=session)),
        required_level_fn=lambda pid: get_required_approval_level(pid, session=session),
        user_level_fn=lambda pid: get_project_access_level(user, pid),
    )


def _decide_eligibility(user, is_own, product_ids_fn, required_level_fn, user_level_fn):
    """The approver rule, written once: (eligible, reason_if_not).

    `is_own`: the request is this person's own (decided by the caller, which knows how it resolved the author).
    `product_ids_fn()`: the Projects the request covers; read only when the rule gets that far.
    `required_level_fn(pid)`: the Project's `min_approver_level`. `user_level_fn(pid)`: the person's level on it.
    `is_eligible_approver` feeds it one lookup per call; `pending_for_approver` feeds it data it loaded for all
    requests at once (PROFILE-02), so a list of requests costs a fixed number of statements, not three per request.
    """
    if is_own:
        return False, gettext("You cannot approve your own risk acceptance request.")

    from utils.roles import is_read_only
    if is_read_only(user):
        # KC-03: a read-only role approves nothing, whatever grants it holds (they count for nothing anyway).
        return False, gettext("Your role can see every project but cannot change anything.")

    if user.role in ('admin', 'sec_admin'):
        return True, ""

    product_ids = product_ids_fn()
    if not product_ids:
        return False, gettext("Could not resolve the project(s) covered by this request.")

    for pid in product_ids:
        required = required_level_fn(pid)
        if required == 'sec_admin_only':
            return False, gettext("This project requires Security Admin approval.")
        user_level = user_level_fn(pid)
        req_idx = APPROVAL_LEVELS.index(required) if required in APPROVAL_LEVELS else 2
        user_idx = APPROVAL_LEVELS.index(user_level) if user_level in APPROVAL_LEVELS else -1
        if user_idx < req_idx:
            return False, gettext("You do not have sufficient access to approve this request.")

    return True, ""


#: PROFILE-02: how many of the newest pending requests `pending_for_approver` looks at. A page about one person is not
#: the place to walk an unbounded queue; the queue itself (the risk acceptances list) has no such limit.
PENDING_SCAN_CAP = 200


def pending_for_approver(user, session=None, limit=PENDING_SCAN_CAP, access_map=None):
    """Ids of the pending risk acceptances `user` may decide, newest first (PROFILE-02).

    The rule is `is_eligible_approver`'s (`_decide_eligibility`), applied to data read for every request at once:
    at most four SELECTs whatever the number of requests (the pending requests with their Projects, the person's
    n_app_user rows, the Projects' approval levels, the person's access map; the last two only when the rule reaches
    them). Scope is the request's own finding links, as `is_eligible_approver(user, ra)` reads it by default (not a
    pending revision's wider scope, which the risk acceptances list applies when it draws the buttons). Only the
    `limit` newest pending requests are considered. `access_map`: the person's `request_project_access_map` when the
    caller already holds it (the profile's open work does), so it is not read twice.
    """
    from sqlalchemy import func
    from models import db
    from models.native import (NativeAppUser, NativeEngagement, NativeEnvironment, NativeFinding,
                               NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeRiskApprovalConfig,
                               NativeTest)
    from services.access_service import is_deactivated, request_project_access_map
    from services.user_identity import normalize_email
    session = session or db.session

    newest = (session.query(NativeRiskAcceptance.id.label('id'), NativeRiskAcceptance.created_at.label('created_at'),
                            NativeRiskAcceptance.created_by_id.label('created_by_id'))
              .filter(NativeRiskAcceptance.status == 'pending')
              .order_by(NativeRiskAcceptance.created_at.desc(), NativeRiskAcceptance.id.desc())
              .limit(limit).subquery('newest_pending'))
    rows = (session.query(newest.c.id, newest.c.created_at, newest.c.created_by_id,
                          # `_product_id_for_finding`'s rule: the environment's own Project, the legacy engagement's
                          # only where it was never populated.
                          func.coalesce(NativeEnvironment.product_id, NativeEngagement.product_id))
            .select_from(newest)
            .outerjoin(NativeRiskAcceptanceFinding, NativeRiskAcceptanceFinding.risk_acceptance_id == newest.c.id)
            .outerjoin(NativeFinding, NativeFinding.id == NativeRiskAcceptanceFinding.finding_id)
            .outerjoin(NativeTest, NativeTest.id == NativeFinding.test_id)
            .outerjoin(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .outerjoin(NativeEngagement, NativeEngagement.id == NativeEnvironment.project_id)
            .distinct()
            .order_by(newest.c.created_at.desc(), newest.c.id.desc())
            .all())
    if not rows:
        return []

    pids_by_ra, author_by_ra, order = {}, {}, []
    for ra_id, _created, author_id, pid in rows:
        if ra_id not in pids_by_ra:
            pids_by_ra[ra_id] = set()
            author_by_ra[ra_id] = author_id
            order.append(ra_id)
        if pid is not None:
            pids_by_ra[ra_id].add(pid)

    mine = normalize_email(getattr(user, 'email', None))
    own_ids = set()
    if mine and any(a is not None for a in author_by_ra.values()):
        own_ids = {row[0] for row in session.query(NativeAppUser.id)
                   .filter(func.lower(func.trim(NativeAppUser.email)) == mine).all()}

    memo = {}

    def required_level(pid):
        if 'required' not in memo:
            wanted = set().union(*pids_by_ra.values())
            memo['required'] = dict(session.query(NativeRiskApprovalConfig.product_id,
                                                  NativeRiskApprovalConfig.min_approver_level)
                                    .filter(NativeRiskApprovalConfig.product_id.in_(wanted)).all()) if wanted else {}
        return memo['required'].get(pid, 'maintainer')

    def user_level(pid):
        if 'levels' not in memo:
            memo['deactivated'] = is_deactivated(user)
            memo['levels'] = (access_map if access_map is not None else request_project_access_map(user))
        if memo['deactivated']:
            return None
        # `get_project_access_level`: a person with no grant on a Project holds the read-only baseline, 'viewer'.
        return memo['levels'].get(pid, 'viewer')

    eligible = []
    for ra_id in order:
        author_id = author_by_ra[ra_id]
        ok, _reason = _decide_eligibility(
            user, author_id is not None and author_id in own_ids,
            product_ids_fn=lambda ra_id=ra_id: pids_by_ra[ra_id],
            required_level_fn=required_level, user_level_fn=user_level)
        if ok:
            eligible.append(ra_id)
    return eligible


def _find_duplicate_pending_request(session, requester_native_id, finding_ids):
    """An existing pending request by the same requester covering exactly the
    same finding set, or None."""
    from models.native import NativeRiskAcceptance
    if requester_native_id is None:
        return None
    wanted = set(int(f) for f in finding_ids)
    candidates = session.query(NativeRiskAcceptance).filter(
        NativeRiskAcceptance.status == 'pending',
        NativeRiskAcceptance.created_by_id == requester_native_id,
    ).all()
    for ra in candidates:
        if set(f.id for f in ra.findings) == wanted:
            return ra
    return None


def _dispatch_risk_acceptance_prechecks(session, revision, requester):
    """Queue one advisory AI precheck per finding in a pending RA revision.

    This runs after the revision commit. The review is deliberately advisory:
    the AI pipeline persists its opinion for the approval UI but its precheck
    flow has no state mutation or approval/rejection handler. A stable
    ``decision_ref`` plus queue identity makes repeat calls idempotent.

    The work is only recorded (``dispatch=False``): the pending review row and the durable job are written, and the
    minute worker (``process_ai_review_jobs``, under the concurrency ceiling) runs it. A request of 500 findings
    therefore starts no thread of its own. The approval UI already reads the pending row, so it shows "evaluating"
    until the worker has run the review, at most a minute later.
    """
    try:
        from flask import current_app, has_app_context
        if not has_app_context():
            return 0
        app = current_app._get_current_object()
        from services.ai_review_service import (
            RA_PRECHECK_FLOW, should_trigger_ai_review, trigger_ai_review,
        )
    except Exception:
        logger.debug('RA precheck dispatch unavailable', exc_info=True)
        return 0

    queued = 0
    decision_ref = f'ra_precheck:{revision.id}'
    for finding_id in revision.finding_ids:
        try:
            if not should_trigger_ai_review(finding_id):
                continue
            job_id = trigger_ai_review(
                app, finding_id, RA_PRECHECK_FLOW,
                requester.email or '', requester.name or requester.email or '',
                user_note=revision.proof or '', is_sec_admin=False,
                decision_ref=decision_ref, deduplicate=True, dispatch=False,
            )
            if job_id is not None:
                queued += 1
        except Exception:
            logger.exception(
                'Failed to queue RA precheck for revision #%s finding #%s',
                revision.id, finding_id)
    return queued


def create_pending_request(session, requester, dojo_service, finding_ids, name, proof,
                            security_recommendation=None, expiration_date=None,
                            reactivate_expired=True, restart_sla_expired=False):
    """Single unified creation path for every manual Risk Acceptance entry point.

    Drops findings the requester lacks 'developer' access to, and findings
    that are already closed, rather than failing the whole request; never
    touches NativeFinding fields — the request sits at status='pending'
    until an eligible approver acts on it.

    Returns (ra_or_None, skipped_finding_ids). Raises `RequesterUnresolved` when the requester's n_app_user row
    cannot be found or created (LOGIN-07-F3): nothing is written, and the caller shows `exc.user_message()`.
    """
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeFinding
    from services.access_service import get_project_access_level
    from services.findings_service import FindingsService

    requester_native_id = _requester_native_id(dojo_service, requester)

    accepted_ids = []
    skipped_ids = []
    for fid in finding_ids:
        finding = session.get(NativeFinding, fid)
        if not finding:
            skipped_ids.append(fid)
            continue
        # A closed finding -- fixed by a rescan, or already false-positived --
        # carries no live risk, so a request on one would only park an approval
        # for something nobody has to decide about. It reopens on its own if a
        # later scan still reports it, and can be requested then.
        if not FindingsService.is_robust_active(finding):
            skipped_ids.append(fid)
            continue
        pid = _product_id_for_finding(finding, session=session)
        if pid is None:
            skipped_ids.append(fid)
            continue
        # admin already resolves to 'owner' inside get_project_access_level,
        # but sec_admin's fallback there is deliberately 'viewer'-only for
        # products they aren't a member of — same bypass is_eligible_approver
        # grants on the approve/reject side, so sec_admin isn't blocked from
        # *requesting* what it's always allowed to approve.
        if requester.role in ('admin', 'sec_admin'):
            accepted_ids.append(fid)
            continue
        level = get_project_access_level(requester, pid)
        level_idx = APPROVAL_LEVELS.index(level) if level in APPROVAL_LEVELS else -1
        if level_idx < APPROVAL_LEVELS.index('developer'):
            skipped_ids.append(fid)
            continue
        accepted_ids.append(fid)

    if not accepted_ids:
        return None, skipped_ids

    # Idempotency: a double-submitted form (or a retried API call) must not
    # leave two identical pending requests for the same findings by the same
    # requester — an approver would then have to decide the same thing twice,
    # and rejecting one would look like the risk was declined while the other
    # still sat open.
    existing = _find_duplicate_pending_request(session, requester_native_id, accepted_ids)
    if existing is not None:
        logger.info(f"Risk Acceptance request #{existing.id} already pending for the same "
                    f"finding set by the same requester — returning it instead of creating a duplicate.")
        revision = latest_pending_revision(session, existing.id)
        if revision is not None:
            _dispatch_risk_acceptance_prechecks(session, revision, requester)
        return existing, skipped_ids

    ra = NativeRiskAcceptance(
        name=name,
        proof=proof,
        security_recommendation=security_recommendation,
        expiration_date=expiration_date,
        reactivate_expired=reactivate_expired,
        restart_sla_expired=restart_sla_expired,
        created_by_id=requester_native_id,
        owner_id=requester_native_id,
        status='pending',
        origin=RA_ORIGIN_HUMAN,
    )
    session.add(ra)
    session.flush()

    for fid in accepted_ids:
        session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))

    # Revision 1 is the request itself. Every later change to an approved
    # bundle appends another revision rather than editing this one.
    revision = _record_revision(
        session, ra, requester_native_id, accepted_ids, status='pending')

    from utils.audit import commit_audited_transaction
    commit_audited_transaction(
        'risk_acceptance_requested',
        target_type='risk_acceptance', target_id=str(ra.id),
        detail=(f"Requested risk acceptance '{ra.name}' for "
                f"{len(accepted_ids)} finding(s); {len(skipped_ids)} skipped."),
        session=session, actor=requester,
    )
    logger.info(f"Risk Acceptance request #{ra.id} created by {requester.email} for {len(accepted_ids)} finding(s), {len(skipped_ids)} skipped.")

    try:
        from services.email_service import send_risk_acceptance_requested
        emails = resolve_eligible_approver_emails(ra, session=session)
        if emails:
            send_risk_acceptance_requested(emails, ra, len(accepted_ids), requester.email, requester.name)
    except Exception:
        logger.exception(f"Failed to notify approvers for Risk Acceptance request #{ra.id}")

    _dispatch_risk_acceptance_prechecks(session, revision, requester)

    return ra, skipped_ids


def propose_revision(session, ra, requester, dojo_service, terms=None,
                     add_finding_ids=None, remove_finding_ids=None):
    """Open a new pending revision against an already-decided bundle.

    Nothing about the bundle in force changes here: its approved terms, scope
    and expiration keep applying until this revision is itself approved. That is
    the whole point — an approved decision cannot be edited into a different
    decision, only superseded by another approved one.

    Returns (revision_or_None, skipped[(finding_id, reason)], message).
    """
    from utils.audit import commit_audited_transaction

    terms = terms or {}
    try:
        requester_native_id = _requester_native_id(dojo_service, requester)
    except RequesterUnresolved as exc:
        return None, [], exc.user_message()

    open_rev = latest_pending_revision(session, ra.id)
    if open_rev is not None:
        return None, [], gettext("Revision %(no)s of this bundle is already awaiting a decision. Have it approved "
                                 "or rejected before proposing another change.", no=open_rev.revision_no)

    current = effective_revision(session, ra.id)
    base_ids = set(current.finding_ids) if current else set(f.id for f in ra.findings)

    add_ids = [int(f) for f in (add_finding_ids or [])]
    allowed_new, skipped = ([], [])
    if add_ids:
        allowed_new, skipped = authorize_scope(requester, session, add_ids, min_level='developer')

    scope = (base_ids | set(allowed_new)) - set(int(f) for f in (remove_finding_ids or []))
    if not scope:
        return None, skipped, gettext("A revision must still cover at least one finding.")

    changed_terms = {k: v for k, v in terms.items()
                     if k in REVISION_TERM_FIELDS and v != getattr(ra, k)}
    if not changed_terms and scope == base_ids:
        return None, skipped, gettext("Nothing changed.")

    rev = _record_revision(session, ra, requester_native_id, scope, terms=changed_terms, status='pending')
    commit_audited_transaction(
        'risk_acceptance_revision_proposed',
        target_type='risk_acceptance', target_id=str(ra.id),
        detail=(f"Proposed revision {rev.revision_no} of '{ra.name}': "
                f"{len(scope)} finding(s) in scope, changed terms: "
                f"{sorted(changed_terms.keys()) or 'none'}. "
                f"The approved revision stays in force until this one is approved."),
        session=session, actor=requester,
    )

    try:
        from services.email_service import send_risk_acceptance_requested
        emails = resolve_eligible_approver_emails(ra, session=session)
        if emails:
            send_risk_acceptance_requested(emails, ra, len(scope), requester.email, requester.name)
    except Exception:
        logger.exception(f"Failed to notify approvers for revision {rev.revision_no} of Risk Acceptance #{ra.id}")

    _dispatch_risk_acceptance_prechecks(session, rev, requester)

    return rev, skipped, gettext("Revision %(no)s submitted for approval. The current approved terms stay in force "
                                 "until it is approved.", no=rev.revision_no)


def approve_request(session, ra_id, approver, dojo_service, app=None):
    """Approve the bundle's open revision: flips the findings, then (only now)
    runs AI review as an independent technical-validity check on top of the
    human authorization check that just happened.

    Everything that constitutes the decision — the revision's status, the
    bundle's effective terms, the finding flags and the audit row — is written
    in ONE transaction, gated on a conditional UPDATE of the revision from
    'pending'. A second concurrent approver's UPDATE matches zero rows and is
    turned away, so a double-click or two workers cannot produce two decisions
    or a half-flipped bundle.

    Eligibility, expiration and each finding's own state are re-validated HERE,
    against the scope actually being approved — not against whatever was true
    when the request was opened.

    is_sec_admin passed to AI review reflects the APPROVER (the person
    currently exercising authority over this decision), not the original
    requester — the approver is who AI's disagreement would be overriding.
    """
    from sqlalchemy import update
    from datetime import date as date_
    from models.native import (NativeRiskAcceptance, NativeRiskAcceptanceRevision,
                               NativeRiskAcceptanceFinding, NativeFinding)
    from utils.audit import log_action, forward_audit

    ra = session.get(NativeRiskAcceptance, ra_id)
    if not ra:
        return False, gettext("Risk acceptance request not found.")

    rev = latest_pending_revision(session, ra.id)
    if rev is None:
        return False, gettext("This request is already %(status)s and has no change awaiting approval.", status=ra.status)

    scope_ids = rev.finding_ids or [f.id for f in ra.findings]

    # Authority is checked against the scope of THIS revision, and against its
    # own author — a widened revision can never be waved through on the
    # authority that covered the narrower bundle before it.
    product_ids, unresolved = scope_product_ids(session, scope_ids)
    if unresolved:
        return False, gettext("Could not resolve the project for %(num)s finding(s) in this request; refusing to "
                              "approve a scope that cannot be authorized.", num=len(unresolved))
    eligible, reason = is_eligible_approver(
        approver, ra, session=session, product_ids=product_ids,
        requested_by_id=rev.requested_by_id if rev.requested_by_id is not None else ra.created_by_id,
    )
    if not eligible:
        return False, reason

    if rev.expiration_date is not None and rev.expiration_date < date_.today():
        return False, gettext("This request's expiration date has already passed. Update the expiration "
                       "and resubmit rather than approving an acceptance that expires on arrival.")

    prior = effective_revision(session, ra.id)
    already_accepted = set(prior.finding_ids) if prior else set()

    approver_native_id = _resolve_user_native_id(approver, session=session)
    requester_email = ra.created_by.email if ra.created_by else approver.email
    requester_name = (f"{ra.created_by.first_name} {ra.created_by.last_name}".strip()
                       if ra.created_by else approver.name)

    # --- Single transaction: revision claim + flags + links + audit ---------
    accepted_ids, skipped = [], []
    try:
        claimed = session.execute(
            update(NativeRiskAcceptanceRevision)
            .where(NativeRiskAcceptanceRevision.id == rev.id,
                   NativeRiskAcceptanceRevision.status == 'pending')
            .values(status='approved', decided_by_id=approver_native_id, decided_at=_now())
        )
        if claimed.rowcount != 1:
            session.rollback()
            return False, gettext("This request has just been decided by someone else.")

        for fid in scope_ids:
            finding = session.get(NativeFinding, fid)
            blocker = _acceptance_blocker(finding, already_accepted_ids=already_accepted)
            if blocker:
                skipped.append((fid, blocker))
                continue
            accepted_ids.append(fid)
            finding.risk_accepted = True
            finding.active = False

        if not accepted_ids:
            session.rollback()
            return False, gettext("Every finding in this request has been closed or re-triaged since it was "
                                  "raised, so there is nothing left to accept.")

        # Link any finding this revision adds, and supersede the revision it replaces.
        linked = {row.finding_id for row in session.query(NativeRiskAcceptanceFinding)
                  .filter(NativeRiskAcceptanceFinding.risk_acceptance_id == ra.id).all()}
        for fid in accepted_ids:
            if fid not in linked:
                session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))

        if prior is not None and prior.id != rev.id:
            prior.status = 'superseded'

        # The bundle row carries the terms currently in force, so promote the
        # approved revision's terms onto it now that they actually bind.
        ra.name = rev.name if rev.name is not None else ra.name
        ra.proof = rev.proof
        ra.security_recommendation = rev.security_recommendation
        ra.expiration_date = rev.expiration_date
        ra.reactivate_expired = rev.reactivate_expired
        ra.restart_sla_expired = rev.restart_sla_expired
        ra.status = 'approved'
        ra.approved_by_id = approver_native_id
        ra.approved_at = _now()

        # A revision that NARROWS the scope is a decision to stop accepting the
        # findings it drops. Only additions used to be applied, so an approved
        # {a,b} revised to {a} left b linked, risk_accepted and closed — covered
        # by no approved revision at all, and invisible as an open risk.
        # Everything the newly approved revision no longer covers, including
        # members that were SKIPPED: they are not in the approved scope either,
        # so leaving their junctions behind would keep them linked to a bundle
        # whose effective revision does not list them. The prior revision still
        # records that they were once accepted, so no history is lost.
        released, retained = [], []
        for fid in sorted(already_accepted - set(accepted_ids)):
            was_released, why = _release_finding_from_bundle(session, ra.id, fid)
            (released if was_released else retained).append((fid, why))

        # The approved revision records what was actually accepted, not what was
        # asked for — a finding that got false-positived while the request sat in
        # the queue was never part of this decision. What was requested, and why
        # the rest dropped out, is preserved in the audit entry below.
        rev.set_finding_ids(accepted_ids)

        decision_ref = f"ra_revision:{rev.id}"
        skipped_note = "; ".join(f"#{fid} ({why})" for fid, why in skipped)
        released_note = ", ".join(f"#{fid}" for fid, _ in released)
        retained_note = "; ".join(f"#{fid} ({why})" for fid, why in retained)

        # Staged into THIS transaction, not committed separately afterwards: an
        # approval whose audit row cannot be written is an approval nobody can
        # attribute, so the two commit together or not at all.
        audit_entry = log_action(
            'risk_acceptance_approved', target_type='risk_acceptance', target_id=str(ra.id),
            detail=(f"Approved revision {rev.revision_no} of risk acceptance '{ra.name}' "
                    f"covering {len(accepted_ids)} finding(s)"
                    + (f"; {len(skipped)} skipped: {skipped_note}" if skipped else "")
                    + (f"; released from scope: {released_note}" if released else "")
                    + (f"; left closed by another decision: {retained_note}" if retained else "")
                    + f". Decision ref {decision_ref}."),
            session=session, commit=False, actor=approver)

        session.commit()
    except Exception:
        session.rollback()
        logger.exception(f"Failed to approve Risk Acceptance #{ra_id}; no findings were changed.")
        return False, gettext("Approval failed and was rolled back; nothing was changed.")

    forward_audit(audit_entry)
    if skipped:
        logger.warning(f"Risk Acceptance #{ra.id} revision {rev.revision_no}: "
                       f"{len(skipped)} finding(s) not accepted: {skipped_note}")
    if released:
        logger.info(f"Risk Acceptance #{ra.id} revision {rev.revision_no}: "
                    f"released {len(released)} finding(s) dropped from scope: {released_note}")

    # --- Post-commit side effects, bound to the committed decision ----------
    author_id = dojo_service.resolve_auth_user_id(approver.email, display_name=approver.name)
    # An admin's or a sec_admin's approval is kept when AI Review flags it (decision_is_revert_protected).
    from services.ai_review_service import decision_is_revert_protected
    is_sec_admin_approver = decision_is_revert_protected(approver.role)

    # A *time-bound* risk acceptance is a deferral, not a resolution, so its
    # linked tracker issue (if any) is deliberately left open rather than
    # closed like a Mitigated/False Positive would be — see
    # sync_single_finding()'s "Risk Accepted" branch. Instead, comment with
    # the acceptance's own expiration date and push it onto the issue's due
    # date, replacing the (now-irrelevant) original SLA due date.
    #
    # A *permanent* acceptance (no expiration_date — "Forever" in the UI)
    # has no future re-review coming, so there's nothing to keep the issue
    # open and waiting for — trigger_finding_sync() below closes it normally,
    # the same as any other resolved finding.
    is_permanent = ra.expiration_date is None
    due_str = ra.expiration_date.isoformat() if ra.expiration_date else None
    issue_comment = f"⚠️ **Risk Accepted** until **{due_str or 'indefinitely'}** (approved by {approver.name})."
    if ra.proof:
        issue_comment += f"\n\nJustification: {ra.proof}"

    for fid in accepted_ids:
        try:
            dojo_service.add_finding_note(
                fid, f"Risk Acceptance revision {rev.revision_no} approved by {approver.name}.", author_id)
        except Exception:
            pass
        try:
            from utils.async_sync import trigger_finding_sync
            trigger_finding_sync(fid)
        except Exception:
            pass
        if not is_permanent:
            try:
                from services.issue_sync_service import sync_risk_acceptance_issue_comment
                sync_risk_acceptance_issue_comment(fid, issue_comment, due_date=due_str)
            except Exception as e:
                logger.error(f"Failed to sync tracker issue for risk-accepted finding #{fid}: {e}")
        from services.ai_review_service import should_trigger_ai_review, trigger_ai_review
        if app is not None and should_trigger_ai_review(fid):
            trigger_ai_review(app, fid, 'risk_accepted', requester_email or '', requester_name or '',
                               ra.proof or '', is_sec_admin=is_sec_admin_approver,
                               decision_ref=decision_ref)

    try:
        from services.email_service import send_risk_acceptance_decided
        if requester_email:
            send_risk_acceptance_decided(requester_email, ra, 'approved', len(accepted_ids),
                                          approver_email=approver.email, approver_name=approver.name)
    except Exception:
        logger.exception(f"Failed to notify requester for approved Risk Acceptance #{ra.id}")

    message = ""
    if skipped:
        # The per-finding reasons in skipped_note are also the audit's; they stay English (I18N-06 evidence).
        message = gettext("Approved %(accepted)s finding(s). %(skipped)s were not accepted: %(note)s.",
                          accepted=len(accepted_ids), skipped=len(skipped), note=skipped_note)
    return True, message


def reject_request(session, ra_id, approver, reason, dojo_service=None):
    """Reject the bundle's open revision.

    For the original request (revision 1) that closes the bundle as rejected.
    For a later revision, the bundle keeps the decision already in force — its
    approved terms, scope and expiration continue unchanged, and only the
    proposed change is turned down. Either way no finding flag is touched: a
    pending revision never flipped anything.
    """
    from sqlalchemy import update
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceRevision
    from utils.audit import log_action, forward_audit

    ra = session.get(NativeRiskAcceptance, ra_id)
    if not ra:
        return False, gettext("Risk acceptance request not found.")

    rev = latest_pending_revision(session, ra.id)
    if rev is None:
        return False, gettext("This request is already %(status)s and has no change awaiting a decision.", status=ra.status)

    scope_ids = rev.finding_ids or [f.id for f in ra.findings]
    product_ids, _unresolved = scope_product_ids(session, scope_ids)
    eligible, elig_reason = is_eligible_approver(
        approver, ra, session=session, product_ids=product_ids or None,
        requested_by_id=rev.requested_by_id if rev.requested_by_id is not None else ra.created_by_id,
    )
    if not eligible:
        return False, elig_reason

    approver_native_id = _resolve_user_native_id(approver, session=session)
    prior = effective_revision(session, ra.id)

    try:
        claimed = session.execute(
            update(NativeRiskAcceptanceRevision)
            .where(NativeRiskAcceptanceRevision.id == rev.id,
                   NativeRiskAcceptanceRevision.status == 'pending')
            .values(status='rejected', decided_by_id=approver_native_id,
                    decided_at=_now(), decision_reason=reason)
        )
        if claimed.rowcount != 1:
            session.rollback()
            return False, gettext("This request has just been decided by someone else.")

        if prior is None:
            # Nothing was ever approved on this bundle — rejecting the initial
            # request closes it.
            ra.status = 'rejected'
            ra.rejection_reason = reason
        # else: the bundle stays 'approved' on the prior revision's terms.

        kept = ""          # the audit detail's English note
        kept_message = ""  # the same note for the person, in their language
        if prior is not None:
            kept = (f" The approved revision {prior.revision_no} stays in force "
                    f"(expires {prior.expiration_date.isoformat() if prior.expiration_date else 'never'}).")
            kept_message = gettext("The approved revision %(no)s stays in force (expires %(date)s).",
                                   no=prior.revision_no,
                                   date=prior.expiration_date.isoformat() if prior.expiration_date else gettext('never'))

        # Same contract as approve_request: a refusal nobody can attribute is
        # not a recorded decision, so the audit row rides the same transaction.
        audit_entry = log_action(
            'risk_acceptance_rejected', target_type='risk_acceptance', target_id=str(ra.id),
            detail=f"Rejected revision {rev.revision_no} of risk acceptance '{ra.name}': {reason}.{kept}",
            session=session, commit=False, actor=approver)

        session.commit()
    except Exception:
        session.rollback()
        logger.exception(f"Failed to reject Risk Acceptance #{ra_id}.")
        return False, gettext("Rejection failed and was rolled back; nothing was changed.")

    forward_audit(audit_entry)

    if dojo_service is not None:
        author_id = dojo_service.resolve_auth_user_id(approver.email, display_name=approver.name)
        for f in ra.findings:
            try:
                dojo_service.add_finding_note(
                    f.id, f"Risk Acceptance revision {rev.revision_no} rejected by {approver.name}: {reason}", author_id)
            except Exception:
                pass

    try:
        from services.email_service import send_risk_acceptance_decided
        requester_email = ra.created_by.email if ra.created_by else None
        if requester_email:
            send_risk_acceptance_decided(requester_email, ra, 'rejected', len(scope_ids),
                                          approver_email=approver.email, approver_name=approver.name, reason=reason)
    except Exception:
        logger.exception(f"Failed to notify requester for rejected Risk Acceptance #{ra.id}")

    return True, kept_message


AUTO_RISK_ACCEPTANCE_JOB_NAME = 'auto_risk_acceptance_job'


def _claim_auto_risk_daily_slot(session, today, job_name=AUTO_RISK_ACCEPTANCE_JOB_NAME):
    """
    Atomic per-run claim slot guard for the daily Auto Risk Acceptance job.
    Ensures exactly one execution across multi-worker Gunicorn deployments.
    """
    from models import db, ScheduledJobClaim
    from sqlalchemy.exc import IntegrityError

    result = session.execute(
        db.update(ScheduledJobClaim)
        .where(
            ScheduledJobClaim.job_name == job_name,
            db.or_(
                ScheduledJobClaim.last_run_date == None,
                ScheduledJobClaim.last_run_date != today,
            ),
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
    except IntegrityError:
        session.rollback()
        return False


# Severity and risk vocabularies, in ascending order. Defined here rather than
# inside the rule engine so the acceptance boundary and the selection query
# cannot drift apart about what a rule's limits mean.
SEVERITY_ORDER = ['Info', 'Low', 'Medium', 'High', 'Critical']
RISK_ORDER = ['low', 'medium', 'needs_action', 'urgent']


class RuleConfigError(ValueError):
    """An auto-acceptance rule's configuration cannot be applied as written.

    Raised instead of quietly dropping the part that could not be parsed. A rule
    is a policy: applying the half of it that happened to parse is not a smaller
    policy, it is a *different and broader* one — `target_ids="1,corrupt"` used
    to become "just product 1", and an unrecognised `max_severity` used to
    become "no severity limit at all".
    """


def parse_rule_scope(rule):
    """(target_type, target_ids) for `rule`, or raise RuleConfigError.

    `target_ids` is empty for global scope. Every configured id must parse as a
    positive integer; one unusable entry invalidates the whole scope.
    """
    from utils.helpers import parse_object_ids, InvalidObjectId

    target_type = (getattr(rule, 'target_type', None) or 'global').strip().lower()
    if target_type not in ('global', 'product', 'project'):
        raise RuleConfigError(f"unknown target_type '{target_type}'")

    raw_ids = []
    if getattr(rule, 'target_ids', None):
        raw_ids = [x.strip() for x in rule.target_ids.split(',') if x.strip()]
    elif getattr(rule, 'target_id', None) is not None:
        raw_ids = [str(rule.target_id).strip()]

    if target_type == 'global':
        return target_type, []

    if not raw_ids:
        raise RuleConfigError(f"target_type='{target_type}' with no target_ids")
    try:
        ids = parse_object_ids(raw_ids)
    except InvalidObjectId as exc:
        raise RuleConfigError(f"target_ids {rule.target_ids!r} is not a list of ids: {exc}")
    return target_type, ids


def resolve_rule_scope_ids(session, target_type, target_ids):
    """The configured ids, verified to exist. Raises RuleConfigError otherwise.

    A rule pointing at a deleted project is not a rule with a smaller scope; it
    is a rule whose scope cannot be established, and a scope that cannot be
    established is not authority to accept anything.
    """
    from models.native import NativeProduct, NativeProject

    if target_type == 'global':
        return []
    model = NativeProduct if target_type == 'product' else NativeProject
    found = {row[0] for row in session.query(model.id).filter(model.id.in_(target_ids)).all()}
    missing = sorted(set(target_ids) - found)
    if missing:
        raise RuleConfigError(f"{target_type} target(s) {missing} do not exist")
    return sorted(found)


def rule_severity_allowlist(rule):
    """Severities this rule may accept, or None when it sets no limit.

    Raises RuleConfigError for a value that is set but unrecognised — which
    previously disabled the severity limit entirely rather than the rule.
    """
    raw = (getattr(rule, 'max_severity', None) or '').strip()
    if not raw:
        return None
    matched = next((s for s in SEVERITY_ORDER if s.lower() == raw.lower()), None)
    if matched is None:
        raise RuleConfigError(f"max_severity '{raw}' is not one of {SEVERITY_ORDER}")
    return SEVERITY_ORDER[:SEVERITY_ORDER.index(matched) + 1]


def rule_risk_allowlist(rule):
    """Risk levels this rule may accept, or None when it sets no limit."""
    raw = (getattr(rule, 'max_risk_level', None) or '').strip().lower()
    if not raw:
        return None
    if raw not in RISK_ORDER:
        raise RuleConfigError(f"max_risk_level '{raw}' is not one of {RISK_ORDER}")
    return RISK_ORDER[:RISK_ORDER.index(raw) + 1]


def _finding_scope_ids(session, finding):
    """(project_id, portfolio_id) for `finding`, either possibly None.

    Project comes from finding.test.environment.product_id — the post-merge
    chain. Portfolio is that project's prod_type_id.
    """
    from models.native import NativeProject

    project_id = _product_id_for_finding(finding, session=session)
    if project_id is None:
        return None, None
    project = session.get(NativeProject, project_id)
    return project_id, getattr(project, 'prod_type_id', None) if project else None


class RuleRefusal(str):
    """A refusal's text (logged, and quoted in the audit detail) with a stable `code` beside it (RETRO-01 counts
    refusals by it). A str, so every existing reader sees exactly the text it saw before."""

    def __new__(cls, text, code):
        obj = super().__new__(cls, text)
        obj.code = code
        return obj


def _scope_refusal(session, finding, target_type, scope_ids):
    """Why `finding` is outside this rule's configured scope, or None."""
    if target_type == 'global':
        return None
    project_id, portfolio_id = _finding_scope_ids(session, finding)
    if project_id is None:
        # A finding whose project cannot be resolved cannot be shown to be in
        # scope, and unresolvable scope is not authority to accept.
        return RuleRefusal('project could not be resolved', 'scope_unresolved')
    if target_type == 'project':
        if project_id not in scope_ids:
            return RuleRefusal(f'project #{project_id} is outside the rule scope', 'out_of_scope')
        return None
    if portfolio_id is None:
        return RuleRefusal('portfolio could not be resolved', 'scope_unresolved')
    if portfolio_id not in scope_ids:
        return RuleRefusal(f'portfolio #{portfolio_id} is outside the rule scope', 'out_of_scope')
    return None


def _criteria_refusal(rule, finding):
    """Why `finding` does not match the rule's own selection criteria."""
    cve = (getattr(rule, 'cve', None) or '').strip()
    if cve and (finding.cve or '').strip() != cve:
        return RuleRefusal(f'CVE {finding.cve!r} does not match the rule', 'criteria')
    component = (getattr(rule, 'component_name', None) or '').strip()
    if component and component.lower() not in (finding.component_name or '').lower():
        return RuleRefusal(f'component {finding.component_name!r} does not match the rule', 'criteria')
    return None


#: ARG-7: finding classes (`FindingsService.SOURCE_TYPES`) that no automatic risk acceptance rule ever accepts, on any
#: path. A leaked credential needs rotation, not a silent acceptance, and a licence obligation is not a vulnerability.
#: Neither carries a CVE, so the KEV and urgent guards (`auto_action_blocker`) never see them.
NEVER_AUTO_ACCEPTED_CLASSES = frozenset({'secret', 'license'})


def rule_has_selector(cve, component_name):
    """True when a rule names a CVE or a component (ARG-7). A rule with neither selects every finding in its scope;
    the rule form refuses one and `_parse_rule` refuses a stored one."""
    return bool((cve or '').strip() or (component_name or '').strip())


def _finding_classes(session, finding_ids):
    """{finding id: class}: the stored classification, else the finding page's reading in memory (nothing written)."""
    from services.issue_rule_service import source_types_of
    return source_types_of(session, finding_ids)


def _class_refusal(source_type):
    """Why a finding of class `source_type` may never be auto-accepted, or None. An unreadable class is refused too:
    a guard that cannot tell what it is looking at does not let it through."""
    if source_type is None:
        return RuleRefusal('finding class could not be read', 'never_auto_accepted')
    if source_type in NEVER_AUTO_ACCEPTED_CLASSES:
        return RuleRefusal(f'{source_type} findings are never auto-accepted', 'never_auto_accepted')
    return None


def _acceptance_refusal(session, finding, rule, target_type, scope_ids, severities, risks):
    """Why this rule may not accept `finding` right now, or None.

    Runs at the acceptance boundary, against the row as it is at that moment —
    not against whatever the selection query saw. Everything here is a re-check
    on purpose: the engine's query is an optimisation, and a guard that only
    exists in the caller is not a guard on the service.

    That includes the rule's SCOPE. Re-checking severity and threat intel while
    taking the caller's word for which project a finding belongs to left the
    hole open: a valid project-A-only rule, handed a project-B finding, accepted
    it. Scope is the part of a rule that says whose risk this is; it cannot be
    the one part the service does not verify.
    """
    from services.threat_intel_service import auto_action_blocker

    if finding is None:
        return RuleRefusal('no longer exists', 'gone')
    refusal = _scope_refusal(session, finding, target_type, scope_ids)
    if refusal is not None:
        return refusal
    refusal = _criteria_refusal(rule, finding)
    if refusal is not None:
        return refusal
    # ARG-7: after scope and criteria, so the refusal reported for a finding is that of the rule it is about.
    refusal = _class_refusal(_finding_classes(session, [finding.id]).get(finding.id))
    if refusal is not None:
        return refusal
    if severities is not None and finding.severity not in severities:
        return RuleRefusal(f"severity {finding.severity!r} above the rule's limit", 'severity_above_limit')
    if risks is not None and (finding.risk_level or '').strip().lower() not in risks:
        return RuleRefusal(f"risk level {finding.risk_level!r} above the rule's limit", 'risk_above_limit')
    blocker = auto_action_blocker(finding, session=session)
    if blocker is not None:
        return RuleRefusal(blocker, blocker)
    return None


def _parse_rule(session, rule):
    """(target_type, scope_ids, severities, risks) for `rule`, validated as a whole, or raise RuleConfigError."""
    if not rule_has_selector(getattr(rule, 'cve', None), getattr(rule, 'component_name', None)):
        # ARG-7: the form refuses such a rule; a row stored before it, or written past it, never runs.
        raise RuleConfigError('the rule names neither a CVE nor a component, so it would match every finding '
                              'in its scope')
    target_type, scope_ids = parse_rule_scope(rule)
    scope_ids = resolve_rule_scope_ids(session, target_type, scope_ids)
    return target_type, scope_ids, rule_severity_allowlist(rule), rule_risk_allowlist(rule)


def _active_rules(session):
    """The active rules in id order: a finding two rules match goes to the older rule, in the daily engine and in
    a retroactive run alike."""
    from models.dashboard import AutoRiskAcceptanceRule
    return (session.query(AutoRiskAcceptanceRule).filter_by(is_active=True)
            .order_by(AutoRiskAcceptanceRule.id).all())


def _parse_each(session, rules):
    """(rule, parsed) for each of `rules` whose configuration can be applied, in order, parsed as the walk reaches it.
    A rule `_parse_rule` refuses is left out: it accepts nothing."""
    for rule in rules:
        try:
            yield rule, _parse_rule(session, rule)
        except RuleConfigError:
            continue


def _accepting_rule(session, finding, rules=None, parsed_rules=None):
    """(rule, parsed, None) for the first active rule that may accept `finding` now, or (None, None, refusal).

    The refusal reported is that of the first rule the finding is in scope of and matches the criteria of -- the
    rule it is "about" -- or, when there is none, the first refusal of all. `parsed_rules`, a list made once by
    `_parse_each` over the active rules, spares a caller that decides many findings against the same rules (a
    retroactive preview or apply) the query and the parse on every call; the walk and its answer are the same.
    """
    first_refusal = None
    if parsed_rules is None:
        parsed_rules = _parse_each(session, rules if rules is not None else _active_rules(session))
    for rule, parsed in parsed_rules:
        refusal = _acceptance_refusal(session, finding, rule, *parsed)
        if refusal is None:
            return rule, parsed, None
        about = getattr(refusal, 'code', None) not in ('out_of_scope', 'criteria', 'scope_unresolved')
        if first_refusal is None or (about and getattr(first_refusal, 'code', None)
                                     in ('out_of_scope', 'criteria', 'scope_unresolved')):
            first_refusal = refusal
    return None, None, first_refusal or RuleRefusal('no active rule applies', 'no_rule')


def _claim_for_rule(session, rule, finding_id, parsed):
    """Re-check `rule` against the finding as it is now, then take it with a conditional UPDATE on its
    still-open state. Returns the refusal, or None when the finding is now risk accepted (uncommitted).

    The UPDATE's predicate is FindingsService._robust_active_filter() spelled out, so a concurrent triage decision
    wins the race instead of being overwritten.
    """
    from sqlalchemy import update
    from models.native import NativeFinding
    finding = session.get(NativeFinding, finding_id)
    refusal = _acceptance_refusal(session, finding, rule, *parsed)
    if refusal is not None:
        return refusal
    claimed = session.execute(
        update(NativeFinding)
        .where(NativeFinding.id == finding_id,
               NativeFinding.active == True,
               NativeFinding.mitigated.is_(None),
               NativeFinding.false_p == False,
               NativeFinding.duplicate == False,
               NativeFinding.out_of_scope == False,
               NativeFinding.risk_accepted == False)
        .values(risk_accepted=True, active=False)
    )
    if claimed.rowcount != 1:
        return RuleRefusal('state changed between selection and acceptance', 'state_changed')
    return None


def _auto_rule_creator(rule, dojo_service):
    """(native user id, label) of the rule's creator, who stands as the bundle's approver."""
    creator_native_id = None
    if getattr(rule, 'created_by_email', None) and dojo_service is not None:
        try:
            creator_native_id = dojo_service.resolve_native_user_id(
                rule.created_by_email, display_name=rule.created_by_name
            )
        except Exception:
            creator_native_id = None
    creator_label = rule.created_by_name or rule.created_by_email or 'unknown (created before traceability tracking)'
    return creator_native_id, creator_label


def _new_auto_rule_bundle(session, rule, creator_native_id, creator_label, accepted_ids, *, name=None,
                          proof_suffix=''):
    """The pre-approved bundle for findings `rule` accepted: container, revision 1 (what was ACCEPTED, not what
    was proposed) and links. Uncommitted."""
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
    ra = NativeRiskAcceptance(
        name=name or f"Auto-Rule: {rule.rule_name}",
        proof=f"Pre-approved automatically by rule '{rule.rule_name}', created by {creator_label}.{proof_suffix}",
        created_by_id=creator_native_id,
        owner_id=creator_native_id,
        status='approved',
        approved_by_id=creator_native_id,
        approved_at=_now(),
        origin=RA_ORIGIN_AUTO_RULE,
    )
    session.add(ra)
    session.flush()
    _record_revision(session, ra, creator_native_id, accepted_ids, status='approved')
    for fid in accepted_ids:
        session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=fid))
    return ra


def _add_to_auto_rule_bundle(session, ra, finding_id):
    """One more accepted finding in a bundle this run is still building: its link, and revision 1's scope."""
    from models.native import NativeRiskAcceptanceFinding, NativeRiskAcceptanceRevision
    session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding_id))
    revision = (session.query(NativeRiskAcceptanceRevision).filter_by(risk_acceptance_id=ra.id)
                .order_by(NativeRiskAcceptanceRevision.revision_no).first())
    revision.set_finding_ids(list(revision.finding_ids) + [finding_id])


def create_pre_approved(session, rule, finding_ids, dojo_service=None):
    """Accept findings under an auto-acceptance rule, in one transaction.

    Used by the Auto Risk Acceptance job. Authorization happened once, at
    rule-creation time (rule creation is access-gated); this creates an
    already-approved bundle so auto-accepted findings still appear in the Risk
    Acceptance list with full traceability instead of having their fields
    silently flipped.

    **Every safety check is re-run HERE**, at the moment of acceptance. They
    used to live only in the rule engine's selection query, so this function —
    the thing that actually closes findings — accepted whatever ids it was
    handed: a live-KEV finding, an urgent one, one above the rule's own severity
    limit, one a human had already triaged. A guard that exists only in the
    caller is not a guard on the service, and the window between selection and
    write is real: the nightly job queries first and writes afterwards.

    The flip itself is a conditional UPDATE with a rowcount check, so a finding
    someone closed, accepted or false-positived in that window is not
    re-accepted on the strength of a stale read.

    Nothing is created for a refused target: if every candidate is refused, no
    container, link, revision or audit row is written at all.

    Returns the bundle, or None when nothing was accepted.
    """
    from utils.audit import forward_audit, log_action, system_actor

    if not finding_ids:
        return None

    # A rule whose configuration cannot be applied as written accepts nothing —
    # the WHOLE configuration, scope included, validated here rather than
    # trusted from the caller.
    if getattr(rule, 'is_active', True) is False:
        logger.warning("Auto Risk Acceptance: rule '%s' is not active; refusing to accept anything.",
                       getattr(rule, 'rule_name', '?'))
        return None
    try:
        parsed = _parse_rule(session, rule)
    except RuleConfigError as exc:
        logger.warning("Auto Risk Acceptance: rule '%s' not applied — %s",
                       getattr(rule, 'rule_name', '?'), exc)
        return None

    creator_native_id, creator_label = _auto_rule_creator(rule, dojo_service)

    accepted_ids, refused = [], []
    try:
        for fid in finding_ids:
            refusal = _claim_for_rule(session, rule, fid, parsed)
            if refusal is not None:
                refused.append((fid, refusal))
                continue
            accepted_ids.append(fid)

        if not accepted_ids:
            # Nothing was accepted, so nothing may be recorded as having been.
            session.rollback()
            logger.info("Auto Risk Acceptance: rule '%s' accepted nothing; %d finding(s) refused: %s",
                        getattr(rule, 'rule_name', '?'), len(refused), _refusal_note(refused))
            return None

        ra = _new_auto_rule_bundle(session, rule, creator_native_id, creator_label, accepted_ids)

        # AUDIT-09: staged in this transaction; a row that cannot be built rolls the acceptance back (below).
        audit_entry = log_action(
            'auto_risk_accept', target_type='risk_acceptance', target_id=ra.id,
            detail=(f"Pre-approved {len(accepted_ids)} finding(s) via rule '{rule.rule_name}' "
                    f"(created by {creator_label})."
                    + (f" Refused {len(refused)}: {_refusal_note(refused)}" if refused else "")),
            actor=system_actor('Auto risk acceptance rule', email='system@scheduler'),
            session=session, commit=False)
        session.commit()
    except Exception:
        session.rollback()
        logger.exception("Failed to create pre-approved risk acceptance bundle; rolled back.")
        raise

    forward_audit(audit_entry)
    if refused:
        logger.info("Auto Risk Acceptance: rule '%s' refused %d finding(s): %s",
                    rule.rule_name, len(refused), _refusal_note(refused))

    # Post-commit async issue sync, only for what was actually accepted.
    for fid in accepted_ids:
        try:
            from utils.async_sync import trigger_finding_sync
            trigger_finding_sync(fid)
        except Exception:
            pass

    return ra


def _refusal_note(refused, limit=20):
    """Readable '#id (why)' list, truncated so one bad rule cannot flood a log."""
    shown = "; ".join(f"#{fid} ({why})" for fid, why in refused[:limit])
    if len(refused) > limit:
        shown += f"; ... and {len(refused) - limit} more"
    return shown


def _rule_candidate_query(session, rule, target_type, scope_ids, severities):
    """The findings `rule` selects: robust-active, in scope, matching its CVE, component and severity limit. The
    threat-intel and risk-level guards run on the rows afterwards (`_acceptance_refusal`)."""
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject
    from services.findings_service import FindingsService

    # Base query using canonical robust_active filter
    q = session.query(NativeFinding).filter(FindingsService._robust_active_filter())

    if target_type == 'product':
        # Product Portfolio scope (NativeProduct, table n_product_type -> NativeProject.prod_type_id)
        q = (
            q.join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
            .filter(NativeProject.prod_type_id.in_(scope_ids))
        )
    elif target_type == 'project':
        # Project Component scope (NativeProject, table n_product -> NativeEnvironment.product_id)
        q = (
            q.join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .filter(NativeEnvironment.product_id.in_(scope_ids))
        )
    else:
        # Global scope: applies org-wide across all products. parse_rule_scope
        # already rejected every other value.
        pass

    # CVE condition
    if rule.cve:
        q = q.filter(NativeFinding.cve == rule.cve.strip())

    # Component condition (partial match)
    if rule.component_name:
        q = q.filter(NativeFinding.component_name.ilike(f"%{rule.component_name.strip()}%"))

    # Max severity condition — validated before, so it is applied or the
    # rule was skipped; it can no longer silently vanish.
    if severities is not None:
        q = q.filter(NativeFinding.severity.in_(severities))
    return q


def _bulk_intel_map(session, findings):
    """The `n_vuln_intel` rows of `findings`' effective CVEs, in one query per 1,000 CVEs (an `_IntelMap`).

    A failed query marks the map `failed`, so every finding of the page is blocked as 'intel_unavailable', as a failed
    single lookup blocks it. The query runs in a savepoint: its failure does not abort the caller's transaction."""
    from models.native import NativeVulnIntel
    from services.advisory_identity import effective_cve
    from services.threat_intel_service import _IntelMap
    from utils.bulk_sql import chunked

    result = _IntelMap()
    cves = sorted({c for c in (effective_cve(f) for f in findings) if c})
    try:
        with session.begin_nested():
            for part in chunked(cves, 1000):
                result.update({r.cve: r for r in session.query(NativeVulnIntel).filter(NativeVulnIntel.cve.in_(part))})
    except Exception:
        logger.warning("Rule guard: the threat intel bulk lookup failed for %d CVE(s)", len(cves), exc_info=True)
        result = _IntelMap()
        result.failed = True
    return result


def _guard_candidates(session, rule, candidates, risks, *, log_skips=True):
    """The findings of `candidates` (rows of `_rule_candidate_query`) that the rule's row guards let accept, in order.

    The class guard (ARG-7), the threat-intel guard (`auto_action_blocker`: KEV, urgent, unscored, stale) and the
    rule's risk level limit. The daily engine decides through this and so does the rules page's preview
    (`preview_rule_matches`), so the count a person sees before saving is the count the engine would accept. The class
    guard runs here as well as at the acceptance boundary, so a dry run, the stats and the preview count only what
    `create_pre_approved` may accept. `log_skips=False` keeps a preview from writing a log line per finding."""
    from services.threat_intel_service import auto_action_blocker

    classes = _finding_classes(session, [f.id for f in candidates])
    # One intel query for the page, not one lookup per candidate; `auto_action_blocker` reads it the way it reads a
    # lookup of its own (a CVE missing from the map is "no row", a failed query blocks).
    intel_map = _bulk_intel_map(session, [f for f in candidates if _class_refusal(classes.get(f.id)) is None])
    filtered = []
    for f in candidates:
        refusal = _class_refusal(classes.get(f.id))
        if refusal is not None:
            if log_skips:
                logger.info("Auto Risk Acceptance: finding #%s skipped by rule '%s' (%s).",
                            f.id, rule.rule_name, refusal)
            continue
        blocker = auto_action_blocker(f, session=session, vuln_intel_map=intel_map)
        if blocker is not None:
            if log_skips:
                logger.info(
                    f"Auto Risk Acceptance: finding #{f.id} skipped by rule '{rule.rule_name}' ({blocker})."
                )
            continue
        filtered.append(f)

    # Max risk level condition, same contract as severity.
    if risks is not None:
        filtered = [f for f in filtered
                    if (f.risk_level or '').strip().lower() in risks]
    return filtered


#: The rules page's preview (UX audit M5): at most this many matches are counted ("more than 1,000" past it), reading the
#: candidates in keyset pages of `PREVIEW_PAGE` rows by id and at most `PREVIEW_SCAN_LIMIT` candidate rows in all, so a
#: criterion that selects nothing on a large table cannot make the request read all of it.
PREVIEW_COUNT_CAP = 1000
PREVIEW_PAGE = 500
PREVIEW_SCAN_LIMIT = 5000
PREVIEW_SAMPLE = 5
#: The preview's wall-clock budget in seconds, over all its pages: past it the answer is 'too_slow' (the lower bound
#: counted so far would read as "more than the cap" on the form, which it is not).
PREVIEW_DEADLINE_SECONDS = 5.0


class RulePreview(dict):
    """`preview_rule_matches`' answer: count, capped, sample (findings), refused (a stable code or None)."""


def preview_rule_matches(session, rule, *, cap=None, page=None, scan_limit=None, sample=None, deadline=None):
    """What `rule` would accept among today's open findings, without accepting anything (nothing is written).

    `rule` is anything with the rule's columns (a saved row, or a `SimpleNamespace` of the form's values). The scope,
    criteria and guards are the engine's: `_parse_rule` (the selector requirement, scope and limits, as a whole),
    `_rule_candidate_query` (robust active, scope, CVE, component, severity) and `_guard_candidates` (class, KEV,
    urgent, unscored, stale, risk level). A rule the engine would skip answers `refused` with a code instead:
    'no_selector', 'no_scope' (a Product or Project scope without a target) or 'invalid' (anything else
    `_parse_rule` refuses); 'too_slow' is the deadline's.

    Returns {'count': matches counted, 'capped': True when there are more than `count` (the cap, or the scan bound,
    was reached), 'sample': up to `sample` findings, 'refused': code or None}. Cost: one keyset page of `page` rows by
    primary key per step, at most `scan_limit` rows read, and `deadline` seconds (`PREVIEW_DEADLINE_SECONDS`) in all:
    a preview still unfinished after the last page that crossed it answers `refused` 'too_slow'; with a CVE the
    partial index `ix_n_finding_cve_open` serves it, a component-only criterion filters open rows in id order and
    stops at the bound."""
    from models.native import NativeFinding
    cap = PREVIEW_COUNT_CAP if cap is None else cap
    page = PREVIEW_PAGE if page is None else page
    scan_limit = PREVIEW_SCAN_LIMIT if scan_limit is None else scan_limit
    sample = PREVIEW_SAMPLE if sample is None else sample
    deadline = PREVIEW_DEADLINE_SECONDS if deadline is None else deadline
    started = time.monotonic()

    def refused(code):
        return RulePreview(count=0, capped=False, sample=[], refused=code)

    if not rule_has_selector(getattr(rule, 'cve', None), getattr(rule, 'component_name', None)):
        return refused('no_selector')
    try:
        target_type, scope_ids, severities, risks = _parse_rule(session, rule)
    except RuleConfigError:
        target_type = (getattr(rule, 'target_type', None) or 'global').strip().lower()
        if target_type in ('product', 'project') and not (getattr(rule, 'target_ids', None) or '').strip():
            return refused('no_scope')
        return refused('invalid')

    query = _rule_candidate_query(session, rule, target_type, scope_ids, severities).order_by(NativeFinding.id)
    matches, scanned, last_id, capped = [], 0, 0, False
    while True:
        size = min(page, scan_limit - scanned)
        if size <= 0:
            capped = True       # candidates may remain past the bound
            break
        rows = query.filter(NativeFinding.id > last_id).limit(size).all()
        scanned += len(rows)
        matches.extend(_guard_candidates(session, rule, rows, risks, log_skips=False))
        if len(matches) > cap:
            capped = True
            break
        if len(rows) < size:
            break               # the candidates ran out
        if time.monotonic() - started >= deadline:
            return refused('too_slow')      # more pages remain and the budget is spent
        last_id = rows[-1].id
    return RulePreview(count=min(len(matches), cap), capped=capped, sample=matches[:sample], refused=None)


def run_auto_risk_acceptance_rules(session, dojo_service=None, dry_run=False):
    """
    Consolidated Auto Risk Acceptance Rule Engine.

    Evaluates all active AutoRiskAcceptanceRule policies against active findings:
    - Scopes to targeted products/projects:
      * 'global': no project/product filter.
      * 'product': NativeProduct portfolio (prod_type_id in n_product). Fail-closed on empty/corrupted IDs.
      * 'project': NativeProject component (product_id in n_environment). Fail-closed on empty/corrupted IDs.
    - Requires robust-active findings: NativeFinding.active == True, mitigated IS NULL,
      false_p == False, duplicate == False, out_of_scope == False, risk_accepted == False.
    - Matches rule criteria: cve, component_name (ilike), max_severity. A rule naming neither a CVE nor a
      component is skipped (ARG-7, `_parse_rule`).
    - Secret and licence findings are never accepted (ARG-7, `NEVER_AUTO_ACCEPTED_CLASSES`).
    - Threat-intel guardrails (via auto_action_blocker):
      * Live KEV check (NativeVulnIntel) — KEV findings are unconditionally blocked.
      * Risk level floor — 'urgent' findings are unconditionally blocked.
      * Unscored findings (risk_level empty/null) are refused/blocked.
      * Stale scores (predating live intel update) are refused/blocked.
      * rule.max_risk_level ('low', 'medium', 'needs_action') respected.
    - Bundles and pre-approves matching findings per rule in an atomic transaction.

    Returns dict with summary statistics: {'rules_evaluated': N, 'rules_matched': M, 'findings_accepted': K, 'skipped': [...]}.
    """
    rules = _active_rules(session)
    stats = {
        'rules_evaluated': len(rules),
        'rules_matched': 0,
        'findings_accepted': 0,
        'skipped_rules': [],
    }

    if not rules:
        logger.info("Auto Risk Acceptance: No active rules configured.")
        return stats

    def _skip(rule, reason):
        message = f"Rule #{rule.id} ('{rule.rule_name}') skipped: {reason}"
        logger.warning(message)
        stats['skipped_rules'].append({'rule_id': rule.id, 'rule_name': rule.rule_name,
                                       'reason': message})

    for rule in rules:
        # The rule's configuration is validated as a WHOLE, before any of it is
        # applied. Dropping the parts that failed to parse used to turn a
        # corrupt rule into a broader one: `target_ids="1,corrupt"` became "just
        # product 1", and an unrecognised max_severity/max_risk_level removed
        # that limit entirely rather than disabling the rule.
        try:
            target_type, parsed_ids, severities, risks = _parse_rule(session, rule)
        except RuleConfigError as exc:
            _skip(rule, str(exc))
            continue

        matched = _rule_candidate_query(session, rule, target_type, parsed_ids, severities).all()
        if not matched:
            continue

        # Post-query class, threat-intel and risk level guards, in the one function the rules page's preview reads too.
        filtered = _guard_candidates(session, rule, matched, risks)

        finding_ids = [f.id for f in filtered]
        if not finding_ids:
            continue

        stats['rules_matched'] += 1
        if dry_run:
            stats['findings_accepted'] += len(finding_ids)
            logger.info(f"Auto Risk Acceptance [DRY RUN]: Rule '{rule.rule_name}' would accept {len(finding_ids)} finding(s): {finding_ids}")
            continue

        try:
            ra = create_pre_approved(session, rule, finding_ids, dojo_service=dojo_service)
            if ra:
                stats['findings_accepted'] += len(finding_ids)
                logger.info(f"Auto Risk Acceptance: Rule '{rule.rule_name}' accepted {len(finding_ids)} finding(s) under RA #{ra.id}.")
        except Exception as e:
            logger.error(f"Auto Risk Acceptance: Rule '{rule.rule_name}' failed to execute: {e}")
            session.rollback()

    return stats


def find_orphaned_risk_accepted_findings(session, limit=1000, project_ids=None):
    """
    Read-only detection of orphaned risk-accepted findings.

    Identifies findings that have `risk_accepted == True` in `n_finding`
    but have no active linking container in `NativeRiskAcceptanceFinding`
    (e.g., from legacy direct field flips or historical unlinked scripts).

    Does NOT reopen findings; returns detailed diagnostic reports for audits.

    `project_ids` (TOK-01): only findings of these projects, filtered before the limit; None means all.
    """
    from models.native import NativeFinding, NativeRiskAcceptanceFinding

    query = (
        session.query(NativeFinding)
        .outerjoin(
            NativeRiskAcceptanceFinding,
            NativeFinding.id == NativeRiskAcceptanceFinding.finding_id,
        )
        .filter(
            NativeFinding.risk_accepted == True,
            NativeRiskAcceptanceFinding.risk_acceptance_id == None,
        )
        .order_by(NativeFinding.id.asc())
    )
    if project_ids is not None:
        from services.findings_service import findings_of_projects
        query = query.filter(findings_of_projects(project_ids))

    if limit:
        query = query.limit(limit)

    orphaned = query.all()
    results = []
    for f in orphaned:
        results.append({
            'id': f.id,
            'title': f.title,
            'severity': f.severity,
            'risk_level': getattr(f, 'risk_level', None),
            'cve': f.cve,
            'component_name': f.component_name,
            'component_version': f.component_version,
            'active': f.active,
            'mitigated': f.mitigated.isoformat() if f.mitigated else None,
            'date': f.date.isoformat() if f.date else None,
        })
    return results
