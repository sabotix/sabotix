"""Awaiting-fix acceptances: the two data repairs of NOFIX-REV-01 (F15, F16) and the rule that stops the first.

Both repairs are one-off, owner-run writes (two scripts kept outside this
repository); the selection rule lives here, once, so the script's dry run, its
apply and the test read the same predicate.

F15, an acceptance that covers no finding. An automatic acceptance (`origin='no_fix'`, status `approved`) is created
together with its `n_risk_acceptance_finding` link and its tracking row in one transaction
(`no_fix_auto_ra_service.create_no_fix_risk_acceptance`), so it cannot start without them. The way it loses them is the
deletion of its finding: `finding_deletion_service.delete_findings_in_scope` removes the link row and the tracking row
and, until NOFIX-REV-01-F15, left the approved acceptance standing with nothing under it (48 on production on
2026-10-24). `reject_acceptances_left_empty` closes that: an automatic acceptance whose every finding is in the
deleted scope is rejected in the same transaction as the deletion.

F16, a finding that is open under an acceptance in force. `active=true` with `risk_accepted=true` is a contradiction
(`FindingsService._robust_active_filter` reads it as "accepted", most lists and the finding page read `active` alone).
Before 0.4.0 (`7cf766c2`, 2026-09-11) a reimport reactivated every inactive finding it saw again, a risk-accepted one
included, and left `risk_accepted` set. The current reimport leaves such a finding alone
(`import_service`, `is_suppressed`); this module only repairs the rows the old code left.
"""
from datetime import date

from sqlalchemy import and_, exists, or_, select, update

from models.native import (NativeFinding, NativeNoFixAutoRA, NativeRiskAcceptance, NativeRiskAcceptanceFinding)
from utils.audit import log_action

ORIGIN_NO_FIX = 'no_fix'

#: The fixed reason the owner-run script writes (NOFIX-REV-01-F15, owner decision 2026-10-24).
ORPHAN_REJECTION_REASON = 'Automatic acceptance without a finding (NOFIX-REV-01-F15)'

#: The reason an automatic acceptance gets when its last finding is deleted.
FINDING_DELETED_REASON = 'The finding it covered was deleted (NOFIX-REV-01-F15)'

ORPHAN_AUDIT_ACTION = 'auto_ra_orphan_rejected'
ACTIVE_ACCEPTED_AUDIT_ACTION = 'auto_ra_active_flag_repaired'


class CountMismatch(Exception):
    """The rows the rule selects are not the number the owner read in the dry run."""

    def __init__(self, found: int, expected: int):
        super().__init__(f'the rule selects {found} row(s), the expected count is {expected}')
        self.found = found
        self.expected = expected


def reject_no_fix_acceptance(ra: NativeRiskAcceptance, reason: str) -> bool:
    """Reject an automatic acceptance: the one mutation the robot's own rejection makes
    (`no_fix_auto_ra_service._deactivate_no_fix_ra`). Only an `approved` acceptance is rejected; what a person ended
    (`expired`, `revoked`) is theirs. Returns True when the status changed."""
    if ra is None or ra.status != 'approved':
        return False
    ra.status = 'rejected'
    ra.rejection_reason = reason
    return True


# ---------------------------------------------------------------------------
# F15: acceptances that cover no finding
# ---------------------------------------------------------------------------

def orphan_acceptance_filters():
    """The exact rule: origin no_fix, status approved, no link row, and no tracking row pointing at it (as the
    acceptance in force or as a retired one)."""
    return (
        NativeRiskAcceptance.origin == ORIGIN_NO_FIX,
        NativeRiskAcceptance.status == 'approved',
        ~exists().where(NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id),
        ~exists().where(or_(NativeNoFixAutoRA.risk_acceptance_id == NativeRiskAcceptance.id,
                            NativeNoFixAutoRA.retired_risk_acceptance_id == NativeRiskAcceptance.id)),
    )


def orphan_acceptances(session) -> list:
    return (session.query(NativeRiskAcceptance)
            .filter(*orphan_acceptance_filters())
            .order_by(NativeRiskAcceptance.id.asc()).all())


def _check_count(found: int, expected, apply: bool) -> None:
    """A write needs the number the owner read in the dry run; a dry run may ask without one."""
    if expected is None:
        if apply:
            raise ValueError('an apply needs the expected count')
        return
    if found != expected:
        raise CountMismatch(found, expected)


def reject_orphan_acceptances(session, actor, expected, *, apply: bool) -> list:
    """Select the orphan acceptances; refuse when their number is not `expected`; with `apply`, reject each with the
    fixed reason and an audit row naming `actor`. Nothing is committed here: the caller commits (all of it, or none)."""
    rows = orphan_acceptances(session)
    _check_count(len(rows), expected, apply)
    if apply:
        for ra in rows:
            reject_no_fix_acceptance(ra, ORPHAN_REJECTION_REASON)
            log_action(ORPHAN_AUDIT_ACTION, target_type='risk_acceptance', target_id=ra.id,
                       detail=(f'Awaiting-fix acceptance #{ra.id} ({ra.name}) rejected: {ORPHAN_REJECTION_REASON}. '
                               f'It was created {ra.created_at:%Y-%m-%d %H:%M} and covers no finding.'),
                       actor=actor, session=session, commit=False)
        session.flush()
    return rows


def reject_acceptances_left_empty(session, scope) -> int:
    """Reject the approved automatic acceptances whose findings are all inside `scope` (a SELECT of finding ids, or a
    list), the rows `delete_findings_in_scope` is about to delete. Call it BEFORE the link rows go: the link is how the
    acceptance is found. An acceptance that also covers a finding outside the scope stays. Commits nothing; returns
    the number rejected."""
    outside = exists().where(NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
                             NativeRiskAcceptanceFinding.finding_id.not_in(scope))
    inside = exists().where(NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
                            NativeRiskAcceptanceFinding.finding_id.in_(scope))
    ids = select(NativeRiskAcceptance.id).where(
        NativeRiskAcceptance.origin == ORIGIN_NO_FIX, NativeRiskAcceptance.status == 'approved',
        inside, ~outside)
    result = session.execute(
        update(NativeRiskAcceptance).where(NativeRiskAcceptance.id.in_(ids))
        .values(status='rejected', rejection_reason=FINDING_DELETED_REASON),
        execution_options={'synchronize_session': False})
    return result.rowcount or 0


# ---------------------------------------------------------------------------
# F16: findings open under an acceptance in force
# ---------------------------------------------------------------------------

def active_accepted_query(session, today: date | None = None):
    """Findings the old reimport reactivated: `active` and `risk_accepted`, nothing else keeping them open or closed,
    tracked as `active` under an approved automatic acceptance that links the finding and has not run out."""
    today = today or date.today()
    return (
        session.query(NativeFinding, NativeNoFixAutoRA, NativeRiskAcceptance)
        .join(NativeNoFixAutoRA, NativeNoFixAutoRA.finding_id == NativeFinding.id)
        .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeNoFixAutoRA.risk_acceptance_id)
        .join(NativeRiskAcceptanceFinding,
              and_(NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
                   NativeRiskAcceptanceFinding.finding_id == NativeFinding.id))
        .filter(NativeFinding.active.is_(True), NativeFinding.risk_accepted.is_(True),
                NativeFinding.mitigated.is_(None), NativeFinding.false_p.is_(False),
                NativeFinding.duplicate.is_(False), NativeFinding.out_of_scope.is_(False),
                NativeNoFixAutoRA.status == 'active',
                NativeRiskAcceptance.origin == ORIGIN_NO_FIX, NativeRiskAcceptance.status == 'approved',
                or_(NativeRiskAcceptance.expiration_date.is_(None), NativeRiskAcceptance.expiration_date >= today))
        .order_by(NativeFinding.id.asc())
    )


def repair_active_accepted_findings(session, actor, expected, *, apply: bool) -> list:
    """Select the findings of `active_accepted_query`; refuse when their number is not `expected`; with `apply`, write
    the flags the acceptance path writes (`create_no_fix_risk_acceptance`: `risk_accepted` set, `active` cleared) and an
    audit row naming `actor` for each. Nothing is committed here. Returns [(finding, tracking row, acceptance)]."""
    rows = active_accepted_query(session).all()
    _check_count(len(rows), expected, apply)
    if apply:
        for finding, tracking, ra in rows:
            finding.risk_accepted = True
            finding.active = False
            log_action(ACTIVE_ACCEPTED_AUDIT_ACTION, target_type='finding', target_id=finding.id,
                       detail=(f'Finding #{finding.id} was open (active) under approved awaiting-fix acceptance '
                               f'#{ra.id}; set to not active, as the acceptance path leaves it (NOFIX-REV-01-F16).'),
                       actor=actor, session=session, commit=False)
        session.flush()
    return rows
