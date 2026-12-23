import logging

logger = logging.getLogger(__name__)


def trigger_finding_sync(finding_id):
    """
    Queue a sync of a finding's linked tracker issue to the finding's current state. Never blocks on the tracker.

    INTG-02 part B: this used to start a daemon thread per call, each with its own connection and its own tracker
    call at once (a bulk action of 500 findings: up to 500 of them). It now stages one obligation in the
    transactional outbox (`services/issue_delivery_service.py`, destination `issue_tracker`), and the minute job
    delivers it at the tracker's pace, retrying a refused call with backoff; the delivery re-reads the finding's
    state, so calling this any number of times for one change is one tracker call. The signature is unchanged for
    its callers: True when an obligation was staged, False when the finding has no linked issue.

    Only a finding with a linked tracker issue gets an obligation: without one the sync has nothing to do, and bulk
    paths (the ADV-13 sweep, bulk false positive) call this once per finding. The check reads the caller's session,
    so a link it created and has not committed yet still counts. The obligation itself is committed on its own
    (`outbox_service.enqueue_committed`): every call site runs after its own commit, and a row staged into a
    committed session would be rolled back with the request.

    INTG-12 part D: a finding in an SCA group has no issue of its own; its change is owed to its group's issue, so a
    member with a linked group issue stages the group's `issue_group_sync` instead (True as well). The delivery
    coalesces the rows of one group, so a bulk action over its members is one tracker change.

    Never raises: a failure to stage is logged with the finding, and the 20-minute sweep still finds the link.
    """
    from models import db
    from models.dashboard import IssueLink, LINK_LINKED
    # A `creating` row (INTG-02, part A) has no issue to sync yet.
    if db.session.query(IssueLink.id).filter(IssueLink.finding_id == finding_id,
                                             IssueLink.link_state == LINK_LINKED).first() is None:
        return _trigger_group_sync(finding_id)

    try:
        from services.issue_delivery_service import stage_issue_sync
        stage_issue_sync(finding_id)
    except Exception as exc:
        logger.error("Issue sync for finding #%s could not be queued: %s", finding_id, exc)
        return False
    logger.debug("Issue sync queued for finding #%s", finding_id)
    return True


def _trigger_group_sync(finding_id):
    """INTG-12 part D: stage the sync of the SCA group `finding_id` is a member of, when that group has a linked
    issue (or an orphaned one: R12D-03, the group then closes its own state). True when one was staged; False for a
    finding in no group (or a group whose issue is not there yet: its creation lists the members it finds open)."""
    from models import db
    from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
    from models.native import NativeIssueGroupMember as Member
    try:
        row = (db.session.query(Member.group_id)
               .join(IssueLink, IssueLink.group_id == Member.group_id)
               .filter(Member.finding_id == finding_id, Member.removed_at.is_(None),
                       IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED))).first())
        if row is None:
            return False
        from services.issue_delivery_service import stage_issue_group_sync
        stage_issue_group_sync(row[0], reason=f'member finding #{int(finding_id)} changed')
    except Exception as exc:
        logger.error("Issue group sync for finding #%s could not be queued: %s", finding_id, exc)
        return False
    logger.debug("Issue group sync queued for the group of finding #%s", finding_id)
    return True
