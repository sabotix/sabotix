"""
services/issue_link_health_service.py -- what a link learns from the tracker's failures and reads (INTG-02 part C).

Three things are kept on the `issue_link` row (migration 201), and this module is the one place that writes them:

- **The last error** (`last_error_class`, `last_error`, `last_error_at`): every failed call about the link, write or
  read, records its class (`services/issue_tracker/errors.py`) and the adapter's sentence (SEC-10 applied: a fixed
  text with a reference, never the provider's body). The next call that works clears it; a read that works leaves
  the classes a read cannot disprove (`STICKY`: a reopen the tracker cannot do, a request it refuses as malformed).
- **Orphaned** (`link_state='orphaned'`): a 404 is resolved into `issue_missing` (the target answers, the issue does
  not) or `target_missing` (the project, repository or key does not answer either; GitLab says 404 for a project the
  token can no longer see, so this is also "permission lost" there). Nothing more is written to an orphaned link.
  The drift sweep keeps reading it: an issue that answers again restores the link. A new issue for the finding
  replaces it (`issue_creation_service`).
- **The tracker's own state** (`tracker_state`, `tracker_state_at`): written by the drift sweep's read only (K8 a).

Orphaning, restoring and replacing a link are audited as the system actor `issue_sync` (best effort, R6), with the
issue's URL in the detail, so a person can still find an issue the application stopped writing to.
"""
import logging
from datetime import datetime, timezone

from models import db
from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
from services.issue_tracker import errors as tracker_errors

logger = logging.getLogger(__name__)

AUDIT_ACTOR_NAME = 'issue_sync'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def audit_actor():
    from utils.audit import system_actor
    return system_actor(AUDIT_ACTOR_NAME)


def audit(action, finding_id, detail, *, group_id=None):
    """A best-effort audit row for an unattended tracker event (R6): it never raises and never touches the
    caller's session (`log_action`'s isolated mode). The row of an SCA group's issue (INTG-12 part D; the link has no
    finding) names the group: `group_id` makes the target `issue_group`."""
    target_type, target_id = ('issue_group', group_id) if finding_id is None and group_id is not None \
        else ('finding', finding_id)
    try:
        from utils.audit import log_action
        log_action(action, target_type=target_type, target_id=target_id, detail=detail, actor=audit_actor())
    except Exception as exc:  # pragma: no cover - log_action is best effort already
        logger.warning("Issue sync: the audit row %s for %s #%s was not written: %s", action, target_type, target_id,
                       exc)


def _owner_text(finding_id, group_id):
    """'finding #5' or 'issue group #2': whose issue a link is, for a log line."""
    return f"issue group #{group_id}" if finding_id is None and group_id is not None else f"finding #{finding_id}"


def record_link_error(link_id, failure, *, error_class=None, now=None):
    """Record `failure` (an adapter's error) as the link's last error; the class written."""
    error_class = error_class or tracker_errors.error_class_of(failure)
    db.session.execute(
        db.update(IssueLink).where(IssueLink.id == link_id)
        .values(last_error_class=error_class, last_error=str(failure or '')[:500], last_error_at=now or _now())
        .execution_options(synchronize_session=False))
    db.session.commit()
    return error_class


def clear_link_error(link_id, *, after_read=False):
    """Clear the link's last error after a call that worked. `after_read`: the call was a read, which does not
    disprove a sticky class."""
    conditions = [IssueLink.id == link_id, IssueLink.last_error_class.isnot(None)]
    if after_read:
        conditions.append(IssueLink.last_error_class.notin_(tuple(tracker_errors.STICKY)))
    db.session.execute(
        db.update(IssueLink).where(*conditions)
        .values(last_error_class=None, last_error=None, last_error_at=None)
        .execution_options(synchronize_session=False))
    db.session.commit()


def resolve_not_found(tracker, project_ref):
    """After a 404 on an issue: `issue_missing` when the target still answers, `target_missing` when it does not,
    None when the tracker could not say (the 404 then stays a plain failure and is retried)."""
    try:
        exists = tracker.target_exists(project_ref) if hasattr(tracker, 'target_exists') else None
    except Exception as exc:
        from utils.errors import log_internal_error
        log_internal_error('ISSUE_TARGET_CHECK', exc)
        exists = None
    if exists is True:
        return tracker_errors.ISSUE_MISSING
    if exists is False:
        return tracker_errors.TARGET_MISSING
    return None


def orphan_link(link_id, error_class, failure, *, now=None):
    """Move the link from `linked` to `orphaned` with its reason; True for the call that did (audited once)."""
    now = now or _now()
    link = db.session.get(IssueLink, link_id)
    if link is None:
        return False
    finding_id, group_id, tracker_type = link.finding_id, link.group_id, link.tracker_type or 'gitlab'
    number, url, project_ref = link.display_issue_number, link.display_issue_url, link.tracker_project_ref
    result = db.session.execute(
        db.update(IssueLink).where(IssueLink.id == link_id, IssueLink.link_state == LINK_LINKED)
        .values(link_state=LINK_ORPHANED, last_error_class=error_class, last_error=str(failure or '')[:500],
                last_error_at=now)
        .execution_options(synchronize_session=False))
    won = result.rowcount == 1
    db.session.commit()
    if won:
        reason = ('the issue is no longer there' if error_class == tracker_errors.ISSUE_MISSING
                  else 'its project is gone, or the token can no longer see it')
        logger.warning("Issue link #%s of %s is orphaned: %s issue #%s in %s (%s).",
                       link_id, _owner_text(finding_id, group_id), tracker_type, number, project_ref, reason)
        audit('issue_link_orphaned', finding_id,
              f"{tracker_type} issue #{number} at {url} in {project_ref} is no longer written to: {reason} "
              f"({error_class}). A new issue can be created for the "
              f"{'finding' if group_id is None else 'group'}.", group_id=group_id)
    return won


def restore_link(link_id):
    """Move an orphaned link back to `linked` (its issue answered a read again); True for the call that did."""
    link = db.session.get(IssueLink, link_id)
    if link is None:
        return False
    finding_id, group_id, tracker_type = link.finding_id, link.group_id, link.tracker_type or 'gitlab'
    number, url = link.display_issue_number, link.display_issue_url
    result = db.session.execute(
        db.update(IssueLink).where(IssueLink.id == link_id, IssueLink.link_state == LINK_ORPHANED)
        .values(link_state=LINK_LINKED, last_error_class=None, last_error=None, last_error_at=None)
        .execution_options(synchronize_session=False))
    won = result.rowcount == 1
    db.session.commit()
    if won:
        logger.info("Issue link #%s of %s is restored: %s issue #%s answers again.",
                    link_id, _owner_text(finding_id, group_id), tracker_type, number)
        audit('issue_link_restored', finding_id,
              f"{tracker_type} issue #{number} at {url} answers again; the link is written to again",
              group_id=group_id)
    return won


def settle_failure(link_id, tracker, project_ref, failure):
    """Record what `failure` (an adapter's error about link `link_id`) means for the link; the resulting class.

    A 404 is resolved first (`resolve_not_found`): a missing issue or target orphans the link. Every other class
    is recorded as the link's last error. Never raises: the caller is in the middle of a sync or a delivery.
    """
    error_class = tracker_errors.error_class_of(failure)
    try:
        if error_class == tracker_errors.NOT_FOUND:
            resolved = resolve_not_found(tracker, project_ref)
            if resolved in tracker_errors.ORPHANING:
                orphan_link(link_id, resolved, failure)
                return resolved
        record_link_error(link_id, failure, error_class=error_class)
    except Exception as exc:
        db.session.rollback()
        from utils.errors import log_internal_error
        log_internal_error('ISSUE_LINK_HEALTH', exc)
    return error_class
