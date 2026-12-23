"""services/issue_group_sync_service.py -- an SCA group's issue follows its members (INTG-12 part D; plan §3.2).

`issue_group_service` (part C) opens a group's issue. This module is what keeps it true afterwards, the way
`issue_sync_service.sync_single_finding` does for a finding's issue, with the same order, claim and comment rules:

- **Closed when every member is closed.** The wish is read from the members' states with the drift sweep's own SQL
  (`issue_drift_service.close_clauses`), so a group and a finding of one state agree: the group wants its issue
  *closed* when every member is effectively closed and none is only deferred by a time-bound risk acceptance (that is
  a deferral, not a resolution: the issue stays open), wants it *open* when at least one member is not effectively
  closed, and otherwise leaves it alone. A group left without members (its findings were deleted) wants it closed.
- **The close reason** is `issue_sync_service.close_reason_of` of the members: `mitigated` when every closed member
  is mitigated, else the first reason that is not (members in id order). GitHub says `completed` / `not_planned`,
  Jira closes by its policy (INTG-06); the group closes through the same `_close`.
- **Reopened when a member is open again** (`reopen_issue`), one comment naming the open members.
- **One comment per change.** The tracker is changed first, then the link's status is claimed
  (`_claim_status_change`), and only the sync that won the claim comments; a comment the tracker refused is owed from
  the delivery queue (`stage_issue_group_comment`).
- **A closed group takes no new member (K60 a)** and a closed group's reopening cannot make a second open group of
  one component and version (`uq_issue_group_open_key`): when a member becomes open again while a newer group of that
  component and version is open, the reopened members move to the newer group (announced there by a comment) and the
  closed group's issue stays closed. A finding is in one group, so this is a move of its membership, not a copy.
- **K8 a**: nothing here reads the tracker or writes a finding. What a person did on the tracker is shown by the
  readers (`issue_group_reader_service`); the group's state follows the members only.

The group's own state (`n_issue_group.state`) is flipped before the tracker is asked (close) or before the tracker
is asked to reopen, with its audit row in the same transaction, so a failed tracker call is retried by the next sync
from a state that already says what the group is. A group whose issue is not there yet (no row, a `creating` claim)
has nothing to change on a tracker; only an empty group is closed in that case. A group whose issue is orphaned
(R12D-03) closes its own state as soon as it wants its issue closed, with or without members, so the next finding
of that component opens a group of its own; the link stays orphaned for a person to restore or replace.
"""
import logging
from dataclasses import dataclass
from datetime import date, datetime, timezone

from sqlalchemy import case, func, not_, select
from sqlalchemy.exc import IntegrityError

from models import db

logger = logging.getLogger(__name__)

WANT_CLOSE = 'close'
WANT_OPEN = 'open'
#: What a close reason is called in the comment (English: a comment is written once for every reader).
REASON_WORDS = {'mitigated': 'mitigated', 'risk_accepted': 'risk accepted', 'false_p': 'false positive',
                'duplicate': 'duplicate', 'out_of_scope': 'out of scope'}
#: How many open members a reopen comment names; the rest are on the group's issue already.
COMMENT_MEMBER_LIMIT = 10
#: `_reopen_group_state` answers.
REOPENED = 'reopened'
MOVED = 'moved'
UNCHANGED = 'unchanged'

_LOG_TAG = 'ISSUE_GROUP_SYNC'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass(frozen=True)
class MemberState:
    """What a group's members say about its issue: how many there are, how many want it closed, how many are open."""
    total: int
    closable: int           # members the sync would close an issue for (effectively closed, not deferred)
    active: int             # members that are not effectively closed
    reason: str | None = None

    @property
    def want(self):
        """`WANT_CLOSE`, `WANT_OPEN`, or None (only deferred members are left: the issue stays as it is)."""
        if self.total == self.closable:
            return WANT_CLOSE
        if self.active > 0:
            return WANT_OPEN
        return None


def member_state(session, group_id, *, today=None):
    """The `MemberState` of a group, read in one query (two when its issue is to close, for the reason)."""
    from models.native import NativeFinding as F, NativeIssueGroupMember as M
    from services.issue_drift_service import close_clauses
    from services.issue_sync_service import close_reason_of
    should_close, effectively_closed = close_clauses(F, today or date.today())
    total, closable, active = session.execute(
        select(func.count(F.id),
               func.coalesce(func.sum(case((should_close, 1), else_=0)), 0),
               func.coalesce(func.sum(case((not_(effectively_closed), 1), else_=0)), 0))
        .select_from(M).join(F, F.id == M.finding_id)
        .where(M.group_id == int(group_id), M.removed_at.is_(None))).one()
    state = MemberState(total=int(total), closable=int(closable), active=int(active))
    if state.want != WANT_CLOSE or not state.total:
        return state
    reasons = []
    for row in session.execute(
            select(F.mitigated, F.risk_accepted, F.false_p, F.duplicate, F.out_of_scope)
            .select_from(M).join(F, F.id == M.finding_id)
            .where(M.group_id == int(group_id), M.removed_at.is_(None)).order_by(F.id)).all():
        reasons.append(close_reason_of({'mitigated_date': row[0], 'risk_accepted': row[1], 'false_p': row[2],
                                        'duplicate': row[3], 'out_of_scope': row[4]}))
    others = [reason for reason in reasons if reason not in (None, 'mitigated')]
    reason = others[0] if others else ('mitigated' if 'mitigated' in reasons else None)
    return MemberState(state.total, state.closable, state.active, reason)


def close_comment(state):
    if not state.total:
        return "**Auto-closed**: this issue has no findings left."
    word = REASON_WORDS.get(state.reason)
    suffix = f" ({word})" if word else ''
    return f"**Auto-closed**: none of the {state.total} finding(s) in this issue is open any more{suffix}."


def reopen_comment(session, group_id, dashboard_url=''):
    """The comment that says a group's issue was reopened: the open members it is open for."""
    from services import issue_group_service as groups
    lines = groups.member_lines(session, group_id)
    listed = [f"- {groups._member_text(line, dashboard_url)}" for line in lines[:COMMENT_MEMBER_LIMIT]]
    if len(lines) > COMMENT_MEMBER_LIMIT:
        listed.append(f"- … and {len(lines) - COMMENT_MEMBER_LIMIT} more on the dashboard")
    return "**Auto-reopened**: this issue has open findings again.\n\n" + '\n'.join(listed)


def _actor():
    from utils.audit import system_actor
    return system_actor('issue_sync')


def _no_open_member():
    """SQL for the closing flip (R12D-01): the group has no member that is not closable. It is the `MemberState`
    decision (`total == closable`) read again inside the UPDATE, so a member that joined (the rule engine) or moved in
    (K60) after the sync read its members keeps the group open. No lock: a join that commits after this statement is
    caught by the next sync or the sweep, which sees an open member of a closed group."""
    from sqlalchemy import exists
    from models.native import NativeFinding as F, NativeIssueGroup, NativeIssueGroupMember as M
    from services.issue_drift_service import close_clauses
    should_close, _effectively_closed = close_clauses(F, date.today())
    return not_(exists().where(M.group_id == NativeIssueGroup.id, M.removed_at.is_(None), M.finding_id == F.id,
                               not_(should_close)))


def _flip_state(group_id, *, expected, new, action, detail, conditions=()):
    """Move the group from `expected` to `new` state with its audit row in one transaction; True for the call that
    did. `new` open clears `closed_at`. `conditions` are more SQL the UPDATE must satisfy. An IntegrityError (a
    second open group of the key) is raised to the caller."""
    from models.native import NativeIssueGroup
    from services.issue_group_service import AUDIT_TARGET
    from utils.audit import forward_audit, log_action
    values = {'state': new, 'closed_at': _now() if new == 'closed' else None}
    with db.session.begin_nested():      # a unique violation rolls back to here and leaves the session usable
        result = db.session.execute(
            db.update(NativeIssueGroup)
            .where(NativeIssueGroup.id == int(group_id), NativeIssueGroup.state == expected, *conditions)
            .values(**values).execution_options(synchronize_session=False))
    if result.rowcount != 1:
        db.session.rollback()
        return False
    entry = log_action(action, target_type=AUDIT_TARGET, target_id=group_id, detail=detail, actor=_actor(),
                       session=db.session, commit=False)
    db.session.commit()
    forward_audit(entry)
    return True


def _close_group_state(group_id, name, version, state):
    reason = REASON_WORDS.get(state.reason)
    detail = (f"Closed issue group #{group_id} ({name} {version}): "
              f"{'none of its ' + str(state.total) + ' finding(s) is open any more' if state.total else 'it has no findings left'}"
              f"{' (' + reason + ')' if reason else ''}")
    return _flip_state(group_id, expected='open', new='closed', action='issue_group_closed', detail=detail,
                       conditions=(_no_open_member(),))


def _reopen_group_state(group, link, dashboard_url):
    """Open the closed group again, or, when a newer group of its component and version is open, move the members
    that are open into it (K60 a). One of `REOPENED`, `MOVED`, `UNCHANGED`."""
    from services import issue_group_service as groups
    group_id, project_id, key = group.id, group.project_id, group.group_key
    name, version = group.component_name, group.component_version
    other = groups.open_group(db.session, project_id, key)
    if other is not None and other.id != group_id and not groups.issue_owed_or_present(db.session, other.id):
        # The newer open group has no issue and none owed (R12C-01): moving the members there would hide them from
        # every issue. It is closed and its findings let go; this group reopens instead.
        from utils.audit import forward_audit
        entry = groups.dissolve_group(db.session, other.id, actor=_actor(), free=groups.FREE_ALL,
                                      why=f'it had no issue and none was owed when closed group #{group_id} of the '
                                          f'same component and version had an open finding again')
        if entry is not None:
            db.session.commit()
            forward_audit(entry)
        else:
            db.session.rollback()
        other = groups.open_group(db.session, project_id, key)
    if other is None or other.id == group_id:
        detail = f"Reopened issue group #{group_id} ({name} {version}): a finding of it is open again"
        try:
            flipped = _flip_state(group_id, expected='closed', new='open', action='issue_group_reopened',
                                  detail=detail)
        except IntegrityError as exc:
            if not groups._is_unique_violation(exc):
                raise
            db.session.rollback()
            other = groups.open_group(db.session, project_id, key)
            if other is None:
                raise
        else:
            return REOPENED if flipped else UNCHANGED
    return _move_open_members(group_id, other.id, name, version, dashboard_url)


def _move_open_members(from_group_id, to_group_id, name, version, dashboard_url):
    """Move the open members of closed group `from_group_id` to the open group `to_group_id` of the same component
    and version, announce them there by a comment each (when its issue exists), audit it once. MOVED."""
    from models.dashboard import LINK_CREATING
    from models.native import (NativeFinding as F, NativeIssueGroup, NativeIssueGroupMember as M)
    from services import issue_delivery_service as delivery
    from services import issue_group_service as groups
    from services.issue_drift_service import close_clauses
    from utils.audit import forward_audit, log_action
    _should_close, effectively_closed = close_clauses(F, date.today())
    ids = [row[0] for row in db.session.execute(
        select(F.id).select_from(M).join(F, F.id == M.finding_id)
        .where(M.group_id == int(from_group_id), M.removed_at.is_(None), not_(effectively_closed))
        .order_by(F.id)).all()]
    for finding_id in ids:
        groups.lock_finding(db.session, finding_id)
    moved = 0
    if ids:
        moved = db.session.execute(
            db.update(M).where(M.group_id == int(from_group_id), M.finding_id.in_(ids), M.removed_at.is_(None))
            .values(group_id=int(to_group_id), announced_at=None, added_at=_now())
            .execution_options(synchronize_session=False)).rowcount or 0
    if moved:
        db.session.execute(db.update(NativeIssueGroup).where(NativeIssueGroup.id == int(from_group_id))
                           .values(member_count=func.greatest(NativeIssueGroup.member_count - moved, 0))
                           .execution_options(synchronize_session=False))
        db.session.execute(db.update(NativeIssueGroup).where(NativeIssueGroup.id == int(to_group_id))
                           .values(member_count=NativeIssueGroup.member_count + moved)
                           .execution_options(synchronize_session=False))
        target_link = groups.group_link(db.session, to_group_id)
        # A target whose issue is being created is owed the comment too (final review N3): its body was composed
        # before the member arrived; the delivery waits for the issue (`comment_target`) and skips a member the
        # creation listed. A target with no link yet needs none: the creation to come lists the member.
        if target_link is not None and (target_link.link_state == LINK_CREATING
                                        or (target_link.is_linked and target_link.issue_number)):
            for line in groups.member_lines(db.session, to_group_id, finding_ids=ids):
                delivery.stage_issue_group_member_comment(
                    db.session, to_group_id, line.finding_id, groups.member_comment(line, dashboard_url),
                    tracker_type=target_link.tracker_type, project_ref=target_link.tracker_project_ref)
        entry = log_action(
            'issue_group_members_moved', target_type=groups.AUDIT_TARGET, target_id=from_group_id,
            detail=(f"Moved {moved} open finding(s) of closed issue group #{from_group_id} ({name} {version}) to the "
                    f"open group #{to_group_id} of the same component and version (a closed group takes no new "
                    f"member; its issue stays closed)"),
            actor=_actor(), session=db.session, commit=False)
        db.session.commit()
        forward_audit(entry)
    else:
        db.session.rollback()
    return MOVED


def _group_state(group_id):
    """The group's state read now, from the database (not the session's copy)."""
    from models.native import NativeIssueGroup
    db.session.expire_all()
    return db.session.execute(select(NativeIssueGroup.state).where(NativeIssueGroup.id == int(group_id))).scalar()


def _queue_comment_retry(*, group_id, link, body, failure):
    """The comment the winner of the claim could not post is owed from the delivery queue (INTG-02 part B, R3);
    staged on its own transaction, never raises."""
    try:
        from services.issue_delivery_service import stage_issue_group_comment
        stage_issue_group_comment(group_id=group_id, link_id=link['id'], tracker_type=link['tracker_type'],
                                  project_ref=link['project_ref'], issue_number=link['issue_number'], body=body,
                                  reason=f"retry: {str(failure)[:200]}")
    except Exception as exc:
        logger.error("Issue group #%s: the comment on %s issue #%s could not be queued for retry: %s",
                     group_id, link['tracker_type'], link['issue_number'], exc)


def sync_issue_group(app, group_id, *, tracker_factory=None, errors=None):
    """Bring SCA group `group_id`'s issue to the state of its members; one of `issue_sync_service`'s SYNC_*
    outcomes (the delivery counts them as it counts a finding's).

    The members are read now, whatever staged this call, so any number of staged syncs of one group is one change.
    `tracker_factory` (connection key -> adapter) is the delivery's paced one; `errors`, a list, collects the reason
    of a FAILED outcome."""
    from models.native import NativeIssueGroup
    from services import issue_group_service as groups
    from services.issue_sync_service import (SYNC_CLOSED, SYNC_FAILED, SYNC_REOPENED, SYNC_SKIPPED, SYNC_UNCHANGED,
                                             _claim_status_change, _close, _settle_refusal, _via)
    from services.settings_service import get_dashboard_url

    def failed(message):
        if errors is not None:
            errors.append(message if hasattr(message, 'error_class') else str(message))
        return SYNC_FAILED

    with app.app_context():
        try:
            group = db.session.get(NativeIssueGroup, int(group_id))
            if group is None:
                return SYNC_SKIPPED
            gid, project_id = group.id, group.project_id
            name, version = group.component_name, group.component_version
            link = groups.group_link(db.session, gid)
            state = member_state(db.session, gid)
            want = state.want
            has_issue = bool(link is not None and link.is_linked and link.issue_number and link.tracker_project_ref)
            dashboard_url = get_dashboard_url(fallback='')
            changed = False

            # 1. The group's own state, before the tracker: a failed call is retried from a state that is right.
            orphaned = bool(link is not None and link.is_orphaned)
            if want == WANT_CLOSE and group.state == groups.STATE_OPEN and (
                    has_issue or orphaned or (link is None and state.total == 0)):
                changed = _close_group_state(gid, name, version, state)
                if not changed and _group_state(gid) == groups.STATE_OPEN:
                    # The flip looked at the members again and found one that arrived after they were read
                    # (R12D-01): the group keeps its open state and its issue; the next sync sees the new member.
                    return SYNC_UNCHANGED
            elif want == WANT_OPEN and group.state == groups.STATE_CLOSED:
                answer = _reopen_group_state(group, link, dashboard_url)
                if answer == MOVED:
                    return SYNC_UNCHANGED
                changed = answer == REOPENED
            if not has_issue:
                # An orphaned issue (R12D-03) has nothing to change on the tracker: the group only closes its own
                # state, and the link stays orphaned for a person to restore or replace.
                return SYNC_UNCHANGED if changed else SYNC_SKIPPED

            link = groups.group_link(db.session, gid)
            if link is None or not link.is_linked:
                return SYNC_SKIPPED
            needs_close = want == WANT_CLOSE and (link.status or 'opened') == 'opened'
            needs_reopen = want == WANT_OPEN and link.status == 'closed'
            if not needs_close and not needs_reopen:
                if link.last_error_class == 'unsupported':
                    from services.issue_link_health_service import clear_link_error
                    clear_link_error(link.id)
                return SYNC_UNCHANGED

            link_id = link.id
            tracker_type = link.tracker_type or 'gitlab'
            issue_number = link.issue_number
            project_ref = link.tracker_project_ref
            link_info = {'id': link_id, 'tracker_type': tracker_type, 'project_ref': project_ref,
                         'issue_number': issue_number}
            try:
                from services.issue_tracker import registry
                connection_id = registry.link_connection_id(link)
                if tracker_factory is not None:
                    tracker = tracker_factory(registry.connection_key(tracker_type, connection_id))
                else:
                    tracker = registry.build_tracker(registry.get_tracker, tracker_type, connection_id)
            except Exception as te:
                from utils.errors import log_internal_error
                return failed(f"the {tracker_type} tracker is not available: {type(te).__name__} "
                              f"(reference {log_internal_error(_LOG_TAG, te)})")
            scope = getattr(tracker, 'scope_to_project', None)
            if callable(scope) and tracker_type in ('jira', 'azure_devops'):
                scope(project_id)

            from services.issue_link_health_service import audit, clear_link_error
            if needs_close:
                logger.info("Closing %s issue #%s of issue group #%s (%s)", tracker_type, issue_number, gid,
                            state.reason)
                ok, err = _close(tracker, project_ref, issue_number, state.reason)
                if not ok:
                    logger.error("Failed to close %s issue #%s of issue group #%s: %s", tracker_type, issue_number,
                                 gid, err)
                    return _settle_refusal(link_id, tracker, project_ref, err, 'close refused', failed)
                if not _claim_status_change(link_id, 'opened', 'closed'):
                    return SYNC_CLOSED
                clear_link_error(link_id)
                audit('issue_auto_closed', None,
                      f"Closed {tracker_type} issue #{issue_number} in {project_ref}: none of issue group #{gid}'s "
                      f"{state.total} finding(s) is open any more{_via(tracker)}", group_id=gid)
                if member_state(db.session, gid).want == WANT_OPEN:
                    # A member opened again while the tracker was closing (R12D-02): a sync that ran in that window
                    # found the link still `opened` and did nothing. The reopen is owed now, not at the next sweep,
                    # and the close comment would say what is no longer true.
                    from services.issue_delivery_service import stage_issue_group_sync
                    stage_issue_group_sync(gid, reason='a member opened again while the issue was closing')
                    return SYNC_CLOSED
                comment = close_comment(state)
                comment_ok, comment_err = tracker.add_comment(project_ref, issue_number, comment)
                if not comment_ok:
                    logger.warning("Failed to add the auto-close comment to issue #%s: %s; queued for retry",
                                   issue_number, comment_err)
                    _queue_comment_retry(group_id=gid, link=link_info, body=comment, failure=comment_err)
                return SYNC_CLOSED

            logger.info("Reopening %s issue #%s of issue group #%s", tracker_type, issue_number, gid)
            ok, err = tracker.reopen_issue(project_ref, issue_number)
            if not ok:
                logger.error("Failed to reopen %s issue #%s of issue group #%s: %s", tracker_type, issue_number,
                             gid, err)
                return _settle_refusal(link_id, tracker, project_ref, err, 'reopen refused', failed)
            if not _claim_status_change(link_id, 'closed', 'opened'):
                return SYNC_REOPENED
            clear_link_error(link_id)
            audit('issue_auto_reopened', None,
                  f"Reopened {tracker_type} issue #{issue_number} in {project_ref}: issue group #{gid} has open "
                  f"findings again", group_id=gid)
            comment = reopen_comment(db.session, gid, dashboard_url)
            comment_ok, comment_err = tracker.add_comment(project_ref, issue_number, comment)
            if not comment_ok:
                logger.warning("Failed to add the auto-reopen comment to issue #%s: %s; queued for retry",
                               issue_number, comment_err)
                _queue_comment_retry(group_id=gid, link=link_info, body=comment, failure=comment_err)
            return SYNC_REOPENED
        except Exception as e:
            db.session.rollback()
            from utils.errors import log_internal_error
            logger.error("Error syncing issue group %s: %s", group_id, type(e).__name__)
            return failed(f"{type(e).__name__} (reference {log_internal_error(_LOG_TAG, e)})")
