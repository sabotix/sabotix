"""
services/issue_drift_service.py -- the issue sync sweep finds differences; it does not write (INTG-02 part C).

The 20-minute sweep (`issue_sync_service.sync_issue_status`) used to call `sync_single_finding` for every link: a
finding, its test, environment, project, contacts and risk acceptances read per link, and the tracker written from
the sweep itself, outside the delivery queue's pace and retries. It now does two things, neither of which writes to
a tracker:

1. **Our side (R4).** One query (`drifted_links`) compares each linked issue's applied state (`issue_link.status`)
   with the state the finding wants for it, and stages an `issue_sync` obligation for each difference
   (`issue_delivery_service.stage_issue_sync`). The minute delivery job makes the change, paced and retried. The
   query is the SQL form of the decision `sync_single_finding` makes (the robust-active rule,
   `FindingsService._robust_active_filter()`, plus the sync's own "a time-bound risk acceptance keeps the issue open"
   rule; ISSUE-EVENTS-01 part B); `tests/test_intg_02_drift_query.py` holds the two to the same answer. A finding that already has a sync
   waiting is not staged again, and a link whose change the tracker cannot make (`unsupported`) is left alone. A sync
   the delivery settled as refused for good (INTG-06 D7: a Jira transition requires a field nothing fills) is held
   for `SETTLED_HOLD` after that dead letter, then staged again, so a fixed policy is picked up without a requeue.
2. **The tracker's side (K8 a, organizer 2026-10-04) -- moved.** Reading each issue's state from its tracker and
   recording it on the link (`tracker_state`) was this module's `read_back_tracker_states` (one GET per link, at
   most 100 a sweep) until INTG-09 part A1; it is now the tracker poll (`services/tracker_poll_service.py`,
   `tracker_poll_job`, every 10 minutes): per connection, with the provider's batch read and a per-connection
   hourly budget. The sweep makes no tracker request. The writing rules (a person's close or reopen is shown on the
   finding, the finding does not change; a deleted issue or project orphans the link; an orphaned link whose issue
   answers again is restored) moved with the code, unchanged.
"""
import logging
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import and_, exists, not_, or_, select

logger = logging.getLogger(__name__)

#: Why a link was staged, in the obligation's payload.
DRIFT_REASON = 'drift sweep'

#: INTG-06 D7: how long a sync the delivery refused for good (a `settled` refusal's dead letter) holds its link back
#: from the sweep: the outbox's own retry window, so the tracker hears the same refusal no more often than before.
SETTLED_HOLD = timedelta(hours=3)
#: The `last_error` such a dead letter starts with (`issue_delivery_service._Run.refuse`).
SETTLED_PREFIX = 'not retried (rejected)'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# -- our side --------------------------------------------------------------------------------------------------------

def close_clauses(finding, today):
    """SQL, as `(should_close, effectively_closed)`. `should_close`: the finding no longer wants its issue open --
    the close `sync_single_finding` would make. `effectively_closed`: the finding is not robust-active, which is
    what a reopen is decided on (its negation reopens).

    ISSUE-EVENTS-01 part B: both are the robust-active rule (`FindingsService._robust_active_filter()`, the SQL form
    of `is_robust_active`, which `sync_single_finding` applies in code), not the effective state of
    `compute_effective_finding_state` they used to follow. The two differ only on inconsistent flags (`active` False
    with every flag clear; `risk_accepted` False beside a live approved acceptance row, or True beside none).

    The sync's own close reason is not a time-bound deferral: when the finding is risk accepted (the flag) and not
    mitigated, the issue closes only if every live acceptance is permanent (`_is_permanently_risk_accepted`);
    otherwise it stays open with a due date. `finding` is `NativeFinding` (the filter is bound to the model, so an
    alias would be read as the model's own table); `today` dates the live acceptances of the deferral.
    """
    from models.native import NativeRiskAcceptance as RA, NativeRiskAcceptanceFinding as RAF
    from services.findings_service import FindingsService
    approved_for_finding = and_(RAF.finding_id == finding.id, RAF.risk_acceptance_id == RA.id,
                                RA.status == 'approved')
    has_live_ra = exists().where(approved_for_finding,
                                 or_(RA.expiration_date.is_(None), RA.expiration_date >= today))
    has_live_time_bound_ra = exists().where(approved_for_finding, RA.expiration_date.isnot(None),
                                            RA.expiration_date >= today)
    effectively_closed = not_(FindingsService._robust_active_filter())
    deferred = and_(finding.mitigated.is_(None), finding.risk_accepted.is_(True),
                    not_(and_(has_live_ra, not_(has_live_time_bound_ra))))
    return and_(effectively_closed, not_(deferred)), effectively_closed


def drifted_links(session, *, today=None, now=None):
    """(link id, finding id, wanted status) of every linked issue whose applied state is not the one its finding
    wants, without one already waiting in the delivery queue, and without a sync refused for good within
    `SETTLED_HOLD` before `now`. One query, whatever the number of links."""
    from models.dashboard import IssueLink, LINK_LINKED
    from models.native import NativeFinding as F, NativeLifecycleOutbox as Outbox
    from services.issue_delivery_service import DESTINATION, EVENT_SYNC, LIFECYCLE_DESTINATION
    from services.issue_tracker.errors import UNSUPPORTED

    today = today or date.today()
    should_close, effectively_closed = close_clauses(F, today)
    waiting = exists().where(
        Outbox.aggregate_id == IssueLink.finding_id,
        Outbox.status.in_((Outbox.STATUS_PENDING, Outbox.STATUS_FAILED, Outbox.STATUS_PROCESSING)),
        or_(and_(Outbox.destination == DESTINATION, Outbox.event_type == EVENT_SYNC),
            Outbox.destination == LIFECYCLE_DESTINATION))
    held = exists().where(
        Outbox.aggregate_id == IssueLink.finding_id,
        Outbox.status == Outbox.STATUS_DEAD_LETTER,
        Outbox.destination == DESTINATION, Outbox.event_type == EVENT_SYNC,
        Outbox.last_error.like(f'{SETTLED_PREFIX}%'),
        Outbox.updated_at >= (now or _now()) - SETTLED_HOLD)
    wants_close = and_(IssueLink.status == 'opened', should_close)
    wants_reopen = and_(IssueLink.status == 'closed', not_(effectively_closed))
    rows = session.execute(
        select(IssueLink.id, IssueLink.finding_id, IssueLink.status)
        .join(F, F.id == IssueLink.finding_id)
        .where(IssueLink.link_state == LINK_LINKED,
               or_(IssueLink.last_error_class.is_(None), IssueLink.last_error_class != UNSUPPORTED),
               or_(wants_close, wants_reopen),
               not_(waiting), not_(held))
        .order_by(IssueLink.id)).all()
    return [(link_id, finding_id, 'closed' if status == 'opened' else 'opened')
            for link_id, finding_id, status in rows]


def stage_drifted(session, *, today=None):
    """Stage one `issue_sync` obligation per drifted link; the finding ids staged. Each is committed on its own
    (`stage_issue_sync`), so a failure half-way keeps what was staged and the next sweep stages the rest."""
    from services.issue_delivery_service import stage_issue_sync
    staged = []
    for _link_id, finding_id, _wanted in drifted_links(session, today=today):
        stage_issue_sync(finding_id, reason=DRIFT_REASON)
        staged.append(finding_id)
    if staged:
        logger.info("Issue sync sweep: %s link(s) differ from their finding's state; syncs queued for finding(s) "
                    "%s.", len(staged), ', '.join(f"#{fid}" for fid in staged[:20]))
    return staged


def drifted_groups(session, *, today=None, now=None):
    """INTG-12 part D: the ids of the SCA groups whose issue (or own state) is not what their members want, without a
    group sync already waiting in the delivery queue and without a sync refused for good within `SETTLED_HOLD`. The
    decision is `issue_group_sync_service.MemberState.want` in SQL, one query for all groups:

    - wants closed (every member effectively closed and none deferred; no members counts) while the group is `open`
      or its linked issue is `opened`;
    - wants open (a member is not effectively closed) while the group is `closed` or its linked issue is `closed`;
    - a group whose issue is not linked (no row, `creating`) is left alone unless it has no members at all and is
      still `open` (it closes without a tracker); an orphaned one also closes its own state when it wants closed
      (R12D-03: it would otherwise stay the open group of its component and swallow the next finding).
    A link whose change the tracker cannot make (`unsupported`) is left alone, as a finding's is."""
    from sqlalchemy import case, func
    from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
    from models.native import (NativeFinding as F, NativeIssueGroup as G, NativeIssueGroupMember as M,
                               NativeLifecycleOutbox as Outbox)
    from services.issue_delivery_service import DESTINATION, EVENT_GROUP_SYNC
    from services.issue_tracker.errors import UNSUPPORTED

    today = today or date.today()
    should_close, effectively_closed = close_clauses(F, today)
    counts = (select(M.group_id.label('group_id'), func.count(F.id).label('total'),
                     func.sum(case((should_close, 1), else_=0)).label('closable'),
                     func.sum(case((not_(effectively_closed), 1), else_=0)).label('active'))
              .select_from(M).join(F, F.id == M.finding_id).where(M.removed_at.is_(None))
              .group_by(M.group_id).subquery())
    total = func.coalesce(counts.c.total, 0)
    wants_close = total == func.coalesce(counts.c.closable, 0)
    wants_open = func.coalesce(counts.c.active, 0) > 0
    linked = IssueLink.link_state == LINK_LINKED
    waiting = exists().where(
        Outbox.aggregate_id == G.id, Outbox.destination == DESTINATION, Outbox.event_type == EVENT_GROUP_SYNC,
        Outbox.status.in_((Outbox.STATUS_PENDING, Outbox.STATUS_FAILED, Outbox.STATUS_PROCESSING)))
    held = exists().where(
        Outbox.aggregate_id == G.id, Outbox.destination == DESTINATION, Outbox.event_type == EVENT_GROUP_SYNC,
        Outbox.status == Outbox.STATUS_DEAD_LETTER, Outbox.last_error.like(f'{SETTLED_PREFIX}%'),
        Outbox.updated_at >= (now or _now()) - SETTLED_HOLD)
    drift = or_(
        and_(linked, wants_close, or_(G.state == 'open', IssueLink.status == 'opened')),
        and_(linked, wants_open, or_(G.state == 'closed', IssueLink.status == 'closed')),
        and_(IssueLink.id.is_(None), total == 0, G.state == 'open'),
        and_(IssueLink.link_state == LINK_ORPHANED, wants_close, G.state == 'open'))
    rows = session.execute(
        select(G.id)
        .outerjoin(IssueLink, IssueLink.group_id == G.id)
        .outerjoin(counts, counts.c.group_id == G.id)
        .where(or_(IssueLink.id.is_(None), IssueLink.last_error_class.is_(None),
                   IssueLink.last_error_class != UNSUPPORTED),
               drift, not_(waiting), not_(held))
        .order_by(G.id)).all()
    return [row[0] for row in rows]


def orphaned_groups_to_replace(session, *, today=None):
    """Final review F1: (group id, orphaned link id, rule id) of the open SCA groups whose issue is orphaned (deleted
    on the tracker, or its project gone) while a member is still open, and no creation is owed. Nothing else gives
    such a group an issue: a finding's own orphaned link has the person's "create issue" form, a grouped finding has
    no issue of its own, and the engine stages a group's creation only when it opens the group. R12D-03 handles the
    group whose members are all closed (its sync closes it). A group the rule that opened it can no longer create
    for (the rule is gone, disabled or back in dry run) is left out, as the switch is checked by the caller."""
    from sqlalchemy import func
    from models.dashboard import IssueLink, LINK_ORPHANED
    from models.native import (NativeFinding as F, NativeIssueGroup as G, NativeIssueGroupMember as M,
                               NativeIssueRule, NativeLifecycleOutbox as Outbox)
    from services.issue_delivery_service import DESTINATION, EVENT_GROUP_CREATE

    _should_close, effectively_closed = close_clauses(F, today or date.today())
    open_members = (select(M.group_id.label('group_id'))
                    .select_from(M).join(F, F.id == M.finding_id)
                    .where(M.removed_at.is_(None), not_(effectively_closed))
                    .group_by(M.group_id).subquery())
    owed = exists().where(
        Outbox.aggregate_id == G.id, Outbox.destination == DESTINATION, Outbox.event_type == EVENT_GROUP_CREATE,
        Outbox.status.in_((Outbox.STATUS_PENDING, Outbox.STATUS_FAILED, Outbox.STATUS_PROCESSING)))
    rows = session.execute(
        select(G.id, IssueLink.id, G.rule_id)
        .join(IssueLink, IssueLink.group_id == G.id)
        .join(open_members, open_members.c.group_id == G.id)
        .join(NativeIssueRule, NativeIssueRule.id == G.rule_id)
        .where(G.state == 'open', IssueLink.link_state == LINK_ORPHANED,
               NativeIssueRule.enabled.is_(True), NativeIssueRule.mode == 'live', not_(owed))
        .order_by(G.id)).all()
    return [(group_id, link_id, rule_id) for group_id, link_id, rule_id in rows]


def stage_orphaned_group_creations(session, *, today=None, now=None):
    """Final review F1 (organizer answer 1, a): stage an `issue_group_create` for each open SCA group whose issue is
    orphaned while it still has open members (`orphaned_groups_to_replace`), so the delivery replaces the orphaned row
    through `create_issue_for_group` (`_replace_orphaned`). Only while the installation switch is on and the Project's
    binding offers a target; the delivery reads every gate again. The group ids staged (each committed on its own)."""
    from services import issue_rule_service as rules
    from services.issue_delivery_service import stage_issue_group_replacement
    from services.settings_service import get_dashboard_url
    from utils.audit import system_actor
    from models.native import NativeIssueGroup
    if not rules.engine_enabled():
        return []
    candidates = orphaned_groups_to_replace(session, today=today)
    if not candidates:
        return []
    now = now or _now()
    project_ids = {row[0]: row[1] for row in session.query(NativeIssueGroup.id, NativeIssueGroup.project_id)
                   .filter(NativeIssueGroup.id.in_([c[0] for c in candidates]))}
    destinations, _refused = rules.destinations_for(session, sorted(set(project_ids.values())), now=now)
    session.rollback()
    dashboard_url = get_dashboard_url(fallback='')
    staged = []
    for group_id, link_id, rule_id in candidates:
        destination = destinations.get(project_ids.get(group_id))
        if destination is None:
            continue
        written = stage_issue_group_replacement(
            group_id, link_id, destination.project_ref, destination.tracker_type, dashboard_url,
            actor=system_actor(rules.ACTOR_NAME), day=now.date(),
            detail_suffix=f' (rule #{rule_id}, replacing the orphaned issue)',
            payload_extra={'rule_id': rule_id, 'added_labels': [rules.RULE_LABEL]})
        if written:
            staged.append(group_id)
    if staged:
        logger.info("Issue sync sweep: %s issue group(s) have an orphaned issue and open findings; a new issue is "
                    "owed for group(s) %s.", len(staged), ', '.join(f"#{gid}" for gid in staged[:20]))
    return staged


def stage_drifted_groups(session, *, today=None):
    """Stage one `issue_group_sync` obligation per drifted group, and a new issue for each group whose issue is
    orphaned while it has open findings (`stage_orphaned_group_creations`); the group ids staged (each committed on
    its own, as `stage_drifted`)."""
    from services.issue_delivery_service import stage_issue_group_sync
    staged = []
    for group_id in drifted_groups(session, today=today):
        stage_issue_group_sync(group_id, reason=DRIFT_REASON)
        staged.append(group_id)
    if staged:
        logger.info("Issue sync sweep: %s issue group(s) differ from their members' state; syncs queued for "
                    "group(s) %s.", len(staged), ', '.join(f"#{gid}" for gid in staged[:20]))
    return staged + stage_orphaned_group_creations(session, today=today)


# -- the tracker's side ------------------------------------------------------------------------------------------------

def _reads_back(tracker_type):
    """Whether `tracker_type`'s issues can be read back: `read_back` in its capabilities (plan §3.6), asked of the
    class. The read itself is the tracker poll's (`services/tracker_poll_service.py`, INTG-09 part A1)."""
    from services.issue_tracker.registry import capabilities_of
    return 'read_back' in capabilities_of(tracker_type)
