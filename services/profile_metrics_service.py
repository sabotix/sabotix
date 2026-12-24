"""PROFILE-02 part 1: the numbers behind the Profile overview, for one person and a "now".

Every function takes the `User` it is about (never an id read from a request: PROFILE-01's rule), the calendar and
the counters an optional `now` (aware UTC; default the real time), and returns plain data; nothing here draws anything or writes anything. The page (part 2) and the
administrator's view of another person (part 3) call the same functions.

What each block reads, and what it costs (a fixed number of SELECTs, whatever the data):

* `activity_calendar`: 1 SELECT, the human audit rows of 12 months counted per day.
* `contribution_counters`: 1 SELECT, six counters over two windows.
* `first_sign_in`: 1 SELECT.
* `recent_actions`: 1 SELECT + at most 4 (one per kind of target, each over at most `RECENT_LIMIT` ids) + 1 for the
  viewer's access map when a link has to be decided.
* `open_work`: at most 7 SELECTs (the access map 1, the findings aggregate 1, review cases 1, pending approvals at
  most 3 more, the map being passed on; plus the one settings read the Findings query builder makes).

Who is counted: `audit_log.user_id` is filled only for a human actor (`utils/audit._actor_fields`); token and
system rows have none, so every query filters on `user_id` and never needs an `actor_type` filter. Sign-ins,
sign-outs and the person's own preference changes (`NOISE_ACTIONS`) are in neither the calendar nor the feed.

Time zone: the instance's display zone, `services.schedule.TIMEZONE` ('Europe/Istanbul'), the one `utc_to_ist`
converts to. The database keeps naive UTC. A day is cut in that zone on the column
(`timezone(TZ, timezone('UTC', timestamp))::date`); every window start is computed in that zone and converted to a
naive UTC value that is bound as a parameter, so the comparison is on the bare column and the index serves it.
Windows count calendar days, today included: the "30-day" window is today and the 29 days before it.

The free-text `detail` of an audit row is never read: it is English prose and can carry a reason a person wrote.
"""
import logging
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from flask_babel import lazy_gettext
from sqlalchemy import Date, cast, func

from models import db
from models.dashboard import AuditLog
from services.schedule import TIMEZONE as TZ

logger = logging.getLogger(__name__)

#: Not activity: sign-ins, the person's own preference changes (owner decision, 2026-10-25) and an administrator opening
#: someone's profile (`profile_viewed`, PROFILE-02 part 3: reading a profile is not work, and it must never show up in
#: the viewer's own calendar, counters or feed). Excluded from the calendar and the feed. `login` is read on its own by
#: `first_sign_in`.
NOISE_ACTIONS = ('login', 'logout', 'login_blocked', 'user_locale_change', 'user_hint_preferences_change',
                 'notification_pref_changed', 'profile_viewed')

#: The windows of the contribution counters, in calendar days ending today.
WINDOW_DAYS = (30, 90)

#: Counter key -> the `action` values it counts, from the real `log_action` calls (plan, 2026-10-25). A decision is
#: counted once: the route layer's older rows next to the service's (`bulk_risk_acceptance`, `create_ra_bundle`) are
#: not in the list. A system or token actor writes no `user_id`, so automation never lands here.
CONTRIBUTION_COUNTERS = {
    # One `status_change` per finding and decision (finding_state_service, false_positive_service).
    'triage': ('status_change',),
    # A false positive marked by hand, or an AI recommendation a person applied. A person's `ai_false_positive_applied`
    # is a human row written by the route alone (no `mark_false_positive` next to it); the automatic twin,
    # `ai_false_positive_auto_applied`, is a system row and never counts.
    'false_positive': ('mark_false_positive', 'ai_false_positive_applied'),
    'ra_requested': ('risk_acceptance_requested', 'risk_acceptance_revision_proposed'),
    'ra_approved': ('risk_acceptance_approved',),
    # Shown in the approvals box as the second number ("3 approved, 1 rejected").
    'ra_rejected': ('risk_acceptance_rejected',),
    'notes': ('note_add',),
    'issues': ('issue_create',),
    'scans': ('manual_scan_enqueued',),
}
COUNTED_ACTIONS = tuple(action for actions in CONTRIBUTION_COUNTERS.values() for action in actions)

#: Action -> the family a row's icon follows. Anything else is 'other'.
ACTION_FAMILIES = {
    'status_change': 'triage',
    'mark_false_positive': 'false_positive', 'ai_false_positive_applied': 'false_positive',
    'risk_acceptance_requested': 'risk', 'risk_acceptance_revision_proposed': 'risk',
    'risk_acceptance_approved': 'risk', 'risk_acceptance_rejected': 'risk',
    'note_add': 'note',
    'issue_create': 'issue',
    'manual_scan_enqueued': 'scan',
}

#: The sentence a feed row says, by `action` (the stored name stays English; only this display is translated). A past
#: tense phrase that stands alone: the target is drawn after it, as a link or as plain text. An action with no entry
#: here is shown as its name with the underscores taken out (`sentence_for`). Not parameterised, so `lazy_gettext`
#: at module level is safe; a parameterised sentence would have to be eager.
ACTION_LABELS = {
    'status_change': lazy_gettext('Changed the status of a finding'),
    'mark_false_positive': lazy_gettext('Marked a finding as a false positive'),
    'ai_false_positive_applied': lazy_gettext('Applied an AI false-positive recommendation'),
    'risk_acceptance_requested': lazy_gettext('Requested a risk acceptance'),
    'risk_acceptance_revision_proposed': lazy_gettext('Proposed a revision to a risk acceptance'),
    'risk_acceptance_approved': lazy_gettext('Approved a risk acceptance'),
    'risk_acceptance_rejected': lazy_gettext('Rejected a risk acceptance'),
    'bulk_risk_acceptance': lazy_gettext('Requested a risk acceptance for several findings'),
    'create_ra_bundle': lazy_gettext('Created a risk acceptance bundle'),
    'note_add': lazy_gettext('Added a note'),
    'note_edit': lazy_gettext('Edited a note'),
    'note_delete': lazy_gettext('Deleted a note'),
    'issue_create': lazy_gettext('Opened an issue'),
    'issue_create_bulk_queued': lazy_gettext('Queued issues to be opened'),
    'issue_link_recovered': lazy_gettext('Recovered an issue link'),
    'issue_link_replaced': lazy_gettext('Replaced an issue link'),
    'manual_scan_enqueued': lazy_gettext('Started a scan'),
    'classify_finding': lazy_gettext('Classified a finding'),
    'edit_finding': lazy_gettext('Edited a finding'),
    'edit_native_finding': lazy_gettext('Edited a finding'),
}

#: The contribution tiles, in the order the page draws them: the counter key (one of `CONTRIBUTION_COUNTERS`), its icon,
#: its title and what it counts. The rejected-approvals count rides on the approved tile, so it has no tile.
CONTRIBUTION_TILES = (
    {'key': 'triage', 'icon': 'circle-check', 'title': lazy_gettext('Triage decisions'),
     'counts': lazy_gettext('closed, reopened, out of scope')},
    {'key': 'false_positive', 'icon': 'ban', 'title': lazy_gettext('False positives'),
     'counts': lazy_gettext('a subset of triage')},
    {'key': 'ra_requested', 'icon': 'gavel', 'title': lazy_gettext('Risk acceptances requested'),
     'counts': lazy_gettext('requests and revisions')},
    {'key': 'ra_approved', 'icon': 'gavel', 'title': lazy_gettext('Risk acceptances approved'),
     'counts': lazy_gettext('decisions made')},
    {'key': 'notes', 'icon': 'sticky-note', 'title': lazy_gettext('Notes'),
     'counts': lazy_gettext('notes on findings')},
    {'key': 'issues', 'icon': 'external-link', 'title': lazy_gettext('Issues opened'),
     'counts': lazy_gettext('in the issue tracker')},
    {'key': 'scans', 'icon': 'flask-conical', 'title': lazy_gettext('Scans started'),
     'counts': lazy_gettext('started by hand')},
)

#: Family -> the icon a feed row carries.
FAMILY_ICONS = {'triage': 'circle-check', 'false_positive': 'ban', 'risk': 'gavel', 'note': 'sticky-note',
                'issue': 'external-link', 'scan': 'flask-conical', 'other': 'history'}

#: How many actions the feed lists.
RECENT_LIMIT = 20
#: Calendar width: the grid is 53 week columns of 7 days, Monday first, ending with the current week.
CALENDAR_WEEKS = 53

#: `audit_log.target_type` -> the kind of thing the feed links to. A row with another target type has no link.
TARGET_KINDS = {'finding': 'finding', 'risk_acceptance': 'risk_acceptance', 'manual_scan_job': 'scan',
                'product': 'project'}


def action_family(action):
    return ACTION_FAMILIES.get(action, 'other')


def sentence_for(action):
    """The translated sentence of a feed row; an action nobody wrote a sentence for reads as its name, words apart."""
    label = ACTION_LABELS.get(action)
    return str(label) if label is not None else str(action or '').replace('_', ' ').capitalize()


# ---------------------------------------------------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------------------------------------------------

def _zone():
    return ZoneInfo(TZ)


def _utc_now(now=None):
    """`now` as an aware UTC datetime (a naive value is read as UTC, the way the database keeps time)."""
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def local_today(now=None):
    """The calendar date it is, right now, in the instance's display zone."""
    return _utc_now(now).astimezone(_zone()).date()


def _naive_utc_start_of(day):
    """The instant a local calendar day begins, as the naive UTC value the database stores timestamps in."""
    return datetime.combine(day, time.min, tzinfo=_zone()).astimezone(timezone.utc).replace(tzinfo=None)


def _aware_utc(value):
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def calendar_start(today):
    """The Monday that begins the calendar grid: 52 weeks before the Monday of today's week (53 columns in all)."""
    return today - timedelta(days=today.weekday()) - timedelta(weeks=CALENDAR_WEEKS - 1)


# ---------------------------------------------------------------------------------------------------------------------
# 1. Activity calendar
# ---------------------------------------------------------------------------------------------------------------------

def _level_thresholds(counts):
    """Three cut-offs (the quartiles of the person's non-zero days) for the levels 1 to 4; empty with no activity.

    A person who does little still gets contrast: the scale follows their own days, not a fixed number."""
    ordered = sorted(counts)
    if not ordered:
        return ()
    size = len(ordered)
    return tuple(ordered[max(0, -(-size * quarter // 4) - 1)] for quarter in (1, 2, 3))


def _level(count, thresholds):
    if count <= 0 or not thresholds:
        return 0
    for level, limit in enumerate(thresholds, start=1):
        if count <= limit:
            return level
    return 4


def activity_calendar(user, now=None, session=None):
    """The 12-month calendar of `user`'s actions, a day at a time (one SELECT).

    Returns a dict:
      tz: the zone the days are cut in.   since / until: the first Monday of the grid and today (local dates).
      days: {date: count} for the days with at least one action.   total, active_days: sums over `days`.
      busiest: {'date', 'count'} (the most recent of equal days), or None.   thresholds: the three level cut-offs.
      weeks: 53 lists of 7 cells, Monday first; a cell is {'date', 'count', 'level' (0 to 4), 'future'}.
    """
    session = session or db.session
    today = local_today(now)
    since = calendar_start(today)
    local_day = cast(func.timezone(TZ, func.timezone('UTC', AuditLog.timestamp)), Date)
    rows = (session.query(local_day.label('day'), func.count().label('n'))
            .filter(AuditLog.user_id == user.id,
                    AuditLog.timestamp >= _naive_utc_start_of(since),
                    AuditLog.action.notin_(NOISE_ACTIONS))
            .group_by(local_day)
            .all())
    days = {day: n for day, n in rows if n}
    thresholds = _level_thresholds(days.values())
    busiest = None
    if days:
        top = max(days.items(), key=lambda item: (item[1], item[0]))
        busiest = {'date': top[0], 'count': top[1]}
    weeks = []
    for week in range(CALENDAR_WEEKS):
        cells = []
        for offset in range(7):
            cell_day = since + timedelta(weeks=week, days=offset)
            count = days.get(cell_day, 0)
            cells.append({'date': cell_day, 'count': count, 'level': _level(count, thresholds),
                          'future': cell_day > today})
        weeks.append(cells)
    return {'tz': TZ, 'since': since, 'until': today, 'days': days, 'total': sum(days.values()),
            'active_days': len(days), 'busiest': busiest, 'thresholds': thresholds, 'weeks': weeks}


# ---------------------------------------------------------------------------------------------------------------------
# 2. Contribution counters
# ---------------------------------------------------------------------------------------------------------------------

def contribution_counters(user, now=None, session=None):
    """`user`'s countable actions over the last 30 and 90 days, by counter (one SELECT).

    Returns {'windows': {'d30': first local date, 'd90': first local date},
             'counters': {key: {'d30': n, 'd90': n}}} with a key from `CONTRIBUTION_COUNTERS` for each counter
    (a counter with nothing is {'d30': 0, 'd90': 0}). The windows are calendar days ending today, today included.
    """
    session = session or db.session
    today = local_today(now)
    first_30 = today - timedelta(days=WINDOW_DAYS[0] - 1)
    first_90 = today - timedelta(days=WINDOW_DAYS[1] - 1)
    start_30, start_90 = _naive_utc_start_of(first_30), _naive_utc_start_of(first_90)
    rows = (session.query(AuditLog.action,
                          func.count().filter(AuditLog.timestamp >= start_30),
                          func.count())
            .filter(AuditLog.user_id == user.id, AuditLog.timestamp >= start_90,
                    AuditLog.action.in_(COUNTED_ACTIONS))
            .group_by(AuditLog.action)
            .all())
    by_action = {action: (d30, d90) for action, d30, d90 in rows}
    counters = {}
    for key, actions in CONTRIBUTION_COUNTERS.items():
        counters[key] = {'d30': sum(by_action.get(a, (0, 0))[0] for a in actions),
                         'd90': sum(by_action.get(a, (0, 0))[1] for a in actions)}
    return {'windows': {'d30': first_30, 'd90': first_90}, 'counters': counters}


# ---------------------------------------------------------------------------------------------------------------------
# 3. First sign-in
# ---------------------------------------------------------------------------------------------------------------------

def first_sign_in(user, session=None):
    """When the audit log first records `user` signing in (aware UTC), or None: an account older than the audit
    trail, or one that never signed in, has no honest "member since"."""
    session = session or db.session
    first = (session.query(func.min(AuditLog.timestamp))
             .filter(AuditLog.user_id == user.id, AuditLog.action == 'login')
             .scalar())
    return _aware_utc(first)


# ---------------------------------------------------------------------------------------------------------------------
# 4. The last actions
# ---------------------------------------------------------------------------------------------------------------------

def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _finding_targets(session, ids):
    """{finding id: (title, project id)}. The Project is `NativeEnvironment.product_id`, the legacy engagement's only
    where that was never filled (the rule of `utils.auth.resolve_findings_project_ids`, with the title in one read)."""
    from models.native import NativeEngagement, NativeEnvironment, NativeFinding, NativeTest
    rows = (session.query(NativeFinding.id, NativeFinding.title,
                          func.coalesce(NativeEnvironment.product_id, NativeEngagement.product_id))
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .outerjoin(NativeEngagement, NativeEnvironment.project_id == NativeEngagement.id)
            .filter(NativeFinding.id.in_(ids)).all())
    return {fid: (title, pid) for fid, title, pid in rows}


def _risk_acceptance_targets(session, ids):
    """{risk acceptance id: (name, {project ids of its findings})}."""
    from models.native import (NativeEngagement, NativeEnvironment, NativeFinding, NativeRiskAcceptance,
                               NativeRiskAcceptanceFinding, NativeTest)
    rows = (session.query(NativeRiskAcceptance.id, NativeRiskAcceptance.name,
                          func.coalesce(NativeEnvironment.product_id, NativeEngagement.product_id))
            .outerjoin(NativeRiskAcceptanceFinding, NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
            .outerjoin(NativeFinding, NativeFinding.id == NativeRiskAcceptanceFinding.finding_id)
            .outerjoin(NativeTest, NativeTest.id == NativeFinding.test_id)
            .outerjoin(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .outerjoin(NativeEngagement, NativeEngagement.id == NativeEnvironment.project_id)
            .filter(NativeRiskAcceptance.id.in_(ids)).distinct().all())
    found = {}
    for ra_id, name, pid in rows:
        entry = found.setdefault(ra_id, (name, set()))
        if pid is not None:
            entry[1].add(pid)
    return found


def _scan_targets(session, ids):
    """{manual scan job id: (None, {project id})}: a scan has no title; the page says "Scan #id"."""
    from models.manual_scan import ManualScanJob
    rows = session.query(ManualScanJob.id, ManualScanJob.project_id).filter(ManualScanJob.id.in_(ids)).all()
    return {job_id: (None, {pid} if pid is not None else set()) for job_id, pid in rows}


def _project_targets(session, ids):
    from models.native import NativeProject
    rows = session.query(NativeProject.id, NativeProject.name).filter(NativeProject.id.in_(ids)).all()
    return {pid: (name, {pid}) for pid, name in rows}


def _resolve_targets(session, wanted):
    """{(kind, id): (label, {project ids})} for what is still there; one SELECT per kind that has ids."""
    found = {}
    if wanted.get('finding'):
        for fid, (title, pid) in _finding_targets(session, wanted['finding']).items():
            found[('finding', fid)] = (title, {pid} if pid is not None else set())
    if wanted.get('risk_acceptance'):
        for ra_id, entry in _risk_acceptance_targets(session, wanted['risk_acceptance']).items():
            found[('risk_acceptance', ra_id)] = entry
    if wanted.get('scan'):
        for job_id, entry in _scan_targets(session, wanted['scan']).items():
            found[('scan', job_id)] = entry
    if wanted.get('project'):
        for pid, entry in _project_targets(session, wanted['project']).items():
            found[('project', pid)] = entry
    return found


def recent_actions(user, viewer=None, limit=RECENT_LIMIT, session=None):
    """`user`'s last `limit` actions, newest first, as structured rows (never the free-text `detail`).

    A row: {'id', 'action', 'family' (`action_family`), 'at' (aware UTC), 'target_type', 'target_id' (the audit
    row's own strings), 'target'}, where `target` is {'kind': 'finding' | 'risk_acceptance' | 'scan' | 'project' |
    None, 'id': int | None, 'label': str | None, 'project_id': int | None, 'state': ...} and state is
      'ok'         the target exists and `viewer` may open it (kind, id, label and project_id are set);
      'no_access'  it exists in a Project `viewer` cannot see: no label and no id are given, the page draws plain text;
      'deleted'    the target is gone;
      'none'       the row names no target a page can link to.
    `viewer` is whoever is looking (default: `user` themself). Access is `reads_everything(viewer)`, else the
    viewer's own granted Projects (`request_project_access_map`); a risk acceptance opens when any of its findings
    is in a Project the viewer sees, a scan when its Project is. Rows are not cut by time, so there is no `now`.
    """
    session = session or db.session
    rows = (session.query(AuditLog.id, AuditLog.action, AuditLog.target_type, AuditLog.target_id, AuditLog.timestamp)
            .filter(AuditLog.user_id == user.id, AuditLog.action.notin_(NOISE_ACTIONS))
            .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
            .limit(limit).all())

    wanted = {}
    for _id, _action, target_type, target_id, _ts in rows:
        kind, number = TARGET_KINDS.get(target_type), _int_or_none(target_id)
        if kind and number is not None:
            wanted.setdefault(kind, set()).add(number)
    found = _resolve_targets(session, wanted) if wanted else {}

    visible = None
    if found:
        from utils.roles import reads_everything
        viewer = viewer if viewer is not None else user
        if not reads_everything(viewer):
            from services.access_service import request_project_access_map
            visible = set(request_project_access_map(viewer))

    result = []
    for row_id, action, target_type, target_id, timestamp in rows:
        kind, number = TARGET_KINDS.get(target_type), _int_or_none(target_id)
        target = {'kind': None, 'id': None, 'label': None, 'project_id': None, 'state': 'none'}
        if kind and number is not None:
            entry = found.get((kind, number))
            if entry is None:
                target['state'] = 'deleted'
            else:
                label, project_ids = entry
                if visible is None or (project_ids & visible):
                    target = {'kind': kind, 'id': number, 'label': label, 'state': 'ok',
                              'project_id': (min(project_ids) if project_ids else None)}
                else:
                    target['state'] = 'no_access'
        result.append({'id': row_id, 'action': action, 'family': action_family(action),
                       'at': _aware_utc(timestamp), 'target_type': target_type, 'target_id': target_id,
                       'target': target})
    return result


# ---------------------------------------------------------------------------------------------------------------------
# 5. My open work
# ---------------------------------------------------------------------------------------------------------------------

def assigned_project_ids(user, access_map=None):
    """The Projects that are `user`'s own: direct, team and portfolio grants (the rule My Queue uses,
    `routes.dashboard._get_user_assigned_product_ids`, read from the access service it is built on). An administrator
    gets their own granted set, not "everything"."""
    from services.access_service import request_project_access_map
    return sorted(access_map if access_map is not None else request_project_access_map(user))


def open_work(user, session=None):
    """What waits on `user` (at most seven SELECTs, none of them per row).

    Returns {'project_ids', 'has_projects', 'open', 'critical', 'high', 'medium', 'low', 'sla_breached',
             'pending_approvals', 'pending_approval_ids', 'review_cases'}.

    * The findings are the open vulnerabilities of the person's Projects: `FindingsService._robust_active_filter()`
      and the metrics pages' scope (`category=vulnerability`: not a licence, not a duplicate), counted through the
      Findings page's own query builder so the two agree. `open` counts every severity; the four named ones are the
      severity mix. `sla_breached` is `SLAService.breach_filter` (one definition, RETRO-02), over the same set.
    * `pending_approvals` is `risk_approval_service.pending_for_approver`: the pending risk acceptances this person
      may decide, by the rule of `is_eligible_approver`. It is not limited to the assigned Projects (an
      administrator decides any), so it is read even when `has_projects` is False.
    * `review_cases` is the open review cases owned by a person with this e-mail (the review queue's "assigned to me").
    """
    from models.native import NativeAppUser, NativeFinding, NativeReviewCase
    from services.findings_service import FindingsService
    from services.risk_approval_service import pending_for_approver
    from services.sla_service import SLAService
    from services.user_identity import normalize_email
    session = session or db.session
    from services.access_service import request_project_access_map
    access_map = request_project_access_map(user)
    ids = assigned_project_ids(user, access_map)

    totals = {'open': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'sla_breached': 0}
    if ids:
        from models.native import NativeEnvironment
        base = FindingsService(session)._build_findings_query(
            active_only=True, product_ids=ids, category=FindingsService.VULNERABILITY_CATEGORY)
        pairs = SLAService.enabled_pairs_table('sla_enabled_pairs_profile')
        severity = func.lower(NativeFinding.severity)
        row = (base.outerjoin(pairs, SLAService.pairs_join_condition(
                   pairs, NativeEnvironment.product_id, NativeFinding.severity))
               .with_entities(
                   func.count(NativeFinding.id),
                   func.count(NativeFinding.id).filter(severity == 'critical'),
                   func.count(NativeFinding.id).filter(severity == 'high'),
                   func.count(NativeFinding.id).filter(severity == 'medium'),
                   func.count(NativeFinding.id).filter(severity == 'low'),
                   func.count(NativeFinding.id).filter(
                       SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, pairs=pairs)),
               ).one())
        totals = dict(zip(('open', 'critical', 'high', 'medium', 'low', 'sla_breached'), row))

    mine = normalize_email(getattr(user, 'email', None))
    review_cases = 0
    if mine:
        review_cases = (session.query(func.count(NativeReviewCase.id))
                        .join(NativeAppUser, NativeAppUser.id == NativeReviewCase.owner_id)
                        .filter(NativeReviewCase.status == NativeReviewCase.STATUS_OPEN,
                                func.lower(func.trim(NativeAppUser.email)) == mine)
                        .scalar()) or 0

    pending = pending_for_approver(user, session=session, access_map=access_map)
    return {'project_ids': ids, 'has_projects': bool(ids), **totals,
            'pending_approvals': len(pending), 'pending_approval_ids': pending, 'review_cases': review_cases}
