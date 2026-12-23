"""
services/issue_delivery_service.py -- the issue trackers' delivery queue (INTG-02, part B: R2, R3).

Before this the application talked to the tracker from wherever a finding changed: `trigger_finding_sync` started a
daemon thread per linked finding (a bulk action of 500 findings was up to 500 threads, each with a connection from
the pool and a tracker call, all at once), a risk acceptance's approval posted its comment and due date inside the
request, and the bulk creation ran in one daemon thread a restart lost without a trace. A refused call was logged
and left for the 20-minute sweep; a comment that failed after the change was lost for good.

Now every write to a tracker that is not a person's own single click is an obligation in the transactional outbox
(`n_lifecycle_outbox`, `services/outbox_service.py`), destination `issue_tracker`, and one job delivers them
(`deliver_issue_obligations`, the minute job `issue_delivery_job` of the timetable) at a pace the tracker accepts:

- `issue_sync`: bring finding F's linked issue to F's current state. `trigger_finding_sync` stages one per call;
  the delivery re-reads the state, so however many were staged for F they are delivered as one sync
  (`sync_single_finding`), and a change made after that state was read has its own row and its own delivery. The
  lifecycle outbox's `issue` obligations (`record_lifecycle_event`, LIFECYCLE-11) mean the same thing and are
  delivered here too: they had no consumer, so an import that closed a linked finding by suppression never reached
  the tracker. Those of findings without a linked issue owe nothing and are retired in one statement per run.
- `issue_comment`, `issue_due_date`: one comment, one due-date write on a linked issue: the risk acceptance's
  approval and expiry (they no longer wait for the tracker), and the "Auto-closed" / "Auto-reopened" comment the
  sync could not post after winning its claim (lost before; R3).
- `issue_create`: one creation from the bulk action, delivered through `create_issue_for_finding` (part A), whose
  claim makes a second delivery of the same row safe: ALREADY_LINKED is a delivery, IN_PROGRESS and UNVERIFIED
  are retried.
- `issue_group_create` (INTG-12 part C): one SCA group's issue, through `issue_group_service.create_issue_for_group`
  and its own claim; staged by the issue rules, delivered with the creations. A group member's announcement is an
  `issue_comment` naming the group (no link id): it is posted only once the group's issue exists and does not list
  the member yet (`issue_group_service.comment_target`).

- `issue_group_sync` (INTG-12 part D): bring SCA group G's issue to its members' state
  (`issue_group_sync_service.sync_issue_group`): closed when every member is closed, reopened when one is open again,
  one comment per change. `trigger_finding_sync` stages one when the finding is a member (it has no issue of its own);
  the delivery coalesces the rows of one group, and a finding's `issue_sync` whose finding is a member is delivered as
  its group's sync. The group's own comments (`issue_comment` with a link id) are delivered like any comment.

A delivery that fails is retried with the outbox's backoff (30 s to 2 h, `BACKOFF_SCHEDULE`) and is a dead letter
after `MAX_ATTEMPTS`. Part C reads the failure's class (`services/issue_tracker/errors.py`): a 404 orphans the link
and settles the work (five retries cannot bring an issue back), a change the tracker cannot make (`unsupported`) is
settled too, a `Retry-After` moves the next attempt, and a class that concerns the whole tracker (a rejected
credential, a rate limit, an outage) stops this run's calls to it: the rest of its work is handed back untouched.
Every failure is recorded on the link (`issue_link_health_service`), and a comment or due date that went out is
audited as the system actor `issue_sync` (R6).

A refusal retrying cannot change is settled on its first attempt (`PERMANENT_REFUSALS`, or a failure the adapter marks
`settled`: INTG-06's Jira transition that requires a field nothing fills, D7): a creation the adapter
refuses because the target is a public repository (K10) is a dead letter at once, with the reason in `last_error`
(a person can still `requeue` it once the repository is private), and the rest of the run's creations for that
target are settled from the first answer without calling the tracker again. It counts as failed work in Job Health.
Nothing is audited and no link is left, exactly as a refused single-form creation (which flashes the sentence).

The delivered rows of both destinations are deleted after `DELIVERED_RETENTION_HOURS`
(`prune_delivered_issue_obligations`, the weekly prune job).

INTG-05 part B adds an hourly limit per connection (`WRITES_PER_HOUR`, GitHub's 480): a connection whose last 60
minutes are full is stopped for the run as `rate_limited` before its next unit is tried (`_Run.hour_full`), and its
work is handed back untouched until the oldest write leaves the window.

INTG-05 part D: Azure DevOps may send `Retry-After` on a successful answer when it delays a caller [A6]. The adapter
keeps it (`take_retry_after`), and `PacedTracker` holds the connection's next write that long (`Pacer.hold`): the run
waits when the hold is at most `RETRY_AFTER_WAIT_MAX_SECONDS`, and a longer one stops the connection for the run as
`rate_limited`, its work handed back until the hold is over (`_Run.hour_full`, no attempt counted).

Pacing (plan section 7.9). One delivery run at a time: the job claims its minute (`claim_time_window`), and
APScheduler runs one instance of it. Within a run each tracker's writes go one after the other, at most
`WRITES_PER_MINUTE` a minute per connection, at its tracker type's rate (gitlab.com allows 60 notes a minute; INTG-03
part C2 keys the pace by connection, `registry.connection_key`, so two GitLab instances do not share one), through
`PacedTracker`, and a run stops taking work after `RUN_BUDGET_SECONDS`, so it ends
before the next tick; what it claimed and did not reach is released, not left leased. A person's own click (the
single form, the finding page's actions) is one request and is not paced. The 20-minute sweep still makes its own
calls directly; part C turns it into a query that stages into this queue.
"""
# Part C note: the 20-minute sweep no longer makes tracker calls; it stages `issue_sync` obligations here
# (`services/issue_drift_service.py`), so every unattended tracker write is paced in one place.
import logging
import math
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

#: The outbox destination this job consumes, and the lifecycle outbox's, which it consumes as well.
DESTINATION = 'issue_tracker'
LIFECYCLE_DESTINATION = 'issue'
#: INTG-09 part D: the inbound webhooks' hints (services/integrations/webhooks/service.py DESTINATION). Consumed by
#: `webhook_dispatch`, not by this job; their delivered rows are pruned here with the others (72 hours, the replay
#: window: a delivery id is remembered that long).
WEBHOOK_DESTINATION = 'webhook_event'

EVENT_SYNC = 'issue_sync'
EVENT_COMMENT = 'issue_comment'
EVENT_DUE_DATE = 'issue_due_date'
EVENT_CREATE = 'issue_create'
#: INTG-12 part C: the creation of an SCA group's issue (`issue_group_service.create_issue_for_group`), staged by the
#: issue rules with the key `issue_group_create:<group id>`, delivered in the creations' phase.
EVENT_GROUP_CREATE = 'issue_group_create'
#: INTG-12 part D: bring an SCA group's issue to the state of its members (`issue_group_sync_service`).
EVENT_GROUP_SYNC = 'issue_group_sync'
PAYLOAD_VERSION = 1

#: Writes a minute, per tracker type, that a run keeps under: gitlab.com's note creation is limited to 60 a minute
#: and its issue creation to 200 (the notes bound every write, since a close is followed by a comment); GitHub's
#: content creation to 80 a minute; Jira Cloud 60 (INTG-05 part C: its per-issue limit, 20 writes in 2 seconds, is
#: never reached by the 2-3 writes a run makes to one issue). A type not listed gets the default. Code constants (plan section 7.9): nobody
#: tunes them, and INTG-03's connection records are where a per-instance value would live.
#: Azure Boards 30 (INTG-05 part D, D13): Services' TSTU budget is 200 in a sliding 5 minutes, and a write costs a few
#: TSTUs; nothing is measured yet, so the pace is cautious.
WRITES_PER_MINUTE = {'gitlab': 60, 'github': 80, 'jira': 60, 'azure_devops': 30}
DEFAULT_WRITES_PER_MINUTE = 60
#: Writes an hour, per tracker type, kept per connection over the last 60 minutes (INTG-05 part B, D13): GitHub allows
#: 500 content-creating requests an hour [G2]; 480 leaves room for a person's own clicks. When a connection's window is
#: full, the rest of its work in the run is handed back as `rate_limited`, with `retry_after` the time until the
#: oldest write leaves the window. In memory, per process: a restart forgets it, and GitHub's own 403/429 with its
#: `Retry-After` is still obeyed then (accepted risk, plan §8). A type not listed has no hourly limit.
WRITES_PER_HOUR = {'github': 480}
HOUR_SECONDS = 3600

#: How long one run takes work for: under the minute between ticks, and under the outbox lease (300 s).
RUN_BUDGET_SECONDS = 45
#: INTG-05 part D: the longest `Retry-After` from a successful answer the run waits out; a longer one hands the
#: connection's work back until it is over (the run's budget is 45 seconds).
RETRY_AFTER_WAIT_MAX_SECONDS = 15
#: Rows claimed at a time; a run claims again while it has budget left.
CLAIM_BATCH = 50
#: Lifecycle `issue` rows of findings without a linked issue retired per run, in one statement.
RETIRE_BATCH = 5000
#: How long a delivered obligation is kept (the SIEM outbox's default window): the audit rows and the link are the
#: record of what was done, the outbox row was only the obligation. Code constants, not settings: nobody tunes them.
DELIVERED_RETENTION_HOURS = 72
#: Rows one prune statement deletes, and statements one prune makes at most (200000 rows a week's pass); a longer
#: backlog is finished by the next pass, so the weekly job never holds the maintenance slot until it happens to end.
PRUNE_BATCH = 5000
PRUNE_MAX_BATCHES = 40
#: How long the work of a tracker that stopped a run is held back when it named no Retry-After: until the next run.
HOLD_SECONDS = 60

#: What a queued creation's audit detail ends with (the bulk action's was "(bulk, async)").
CREATE_DETAIL_SUFFIX = ' (bulk, queued)'

_WRITE_METHODS = ('create_issue', 'close_issue', 'reopen_issue', 'add_comment', 'update_issue_due_date')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _engine():
    from models import db
    return db.engine


# -- pacing ---------------------------------------------------------------------------------------------------------

class Pacer:
    """Keeps each tracker type's writes at most its `WRITES_PER_MINUTE` a minute, however many callers share it, and
    at most its `WRITES_PER_HOUR` in any 60 minutes (INTG-05 part B; GitHub only).

    A caller reserves the next slot under the lock and sleeps until it, outside the lock, so two callers get two
    consecutive slots. The hourly limit does not sleep: `hour_wait` says how long until the connection's window has
    room, and the caller hands its work back instead of waiting (an hour is longer than a run). `clock` and `sleep`
    are injectable for tests; the process-wide instance (`default_pacer`) is what the delivery job uses, so a second
    run in the same process would share the pace and the window.
    """

    def __init__(self, limits=None, *, hourly_limits=None, clock=time.monotonic, sleep=time.sleep):
        self._limits = dict(WRITES_PER_MINUTE if limits is None else limits)
        self._hourly = dict(WRITES_PER_HOUR if hourly_limits is None else hourly_limits)
        self._clock = clock
        self._sleep = sleep
        self._next = {}
        self._window = {}
        self._held = {}
        self._lock = threading.Lock()

    def hourly_limit(self, tracker_type):
        """The writes an hour allowed to `tracker_type` (or a connection key at its type's rate), or None."""
        limit = self._hourly.get(tracker_type)
        if limit is None:
            limit = self._hourly.get(str(tracker_type).partition('#')[0])
        return limit

    def _trim(self, tracker_type, now):
        window = self._window.get(tracker_type)
        if window is not None:
            while window and window[0] <= now - HOUR_SECONDS:
                window.popleft()
        return window

    def hour_wait(self, tracker_type):
        """Seconds (rounded up, at least 1) until the connection's last 60 minutes have room for another write; 0
        when they have, or when its type has no hourly limit."""
        limit = self.hourly_limit(tracker_type)
        if not limit:
            return 0
        with self._lock:
            now = self._clock()
            window = self._trim(tracker_type, now)
            if window is None or len(window) < limit:
                return 0
            return max(1, int(math.ceil(window[0] + HOUR_SECONDS - now)))

    def interval(self, tracker_type):
        """Seconds between two writes to `tracker_type`, or to a connection key (`<type>#<id>`) at its type's rate."""
        limit = self._limits.get(tracker_type)
        if limit is None:
            limit = self._limits.get(str(tracker_type).partition('#')[0], DEFAULT_WRITES_PER_MINUTE)
        return 60.0 / float(limit)

    def hold(self, tracker_type, seconds):
        """Push the next write to `tracker_type` (a tracker type or a connection key) at least `seconds` from now: a
        `Retry-After` on a successful answer (INTG-05 part D)."""
        if not seconds or seconds <= 0:
            return
        with self._lock:
            until = self._clock() + float(seconds)
            self._next[tracker_type] = max(self._next.get(tracker_type, until), until)
            self._held[tracker_type] = max(self._held.get(tracker_type, until), until)

    def hold_left(self, tracker_type):
        """Seconds (rounded up) a `hold` still keeps the next write to `tracker_type` back; 0 when none."""
        with self._lock:
            until = self._held.get(tracker_type)
            if until is None:
                return 0
            left = until - self._clock()
            if left <= 0:
                self._held.pop(tracker_type, None)
                return 0
        return int(math.ceil(left))

    def wait(self, tracker_type):
        """Block until the next write to `tracker_type` (a tracker type or a connection key) may go; the seconds
        waited."""
        with self._lock:
            now = self._clock()
            slot = max(now, self._next.get(tracker_type, now))
            self._next[tracker_type] = slot + self.interval(tracker_type)
            if self.hourly_limit(tracker_type):
                self._trim(tracker_type, now)
                self._window.setdefault(tracker_type, deque()).append(slot)
        delay = slot - now
        if delay > 0:
            self._sleep(delay)
        return delay


_DEFAULT_PACER = Pacer()


def default_pacer():
    return _DEFAULT_PACER


class PacedTracker:
    """A tracker adapter whose writes wait for their slot; everything else passes through to the adapter. The slot
    is the adapter's connection's (`connection_key`, INTG-03 part C2) when it names one, else `tracker_type`'s: two
    keys that reach the same connection (a link without a saved connection, and one that names the saved connection
    that took the legacy host) share its pace."""

    def __init__(self, tracker, tracker_type, pacer):
        self._tracker = tracker
        own = getattr(tracker, 'connection_key', None)
        self._tracker_type = own if isinstance(own, str) and own else tracker_type
        self._pacer = pacer

    def __getattr__(self, name):
        return getattr(self._tracker, name)

    def _write(self, name, *args, **kwargs):
        refusal = self.hour_refusal()
        if refusal is not None:
            # The connection's hourly window is full (INTG-05 part B), or it asked for a pause longer than a run waits
            # (part D): nothing is sent; the caller's failure handling stops this connection for the run and hands its
            # work back until it may write again.
            return (False, {'error': refusal}) if name == 'create_issue' else (False, refusal)
        self._pacer.wait(self._tracker_type)
        try:
            return getattr(self._tracker, name)(*args, **kwargs)
        finally:
            self._note_retry_after()

    def _note_retry_after(self):
        """A `Retry-After` the adapter saw on a successful answer holds the connection's next write (INTG-05 part D;
        Azure DevOps [A6])."""
        take = getattr(self._tracker, 'take_retry_after', None)
        hold = getattr(self._pacer, 'hold', None)
        if not callable(take) or not callable(hold):
            return
        seconds = take()
        if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) and seconds > 0:
            hold(self._tracker_type, seconds)

    def hour_refusal(self):
        """The `rate_limited` failure a write meets when the connection's hourly window is full, or when a successful
        answer's `Retry-After` holds it back longer than a run waits (`RETRY_AFTER_WAIT_MAX_SECONDS`); else None."""
        from services.issue_tracker.errors import RATE_LIMITED, TrackerFailure
        hold_left = getattr(self._pacer, 'hold_left', None)
        held = hold_left(self._tracker_type) if callable(hold_left) else 0
        if held > RETRY_AFTER_WAIT_MAX_SECONDS:
            return TrackerFailure(f"{self._tracker_type} asked for a pause of {held} seconds; its work waits.",
                                  error_class=RATE_LIMITED, retry_after=held)
        hour_wait = getattr(self._pacer, 'hour_wait', None)
        seconds = hour_wait(self._tracker_type) if hour_wait is not None else 0
        if not seconds:
            return None
        return TrackerFailure(
            f"{self._tracker_type} reached its {self._pacer.hourly_limit(self._tracker_type)} writes in the last hour; "
            f"its work waits {seconds} seconds.", error_class=RATE_LIMITED, retry_after=seconds)

    @property
    def pace_key(self):
        """The key this adapter's writes are paced by (its connection's, else the tracker type)."""
        return self._tracker_type

    def create_issue(self, *args, **kwargs):
        return self._write('create_issue', *args, **kwargs)

    def close_issue(self, *args, **kwargs):
        return self._write('close_issue', *args, **kwargs)

    def reopen_issue(self, *args, **kwargs):
        return self._write('reopen_issue', *args, **kwargs)

    def add_comment(self, *args, **kwargs):
        return self._write('add_comment', *args, **kwargs)

    def update_issue_due_date(self, *args, **kwargs):
        return self._write('update_issue_due_date', *args, **kwargs)


def paced_tracker_factory(pacer=None, get_tracker=None):
    """A `key -> adapter` callable that builds each adapter once and paces its writes: the shape
    `sync_single_finding` takes as `tracker_factory`. The key is a link's `registry.connection_key`: its tracker type
    when it names no saved connection (INTG-02's key), `<type>#<id>` when it does (INTG-03 part C2). `get_tracker`
    defaults to the registry's, read at call time; it is asked with the type alone unless the key names a
    connection."""
    from services.issue_tracker.registry import build_tracker, parse_connection_key
    pacer = pacer or default_pacer()
    cache = {}

    def factory(key):
        key = key or 'gitlab'
        if key not in cache:
            if get_tracker is not None:
                build = get_tracker
            else:
                from services.issue_tracker import registry
                build = registry.get_tracker
            tracker_type, connection_id = parse_connection_key(key)
            cache[key] = PacedTracker(build_tracker(build, tracker_type, connection_id), key, pacer)
        return cache[key]
    return factory


def supports_due_date(tracker_type):
    """Whether `tracker_type`'s adapter can write a due date: `due_date` in its capabilities (GitLab and Jira; plan
    §3.6), asked of the class, so no token is read. An unknown type cannot."""
    from services.issue_tracker.registry import capabilities_of
    return 'due_date' in capabilities_of(tracker_type)


# -- staging --------------------------------------------------------------------------------------------------------

def stage_issue_sync(finding_id, *, reason=None):
    """Owe finding `finding_id`'s linked issue a sync to the finding's current state; committed on its own (see
    `outbox_service.enqueue_committed`). One row per call: the delivery coalesces the rows of one finding, and a row
    staged after the delivery read the state is delivered on its own, so no change is lost between the two. The
    caller checks the finding has a linked issue (`trigger_finding_sync`)."""
    from services import outbox_service
    finding_id = int(finding_id)
    return outbox_service.enqueue_committed(
        _engine(), event_type=EVENT_SYNC, event_key=f"{EVENT_SYNC}:{finding_id}:{uuid.uuid4().hex}",
        destinations=[DESTINATION], payload={'finding_id': finding_id, 'reason': reason},
        aggregate_type='finding', aggregate_id=finding_id, payload_version=PAYLOAD_VERSION)


def stage_issue_group_sync(group_id, *, reason=None):
    """INTG-12 part D: owe SCA group `group_id`'s issue a sync to its members' current state; committed on its own
    (`outbox_service.enqueue_committed`). One row per call, as `stage_issue_sync`: the delivery coalesces the rows of one
    group, and a row staged after the delivery read the state is delivered on its own."""
    from services import outbox_service
    group_id = int(group_id)
    return outbox_service.enqueue_committed(
        _engine(), event_type=EVENT_GROUP_SYNC, event_key=f"{EVENT_GROUP_SYNC}:{group_id}:{uuid.uuid4().hex}",
        destinations=[DESTINATION], payload={'group_id': group_id, 'reason': reason},
        aggregate_type='issue_group', aggregate_id=group_id, payload_version=PAYLOAD_VERSION)


def stage_issue_group_sync_in(session, group_ids, *, reason=None):
    """`stage_issue_group_sync` for several groups, staged into `session` (never commits): the finding deletion
    stages the sync of the groups it left with fewer members in its own transaction."""
    from services import outbox_service
    events = [{
        'event_type': EVENT_GROUP_SYNC,
        'event_key': f"{EVENT_GROUP_SYNC}:{int(group_id)}:{uuid.uuid4().hex}",
        'destinations': [DESTINATION],
        'aggregate_type': 'issue_group',
        'aggregate_id': int(group_id),
        'payload_version': PAYLOAD_VERSION,
        'payload': {'group_id': int(group_id), 'reason': reason},
    } for group_id in sorted({int(g) for g in group_ids})]
    if events:
        outbox_service.enqueue_many(session, events)
    return len(events)


def stage_issue_syncs(session, finding_ids, *, reason=None):
    """ISSUE-EVENTS-01 part A: owe the linked issue of every finding in `finding_ids` a sync, in bulk, staged into
    `session` and never committed: the import and the awaiting-fix acceptance stage them in the transaction that
    changes the findings, so the sync and the change become durable together or not at all (a rolled-back import
    leaves none), whatever the Project's notification settings.

    The same rule as `utils.async_sync.trigger_finding_sync`, read once for the batch: a finding with a linked
    issue of its own gets an `issue_sync`; one without, that is an open member of an SCA group whose issue is linked
    or orphaned, gets its group's `issue_group_sync` (one per group, however many members changed); any other
    finding is skipped (an unlinked finding has nothing to sync). The delivery re-reads the state when it runs, so
    a row for a finding that changed again is not stale. Returns `(findings_staged, groups_staged)`."""
    from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
    from models.native import NativeIssueGroupMember as Member
    from services import outbox_service
    from utils.bulk_sql import chunked

    ids = sorted({int(i) for i in (finding_ids or ()) if i})
    if not ids:
        return 0, 0
    linked = set()
    for part in chunked(ids):
        linked.update(row[0] for row in session.query(IssueLink.finding_id)
                      .filter(IssueLink.finding_id.in_(part), IssueLink.link_state == LINK_LINKED).all())
    groups = set()
    for part in chunked([i for i in ids if i not in linked]):
        groups.update(row[0] for row in session.query(Member.group_id)
                      .join(IssueLink, IssueLink.group_id == Member.group_id)
                      .filter(Member.finding_id.in_(part), Member.removed_at.is_(None),
                              IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED))).all())
    outbox_service.enqueue_many(session, [{
        'event_type': EVENT_SYNC,
        'event_key': f"{EVENT_SYNC}:{finding_id}:{uuid.uuid4().hex}",
        'destinations': [DESTINATION],
        'aggregate_type': 'finding',
        'aggregate_id': finding_id,
        'payload_version': PAYLOAD_VERSION,
        'payload': {'finding_id': finding_id, 'reason': reason},
    } for finding_id in sorted(linked)])
    stage_issue_group_sync_in(session, groups, reason=reason)
    return len(linked), len(groups)


def stage_issue_group_comment(*, group_id, link_id, tracker_type, project_ref, issue_number, body, reason=None):
    """INTG-12 part D: owe an SCA group's issue (`link_id`) a comment (the "Auto-closed" / "Auto-reopened" one a sync
    could not post after winning its claim); committed on its own. The rows staged (1)."""
    from services import outbox_service
    return outbox_service.enqueue_committed(
        _engine(), event_type=EVENT_COMMENT, event_key=f"{EVENT_COMMENT}:{int(link_id)}:{uuid.uuid4().hex}",
        destinations=[DESTINATION],
        payload={'finding_id': None, 'group_id': int(group_id), 'link_id': int(link_id),
                 'tracker_type': tracker_type or 'gitlab', 'project_ref': project_ref,
                 'issue_number': str(issue_number), 'reason': reason, 'body': body},
        aggregate_type='issue_group', aggregate_id=int(group_id), payload_version=PAYLOAD_VERSION)


def stage_issue_comment(*, finding_id, link_id, tracker_type, project_ref, issue_number, body, due_date=None,
                        reason=None):
    """Owe the linked issue `link_id` a comment, and a due-date write when `due_date` is given and the tracker can
    take one; committed on its own. Two obligations, not one: a comment that went out must not be posted again
    because the due date was refused. The rows staged."""
    from services import outbox_service
    common = {'finding_id': int(finding_id), 'link_id': int(link_id), 'tracker_type': tracker_type or 'gitlab',
              'project_ref': project_ref, 'issue_number': str(issue_number), 'reason': reason}
    staged = outbox_service.enqueue_committed(
        _engine(), event_type=EVENT_COMMENT, event_key=f"{EVENT_COMMENT}:{int(link_id)}:{uuid.uuid4().hex}",
        destinations=[DESTINATION], payload=dict(common, body=body),
        aggregate_type='finding', aggregate_id=int(finding_id), payload_version=PAYLOAD_VERSION)
    if due_date and supports_due_date(tracker_type):
        staged += outbox_service.enqueue_committed(
            _engine(), event_type=EVENT_DUE_DATE, event_key=f"{EVENT_DUE_DATE}:{int(link_id)}:{uuid.uuid4().hex}",
            destinations=[DESTINATION], payload=dict(common, due_date=str(due_date)),
            aggregate_type='finding', aggregate_id=int(finding_id), payload_version=PAYLOAD_VERSION)
    return staged


def stage_issue_creations(session, finding_ids, project_ref, tracker_type, dashboard_url, *, actor, event_key=None,
                          detail_suffix=None, payload_extra=None):
    """Owe one creation per finding, staged into `session` (never commits: the bulk action commits them with its
    audit row). `actor` is the person's `AuditActor` snapshot; the delivery rebuilds it for the audit trail. The
    number of obligations staged.

    The bulk action's keys carry a fresh batch id, so each click is its own set of obligations. INTG-12 part A (the
    issue rules) passes `event_key`, a function of the finding id that returns a key which is the same on every run
    (`issue_create:rule:<rule id>:<finding id>`): the outbox's unique (event_key, destination) then makes a second
    staging of the same decision a no-op. `detail_suffix` ends the audit row of the creation (default: the bulk
    action's), and `payload_extra` adds keys to the payload (`rule_id`, `added_labels`); neither changes what the
    bulk action stages."""
    from services import outbox_service
    batch = uuid.uuid4().hex
    key_of = event_key or (lambda finding_id: f"{EVENT_CREATE}:{batch}:{int(finding_id)}")
    events = [{
        'event_type': EVENT_CREATE,
        'event_key': key_of(int(finding_id)),
        'destinations': [DESTINATION],
        'aggregate_type': 'finding',
        'aggregate_id': int(finding_id),
        'payload_version': PAYLOAD_VERSION,
        'payload': {
            'finding_id': int(finding_id),
            'project_ref': project_ref,
            'tracker_type': tracker_type or 'gitlab',
            'dashboard_url': dashboard_url or '',
            'actor': asdict(actor) if actor is not None else None,
            'detail_suffix': detail_suffix or CREATE_DETAIL_SUFFIX,
            **(payload_extra or {}),
        },
    } for finding_id in finding_ids]
    if events:
        outbox_service.enqueue_many(session, events)
    return len(events)


def stage_issue_group_creation(session, group_id, project_ref, tracker_type, dashboard_url, *, actor,
                               detail_suffix=None, payload_extra=None):
    """INTG-12 part C: owe the creation of SCA group `group_id`'s issue, staged into `session` (never commits: the
    rule engine commits it with the group, its members, the decisions and the audit row). The key is the group's
    (`issue_group_create:<group id>`): staging it twice is a no-op under the outbox's unique (event_key,
    destination). The number of obligations staged (1)."""
    from services import outbox_service
    outbox_service.enqueue_many(session, [{
        'event_type': EVENT_GROUP_CREATE,
        'event_key': f"{EVENT_GROUP_CREATE}:{int(group_id)}",
        'destinations': [DESTINATION],
        'aggregate_type': 'issue_group',
        'aggregate_id': int(group_id),
        'payload_version': PAYLOAD_VERSION,
        'payload': {
            'group_id': int(group_id),
            'project_ref': project_ref,
            'tracker_type': tracker_type or 'gitlab',
            'dashboard_url': dashboard_url or '',
            'actor': asdict(actor) if actor is not None else None,
            'detail_suffix': detail_suffix or '',
            **(payload_extra or {}),
        },
    }])
    return 1


def stage_issue_group_replacement(group_id, link_id, project_ref, tracker_type, dashboard_url, *, actor, day,
                                  detail_suffix=None, payload_extra=None):
    """Final review F1: owe SCA group `group_id` a new issue because its linked issue (`link_id`) was orphaned while
    the group still has open findings; committed on its own (the 20-minute sweep stages it). The delivery is the
    group's creation (`create_issue_for_group` replaces the orphaned row when it claims). The key carries the
    orphaned link's id and the day, so a sweep stages it once, and a dead letter is tried again the next day. The
    rows staged (0 when this key exists)."""
    from services import outbox_service
    return outbox_service.enqueue_committed(
        _engine(), event_type=EVENT_GROUP_CREATE,
        event_key=f"{EVENT_GROUP_CREATE}:{int(group_id)}:replace:{int(link_id)}:{day:%Y%m%d}",
        destinations=[DESTINATION],
        payload={'group_id': int(group_id), 'project_ref': project_ref, 'tracker_type': tracker_type or 'gitlab',
                 'dashboard_url': dashboard_url or '', 'actor': asdict(actor) if actor is not None else None,
                 'detail_suffix': detail_suffix or '', **(payload_extra or {})},
        aggregate_type='issue_group', aggregate_id=int(group_id), payload_version=PAYLOAD_VERSION)


def stage_issue_group_member_comment(session, group_id, finding_id, body, *, tracker_type, project_ref):
    """INTG-12 part C: owe the comment that announces finding `finding_id` on SCA group `group_id`'s issue, staged
    into `session` (the rule engine's transaction). The key is the member's (`issue_comment:group:<group>:<finding>`),
    so a second staging is a no-op. The delivery finds the group's issue when it delivers (`issue_group_service.
    comment_target`): an issue still to be created lists the member itself, and nothing is posted then."""
    from services import outbox_service
    outbox_service.enqueue_many(session, [{
        'event_type': EVENT_COMMENT,
        'event_key': f"{EVENT_COMMENT}:group:{int(group_id)}:{int(finding_id)}",
        'destinations': [DESTINATION],
        'aggregate_type': 'finding',
        'aggregate_id': int(finding_id),
        'payload_version': PAYLOAD_VERSION,
        'payload': {'finding_id': int(finding_id), 'group_id': int(group_id), 'link_id': None,
                    'tracker_type': tracker_type or 'gitlab', 'project_ref': project_ref, 'body': body,
                    'reason': 'issue group member added'},
    }])
    return 1


# -- the run --------------------------------------------------------------------------------------------------------

def retire_unlinked_lifecycle_obligations(session, *, limit=None, now=None):
    """Retire the lifecycle outbox's pending `issue` obligations of findings without a linked issue: one UPDATE,
    at most `limit` rows (RETIRE_BATCH by default), oldest first. The rows retired.

    A finding without a linked issue owes the tracker nothing (the rule `trigger_finding_sync` applies before it
    stages anything), and the lifecycle producers stage `issue` for every finding: since LIFECYCLE-11 shipped with
    no consumer, every false positive, risk acceptance and reopen left such a row pending. Retired means delivered
    with nothing to deliver; claiming them one by one would cost a claim and a query per row for an answer this
    statement gives for thousands at once.
    """
    from sqlalchemy import exists, select, update
    from sqlalchemy.orm import aliased
    from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
    from models.native import NativeIssueGroupMember as Member, NativeLifecycleOutbox as Outbox

    now = now or _now()
    limit = RETIRE_BATCH if limit is None else limit
    candidate = aliased(Outbox)
    linked = exists().where(IssueLink.finding_id == candidate.aggregate_id, IssueLink.link_state == LINK_LINKED)
    # INTG-12 part D: a member of an SCA group has no issue of its own, but its group's issue is owed the change.
    group_linked = exists().where(Member.finding_id == candidate.aggregate_id, Member.removed_at.is_(None),
                                  IssueLink.group_id == Member.group_id,
                                  IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED)))
    ids = (select(candidate.id)
           .where(candidate.destination == LIFECYCLE_DESTINATION, candidate.status == Outbox.STATUS_PENDING,
                  ~linked, ~group_linked)
           .order_by(candidate.id).limit(limit))
    result = session.execute(
        update(Outbox).where(Outbox.id.in_(ids))
        .values(status=Outbox.STATUS_DELIVERED, delivered_at=now, updated_at=now,
                lease_owner=None, lease_expires_at=None, last_error=None)
        .execution_options(synchronize_session=False))
    session.commit()
    return result.rowcount or 0


class _Counts:
    __slots__ = ('delivered', 'failed', 'skipped', 'retired', 'released', 'synced', 'commented', 'created',
                 'dead_letters', 'orphaned', 'unsupported', 'held', 'refused')

    def __init__(self):
        for name in self.__slots__:
            setattr(self, name, 0)

    def as_dict(self):
        return {name: getattr(self, name) for name in self.__slots__}


def _unit_key(row, payload):
    """(kind, finding id) of an obligation: the syncs of one finding are one unit, everything else its own."""
    if row.destination == LIFECYCLE_DESTINATION or row.event_type == EVENT_SYNC:
        finding_id = payload.get('finding_id', row.aggregate_id)
        return ('sync', finding_id)
    if row.event_type == EVENT_GROUP_SYNC:
        return ('group_sync', payload.get('group_id', row.aggregate_id))
    return (row.event_type, row.id)


def _reference_of(exc, tag):
    from utils.errors import log_internal_error
    return f"{type(exc).__name__} (reference {log_internal_error(tag, exc)})"


class _Run:
    """One run of the delivery job over `session`, for `owner`, until `deadline` on `clock`."""

    def __init__(self, app, session, owner, now, deadline, clock, factory, counts, pacer=None):
        self.app = app
        self.pacer = pacer
        self.session = session
        self.owner = owner
        self.now = now
        self.deadline = deadline
        self.clock = clock
        self.factory = factory
        self.counts = counts
        #: connection key (the tracker type for a link without a saved connection, `registry.connection_key`) ->
        #: (error class, not_before): a tracker that answered with a class concerning all of it is not called again
        #: in this run; its remaining work is handed back (INTG-02 part C).
        self.stopped = {}
        #: (tracker type, target) -> the refusal that retrying cannot change (a public repository): the run's other
        #: creations for that target are settled from it without a claim, a paced slot or a call (INTG-02 follow-up).
        self.refused_targets = {}

    def out_of_time(self):
        return self.clock() >= self.deadline

    # -- settling --------------------------------------------------------------------------------------------------

    def deliver(self, rows):
        from services import outbox_service
        for row in rows:
            if outbox_service.mark_delivered(self.session, row.id, self.owner, now=self.now):
                self.counts.delivered += 1

    def _not_before(self, error):
        from datetime import timedelta
        from services.issue_tracker.errors import retry_after_of
        seconds = retry_after_of(error)
        return self.now + timedelta(seconds=seconds) if seconds else None

    def fail(self, rows, error, *, tracker_type=None):
        """Record a failed attempt for `rows`; True when one of them became a dead letter. A `TrackerFailure`'s
        Retry-After moves the next attempt, and a class concerning the whole tracker stops this run's calls to
        `tracker_type`."""
        from services import outbox_service
        from services.issue_tracker import errors as tracker_errors
        from models.native import NativeLifecycleOutbox
        not_before = self._not_before(error)
        error_class = tracker_errors.error_class_of(error) if error is not None else None
        if tracker_type and error_class in tracker_errors.TRACKER_WIDE:
            self.stop(tracker_type, error_class, not_before, error)
        dead = False
        for row in rows:
            status = outbox_service.mark_failed(self.session, row.id, error or 'delivery failed', self.owner,
                                                now=self.now, not_before=not_before)
            if status is not None:
                self.counts.failed += 1
            if status == NativeLifecycleOutbox.STATUS_DEAD_LETTER:
                self.counts.dead_letters += 1
                dead = True
        return dead

    def refuse(self, rows, error):
        """Settle `rows` as refused for good: a dead letter now, the class and the reason in `last_error`, which is
        where a failed delivery is read. Counted as failed work in Job Health."""
        from services import outbox_service
        from services.issue_tracker.errors import error_class_of
        reason = f"not retried ({error_class_of(error)}): {error}"
        for row in rows:
            if outbox_service.mark_dead_letter(self.session, row.id, reason, self.owner, now=self.now) is not None:
                self.counts.refused += 1

    def stop(self, tracker_type, error_class, not_before, error):
        if tracker_type not in self.stopped:
            logger.warning("Issue delivery: %s answered %s (%s); its remaining work this run is handed back.",
                           tracker_type, error_class, error)
        self.stopped[tracker_type] = (error_class, not_before)

    def hold(self, rows, tracker_type):
        """Hand back `rows` of a stopped tracker untouched: not claimable again in this run (the claims compare with
        the run's own `now`), and not before the tracker's Retry-After when it gave one, else from the next run."""
        from datetime import timedelta
        from services import outbox_service
        _error_class, not_before = self.stopped.get(tracker_type, (None, None))
        next_run = self.now + timedelta(seconds=HOLD_SECONDS)
        not_before = max(not_before, next_run) if not_before is not None else next_run
        for row in rows:
            if outbox_service.release_claim(self.session, row.id, self.owner, now=self.now, not_before=not_before):
                self.counts.held += 1

    def hold_unknown(self, rows):
        """Hand back untouched the rows of an event type or payload version this pod does not know (a newer pod's,
        during a rolling deploy): not claimable again in this run, no attempt counted, never a dead letter."""
        from datetime import timedelta
        from services import outbox_service
        not_before = self.now + timedelta(seconds=HOLD_SECONDS)
        for row in rows:
            if outbox_service.release_claim(self.session, row.id, self.owner, now=self.now, not_before=not_before):
                self.counts.held += 1

    def hour_full(self, key, rows):
        """Hand `rows` back when the connection `key` has used its `WRITES_PER_HOUR` (INTG-05 part B): the connection
        is stopped for the run as `rate_limited`, its work held until the oldest write leaves the window. True when it
        did; no attempt is counted."""
        hourly_limit = getattr(self.pacer, 'hourly_limit', None)
        hold_left = getattr(self.pacer, 'hold_left', None)
        held = callable(hold_left) and hold_left(key) > RETRY_AFTER_WAIT_MAX_SECONDS if key is not None else False
        if key is None or ((not callable(hourly_limit) or not hourly_limit(key)) and not held):
            return False         # no hourly limit and no long hold for this tracker: nothing is built early
        tracker, _error = self.tracker(key)
        hour_refusal = getattr(tracker, 'hour_refusal', None) if tracker is not None else None
        refusal = hour_refusal() if callable(hour_refusal) else None
        if refusal is None:
            return False
        from services.issue_tracker.errors import RATE_LIMITED
        self.stop(key, RATE_LIMITED, self._not_before(refusal), refusal)
        self.hold(rows, key)
        return True

    def release(self, rows):
        from services import outbox_service
        for row in rows:
            if outbox_service.release_claim(self.session, row.id, self.owner, now=self.now):
                self.counts.released += 1

    def tracker(self, key):
        """The paced adapter for a connection key (`registry.connection_key`), or (None, error) when it cannot be
        built (a bad type): every obligation of that key fails this run with the reference."""
        try:
            return self.factory(key), None
        except Exception as exc:
            return None, f"the {key or 'gitlab'} tracker is not available: {_reference_of(exc, 'ISSUE_DELIVERY')}"

    # -- units -----------------------------------------------------------------------------------------------------

    def _sync_key(self, finding_id):
        """The connection key of the finding's link, or None when it has none."""
        from models.dashboard import IssueLink
        from services.issue_tracker.registry import connection_key
        row = (self.session.query(IssueLink.tracker_type, IssueLink.connection_id)
               .filter(IssueLink.finding_id == finding_id).first())
        return connection_key(row[0] or 'gitlab', row[1]) if row else None

    def deliver_sync(self, finding_id, rows):
        from services.issue_sync_service import SYNC_FAILED, sync_single_finding
        tracker_type = self._sync_key(finding_id)
        if tracker_type is None:
            # INTG-12 part D: a member of an SCA group has no issue of its own; its change is its group's sync.
            group_id = self._member_group(finding_id)
            if group_id is not None:
                self.deliver_group_sync(group_id, rows)
                return
        if tracker_type in self.stopped:
            self.hold(rows, tracker_type)
            return
        if self.hour_full(tracker_type, rows):
            return
        errors = []
        try:
            result = sync_single_finding(self.app, finding_id, tracker_factory=self.factory, errors=errors)
        except Exception as exc:
            result, errors = SYNC_FAILED, [_reference_of(exc, 'ISSUE_DELIVERY')]
        self._finish_sync(rows, result, errors, tracker_type)

    def _member_group(self, finding_id):
        """The id of the SCA group `finding_id` is a member of while the group has a linked (or an orphaned: R12D-03,
        its state still follows the members) issue, else None."""
        from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
        from models.native import NativeIssueGroupMember as Member
        row = (self.session.query(Member.group_id)
               .join(IssueLink, IssueLink.group_id == Member.group_id)
               .filter(Member.finding_id == finding_id, Member.removed_at.is_(None),
                       IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED))).first())
        return row[0] if row else None

    def _group_key(self, group_id):
        """The connection key of the group's linked issue, or None when it has none."""
        from models.dashboard import IssueLink
        from services.issue_tracker.registry import connection_key
        row = (self.session.query(IssueLink.tracker_type, IssueLink.connection_id)
               .filter(IssueLink.group_id == group_id).first())
        return connection_key(row[0] or 'gitlab', row[1]) if row else None

    def deliver_group_sync(self, group_id, rows):
        """INTG-12 part D: one SCA group's sync (`issue_group_sync_service.sync_issue_group`), with the stops and the
        hourly limit of a finding's, settled the same way."""
        from services.issue_group_sync_service import sync_issue_group
        from services.issue_sync_service import SYNC_FAILED
        key = self._group_key(group_id)
        if key is not None:
            if key in self.stopped:
                self.hold(rows, key)
                return
            if self.hour_full(key, rows):
                return
        errors = []
        try:
            result = sync_issue_group(self.app, group_id, tracker_factory=self.factory, errors=errors)
        except Exception as exc:
            result, errors = SYNC_FAILED, [_reference_of(exc, 'ISSUE_DELIVERY')]
        self._finish_sync(rows, result, errors, key)

    def _finish_sync(self, rows, result, errors, tracker_type):
        """The end of a finding's or a group's sync: a failure is retried (or refused for good), anything else is
        delivered and counted."""
        from services.issue_sync_service import (SYNC_FAILED, SYNC_ORPHANED, SYNC_SKIPPED, SYNC_UNSUPPORTED)
        if result == SYNC_FAILED:
            classified = next((e for e in errors if hasattr(e, 'error_class')), None)
            message = '; '.join(str(e) for e in errors) or 'the sync failed'
            if classified is not None:
                from services.issue_tracker.errors import TrackerFailure
                message = TrackerFailure(message, status=classified.status, error_class=classified.error_class,
                                         retry_after=classified.retry_after,
                                         settled=bool(getattr(classified, 'settled', False)))
            if getattr(message, 'settled', False):
                # INTG-06 D7: the same refusal for three hours tells nobody anything new. The drift sweep holds the
                # link for `issue_drift_service.SETTLED_HOLD`, then tries again (a fixed policy needs no requeue).
                self.refuse(rows, message)
                return
            self.fail(rows, message, tracker_type=tracker_type)
            return
        self.deliver(rows)
        if result == SYNC_SKIPPED:
            self.counts.skipped += 1
        elif result == SYNC_ORPHANED:
            self.counts.orphaned += 1
        elif result == SYNC_UNSUPPORTED:
            self.counts.unsupported += 1
        else:
            self.counts.synced += 1

    def _link(self, payload):
        from models.dashboard import IssueLink
        link_id = payload.get('link_id')
        link = self.session.get(IssueLink, int(link_id)) if link_id is not None else None
        if link is None or not link.is_linked or not link.issue_number or not link.tracker_project_ref:
            return None
        return link

    def _settle_write(self, row, link, tracker, ok, err, *, prefix, action, detail, audit_finding_id=None,
                      on_posted=None):
        """The end of a comment or due-date write: delivered (cleared, audited), settled without a retry (the link
        is orphaned now, or the tracker cannot do it), or failed with the class kept. `audit_finding_id` names the
        finding of an SCA group's comment (the group's row has none); `on_posted` runs after a delivered write."""
        from services import issue_link_health_service as health
        from services.issue_tracker import errors as tracker_errors
        from services.issue_tracker.registry import connection_key
        link_id, finding_id = link.id, link.finding_id
        tracker_type = connection_key(link.tracker_type or 'gitlab', link.connection_id)
        if ok:
            self.deliver([row])
            self.counts.commented += 1
            health.clear_link_error(link_id)
            health.audit(action, audit_finding_id if audit_finding_id is not None else finding_id, detail,
                         group_id=link.group_id)
            if on_posted is not None:
                on_posted()
            return
        settled = health.settle_failure(link_id, tracker, link.tracker_project_ref, err)
        if settled in tracker_errors.ORPHANING:
            self.deliver([row])
            self.counts.orphaned += 1
            return
        if settled == tracker_errors.UNSUPPORTED:
            self.deliver([row])
            self.counts.unsupported += 1
            return
        from services.issue_sync_service import _wrap_failure
        self.fail([row], _wrap_failure(prefix, err), tracker_type=tracker_type)

    @staticmethod
    def _link_key(link):
        from services.issue_tracker.registry import connection_key
        return connection_key(link.tracker_type or 'gitlab', link.connection_id)

    def deliver_comment(self, row, payload):
        if payload.get('group_id') is not None and payload.get('link_id') is None:
            self.deliver_group_comment(row, payload)
            return
        link = self._link(payload)
        if link is None:
            logger.info("Issue delivery: the link of comment obligation #%s is gone; nothing to post.", row.id)
            self.deliver([row])
            self.counts.skipped += 1
            return
        self._post_comment(row, payload, link)

    def deliver_group_comment(self, row, payload):
        """INTG-12 part C: the comment that announces a member on its SCA group's issue. The group's issue is looked
        up now (`issue_group_service.comment_target`): not there yet, or the member already named, nothing is posted;
        being created, the row is retried; there, the comment is posted and the member recorded as announced."""
        from services import issue_group_service as groups
        group_id, finding_id = int(payload['group_id']), int(payload.get('finding_id') or row.aggregate_id)
        try:
            from models import db
            from services import issue_rule_service
            # Final review F2: the switch and a person's exclusion are read again now, as a creation's gate is; the
            # row may have waited for hours. Settled without a tracker call; the rule's state does not gate it.
            gate = issue_rule_service.member_comment_gate(db.session, finding_id)
            if gate is not None:
                db.session.rollback()
                logger.info("Issue delivery: the comment announcing finding #%s on group #%s is not posted (%s).",
                            finding_id, group_id, gate)
                self.deliver([row])
                self.counts.skipped += 1
                return
            action, link = groups.comment_target(group_id, finding_id)
        except Exception as exc:
            from models import db
            db.session.rollback()
            self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY'))
            return
        if action == groups.COMMENT_SKIP:
            self.deliver([row])
            self.counts.skipped += 1
            return
        if action == groups.COMMENT_WAIT:
            self.fail([row], "the group's issue is being created; the comment is retried")
            return
        link_id = link.id

        def announced():
            try:
                groups.note_member_announced(group_id, finding_id, link_id)
            except Exception as exc:
                from models import db
                db.session.rollback()
                logger.warning("Issue delivery: group #%s's member #%s could not be recorded as announced: %s",
                               group_id, finding_id, _reference_of(exc, 'ISSUE_DELIVERY'))
        self._post_comment(row, payload, link, audit_finding_id=finding_id, on_posted=announced)

    def _post_comment(self, row, payload, link, *, audit_finding_id=None, on_posted=None):
        key = self._link_key(link)
        if key in self.stopped:
            self.hold([row], key)
            return
        tracker, error = self.tracker(key)
        if tracker is None:
            self.fail([row], error)
            return
        if self.hour_full(key, [row]):
            return
        try:
            ok, err = tracker.add_comment(link.tracker_project_ref, link.issue_number, payload.get('body') or '')
        except Exception as exc:
            from services.issue_tracker.errors import transient
            ok, err = False, transient(_reference_of(exc, 'ISSUE_DELIVERY'))
        self._settle_write(row, link, tracker, ok, err, prefix='comment refused', action='issue_comment_posted',
                           detail=f"Commented on {link.tracker_type or 'gitlab'} issue #{link.issue_number} in "
                                  f"{link.tracker_project_ref} ({payload.get('reason') or 'queued comment'})",
                           audit_finding_id=audit_finding_id, on_posted=on_posted)

    def deliver_due_date(self, row, payload):
        link = self._link(payload)
        if link is None:
            logger.info("Issue delivery: the link of due-date obligation #%s is gone; nothing to write.", row.id)
            self.deliver([row])
            self.counts.skipped += 1
            return
        key = self._link_key(link)
        if key in self.stopped:
            self.hold([row], key)
            return
        tracker, error = self.tracker(key)
        if tracker is None:
            self.fail([row], error)
            return
        if not getattr(tracker, 'SUPPORTS_DUE_DATE', True):
            logger.info("Issue delivery: %s cannot take a due date; obligation #%s is retired.",
                        link.tracker_type, row.id)
            self.deliver([row])
            self.counts.skipped += 1
            return
        if self.hour_full(key, [row]):
            return
        due_date = str(payload.get('due_date') or '')
        try:
            ok, err = tracker.update_issue_due_date(link.tracker_project_ref, link.issue_number, due_date)
        except Exception as exc:
            from services.issue_tracker.errors import transient
            ok, err = False, transient(_reference_of(exc, 'ISSUE_DELIVERY'))
        self._settle_write(row, link, tracker, ok, err, prefix='due date refused', action='issue_due_date_updated',
                           detail=f"Set the due date of {link.tracker_type or 'gitlab'} issue #{link.issue_number} "
                                  f"in {link.tracker_project_ref} to {due_date or 'none'} "
                                  f"({payload.get('reason') or 'queued'})")

    def deliver_creation(self, row, payload):
        from services import issue_creation_service as creation
        from services.issue_tracker.errors import PERMANENT_REFUSALS, TARGET_REFUSED, error_class_of
        from utils.audit import AuditActor, system_actor
        finding_id = payload.get('finding_id')
        tracker_type = payload.get('tracker_type') or 'gitlab'
        if finding_id is None or not payload.get('project_ref'):
            self.fail([row], 'the creation obligation names no finding or no project')
            return
        try:
            actor = AuditActor(**payload['actor']) if payload.get('actor') else system_actor('Bulk issue creation')
        except TypeError:
            actor = system_actor('Bulk issue creation')
        # INTG-12: a creation an issue rule staged is opened only while everything that allowed it still holds: the
        # switch, the rule (enabled, live), the finding (robust-active), no person's exclusion, no pending risk
        # acceptance (review F1). Anything else settles it here, before any tracker call, with a terminal decision.
        rule_id = payload.get('rule_id')
        rule_work = bool(rule_id)
        if rule_work:
            try:
                from models import db
                from services import issue_rule_service
                reason = issue_rule_service.delivery_gate(db.session, int(rule_id), int(finding_id))
            except Exception as exc:
                from models import db
                db.session.rollback()
                self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY'))
                return
            if reason is not None:
                self.settle_rule_creation(row, rule_id, finding_id, reason)
                return
        try:
            decision = self._creation_decision(int(finding_id), tracker_type, payload['project_ref'])
        except Exception as exc:
            from models import db
            db.session.rollback()
            self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY'))
            return
        # INTG-12: a rule's creation goes only through the Project's binding; the bridge's legacy rule is never offered
        # to rules (plan §0.2), so a binding removed since the staging settles it without a request (review F2).
        if rule_work:
            decision = creation.binding_only(decision)
            if not decision.allowed:
                self.settle_rule_creation(row, rule_id, finding_id, self._binding_reason(finding_id))
                return
        if not decision.allowed:
            # The Project's binding, read again now, no longer offers this target (disabled, its connection off, or
            # another target bound since the creation was queued): settled with the reason, a person requeues it.
            self.refuse([row], creation.refusal_of(decision))
            return
        from services.issue_tracker.registry import connection_key
        key = connection_key(tracker_type, decision.connection_id)
        if key in self.stopped:
            self.hold([row], key)
            return
        target = (key, payload['project_ref'])
        if target in self.refused_targets:
            self.refuse([row], self.refused_targets[target])
            self._note_creation_failed(rule_work, rule_id, finding_id)
            return
        tracker, error = self.tracker(key)
        if tracker is None:
            if self.fail([row], error):
                self._note_creation_failed(rule_work, rule_id, finding_id)
            return
        if self.hour_full(key, [row]):
            return
        try:
            outcome = creation.create_issue_for_finding(
                int(finding_id), payload['project_ref'], tracker_type, actor=actor,
                dashboard_url=payload.get('dashboard_url') or '', tracker=tracker,
                detail_suffix=payload.get('detail_suffix') or CREATE_DETAIL_SUFFIX,
                added_labels=payload.get('added_labels') or (), binding_required=rule_work)
        except Exception as exc:
            from models import db
            db.session.rollback()       # the creation works on the app session, whatever `self.session` is
            if self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY')):
                self._note_creation_failed(rule_work, rule_id, finding_id)
            return
        if outcome.status in (creation.CREATED, creation.RECOVERED):
            self.deliver([row])
            self.counts.created += 1
            if rule_work:
                self._note_rule_issue(rule_id, int(finding_id), outcome.link)
        elif outcome.status in (creation.ALREADY_LINKED, creation.FINDING_CLOSED, creation.FINDING_NOT_FOUND,
                                creation.ORPHANED, creation.COVERED_BY_GROUP):
            # Nothing left to do for this finding: linked (by this row's earlier delivery, or by a person), closed,
            # gone, in an SCA group whose issue tracks it (INTG-12 part C, K55 a), or an issue this finding cannot
            # take (audited by the creation itself). A rule's decision says so (review F4); a finding that is gone
            # took its decisions with it.
            if rule_work and outcome.status != creation.FINDING_NOT_FOUND:
                from services import issue_rule_service as rules
                reason = {creation.ALREADY_LINKED: rules.REASON_ALREADY_LINKED,
                          creation.FINDING_CLOSED: rules.REASON_NOT_ACTIVE,
                          creation.ORPHANED: rules.REASON_ORPHANED,
                          creation.COVERED_BY_GROUP: rules.REASON_COVERED_BY_GROUP}[outcome.status]
                self.settle_rule_creation(row, rule_id, finding_id, reason)
                return
            self.deliver([row])
            self.counts.skipped += 1
        elif outcome.status in (creation.IN_PROGRESS, creation.UNVERIFIED):
            # Another request holds a fresh claim, or a stale one could not be settled: both resolve within the
            # claim timeout, and a retry then finds the link or a free finding.
            if self.fail([row], f"the finding's issue is being created elsewhere ({outcome.status}); retried"):
                self._note_creation_failed(rule_work, rule_id, finding_id)
        elif rule_work and error_class_of(outcome.error) == TARGET_REFUSED:
            # The binding changed between the check above and the creation's own: settled like the check (review F2).
            self.settle_rule_creation(row, rule_id, finding_id, self._binding_reason(finding_id))
        elif error_class_of(outcome.error) in PERMANENT_REFUSALS:
            # The target is not a place this issue may go (a public repository, K10), and an hour later it still is
            # not: settled now, once for every creation of the run that names the same target.
            self.refused_targets[target] = outcome.error
            self.refuse([row], outcome.error)
            self._note_creation_failed(rule_work, rule_id, finding_id)
        else:
            if self.fail([row], outcome.error or (f"the tracker refused (reference {outcome.reference})"
                                                  if outcome.reference else 'the creation failed'),
                         tracker_type=key):
                self._note_creation_failed(rule_work, rule_id, finding_id)

    @staticmethod
    def _note_creation_failed(rule_work, rule_id, finding_id):
        """A rule's creation became a dead letter (five failed attempts, or a refusal retrying cannot change): its
        `staged` decision becomes the terminal `skipped:creation_failed` (final review N2), so the rule page does not
        count it as on its way and "Evaluate again" is the retry. Bookkeeping: a failure is logged, and the row stays
        a dead letter."""
        if not rule_work:
            return
        try:
            from services import issue_rule_service
            issue_rule_service.note_skipped(int(rule_id), int(finding_id), issue_rule_service.REASON_CREATION_FAILED)
        except Exception as exc:
            from models import db
            db.session.rollback()
            logger.warning("Issue delivery: the rule decision of finding #%s could not be settled after a dead "
                           "letter: %s", finding_id, _reference_of(exc, 'ISSUE_DELIVERY'))

    def settle_rule_creation(self, row, rule_id, finding_id, reason):
        """Settle a creation an issue rule staged without opening an issue (INTG-12, review F1 and F4): its decision
        becomes the terminal `skipped:<reason>` first, then the obligation is delivered (no retry, no dead letter, no
        tracker call). When the decision cannot be written the obligation is retried, so a decision is never left
        `staged` for a creation nobody owes any more."""
        try:
            from services import issue_rule_service
            if reason != issue_rule_service.REASON_RULE_GONE:
                issue_rule_service.note_skipped(int(rule_id), int(finding_id), reason)
        except Exception as exc:
            from models import db
            db.session.rollback()
            self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY'))
            return
        self.deliver([row])
        self.counts.skipped += 1

    @staticmethod
    def _binding_reason(finding_id):
        try:
            from models import db
            from services import issue_rule_service
            return issue_rule_service.binding_refusal_reason(db.session, int(finding_id))
        except Exception as exc:
            from models import db
            db.session.rollback()
            logger.warning("Issue delivery: the binding of finding #%s could not be read: %s", finding_id,
                           _reference_of(exc, 'ISSUE_DELIVERY'))
            from services.issue_rule_service import REASON_BINDING_DISABLED
            return REASON_BINDING_DISABLED

    def deliver_group_creation(self, row, payload):
        """INTG-12 part C: one SCA group's issue, through `issue_group_service.create_issue_for_group` (its claim
        makes a second delivery safe), with the same stops, hourly limit and settlement as a finding's creation.

        A group's creation is always rule work, so the rules' delivery checks (part A review F1, F2, F4) apply: the
        group's own gate (the switch, the rule that opened it: enabled, live) and the binding (binding only) settle it
        without a tracker call, its decisions `skipped` with the reason (`settle_group_creation`); the members' own
        gate (a person's exclusion, a pending risk acceptance) takes those members out before the issue is created
        (`issue_group_service.release_members`). A creation that settles without an issue closes the group and lets
        its findings go (R12C-01, `_close_group_without_issue`)."""
        from services import issue_creation_service as creation
        from services import issue_group_service as groups
        from services import issue_rule_service as rules
        from services.issue_tracker.errors import PERMANENT_REFUSALS, TARGET_REFUSED, error_class_of
        from utils.audit import AuditActor, system_actor
        group_id = payload.get('group_id')
        tracker_type = payload.get('tracker_type') or 'gitlab'
        if group_id is None or not payload.get('project_ref'):
            self.fail([row], 'the group creation obligation names no group or no project')
            return
        try:
            actor = AuditActor(**payload['actor']) if payload.get('actor') else system_actor('Issue rules')
        except TypeError:
            actor = system_actor('Issue rules')
        rule_id = payload.get('rule_id')
        if rule_id is not None:
            try:
                from models import db
                from utils.audit import forward_audit
                reason, held = rules.group_delivery_gate(db.session, int(rule_id), int(group_id))
                if reason is None and held:
                    entry = groups.release_members(db.session, int(group_id), held, actor=actor)
                    db.session.commit()
                    forward_audit(entry)
            except Exception as exc:
                from models import db
                db.session.rollback()
                self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY'))
                return
            if reason is not None:
                # A reason about the rule settles only that rule's decisions; the other rules' members of the group
                # are let go with it and grouped again by their own rules.
                one_rule = reason in (rules.REASON_RULE_DISABLED, rules.REASON_RULE_DRY_RUN)
                self.settle_group_creation(row, group_id, reason, actor, rule_id=int(rule_id) if one_rule else None)
                return
        try:
            decision = groups.creation_decision_for(int(group_id), tracker_type, payload['project_ref'])
        except Exception as exc:
            from models import db
            db.session.rollback()
            self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY'))
            return
        if decision is None:
            logger.info("Issue delivery: the group of obligation #%s is gone; nothing to create.", row.id)
            self.deliver([row])
            self.counts.skipped += 1
            return
        if not decision.allowed:
            # Binding only (review F2): settled without a request, the decisions say why.
            self.settle_group_creation(row, group_id, self._group_binding_reason(group_id), actor)
            return
        from services.issue_tracker.registry import connection_key
        key = connection_key(tracker_type, decision.connection_id)
        if key in self.stopped:
            self.hold([row], key)
            return
        target = (key, payload['project_ref'])
        if target in self.refused_targets:
            self.refuse([row], self.refused_targets[target])
            self._close_group_without_issue(
                group_id, f"its issue creation was refused ({error_class_of(self.refused_targets[target])})", actor,
                creation_failed=True)
            return
        tracker, error = self.tracker(key)
        if tracker is None:
            if self.fail([row], error):
                self._close_group_without_issue(group_id, 'its issue creation failed for good (a dead letter)',
                                                actor, free=groups.FREE_ALL, creation_failed=True)
            return
        if self.hour_full(key, [row]):
            return
        try:
            outcome = groups.create_issue_for_group(
                int(group_id), payload['project_ref'], tracker_type, actor=actor,
                dashboard_url=payload.get('dashboard_url') or '', tracker=tracker,
                detail_suffix=payload.get('detail_suffix') or '', added_labels=payload.get('added_labels') or ())
        except Exception as exc:
            from models import db
            db.session.rollback()
            if self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY')):
                self._close_group_without_issue(group_id, 'its issue creation failed for good (a dead letter)',
                                                actor, free=groups.FREE_ALL, creation_failed=True)
            return
        dead = False
        if outcome.status in (creation.CREATED, creation.RECOVERED):
            self.deliver([row])
            self.counts.created += 1
        elif outcome.status == groups.GROUP_CLOSED:
            # None of its findings was open when its issue was due (R12C-01): no issue, and the group must not take
            # the component's next finding as if an issue tracked it. Every member is let go and its decision
            # deleted, so a member that reopens is a candidate of the rules again.
            self.deliver([row])
            self.counts.skipped += 1
            self._close_group_without_issue(group_id, 'none of its findings was open when its issue was due',
                                            actor, free=groups.FREE_ALL)
        elif outcome.status in (creation.ALREADY_LINKED, creation.ORPHANED, groups.GROUP_NOT_FOUND):
            self.deliver([row])
            self.counts.skipped += 1
        elif outcome.status in (creation.IN_PROGRESS, creation.UNVERIFIED):
            dead = self.fail([row], f"the group's issue is being created elsewhere ({outcome.status}); retried")
        elif error_class_of(outcome.error) == TARGET_REFUSED:
            # The binding changed between the check above and the creation's own: settled like the check (F2).
            self.settle_group_creation(row, group_id, self._group_binding_reason(group_id), actor)
        elif error_class_of(outcome.error) in PERMANENT_REFUSALS:
            self.refused_targets[target] = outcome.error
            self.refuse([row], outcome.error)
            # Refused for good: the open members' decisions become `skipped:creation_failed` (final review N1), as a
            # finding whose own creation was refused, so a refusing target is not asked again at every run.
            self._close_group_without_issue(group_id, f"its issue creation was refused "
                                                      f"({error_class_of(outcome.error)})", actor,
                                            creation_failed=True)
        else:
            dead = self.fail([row], outcome.error or (f"the tracker refused (reference {outcome.reference})"
                                                      if outcome.reference else 'the creation failed'),
                             tracker_type=key)
        if dead:
            self._close_group_without_issue(group_id, 'its issue creation failed for good (a dead letter)', actor,
                                            free=groups.FREE_ALL, creation_failed=True)

    def settle_group_creation(self, row, group_id, reason, actor, *, rule_id=None):
        """Settle a group's creation without an issue and without a tracker call (part C with review F1, F2, F4): the
        group's `staged` decisions become `skipped:<reason>` (`issue_rule_service.note_group_skipped`; only rule
        `rule_id`'s when given), the obligation is delivered, and the group is closed with its findings let go
        (`_close_group_without_issue`: the other rules' decisions still `staged` are deleted, so those rules group
        their findings again). When the decisions cannot be written the obligation is retried."""
        from services import issue_group_service as groups
        from services import issue_rule_service as rules
        try:
            if reason != rules.REASON_RULE_GONE:
                rules.note_group_skipped(int(group_id), reason, rule_id=rule_id)
        except Exception as exc:
            from models import db
            db.session.rollback()
            self.fail([row], _reference_of(exc, 'ISSUE_DELIVERY'))
            return
        self.deliver([row])
        self.counts.skipped += 1
        self._close_group_without_issue(group_id, f'its issue creation was settled without an issue ({reason})',
                                        actor, free=groups.FREE_ALL)

    @staticmethod
    def _group_binding_reason(group_id):
        try:
            from models import db
            from services import issue_rule_service
            return issue_rule_service.binding_refusal_reason_for_group(db.session, int(group_id))
        except Exception as exc:
            from models import db
            db.session.rollback()
            logger.warning("Issue delivery: the binding of issue group #%s could not be read: %s", group_id,
                           _reference_of(exc, 'ISSUE_DELIVERY'))
            from services.issue_rule_service import REASON_BINDING_DISABLED
            return REASON_BINDING_DISABLED

    @staticmethod
    def _close_group_without_issue(group_id, why, actor, *, free=None, creation_failed=False):
        """R12C-01: the group's creation settled without an issue (no open finding, refused for good, a dead
        letter), so the group is closed and its findings let go (`issue_group_service.dissolve_group`; a group that
        has an issue row by now is left alone). On its own transaction; a failure is logged and never fails the
        delivery: the rules close such a group themselves when they next meet it.

        `creation_failed` (final review N1): the creation was refused or became a dead letter, so the decisions of
        the group's open findings are settled `skipped:creation_failed` in the same transaction, before the group is
        closed. They are kept: the engine reads a finding without a decision as never seen and would group it again
        at every evaluation, for as long as the tracker keeps failing. "Evaluate again" is the retry."""
        from models import db
        from services import issue_group_service as groups
        from services import issue_rule_service
        from utils.audit import forward_audit
        try:
            if creation_failed:
                issue_rule_service.note_group_creation_failed(db.session, int(group_id))
            entry = groups.dissolve_group(db.session, int(group_id), why=why, actor=actor,
                                          free=free or groups.FREE_CLOSED, creation_settled=True)
            if entry is None:
                db.session.rollback()
                return
            db.session.commit()
            forward_audit(entry)
        except Exception as exc:
            db.session.rollback()
            logger.warning("Issue delivery: issue group #%s could not be closed: %s", group_id,
                           _reference_of(exc, 'ISSUE_DELIVERY'))

    @staticmethod
    def _note_rule_issue(rule_id, finding_id, link):
        """INTG-12 part A: the issue a rule's creation made is written on the rule's decision (`created`, the link).
        Bookkeeping for the rule's page: a failure here is logged and never fails or repeats the delivery."""
        try:
            from services import issue_rule_service
            issue_rule_service.note_created(int(rule_id), int(finding_id), getattr(link, 'id', None))
        except Exception as exc:
            from models import db
            db.session.rollback()
            logger.warning("Issue delivery: the rule decision of finding #%s could not be updated: %s",
                           finding_id, _reference_of(exc, 'ISSUE_DELIVERY'))

    @staticmethod
    def _creation_decision(finding_id, tracker_type, project_ref):
        """Where a queued creation goes, read now (`issue_target_service.creation_decision`): the Project's binding
        and its connection, else the target's own saved connection when it is a repository on one (two GitLab
        instances), else the legacy rule (`connection_id` None)."""
        from services.issue_target_service import creation_decision, project_id_of_finding
        return creation_decision(project_id_of_finding(finding_id), tracker_type, project_ref)

    # -- phases ----------------------------------------------------------------------------------------------------

    def _units(self, rows):
        """The claimed rows grouped into delivery units, in claim order: a finding's syncs together."""
        from services import outbox_service
        units = {}
        for row in rows:
            view = outbox_service.payload_of(row)
            payload = view['payload'] or {}
            if (view['payload_version'] or 1) > PAYLOAD_VERSION:
                # A newer pod staged it (a rolling deploy): this one does not know its shape, so it leaves it
                # untouched for a pod that does, and never counts an attempt or dead-letters it.
                self.hold_unknown([row])
                continue
            key = _unit_key(row, payload)
            units.setdefault(key, (payload, []))[1].append(row)
        return units

    def run_phase(self, claim):
        """Claim with `claim` and deliver until nothing is due or the budget is spent; True while there is budget."""
        while not self.out_of_time():
            rows = claim()
            if not rows:
                return True
            units = list(self._units(rows).items())
            for index, ((kind, finding_id), (payload, unit_rows)) in enumerate(units):
                if self.out_of_time():
                    for _key, (_payload, rest) in units[index:]:
                        self.release(rest)
                    return False
                if kind == 'sync':
                    self.deliver_sync(finding_id, unit_rows)
                elif kind == EVENT_COMMENT:
                    self.deliver_comment(unit_rows[0], payload)
                elif kind == EVENT_DUE_DATE:
                    self.deliver_due_date(unit_rows[0], payload)
                elif kind == EVENT_CREATE:
                    self.deliver_creation(unit_rows[0], payload)
                elif kind == EVENT_GROUP_CREATE:
                    self.deliver_group_creation(unit_rows[0], payload)
                elif kind == 'group_sync':
                    self.deliver_group_sync(finding_id, unit_rows)
                else:
                    self.hold_unknown(unit_rows)
        return False


def deliver_issue_obligations(app, *, session=None, owner=None, now=None, budget_seconds=RUN_BUDGET_SECONDS,
                              pacer=None, clock=None, get_tracker=None, outcome=None, recover=True):
    """One run of the delivery job: the counts as a dict, and reported to `outcome` (Job Health) when given.

    In order: the stale creation claims (`recover_stale_claims`, part A; from here they are settled within a minute
    of going stale rather than at the 20-minute sweep), the retirement of lifecycle `issue` rows that owe nothing,
    then the syncs, comments and due dates, then the bulk creations, each phase claiming in batches until nothing is
    due or `budget_seconds` are spent. Everything runs on `session` (the app's) except the trackers' work, which the
    services do on the app session as they always did. `pacer`, `clock` and `get_tracker` are for tests.
    """
    from models import db
    from services import outbox_service

    session = session if session is not None else db.session
    owner = owner or outbox_service.worker_identity()
    now = now or _now()
    clock = clock or time.monotonic
    counts = _Counts()
    pacer = pacer or default_pacer()
    run = _Run(app, session, owner, now, clock() + budget_seconds, clock,
               paced_tracker_factory(pacer, get_tracker), counts, pacer=pacer)

    if recover:
        try:
            from services.issue_creation_service import recover_stale_claims
            recover_stale_claims(outcome=outcome)
        except Exception as exc:
            logger.error("Issue delivery: the stale-claim recovery failed: %s", _reference_of(exc, 'ISSUE_DELIVERY'))
            db.session.rollback()

    try:
        counts.retired = retire_unlinked_lifecycle_obligations(session, now=now)
    except Exception as exc:
        session.rollback()
        logger.error("Issue delivery: retiring unlinked lifecycle obligations failed: %s",
                     _reference_of(exc, 'ISSUE_DELIVERY'))

    def claim_state_work():
        rows = outbox_service.claim_batch(session, destination=DESTINATION, owner=owner, limit=CLAIM_BATCH, now=now,
                                          event_types=(EVENT_SYNC, EVENT_COMMENT, EVENT_DUE_DATE, EVENT_GROUP_SYNC))
        rows += outbox_service.claim_batch(session, destination=LIFECYCLE_DESTINATION, owner=owner,
                                           limit=CLAIM_BATCH, now=now)
        return rows

    def claim_creations():
        return outbox_service.claim_batch(session, destination=DESTINATION, owner=owner, limit=CLAIM_BATCH, now=now,
                                          event_types=(EVENT_CREATE, EVENT_GROUP_CREATE))

    if run.run_phase(claim_state_work):
        run.run_phase(claim_creations)

    if (counts.delivered or counts.failed or counts.retired or counts.released or counts.held
            or counts.refused):
        logger.info("Issue delivery: %s delivered (%s synced, %s commented, %s created, %s orphaned, %s not "
                    "supported), %s failed (%s dead letters), %s refused for good, %s skipped, %s retired, %s "
                    "released for the next run, %s held back for a tracker that asked to wait (%s).",
                    counts.delivered, counts.synced, counts.commented, counts.created, counts.orphaned,
                    counts.unsupported, counts.failed, counts.dead_letters, counts.refused, counts.skipped,
                    counts.retired,
                    counts.released, counts.held,
                    ', '.join(f"{t}: {c}" for t, (c, _nb) in sorted(run.stopped.items())) or 'none')
    if outcome is not None:
        processed = counts.delivered + counts.failed + counts.retired + counts.refused
        if processed or counts.released or counts.held:
            # An orphaned link and a refused creation are failures a person should see, though their work is
            # settled (no retry).
            outcome.report(succeeded=counts.synced + counts.commented + counts.created,
                           failed=counts.failed + counts.orphaned + counts.refused,
                           skipped=counts.skipped + counts.retired + counts.unsupported, processed=processed)
    result = counts.as_dict()
    result['stopped'] = {t: c for t, (c, _nb) in run.stopped.items()}
    return result


def prune_delivered_issue_obligations(session, *, now=None, retention_hours=DELIVERED_RETENTION_HOURS,
                                      batch=PRUNE_BATCH, max_batches=PRUNE_MAX_BATCHES):
    """Delete the issue destinations' delivered obligations older than `retention_hours`: the tracker queue's
    (`DESTINATION`) and the lifecycle outbox's `issue` rows (`LIFECYCLE_DESTINATION`), which the retirement above
    and every delivery leave behind for good, and the webhook and issue-rule hints (ISSUE-EVENTS-01). Commits per
    batch. The rows deleted.

    Only `delivered` rows past the window go (by `delivered_at`): pending, failed, processing and dead-letter rows
    are never touched, so an obligation that is still owed, and a refusal a person has not read, stay. The audit
    rows and the links are the record of what was done; the outbox row was only the obligation
    (`siem_service.prune_siem_outbox`'s rule). At most `batch` rows a statement and `max_batches` statements a
    call, so a backlog cannot hold the weekly job; the next pass finishes it.
    """
    from datetime import timedelta
    from sqlalchemy import delete, select
    from models.native import NativeLifecycleOutbox as Outbox
    from services.issue_rule_service import HINT_DESTINATION

    cutoff = (now or _now()) - timedelta(hours=retention_hours)
    deleted = 0
    for _batch in range(max_batches):
        ids = (select(Outbox.id)
               .where(Outbox.destination.in_((DESTINATION, LIFECYCLE_DESTINATION, WEBHOOK_DESTINATION,
                                              HINT_DESTINATION)),
                      Outbox.status == Outbox.STATUS_DELIVERED, Outbox.delivered_at <= cutoff)
               .order_by(Outbox.id).limit(batch))
        removed = session.execute(
            delete(Outbox).where(Outbox.id.in_(ids)).execution_options(synchronize_session=False)).rowcount or 0
        session.commit()
        deleted += removed
        if removed < batch:
            break
    return deleted
