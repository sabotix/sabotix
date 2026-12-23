"""
services/tracker_poll_service.py -- the tracker poll: what the trackers say about our linked issues (INTG-09 part A1).

The tracker's side of the read-back (INTG-02 part C, K8 a) used to run inside the 20-minute issue sync sweep: one
GET per link, at most 100 links a sweep, no budget per connection. It is its own job now, `tracker_poll` (every 10
minutes, `services/schedule.py`), and it reads **per connection**: every enabled issue tracker connection with polling
on and a `read_back` adapter, its links gathered by `(connection_id, link_state)`, the oldest-polled connection first,
for at most `POLL_RUN_BUDGET_SECONDS` a run.

Two lanes per connection:

1. **The change lane (batch).** The provider's batch read, one request per target (`tracker_project_ref`) or per
   chunk of `BATCH` ids: GitLab `GET /projects/:id/issues?iids[]=...` (`batch_read`, `get_issue_states`); GitHub has no
   fetch-by-ids, so its lane lists the repository's issues updated since the connection's cursor (`since_read`,
   `list_issue_states_since`, with `GITHUB_SINCE_OVERLAP_SECONDS` of overlap; the cursor moves to the run's start only
   when every repository was listed completely, so a failed listing is read again next run and the writes are
   idempotent). Jira's reads (Cloud `bulkfetch`, Data Center `key in (...)` search) and Azure's `workitemsbatch` are
   batch reads too (part A2, `batch_read`). An id the batch did not answer for is a *candidate*: "deleted, perhaps" --
   never orphaned on that alone.
2. **The verification lane (single).** `VERIFY_PER_POLL` links a poll with `get_issue_state`: the candidates first,
   then the links the change lane did not answer, the least recently read first (never read before anything else).
   This is where a deleted issue or project is noticed: a 404 (GitHub's 410 too) is resolved into `issue_missing`
   or `target_missing` and the link becomes `orphaned` (`issue_link_health_service.settle_failure`, exactly as the
   sweep did). On GitHub the first read of a link and the deletion check both come from this lane.

What a read writes is the link's tracker state only: `tracker_state`, `tracker_state_at`, `tracker_state_detail`
(the provider's own word: GitHub's `state_reason`; GitLab has none), `tracker_state_changed_at` (the tracker's own
time) and `tracker_state_source = 'poll'`; an orphaned link whose issue answers is restored; a read that works clears
a non-sticky link error. **The finding never changes because of what the tracker says (K8 a).** A moved issue
(GitHub 301) moves the link's target.

A batch call may take more than one request (Jira Data Center's pages and re-sends, Azure's reads of a type's states);
the adapter says how many (`last_batch_requests`) and is handed what the budget has left (`max_requests`), so a
connection cannot overspend its hour with one call.

**Budget.** A code constant per provider, `POLL_REQUESTS_PER_HOUR` (nobody tunes it, O4), counted on the connection
row (`poll_hour_started_at`, `poll_hour_requests`, added with one atomic UPDATE so a "Poll now" from a page cannot
double-spend), or in the shared cache for the bridge's virtual connections (no columns). A connection whose hour is
spent is `skipped`; one that runs out mid-poll is `partial` and the rest waits for the next hour. A 401 or
`not_configured` pauses the connection until the end of its hour window (`poll_paused_until`), a 429 for
`Retry-After` (at most `MAX_RETRY_AFTER_SECONDS`); a 5xx or a timeout only ends this run for the connection.

**Which links (D4, K34).** The connection's `linked` and `orphaned` links: every one whose applied status is
`opened`, and the `closed` ones closed within `CLOSED_POLL_DAYS`. Older closed links are not polled (a reopen by
hand there is not seen). `creating` rows are not links yet. A link that names no saved connection (`connection_id`
NULL, the legacy rule) is read by the connection `connections.select` gives its tracker type.

Multi-pod: the job's per-run claim (`claim_time_window`, app.py) is the guard; every counter here is a row or a cache
entry, never module state. Audit: orphaning and restoring are audited by the health service as before; a read is not.
"""
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import case, or_

logger = logging.getLogger(__name__)

#: The job_run name and the claim name (services/schedule.py: `tracker_poll_job`).
JOB_NAME = 'tracker_poll'

#: How long one run keeps polling connections: under the 10 minutes between runs, and short of the HTTP timeouts
#: adding up when a tracker hangs. A connection that was started is finished; the next one is not started after this.
POLL_RUN_BUDGET_SECONDS = 120
#: K34 (a): a closed link is polled for this many days after its close, then left alone.
CLOSED_POLL_DAYS = 30
#: Links the verification lane reads with the single read per connection per poll.
VERIFY_PER_POLL = 5
#: The hourly request cap per connection, per provider (plan §3.2, with the providers' documented limits): GitLab.com
#: allows 2,000 a minute to an authenticated user; GitHub 5,000 an hour to a token; Jira Cloud an hourly point quota;
#: Azure DevOps 200 TSTUs in a sliding five-minute window. A provider not in the table gets the smallest.
POLL_REQUESTS_PER_HOUR = {'gitlab': 600, 'github': 300, 'jira': 300, 'azure_devops': 120}
#: GitHub's `since` is read from this much before the cursor, so an update that landed while the last run read is seen.
GITHUB_SINCE_OVERLAP_SECONDS = 300
#: Pages of 100 a GitHub repository's listing may take in one poll (every issue on the first run); the rest of the
#: links are read by the verification lane.
GITHUB_FIRST_PAGES = 5
#: Ids per batch request: the providers' maxima.
BATCH = {'gitlab': 100, 'jira': 100, 'azure_devops': 200}
#: A 429 without `Retry-After` pauses the connection this long.
DEFAULT_RETRY_AFTER_SECONDS = 60
#: INTG-09 part B (D14): "Poll now" on a connection page runs at most once per this many seconds per connection,
#: claimed in the database (`job_claim_service.claim_interval`), so every pod and worker sees the same minute.
MANUAL_POLL_MIN_SECONDS = 60
#: INTG-09 part C (D14, plan §3.9): "Check now" on a finding page reads one link at most once per this many seconds,
#: whoever clicks, claimed in the database like "Poll now" (`tracker_read:<link id>`).
MANUAL_READ_MIN_SECONDS = 60
#: How long a "Poll now" keeps polling: it runs inside a page request, well under gunicorn's 120-second timeout. A
#: connection with more links than fit is finished by the next scheduled run.
POLL_NOW_SECONDS = 20
#: How long the last poll's duration stays in the shared cache: the row has no column for it (part B shows it on
#: the connection page; nothing depends on it).
LAST_RUN_CACHE_SECONDS = 2 * 86400

HOUR = timedelta(hours=1)

#: `issue_link.tracker_state_source`: which read wrote the state.
SOURCE_POLL = 'poll'
SOURCE_WEBHOOK = 'webhook'
SOURCE_MANUAL = 'manual'
SOURCE_SWEEP = 'sweep'

#: `n_integration_connection.poll_last_status`.
STATUS_OK = 'ok'
STATUS_PARTIAL = 'partial'
STATUS_FAILED = 'failed'
STATUS_SKIPPED = 'skipped'
#: `poll_last_error_class` when the hour's budget, not the tracker, stopped the poll.
BUDGET = 'budget'

REPORT_KEYS = ('connections_polled', 'connections_idle', 'connections_skipped', 'connections_paused',
               'connections_unconfigured', 'links', 'links_read', 'verified', 'drift', 'orphaned', 'restored',
               'still_orphaned', 'failed', 'not_read', 'requests')

_UNSET = object()


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive(value):
    """A datetime as the columns store it: naive UTC."""
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def parse_tracker_time(value):
    """A provider's timestamp (ISO 8601, `Z` or an offset; GitLab's milliseconds) as naive UTC; a datetime as it is;
    None for nothing or for text that is not a time."""
    if value is None or value == '':
        return None
    if isinstance(value, datetime):
        return _naive(value)
    text = str(value).strip()
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return _naive(parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc))


def budget_for(provider):
    return POLL_REQUESTS_PER_HOUR.get(provider, min(POLL_REQUESTS_PER_HOUR.values()))


# -- which connections, which links ---------------------------------------------------------------------------------

def _configured(tracker):
    """An adapter without an address or credential is not read (AIR-01); a test's fake without the method is."""
    check = getattr(tracker, 'is_configured', None)
    try:
        return bool(check()) if callable(check) else True
    except Exception:
        return False


def pollable_connections(now=None):
    """The connections the poll walks, the least recently polled first: enabled, Issues on, of a provider whose
    adapter reads back, with polling on. A paused connection is in the list (the run counts it as skipped)."""
    from services.integrations import connections
    from services.issue_drift_service import _reads_back
    rows = [c for c in connections.enabled('issues') if _reads_back(c.provider) and getattr(c, 'poll_enabled', True)]
    rows.sort(key=lambda c: (getattr(c, 'poll_last_at', None) or datetime.min, str(c.key)))
    return rows


def legacy_owners():
    """{tracker type: the connection a link without a saved connection goes through}, as `connections.select` decides
    (the legacy rule; INTG-03 C2); a type with none is absent."""
    from services.integrations import connections
    from services.issue_tracker.registry import SUPPORTED_TRACKERS
    owners = {}
    for tracker_type in SUPPORTED_TRACKERS:
        connection, _reason = connections.select(tracker_type, 'issues')
        if connection is not None:
            owners[tracker_type] = connection
    return owners


@dataclass
class _Link:
    """A link as it was read; the commits below expire the rows."""
    id: int
    finding_id: int
    project_ref: str
    number: str
    applied: str
    link_state: str
    tracker_state_at: datetime | None


def _link_filters(connection, legacy_owner=False):
    """The filters that pick `connection`'s links, closed or not: its linked and orphaned links of its own tracker
    type with a number and a target. `legacy_owner`: the links of its type that name no saved connection too."""
    from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
    if getattr(connection, 'legacy', False):
        owner = IssueLink.connection_id.is_(None)
    elif legacy_owner:
        owner = or_(IssueLink.connection_id == connection.id, IssueLink.connection_id.is_(None))
    else:
        owner = IssueLink.connection_id == connection.id
    tracker_type = IssueLink.tracker_type == connection.provider
    if connection.provider == 'gitlab':
        tracker_type = or_(tracker_type, IssueLink.tracker_type.is_(None))
    return (IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED)), tracker_type, owner,
            IssueLink.issue_number.isnot(None), IssueLink.tracker_project_ref.isnot(None))


def links_for(session, connection, *, now=None, legacy_owner=False):
    """The links `connection` polls (D4): its linked and orphaned links of its own tracker type, every open one and
    the closed ones closed within `CLOSED_POLL_DAYS`, the least recently read first. `legacy_owner`: this connection
    also reads the links of its type that name no saved connection."""
    from models.dashboard import IssueLink
    now = now or _now()
    rows = (session.query(IssueLink)
            .filter(*_link_filters(connection, legacy_owner),
                    or_(IssueLink.status.is_(None), IssueLink.status != 'closed', IssueLink.closed_at.is_(None),
                        IssueLink.closed_at >= now - timedelta(days=CLOSED_POLL_DAYS)))
            .order_by(IssueLink.tracker_state_at.asc().nullsfirst(), IssueLink.id.asc()).all())
    return [_Link(row.id, row.finding_id, row.tracker_project_ref, str(row.issue_number), row.status or 'opened',
                  row.link_state, row.tracker_state_at) for row in rows]


# -- the connection's bookkeeping -------------------------------------------------------------------------------------

class _Ledger:
    """Where a connection's poll bookkeeping lives: the row's columns for a saved connection."""

    def __init__(self, connection):
        self.connection = connection

    def paused_until(self):
        return getattr(self.connection, 'poll_paused_until', None)

    def hour(self, now):
        """(when the current hour window started, requests spent in it); (None, 0) when there is no live window."""
        started = getattr(self.connection, 'poll_hour_started_at', None)
        if started is None or started < now - HOUR:
            return None, 0
        return started, int(getattr(self.connection, 'poll_hour_requests', 0) or 0)

    def finish(self, *, now, status, error_class, error, links, requests, paused_until, cursor=_UNSET):
        from models import db
        from models.native import NativeIntegrationConnection as C
        expired = or_(C.poll_hour_started_at.is_(None), C.poll_hour_started_at < now - HOUR)
        values = {
            'poll_last_at': now, 'poll_last_status': status, 'poll_last_error_class': error_class,
            'poll_last_error': (str(error)[:500] if error else None), 'poll_last_links': int(links),
            'poll_last_requests': int(requests), 'poll_paused_until': paused_until,
            # The hour window, added atomically: a page's "Poll now" and the job may both spend from it.
            'poll_hour_requests': case((expired, int(requests)), else_=C.poll_hour_requests + int(requests)),
            'poll_hour_started_at': case((expired, now), else_=C.poll_hour_started_at),
        }
        if cursor is not _UNSET:
            values['poll_cursor_at'] = cursor
        db.session.execute(db.update(C).where(C.id == self.connection.id).values(**values)
                           .execution_options(synchronize_session=False))
        db.session.commit()

    def spend(self, *, now, requests):
        """Count `requests` into the hour window and nothing else: a single read ("Check now", part C, or a
        webhook's read, part D) is not a poll, so the poll's summary columns are left alone. Atomic, like `finish`."""
        from models import db
        from models.native import NativeIntegrationConnection as C
        if not requests:
            return
        expired = or_(C.poll_hour_started_at.is_(None), C.poll_hour_started_at < now - HOUR)
        db.session.execute(db.update(C).where(C.id == self.connection.id).values(
            poll_hour_requests=case((expired, int(requests)), else_=C.poll_hour_requests + int(requests)),
            poll_hour_started_at=case((expired, now), else_=C.poll_hour_started_at))
            .execution_options(synchronize_session=False))
        db.session.commit()


class _CacheLedger(_Ledger):
    """The bridge's virtual connection has no row: its budget, pause and cursor live in the shared cache
    (`app.config['CACHE']`, Valkey in production, so every pod sees them); its summary goes to the log only."""

    def __init__(self, connection, cache):
        super().__init__(connection)
        self.cache = cache
        self.prefix = f'tracker_poll:{connection.key}'

    def _get(self, name):
        try:
            return self.cache.get(f'{self.prefix}:{name}') if self.cache is not None else None
        except Exception:
            return None

    def _set(self, name, value, timeout):
        try:
            if self.cache is not None:
                self.cache.set(f'{self.prefix}:{name}', value, timeout=int(timeout))
        except Exception as exc:  # pragma: no cover - a cache outage must not stop the poll
            logger.warning("Tracker poll: the cache did not take %s for %s: %s", name, self.connection.key, exc)

    def paused_until(self):
        return parse_tracker_time(self._get('paused'))

    def cursor(self):
        return parse_tracker_time(self._get('cursor'))

    def hour(self, now):
        window = self._get('hour') or {}
        started = parse_tracker_time(window.get('started')) if isinstance(window, dict) else None
        if started is None or started < now - HOUR:
            return None, 0
        return started, int(window.get('requests') or 0)

    def finish(self, *, now, status, error_class, error, links, requests, paused_until, cursor=_UNSET):
        started, used = self.hour(now)
        started = started or now
        self._set('hour', {'started': started.isoformat(), 'requests': used + int(requests)},
                  max(1, int((started + HOUR - now).total_seconds())))
        if paused_until is not None and paused_until > now:
            self._set('paused', paused_until.isoformat(), max(1, int((paused_until - now).total_seconds())))
        if cursor is not _UNSET and cursor is not None:
            self._set('cursor', cursor.isoformat(), 30 * 86400)
        logger.info("Tracker poll: %s (legacy connection) %s: %s link(s), %s request(s)%s.", self.connection.key,
                    status, links, requests, f' ({error_class}: {error})' if error_class else '')

    def spend(self, *, now, requests):
        if not requests:
            return
        started, used = self.hour(now)
        started = started or now
        self._set('hour', {'started': started.isoformat(), 'requests': used + int(requests)},
                  max(1, int((started + HOUR - now).total_seconds())))


def ledger_for(connection):
    if getattr(connection, 'legacy', False):
        from flask import current_app, has_app_context
        cache = current_app.config.get('CACHE') if has_app_context() else None
        return _CacheLedger(connection, cache)
    return _Ledger(connection)


# -- one connection's poll ------------------------------------------------------------------------------------------

@dataclass
class _Run:
    """One connection's poll: the two lanes, the budget and what they found."""
    connection: object
    tracker: object
    links: list
    now: datetime
    budget_left: int
    hour_started: datetime | None
    clock: object
    deadline: float
    cursor: datetime | None = None
    #: `tracker_state_source` of what this run writes: `poll`, `manual` for "Check now" (part C) or `webhook` for a
    #: webhook hint (part D).
    source: str = SOURCE_POLL
    requests: int = 0
    stopped: bool = False
    budget_out: bool = False
    failure_class: str | None = None
    failure: str | None = None
    pause_until: datetime | None = None
    new_cursor: object = _UNSET
    answered: set = field(default_factory=set)
    touched: set = field(default_factory=set)
    candidates: list = field(default_factory=list)
    counts: dict = field(default_factory=lambda: {'read': 0, 'verified': 0, 'drift': 0, 'orphaned': 0, 'restored': 0,
                                                  'still_orphaned': 0, 'failed': 0})

    # -- budget and time --

    def can_request(self, n=1):
        if self.stopped:
            return False
        if self.clock() >= self.deadline:
            return False
        if self.budget_left < n:
            self.budget_out = True
            return False
        return True

    def spend(self, n=1):
        self.requests += n
        self.budget_left -= n

    # -- failures --

    def tracker_wide(self, failure):
        """Whether `failure` concerns the whole connection; if so the run stops and may pause the connection."""
        from services.integrations import errors
        error_class = errors.error_class_of(failure)
        if error_class not in errors.TRACKER_WIDE:
            return False
        self.stopped = True
        self.failure_class, self.failure = error_class, str(failure)
        if error_class in (errors.AUTH, errors.NOT_CONFIGURED):
            self.pause_until = (self.hour_started or self.now) + HOUR
        elif error_class == errors.RATE_LIMITED:
            seconds = errors.retry_after_of(failure) or DEFAULT_RETRY_AFTER_SECONDS
            self.pause_until = self.now + timedelta(seconds=min(int(seconds), errors.MAX_RETRY_AFTER_SECONDS))
        logger.warning("Tracker poll: %s answered %s; it is not read again in this run%s (%s).", self.connection.key,
                       error_class, f' and is paused until {self.pause_until:%H:%M}' if self.pause_until else '',
                       failure)
        return True

    # -- the change lane --

    def change_lane(self):
        from services.issue_tracker.registry import capabilities_of
        capabilities = getattr(self.tracker, 'capabilities', None) or capabilities_of(self.connection.provider)
        if 'since_read' in capabilities:
            self._since_lane()
        elif 'batch_read' in capabilities:
            self._batch_lane()

    def _by_project(self):
        groups = OrderedDict()
        for link in self.links:
            groups.setdefault(link.project_ref, []).append(link)
        return groups

    def _batch_requests(self):
        """How many requests the last batch call took: what the adapter says (`last_batch_requests`: Jira Data
        Center's pages and re-sends, Azure's reads of a type's states, part A2; none when every key was invalid), else
        one, which is what GitLab's call is."""
        value = getattr(self.tracker, 'last_batch_requests', None)
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 1

    def _batch_lane(self):
        size = BATCH.get(self.connection.provider, 100)
        for project_ref, links in self._by_project().items():
            for start in range(0, len(links), size):
                chunk = links[start:start + size]
                if not self.can_request():
                    return
                try:
                    ok, answer = self.tracker.get_issue_states(project_ref, [link.number for link in chunk],
                                                               max_requests=self.budget_left)
                    self.spend(self._batch_requests())
                except Exception as exc:
                    from services.issue_tracker.base import request_failed
                    self.spend()
                    ok, answer = False, request_failed(self.connection.provider, 'TRACKER_POLL', exc)
                if not ok:
                    if self.tracker_wide(answer):
                        return
                    # The target refused or is gone (403, 404): each link is verified on its own, which is where a
                    # missing project is told from a lost permission and the link's error is recorded.
                    self.candidates.extend(chunk)
                    continue
                answer = answer or {}
                for link in chunk:
                    state = answer.get(link.number)
                    if state is None:
                        self.candidates.append(link)
                    else:
                        self.apply(link, state)

    def _since_lane(self):
        since = (self.cursor - timedelta(seconds=GITHUB_SINCE_OVERLAP_SECONDS)) if self.cursor else None
        complete = True
        for project_ref, links in self._by_project().items():
            if not self.can_request():
                complete = False
                break
            pages = max(1, min(GITHUB_FIRST_PAGES, self.budget_left))
            try:
                ok, answer = self.tracker.list_issue_states_since(project_ref, since, max_pages=pages)
            except Exception as exc:
                from services.issue_tracker.base import request_failed
                ok, answer = False, request_failed(self.connection.provider, 'TRACKER_POLL', exc)
            if not ok:
                self.spend()
                complete = False
                if self.tracker_wide(answer):
                    break
                self.candidates.extend(links)
                continue
            self.spend(int(answer.get('requests') or 1))
            if not answer.get('complete', True):
                complete = False
            states = answer.get('states') or {}
            for link in links:
                state = states.get(link.number)
                if state is not None:
                    self.apply(link, state)
        if complete and not self.stopped and not self.budget_out:
            self.new_cursor = self.now

    # -- the verification lane --

    def verify_lane(self):
        from services import issue_link_health_service as health
        from services.integrations import errors
        from models.dashboard import LINK_ORPHANED
        seen = set()
        pool = []
        for link in self.candidates + self.links:
            if link.id in self.answered or link.id in seen:
                continue
            seen.add(link.id)
            pool.append(link)
        for link in pool[:VERIFY_PER_POLL]:
            if not self.can_request():
                return
            self.spend()
            self.counts['verified'] += 1
            try:
                ok, answer = self.tracker.get_issue_state(link.project_ref, link.number)
            except Exception as exc:
                from services.issue_tracker.base import request_failed
                ok, answer = False, request_failed(self.connection.provider, 'TRACKER_POLL', exc)
            if ok:
                self.apply(link, answer)
                continue
            self.touched.add(link.id)
            wide = self.tracker_wide(answer)
            if link.link_state == LINK_ORPHANED:
                self.counts['still_orphaned'] += 1
                if wide:
                    return
                continue
            self.counts['failed'] += 1
            if errors.error_class_of(answer) == errors.NOT_FOUND:
                self.spend()        # `settle_failure` asks the tracker whether the target still exists
            settled = health.settle_failure(link.id, self.tracker, link.project_ref, answer)
            if settled in errors.ORPHANING:
                self.counts['orphaned'] += 1
            if wide:
                return

    # -- writing --

    def apply(self, link, state):
        """Write what the tracker said on the link (and nothing on the finding, K8 a)."""
        from models import db
        from models.dashboard import IssueLink, LINK_ORPHANED
        from services import issue_link_health_service as health
        value = (state or {}).get('state')
        self.touched.add(link.id)
        if value not in ('opened', 'closed'):
            return
        detail = (state.get('detail') or None)
        values = {'tracker_state': value, 'tracker_state_at': self.now, 'tracker_state_source': self.source,
                  'tracker_state_detail': str(detail)[:100] if detail else None,
                  'tracker_state_changed_at': parse_tracker_time(state.get('changed_at'))}
        moved_to = state.get('moved_to')
        if moved_to and str(moved_to) != link.project_ref:
            values['tracker_project_ref'] = str(moved_to)[:500]
            logger.info("Tracker poll: %s issue #%s of finding #%s moved from %s to %s; the link follows.",
                        self.connection.provider, link.number, link.finding_id, link.project_ref, moved_to)
        db.session.execute(db.update(IssueLink).where(IssueLink.id == link.id).values(**values)
                           .execution_options(synchronize_session=False))
        db.session.commit()
        self.answered.add(link.id)
        self.counts['read'] += 1
        if link.link_state == LINK_ORPHANED:
            if health.restore_link(link.id):
                self.counts['restored'] += 1
            return
        health.clear_link_error(link.id, after_read=True)
        if value != link.applied:
            self.counts['drift'] += 1
            logger.info("Tracker poll: %s issue #%s of finding #%s is %s on the tracker%s; the application has it %s. "
                        "Shown on the finding; nothing is changed.", self.connection.provider, link.number,
                        link.finding_id, value, f' ({detail})' if detail else '', link.applied)

    # -- the summary --

    @property
    def not_read(self):
        return len(self.links) - len(self.touched)

    def summary(self):
        """(status, error class, error sentence) for the connection's row."""
        read = self.counts['read']
        if self.failure_class:
            return (STATUS_PARTIAL if read else STATUS_FAILED), self.failure_class, self.failure
        if self.budget_out:
            sentence = (f"The connection's hourly budget of {budget_for(self.connection.provider)} requests is spent; "
                        f"{self.not_read} link(s) wait for the next hour.")
            return (STATUS_PARTIAL if read else STATUS_SKIPPED), BUDGET, sentence
        if self.counts['failed']:
            return STATUS_PARTIAL, None, f"{self.counts['failed']} link(s) could not be read."
        return STATUS_OK, None, None


def poll_connection(connection, *, tracker=None, now=None, clock=None, deadline=None, legacy_owner=False,
                    report=None, outcome=None):
    """Poll one connection; its `_Run` (None when it was skipped: paused, or without links -- then nothing was asked).
    Writes the row's summary and budget. `tracker` is the adapter (built when None); `legacy_owner` says the links
    without a saved connection are this connection's too."""
    from models import db
    from services.issue_tracker.registry import get_tracker_for
    now = now or _now()
    clock = clock or time.monotonic
    started_clock = clock()
    deadline = deadline if deadline is not None else started_clock + POLL_RUN_BUDGET_SECONDS
    report = report if report is not None else dict.fromkeys(REPORT_KEYS, 0)
    ledger = ledger_for(connection)

    paused = ledger.paused_until()
    if paused is not None and paused > now:
        report['connections_skipped'] += 1
        logger.info("Tracker poll: %s is paused until %s; not read.", connection.key, paused)
        return None
    links = links_for(db.session, connection, now=now, legacy_owner=legacy_owner)
    if not links:
        report['connections_idle'] += 1
        return None
    report['links'] += len(links)

    started, used = ledger.hour(now)
    remaining = budget_for(connection.provider) - used
    if remaining <= 0:
        sentence = (f"The connection's hourly budget of {budget_for(connection.provider)} requests is spent; "
                    f"{len(links)} link(s) wait for the next hour.")
        ledger.finish(now=now, status=STATUS_SKIPPED, error_class=BUDGET, error=sentence, links=len(links),
                      requests=0, paused_until=None)
        report['connections_skipped'] += 1
        report['not_read'] += len(links)
        if outcome is not None:
            outcome.report(processed=len(links), skipped=len(links))
        logger.info("Tracker poll: %s: %s", connection.key, sentence)
        return None

    if tracker is None:
        try:
            tracker = get_tracker_for(connection)
        except Exception as exc:
            from utils.errors import log_internal_error
            log_internal_error('TRACKER_POLL', exc)
            tracker = None
    if tracker is None or not _configured(tracker):
        report['connections_unconfigured'] += 1
        report['not_read'] += len(links)
        logger.info("Tracker poll: %s is not configured; its issues are not read.", connection.key)
        return None

    cursor = getattr(connection, 'poll_cursor_at', None)
    if isinstance(ledger, _CacheLedger):
        cursor = ledger.cursor()
    run = _Run(connection=connection, tracker=tracker, links=links, now=now, budget_left=remaining,
               hour_started=started, clock=clock, deadline=deadline, cursor=cursor)
    run.change_lane()
    run.verify_lane()
    status, error_class, error = run.summary()
    ledger.finish(now=now, status=status, error_class=error_class, error=error, links=len(links),
                  requests=run.requests, paused_until=run.pause_until, cursor=run.new_cursor)
    _remember_duration(connection, now, clock() - started_clock)

    counts = run.counts
    report['connections_polled'] += 1
    if run.pause_until is not None:
        report['connections_paused'] += 1
    for key in ('verified', 'drift', 'orphaned', 'restored', 'still_orphaned', 'failed'):
        report[key] += counts[key]
    report['links_read'] += counts['read']
    report['requests'] += run.requests
    report['not_read'] += run.not_read
    if outcome is not None:
        # One unit per link (INTG-01 H12), plus one for a connection the tracker turned away as a whole: a paused
        # or failed connection is never a green run.
        outcome.report(processed=len(links), succeeded=counts['read'],
                       failed=counts['failed'] + (1 if run.failure_class else 0),
                       skipped=run.not_read + counts['still_orphaned'])
    logger.info("Tracker poll: %s %s: %s link(s), %s read (%s verified), %s differ, %s orphaned, %s restored, "
                "%s not read; %s request(s)%s.", connection.key, status, len(links), counts['read'],
                counts['verified'], counts['drift'], counts['orphaned'], counts['restored'], run.not_read,
                run.requests, f' ({error_class}: {error})' if error_class else '')
    return run


def poll_all(app, outcome=None, *, clock=None, now=None, budget_seconds=POLL_RUN_BUDGET_SECONDS):
    """The job's body: poll every pollable connection, the least recently polled first, for at most `budget_seconds`;
    the run's report (`REPORT_KEYS`). `outcome` is the scheduled job's `JobOutcome`."""
    from services.integrations import connections
    with app.app_context():
        clock = clock or time.monotonic
        deadline = clock() + budget_seconds
        now = now or _now()
        report = dict.fromkeys(REPORT_KEYS, 0)
        owners = legacy_owners()
        for connection in pollable_connections(now):
            if clock() >= deadline:
                logger.info("Tracker poll: the run's %s seconds are up; %s waits for the next run.", budget_seconds,
                            connection.key)
                continue
            owner = owners.get(connection.provider)
            try:
                poll_connection(connection, now=now, clock=clock, deadline=deadline, report=report, outcome=outcome,
                                legacy_owner=owner is not None and connections.same_connection(owner, connection))
            except Exception as exc:
                from models import db
                db.session.rollback()
                from utils.errors import log_internal_error
                log_internal_error('TRACKER_POLL', exc)
                report['failed'] += 1
                if outcome is not None:
                    outcome.report(failed=1)
        logger.info("Tracker poll: %s connection(s) polled, %s idle, %s skipped, %s paused; %s link(s), %s read, "
                    "%s differ, %s orphaned, %s restored; %s request(s).", report['connections_polled'],
                    report['connections_idle'], report['connections_skipped'], report['connections_paused'],
                    report['links'], report['links_read'], report['drift'], report['orphaned'], report['restored'],
                    report['requests'])
        return report


# -- part B: what the connection page and the Integrations list show, and "Poll now" ---------------------------------

def _cache():
    from flask import current_app, has_app_context
    return current_app.config.get('CACHE') if has_app_context() else None


def _duration_key(connection):
    return f'tracker_poll:last_run:{connection.id}'


def _remember_duration(connection, at, seconds):
    """Keep how long a saved connection's poll took, next to the time it is recorded under (`poll_last_at`), in the
    shared cache: the connection page shows it, and only while it belongs to the poll the row describes."""
    if getattr(connection, 'legacy', False) or getattr(connection, 'id', None) is None:
        return
    cache = _cache()
    if cache is None:
        return
    try:
        cache.set(_duration_key(connection), {'at': _naive(at).isoformat(), 'seconds': round(max(0.0, seconds), 2)},
                  timeout=LAST_RUN_CACHE_SECONDS)
    except Exception as exc:  # pragma: no cover - a cache outage only hides the duration
        logger.debug("Tracker poll: the cache did not take the duration of %s: %s", connection.key, exc)


def last_duration(connection):
    """Seconds the connection's last recorded poll took, or None (not in the cache, or from another poll)."""
    last_at = getattr(connection, 'poll_last_at', None)
    cache = _cache()
    if last_at is None or cache is None or getattr(connection, 'id', None) is None:
        return None
    try:
        value = cache.get(_duration_key(connection))
    except Exception:
        return None
    if not isinstance(value, dict) or parse_tracker_time(value.get('at')) != _naive(last_at):
        return None
    try:
        return float(value.get('seconds'))
    except (TypeError, ValueError):
        return None


#: `sync_state`'s kinds: why a connection is not polled, or how its last poll went.
SYNC_NO_ISSUES = 'no_issues'        # the provider has no issues to read (Bitbucket)
SYNC_ISSUES_OFF = 'issues_off'
SYNC_DISABLED = 'disabled'
SYNC_LEGACY = 'legacy'              # the legacy settings: polled, the summary is in the log (A1 decision 4)
SYNC_POLL_OFF = 'poll_off'
SYNC_PAUSED = 'paused'
SYNC_NEVER = 'never'


def _is_owner_of_legacy_links(connection):
    from services.integrations import connections
    owner = legacy_owners().get(connection.provider)
    return owner is not None and connections.same_connection(owner, connection)


def sync_state(connection, *, now=None):
    """What a connection's poll looks like now, for the Integrations list's Sync chip and the Polling card: `kind`
    (one of the SYNC_* kinds, or the last poll's status: `ok`, `partial`, `failed`, `skipped`), whether a poll can run
    (`pollable`), the last poll's row values, the pause, and the hour's requests against the cap. Reads the row only."""
    from services.issue_drift_service import _reads_back
    now = now or _now()
    legacy = bool(getattr(connection, 'legacy', False))
    paused_until = None if legacy else getattr(connection, 'poll_paused_until', None)
    if paused_until is not None and paused_until <= now:
        paused_until = None
    last_at = None if legacy else getattr(connection, 'poll_last_at', None)
    if not _reads_back(connection.provider):
        kind = SYNC_NO_ISSUES
    elif not connection.issues_enabled:
        kind = SYNC_ISSUES_OFF
    elif not connection.enabled:
        kind = SYNC_DISABLED
    elif legacy:
        kind = SYNC_LEGACY
    elif not getattr(connection, 'poll_enabled', True):
        kind = SYNC_POLL_OFF
    elif paused_until is not None:
        kind = SYNC_PAUSED
    elif last_at is None:
        kind = SYNC_NEVER
    else:
        kind = getattr(connection, 'poll_last_status', None) or STATUS_OK
    _started, used = (None, 0) if legacy else _Ledger(connection).hour(now)
    return {
        'kind': kind,
        'pollable': kind not in (SYNC_NO_ISSUES, SYNC_ISSUES_OFF, SYNC_DISABLED, SYNC_LEGACY, SYNC_POLL_OFF),
        'last_at': last_at,
        'status': None if legacy else getattr(connection, 'poll_last_status', None),
        'error_class': None if legacy else getattr(connection, 'poll_last_error_class', None),
        'error': None if legacy else getattr(connection, 'poll_last_error', None),
        'links': None if legacy else getattr(connection, 'poll_last_links', None),
        'requests': None if legacy else getattr(connection, 'poll_last_requests', None),
        'paused_until': paused_until,
        'used': used,
        'cap': budget_for(connection.provider),
    }


def link_counts(session, connection, *, now=None):
    """{'open', 'closed_recent', 'closed_old', 'drift'} of the links `connection` reads (the links of its type without
    a saved connection too, when the legacy rule gives them to it): the open ones and those closed within
    `CLOSED_POLL_DAYS` are polled, older closed ones are not (D4); `drift` counts the polled links whose last read
    differs from the application."""
    from models.dashboard import IssueLink
    now = now or _now()
    cutoff = now - timedelta(days=CLOSED_POLL_DAYS)
    counts = {'open': 0, 'closed_recent': 0, 'closed_old': 0, 'drift': 0}
    rows = session.query(IssueLink).filter(*_link_filters(connection, _is_owner_of_legacy_links(connection))).all()
    for row in rows:
        if (row.status or 'opened') != 'closed' or row.closed_at is None:
            counts['open'] += 1
        elif _naive(row.closed_at) >= cutoff:
            counts['closed_recent'] += 1
        else:
            counts['closed_old'] += 1
            continue
        if row.tracker_drift:
            counts['drift'] += 1
    return counts


@dataclass
class PollNow:
    """What "Poll now" did: `outcome` is `not_pollable`, `paused` (a 429's `Retry-After` still runs), `too_soon`
    (another "Poll now" in the last minute), `idle` (no link to read), `unconfigured`, `skipped` (the hour's budget
    is spent) or `polled` (`run` holds the counts)."""
    outcome: str
    run: object = None
    links: int = 0
    paused_until: datetime | None = None


def poll_now(connection, *, now=None, clock=None, tracker=None):
    """One poll of a saved connection now, for its page (D14): the same `poll_connection` as the job, against the same
    hourly budget, but not on the job's cadence and for at most `POLL_NOW_SECONDS`; at most one per connection per
    `MANUAL_POLL_MIN_SECONDS` across every pod (a database claim). A pause after a 401 or a missing credential is
    lifted first (the administrator has fixed the credential, or is checking it: one request tells); a pause after a
    429 is the tracker's own `Retry-After` and is kept."""
    from models import db
    from services.integrations import errors
    from services.job_claim_service import claim_interval
    now = now or _now()
    clock = clock or time.monotonic
    state = sync_state(connection, now=now)
    if getattr(connection, 'legacy', False) or not state['pollable']:
        return PollNow('not_pollable')
    if state['paused_until'] is not None and connection.poll_last_error_class not in (errors.AUTH,
                                                                                      errors.NOT_CONFIGURED):
        return PollNow('paused', paused_until=state['paused_until'])
    if not claim_interval(db.session, f'tracker_poll_now:{connection.id}', MANUAL_POLL_MIN_SECONDS, now=now):
        return PollNow('too_soon')
    if state['paused_until'] is not None:
        from models.native import NativeIntegrationConnection as C
        db.session.execute(db.update(C).where(C.id == connection.id).values(poll_paused_until=None)
                           .execution_options(synchronize_session=False))
        db.session.commit()
        db.session.refresh(connection)
    report = dict.fromkeys(REPORT_KEYS, 0)
    run = poll_connection(connection, tracker=tracker, now=now, clock=clock, deadline=clock() + POLL_NOW_SECONDS,
                          legacy_owner=_is_owner_of_legacy_links(connection), report=report)
    if run is not None:
        return PollNow('polled', run=run, links=len(run.links))
    if report['connections_unconfigured']:
        return PollNow('unconfigured', links=report['not_read'])
    if report['connections_skipped'] and report['links']:
        return PollNow('skipped', links=report['links'])
    if report['connections_skipped']:
        return PollNow('paused', paused_until=getattr(connection, 'poll_paused_until', None))
    return PollNow('idle')


# -- INTG-09 part D: one read outside the cadence (a webhook hint) ---------------------------------------------------

@dataclass
class LinkRead:
    """What `read_link` did: `outcome` is `read` (the link's new tracker state in `state`), `orphaned` (the issue or
    its target is gone; the link was orphaned), `failed` (`failure` holds the adapter's sentence, `error_class` its
    class), `budget` (the hour's budget is spent; `retry_at` is the end of the window) or `unconfigured`."""
    outcome: str
    state: str | None = None
    failure: object = None
    error_class: str | None = None
    retry_at: datetime | None = None
    requests: int = 0


def read_link(connection, row, *, source, now=None, clock=None, tracker=None):
    """Read one link's issue now, outside the poll's cadence but inside its hourly budget, and write what the tracker
    said with `tracker_state_source = source` (a webhook hint, part D: `SOURCE_WEBHOOK`). The same verification-lane
    rules as the poll: a 404 is resolved into an orphaned link, a read that works clears a non-sticky link error, the
    finding never changes (K8 a). The connection's poll summary columns are left alone; only the hour window moves."""
    from services.issue_tracker.registry import get_tracker_for
    now = now or _now()
    clock = clock or time.monotonic
    ledger = ledger_for(connection)
    started, used = ledger.hour(now)
    remaining = budget_for(connection.provider) - used
    if remaining <= 0:
        return LinkRead('budget', retry_at=(started or now) + HOUR)
    if tracker is None:
        try:
            tracker = get_tracker_for(connection)
        except Exception as exc:
            from utils.errors import log_internal_error
            log_internal_error('WEBHOOK_READ', exc)
            tracker = None
    if tracker is None or not _configured(tracker):
        return LinkRead('unconfigured')
    link = _Link(row.id, row.finding_id, row.tracker_project_ref, str(row.issue_number), row.status or 'opened',
                 row.link_state, row.tracker_state_at)
    run = _Run(connection=connection, tracker=tracker, links=[link], now=now, budget_left=remaining,
               hour_started=started, clock=clock, deadline=clock() + POLL_NOW_SECONDS, source=source)
    run.verify_lane()
    ledger.spend(now=now, requests=run.requests)
    if link.id in run.answered:
        from models import db
        from models.dashboard import IssueLink
        state = db.session.execute(db.select(IssueLink.tracker_state).where(IssueLink.id == link.id)).scalar()
        return LinkRead('read', state=state, requests=run.requests)
    if run.counts['orphaned']:
        return LinkRead('orphaned', requests=run.requests)
    if run.failure_class:
        return LinkRead('failed', failure=run.failure, error_class=run.failure_class, requests=run.requests)
    from services.integrations import errors
    if run.budget_out:
        return LinkRead('budget', retry_at=(started or now) + HOUR, requests=run.requests)
    return LinkRead('failed', failure='The issue could not be read.', error_class=errors.UNKNOWN,
                    requests=run.requests)


# -- part C: "Check now" on a finding page --------------------------------------------------------------------------

def connection_for_link(link):
    """The connection a link is read through: the saved one it names (when it is enabled with Issues on), else the one
    the legacy rule gives its tracker type (`connections.select`, the poll's `legacy_owners`); None when there is no
    usable one."""
    from models import db
    from models.native import NativeIntegrationConnection
    from services.integrations import connections
    from services.issue_tracker.registry import link_connection_id
    connection_id = link_connection_id(link)
    if connection_id is not None:
        row = db.session.get(NativeIntegrationConnection, connection_id)
        if row is not None:
            return row if connections.usable(row, 'issues') else None
    connection, _reason = connections.select(link.tracker_type or 'gitlab', 'issues')
    return connection


@dataclass
class ReadNow:
    """What "Check now" did: `read` (the tracker answered; `state` is what it said), `failed` (it did not; the link's
    error says why), `too_soon` (this link was read from a page in the last minute), `budget` (the connection's hour
    is spent), `paused` (a 429's `Retry-After` runs), `unconfigured` (no usable connection or credential) or
    `not_readable` (no linked issue, or a tracker that does not read back)."""
    outcome: str
    state: str | None = None
    error_class: str | None = None
    requests: int = 0
    paused_until: datetime | None = None
    cap: int = 0


def read_link_now(link, *, now=None, clock=None, tracker=None):
    """One read of one link now, for its finding page (D14, K36): the verification lane's single read through the
    link's connection, written as `tracker_state_source = 'manual'`; counted against the connection's hourly budget
    (only the hour window: the poll's own summary is not touched), outside the job's cadence, at most once per link
    per `MANUAL_READ_MIN_SECONDS` across every pod (a database claim). A 429's pause is kept; a 401 or
    missing-credential pause lets this one read through without lifting it. The finding never changes (K8 a)."""
    from models import db
    from models.dashboard import LINK_LINKED, LINK_ORPHANED
    from services.integrations import errors
    from services.issue_drift_service import _reads_back
    from services.issue_tracker.registry import get_tracker_for
    from services.job_claim_service import claim_interval
    now = now or _now()
    clock = clock or time.monotonic
    if link is None or link.link_state not in (LINK_LINKED, LINK_ORPHANED) or not link.issue_number \
            or not link.tracker_project_ref:
        return ReadNow('not_readable')
    if not _reads_back(link.tracker_type or 'gitlab'):
        return ReadNow('not_readable')
    connection = connection_for_link(link)
    if connection is None:
        return ReadNow('unconfigured')
    ledger = ledger_for(connection)
    cap = budget_for(connection.provider)
    paused = ledger.paused_until()
    if paused is not None and paused > now and getattr(connection, 'poll_last_error_class', None) not in (
            errors.AUTH, errors.NOT_CONFIGURED):
        return ReadNow('paused', paused_until=paused, cap=cap)
    started, used = ledger.hour(now)
    if cap - used <= 0:
        return ReadNow('budget', cap=cap)
    if not claim_interval(db.session, f'tracker_read:{link.id}', MANUAL_READ_MIN_SECONDS, now=now):
        return ReadNow('too_soon', cap=cap)
    if tracker is None:
        try:
            tracker = get_tracker_for(connection)
        except Exception as exc:
            from utils.errors import log_internal_error
            log_internal_error('TRACKER_POLL', exc)
            tracker = None
    if tracker is None or not _configured(tracker):
        return ReadNow('unconfigured', cap=cap)
    target = _Link(link.id, link.finding_id, link.tracker_project_ref, str(link.issue_number),
                   link.status or 'opened', link.link_state, link.tracker_state_at)
    run = _Run(connection=connection, tracker=tracker, links=[target], now=now, budget_left=cap - used,
               hour_started=started, clock=clock, deadline=clock() + POLL_NOW_SECONDS, source=SOURCE_MANUAL)
    run.verify_lane()
    ledger.spend(now=now, requests=run.requests)
    if target.id in run.answered:
        from models.dashboard import IssueLink
        row = db.session.get(IssueLink, target.id)
        return ReadNow('read', state=row.tracker_state if row is not None else None, requests=run.requests, cap=cap)
    db.session.expire_all()
    row = db.session.get(type(link), target.id)
    return ReadNow('failed', error_class=(row.last_error_class if row is not None else None) or run.failure_class,
                   requests=run.requests, cap=cap)
