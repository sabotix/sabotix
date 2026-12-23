"""
services/outbox_service.py — the transactional outbox for lifecycle events.

Why this exists
---------------
Deciding to notify *after* a transaction commits means the decision can be lost
by everything between the two: the surrounding request rolling back, the worker
dying mid-dispatch, an SMTP call that hangs. Recording the obligation in the
same transaction as the state change is what makes "the database says this
happened" and "somebody was told" the same commit.

What it does NOT claim
----------------------
**At-least-once, not exactly-once.** A send that times out after the remote side
already accepted it is indistinguishable, from here, from one that never
arrived — so it is retried, and the recipient may see it twice. Every consumer
gets a stable `event_key`; the mitigation is downstream idempotency keyed on it
(a chat message keyed by event, an issue comment searched for before posting),
not a promise this layer cannot keep. Anything claiming exactly-once here would
be claiming to solve the two-generals problem.
"""
import json
import logging
import os
import socket
import uuid
from datetime import datetime, timedelta, timezone

from utils.errors import N_

logger = logging.getLogger(__name__)

# How long a claim is good for. Long enough for a slow SMTP/webhook call, short
# enough that a dead worker's work is picked up in the same shift.
DEFAULT_LEASE_SECONDS = 300

# Bounded exponential backoff, in seconds, indexed by attempt count. After the
# last one the obligation goes to dead_letter rather than retrying forever: a
# permanently misconfigured webhook must become visible, not become traffic.
BACKOFF_SCHEDULE = (30, 120, 600, 1800, 7200)
MAX_ATTEMPTS = len(BACKOFF_SCHEDULE)

PAYLOAD_VERSION = 1

# How many times a row may be CLAIMED before it is treated as stuck, regardless
# of whether anything ever reported a failure. Attempts were only counted in
# mark_failed(), so a worker that crashed after claiming and before finishing
# left the row claimable forever with an attempts count of zero: an unbounded
# crash/reclaim loop that no cap could see.
MAX_CLAIMS = MAX_ATTEMPTS + 2


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def worker_identity():
    """Something that identifies this process well enough to debug a stuck lease."""
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def _obligation_values(*, event_type, event_key, destinations, payload, aggregate_type, aggregate_id,
                       payload_version, now, not_before=None):
    """The rows for one event: one per destination, each carrying the same body. The one place they are shaped.
    `not_before` (naive UTC) is the first moment a consumer may claim the row (`next_attempt_at`); None is `now`."""
    from models.native import NativeLifecycleOutbox

    body = json.dumps(payload, default=str, sort_keys=True)
    return [{
        'event_type': event_type,
        'event_key': event_key,
        'destination': destination,
        'aggregate_type': aggregate_type,
        'aggregate_id': aggregate_id,
        'payload_json': body,
        'payload_version': payload_version,
        'status': NativeLifecycleOutbox.STATUS_PENDING,
        'attempts': 0,
        'claim_count': 0,
        'next_attempt_at': not_before if not_before is not None else now,
    } for destination in destinations]


def enqueue(session, *, event_type, event_key, destinations, payload,
            aggregate_type=None, aggregate_id=None, payload_version=PAYLOAD_VERSION, not_before=None):
    """Stage one delivery obligation per destination. Never commits.

    `not_before` (naive UTC) keeps the rows unclaimable until then (ISSUE-EVENTS-01: a hint that waits out its
    debounce window); None, as for every other caller, is claimable at once.

    Staged into the caller's transaction on purpose: the obligation and the
    change it describes must become durable together or not at all.

    Returns the rows that were newly staged. A destination already recorded for
    this `event_key` is skipped — that is the idempotency contract, so a
    producer that runs twice does not deliver twice.
    """
    from models.native import NativeLifecycleOutbox

    existing = {
        row[0] for row in session.query(NativeLifecycleOutbox.destination)
        .filter(NativeLifecycleOutbox.event_key == event_key).all()
    }
    # Duplicates within the caller's own list are dropped here too: the same
    # destination named twice would otherwise conflict with itself.
    wanted = [d for d in dict.fromkeys(destinations) if d not in existing]
    if not wanted:
        return []

    values = _obligation_values(
        event_type=event_type, event_key=event_key, destinations=wanted, payload=payload,
        aggregate_type=aggregate_type, aggregate_id=aggregate_id, payload_version=payload_version, now=_now(),
        not_before=not_before)

    # INSERT ... ON CONFLICT DO NOTHING, on the unique (event_key, destination).
    #
    # Query-then-insert cannot be idempotent under concurrency: a second
    # producer inserting the same pair between the read above and this write
    # would raise IntegrityError and poison the caller's transaction — the one
    # transaction the outbox must never be the reason to fail.
    #
    # A savepoint was the other candidate and is wrong here: releasing one on a
    # session whose transaction was merely autobegun COMMITS the row, which
    # would break this module's central promise that an obligation staged here
    # disappears with the change it describes. The upsert has no such edge: it
    # is one statement inside whatever transaction the caller has, and a
    # rollback takes it with everything else.
    session.execute(_insert_ignoring_conflicts(session, values))

    staged = (session.query(NativeLifecycleOutbox)
              .filter(NativeLifecycleOutbox.event_key == event_key,
                      NativeLifecycleOutbox.destination.in_(wanted))
              .all())
    return staged


def enqueue_many(session, events, *, postpone_pending=False):
    """`enqueue` for many events at once: one statement per chunk of events, not one per event. Never commits.

    `events` are dicts with `event_type`, `event_key`, `destinations`, `payload` and, optionally, `aggregate_type`,
    `aggregate_id`, `payload_version` and `not_before` (naive UTC, the first moment the row may be claimed). The
    idempotency contract is the table's unique (event_key, destination) and
    the same `ON CONFLICT DO NOTHING`; unlike `enqueue`, nothing is read first and nothing is returned, which is
    what a caller staging the keys of rows it has only just created (an event id is new) needs. A chunk is a number
    of events (not of rows), so a batch costs the same whether its events have one destination or three.

    `postpone_pending=True` changes one thing about a conflict: a row that is still `pending` has its
    `next_attempt_at` moved to the later of its own and the new event's `not_before` (a trailing debounce: the issue
    rules' hints, ISSUE-EVENTS-01), still one statement; a row already claimed, failed or delivered is left alone.
    """
    from utils.bulk_sql import chunked

    now = _now()
    for part in chunked(events):
        values = []
        for event in part:
            values.extend(_obligation_values(
                event_type=event['event_type'], event_key=event['event_key'],
                destinations=list(dict.fromkeys(event['destinations'])), payload=event['payload'],
                aggregate_type=event.get('aggregate_type'), aggregate_id=event.get('aggregate_id'),
                payload_version=event.get('payload_version', PAYLOAD_VERSION), now=now,
                not_before=event.get('not_before')))
        if values:
            session.execute(_insert_ignoring_conflicts(session, values, postpone_pending=postpone_pending))


def _insert_ignoring_conflicts(session, values, *, postpone_pending=False):
    """An INSERT that treats an existing row as already done (or, with `postpone_pending`, as a pending row whose
    due moment moves later; see `enqueue_many`)."""
    from models.native import NativeLifecycleOutbox

    from sqlalchemy import func
    from sqlalchemy.dialects.postgresql import insert as _insert
    statement = _insert(NativeLifecycleOutbox).values(values)
    if postpone_pending:
        return statement.on_conflict_do_update(
            index_elements=['event_key', 'destination'],
            set_={'next_attempt_at': func.greatest(NativeLifecycleOutbox.next_attempt_at,
                                                   statement.excluded.next_attempt_at)},
            where=NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PENDING)
    return statement.on_conflict_do_nothing(index_elements=['event_key', 'destination'])


def enqueue_committed(bind, *, event_type, event_key, destinations, payload,
                      aggregate_type=None, aggregate_id=None, payload_version=PAYLOAD_VERSION, now=None):
    """Stage one obligation per destination in a transaction of its own, committed here. The rows written.

    For a producer that runs AFTER its caller committed (`trigger_finding_sync` at its 21 call sites, the risk
    acceptance's post-approval side effects): `enqueue` stages into the caller's session, and a row staged there
    once the caller has committed sits in an autobegun transaction nobody commits, and is rolled back at the end
    of the request. Committing the caller's session from here is not an option either: a producer called in the
    middle of a bulk action's transaction would commit half of it.

    `bind` is an Engine (or a Connection): the INSERT runs on a connection of its own, for a few milliseconds,
    and is durable when this returns. An obligation that outlives a caller's later rollback is harmless for the
    consumers this is written for: they re-read the state at delivery and do nothing when there is nothing to do.
    """
    values = _obligation_values(
        event_type=event_type, event_key=event_key, destinations=list(dict.fromkeys(destinations)),
        payload=payload, aggregate_type=aggregate_type, aggregate_id=aggregate_id,
        payload_version=payload_version, now=now or _now())
    if not values:
        return 0
    with bind.begin() as connection:
        result = connection.execute(_insert_ignoring_conflicts(None, values))
    return result.rowcount or 0


def _audit_outbox_values(audit_entry, now):
    """The SIEM obligation for an audit row, or None while the row has no id yet."""
    from models.native import NativeLifecycleOutbox

    audit_id = getattr(audit_entry, 'id', None)
    if audit_id is None:
        return None

    occurred = getattr(audit_entry, 'timestamp', None)
    if occurred is not None and hasattr(occurred, 'isoformat'):
        occurred_str = occurred.isoformat()
    elif isinstance(occurred, str):
        occurred_str = occurred
    else:
        occurred_str = _now().isoformat()

    payload = {
        'audit_id': audit_id,
        'action': getattr(audit_entry, 'action', '') or '',
        'target_type': getattr(audit_entry, 'target_type', None),
        'target_id': str(audit_entry.target_id) if getattr(audit_entry, 'target_id', None) is not None else None,
        'actor_type': getattr(audit_entry, 'actor_type', None) or 'anonymous',
        'user_id': getattr(audit_entry, 'user_id', None),
        'user_name': getattr(audit_entry, 'user_name', None),
        'user_email': getattr(audit_entry, 'user_email', None),
        'user_role': getattr(audit_entry, 'user_role', None),
        'api_token_id': getattr(audit_entry, 'api_token_id', None),
        'api_token_prefix': getattr(audit_entry, 'api_token_prefix', None),
        'detail': getattr(audit_entry, 'detail', None),
        'ip_address': getattr(audit_entry, 'ip_address', None),
        'occurred_at': occurred_str,
    }

    body = json.dumps(payload, default=str, sort_keys=True)
    target_id_str = str(getattr(audit_entry, 'target_id', '') or '')
    from utils.helpers import ascii_int       # ISDIGIT-INT: a target id may be any text
    agg_id = ascii_int(target_id_str)

    return {
        'event_type': 'audit_log',
        'event_key': f"audit:{audit_id}",
        'destination': 'siem',
        'aggregate_type': (getattr(audit_entry, 'target_type', None) or 'audit_log')[:40],
        'aggregate_id': agg_id,
        'payload_json': body,
        'payload_version': PAYLOAD_VERSION,
        'status': NativeLifecycleOutbox.STATUS_PENDING,
        'attempts': 0,
        'claim_count': 0,
        'next_attempt_at': now,
    }


def enqueue_audit_outbox(session_or_conn, audit_entry):
    """Stage a SIEM delivery obligation for an audit row in the same transaction."""
    from models.native import NativeLifecycleOutbox
    from sqlalchemy.dialects.postgresql import insert as _insert

    row = _audit_outbox_values(audit_entry, _now())
    if row is None:
        return None
    stmt = _insert(NativeLifecycleOutbox).values([row]).on_conflict_do_nothing(
        index_elements=['event_key', 'destination']
    )
    session_or_conn.execute(stmt)


def enqueue_audit_outbox_many(session_or_conn, audit_entries):
    """`enqueue_audit_outbox` for many rows (objects with an id, or anything with the same attributes): one statement
    per chunk. A row without an id is skipped, as in the single form."""
    from models.native import NativeLifecycleOutbox
    from sqlalchemy.dialects.postgresql import insert as _insert
    from utils.bulk_sql import chunked

    now = _now()
    rows = [row for row in (_audit_outbox_values(entry, now) for entry in audit_entries) if row is not None]
    for part in chunked(rows):
        session_or_conn.execute(_insert(NativeLifecycleOutbox).values(part).on_conflict_do_nothing(
            index_elements=['event_key', 'destination']))


def claim_batch(session, *, destination=None, owner=None, limit=20, lease_seconds=DEFAULT_LEASE_SECONDS, now=None,
                event_types=None):
    """Claim up to `limit` due obligations for this worker. Commits each claim.

    Claiming is a conditional UPDATE with a rowcount check, one row at a time —
    the same primitive ScheduledJobClaim uses. Two workers racing for the same
    row produce one winner and one rowcount of zero.

    A row whose lease has expired is claimable again: a worker that died between
    claiming and delivering must not strand the obligation forever. This is also
    exactly why delivery is at-least-once — the dead worker may have sent it.

    `event_types` narrows the claim to those event types (a consumer that takes
    one kind of work before another: the issue delivery takes the syncs and
    comments of a run before the bulk creations).
    """
    from sqlalchemy import update, or_
    from models.native import NativeLifecycleOutbox

    owner = owner or worker_identity()
    now = now or _now()
    lease_until = now + timedelta(seconds=lease_seconds)
    event_types = list(event_types) if event_types else None

    candidates_q = (
        session.query(NativeLifecycleOutbox.id)
        .filter(
            or_(
                # Never started, or waiting out its backoff.
                (NativeLifecycleOutbox.status.in_([NativeLifecycleOutbox.STATUS_PENDING,
                                                   NativeLifecycleOutbox.STATUS_FAILED])
                 ) & (or_(NativeLifecycleOutbox.next_attempt_at.is_(None),
                          NativeLifecycleOutbox.next_attempt_at <= now)),
                # Abandoned by a worker that stopped renewing.
                (NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PROCESSING)
                & (NativeLifecycleOutbox.lease_expires_at.isnot(None))
                & (NativeLifecycleOutbox.lease_expires_at <= now),
            )
        )
    )
    if destination:
        candidates_q = candidates_q.filter(NativeLifecycleOutbox.destination == destination)
    if event_types:
        candidates_q = candidates_q.filter(NativeLifecycleOutbox.event_type.in_(event_types))

    candidates = (
        candidates_q
        .order_by(NativeLifecycleOutbox.next_attempt_at.asc().nullsfirst(),
                  NativeLifecycleOutbox.id.asc())
        .limit(limit)
        .all()
    )

    claimed = []
    for (row_id,) in candidates:
        update_where = [
            NativeLifecycleOutbox.id == row_id,
            # The SAME predicate the candidate query used, backoff included.
            # It used to check only the status here, so a row another worker
            # had claimed, failed and pushed into backoff between the SELECT
            # and this UPDATE was claimable again immediately — the backoff
            # this row had just earned was skipped.
            or_(
                NativeLifecycleOutbox.status.in_([NativeLifecycleOutbox.STATUS_PENDING,
                                                  NativeLifecycleOutbox.STATUS_FAILED])
                & or_(NativeLifecycleOutbox.next_attempt_at.is_(None),
                      NativeLifecycleOutbox.next_attempt_at <= now),
                (NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PROCESSING)
                & NativeLifecycleOutbox.lease_expires_at.isnot(None)
                & (NativeLifecycleOutbox.lease_expires_at <= now),
            ),
            # A row that has been claimed and abandoned this many times is
            # not making progress; it is a dead letter waiting to happen.
            NativeLifecycleOutbox.claim_count < MAX_CLAIMS,
        ]
        if destination:
            update_where.append(NativeLifecycleOutbox.destination == destination)
        if event_types:
            update_where.append(NativeLifecycleOutbox.event_type.in_(event_types))

        result = session.execute(
            update(NativeLifecycleOutbox)
            .where(*update_where)
            .values(status=NativeLifecycleOutbox.STATUS_PROCESSING,
                    lease_owner=owner, lease_expires_at=lease_until, updated_at=now,
                    claim_count=NativeLifecycleOutbox.claim_count + 1)
        )
        session.commit()
        if result.rowcount == 1:
            claimed.append(session.get(NativeLifecycleOutbox, row_id))
    return claimed


def release_claim(session, row_id, owner, *, now=None, not_before=None):
    """Hand a claimed obligation back untouched: pending again, claimable at once. True when this call did.

    `not_before` (a naive UTC datetime) keeps it unclaimable until then, still without an attempt: the issue
    delivery hands back the work of a tracker that asked it to wait (a rate limit's Retry-After; INTG-02 part C).

    For a consumer that claimed more than its run could reach (the issue delivery stops at its time budget). The
    row was not attempted, so nothing about it is recorded: no attempt, no error, and the claim is given back
    (`claim_count` goes down again), so a queue that is merely longer than one run cannot walk its rows into the
    `MAX_CLAIMS` dead-letter cap. Like every finalization, it must prove it holds the lease.
    """
    from sqlalchemy import case, update
    from models.native import NativeLifecycleOutbox

    if not owner:
        raise ValueError("release_claim requires the lease owner; a release that cannot prove it still holds "
                         "the lease is a stale ACK.")
    now = now or _now()
    result = session.execute(
        update(NativeLifecycleOutbox)
        .where(NativeLifecycleOutbox.id == row_id,
               NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PROCESSING,
               NativeLifecycleOutbox.lease_owner == owner)
        .values(status=NativeLifecycleOutbox.STATUS_PENDING, lease_owner=None, lease_expires_at=None,
                updated_at=now,
                claim_count=case((NativeLifecycleOutbox.claim_count > 0, NativeLifecycleOutbox.claim_count - 1),
                                 else_=0),
                **({'next_attempt_at': not_before} if not_before is not None else {}))
    )
    session.commit()
    return result.rowcount == 1


def mark_delivered(session, row_id, owner, *, now=None):
    """Record a delivery that actually succeeded. Returns True if it stuck.

    `owner` is REQUIRED. It used to be optional, so a caller that forgot it
    could finalize a row whose lease had already expired and been reclaimed —
    overwriting the state of the worker that took over. A stale ACK now simply
    does not match.
    """
    from sqlalchemy import update
    from models.native import NativeLifecycleOutbox

    if not owner:
        raise ValueError("mark_delivered requires the lease owner; a finalization that "
                         "cannot prove it still holds the lease is a stale ACK.")
    now = now or _now()
    conditions = [NativeLifecycleOutbox.id == row_id,
                  NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PROCESSING,
                  NativeLifecycleOutbox.lease_owner == owner]

    result = session.execute(
        update(NativeLifecycleOutbox).where(*conditions)
        .values(status=NativeLifecycleOutbox.STATUS_DELIVERED, delivered_at=now,
                updated_at=now, lease_owner=None, lease_expires_at=None, last_error=None)
    )
    session.commit()
    return result.rowcount == 1


def mark_failed(session, row_id, error, owner, *, now=None, not_before=None):
    """Record a failed attempt and schedule the next one, or give up.

    Returns the resulting status. Backoff is bounded and attempts are capped:
    a permanently broken destination becomes a visible dead letter instead of
    an endless stream of retries. `not_before` (naive UTC) moves the next attempt
    later than the backoff would, never earlier: a destination's own Retry-After
    (INTG-02 part C).
    """
    from sqlalchemy import update
    from models.native import NativeLifecycleOutbox

    now = now or _now()
    row = session.get(NativeLifecycleOutbox, row_id)
    if row is None:
        return None

    attempts = (row.attempts or 0) + 1
    if attempts >= MAX_ATTEMPTS:
        status, next_at = NativeLifecycleOutbox.STATUS_DEAD_LETTER, None
    else:
        status = NativeLifecycleOutbox.STATUS_FAILED
        next_at = now + timedelta(seconds=BACKOFF_SCHEDULE[min(attempts, MAX_ATTEMPTS - 1)])
        if not_before is not None and not_before > next_at:
            next_at = not_before

    if not owner:
        raise ValueError("mark_failed requires the lease owner; a finalization that cannot "
                         "prove it still holds the lease is a stale ACK.")
    conditions = [NativeLifecycleOutbox.id == row_id,
                  NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PROCESSING,
                  NativeLifecycleOutbox.lease_owner == owner]

    result = session.execute(
        update(NativeLifecycleOutbox).where(*conditions)
        .values(status=status, attempts=attempts, next_attempt_at=next_at,
                last_error=str(error)[:2000], updated_at=now,
                lease_owner=None, lease_expires_at=None)
    )
    session.commit()
    if result.rowcount != 1:
        return None
    if status == NativeLifecycleOutbox.STATUS_DEAD_LETTER:
        logger.error("Outbox: giving up on #%s (%s -> %s) after %d attempts: %s",
                     row_id, row.event_type, row.destination, attempts, error)
    return status


def mark_dead_letter(session, row_id, reason, owner, *, now=None):
    """Give up on a claimed obligation at once, with the reason recorded: for a refusal retrying cannot change.

    The attempt counts and the row is a dead letter now, not after `MAX_ATTEMPTS` backoffs: it is never claimed
    again, and `requeue` is still how a person gives it a fresh start once the cause is fixed. Returns the status
    (`dead_letter`), or None when this call no longer holds the lease (a stale ACK) or the row is gone. Like every
    finalization it must prove it holds the lease.
    """
    from sqlalchemy import update
    from models.native import NativeLifecycleOutbox

    if not owner:
        raise ValueError("mark_dead_letter requires the lease owner; a finalization that cannot prove it still "
                         "holds the lease is a stale ACK.")
    now = now or _now()
    row = session.get(NativeLifecycleOutbox, row_id)
    if row is None:
        return None
    event_type, destination, attempts = row.event_type, row.destination, (row.attempts or 0) + 1
    result = session.execute(
        update(NativeLifecycleOutbox)
        .where(NativeLifecycleOutbox.id == row_id,
               NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PROCESSING,
               NativeLifecycleOutbox.lease_owner == owner)
        .values(status=NativeLifecycleOutbox.STATUS_DEAD_LETTER, attempts=attempts, next_attempt_at=None,
                last_error=str(reason)[:2000], updated_at=now, lease_owner=None, lease_expires_at=None)
    )
    session.commit()
    if result.rowcount != 1:
        return None
    logger.error("Outbox: giving up on #%s (%s -> %s) without retrying: %s", row_id, event_type, destination, reason)
    return NativeLifecycleOutbox.STATUS_DEAD_LETTER


def dead_letter_stuck_claims(session, *, now=None):
    """Retire rows that keep being claimed and never finish.

    A worker that crashes after claiming reports no failure, so `attempts` never
    moved and the attempt cap never applied — the row was reclaimed forever.
    This is the cap that can actually see that loop.
    """
    from sqlalchemy import update, or_
    from models.native import NativeLifecycleOutbox

    now = now or _now()
    result = session.execute(
        update(NativeLifecycleOutbox)
        .where(NativeLifecycleOutbox.claim_count >= MAX_CLAIMS,
               NativeLifecycleOutbox.status.in_([NativeLifecycleOutbox.STATUS_PENDING,
                                                 NativeLifecycleOutbox.STATUS_FAILED,
                                                 NativeLifecycleOutbox.STATUS_PROCESSING]),
               # A LIVE lease is work in progress, not a crash loop. Retiring the
               # last permitted attempt while it is still running would cancel a
               # delivery that is on its way and call it "stuck". Only a lease
               # that has expired without ever finishing counts.
               or_(NativeLifecycleOutbox.lease_expires_at.is_(None),
                   NativeLifecycleOutbox.lease_expires_at <= now))
        .values(status=NativeLifecycleOutbox.STATUS_DEAD_LETTER, next_attempt_at=None,
                updated_at=now, lease_owner=None, lease_expires_at=None,
                last_error=f'claimed {MAX_CLAIMS} times without ever finishing')
    )
    session.commit()
    if result.rowcount:
        logger.error("Outbox: dead-lettered %d obligation(s) stuck in a claim/crash loop.",
                     result.rowcount)
    return result.rowcount


def requeue(session, row_id, *, actor=None, reason=None, now=None):
    """Put a dead letter back in the queue once its cause has been fixed.

    Requeueing re-arms a destination that a person decided to give up on, so it
    is an audited act, not a silent counter reset. `claim_count` is reset with
    `attempts`: the row is being given a genuinely fresh start, and leaving the
    claim cap where it was would dead-letter it again on the next tick.
    """
    from sqlalchemy import update
    from models.native import NativeLifecycleOutbox

    now = now or _now()
    row = session.get(NativeLifecycleOutbox, row_id)
    result = session.execute(
        update(NativeLifecycleOutbox)
        .where(NativeLifecycleOutbox.id == row_id,
               NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_DEAD_LETTER)
        .values(status=NativeLifecycleOutbox.STATUS_PENDING, attempts=0, claim_count=0,
                next_attempt_at=now, updated_at=now, last_error=None)
    )
    session.commit()
    if result.rowcount != 1:
        return False
    try:
        from utils.audit import log_action
        log_action('outbox_requeued', target_type='lifecycle_outbox', target_id=row_id,
                   detail=(f"Requeued {getattr(row, 'event_type', '?')} → "
                           f"{getattr(row, 'destination', '?')} "
                           f"(event_key={getattr(row, 'event_key', '?')})"
                           + (f": {reason}" if reason else '')),
                   actor=actor)
    except Exception as exc:  # pragma: no cover - the requeue itself already stuck
        logger.warning("Outbox: requeue of #%s was not audited: %s", row_id, exc)
    return True


def payload_of(row):
    """The consumer's view of an obligation. Never raises on bad JSON."""
    try:
        body = json.loads(row.payload_json) if row.payload_json else {}
    except (TypeError, ValueError):
        body = {}
    return {
        'event_type': row.event_type,
        'event_key': row.event_key,
        'destination': row.destination,
        'aggregate_type': row.aggregate_type,
        'aggregate_id': row.aggregate_id,
        'payload_version': row.payload_version,
        'attempts': row.attempts,
        'payload': body,
    }


#: Consumed outbox destinations paired with the worker or scheduled job that
#: drains them. 'issue_delivery' (issue_delivery_job) and 'webhook_dispatch'
#: (webhook_dispatch_job) are TIMETABLE job_run names in services/schedule.py.
#: 'siem' is drained by the in-process SIEMForwarder daemon thread
#: (services/siem_service.py::SIEMForwarder.deliver_outbox_batch) and its
#: delivered rows are pruned daily by review_case_sweep_job in schedule.py.
KNOWN_OUTBOX_DESTINATIONS = {
    'issue_tracker': 'issue_delivery',
    'issue': 'issue_delivery',
    'webhook': 'webhook_dispatch',
    'siem': 'siem_forwarder',
    # ISSUE-EVENTS-01 part C: the issue rules' hints, one per Project (services/issue_rule_service.py).
    'issue_rules': 'issue_rule_hints',
}

#: What the Job Health panel calls each known destination, beside its code name.
OUTBOX_DESTINATION_LABELS = {
    'issue_tracker': N_('Issue tracker deliveries'),
    'issue': N_('Issue syncs after a lifecycle change'),
    'webhook': N_('Tracker webhooks'),
    'siem': N_('SIEM forwarding'),
    'issue_rules': N_('Issue rule hints (scan import or reopen)'),
}

#: Oldest pending age threshold (seconds) above which a destination is flagged
#: for attention on the Job Health panel (15 minutes).
OUTBOX_PENDING_ATTENTION_SECONDS = 15 * 60


def outbox_stats(session):
    """Counts per status, for the job-health panel and for tests."""
    from models.native import NativeLifecycleOutbox
    rows = (session.query(NativeLifecycleOutbox.status,
                          db_func_count(NativeLifecycleOutbox.id))
            .group_by(NativeLifecycleOutbox.status).all())
    return {status: count for status, count in rows}


def outbox_delivery_queue_health(session=None, *, now=None):
    """Per-destination delivery queue summary for the Job Health panel.

    Executes a single grouped query over ``n_lifecycle_outbox`` returning per
    destination the counts of ``pending``, ``processing``, ``failed`` and
    ``dead_letter`` rows plus the timestamp of the oldest ``pending`` row.
    """
    from models import db
    from models.native import NativeLifecycleOutbox
    from sqlalchemy import case, func

    sess = session or db.session
    ref_now = (now or _now()).replace(tzinfo=None)

    grouped = (
        sess.query(
            NativeLifecycleOutbox.destination,
            func.count(case((NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PENDING, 1))),
            func.count(case((NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PROCESSING, 1))),
            func.count(case((NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_FAILED, 1))),
            func.count(case((NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_DEAD_LETTER, 1))),
            func.min(case((
                NativeLifecycleOutbox.status == NativeLifecycleOutbox.STATUS_PENDING,
                NativeLifecycleOutbox.created_at,
            ))),
        )
        # Only open rows: delivered rows are history and are pruned on their own schedule.
        .filter(NativeLifecycleOutbox.status.in_((
            NativeLifecycleOutbox.STATUS_PENDING, NativeLifecycleOutbox.STATUS_PROCESSING,
            NativeLifecycleOutbox.STATUS_FAILED, NativeLifecycleOutbox.STATUS_DEAD_LETTER)))
        .group_by(NativeLifecycleOutbox.destination)
        .all()
    )

    by_dest = {}
    for dest, pending_cnt, processing_cnt, failed_cnt, dead_letter_cnt, oldest_pending in grouped:
        by_dest[dest] = (
            int(pending_cnt or 0),
            int(processing_cnt or 0),
            int(failed_cnt or 0),
            int(dead_letter_cnt or 0),
            oldest_pending.replace(tzinfo=None) if oldest_pending is not None else None,
        )

    ordered_destinations = list(KNOWN_OUTBOX_DESTINATIONS.keys())
    for dest in sorted(by_dest.keys()):
        if dest not in KNOWN_OUTBOX_DESTINATIONS:
            p_cnt, pr_cnt, f_cnt, dl_cnt, _ = by_dest[dest]
            if (p_cnt + pr_cnt + f_cnt + dl_cnt) > 0:
                ordered_destinations.append(dest)

    result = []
    for dest in ordered_destinations:
        pending_cnt, processing_cnt, failed_cnt, dead_letter_cnt, oldest_pending = by_dest.get(
            dest, (0, 0, 0, 0, None)
        )
        open_total = pending_cnt + processing_cnt + failed_cnt + dead_letter_cnt
        is_known = dest in KNOWN_OUTBOX_DESTINATIONS
        if oldest_pending is not None:
            age_seconds = max(0, int((ref_now - oldest_pending).total_seconds()))
            age_minutes = age_seconds // 60
        else:
            age_seconds = None
            age_minutes = None
        pending_stale = (
            age_seconds is not None and age_seconds > OUTBOX_PENDING_ATTENTION_SECONDS
        )
        unconsumed_open = (not is_known) and open_total > 0
        needs_attention = (
            unconsumed_open
            or pending_stale
            or failed_cnt > 0
            or dead_letter_cnt > 0
        )
        result.append({
            'destination': dest,
            'consumer': KNOWN_OUTBOX_DESTINATIONS.get(dest),
            'label': OUTBOX_DESTINATION_LABELS.get(dest),
            'is_known': is_known,
            'pending': pending_cnt,
            'processing': processing_cnt,
            'failed': failed_cnt,
            'dead_letter': dead_letter_cnt,
            'open_total': open_total,
            'oldest_pending_at': oldest_pending,
            'oldest_pending_age_seconds': age_seconds,
            'oldest_pending_minutes': age_minutes,
            'pending_stale': pending_stale,
            'unconsumed_open': unconsumed_open,
            'needs_attention': needs_attention,
        })
    return result


def db_func_count(column):
    from sqlalchemy import func
    return func.count(column)
