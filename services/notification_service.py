import logging
import os
import socket
import uuid
from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from models import (
    db, NativePendingNotification, NativeNotificationConfig, 
    NativeProject, NativeTestImport, NativeProjectMember,
    NativeProjectTeam, NativeTeamMember, NativeUserNotificationPref
)
from services.email_service import send_scan_notification

logger = logging.getLogger(__name__)

NEW_OR_CLOSED_WINDOW_SECONDS = 3600


def _naive_utc(value):
    """Naive UTC, so stored and supplied timestamps are comparable."""
    if value is None:
        return None
    if getattr(value, 'tzinfo', None) is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


# How long a claim on a pending notification is good for. Long enough for a
# slow SMTP call, short enough that a worker that died holding one has its work
# picked up on the next tick rather than never.
NOTIFICATION_LEASE_SECONDS = 300


def _claim_pending_notification(pending_id, now, owner=None, lease_seconds=NOTIFICATION_LEASE_SECONDS):
    """Take a LEASE on a pending notification. Returns the owner, or None.

    Two separate things used to be one flag. This claim set `sent=True` before
    anything was sent, so:

    * a worker that died between claiming and sending left the row marked sent
      and the notification was lost with no trace; and
    * a send that FAILED hit `if sent: pending.sent = True`, which was already
      true — so the failure changed nothing and the row was never retried.

    The claim now writes an owner and an expiry. `sent` is set only by a
    delivery that actually succeeded, and an expired lease is claimable again.
    """
    from datetime import timedelta

    # Rows here are stored naive; a caller passing an aware `now` would compare
    # across an offset and raise on the second claim.
    now = _naive_utc(now)
    owner = owner or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    result = db.session.execute(
        db.update(NativePendingNotification)
        .where(
            NativePendingNotification.id == pending_id,
            NativePendingNotification.sent == False,
            db.or_(NativePendingNotification.claim_expires_at.is_(None),
                   NativePendingNotification.claim_expires_at <= now),
        )
        .values(claim_owner=owner, claim_expires_at=now + timedelta(seconds=lease_seconds),
                batch_version=NativePendingNotification.batch_version + 1,
                # Freezes membership permanently. Releasing the lease later so
                # an outstanding channel can be retried must NOT reopen the
                # batch: a partially delivered batch whose email already went
                # out would otherwise absorb an import the email will never
                # mention, while the chat retry sends a larger snapshot than the
                # email did.
                first_claimed_at=db.func.coalesce(
                    NativePendingNotification.first_claimed_at, now))
    )
    db.session.commit()
    return owner if result.rowcount > 0 else None


def _mark_notification_delivered(pending_id, owner, now):
    """`sent=True` for a delivery that actually happened. Guarded on the lease."""
    result = db.session.execute(
        db.update(NativePendingNotification)
        .where(NativePendingNotification.id == pending_id,
               NativePendingNotification.sent == False,
               NativePendingNotification.claim_owner == owner)
        .values(sent=True, sent_at=_naive_utc(now), claim_owner=None,
                claim_expires_at=None, last_error=None)
    )
    db.session.commit()
    return result.rowcount == 1


def _release_pending_notification(pending_id, owner, error=None):
    """Hand the obligation back so it is retried, recording why."""
    result = db.session.execute(
        db.update(NativePendingNotification)
        .where(NativePendingNotification.id == pending_id,
               NativePendingNotification.claim_owner == owner)
        .values(claim_owner=None, claim_expires_at=None,
                attempts=NativePendingNotification.attempts + 1,
                last_error=(str(error)[:2000] if error else None))
    )
    db.session.commit()
    return result.rowcount == 1


#: Bounded retry per destination: the wait before each retry. A channel that
#: has failed DELIVERY_MAX_ATTEMPTS times needs a person, not more traffic.
DELIVERY_BACKOFF_SECONDS = (60, 300, 1800)
#: The first attempt and one retry after each wait. It was the number of waits,
#: so the third failure dead-lettered and the 1800-second wait never happened
#: (OPS-02).
DELIVERY_MAX_ATTEMPTS = len(DELIVERY_BACKOFF_SECONDS) + 1

CHANNEL_EMAIL = 'email'
CHANNEL_SLACK = 'slack'
CHANNEL_TEAMS = 'teams'


def _delivery_row(session, pending_id, channel):
    """This destination's persistent delivery state, created on first sight.

    Insert-then-recover rather than query-then-insert: two workers reaching the
    same channel at once would otherwise both see nothing and both insert,
    and the unique constraint would break whichever transaction lost.
    """
    from models.native import NativePendingNotificationDelivery

    row = (session.query(NativePendingNotificationDelivery)
           .filter_by(pending_notification_id=pending_id, channel=channel).first())
    if row is not None:
        return row

    # Not a savepoint. `begin_nested()` on a session with no explicit outer
    # transaction autobegins one, and releasing the savepoint then COMMITS the
    # insert — the row escapes the caller's transaction before the caller has
    # decided anything. The unique constraint already states the rule, so let
    # the database enforce it: an existing row means someone else got there
    # first, which is exactly the outcome we want.
    from sqlalchemy.dialects.postgresql import insert as _insert
    session.execute(
        _insert(NativePendingNotificationDelivery).values(
            pending_notification_id=pending_id, channel=channel,
            status=NativePendingNotificationDelivery.STATUS_PENDING,
            created_at=_naive_utc(datetime.now(timezone.utc)),
        ).on_conflict_do_nothing(
            index_elements=['pending_notification_id', 'channel']))
    return (session.query(NativePendingNotificationDelivery)
            .filter_by(pending_notification_id=pending_id, channel=channel).first())


def _delivery_due(row, now):
    """Should this destination be attempted on this tick?"""
    from models.native import NativePendingNotificationDelivery as D
    if row is None or row.status in D.SETTLED_STATUSES:
        return False
    if row.next_attempt_at is None:
        return True
    return _naive_utc(row.next_attempt_at) <= _naive_utc(now)


def _authorization_now():
    """The CURRENT time, for deciding whether a lease is still valid.

    Deliberately not the caller's `now`. `process_pending_notifications` takes
    one timestamp at the top of the batch and carries it through the claim, the
    outbound sends and every delivery write — so a batch that spends twenty
    minutes talking to mail and chat servers was still comparing lease expiry
    against the moment it started, and a lease that had genuinely run out looked
    valid. Recording WHEN something happened and deciding WHETHER it is still
    allowed are different questions; only the second one needs the clock to be
    honest. Patch this for tests.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _holds_lease(session, pending_id, owner):
    """Is `owner` still the worker that holds this batch's lease?

    Channel results were written straight through the ORM with no ownership
    check, and only the parent's `sent` ACK was guarded. A worker whose lease had
    been taken over could still land a late success or failure on the new
    worker's channel row — and refusing its parent ACK afterwards does not undo a
    channel state that is already committed.

    `owner=None` means an administrative or direct write with no lease to check.
    """
    if not owner:
        return True
    return session.query(NativePendingNotification.id).filter(
        NativePendingNotification.id == pending_id,
        NativePendingNotification.claim_owner == owner,
        NativePendingNotification.claim_expires_at.isnot(None),
        NativePendingNotification.claim_expires_at > _authorization_now(),
    ).first() is not None


def _hold_parent_claim(session, pending_id, owner,
                       lease_seconds=None):
    """Take the BATCH row's lock, then keep it until the caller commits.

    An EXISTS subquery inside the child's UPDATE reads the parent; it does not
    lock it. Two statements touching two different rows are free to proceed at
    once, so a reclaim of the parent and a late write to a child can both
    succeed and each can be individually consistent with what it read.

    This is an UPDATE of the PARENT row, so it takes that row's lock — the same
    row and the same lock a competing `_claim_pending_notification` has to take.
    Whoever gets there first wins, and the loser waits for the commit rather
    than proceeding on a snapshot. Holding it through the child write is what
    makes the pair one decision. It also re-stamps the lease, so a batch that
    spent a long time in outbound I/O does not have the lease lapse between the
    check and the write.

    Returns False when the caller no longer holds a live lease. Nothing is
    committed here: the caller's transaction is what holds the lock.
    """
    from models import db as _db
    now = _authorization_now()
    lease = lease_seconds or NOTIFICATION_LEASE_SECONDS
    result = session.execute(
        _db.update(NativePendingNotification)
        .where(NativePendingNotification.id == pending_id,
               NativePendingNotification.claim_owner == owner,
               NativePendingNotification.claim_expires_at.isnot(None),
               NativePendingNotification.claim_expires_at > now)
        .values(claim_expires_at=now + timedelta(seconds=lease)),
        execution_options={'synchronize_session': False})
    return result.rowcount == 1


def _fenced_delivery_write(session, row, values, owner, now):
    """Apply `values` to ONE delivery row, or apply nothing at all.

    `_holds_lease` is a SELECT. Reading that the lease is ours and then writing
    the row through the ORM are two statements, and the batch can be reclaimed
    between them: the pre-check passes, the new worker takes over, and the old
    worker's UPDATE still lands on the new owner's delivery row. Checking again
    afterwards does not help — the write is already there.

    So ownership is part of the write. The UPDATE carries the ownership test in
    its own WHERE clause and we believe the rowcount, not an earlier read. A
    lease that has *expired* is not authority either, so the parent's
    `claim_expires_at` is tested in the same predicate: an old worker that comes
    back after its lease ran out writes nothing, even if nobody has reclaimed
    the batch yet.

    `owner=None` is an administrative or direct write with no lease to fence.
    """
    from models.native import NativePendingNotificationDelivery as D

    if owner and not _hold_parent_claim(session, row.pending_notification_id, owner):
        logger.warning("Notification delivery: refusing a stale %s write for pending #%s "
                       "(the batch lease is no longer held by %s).", row.channel,
                       row.pending_notification_id, owner)
        return None

    stmt = db.update(D).where(D.id == row.id)
    if owner:
        # Belt and braces. The parent hold above is what serialises us against a
        # concurrent reclaim; this repeats the condition in the child's own
        # WHERE so the two rows can never disagree about who wrote this.
        stmt = stmt.where(db.exists().where(db.and_(
            NativePendingNotification.id == row.pending_notification_id,
            NativePendingNotification.claim_owner == owner,
            NativePendingNotification.claim_expires_at.isnot(None),
            NativePendingNotification.claim_expires_at > _authorization_now(),
        )))
    result = session.execute(stmt.values(**values),
                             execution_options={'synchronize_session': False})
    if result.rowcount != 1:
        logger.warning("Notification delivery: refusing a stale %s write for pending #%s "
                       "(lease no longer held by %s).", row.channel,
                       row.pending_notification_id, owner)
        return None
    # The row in the identity map still holds the pre-UPDATE values.
    session.expire(row)
    return row


def _settle_delivery(session, row, status, now, error=None, owner=None):
    """Record what happened to ONE destination, and nothing about the others.

    Returns the row, or None when `owner` no longer holds the batch's lease —
    a stale result changes nothing.
    """
    from models.native import NativePendingNotificationDelivery as D

    if not _holds_lease(session, row.pending_notification_id, owner):
        logger.warning("Notification delivery: refusing a stale %s result for pending #%s "
                       "(lease no longer held by %s).", row.channel,
                       row.pending_notification_id, owner)
        return None

    values = {
        'status': status,
        'updated_at': _naive_utc(now),
        'last_error': (str(error)[:2000] if error else None),
    }
    if status == D.STATUS_DELIVERED:
        values['delivered_at'] = _naive_utc(now)
        values['next_attempt_at'] = None
    return _fenced_delivery_write(session, row, values, owner, now)


def _fail_delivery(session, row, now, error=None, owner=None):
    """Count one failed attempt for this destination, with bounded backoff.

    Returns the row, or None when the lease has moved on — see _settle_delivery.
    """
    from models.native import NativePendingNotificationDelivery as D

    if not _holds_lease(session, row.pending_notification_id, owner):
        logger.warning("Notification delivery: refusing a stale %s failure for pending #%s "
                       "(lease no longer held by %s).", row.channel,
                       row.pending_notification_id, owner)
        return None

    attempts = (row.attempts or 0) + 1
    values = {
        'attempts': attempts,
        'last_error': (str(error)[:2000] if error else None),
        'updated_at': _naive_utc(now),
    }
    if attempts >= DELIVERY_MAX_ATTEMPTS:
        values['status'] = D.STATUS_DEAD_LETTER
        values['next_attempt_at'] = None
    else:
        values['status'] = D.STATUS_FAILED
        delay = DELIVERY_BACKOFF_SECONDS[min(attempts - 1, len(DELIVERY_BACKOFF_SECONDS) - 1)]
        values['next_attempt_at'] = _naive_utc(now) + timedelta(seconds=delay)
    written = _fenced_delivery_write(session, row, values, owner, now)
    if written is not None and values['status'] == D.STATUS_DEAD_LETTER:
        logger.error("Notification delivery dead-lettered: pending #%s channel %s after %s "
                     "attempts (%s)", row.pending_notification_id, row.channel,
                     attempts, error)
    return written


def _all_deliveries_settled(session, pending_id):
    from models.native import NativePendingNotificationDelivery as D
    rows = (session.query(D)
            .filter(D.pending_notification_id == pending_id).all())
    return bool(rows) and all(r.status in D.SETTLED_STATUSES for r in rows)


def _settle_every_channel(session, pending_id, now, reason, owner=None):
    """Nothing to deliver anywhere. Settle as SKIPPED, not as delivered.

    "There were no recipients" and "the email went out" are different facts and
    were both being recorded as delivered.

    `owner` is not optional in practice: these are the worker's own paths — no
    product, no scan detail, no destination — and a skipped result is a terminal
    state like any other. Calling them without the lease left the real worker
    routes writing terminal state with no fencing at all, which is the same hole
    the success and failure paths had.

    Every destination that already has a row is settled, not only email: a batch
    whose chat row exists but whose recipients have gone away must not be left
    with one channel pending forever.
    """
    from models.native import NativePendingNotificationDelivery as D
    rows = list(session.query(D).filter(D.pending_notification_id == pending_id).all())
    if not any(r.channel == CHANNEL_EMAIL for r in rows):
        created = _delivery_row(session, pending_id, CHANNEL_EMAIL)
        if created is not None:
            rows.append(created)
    for row in rows:
        if row.status not in D.SETTLED_STATUSES:
            _settle_delivery(session, row, D.STATUS_SKIPPED, now, error=reason, owner=owner)
    session.commit()


def _join_open_window(db_session, pending, test_import_id):
    """Attach an import to a window, but only while that window is still open.

    The membership row and the "is this window still unclaimed" check have to
    settle together, or an import can be attached to a batch a worker has
    already snapshotted. The conditional UPDATE below repeats the full
    eligibility predicate and bumps `batch_version`; a rowcount of 0 means the
    window was claimed in between, and the membership is rolled back.
    """
    savepoint = db_session.begin_nested()
    try:
        _link_import(db_session, pending.id, test_import_id)
        db_session.flush()
        result = db_session.execute(
            db.update(NativePendingNotification)
            .where(NativePendingNotification.id == pending.id,
                   NativePendingNotification.sent == False,
                   NativePendingNotification.claim_owner.is_(None),
                   NativePendingNotification.first_claimed_at.is_(None),
                   NativePendingNotification.batch_version == pending.batch_version)
            .values(batch_version=NativePendingNotification.batch_version + 1)
        )
        if result.rowcount != 1:
            savepoint.rollback()
            return False
        savepoint.commit()
        return True
    except Exception:
        savepoint.rollback()
        raise


def _link_import(db_session, pending_id, test_import_id):
    """Record one import as a member of a batching window, idempotently.

    Staged into the caller's transaction. A duplicate is not an error — the same
    import being scheduled twice should leave one membership, not fail the
    import that triggered it.
    """
    from models.native import NativePendingNotificationImport

    exists = (db_session.query(NativePendingNotificationImport.id)
              .filter_by(pending_notification_id=pending_id, test_import_id=test_import_id)
              .first())
    if exists:
        return False
    db_session.add(NativePendingNotificationImport(
        pending_notification_id=pending_id, test_import_id=test_import_id))
    return True


class NotificationService:
    @staticmethod
    def schedule_scan_notification(db_session: Session, product_id: int, test_import_id: int):
        """
        Schedules a scan notification by recording it in NativePendingNotification
        implementing a 15-second batching window.
        """
        try:
            # Check if notification config disables scans
            config = db_session.query(NativeNotificationConfig).filter_by(product_id=product_id).first()
            if config and not config.scan_notifications_enabled:
                logger.info(f"Scan notifications disabled for product ID {product_id}. Skipping.")
                return

            # Only an OPEN window may be joined. A window a worker has already
            # claimed has had its membership snapshotted; attaching an import to
            # it means the delivery of somebody else's batch marks this import
            # sent although it was never in anything that was sent.
            pending = db_session.query(NativePendingNotification).filter(
                NativePendingNotification.product_id == product_id,
                NativePendingNotification.sent == False,
                NativePendingNotification.claim_owner.is_(None),
                # Never claimed, not merely "not claimed right now". "Open" and
                # "released for a channel retry" are different states and only
                # the first may take new members.
                NativePendingNotification.first_claimed_at.is_(None),
            ).first()

            if pending is not None and not _join_open_window(
                    db_session, pending, test_import_id):
                # The worker claimed it between the read and the write. Fall
                # through and open a new window rather than joining a batch that
                # is already in flight.
                logger.info("Pending notification %s was claimed while test_import %s was being "
                            "batched; opening a new window instead.", pending.id, test_import_id)
                pending = None

            if pending is not None:
                # Batch into the existing window by INSERTING a row rather than
                # rewriting a JSON list. Two concurrent imports both read that
                # list, both appended their own id and both wrote it back — last
                # write won and the other import silently disappeared from the
                # notification. Rows cannot overwrite each other, and the unique
                # constraint makes a repeat harmless.
                logger.info(f"Batched test_import {test_import_id} into existing pending notification {pending.id} for product {product_id}.")
            else:
                # Create new 15-second batch window
                now = datetime.now(timezone.utc)
                scheduled_send = now + timedelta(seconds=15)
                
                pending = NativePendingNotification(
                    product_id=product_id,
                    first_import_at=now,
                    scheduled_send_at=scheduled_send,
                    sent=False
                )
                db_session.add(pending)
                db_session.flush()
                _link_import(db_session, pending.id, test_import_id)
                logger.info(f"Created new pending notification for product {product_id}. Scheduled at {scheduled_send}.")
            
            db_session.commit()
        except Exception as e:
            db_session.rollback()
            logger.error(f"Failed to schedule scan notification: {e}")

    @staticmethod
    def _due_batches(now):
        """Unsent batches whose window has closed, minus those waiting out a delivery backoff.

        A batch whose every outstanding destination has `next_attempt_at` in the
        future has nothing to do until then. The query used to ignore it, so the
        batch was claimed, its scan details redone, and released
        again every 5 seconds for the whole backoff (OPS-02). A batch with no
        delivery row yet, or with every row settled but `sent` not yet written,
        is still due.
        """
        from models.native import NativePendingNotificationDelivery as D
        outstanding = db.and_(D.pending_notification_id == NativePendingNotification.id,
                              D.status.notin_(D.SETTLED_STATUSES))
        due_now = db.and_(outstanding, db.or_(D.next_attempt_at.is_(None),
                                              D.next_attempt_at <= _naive_utc(now)))
        return db.session.query(NativePendingNotification).filter(
            NativePendingNotification.sent == False,
            NativePendingNotification.scheduled_send_at <= now,
            db.or_(~db.exists().where(outstanding), db.exists().where(due_now)),
        ).all()

    @staticmethod
    def process_pending_notifications(app):
        """
        Finds scheduled notifications that are ready to be sent and delivers them.
        Designed to be triggered periodically by APScheduler.

        Returns how many batches this call took, so the scheduled job records a
        run only when it had work (job_health_service.HEARTBEAT_JOBS).
        """
        handled = 0
        with app.app_context():
            now = datetime.now(timezone.utc)
            try:
                candidates = NotificationService._due_batches(now)

                if not candidates:
                    return handled

                # Claim each record atomically (UPDATE...WHERE sent=False,
                # checked one row at a time) before doing any work on it. The
                # old code queried sent=False and only flipped it to True in
                # one big commit at the end of the whole loop — if this job
                # ran on two schedulers at once (e.g. two pods briefly
                # overlapping during a rollover), both would read the same
                # unsent rows and both would send, since neither had committed
                # yet by the time the other read.
                claims = {}
                for c in candidates:
                    owner = _claim_pending_notification(c.id, now)
                    if owner:
                        claims[c.id] = owner
                pending_records = [c for c in candidates if c.id in claims]

                if not pending_records:
                    return handled
                handled = len(pending_records)

                logger.info(f"Processing {len(pending_records)} pending scan notifications.")

                # The out-of-development policy is applied by the SLA digest
                # and by nothing else, so a project nobody is developing kept
                # receiving scan mail. One policy, one meaning, every consumer.
                try:
                    from services.scope_service import out_of_development_product_ids
                    ood_ids = out_of_development_product_ids()
                except Exception:
                    # A policy lookup that fails says nothing about whether this
                    # product is out of development, and silence is a worse
                    # default than an extra email.
                    ood_ids = set()

                for pending in pending_records:
                    product_id = pending.product_id
                    product = db.session.query(NativeProject).get(product_id)

                    if not product:
                        logger.warning(f"Pending notification for non-existent product {product_id}. Skipping.")
                        # Nothing to deliver is a settled outcome, not a failed
                        # one: retrying would never produce a different result.
                        # It is SKIPPED, not delivered — "there was nothing to
                        # send" and "it went out" are different facts.
                        _settle_every_channel(db.session, pending.id, now,
                                              'the product no longer exists',
                                              owner=claims[pending.id])
                        _mark_notification_delivered(pending.id, claims[pending.id], now)
                        continue

                    # Gather Scan List from Test Imports
                    scan_list = NotificationService._gather_scan_details(db.session, pending.test_import_ids, product_id)

                    # Out-of-development suppresses the NOTIFICATION, and only
                    # the notification. The policy exists to stop nagging a
                    # project nobody is developing; it says nothing about
                    # whether a tracker issue should be open, which is why the
                    # issue syncs are staged by the import itself (ISSUE-EVENTS-01
                    # A), not here. Applying it to both would silence the mail
                    # and corrupt the tracker.
                    if product_id in ood_ids:
                        logger.info("Product %s is out of development; settling its scan "
                                    "notification without sending.", product_id)
                        _settle_every_channel(db.session, pending.id, now,
                                              'the product is out of development',
                                              owner=claims[pending.id])
                        _mark_notification_delivered(pending.id, claims[pending.id], now)
                        continue

                    if not scan_list:
                        logger.info(f"No valid scan details found for pending notification {pending.id}. Skipping.")
                        _settle_every_channel(db.session, pending.id, now,
                                              'no scan details to report',
                                              owner=claims[pending.id])
                        _mark_notification_delivered(pending.id, claims[pending.id], now)
                        continue

                    # AI triage is now dispatched directly from
                    # services/import_service.py at import time (every
                    # Critical/High/Medium new finding, no minimum batch
                    # size) — this used to also trigger it here, narrower
                    # (Critical/High only, >=3 count) and later (this job
                    # runs on a delay), which would have double-reviewed the
                    # same findings.

                    # Resolve recipients
                    recipients = NotificationService._resolve_recipients(db.session, product)

                    if not recipients:
                        logger.info(f"No recipients resolved for product {product.name} (ID: {product_id}). Skipping email.")
                        # The EMAIL has nowhere to go. That says nothing about
                        # the chat webhooks, which used to be skipped along with
                        # it because one flag covered every destination.
                        email_row = _delivery_row(db.session, pending.id, CHANNEL_EMAIL)
                        if email_row is not None and not email_row.is_settled:
                            from models.native import NativePendingNotificationDelivery as _D
                            _settle_delivery(db.session, email_row, _D.STATUS_SKIPPED, now,
                                             error='no recipients resolved',
                                             owner=claims[pending.id])
                        db.session.commit()
                        recipients = []

                    # Each destination is delivered, retried and settled on its
                    # own. One `sent` flag covered them all, so an email that
                    # went out alongside a chat webhook that failed still marked
                    # the whole thing sent and the chat retry was lost — while
                    # the reverse replayed the chat message every tick. The chat
                    # sender's own False return was not recorded at all.
                    from models.native import NativePendingNotificationDelivery as _D
                    no_fix_accepted = NotificationService._gather_no_fix_accepted(db.session, pending.test_import_ids)
                    config = db.session.query(NativeNotificationConfig).filter_by(product_id=product_id).first()

                    destinations = []
                    if recipients:
                        destinations.append((
                            CHANNEL_EMAIL,
                            lambda: send_scan_notification(recipients, product_id, product.name,
                                                           scan_list, no_fix_accepted=no_fix_accepted),
                        ))
                    if config and config.channels_enabled:
                        from services.chat_notification_service import (page_link, scan_import_message,
                                                                         send_slack_notification,
                                                                         send_teams_notification)
                        title, msg = scan_import_message(product.name, len(scan_list))
                        link = page_link('project', product_id)
                        for channel, url, send in (
                            (CHANNEL_SLACK, config.slack_webhook_url, send_slack_notification),
                            (CHANNEL_TEAMS, config.teams_webhook_url, send_teams_notification),
                        ):
                            if not url:
                                continue
                            destinations.append(
                                (channel, (lambda u=url, f=send: f(u, title, msg, link=link))))

                    if not destinations:
                        _settle_every_channel(db.session, pending.id, now,
                                              'no destination is configured',
                                              owner=claims[pending.id])

                    for channel, send in destinations:
                        row = _delivery_row(db.session, pending.id, channel)
                        if not _delivery_due(row, now):
                            # Already delivered, already dead-lettered, or still
                            # in backoff. A destination that succeeded is never
                            # sent again just because a sibling failed.
                            continue
                        try:
                            ok = send()
                            error = None if ok else f'{channel} sender reported failure'
                        except Exception as exc:
                            ok, error = False, exc
                            logger.error("Pending notification %s: %s send raised: %s",
                                         pending.id, channel, exc)
                        # Guarded on the lease this worker was given. Without
                        # it, a worker whose lease had been taken over could
                        # still land a late result on the new worker's row.
                        if ok:
                            written = _settle_delivery(db.session, row, _D.STATUS_DELIVERED,
                                                       now, owner=claims[pending.id])
                            if written is not None:
                                logger.info("Pending notification %s: %s delivered.",
                                            pending.id, channel)
                        else:
                            written = _fail_delivery(db.session, row, now, error=error,
                                                     owner=claims[pending.id])
                        db.session.commit()
                        if written is None:
                            # The lease moved on mid-batch; everything after this
                            # belongs to whoever holds it now.
                            break

                    if _all_deliveries_settled(db.session, pending.id):
                        # Every destination has reached a terminal state — some
                        # may have been dead-lettered, which is still settled and
                        # visible, not silently successful.
                        _mark_notification_delivered(pending.id, claims[pending.id], now)
                        logger.info("Pending notification %s settled for product %s.",
                                    pending.id, product.name)
                    else:
                        # Hand the lease back so the next tick retries only the
                        # destinations that are still outstanding.
                        _release_pending_notification(
                            pending.id, claims[pending.id],
                            error='one or more destinations are still outstanding')
                        logger.warning("Pending notification %s has outstanding destinations; "
                                       "released for retry.", pending.id)

                db.session.commit()
            except Exception as e:
                db.session.rollback()
                logger.error(f"Failed to process pending notifications: {e}")
        return handled

    @staticmethod
    def _iter_recipients(db_session: Session, product):
        """Yield scan e-mail recipient dicts in resolution order (before deduplication).

        Single source of truth shared by `_resolve_recipients` (which consumes all
        candidates to deduplicate by email and merge dual PM/TC roles) and
        `has_recipients` (which stops at the first resolved recipient). Read-only.
        """
        # 1. Resolve Product Manager and Technical Contact from product itself. (These are n_app_user rows, which carry
        # no role; a deactivated person among them, or among the extra addresses, is dropped by the sender,
        # `email_service._send_by_locale`.)
        if getattr(product, 'product_manager', None) and product.product_manager.email:
            pm = product.product_manager
            name = f"{pm.first_name or ''} {pm.last_name or ''}".strip() or pm.username or pm.email.split('@')[0]
            yield {
                'name': name,
                'email': pm.email,
                'role': 'Product Manager',
            }

        if getattr(product, 'technical_contact', None) and product.technical_contact.email:
            tc = product.technical_contact
            name = f"{tc.first_name or ''} {tc.last_name or ''}".strip() or tc.username or tc.email.split('@')[0]
            yield {
                'name': name,
                'email': tc.email,
                'role': 'Technical Contact',
            }

        # 2. Resolve product & product-type members and teams (direct + team grants)
        from services.access_service import get_all_grantees_for_product
        for user_id, level in get_all_grantees_for_product(product.id):
            user = NotificationService._get_user_details(db_session, user_id)
            if user and NotificationService._is_notified(db_session, user_id, product.id):
                yield {
                    'name': user['name'],
                    'email': user['email'],
                    'role': f"Product {level.capitalize()}",
                }

        # 3. Collect extra recipients from NativeNotificationConfig
        config = db_session.query(NativeNotificationConfig).filter_by(product_id=product.id).first()
        if config and config.extra_recipients:
            for email in config.extra_recipients:
                if email and '@' in email:
                    yield {
                        'name': email.split('@')[0],
                        'email': email,
                        'role': 'Extra Recipient',
                    }

    @staticmethod
    def _resolve_recipients(db_session: Session, product):
        """
        Resolves email recipients based on Product Manager/Technical Contact,
        Product/ProductType members and teams, and extra recipients, filtered
        by each user's notification preference.
        """
        # Use a dictionary mapping email -> {name, email, role} to prevent duplicate sends
        recipients_dict = {}
        for entry in NotificationService._iter_recipients(db_session, product):
            email = entry['email']
            existing = recipients_dict.get(email)
            if entry['role'] == 'Technical Contact' and existing and existing['role'] == 'Product Manager':
                recipients_dict[email] = {**entry, 'role': 'Product Manager & Technical Contact'}
            elif entry['role'] == 'Extra Recipient' and existing is not None:
                continue
            else:
                recipients_dict[email] = entry
        return list(recipients_dict.values())

    @staticmethod
    def has_recipients(db_session: Session, product) -> bool:
        """Whether `product` resolves to at least one scan e-mail recipient (RUNSCAN-05).

        Reuses the exact resolution rules of `_resolve_recipients` via `_iter_recipients`
        without side effects, stopping at the first resolved recipient. Accepts a
        `NativeProject` or an integer project id; returns False when missing.
        """
        if product is None:
            return False
        if isinstance(product, int):
            product = db_session.get(NativeProject, product)
            if product is None:
                return False
        return next(NotificationService._iter_recipients(db_session, product), None) is not None

    @staticmethod
    def _get_user_details(db_session: Session, user_id: str):
        """Resolves user email and name from the dashboard User model by user_id/Keycloak ID."""
        from models import User
        user = db_session.get(User, user_id)
        # ACCESS-R2: a deactivated account keeps its grant rows but gets no mail.
        from services.access_service import is_deactivated
        if user and user.email and not is_deactivated(user):
            return {'name': user.name or user.email.split('@')[0], 'email': user.email}
        return None

    @staticmethod
    def _is_notified(db_session: Session, user_id: str, product_id: int) -> bool:
        """Checks NativeUserNotificationPref to see if the user opted out."""
        # Project-specific row wins over the global default (product_id IS NULL); read both in one SELECT.
        prefs = db_session.query(NativeUserNotificationPref).filter(
            NativeUserNotificationPref.user_id == user_id,
            db.or_(
                NativeUserNotificationPref.product_id == product_id,
                NativeUserNotificationPref.product_id.is_(None),
            ),
        ).all()
        pref = next((p for p in prefs if p.product_id == product_id), None) or (prefs[0] if prefs else None)

        if pref:
            if pref.level == 'disabled':
                return False
            if pref.level == 'custom':
                return pref.custom_scan
        return True

    @staticmethod
    def _tool_severity_stats(db_session: Session, product_id: int, scan_tool_id) -> dict:
        """Active/critical/high counts for THIS scan's tool across the product
        (all tests this tool has ever run for it, not just this one import).

        Reverted from a product-wide total (identical number repeated under
        every tool's block, e.g. Trivy and Dependency Check both showing the
        same "Total Active") back to per-tool — the product-wide version read
        as wrong even though it was technically correct, since two blocks in
        the same email showing the same number looks like a bug."""
        from models import NativeFinding, NativeTest, NativeEnvironment, NativeEngagement
        from services.findings_service import FindingsService
        query = db_session.query(NativeFinding.severity)\
            .join(NativeTest).join(NativeEnvironment)\
            .filter(NativeEnvironment.product_id == product_id, FindingsService._robust_active_filter())
        if scan_tool_id:
            query = query.filter(NativeTest.scan_tool_id == scan_tool_id)
        severities = [row[0] for row in query.all()]
        return {
            'active': len(severities),
            'critical': sum(1 for s in severities if s == 'Critical'),
            'high': sum(1 for s in severities if s == 'High'),
        }

    #: Severity order, lowest first. The configured threshold names the lowest
    #: severity a product wants to hear about.
    SEVERITY_ORDER = ('info', 'low', 'medium', 'high', 'critical')

    @staticmethod
    def _severities_at_or_above(threshold):
        """The severities a product's configured threshold admits.

        `threshold_severity` has existed as a column, a five-option select and a
        validated form field since it was added, with a route test covering the
        form — and no sender has ever read it. A "Critical only" product kept
        receiving High; a "Low & Higher" product never received Low, because the
        email is hardcoded to Critical/High. A setting nobody reads is not a
        preference, it is decoration.

        An unrecognised value admits everything: refusing to notify because a
        configuration string is unfamiliar would turn a typo into silence.
        """
        order = NotificationService.SEVERITY_ORDER
        text = str(threshold or '').strip().lower()
        if not text or text not in order:
            # No threshold configured, or one we do not recognise. Both mean
            # "nothing was chosen here" — the caller keeps its own default.
            # These are NOT the same as an explicit 'info', which is a choice
            # and means every severity.
            return None
        floor = order.index(text)
        return {name.capitalize() for name in order[floor:]}

    #: Severities the scan EMAIL lists in its "new" and "closed" sections. A
    #: presentation choice about one channel — never a filter on which findings
    #: the other consumers get to hear about.
    EMAIL_LISTED_SEVERITIES = ('Critical', 'High')

    @staticmethod
    def _observed_findings(db_session: Session, test_import_id: int):
        """What this import actually did, from the observation ledger.

        Returns (new, closed, reactivated) lists of NativeFinding.

        The old version asked a different question and got a different answer.
        It read every finding attached to the import's TEST and then guessed
        which ones this import had touched from timestamp proximity —
        `abs(created - imported) < 900s`. Two consequences:

        * a reimport opens a NEW test, so the findings it CLOSED belong to the
          previous one and the `test_id` filter never saw them. The closed list
          of a reimport was empty by construction.
        * proximity is not causation: a finding created in the same minute for
          an unrelated reason counted as this import's own.

        Task 07 built the ledger that answers this exactly —
        `n_finding_observation.outcome` is the importer's own record of what it
        did to each finding, written at the time it did it. This reads that
        instead of reconstructing it.

        `new` leaves out a finding that is a false positive now. A result the
        scanner reported suppressed is created and closed by the same import
        (PARSE-08), and it was announced as new although nobody has anything
        to do about it. The ledger still says `new` and `findings_new` still
        counts it: both say what the import saw.
        """
        from models.native import NativeFinding, NativeFindingObservation

        rows = (
            db_session.query(NativeFindingObservation.outcome, NativeFinding)
            .join(NativeFinding, NativeFinding.id == NativeFindingObservation.finding_id)
            .filter(NativeFindingObservation.test_import_id == test_import_id)
            .all()
        )
        new, closed, reactivated = [], [], []
        for outcome, finding in rows:
            if outcome == 'new':
                if finding.false_p:
                    continue
                new.append(finding)
            elif outcome == 'closed':
                closed.append(finding)
            elif outcome == 'reactivated':
                reactivated.append(finding)
        return new, closed, reactivated

    @staticmethod
    def _gather_scan_details(db_session: Session, test_import_ids: list, product_id: int) -> list:
        """Convert NativeTestImport IDs into scan aggregate details.

        Returns, per scan, the full observed sets under `all_new` /
        `all_closed` / `all_reactivated` AND the email's display subset under
        `findings` / `closed_findings`. Consumers that are not the email read
        the full sets: which findings exist is a fact about the import, while
        which ones an email lists is a choice about that email.
        """
        from models import NativeFinding, NativeTest
        from utils.helpers import to_utc_aware
        scan_list = []

        if not test_import_ids:
            return scan_list

        config = db_session.query(NativeNotificationConfig).filter_by(
            product_id=product_id).first()
        admitted = NotificationService._severities_at_or_above(
            getattr(config, 'threshold_severity', None))

        for imp_id in test_import_ids:
            imp = db_session.query(NativeTestImport).get(imp_id)
            if not imp or not imp.test:
                continue

            test = imp.test
            tool_name = test.scan_tool.name if test.scan_tool else 'Unknown'
            imp_created = to_utc_aware(imp.created)

            observed_new, observed_closed, observed_reactivated = (
                NotificationService._observed_findings(db_session, imp.id))

            def _brief(f):
                return {'id': f.id, 'title': f.title, 'severity': f.severity}

            all_new = [dict(_brief(f), description=f.description, cve=f.cve)
                       for f in observed_new]
            all_closed = [_brief(f) for f in observed_closed]
            all_reactivated = [_brief(f) for f in observed_reactivated]

            # A configured threshold REPLACES the default display list; it does
            # not intersect with it. An intersection can only ever narrow, so
            # four of the five options in the UI produced identical mail and the
            # select's "Medium & Higher" label promised something the product
            # never received. My own start verification wrote this problem in
            # both directions and I closed only the narrowing half.
            # No threshold, or one we do not recognise, keeps the default.
            listed = (set(admitted) if admitted is not None
                      else set(NotificationService.EMAIL_LISTED_SEVERITIES))
            new_finding_dicts = [d for d in all_new if d['severity'] in listed]
            closed_finding_dicts = [d for d in all_closed if d['severity'] in listed]

            # 'active'/'critical'/'high' are per-tool (see _tool_severity_stats);
            # 'new'/'closed'/etc. are this specific import's own deltas.
            tool_stats = NotificationService._tool_severity_stats(db_session, product_id, test.scan_tool_id)
            stats = {
                **tool_stats,
                'new': imp.findings_new or 0,
                'closed': imp.findings_closed or 0,
                'reactivated': imp.findings_reactivated or 0,
                'untouched': imp.findings_untouched or 0
            }

            scan_info = {
                'tool': tool_name,
                # Use the import's own timestamp, not test.scan_date — that's a
                # date-only column (no time component), so to_utc_aware() pads it
                # to midnight and the email always showed "00:00". imp_created is
                # a real datetime (when this scan was actually processed).
                'date': imp_created,
                # CI's environment name (e.g. "Development"/"Tag Release").
                # Pre-merge this lived on the separate NativeEngagement
                # row (test.environment.project.name); post-merge (migration 061)
                # it's backfilled directly onto NativeEnvironment.name, and every
                # environment created after the merge has no engagement row at
                # all -- test.environment.name is now the only reliable source.
                'engagement': test.environment.name if test.environment else None,
                'branch': test.branch_tag,
                'build_id': test.build_id
            }

            scan_list.append({
                'scan_info': scan_info,
                'stats': stats,
                # The email's display subset...
                'findings': new_finding_dicts,
                'closed_findings': closed_finding_dicts,
                # ...and what the import actually observed, for every consumer
                # that is not the email. Issue sync used to read
                # `closed_findings` and therefore inherited the email's
                # Critical/High filter: a closed Medium's linked issue was
                # never synced at all.
                'all_new': all_new,
                'all_closed': all_closed,
                'all_reactivated': all_reactivated,
            })

        return scan_list

    @staticmethod
    def _gather_no_fix_accepted(db_session: Session, test_import_ids):
        """
        Gathers findings from NativeNoFixAutoRA (status='active') that were auto-accepted
        during this import window (difference between first_checked_at and NativeTestImport.created
        < NEW_OR_CLOSED_WINDOW_SECONDS).
        """
        from models import NativeNoFixAutoRA, NativeFinding, NativeTestImport
        from utils.helpers import to_utc_aware

        accepted_list = []
        if not test_import_ids:
            return accepted_list

        seen_finding_ids = set()

        for imp_id in test_import_ids:
            imp = db_session.query(NativeTestImport).get(imp_id)
            if not imp or not imp.test:
                continue

            imp_created = to_utc_aware(imp.created)
            if not imp_created:
                continue

            rows = (
                db_session.query(NativeNoFixAutoRA, NativeFinding)
                .join(NativeFinding, NativeNoFixAutoRA.finding_id == NativeFinding.id)
                .filter(
                    NativeFinding.test_id == imp.test_id,
                    NativeNoFixAutoRA.status == 'active'
                )
                .all()
            )

            for ra_row, finding in rows:
                if ra_row.finding_id in seen_finding_ids:
                    continue

                first_checked = to_utc_aware(ra_row.first_checked_at)
                if first_checked and abs((first_checked - imp_created).total_seconds()) < NEW_OR_CLOSED_WINDOW_SECONDS:
                    seen_finding_ids.add(ra_row.finding_id)
                    accepted_list.append({
                        'finding_id': ra_row.finding_id,
                        'title': finding.title if finding else None,
                        'severity': finding.severity if finding else None,
                        'package_name': ra_row.package_name,
                        'ecosystem': ra_row.ecosystem,
                        'installed_version': ra_row.installed_version,
                    })

        return accepted_list
