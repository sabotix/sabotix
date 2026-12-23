"""INTG-09 part D: the inbound webhook path's switches, secrets, counters, queue and dispatch (plan §3.6).

**Two switches (D6).** The installation switch `INTEGRATION_WEBHOOKS_ENABLED` (a registry setting, seeded off; K32 a:
off in this installation until the user decides) and the connection's own `webhook_enabled`. Both on, and a secret
generated, or the endpoint answers 404 -- the same 404 as for an unknown id, so nothing is revealed.

**Secret and id.** `generate_secret` writes a `whsec_` + `secrets.token_urlsafe(32)` secret under the write-only
setting `INTEGRATION_CONNECTION_<id>_WEBHOOK_SECRET` (`connections.store_webhook_secret`) and, the first time, a random
`webhook_public_id` (16 bytes, hex: the id in the URL, never the row's number). The page shows the secret once; a
rotation overwrites it, so the old one stops working at once.

**No deliveries table (D8).** A rejection is a counter and a reason on the connection row (`record_rejection`),
never a row, so a caller cannot grow a table. An accepted delivery is an outbox row with
`event_key = webhook:<connection_id>:<delivery_id>` and `destination = webhook_event`; the outbox's unique
`(event_key, destination)` is the replay protection (`enqueue_hint` answers `duplicate`). The row keeps its status,
attempts and error for 72 hours (`issue_delivery_service.prune_delivered_issue_obligations`).

**A webhook is a hint (D7).** `dispatch_webhook_events` (the minute job `webhook_dispatch`, claimed per run) takes the
queued rows, finds the link the hint names and reads the issue from the tracker (`tracker_poll_service.read_link`,
`tracker_state_source = 'webhook'`, counted against the connection's hourly budget). Nothing in a body is written.
An unlinked issue is `ignored` (no request); a tracker failure goes to the outbox's backoff; a spent budget waits for
the next hour. A push hint starts the scans part E selects (`scan_trigger`), with every switch read again.

Every count is a row written with an atomic UPDATE; nothing lives in process memory (multi-pod).
"""
import logging
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import case, or_

logger = logging.getLogger(__name__)

#: The installation switch (services/setting_registry.py INTEGRATIONS_INBOUND_PAGE).
SETTING_KEY = 'INTEGRATION_WEBHOOKS_ENABLED'
#: The body cap, enforced on the declared length and on the bytes read, before anything is parsed (plan §3.9).
WEBHOOK_MAX_BYTES = 1024 * 1024
#: Flask-Limiter's rule, per remote address and per hook (plan §3.9).
WEBHOOK_LIMIT = '120 per minute'
#: Rows one dispatch run claims at a time, and how long a run takes work (it ends before the next minute's tick).
WEBHOOK_CLAIM_BATCH = 50
WEBHOOK_RUN_BUDGET_SECONDS = 45
#: The outbox destination and event types.
DESTINATION = 'webhook_event'
EVENT_ISSUE = 'webhook_issue'
EVENT_PUSH = 'webhook_push'
AGGREGATE = 'integration_connection'
#: The secret's shape: a prefix a person recognises in a paste, 32 random bytes.
SECRET_PREFIX = 'whsec_'
SECRET_BYTES = 32
PUBLIC_ID_BYTES = 16
#: Jira Data Center's webhook secret support could not be confirmed in its documentation (plan §9 J-DC, §4.3 (4)):
#: until it is checked on a real Data Center, a Jira Data Center connection cannot accept webhooks (D9: an unsigned
#: webhook is Azure DevOps' alone). The verifier is the Cloud one; flipping this flag is the only change needed.
JIRA_DC_SIGNED_WEBHOOKS = False
#: Providers whose deliveries carry no signature (K38 a): offered with a warning.
UNSIGNED_PROVIDERS = frozenset({'azure_devops'})

OUTCOME_QUEUED = 'queued'
OUTCOME_PROCESSED = 'processed'
OUTCOME_IGNORED = 'ignored'
DAY = timedelta(days=1)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _settings(settings=None):
    if settings is not None:
        return settings
    from flask import current_app, has_app_context
    if has_app_context() and current_app.config.get('SETTINGS_SERVICE') is not None:
        return current_app.config['SETTINGS_SERVICE']
    from services.settings_service import SettingsService
    return SettingsService()


# -- the switches -----------------------------------------------------------------------------------------------------

def inbound_enabled(settings=None):
    """The installation switch (D6). Off: the path answers 404 for every hook."""
    try:
        return bool(_settings(settings).get_bool(SETTING_KEY, False))
    except Exception:
        logger.warning("Inbound webhooks: the switch could not be read; treated as off.", exc_info=True)
        return False


def can_accept(connection):
    """(ok, reason) whether this connection may have its webhook switch turned on: a saved connection of a provider
    with a verifier, not a Jira Data Center while its secret support is unconfirmed, with a secret generated."""
    from services.integrations.webhooks.verify import VERIFIERS
    if getattr(connection, 'legacy', False) or connection.id is None:
        return False, 'legacy'
    if connection.provider not in VERIFIERS:
        return False, 'unsupported_provider'
    if connection.provider == 'jira' and connection.edition == 'self_hosted' and not JIRA_DC_SIGNED_WEBHOOKS:
        return False, 'jira_dc_unconfirmed'
    if not connection.webhook_secret_setting_key or not connection.webhook_public_id:
        return False, 'no_secret'
    return True, ''


def accepts(connection):
    """Whether a delivery to this connection's hook is taken (the installation switch aside)."""
    return bool(connection.enabled and connection.webhook_enabled and connection.webhook_public_id
                and connection.webhook_secret_setting_key and can_accept(connection)[0])


def is_unsigned(connection):
    return connection.provider in UNSIGNED_PROVIDERS


# -- the secret and the URL -------------------------------------------------------------------------------------------

def generate_secret(connection, now=None):
    """A new secret for the connection, written write-only (`connections.store_webhook_secret`) and returned once, in
    the caller's transaction; the public id is assigned the first time and kept on a rotation (the URL does not
    change). The caller commits and audits (`***`)."""
    from services.integrations import connections
    secret = SECRET_PREFIX + secrets.token_urlsafe(SECRET_BYTES)
    connections.store_webhook_secret(connection, secret)
    if not connection.webhook_public_id:
        connection.webhook_public_id = secrets.token_hex(PUBLIC_ID_BYTES)
    connection.webhook_secret_rotated_at = now or _now()
    return secret


def webhook_path(connection):
    return f'/integrations/webhooks/{connection.webhook_public_id}' if connection.webhook_public_id else None


def webhook_url(connection, settings=None):
    """The URL to paste into the provider: the dashboard's public address (SET-05, `get_dashboard_url`) and the path."""
    from services.settings_service import get_dashboard_url
    path = webhook_path(connection)
    if path is None:
        return None
    return get_dashboard_url(settings).rstrip('/') + path


def connection_for(public_id):
    """The saved connection behind a public id, or None. A lookup by the unique index; the id is validated first so a
    malformed one never reaches the query."""
    from models import db
    from models.native import NativeIntegrationConnection
    text = str(public_id or '')
    if len(text) != PUBLIC_ID_BYTES * 2 or any(c not in '0123456789abcdef' for c in text):
        return None
    return db.session.query(NativeIntegrationConnection).filter_by(webhook_public_id=text).first()


def short_id(public_id):
    """The first six characters, for the log (plan §3.8)."""
    return str(public_id or '')[:6]


# -- the counters -----------------------------------------------------------------------------------------------------

def _day_start(now):
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def _count(connection_id, now, counter, values):
    """One atomic UPDATE: the day's counters reset when the UTC day changed, `counter` goes up by one, `values` are
    written as they are."""
    from models import db
    from models.native import NativeIntegrationConnection as C
    today = _day_start(now)
    new_day = or_(C.webhook_day_started_at.is_(None), C.webhook_day_started_at < today)
    counters = {}
    for name in ('webhook_day_processed', 'webhook_day_ignored', 'webhook_day_rejected'):
        column = getattr(C, name)
        bump = 1 if name == counter else 0
        counters[name] = case((new_day, bump), else_=column + bump)
    counters['webhook_day_started_at'] = case((new_day, today), else_=C.webhook_day_started_at)
    db.session.execute(db.update(C).where(C.id == connection_id).values(**counters, **values)
                       .execution_options(synchronize_session=False))
    db.session.commit()


def record_rejection(connection, reason, now=None):
    """A refused delivery: the reason and the time on the row, the day's counter up by one; no row of its own (D8)."""
    _count(connection.id, now or _now(), 'webhook_day_rejected',
           {'webhook_rejected_at': now or _now(), 'webhook_rejected_reason': str(reason)[:100]})


def record_delivery(connection, event, outcome, detail=None, now=None):
    """An accepted delivery: `queued` (the endpoint), `processed` or `ignored` (the dispatch, or the endpoint for an
    event that is not read). The last delivery and, for the final outcomes, the day's counter."""
    now = now or _now()
    counter = {'processed': 'webhook_day_processed', 'ignored': 'webhook_day_ignored'}.get(outcome)
    _count(connection.id, now, counter, {
        'webhook_last_at': now, 'webhook_last_event': (str(event)[:60] if event else None),
        'webhook_last_outcome': outcome, 'webhook_last_detail': (str(detail)[:300] if detail else None)})


# -- the queue --------------------------------------------------------------------------------------------------------

def event_key(connection_id, delivery_id):
    return f'webhook:{int(connection_id)}:{delivery_id}'[:200]


def enqueue_hint(connection, event_type, delivery_id, payload, now=None):
    """Queue the hint as an outbox row in a transaction of its own; `queued`, or `duplicate` when this delivery id was
    seen (the outbox's unique `(event_key, destination)` is the replay protection, D8)."""
    from models import db
    from services import outbox_service
    written = outbox_service.enqueue_committed(
        db.engine, event_type=event_type, event_key=event_key(connection.id, delivery_id),
        destinations=(DESTINATION,), payload=payload, aggregate_type=AGGREGATE, aggregate_id=connection.id, now=now)
    return OUTCOME_QUEUED if written else 'duplicate'


# -- the dispatch (the minute job) ------------------------------------------------------------------------------------

@dataclass
class _Counts:
    claimed: int = 0
    processed: int = 0
    ignored: int = 0
    failed: int = 0
    skipped: int = 0
    released: int = 0
    scans_started: int = 0
    scans_skipped: int = 0

    def as_dict(self):
        return {'claimed': self.claimed, 'processed': self.processed, 'ignored': self.ignored, 'failed': self.failed,
                'skipped': self.skipped, 'released': self.released, 'scans_started': self.scans_started,
                'scans_skipped': self.scans_skipped}


def _find_link(session, connection, hint):
    """The link the hint names: the connection's link of its provider with that number, in one of the named targets
    (GitLab iids and GitHub numbers repeat across projects, so the target must match there; a Jira key and an Azure
    work item id are unique on their site). None when there is no such link, or more than one."""
    from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED
    number = str(hint.get('number') or '')
    if not number:
        return None
    refs = [str(r) for r in (hint.get('project_refs') or []) if r]
    rows = (session.query(IssueLink)
            .filter(IssueLink.connection_id == connection.id, IssueLink.issue_number == number,
                    IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED)),
                    or_(IssueLink.tracker_type == connection.provider,
                        IssueLink.tracker_type.is_(None) if connection.provider == 'gitlab' else False))
            .all())
    if refs:
        numeric = {r for r in refs if r.isdigit()}
        matched = [row for row in rows if (row.tracker_project_ref or '') in refs
                   or (connection.provider == 'gitlab' and row.gitlab_project_id is not None
                       and str(row.gitlab_project_id) in numeric)]
        if matched or connection.provider in ('gitlab', 'github'):
            rows = matched
    if len(rows) != 1:
        return None
    return rows[0]


def _handle_issue(session, connection, row, hint, now, clock, outcome, counts, owner):
    from services import outbox_service
    from services import tracker_poll_service as poll
    link = _find_link(session, connection, hint)
    label = f"issue #{hint.get('number')}"
    if link is None:
        outbox_service.mark_delivered(session, row.id, owner, now=now)
        record_delivery(connection, row_event(row), OUTCOME_IGNORED, f'{label}: unlinked', now=now)
        counts.ignored += 1
        if outcome is not None:
            outcome.report(processed=1, skipped=1)
        logger.info("Webhook dispatch: %s %s names no link of connection %s; ignored.", connection.provider, label,
                    connection.key)
        return
    read = poll.read_link(connection, link, source=poll.SOURCE_WEBHOOK, now=now, clock=clock)
    if read.outcome in ('read', 'orphaned'):
        outbox_service.mark_delivered(session, row.id, owner, now=now)
        detail = f'{label} read: {read.state}' if read.outcome == 'read' else f'{label}: gone on the tracker'
        record_delivery(connection, row_event(row), OUTCOME_PROCESSED, detail, now=now)
        counts.processed += 1
        if outcome is not None:
            outcome.report(processed=1, succeeded=1)
        logger.info("Webhook dispatch: %s %s of connection %s %s.", connection.provider, label, connection.key,
                    detail.split(': ', 1)[-1])
        return
    if read.outcome == 'budget':
        outbox_service.mark_failed(session, row.id, "The connection's hourly budget is spent; read next hour.",
                                   owner, now=now, not_before=read.retry_at)
        counts.skipped += 1
        if outcome is not None:
            outcome.report(processed=1, skipped=1)
        return
    sentence = str(read.failure) if read.failure else 'The connection is not configured.'
    outbox_service.mark_failed(session, row.id, sentence, owner, now=now)
    counts.failed += 1
    if outcome is not None:
        outcome.report(processed=1, failed=1)
    logger.warning("Webhook dispatch: %s %s of connection %s could not be read (%s); retried with backoff.",
                   connection.provider, label, connection.key, read.error_class or read.outcome)


def _handle_push(session, connection, row, hint, now, outcome, counts, owner, app=None, scm_client=None):
    """Part E (plan §3.7): the push or tag hint starts the scans `scan_trigger` selects, or nothing when a switch is
    off. The row is delivered either way; a refused or failed Environment is not retried (the next push triggers
    again), so an Environment already queued by this hint is never queued twice by a retry."""
    from services import manual_scan_service as ms
    from services import outbox_service
    from services.integrations.webhooks import scan_trigger
    settings = ms.get_settings(app)
    result = scan_trigger.start_scans(session, connection, hint, settings=settings, now=now, scm_client=scm_client)
    outbox_service.mark_delivered(session, row.id, owner, now=now)
    detail = scan_trigger.describe(result, hint)
    record_delivery(connection, row_event(row), OUTCOME_PROCESSED if result.started else OUTCOME_IGNORED, detail,
                    now=now)
    counts.scans_started += result.started
    counts.scans_skipped += result.skipped
    if result.started:
        counts.processed += 1
    else:
        counts.ignored += 1
    if result.failed:
        counts.failed += result.failed
    if outcome is not None:
        outcome.report(processed=1, succeeded=result.started, skipped=result.skipped + (1 if result.gate else 0),
                       failed=result.failed)
    logger.info("Webhook dispatch: %s push of connection %s: %s.", connection.provider, connection.key, detail)


def row_event(row):
    try:
        import json
        return (json.loads(row.payload_json) or {}).get('event') if row.payload_json else None
    except (TypeError, ValueError):
        return None


def dispatch_webhook_events(app, outcome=None, *, session=None, owner=None, now=None, clock=None,
                            budget_seconds=WEBHOOK_RUN_BUDGET_SECONDS, scm_client=None):
    """One run of the dispatch job: the counts as a dict, reported to `outcome` (Job Health) when given. Claims
    `WEBHOOK_CLAIM_BATCH` rows at a time until nothing is due or `budget_seconds` are spent; what it claimed and did not
    reach is released, not left leased. `scm_client` stands in for the source code host's client of a push's scans
    (tests); None uses the connection's own."""
    from models import db
    from models.native import NativeIntegrationConnection
    from services import outbox_service
    session = session if session is not None else db.session
    owner = owner or outbox_service.worker_identity()
    now = now or _now()
    clock = clock or time.monotonic
    deadline = clock() + budget_seconds
    counts = _Counts()
    with app.app_context():
        while clock() < deadline:
            rows = outbox_service.claim_batch(session, destination=DESTINATION, owner=owner,
                                              limit=WEBHOOK_CLAIM_BATCH, now=now)
            if not rows:
                break
            counts.claimed += len(rows)
            for index, row in enumerate(rows):
                if clock() >= deadline:
                    for left in rows[index:]:
                        outbox_service.release_claim(session, left.id, owner, now=now)
                        counts.released += 1
                    break
                payload = outbox_service.payload_of(row)['payload'] or {}
                connection = (session.get(NativeIntegrationConnection, row.aggregate_id)
                              if row.aggregate_id is not None else None)
                if connection is None or not accepts(connection):
                    # Turned off or deleted meanwhile: the hint is stale; nothing is read.
                    outbox_service.mark_delivered(session, row.id, owner, now=now)
                    counts.ignored += 1
                    if outcome is not None:
                        outcome.report(processed=1, skipped=1)
                    if connection is not None:
                        record_delivery(connection, row_event(row), OUTCOME_IGNORED, 'webhooks off', now=now)
                    continue
                try:
                    if row.event_type == EVENT_ISSUE:
                        _handle_issue(session, connection, row, payload, now, clock, outcome, counts, owner)
                    else:
                        _handle_push(session, connection, row, payload, now, outcome, counts, owner, app=app,
                                     scm_client=scm_client)
                except Exception as exc:
                    from utils.errors import log_internal_error
                    session.rollback()
                    reference = log_internal_error('WEBHOOK_DISPATCH', exc)
                    outbox_service.mark_failed(session, row.id, f'The hint could not be processed (reference '
                                                                  f'{reference}).', owner, now=now)
                    counts.failed += 1
                    if outcome is not None:
                        outcome.report(processed=1, failed=1)
            else:
                continue
            break
    if counts.claimed:
        logger.info("Webhook dispatch: %s hint(s): %s read, %s ignored, %s failed, %s waiting for the budget, %s "
                    "released for the next run.", counts.claimed, counts.processed, counts.ignored, counts.failed,
                    counts.skipped, counts.released)
    return counts.as_dict()


# -- Connected features -----------------------------------------------------------------------------------------------

def accepting_count():
    """How many saved connections accept deliveries now (their switch on, a secret generated, the connection on)."""
    from models import db
    from models.native import NativeIntegrationConnection as C
    rows = db.session.query(C).filter(C.enabled.is_(True), C.webhook_enabled.is_(True),
                                      C.webhook_public_id.isnot(None), C.webhook_secret_setting_key.isnot(None)).all()
    return sum(1 for row in rows if can_accept(row)[0])


def inbound_summary(settings=None):
    """The Connected features page's Inbound box: the installation switch, how many connections accept, the path."""
    enabled = inbound_enabled(settings)
    try:
        accepting = accepting_count()
    except Exception:
        logger.warning("Inbound webhooks: the connections could not be counted.", exc_info=True)
        accepting = 0
    return {'enabled': enabled, 'accepting': accepting, 'setting': SETTING_KEY,
            'path': '/integrations/webhooks/<id>', 'state': 'on' if (enabled and accepting) else 'off',
            'max_bytes': WEBHOOK_MAX_BYTES, 'limit': WEBHOOK_LIMIT}
