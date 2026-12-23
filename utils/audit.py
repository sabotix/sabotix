"""
utils/audit.py — Audit logging helper.

Two modes, and the difference matters:

* ``log_action(...)`` — the informational, best-effort default. Writes through
  an independent SQLAlchemy session, so it cannot commit or roll back unrelated
  changes waiting in ``db.session``. Failures are logged and recorded as
  operational health events when the database is still reachable.
* ``log_action(..., session=..., commit=False)`` — the decision-level mode.
  Stages the row into a transaction the caller already owns and lets failures
  propagate, so an authorization decision and its audit record commit together
  or not at all. Use this wherever the audit row is part of the decision rather
  than a note about it.

The route mode needs a request context and a logged-in ``current_user``; the
decision mode works without either (pass ``actor``), because approvals also run
from services, scheduled jobs and background workers.
"""
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from models import db
from models.dashboard import AuditLog, AuditWriteFailure

logger = logging.getLogger(__name__)

ACTOR_HUMAN = 'human'
ACTOR_API_TOKEN = 'api_token'
ACTOR_SYSTEM = 'system'
ACTOR_ANONYMOUS = 'anonymous'
ACTOR_TYPES = frozenset((ACTOR_HUMAN, ACTOR_API_TOKEN, ACTOR_SYSTEM, ACTOR_ANONYMOUS))


@dataclass(frozen=True)
class AuditActor:
    """A snapshot of a non-request principal at the time of an action."""

    actor_type: str
    name: str
    email: str = ''
    role: str = 'unknown'
    user_id: str | None = None
    api_token_id: int | None = None
    api_token_prefix: str | None = None


def human_actor(user):
    """Snapshot a dashboard user without accepting an email as identity."""
    if user is None or isinstance(user, (str, bytes)):
        raise TypeError('A human audit actor must be a user object, not an email string.')
    if getattr(user, 'id', None) is None or getattr(user, 'role', None) is None:
        raise TypeError('A human audit actor must have a dashboard user id and role.')
    return AuditActor(
        actor_type=ACTOR_HUMAN,
        user_id=str(user.id),
        name=getattr(user, 'name', None) or getattr(user, 'email', None) or 'anonymous',
        email=getattr(user, 'email', None) or '',
        role=getattr(user, 'role', None) or 'unknown',
    )


def api_token_actor(token):
    """Snapshot a token principal; its creator is not the acting human."""
    if token is None or isinstance(token, (str, bytes)):
        raise TypeError('An API-token audit actor must be a token object.')
    token_id = getattr(token, 'id', None)
    # LegacyTokenWrapper uses id=0 as an in-process sentinel. It is not an
    # ApiToken row and must not be presented as token #0 in historical data.
    if token_id == 0:
        token_id = None
    return AuditActor(
        actor_type=ACTOR_API_TOKEN,
        name=getattr(token, 'name', None) or 'api-token',
        # created_by_email identifies who provisioned the credential. It does
        # not prove that person initiated this request, so it is deliberately
        # excluded from the acting-principal snapshot.
        email='',
        role='api_token',
        api_token_id=token_id,
        api_token_prefix=getattr(token, 'token_prefix', None) or None,
    )


def principal_label(actor):
    """How an audit `detail` names the principal: "token #1 (ci, sec_live_8f1...)", "legacy API key (...)"."""
    if getattr(actor, 'actor_type', None) == ACTOR_API_TOKEN:
        name = getattr(actor, 'name', None) or 'api-token'
        token_id = getattr(actor, 'api_token_id', None)
        if token_id is None:
            return f"legacy API key ({name})"
        return f"token #{token_id} ({name}, {getattr(actor, 'api_token_prefix', None)}...)"
    return getattr(actor, 'name', None) or getattr(actor, 'actor_type', 'unknown')


def system_actor(name, *, email='system@secops.local'):
    """Name the automation responsible for a background action."""
    if not isinstance(name, str) or not name.strip():
        raise TypeError('A system audit actor requires a non-empty job name.')
    return AuditActor(
        actor_type=ACTOR_SYSTEM,
        name=name.strip(),
        email=email or '',
        role='system',
    )


def _client_ip():
    """Best-effort originating client IP, or None outside a request."""
    try:
        from flask import has_request_context, request
        if not has_request_context():
            return None
        # SEC-03: request.remote_addr, which ProxyFix sets from the trusted hops.
        # The raw X-Forwarded-For / X-Real-IP headers are whatever the client sent
        # when no proxy overwrote them, so reading them put forged addresses in
        # the audit trail.
        return request.remote_addr
    except Exception:
        return None


def _actor_fields(actor):
    """(user_id, name, email, role, actor_type) for the acting principal.

    ``actor`` wins when given — the approver a service was called with is the
    principal, and there may be no request at all. Otherwise fall back to
    ``current_user``, and to an anonymous record if neither is available.
    """
    if actor is None:
        try:
            from flask_login import current_user
            if current_user and getattr(current_user, 'is_authenticated', False):
                actor = current_user
        except Exception:
            actor = None
    if actor is None:
        return None, 'anonymous', '', 'unknown', ACTOR_ANONYMOUS
    if isinstance(actor, (str, bytes)):
        raise TypeError(
            'Audit actor must be a user or AuditActor; an email string loses name and role.')
    if not isinstance(actor, AuditActor):
        actor = human_actor(actor)
    if actor.actor_type not in ACTOR_TYPES:
        raise ValueError(f"Unknown audit actor type '{actor.actor_type}'.")
    user_id = actor.user_id if actor.actor_type == ACTOR_HUMAN else None
    return user_id, actor.name, actor.email, actor.role, actor.actor_type


def build_audit_entry(action, target_type=None, target_id=None, detail=None, actor=None):
    """An unsaved AuditLog row. Raises if the row cannot be constructed."""
    user_id, user_name, user_email, user_role, actor_type = _actor_fields(actor)
    normalized_actor = actor if isinstance(actor, AuditActor) else None
    return AuditLog(
        user_id=user_id,
        user_name=user_name,
        user_email=user_email,
        user_role=user_role,
        actor_type=actor_type,
        api_token_id=(normalized_actor.api_token_id
                      if normalized_actor and normalized_actor.actor_type == ACTOR_API_TOKEN
                      else None),
        api_token_prefix=(normalized_actor.api_token_prefix
                          if normalized_actor and normalized_actor.actor_type == ACTOR_API_TOKEN
                          else None),
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        detail=detail,
        ip_address=_client_ip(),
    )


def stage_audit_entries(session, entries):
    """Stage many built-but-unsaved audit rows (`build_audit_entry`) into the caller's transaction at once.

    What `session.add(entry)` for each would do, in one INSERT per chunk instead of one per row: the rows are
    written in the order given. The `AuditLog` insert hook that stages a SIEM obligation for each row (only while
    SIEM forwarding runs in this process) does not run for a Core insert, so the same obligations are staged here,
    in one statement per chunk too, with the hook's failure rule: a failure to stage them is recorded as
    audit-write-failure telemetry and does not fail the caller. Never commits. The entries are not attached to the
    session.
    """
    from types import SimpleNamespace
    from services.siem_service import get_siem
    from utils.bulk_sql import chunked

    entries = list(entries)
    if not entries:
        return
    table = AuditLog.__table__
    names = [column.key for column in table.columns if column.key != 'id']
    siem = get_siem() is not None
    for part in chunked(entries):
        rows = []
        for entry in part:
            row = {name: getattr(entry, name) for name in names}
            if row['timestamp'] is None:
                row['timestamp'] = datetime.now(timezone.utc)      # the column's own default, applied here
            rows.append(row)
        if not siem:
            session.execute(table.insert(), rows)
            continue
        ids = session.execute(table.insert().returning(table.c.id, sort_by_parameter_order=True), rows).all()
        staged = [dict(row, id=audit_id) for row, (audit_id,) in zip(rows, ids)]
        try:
            from services.outbox_service import enqueue_audit_outbox_many
            with session.begin_nested():
                enqueue_audit_outbox_many(session, [SimpleNamespace(**row) for row in staged])
        except Exception as exc:
            logger.warning("SIEM outbox obligations not staged for %d audit rows: %s", len(staged),
                           type(exc).__name__)
            for row in staged:
                _record_write_failure(f"siem_stage:{row['action'] or ''}", row['target_type'], row['target_id'],
                                      row['actor_type'], exc)


def forward_audit(entry):
    """Ship a committed audit row to the SIEM, never raising.

    The committing mode does this itself; a caller that staged the row into its
    own transaction calls this after its commit, so the event is only forwarded
    once the decision it records is actually durable.
    """
    if entry is None:
        return
    try:
        from services.siem_service import forward_audit_event
        forward_audit_event(entry)
    except Exception as siem_err:
        logger.error(f"Failed to forward audit log to SIEM: {siem_err}")


def _safe_error_summary(error):
    """Describe a write failure without serializing SQL parameters/detail."""
    original = getattr(error, 'orig', None)
    if original is not None:
        sqlstate = getattr(original, 'sqlstate', None) or getattr(original, 'pgcode', None)
        diagnostic = getattr(original, 'diag', None)
        constraint = getattr(diagnostic, 'constraint_name', None) if diagnostic else None
        parts = [type(error).__name__]
        if sqlstate:
            parts.append(f'SQLSTATE {sqlstate}')
        if constraint:
            parts.append(f'constraint {constraint}')
        return ': '.join(parts)
    # Application/driver exception messages can contain credentials or event
    # detail too; a non-SQLAlchemy exception is not proof its text is safe.
    return type(error).__name__


def _record_write_failure(action, target_type, target_id, actor_type, error):
    """Persist best-effort audit loss telemetry without using ``db.session``.

    The original audit insert may have aborted its transaction on PostgreSQL.
    Reusing that session would only produce ``InFailedSqlTransaction`` and hide
    the useful error, so this function always opens a fresh transaction. A full
    database outage is necessarily reported through the application logger.
    """
    failure_session = None
    try:
        # Inside the try: reaching db.engine can itself fail (no app bound, no
        # engine), and this function must never raise.
        failure_session = Session(bind=db.engine, expire_on_commit=False)
        failure_session.add(AuditWriteFailure(
            action=(action or '')[:100],
            target_type=(target_type or '')[:100] or None,
            target_id=(str(target_id) if target_id is not None else None),
            actor_type=(actor_type or ACTOR_ANONYMOUS)[:20],
            error=_safe_error_summary(error),
            occurred_at=datetime.now(timezone.utc),
        ))
        failure_session.commit()
    except Exception as telemetry_error:
        if failure_session is not None:
            failure_session.rollback()
        logger.critical(
            "Audit write failure telemetry could not be persisted for action=%s: %s",
            action, _safe_error_summary(telemetry_error),
        )
    finally:
        if failure_session is not None:
            failure_session.close()


def commit_audited_transaction(action, target_type=None, target_id=None,
                               detail=None, *, session, actor=None, stage=None):
    """Commit caller-owned state and its audit row as one database fact.

    The caller deliberately hands ownership of its current transaction to this
    function. Audit construction/insert/commit errors roll the whole transaction
    back and propagate. SIEM forwarding happens only after the database commit.
    """
    try:
        stage_action = stage or log_action
        entry = stage_action(
            action, target_type=target_type, target_id=target_id, detail=detail,
            session=session, commit=False, actor=actor,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    forward_audit(entry)
    return entry


def log_action(action, target_type=None, target_id=None, detail=None,
               *, session=None, commit=True, actor=None):
    """Record an auditable action.

    Args:
        action      (str): Short action key, e.g. 'role_change', 'bulk_action'.
        target_type (str): What kind of object was affected, e.g. 'user', 'finding'.
        target_id   (str): The identifier of the affected object (stringified).
        detail      (str): Human-readable description.
        session:          Session to stage the row into. Defaults to db.session.
        commit     (bool): False stages the row without committing and lets
                           exceptions propagate, so the caller's transaction
                           decides the outcome for the decision and its audit
                           record together.
        actor:            The acting principal. Defaults to current_user.

    Returns the staged/committed AuditLog row, or None when best-effort mode
    could not persist it.
    """
    sess = session if session is not None else db.session

    if not commit:
        # Deliberately unguarded: the caller asked for this row to be part of
        # its transaction, and hiding a failure here would leave the decision
        # committed with no record of who made it.
        entry = build_audit_entry(action, target_type, target_id, detail, actor=actor)
        sess.add(entry)
        return entry

    # Best-effort events are intentionally isolated from the application's
    # scoped session. The old implementation called ``db.session.commit()``
    # here, which could accidentally make an unrelated pending mutation durable;
    # its rollback path could discard unrelated work just as silently.
    isolated = None
    actor_type = ACTOR_ANONYMOUS
    try:
        # Opening the session belongs inside the try: db.engine raises when no
        # engine is bound, and a best-effort write must not turn an action that
        # already succeeded into an error.
        isolated = Session(bind=db.engine, expire_on_commit=False)
        entry = build_audit_entry(action, target_type, target_id, detail, actor=actor)
        actor_type = entry.actor_type
        isolated.add(entry)
        isolated.commit()
        forward_audit(entry)
        return entry

    except Exception as e:
        if isolated is not None:
            isolated.rollback()
        logger.error(
            "Failed to write best-effort audit action=%s target=%s:%s: %s",
            action, target_type, target_id, _safe_error_summary(e),
        )
        _record_write_failure(action, target_type, target_id, actor_type, e)
        return None
    finally:
        if isolated is not None:
            isolated.close()
