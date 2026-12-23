"""RUNNER-01: the registry of this installation's scan runners.

A runner is a process that pulls scan jobs from the dashboard. Every runner belongs to the installation (there is no
Project or Product runner), and only an administrator creates one. This module is the only place that writes or reads the
`scan_runner` table's identity: creating, changing, rotating the token of, and deleting a runner, turning a raw token
into a runner, computing the status, and recording that a runner made contact. It has no endpoint and no page; a route,
a command or the lease protocol calls it.

* **The token.** `srt_` plus 40 hex characters (160 bits), returned exactly once by `create_runner` and `reset_token`.
  Only its SHA-256 is stored (the way an `ApiToken` is), and the raw value is never logged nor written to the audit
  row; the audit row carries the 12-character prefix. It is not an `ApiToken`: another prefix, another table, another
  resolver, so one can never stand in for the other (the job callback credential is a third, `mscan_`).
* **Audit.** Every change commits together with its audit row (`commit_audited_transaction`): a failed audit write rolls
  the change back. The actor is passed in (`human_actor(current_user)` from a page, `system_actor(...)` from the CLI or
  the first-start path), never read from the request here.
* **Time.** Naive UTC columns, as the rest of `models/manual_scan.py`; `now` arguments may be aware or naive.
* **Limits** are module constants, not settings (an untuned limit is a constant): name, tags, `info`, the contact write
  interval, the status windows.
"""
import hashlib
import hmac
import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update

from models import db
from models.manual_scan import ManualScanJob, ScanRunner
from services import runner_protocol as protocol
from utils.audit import AuditActor, commit_audited_transaction

logger = logging.getLogger(__name__)

#: The raw token starts with this (plan 5.x / 9.x: `srt_`, never `mscan_` nor `sec_live_`); 12 characters are kept as
#: the displayed prefix (`scan_runner.token_prefix` is a VARCHAR(12)).
TOKEN_PREFIX = protocol.RUNNER_TOKEN_PREFIX
TOKEN_PREFIX_LENGTH = 12
#: 20 random bytes as hex, the strength of an `ApiToken`.
TOKEN_RANDOM_BYTES = 20
#: A longer string cannot be one of our tokens; refused before it is hashed.
TOKEN_MAX_LENGTH = 200

NAME_MAX_LENGTH = 100
#: Plan 3.1: at most 20 tags, each `^[a-z0-9][a-z0-9_-]{0,31}$`.
MAX_TAGS = 20
TAG_PATTERN = re.compile(r'^[a-z0-9][a-z0-9_-]{0,31}$')

#: Plan 3.1 / 4.11: `info` is at most 16 KiB, measured as the compact JSON of what the runner sent.
INFO_MAX_BYTES = protocol.INFO_MAX_BYTES
#: Plan 4.1: the keys of `info`, and of `info.features`; any other key is dropped (a newer runner may announce more).
INFO_KEYS = frozenset((protocol.INFO_NAME, protocol.INFO_VERSION, protocol.INFO_REVISION, protocol.INFO_PLATFORM,
                       protocol.INFO_ARCHITECTURE, protocol.INFO_EXECUTOR, protocol.INFO_CONTRACT,
                       protocol.INFO_FEATURES))
FEATURE_KEYS = frozenset((protocol.FEATURE_SCANNERS, protocol.FEATURE_TAGS_SUPPORTED, protocol.FEATURE_SCANNER_DATA,
                          protocol.FEATURE_VOLUMES, protocol.FEATURE_ISOLATION, protocol.FEATURE_SCANNER_DATA_UPDATED))
#: Part 4.3: `features.scanner_data_updated` holds one time per known component, each exactly `DATA_TIME_FORMAT`
#: (`2026-12-20T08:00:00Z`, 20 characters).
DATA_COMPONENTS = protocol.DATA_COMPONENTS
DATA_TIME_LENGTH = 20
EXECUTORS = protocol.EXECUTORS
SCANNER_DATA_MODES = protocol.SCANNER_DATA_MODES
ISOLATION_MODES = protocol.ISOLATION_MODES
#: The widths of `scan_runner.executor`, `version`, `revision`, `last_contact_addr`.
EXECUTOR_MAX_LENGTH = 20
VERSION_MAX_LENGTH = 40
ADDRESS_MAX_LENGTH = 64

#: Plan 3.1 / 4.2: `last_contact_at` (and the reported fields) is written at most once in this many seconds.
CONTACT_WRITE_INTERVAL = timedelta(seconds=20)
#: Plan 5.3: online while the last contact is at most 60 seconds old; stale after 7 days (never contacted included).
ONLINE_WINDOW = timedelta(seconds=60)
STALE_AFTER = timedelta(days=7)

STATUS_NEVER_CONTACTED = 'never contacted'
STATUS_ONLINE = 'online'
STATUS_OFFLINE = 'offline'
STATUS_STALE = 'stale'
STATUSES = (STATUS_NEVER_CONTACTED, STATUS_ONLINE, STATUS_OFFLINE, STATUS_STALE)

#: Plan 5.5.
ACTION_CREATED = 'scan_runner_created'
ACTION_UPDATED = 'scan_runner_updated'
ACTION_TOKEN_RESET = 'scan_runner_token_reset'
ACTION_DELETED = 'scan_runner_deleted'
AUDIT_TARGET = 'scan_runner'

#: The statuses in which a job counts as "in the runner's hands" (the delete screen's count).
IN_FLIGHT_STATUSES = (ManualScanJob.STATUS_DISPATCHING, ManualScanJob.STATUS_RUNNING, ManualScanJob.STATUS_IMPORTING)

_UNSET = object()


class RunnerValidationError(ValueError):
    """A name, tag list or `info` the registry refuses. The message is fixed text, safe to show."""


class RunnerDeletedError(RunnerValidationError):
    """A change was asked of a runner that is deleted."""


def _utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive_utc(moment):
    if moment is None:
        return _utcnow()
    if moment.tzinfo is not None:
        return moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment


def hash_token(raw_token):
    """SHA-256 of a raw runner token, the way `api_token_service.hash_token` does it."""
    return hashlib.sha256(raw_token.strip().encode('utf-8')).hexdigest()


def _new_token():
    raw = f'{TOKEN_PREFIX}{secrets.token_hex(TOKEN_RANDOM_BYTES)}'
    return raw, hash_token(raw), raw[:TOKEN_PREFIX_LENGTH]


def _require_actor(actor):
    # An unnamed actor would fall back to `current_user` inside `utils.audit` and, outside a request, to "anonymous".
    if not isinstance(actor, AuditActor):
        raise TypeError('A runner change needs an AuditActor (human_actor(...) or system_actor(...)).')


# ----------------------------------------------------------------------------------------------------------------------
# Validation


def validate_name(name):
    """The name, stripped; 1 to 100 characters with no control character (it is shown and audited)."""
    if not isinstance(name, str):
        raise RunnerValidationError('The runner name must be text.')
    cleaned = name.strip()
    if not cleaned:
        raise RunnerValidationError('The runner name is required.')
    if len(cleaned) > NAME_MAX_LENGTH:
        raise RunnerValidationError(f'The runner name is at most {NAME_MAX_LENGTH} characters.')
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise RunnerValidationError('The runner name has a control character.')
    return cleaned


def validate_tags(tags):
    """The tag list, in order, duplicates dropped: at most 20 tags, each matching `TAG_PATTERN`."""
    if tags is None:
        return []
    if isinstance(tags, (str, bytes)) or not isinstance(tags, (list, tuple, set, frozenset)):
        raise RunnerValidationError('The tags must be a list.')
    cleaned = []
    for tag in tags:
        if not isinstance(tag, str):
            raise RunnerValidationError('A tag must be text.')
        tag = tag.strip()
        if not TAG_PATTERN.match(tag):
            raise RunnerValidationError(
                'A tag is 1 to 32 characters: lowercase letters, digits, "_" and "-", starting with a letter or digit.')
        if tag not in cleaned:
            cleaned.append(tag)
    if len(cleaned) > MAX_TAGS:
        raise RunnerValidationError(f'A runner has at most {MAX_TAGS} tags.')
    return cleaned


def _text(value, limit, what):
    if not isinstance(value, str):
        raise RunnerValidationError(f'The reported {what} must be text.')
    return value[:limit]


def sanitize_info(info):
    """`info` as it is stored: only the known keys, typed, and at most `INFO_MAX_BYTES` as it was sent.

    An oversized value, or a known key with the wrong type or an impossible enumerated value, is refused
    (`RunnerValidationError`). An unknown key is dropped, not refused: plan 4.10 lets a newer runner announce more in
    `features`, and an older dashboard must keep working with it. Returns a new dict.
    """
    if not isinstance(info, dict):
        raise RunnerValidationError('The runner info must be an object.')
    try:
        size = len(json.dumps(info, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))
    except (TypeError, ValueError):
        raise RunnerValidationError('The runner info must be JSON.') from None
    if size > INFO_MAX_BYTES:
        raise RunnerValidationError(f'The runner info is at most {INFO_MAX_BYTES} bytes.')
    clean = {}
    for key, value in info.items():
        if key not in INFO_KEYS:
            continue
        if key == protocol.INFO_CONTRACT:
            if isinstance(value, bool) or not isinstance(value, int):
                raise RunnerValidationError('The reported contract must be an integer.')
            clean[key] = value
        elif key == protocol.INFO_EXECUTOR:
            if value not in EXECUTORS:
                raise RunnerValidationError('The reported executor is not one this dashboard knows.')
            clean[key] = value
        elif key == protocol.INFO_FEATURES:
            clean[key] = _sanitize_features(value)
        else:
            limit = VERSION_MAX_LENGTH if key in (protocol.INFO_VERSION, protocol.INFO_REVISION) else 100
            clean[key] = _text(value, limit, key)
    return clean


def _sanitize_features(features):
    if not isinstance(features, dict):
        raise RunnerValidationError('The reported features must be an object.')
    clean = {}
    for key, value in features.items():
        if key not in FEATURE_KEYS:
            continue
        if key == protocol.FEATURE_SCANNERS:
            if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                      for k, v in value.items()):
                raise RunnerValidationError('The reported scanners must map a name to a version.')
        elif key in (protocol.FEATURE_TAGS_SUPPORTED, protocol.FEATURE_VOLUMES):
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise RunnerValidationError('The reported supported tags must be a list of text.'
                                            if key == protocol.FEATURE_TAGS_SUPPORTED
                                            else 'The reported volumes must be a list of text.')
        elif key == protocol.FEATURE_SCANNER_DATA:
            if value not in SCANNER_DATA_MODES:
                raise RunnerValidationError('The reported scanner data mode is not one this dashboard knows.')
        elif key == protocol.FEATURE_ISOLATION:
            if value not in ISOLATION_MODES:
                raise RunnerValidationError('The reported isolation is not one this dashboard knows.')
        elif key == protocol.FEATURE_SCANNER_DATA_UPDATED:
            # Part 4.3: a value of the wrong shape is dropped rather than refused (a refusal would stop the runner from
            # taking jobs over a date). What is kept is re-formatted from the parsed time. Routing (F9) reads only which
            # components are kept, never their times; a field dropped whole routes the runner as before.
            dates = parse_data_dates(value)
            if dates:
                clean[key] = {component: moment.strftime(protocol.DATA_TIME_FORMAT)
                              for component, moment in dates.items()}
            continue
        clean[key] = value
    return clean


def parse_data_dates(value):
    """`features.scanner_data_updated` as `{component: aware UTC datetime}` (part 4.3). Strict: only an object; only the
    components of `DATA_COMPONENTS` (any other key is dropped: a newer runner may hold more); only a text of exactly
    `DATA_TIME_FORMAT` that formats back to itself (no offset, no fraction, no other spelling). Anything else is left
    out, and a value that is not an object gives `{}`. Never raises: the dashboard reads stored rows with it too."""
    if not isinstance(value, dict):
        return {}
    dates = {}
    for component in DATA_COMPONENTS:
        text = value.get(component)
        if not isinstance(text, str) or len(text) != DATA_TIME_LENGTH:
            continue
        try:
            moment = datetime.strptime(text, protocol.DATA_TIME_FORMAT)
        except ValueError:
            continue
        if moment.strftime(protocol.DATA_TIME_FORMAT) != text:
            continue
        dates[component] = moment.replace(tzinfo=timezone.utc)
    return dates


# ----------------------------------------------------------------------------------------------------------------------
# Writes, each with its audit row in the same commit


def _created_by(actor):
    if actor.user_id:
        return str(actor.user_id), (actor.email or actor.name or None)
    return None, (actor.name or actor.email or None)


def create_runner(*, name, tags=(), run_untagged=True, actor, now=None, before_commit=None):
    """Register a runner. Returns `(runner, raw_token)`; the raw token is not stored and cannot be read again.

    `before_commit`, when given, is called with no argument after the runner is flushed and before the commit: what it
    stages in `db.session` commits, or is rolled back, together with the runner and its audit row (the installation
    bootstrap switches scanning on this way, `scan_runner_bootstrap_service`). An exception from it rolls everything back
    and propagates."""
    _require_actor(actor)
    name = validate_name(name)
    tags = validate_tags(tags)
    raw_token, token_hash, prefix = _new_token()
    user_id, email = _created_by(actor)
    runner = ScanRunner(
        name=name, token_hash=token_hash, token_prefix=prefix, tag_list=tags, run_untagged=bool(run_untagged),
        paused=False, created_by_user_id=user_id, created_by_email=(email or '')[:200] or None,
        created_at=_naive_utc(now),
    )
    db.session.add(runner)
    try:
        db.session.flush()
        if before_commit is not None:
            before_commit()
        commit_audited_transaction(
            ACTION_CREATED, target_type=AUDIT_TARGET, target_id=runner.id,
            detail=f"Runner '{name}' created; tags: {', '.join(tags) or 'none'}; "
                   f"run untagged jobs: {'yes' if runner.run_untagged else 'no'}; token {prefix}",
            session=db.session, actor=actor)
    except Exception:
        db.session.rollback()
        raise
    return runner, raw_token


def update_runner(runner, *, actor, name=_UNSET, tags=_UNSET, run_untagged=_UNSET, paused=_UNSET):
    """Change the name, tags, `run_untagged` or `paused` of a runner (an argument left out is left alone).

    Only a change is written and audited; the audit detail names the fields that changed. Returns the runner.
    """
    _require_actor(actor)
    if runner.deleted_at is not None:
        raise RunnerDeletedError('The runner is deleted.')
    changes = []
    try:
        if name is not _UNSET:
            new = validate_name(name)
            if new != runner.name:
                changes.append(f"name '{runner.name}' -> '{new}'")
                runner.name = new
        if tags is not _UNSET:
            new = validate_tags(tags)
            if new != list(runner.tag_list or []):
                changes.append(f"tags [{', '.join(runner.tag_list or [])}] -> [{', '.join(new)}]")
                runner.tag_list = new
        if run_untagged is not _UNSET and bool(run_untagged) != bool(runner.run_untagged):
            changes.append(f'run untagged jobs {bool(runner.run_untagged)} -> {bool(run_untagged)}'.lower())
            runner.run_untagged = bool(run_untagged)
        if paused is not _UNSET and bool(paused) != bool(runner.paused):
            changes.append(f'paused {bool(runner.paused)} -> {bool(paused)}'.lower())
            runner.paused = bool(paused)
        if not changes:
            return runner
        commit_audited_transaction(
            ACTION_UPDATED, target_type=AUDIT_TARGET, target_id=runner.id,
            detail=f"Runner '{runner.name}' changed: {'; '.join(changes)}", session=db.session, actor=actor)
    except Exception:
        db.session.rollback()
        raise
    return runner


def reset_token(runner, *, actor, now=None):
    """Give the runner a new token; the old one stops resolving at once. Returns the raw token (shown once)."""
    _require_actor(actor)
    if runner.deleted_at is not None:
        raise RunnerDeletedError('The runner is deleted.')
    raw_token, token_hash, prefix = _new_token()
    old_prefix = runner.token_prefix
    try:
        runner.token_hash = token_hash
        runner.token_prefix = prefix
        runner.token_rotated_at = _naive_utc(now)
        commit_audited_transaction(
            ACTION_TOKEN_RESET, target_type=AUDIT_TARGET, target_id=runner.id,
            detail=f"Runner '{runner.name}' token reset; old prefix {old_prefix}, new prefix {prefix}",
            session=db.session, actor=actor)
    except Exception:
        db.session.rollback()
        raise
    return raw_token


def held_job_count(runner):
    """How many jobs are in this runner's hands now (dispatching, running or importing)."""
    return (db.session.query(ManualScanJob.id)
            .filter(ManualScanJob.runner_id == runner.id, ManualScanJob.status.in_(IN_FLIGHT_STATUSES)).count())


def list_runners_with_held_jobs():
    """Every runner that is not deleted, newest first, each with the number of jobs in its hands: `[(runner, held)]`.

    One statement for the whole list (the count is a correlated subquery on the `runner_id` index), so a page of any
    number of runners costs the same number of queries. The count is the one `held_job_count` gives for one runner.
    """
    held = (select(func.count(ManualScanJob.id))
            .where(ManualScanJob.runner_id == ScanRunner.id, ManualScanJob.status.in_(IN_FLIGHT_STATUSES))
            .correlate(ScanRunner).scalar_subquery())
    rows = (db.session.query(ScanRunner, held.label('held_jobs'))
            .filter(ScanRunner.deleted_at.is_(None)).order_by(ScanRunner.created_at.desc(), ScanRunner.id.desc()).all())
    return [(runner, int(count or 0)) for runner, count in rows]


def delete_runner(runner, *, actor, now=None):
    """Soft delete: `deleted_at` is written and the token stops resolving; job history keeps naming the runner.

    A job the runner holds is not touched (its job credential is a separate identity; an administrator cancels it if
    wanted). Returns the number of jobs it held, which the audit row records. Deleting a deleted runner is refused.
    """
    _require_actor(actor)
    if runner.deleted_at is not None:
        raise RunnerDeletedError('The runner is already deleted.')
    held = held_job_count(runner)
    try:
        runner.deleted_at = _naive_utc(now)
        commit_audited_transaction(
            ACTION_DELETED, target_type=AUDIT_TARGET, target_id=runner.id,
            detail=f"Runner '{runner.name}' deleted; {held} job(s) in its hands", session=db.session, actor=actor)
    except Exception:
        db.session.rollback()
        raise
    return held


# ----------------------------------------------------------------------------------------------------------------------
# Reads


def resolve_runner_token(raw_token):
    """The runner a raw token belongs to, or None.

    None for an empty, malformed, unknown or deleted-runner token. A paused runner resolves: it stays connected and
    only takes no job (plan 5.4), which the lease decides. Looked up by the hash and then compared in constant time,
    the way `resolve_api_token` does it.
    """
    if not raw_token or not isinstance(raw_token, str):
        return None
    raw_token = raw_token.strip()
    if not raw_token.startswith(TOKEN_PREFIX) or len(raw_token) > TOKEN_MAX_LENGTH:
        return None
    target = hash_token(raw_token)
    runner = (db.session.query(ScanRunner)
              .filter(ScanRunner.token_hash == target, ScanRunner.deleted_at.is_(None)).first())
    if runner is not None and hmac.compare_digest(runner.token_hash, target):
        return runner
    return None


def runner_status(runner, now=None):
    """One of `STATUSES`, computed from `last_contact_at` (nothing is stored).

    `online`: the last contact is at most 60 seconds old. `offline`: older, up to 7 days. `stale`: older than 7 days,
    and a runner never contacted that was created more than 7 days ago. `never contacted`: no contact yet.
    """
    now = _naive_utc(now)
    last = runner.last_contact_at
    if last is None:
        created = runner.created_at
        if created is not None and now - created > STALE_AFTER:
            return STATUS_STALE
        return STATUS_NEVER_CONTACTED
    age = now - last
    if age <= ONLINE_WINDOW:
        return STATUS_ONLINE
    if age > STALE_AFTER:
        return STATUS_STALE
    return STATUS_OFFLINE


def touch_contact(runner, *, remote_addr, executor=None, version=None, revision=None, contract=None, info=None,
                  now=None):
    """Record that the runner made contact, and what it reported. Returns True when a row was written.

    `info` is validated first (`sanitize_info`; an oversized or mistyped one raises and nothing is written), whether or
    not the interval has passed. `executor`, `version`, `revision` and `contract` default to the values inside `info`.
    The write is one conditional UPDATE (`last_contact_at` is NULL or at least `CONTACT_WRITE_INTERVAL` old), so the
    gunicorn workers of a busy runner write once per interval together, not once each. `remote_addr` is
    `request.remote_addr`, passed in by the caller; it is the only address source and is cut to the column's width.
    Not audited: a heartbeat is not a decision (the first-contact record belongs to the lease part).
    """
    clean = sanitize_info(info) if info is not None else None
    values = {}
    if clean is not None:
        values['info'] = clean
        executor = executor if executor is not None else clean.get('executor')
        version = version if version is not None else clean.get('version')
        revision = revision if revision is not None else clean.get('revision')
        contract = contract if contract is not None else clean.get('contract')
    if executor is not None:
        if executor not in EXECUTORS:
            raise RunnerValidationError('The reported executor is not one this dashboard knows.')
        values['executor'] = executor
    if version is not None:
        values['version'] = _text(version, VERSION_MAX_LENGTH, 'version')
    if revision is not None:
        values['revision'] = _text(revision, VERSION_MAX_LENGTH, 'revision')
    if contract is not None:
        if isinstance(contract, bool) or not isinstance(contract, int):
            raise RunnerValidationError('The reported contract must be an integer.')
        values['contract'] = contract
    moment = _naive_utc(now)
    values['last_contact_at'] = moment
    values['last_contact_addr'] = str(remote_addr)[:ADDRESS_MAX_LENGTH] if remote_addr else None
    try:
        written = db.session.execute(
            update(ScanRunner)
            .where(ScanRunner.id == runner.id,
                   db.or_(ScanRunner.last_contact_at.is_(None),
                          ScanRunner.last_contact_at <= moment - CONTACT_WRITE_INTERVAL))
            .values(**values)).rowcount
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    if written:
        db.session.refresh(runner)
    return bool(written)
