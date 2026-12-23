"""SEC-24 part A3: what the secret rows of `system_setting` hold, and the three bulk operations on them.

`services/secret_seal.py` seals and opens one value. This module looks at all the rows and answers four things, for
`flask settings-secrets` (`services/settings_secrets_cli.py`) and for the Job Health row:

- `inventory(session)`: the state of the key and, per secret row, whether it is `sealed` (opens), `pending` (a secret
  row still stored as plain text) or `unreadable` (it carries the sealed marker and does not open, with the reason
  code). Names and counts only: an opened value is dropped on the spot.
- `seal_pending(session, dry_run=False)`: seal the pending rows, and re-seal the rows that open with the previous key
  so that they carry the current key. Release A calls nothing here by itself; the operator's `seal` command does, and
  release B's boot pass will call this same function.
- `unseal_all(session, dry_run=False)`: write every sealed row that opens as plain text again (the way back, section 3.3
  of the plan).
- `forget_unreadable(session, names=None, dry_run=False)`: delete rows that cannot be read, so that the secret can be
  entered again.

Which row is a secret (`_is_secret_row`): one whose name `setting_key_policy.is_secret_key` recognises; not one the
settings pages print in a field (a `SETTINGS_META` key outside `SECRET_SETTING_KEYS`, a registry key whose type is not
`secret`), whatever its `is_secret` column says, because an old save flagged `KEYCLOAK_URL`, `KEYCLOAK_REALM`,
`KEYCLOAK_CLIENT_ID` and the two `*_MAX_TOKENS` limits by a guess from the name, and sealing those would put the
sign-in address behind the key; and for a name the code does not declare either way, the column decides (the cautious
reading: a family somebody forgot to list is still sealed). An empty value is not sealed (it means "cleared"). A value
with the sealed marker is never taken for plain text.

What counts as an unreadable secret: a secret row whose value carries the marker and does not open. A row that is not
a secret and holds text starting with the marker (somebody typed it before the write paths refused it) is not one: it
is not counted, not sealed and not forgotten here; `marked_plain` names such rows and their own page corrects them. A
value that does open was sealed by this installation's key for that row, whatever the row is called: it is counted,
re-sealed from the previous key and unsealed like any other.

How the functions write: each row in its own savepoint, with a compare-and-set statement (`... WHERE key = :name AND
value = :old`), so a row somebody changed in the meantime matches zero rows and is left alone, and so four workers or
two pods running a pass together end in the same state without a claim. The statements are raw SQL on purpose: they
write only `value` (and `is_secret` when sealing) and leave `updated_at` alone, which several readers take as "when
the secret was last saved" (`intel_feed_client`). The functions commit nothing and write no audit row: the caller
commits, with its audit row, in one transaction.

Nothing here carries a value, a stored text or key material in a log line, a return value or an exception: only row
names, counts and reason codes. A database error is logged by its class name alone, because SQLAlchemy quotes the
statement's parameters, and those are the values.
"""
import logging
from typing import NamedTuple

from functools import lru_cache

from sqlalchemy import text

from models import SystemSetting
from services import secret_seal
from services.setting_key_policy import is_secret_key

logger = logging.getLogger(__name__)

# Why `forget_unreadable` refused a name the operator gave.
NOT_FOUND = 'not_found'
NOT_SEALED = 'not_sealed'
READABLE = 'readable'
NOT_SECRET = 'not_secret'


class Inventory(NamedTuple):
    """The state of the key and of the secret rows. `pending` is a tuple of names, `unreadable` a tuple of
    `(name, reason)`; `sealed` counts the rows that open and `previous_key` those among them sealed with the previous
    key (not the current one)."""
    key: secret_seal.KeyStatus
    sealed: int
    previous_key: int
    pending: tuple
    unreadable: tuple


class SealResult(NamedTuple):
    """`sealed`: names written (or, in a dry run, that would be). `changed`: names a concurrent writer changed first;
    they were left alone. `failed`: names whose statement failed. `unreadable`: `(name, reason)` of sealed rows that do
    not open and so were not touched."""
    sealed: tuple
    changed: tuple
    failed: tuple
    unreadable: tuple


class UnsealResult(NamedTuple):
    unsealed: tuple
    changed: tuple
    failed: tuple
    unreadable: tuple


class ForgetResult(NamedTuple):
    """`forgotten`: names deleted (in a dry run, that would be). `refused`: `(name, code)` for a name the operator gave
    that is not an unreadable sealed row."""
    forgotten: tuple
    refused: tuple
    changed: tuple
    failed: tuple


def _rows(session):
    """Every row as (name, value, is_secret), by name. The query names no key: it reads the whole table, a few hundred
    rows at most."""
    return [tuple(row) for row in session.query(SystemSetting.key, SystemSetting.value, SystemSetting.is_secret)
            .order_by(SystemSetting.key).all()]


@lru_cache(maxsize=1)
def _printed_names():
    """The names the settings pages print in a field, so the code declares them not secret: the older page's keys
    that it does not mask, and the registry's keys of any type but `secret`. Imported late: `routes.config` is the
    application's settings page and is loaded by the time anything asks."""
    from routes.config import SECRET_SETTING_KEYS, SETTINGS_KEY_CATEGORY
    from services import setting_registry
    return frozenset(set(SETTINGS_KEY_CATEGORY) - set(SECRET_SETTING_KEYS)) | frozenset(
        spec.key for spec in setting_registry.SETTINGS.values() if not spec.secret)


def _is_secret_row(name, is_secret):
    """Whether the row is a secret (the module's text says why in this order): a declared secret name is; a name the
    pages print is not, whatever its column says; any other name goes by its `is_secret` column."""
    if is_secret_key(name):
        return True
    if name in _printed_names():
        return False
    return bool(is_secret)


def _opens(name, stored):
    """None when `stored` opens (the plain text is dropped at once), else the reason code."""
    try:
        secret_seal.open_value(name, stored)
    except secret_seal.SecretUnreadable as exc:
        return exc.reason
    return None


def inventory(session):
    status = secret_seal.key_status()
    sealed = previous_key = 0
    pending, unreadable = [], []
    for name, value, is_secret in _rows(session):
        if not value:
            continue
        if secret_seal.is_sealed(value):
            reason = _opens(name, value)
            if reason is not None:
                if _is_secret_row(name, is_secret):
                    unreadable.append((name, reason))
                continue
            sealed += 1
            kid = secret_seal.kid_of(value)
            if kid is not None and kid == status.previous_kid and kid != status.current_kid:
                previous_key += 1
        elif _is_secret_row(name, is_secret):
            pending.append(name)
    return Inventory(status, sealed, previous_key, tuple(pending), tuple(unreadable))


def marked_plain(session):
    """The names of the rows that are not secrets and hold a value starting with the sealed marker that does not open:
    text somebody typed before the write paths refused it. Every reader takes such a row for "not set"; nothing here
    counts, seals or deletes it. The setting's own page corrects it (a save of its tab, or its Reset)."""
    return tuple(name for name, value, is_secret in _rows(session)
                 if value and secret_seal.is_sealed(value) and not _is_secret_row(name, is_secret)
                 and _opens(name, value) is not None)


def _log_failure(what, name, exc):
    logger.warning('SEC-24: %s of the row %s failed (%s)', what, name, type(exc).__name__)


def _compare_and_set(session, statement, params):
    """Run one single-row statement in its own savepoint. True when it matched the row, False when the row had changed;
    an error propagates after the savepoint rolled back, for the caller to count."""
    with session.begin_nested():
        return session.execute(text(statement), params).rowcount == 1


def seal_pending(session, dry_run=False):
    """Seal the pending rows and move the rows of the previous key to the current one. Raises
    `secret_seal.SecretKeyUnavailable` when there is no current key (a dry run included: it would have nothing to do
    with the rows)."""
    if not secret_seal.key_status().can_seal:
        raise secret_seal.SecretKeyUnavailable()
    current_kid = secret_seal.key_status().current_kid
    sealed, changed, failed, unreadable = [], [], [], []
    for name, value, is_secret in _rows(session):
        if not value:
            continue
        if secret_seal.is_sealed(value):
            reason = _opens(name, value)
            if reason is not None:
                if _is_secret_row(name, is_secret):
                    unreadable.append((name, reason))
                continue
            if secret_seal.kid_of(value) == current_kid:
                continue
            reseal = True             # opens, with the previous key: seal it again with the current one
        elif _is_secret_row(name, is_secret):
            reseal = False
        else:
            continue
        if dry_run:
            sealed.append(name)
            continue
        try:
            plain = secret_seal.open_value(name, value) if reseal else value
            new = secret_seal.seal(name, plain)
            done = _compare_and_set(
                session, 'UPDATE system_setting SET value = :new, is_secret = true WHERE key = :name AND value = :old',
                {'new': new, 'name': name, 'old': value})
        except Exception as exc:
            _log_failure('sealing', name, exc)
            failed.append(name)
            continue
        (sealed if done else changed).append(name)
    return SealResult(tuple(sealed), tuple(changed), tuple(failed), tuple(unreadable))


def unseal_all(session, dry_run=False):
    """Write every sealed row that opens as plain text. A row that does not open stays as it is and is returned in
    `unreadable`."""
    unsealed, changed, failed, unreadable = [], [], [], []
    for name, value, _is_secret in _rows(session):
        if not secret_seal.is_sealed(value):
            continue
        try:
            plain = secret_seal.open_value(name, value)
        except secret_seal.SecretUnreadable as exc:
            unreadable.append((name, exc.reason))
            continue
        if dry_run:
            unsealed.append(name)
            continue
        try:
            done = _compare_and_set(session, 'UPDATE system_setting SET value = :new WHERE key = :name AND value = :old',
                                    {'new': plain, 'name': name, 'old': value})
        except Exception as exc:
            _log_failure('unsealing', name, exc)
            failed.append(name)
            continue
        (unsealed if done else changed).append(name)
    return UnsealResult(tuple(unsealed), tuple(changed), tuple(failed), tuple(unreadable))


def forget_unreadable(session, names=None, dry_run=False):
    """Delete the secret rows whose sealed value does not open: the ones named in `names`, or every one when `names`
    is None. A named row that does not exist, is not sealed, does open or is not a secret (`_is_secret_row`: text
    starting with the marker in a setting the pages print) is refused with a code and left alone: this is not how a
    secret that works, or a setting that is not a secret, is removed."""
    listed = _rows(session)
    rows = {name: value for name, value, _is_secret in listed}
    marked = {name: value for name, value in rows.items()
              if value and secret_seal.is_sealed(value) and _opens(name, value) is not None}
    secret = {name for name, _value, is_secret in listed if _is_secret_row(name, is_secret)}
    unreadable = {name: value for name, value in marked.items() if name in secret}
    refused = []
    if names is None:
        targets = sorted(unreadable)
    else:
        targets = []
        for name in dict.fromkeys(names):
            if name in unreadable:
                targets.append(name)
            elif name not in rows:
                refused.append((name, NOT_FOUND))
            elif not (rows[name] and secret_seal.is_sealed(rows[name])):
                refused.append((name, NOT_SEALED))
            elif name in marked:
                refused.append((name, NOT_SECRET))
            else:
                refused.append((name, READABLE))
    forgotten, changed, failed = [], [], []
    for name in targets:
        if dry_run:
            forgotten.append(name)
            continue
        try:
            done = _compare_and_set(session, 'DELETE FROM system_setting WHERE key = :name AND value = :old',
                                    {'name': name, 'old': unreadable[name]})
        except Exception as exc:
            _log_failure('forgetting', name, exc)
            failed.append(name)
            continue
        (forgotten if done else changed).append(name)
    return ForgetResult(tuple(forgotten), tuple(refused), tuple(changed), tuple(failed))
