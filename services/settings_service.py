import os
import logging
import time
from itertools import chain

from flask import g, has_request_context
from sqlalchemy import event, text as sql_text
from sqlalchemy.orm import Session

from models import db, SystemSetting
from utils.errors import N_

logger = logging.getLogger(__name__)

# PERF-02: one database read per setting key per request. The session's identity map does not help here: it
# holds its objects weakly, and a `SystemSetting` row nobody references is collected as soon as `get()` returns,
# so every `get()` of the same key was a new SELECT (one page read `system_setting` 450 times; /findings 33).
# The memo lives on `flask.g`, so it exists only inside a request and dies with it (app.py drops it in a
# `teardown_request`: a request run inside an app context that outlives it shares that context's `g`); a job or a
# script that reads a setting in a loop still sees every change. Any flush that touches a `SystemSetting` row --
# through this service or through `db.session` directly -- empties it (`_forget_settings_on_flush`), and so does a
# bulk statement on the table (`Query.delete()` / `Query.update()`, `session.execute(delete(SystemSetting)...)`),
# which changes rows without a flush of them (`_forget_settings_on_bulk_write`). Raw SQL text is the one write the
# session cannot see: its author calls `forget_request_memo()`.
# SEC-24: the memo holds a sealed row's opened value (in memory, for this request only), or `_Unreadable` for one that
# did not open, so a second read in the same request neither opens it again nor mistakes it for "no row".
_MEMO_ATTR = '_settings_request_memo'
_MISSING = object()  #: memo value for "no row, or a NULL value, in the database"
#: SEC-24: the (key, reason) pairs this request has already logged as unreadable (kept across a flush, dropped with
#: the request).
_LOGGED_ATTR = '_settings_unreadable_logged'
#: SEC-24: outside a request (a scheduled job, a command), an unreadable row is logged at most once per this many
#: seconds per key and reason, per process: a job that reads the same key in a loop does not flood the log.
UNREADABLE_LOG_INTERVAL_SECONDS = 600
_unreadable_logged_at = {}

#: SEC-24: what `SettingsService.secret_state` answers.
SECRET_UNSET = 'unset'
SECRET_SET = 'set'
SECRET_UNREADABLE = 'unreadable'


#: SEC-24: what a person who asked for a stored secret (reveal, a Test button) is told when it cannot be opened. The
#: one definition of the sentence; shown in the request's language by `secret_unreadable_message()`. It names no row
#: and carries no text of the failure (the row's name and the reason code are in the log, `_note_unreadable`).
SECRET_UNREADABLE_MSGID = N_("This secret is stored but cannot be read: the installation's settings encryption key is "
                             "missing or is not the key it was saved with. Enter the secret again.")


def secret_unreadable_message():
    """`SECRET_UNREADABLE_MSGID` in the request's language (a plain `str`)."""
    from flask_babel import gettext
    return gettext(SECRET_UNREADABLE_MSGID)


#: SEC-24: what a person is told who typed a value that starts with the sealed marker (`secret_seal.MARKER`). Every
#: reader takes such a stored value for an encrypted one, so it would be unreadable from the moment it was saved: no
#: write path stores it (`carries_sealed_marker`). The one definition of the sentence; it quotes nothing of the value.
SEALED_MARKER_MSGID = N_('This value was not accepted: it starts with "sealed:", a prefix the application keeps for '
                         'the values it encrypts. Enter a different value.')


def sealed_marker_message():
    """`SEALED_MARKER_MSGID` in the request's language (a plain `str`)."""
    from flask_babel import gettext
    return gettext(SEALED_MARKER_MSGID)


def carries_sealed_marker(value):
    """Whether `value`, as a person typed it, would be taken for a sealed value once stored (SEC-24): its text starts
    with the sealed marker, before or after the surrounding white space is trimmed (some forms trim, some do not).
    Every path that stores a typed value asks this first and answers `sealed_marker_message()`."""
    from services import secret_seal
    return isinstance(value, str) and (secret_seal.is_sealed(value) or secret_seal.is_sealed(value.strip()))


class SealedMarkerRefused(ValueError):
    """`SettingsService.stage()` was handed a value that starts with the sealed marker. It carries the row's name
    only, never the value. The forms check `carries_sealed_marker` first and say `sealed_marker_message()`; this is the
    stop behind them."""

    def __init__(self, key):
        super().__init__(f'the value of {key} starts with the sealed marker and was not stored')
        self.key = key


def read_secret(settings, key):
    """SEC-24: `(value, unreadable)` for the secret `key`, in one read: `settings.get(key)` and False, or None and True
    when the stored value cannot be opened. For a reader that must not take "cannot be read" for "not set": it then
    neither falls back to another credential nor goes on without one, and says so in its own words (a reader that
    only wants the exception calls `get_secret`). A settings object that is not the application's `SettingsService`
    (a test's own) is read through its `get`, as before, and cannot tell: False."""
    if not isinstance(settings, SettingsService):
        return settings.get(key), False
    from services.secret_seal import SecretUnreadable
    try:
        return settings.get_secret(key), False
    except SecretUnreadable:
        return None, True


class _Unreadable:
    """Memo value of a sealed row that did not open: the reason code only (`secret_seal.REASONS`), never the value."""
    __slots__ = ('reason',)

    def __init__(self, reason):
        self.reason = reason

    def __repr__(self):
        return f'<unreadable setting: {self.reason}>'


def _request_memo():
    """The current request's `{key: database value | _MISSING | _Unreadable}`; None outside a request."""
    if not has_request_context():
        return None
    memo = getattr(g, _MEMO_ATTR, None)
    if memo is None:
        memo = {}
        setattr(g, _MEMO_ATTR, memo)
    return memo


def forget_request_memo(*, keep_log=False):
    """Drop the current request's memo (for a direct `system_setting` write that is not an ORM flush). The record of
    what this request logged as unreadable goes too, unless `keep_log` (a flush inside the request)."""
    if has_request_context():
        g.pop(_MEMO_ATTR, None)
        if not keep_log:
            g.pop(_LOGGED_ATTR, None)


@event.listens_for(Session, 'after_flush')
def _forget_settings_on_flush(session, flush_context):
    if not has_request_context() or getattr(g, _MEMO_ATTR, None) is None:
        return
    if any(isinstance(obj, SystemSetting) for obj in chain(session.new, session.dirty, session.deleted)):
        forget_request_memo(keep_log=True)


@event.listens_for(Session, 'do_orm_execute')
def _forget_settings_on_bulk_write(state):
    """A bulk DELETE / UPDATE / INSERT on `system_setting` (`Query.delete(synchronize_session=False)` is how a
    connection's, a registry profile's and a DAST login's secret row is dropped) is not a flush of a `SystemSetting`
    object, so `_forget_settings_on_flush` never sees it: without this the memo kept answering the deleted row's value
    for the rest of the request. Called before the statement runs; the next read asks the database again."""
    if not (state.is_delete or state.is_update or getattr(state, 'is_insert', False)):
        return
    if not has_request_context() or getattr(g, _MEMO_ATTR, None) is None:
        return
    table = getattr(state.statement, 'table', None)
    if getattr(table, 'name', None) == SystemSetting.__tablename__:
        forget_request_memo(keep_log=True)


def _note_unreadable(key, reason):
    """Log that the stored value of `key` cannot be read: the row's name and the reason code, never the value or the
    stored text. Once per request; outside a request once per `UNREADABLE_LOG_INTERVAL_SECONDS` per key and reason."""
    marker = (key, reason)
    if has_request_context():
        logged = getattr(g, _LOGGED_ATTR, None)
        if logged is None:
            logged = set()
            setattr(g, _LOGGED_ATTR, logged)
        if marker in logged:
            return
        logged.add(marker)
    else:
        now = time.monotonic()
        last = _unreadable_logged_at.get(marker)
        if last is not None and now - last < UNREADABLE_LOG_INTERVAL_SECONDS:
            return
        _unreadable_logged_at[marker] = now
    logger.error('SEC-24: the stored secret %s cannot be read (%s); it is treated as not set. Enter it again, or '
                 'restore the settings encryption key it was saved with.', key, reason)


def open_stored(key, stored):
    """The clear text of `stored`, the value of the `system_setting` row `key` (SEC-24): a value without the sealed
    marker as it is (an old clear row, '' or None), a sealed one opened in memory. Raises `secret_seal.SecretUnreadable`
    (a `SettingUnreadable`; the row name and a reason code only) when a sealed value does not open, after logging it
    (`_note_unreadable`). Never returns the stored text of a sealed value.

    For the readers that hold a row themselves instead of asking `SettingsService` (`dast_login_service`,
    `scan_report_signing`, `setting_registry.current`); every one of them treats the exception as "set, but cannot be
    read", never as "not set, try the environment"."""
    from services import secret_seal
    if not secret_seal.is_sealed(stored):
        return stored
    try:
        return secret_seal.open_value(key, stored)
    except secret_seal.SecretUnreadable as exc:
        _note_unreadable(key, exc.reason)
        raise


def stored_state(key, stored):
    """`SECRET_UNSET`, `SECRET_SET` or `SECRET_UNREADABLE` for a row's stored value, without handing the value out:
    unset for None or blank text, unreadable for a sealed value that does not open."""
    from services import secret_seal
    if stored is None:
        return SECRET_UNSET
    try:
        text = open_stored(key, stored)
    except secret_seal.SecretUnreadable:
        return SECRET_UNREADABLE
    return SECRET_SET if str(text or '').strip() else SECRET_UNSET


def _settled(key, stored):
    """What the memo keeps for a row's stored value: `_MISSING` for None, `_Unreadable` for a sealed value that does
    not open, else the clear text."""
    from services import secret_seal
    if stored is None:
        return _MISSING
    try:
        return open_stored(key, stored)
    except secret_seal.SecretUnreadable as exc:
        return _Unreadable(exc.reason)

# SET-05: the one reading of an on/off setting. Before it there were eight: some
# keys counted anything but '0'/'false'/'False' as on, one counted only 'true'
# (case-sensitive), another only '1'. An empty or unrecognised value means the
# key's own default, never a guess.
TRUE_VALUES = frozenset({'1', 'true', 'yes', 'on'})
FALSE_VALUES = frozenset({'0', 'false', 'no', 'off'})
_warned_bool_values = set()


def parse_bool(value, default, key=None):
    """True/False for a stored on/off value; `default` for None, '' or anything unrecognised."""
    if value is None or isinstance(value, bool):
        return default if value is None else value
    text = str(value).strip().lower()
    if text in TRUE_VALUES:
        return True
    if text in FALSE_VALUES:
        return False
    if text and (key, text) not in _warned_bool_values:
        _warned_bool_values.add((key, text))
        logger.warning("Setting %s has an unrecognised on/off value; using its default (%s).",
                       key or '<unnamed>', 'on' if default else 'off')
    return default


#: The app-cache key of the resolved dashboard URL. `BrandingService.invalidate_cache` clears it with the branding
#: context, and every save on the settings page calls that (FDI-07 B3).
DASHBOARD_URL_CACHE_KEY = 'settings:dashboard_url'
DASHBOARD_URL_CACHE_TTL = 300


def get_dashboard_url(settings=None, app=None, fallback='http://localhost:5001'):
    """The public URL used in links: the settings page's value (database, then
    environment), else the value the environment gave at boot, else `fallback`.

    SET-05: the one reader. Eleven places spelled this out by hand, and one of
    them (bulk issue creation) read only the boot value, so a URL changed on the
    settings page never reached the issues it created.

    Read through the app's own settings it is cached in the app cache (FDI-07 B3: the finding page read it from the
    database on every request). A caller that passes its own `settings` gets that read as it is.
    """
    from flask import current_app, has_app_context
    if app is None and has_app_context():
        app = current_app._get_current_object()
    cache = None
    if settings is None and app is not None:
        settings = app.config.get('SETTINGS_SERVICE')
        cache = app.config.get('CACHE')
        if cache:
            try:
                cached = cache.get(DASHBOARD_URL_CACHE_KEY)
            except Exception:
                cached = None
            if cached is not None:
                return cached or fallback
    url = settings.get('DASHBOARD_URL') if settings else None
    if not url and app is not None:
        url = app.config.get('DASHBOARD_URL')
    if cache:
        try:
            cache.set(DASHBOARD_URL_CACHE_KEY, url or '', timeout=DASHBOARD_URL_CACHE_TTL)
        except Exception:
            logger.warning('Could not cache the dashboard URL.', exc_info=True)
    return url or fallback


class SettingUnreadable(Exception):
    """The settings backend could not answer (`SettingsService.get_strict`). Carries no text of the failure: the
    database error is in the log, and it can quote a statement and its parameters."""


class SettingsService:
    #: OSS-01 G12: True only on the application's own instance and only inside `create_app()`, between
    #: `note_table_presence()` seeing that `system_setting` does not exist yet (the first start on an empty database)
    #: and `create_all()`. While it is set, `get()`, `get_secret()`, `secret_state()` and `get_many()` answer as for
    #: "no row" (the environment, then the default) without sending a statement: there is no table to read, and the
    #: failed SELECT was six ERROR lines per gunicorn worker in the first log a new installation reads.
    #: `get_strict()` is not affected. A class attribute, so an instance built without `__init__` has it too.
    table_absent = False

    def __init__(self, app=None):
        self.app = app

    def note_table_presence(self):
        """OSS-01 G12: ask once, at boot, whether `system_setting` exists, and remember "no" in `table_absent`.

        One catalogue read, `to_regclass`: it follows `search_path` like the reads it stands in for, and it answers
        NULL for a missing table instead of failing, so neither this log nor PostgreSQL's gets an error on a first
        start. Only "the table is not there" is quiet. If the question itself fails (connection, permission, anything
        else), that is logged here and the boot goes on as if the table existed: every read is sent, and fails and logs
        exactly as before. Needs an application context; `create_app()` is the only caller and puts `table_absent`
        back to False after its `create_all()`. Returns True when the table exists or could not be asked about.
        """
        try:
            present = db.session.execute(
                sql_text('SELECT to_regclass(:name)'), {'name': SystemSetting.__tablename__}).scalar() is not None
        except Exception:
            logger.warning("Could not ask whether the settings table exists; the boot settings are read as usual.",
                           exc_info=True)
            # PostgreSQL marks the transaction failed after a statement error (as in `_lookup`).
            try:
                db.session.rollback()
            except Exception:
                logger.warning("Could not roll back the failed settings table check", exc_info=True)
            present = True
        self.table_absent = not present
        if self.table_absent:
            logger.info("The settings table does not exist yet (first start on an empty database): the boot settings "
                        "come from the environment until the schema is created.")
        return present

    def _lookup(self, key, *, strict=False):
        """The request memo's entry for `key`, or the database's answer (memoised inside a request): the clear text,
        `_MISSING` or `_Unreadable`. Outside an application context and without `self.app` there is no database to
        ask: `_MISSING`.

        A database error is logged and rolled back; then `strict` raises `SettingUnreadable` and the lenient read
        answers `_MISSING` (the environment), as it always did. SEC-24: a sealed value is opened after the read, outside
        this handler: one that does not open is `_Unreadable`, never the environment."""
        from flask import has_app_context

        memo = _request_memo()
        if memo is not None and key in memo:
            return memo[key]
        if self.table_absent and not strict:
            # OSS-01 G12: `create_app()` saw that the table does not exist yet. Not memoised: it exists a moment later.
            return _MISSING
        try:
            if has_app_context():
                setting = SystemSetting.query.get(key)
                stored = setting.value if setting is not None else None
            elif self.app:
                with self.app.app_context():
                    setting = SystemSetting.query.get(key)
                    stored = setting.value if setting is not None else None
            else:
                return _MISSING
        except Exception as e:
            if strict:
                logger.error("Error fetching setting %s from DB (strict read): %s", key, e)
            else:
                logger.error(f"Error fetching setting {key} from DB (has_context={has_app_context()}): {e}")
            # PostgreSQL marks the transaction failed after a statement error.
            # Falling back to the environment without rolling back poisons every
            # later startup/request query on this scoped session.
            try:
                db.session.rollback()
            except Exception:
                logger.warning("Could not roll back failed settings read", exc_info=True)
            if strict:
                raise SettingUnreadable(key) from None
            return _MISSING
        found = _settled(key, stored)
        if memo is not None and has_app_context():
            memo[key] = found
        return found

    @staticmethod
    def _answer(key, found, default):
        """`get()`'s answer for a `_lookup` result: the environment (then `default`) when there is no row; `default`
        for a value that cannot be read.

        SEC-24: a row that cannot be opened reads as "not set", with one difference: the environment variable of the
        same name is not consulted (the row is there; the environment's value would be another credential). The
        caller's `default` is what it uses when nothing is configured anywhere, so it is the answer here too: a
        reader that wrote `get(key, 587)` or `get(key, 'http://localhost:8080')` gets a value of the type it expects
        and not a None it never had to handle (`create_app()` reads the Keycloak address that way). The stored text
        is never handed out. A secret is therefore never read with a default that is itself a credential or the
        environment's value (`tests/test_sec_24_secret_seal.py` walks the source for one)."""
        if found is _MISSING:
            return os.environ.get(key, default)
        if isinstance(found, _Unreadable):
            return default
        return found

    def get_strict(self, key, default=None):
        """`get()`, except that a failed read raises `SettingUnreadable` instead of answering from the environment or
        the default.

        `get()` turns a database error into "the setting is not set" (it logs, rolls back and falls back), which is
        right for a page and wrong for a decision that must fail closed: a switch read that way looks like "off". A
        row that is absent still falls back to the environment and the default, exactly as `get()` does. Use this
        only where an unreadable backend must be told apart from an unset one (INT-09: the intel feed decision).

        SEC-24: a sealed value that does not open raises `secret_seal.SecretUnreadable` (a `SettingUnreadable` with
        the row name and a reason code): the reader where "not set" would pick another credential, or would be wrong
        to ignore, uses this.
        """
        found = self._lookup(key, strict=True)
        if isinstance(found, _Unreadable):
            from services.secret_seal import SecretUnreadable
            raise SecretUnreadable(key, found.reason)
        return self._answer(key, found, default)

    def get(self, key, default=None):
        """
        Get setting value from database.
        Falls back to environment variable if not found in DB.

        SEC-24: a sealed value is opened in memory. One that cannot be opened answers `default` (None when none was
        given), never the environment variable of the same name and never the stored text (`_answer`); it is logged
        once per request, by name and reason.
        """
        return self._answer(key, self._lookup(key), default)

    def get_secret(self, key, default=None):
        """SEC-24: `get()`, except that a stored value that cannot be opened raises `secret_seal.SecretUnreadable`
        (the row name and a reason code) instead of answering `default`. A database error still answers from the
        environment, as `get()` does: this is strict about the seal only.

        For the readers where "not set" would pick another credential or go on without one (the clone credential
        chain, a scan's registry login, a Test button): they refuse with a fixed sentence instead."""
        found = self._lookup(key)
        if isinstance(found, _Unreadable):
            from services.secret_seal import SecretUnreadable
            raise SecretUnreadable(key, found.reason)
        return self._answer(key, found, default)

    def secret_state(self, key):
        """SEC-24: `SECRET_SET`, `SECRET_UNSET` or `SECRET_UNREADABLE` for `key`, without handing the value out: set
        when `get()` would answer a non-blank text (the database, else the environment), unreadable when its row holds
        a sealed value that does not open. The same read as `get()` (and the same request memo): for the places that
        only ask whether a secret is there (a page's "Set" chip, a readiness row)."""
        found = self._lookup(key)
        if isinstance(found, _Unreadable):
            return SECRET_UNREADABLE
        value = self._answer(key, found, None)
        return SECRET_SET if str(value or '').strip() else SECRET_UNSET

    def get_many(self, keys, defaults=None):
        """`{key: value}` for several keys in one query; each value falls back exactly as `get()` does.

        `defaults` maps a key to its default. Keys already in the request memo are not read again. SEC-24: as in
        `get()`, a sealed value that cannot be opened answers the key's default (None without one), never the
        environment.
        """
        from flask import has_app_context

        keys = list(keys)
        defaults = defaults or {}
        memo = _request_memo()
        pending = [k for k in keys if memo is None or k not in memo]
        db_values = {}
        # OSS-01 G12: with `table_absent` nothing is read and nothing is memoised, as after a failed read.
        read_failed = bool(pending) and self.table_absent
        if pending and not self.table_absent:
            def _read():
                rows = SystemSetting.query.filter(SystemSetting.key.in_(pending)).all()
                return {row.key: row.value for row in rows}
            try:
                if has_app_context():
                    db_values = _read()
                elif self.app:
                    with self.app.app_context():
                        db_values = _read()
            except Exception as e:
                read_failed = True
                db_values = {}
                logger.error(f"Error fetching settings {pending} from DB (has_context={has_app_context()}): {e}")
                try:
                    db.session.rollback()
                except Exception:
                    logger.warning("Could not roll back failed settings read", exc_info=True)
        # Opened outside the handler above: a value that does not open is not a database error.
        settled = {k: _settled(k, db_values.get(k)) for k in pending}
        if memo is not None and not read_failed:
            memo.update(settled)
        result = {}
        for k in keys:
            found = settled[k] if k in settled else memo[k]
            result[k] = self._answer(k, found, defaults.get(k))
        return result

    def set(self, key, value, description=None, is_secret=False):
        """Update or create a system setting in the database.

        SEC-24: a value that starts with the sealed marker is not stored (False): it would be unreadable at once
        (`carries_sealed_marker`; the forms refuse it first, with `sealed_marker_message()`)."""
        from flask import has_app_context

        if carries_sealed_marker(value):
            logger.warning('SEC-24: the setting %s was not saved: the value starts with the sealed marker.', key)
            return False

        def _execute_set():
            if key in ('EXCLUDED_TYPES', 'INCLUDED_PROJECTS'):
                from services.project_policy_service import ProjectPolicyService
                ProjectPolicyService.acquire_policy_mutation_lock(db.session)
            setting = SystemSetting.query.get(key)
            if setting:
                setting.value = str(value)
                if description:
                    setting.description = description
                setting.is_secret = is_secret
            else:
                setting = SystemSetting(
                    key=key,
                    value=str(value),
                    description=description,
                    is_secret=is_secret
                )
                db.session.add(setting)
            db.session.commit()
            return True

        try:
            if has_app_context():
                return _execute_set()
            elif self.app:
                with self.app.app_context():
                    return _execute_set()
            return False
        except Exception as e:
            if is_secret:
                # A database error's text carries the statement's parameters, and one of them is the secret
                # (INT-03 part 2): the log gets the key and the error's class only.
                logger.error("Error saving setting %s: %s (a secret: the error text is not logged)",
                             key, type(e).__name__)
            else:
                logger.error(f"Error saving setting {key}: {e}")
            try:
                db.session.rollback()
            except Exception:
                logger.warning("Could not roll back failed settings write", exc_info=True)
            return False

    @staticmethod
    def _lock_policy_key(key):
        """The project policy keys change who is in scope: their writes serialise on the policy lock (`set()`, `delete()`)."""
        if key in ('EXCLUDED_TYPES', 'INCLUDED_PROJECTS'):
            from services.project_policy_service import ProjectPolicyService
            ProjectPolicyService.acquire_policy_mutation_lock(db.session)

    def stage(self, key, value, is_secret=False):
        """Add or update a setting in the caller's open transaction, without committing (FORMS-F1).

        `set()` commits, and it commits everything else the session holds, so a form that saves a setting next to its own
        rows used to commit them early and left the guarded commit nothing to guard. This writes the row and leaves the
        commit, the rollback and the error handling to the caller; an error propagates. Needs an application context.
        The project policy keys take the same transaction-scoped lock as in `set()`.

        SEC-24: a value that starts with the sealed marker raises `SealedMarkerRefused` before anything is written.
        """
        if carries_sealed_marker(value):
            raise SealedMarkerRefused(key)
        self._lock_policy_key(key)
        setting = SystemSetting.query.get(key)
        if setting:
            setting.value = str(value)
            setting.is_secret = is_secret
        else:
            db.session.add(SystemSetting(key=key, value=str(value), is_secret=is_secret))

    def stage_delete(self, key):
        """Remove a setting in the caller's open transaction, without committing (see `stage()`)."""
        self._lock_policy_key(key)
        setting = SystemSetting.query.get(key)
        if setting:
            db.session.delete(setting)

    def delete(self, key):
        """Remove a setting from the database entirely."""
        from flask import has_app_context

        def _execute_delete():
            if key in ('EXCLUDED_TYPES', 'INCLUDED_PROJECTS'):
                from services.project_policy_service import ProjectPolicyService
                ProjectPolicyService.acquire_policy_mutation_lock(db.session)
            setting = SystemSetting.query.get(key)
            if setting:
                db.session.delete(setting)
                db.session.commit()
                return True
            return False

        try:
            if has_app_context():
                return _execute_delete()
            elif self.app:
                with self.app.app_context():
                    return _execute_delete()
            return False
        except Exception as e:
            logger.error(f"Error deleting setting {key}: {e}")
            try:
                db.session.rollback()
            except Exception:
                logger.warning("Could not roll back failed settings delete", exc_info=True)
            return False

    def get_all(self):
        """Get all settings from DB"""
        return SystemSetting.query.all()

    def get_bool(self, key, default):
        """An on/off setting through `parse_bool`: database, then environment, then `default` (SEC-24: `default` too
        for a stored value that cannot be opened)."""
        return parse_bool(self.get(key), default, key=key)

    def get_list(self, key, default=None):
        """Helper to get a comma-separated list as a Python list"""
        val = self.get(key)
        if val:
            return [v.strip() for v in val.split(',') if v.strip()]
        return default or []
