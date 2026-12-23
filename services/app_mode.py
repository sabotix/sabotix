"""APP_MODE: the one place that decides whether this instance is production (SET-05).

Two questions, answered differently on purpose:

- **Behaviour** -- send email, send chat, skip developer-only logging: database
  first, through SettingsService (database row, else environment). An admin who
  changes Application Mode on the settings page changes this immediately.
- **Security** -- require FLASK_SECRET_KEY, mark the session cookie Secure, send
  HSTS: strict when *either* the environment or the database says production,
  decided once at boot. The database cannot relax what the environment set, and
  when the database cannot be read the environment decides alone. Choosing
  "development" on the settings page therefore never switches these off.

Before this module the three readers disagreed: boot checks read the
environment, email and AI review read the database, and chat notifications
imported a name that does not exist and so always fell back to the environment.
"""
import logging
import os

logger = logging.getLogger(__name__)

PRODUCTION = 'production'
DEVELOPMENT = 'development'
_VALID = (PRODUCTION, DEVELOPMENT)
_warned = set()


def normalize(raw):
    """'production' / 'development', or None for anything else."""
    if raw is None:
        return None
    value = str(raw).strip().lower()
    return value if value in _VALID else None


def _env_mode():
    return normalize(os.environ.get('APP_MODE')) or DEVELOPMENT


def _warn_once(raw):
    if raw not in _warned:
        _warned.add(raw)
        logger.warning("APP_MODE value %r is neither 'production' nor 'development'; using the environment's mode.",
                       raw)


def _settings(settings):
    if settings is not None:
        return settings
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return current_app.config.get('SETTINGS_SERVICE')
    except Exception:
        return None
    return None


def _boot_config_mode():
    """app.config['APP_MODE'], for a caller with no settings service (a bare
    Flask app, a script); the real app always has one."""
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return normalize(current_app.config.get('APP_MODE'))
    except Exception:
        return None
    return None


def current_mode(settings=None):
    """The behaviour mode: database first, then environment, then development.

    Without a settings service the order is app.config's boot value, then the
    environment -- what the email path did before SET-05.
    """
    settings = _settings(settings)
    if settings is None:
        return _boot_config_mode() or _env_mode()
    raw = None
    if settings is not None:
        try:
            raw = settings.get('APP_MODE')
        except Exception:
            logger.warning("Could not read APP_MODE from settings; using the environment.", exc_info=True)
            raw = None
    mode = normalize(raw)
    if mode is None:
        if raw not in (None, ''):
            _warn_once(raw)
        mode = _env_mode()
    return mode


def is_production(settings=None):
    return current_mode(settings) == PRODUCTION


def security_strict(read_database=True):
    """Strict security posture: production in the environment OR in the database.

    Reads the row directly, not through SettingsService.get, so a failed read is
    logged as a failed read instead of quietly becoming the environment's answer.

    `read_database=False` (OSS-01 G12) is for `create_app()` alone, when it has
    seen that the settings table does not exist yet (the first start on an empty
    database): there is no row that could say production, so the environment
    decides and no statement is sent. That is the answer the failed read gave.
    """
    if _env_mode() == PRODUCTION:
        return True
    if not read_database:
        return False
    try:
        from models import SystemSetting, db
        row = db.session.get(SystemSetting, 'APP_MODE')
        return row is not None and normalize(row.value) == PRODUCTION
    except Exception:
        logger.warning("APP_MODE: the database could not be read at boot; the environment decides alone.",
                       exc_info=True)
        try:
            from models import db
            db.session.rollback()
        except Exception:
            logger.warning("APP_MODE: rollback after the failed read also failed.", exc_info=True)
        return False
