"""KC-03 (plan §2.4): the one guard that keeps a read-only role (`manager`) from changing anything.

A signed-in person whose role is read-only (`utils/roles.is_read_only`) gets 403 for every request whose method is
not GET, HEAD or OPTIONS, unless its endpoint is in `ALLOWED_WRITE_ENDPOINTS`. The guard runs before every other
before-request handler (CSRF included) and before any route's own access decision, so a refusal is always this 403:
never a CSRF 400, a redirect with a flash or a 404 from a route's own check. `tests/test_kc_03_manager_role.py` walks
every POST/PUT/PATCH/DELETE rule in `app.url_map` as a manager and expects exactly that.

Hiding a button is a courtesy; this guard is the guarantee. It does not replace the write decisions
(`require_product_access`, `admin_required`, `ActionCapabilityService`, ...), which never name the read-only role.

- The allow-list holds the endpoints that write only the person's own row: signing in and out, the interface
  language, hint and report-mail preferences, dismissing What's new and the hint card. A new endpoint joins it on
  purpose, with the test's copy of the list changed in the same commit.
- Token-authenticated requests (`/api/*` with an API token, the scan runner callback, tracker webhooks) carry no
  session user, so `current_user` is anonymous and the guard does not apply; the token's own scope does. A manager
  cannot make a token: `/config/api-tokens` and the integration wizard's token are admin and sec_admin only.
- No audit row (a refused click is not a change); one INFO line, as `utils/auth._log_hidden_refusal` writes.
- The shared account of a public demo (`services/demo_mode.py`) is asked about first: it has its own allow-list, which is
  shorter, and closed pages as well.
- The answer carries no exception text (SEC-07): `{'error': 'read_only_role'}` for JSON clients, else the 403 page
  with one fixed sentence.
"""
import logging

from flask import jsonify, request
from flask_babel import lazy_gettext

from utils.roles import is_read_only

logger = logging.getLogger(__name__)

SAFE_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS'})

#: Endpoints a read-only person may POST to: each writes only that person's own row (or nothing).
ALLOWED_WRITE_ENDPOINTS = frozenset({
    'auth.start',                       # Continue on the sign-in page (no session user yet, kept for the record)
    'auth.logout',
    'preferences.set_locale',
    'preferences.save_hints',
    'preferences.reset_hints',
    'preferences.save_email_notifications',
    'preferences.save_project_email_notifications',
    'whats_new.dismiss',
    'hints.next_hint',
    'hints.dismiss',
    'hints.turn_off',
})

#: The JSON body of a refusal.
REFUSAL_ERROR = 'read_only_role'
#: The sentence the 403 page shows. Lazy: the module is imported before any request has a locale.
REFUSAL_NOTE = lazy_gettext('Your role can see every project but cannot change anything.')


def refusal(user):
    """The 403 answer for a read-only person's write request, or None when the request may go on."""
    if request.method in SAFE_METHODS:
        return None
    if not getattr(user, 'is_authenticated', False) or not is_read_only(user):
        return None
    if request.endpoint in ALLOWED_WRITE_ENDPOINTS:
        return None
    logger.info('Read-only role refused: %s %s (endpoint %s) for user %s', request.method, request.path,
                request.endpoint, getattr(user, 'id', None))
    from routes.errors import error_page, wants_json
    if wants_json():
        return jsonify({'error': REFUSAL_ERROR}), 403
    return error_page(403, note=str(REFUSAL_NOTE))


def guard():
    """The before-request handler (`register`)."""
    from flask_login import current_user
    from services import demo_mode
    # SITE-01: the shared account of a public demo has its own, shorter lists, whatever its role (None for all others).
    refused = demo_mode.refusal()
    return refused if refused is not None else refusal(current_user)


def register(app):
    """Run the guard first among the app's before-request handlers: before CSRFProtect's check, so a manager's form
    without a token is answered 403 like every other write of theirs, not 400."""
    app.before_request_funcs.setdefault(None, []).insert(0, guard)
