"""Contextual hints (WN-06): the placeholder on a page view, the card, and its buttons.

Same pattern as the what's-new window (WN-01): a page only ever receives an empty placeholder with a fixed URL and its
own endpoint name, never hint text. The placeholder is placed only when a hint is due (`hints.is_due`: the two admin
settings, read once per request, the user row and the session; no hint table), so the card request fires at most
about once per frequency window. The card
comes from POST /hints/next, which checks everything again, may still answer 204, and records the hint as shown with an
atomic claim of the user's slot (a request that loses the claim answers 204); it is a POST because it writes.

The what's-new window wins its own page: no hint on a page that got its placeholder. The first-sign-in language
dialog (I18N-11) wins over both, on the page that carries it. A later page may carry a
hint (there is no quiet period: the window is placed once per sign-in, so a 24-hour rule would have hidden hints
from everyone who does not dismiss the window). This handler must run
after `whats_new.add_window`; Flask runs after-request handlers in reverse registration order, so app.py registers
this blueprint before the what's-new one (pinned by a test).
"""
from flask import Blueprint, abort, jsonify, make_response, render_template, request, session, url_for
from flask_login import current_user, login_required

from models import db
from services import hints
from utils.audit import human_actor, log_action

hints_bp = Blueprint('hints', __name__, url_prefix='/hints')

SHELL_MARKER = b'data-app-shell'
WHATS_NEW_MARKER = b'data-whats-new-src'
LOCALE_PROMPT_MARKER = b'data-locale-prompt-src'   # I18N-11: the language dialog is never stacked with a hint


def _no_store(response):
    response.headers['Cache-Control'] = 'no-store'
    return response


@hints_bp.route('/next', methods=['POST'])
@login_required
def next_hint():
    """The card for this user on this page, or 204. Records the hint as shown."""
    page = request.form.get('page', '')
    if page not in hints.HINT_ENDPOINTS:
        return _no_store(make_response('', 204))
    hint = hints.pick(current_user, page, session)
    if hint is None:
        return _no_store(make_response('', 204))
    if not hints.record_shown(current_user, hint, session):
        # Another request (a second tab) took the user's slot first: no card, nothing recorded.
        return _no_store(make_response('', 204))
    return _no_store(make_response(render_template(
        'partials/hint_card.html', hint=hint, kind_label=hints.KIND_LABELS[hint.kind])))


@hints_bp.route('/<key>/dismiss', methods=['POST'])
@login_required
def dismiss(key):
    """"Don't show this again", for one hint. A personal choice, not audited (like the what's-new dismissal)."""
    if key not in {h.key for h in hints.HINTS}:
        abort(404)
    hints.dismiss(current_user, key)
    # A fixed answer, not the request's key (SEC-07 f, fortify-0.7.4 232807):
    # initHints (static/js/secops.js) only reads the status.
    return jsonify({'dismissed': True})


@hints_bp.route('/off', methods=['POST'])
@login_required
def turn_off():
    """"Turn off hints", from the card: the same switch as the preferences page."""
    if current_user.hints_enabled is not False:
        current_user.hints_enabled = False
        db.session.commit()
        log_action('user_hint_preferences_change', target_type='user', target_id=str(current_user.id),
                   detail='hints off (from a hint)', actor=human_actor(current_user))
    return jsonify({'hints_enabled': False})


def _wants_hint(response):
    if request.method != 'GET' or response.status_code != 200 or response.mimetype != 'text/html':
        return False
    if response.direct_passthrough or response.is_streamed:
        return False
    if request.endpoint not in hints.HINT_ENDPOINTS or request.headers.get('HX-Request') \
            or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return False
    return bool(getattr(current_user, 'is_authenticated', False))


@hints_bp.after_app_request
def add_placeholder(response):
    if not _wants_hint(response):
        return response
    if not hints.is_due(current_user, session):
        return response
    body = response.get_data()
    at = body.rfind(b'</body>')
    if at < 0 or SHELL_MARKER not in body or WHATS_NEW_MARKER in body \
            or LOCALE_PROMPT_MARKER in body:
        return response
    # A fixed URL and the page's endpoint name: no hint text, no user data.
    placeholder = (f'<div hidden data-hint-src="{url_for("hints.next_hint")}" '
                   f'data-hint-page="{request.endpoint}"></div>').encode('utf-8')
    response.set_data(body[:at] + placeholder + body[at:])
    return response
