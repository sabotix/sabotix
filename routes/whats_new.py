"""What's new (WN-01): the window after a release, "don't show again", and the full list.

Whether a page gets the window is decided on the finished response, not by the view: only then is it known that
the response is a full page (base.html's `data-app-shell`) answered 200 to a GET. A redirect, a POST, an error page,
JSON or a fragment never gets it (organizer decision 5).

The page itself only receives an empty placeholder with a fixed URL; `initWhatsNew` fetches the window from
`/whats-new/window` (organizer decision, 2026-09-28, option b). No entry text or link enters a page's HTML, so no
page, test or link audit sees the window's content. The session flag is written when the placeholder is placed, so
"Close" needs no request of its own; logout clears it (decision 1). Without JavaScript the window is skipped for that
session and appears in the next one, unless it was dismissed.
"""
from flask import Blueprint, jsonify, make_response, render_template, request, session, url_for
from flask_login import current_user, login_required

from models import db
from services import demo_mode, whats_new
from utils.helpers import get_app_version

whats_new_bp = Blueprint('whats_new', __name__, url_prefix='/whats-new')

SESSION_FLAG = 'whats_new_shown_for'
SHELL_MARKER = b'data-app-shell'
# I18N-11: the first-sign-in language dialog wins; this window then waits for the next page view.
LOCALE_PROMPT_MARKER = b'data-locale-prompt-src'
# Pages the window must not cover: its own page, its fragment, the sign-in round trip and the user guide (its files
# are passed through untouched; the "guide not built" page is listed so the guide's addresses never carry it).
EXCLUDED_ENDPOINTS = {'whats_new.page', 'whats_new.window', 'auth.login', 'auth.callback', 'auth.dev_login',
                      'auth.logout', 'static', 'userdocs.home', 'userdocs.page', 'userdocs.offline_zip'}


def _pending_for_current_user(current):
    return whats_new.pending(current_user.role, current_user.whats_new_dismissed_version, current)


@whats_new_bp.route('', methods=['GET'])
@login_required
def page():
    current = get_app_version()
    return render_template('whats_new.html', releases=whats_new.released(current_user.role, current),
                           highlights=whats_new.highlights_for(current_user.role), current_version=current)


@whats_new_bp.route('/window', methods=['GET'])
@login_required
def window():
    """The window for the signed-in user, computed here from their own row; 204 when nothing is pending.

    Takes no parameters, so it cannot be asked about another user or another version. It writes nothing: the
    session flag belongs to the placeholder, the dismissal to "Don't show again".
    """
    current = get_app_version()
    releases = _pending_for_current_user(current)
    if releases:
        role, dismissed = current_user.role, current_user.whats_new_dismissed_version
        response = make_response(render_template(
            'partials/whats_new_modal.html', releases=releases, current_version=current,
            more=whats_new.more_than_shown(role, dismissed, current),
            card=whats_new.card_for(current_user.id, role, current)))
    else:
        response = make_response('', 204)
    response.headers['Cache-Control'] = 'no-store'
    return response


@whats_new_bp.route('/dismiss', methods=['POST'])
@login_required
def dismiss():
    """"Don't show again": the user's own row only, up to the running release. A personal preference, not audited."""
    current = get_app_version()
    current_user.whats_new_dismissed_version = current
    db.session.commit()
    session[SESSION_FLAG] = current
    return jsonify({'dismissed_version': current})


def _wants_window(response):
    if request.method != 'GET' or response.status_code != 200 or response.mimetype != 'text/html':
        return False
    if response.direct_passthrough or response.is_streamed:
        return False
    if request.endpoint in EXCLUDED_ENDPOINTS or request.headers.get('HX-Request') \
            or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return False
    return bool(getattr(current_user, 'is_authenticated', False)) and not demo_mode.is_shared_account(current_user)


@whats_new_bp.after_app_request
def add_window(response):
    if not _wants_window(response):
        return response
    current = get_app_version()
    if session.get(SESSION_FLAG) == current:
        return response
    body = response.get_data()
    at = body.rfind(b'</body>')
    if at < 0 or SHELL_MARKER not in body or LOCALE_PROMPT_MARKER in body:
        return response
    if not _pending_for_current_user(current):
        return response
    # A fixed URL and nothing else: no user data, no entry text, no links.
    placeholder = f'<div hidden data-whats-new-src="{url_for("whats_new.window")}"></div>'.encode('utf-8')
    response.set_data(body[:at] + placeholder + body[at:])
    session[SESSION_FLAG] = current
    return response
