"""First-sign-in language dialog (I18N-11): offered once to a signed-in user who has never chosen a language.

Same pattern as the what's-new window (WN-01) and the hints (WN-06): the page only receives an empty placeholder with
a fixed URL, and `initLocalePrompt` (static/js/secops.js) fetches the dialog from `/locale-prompt`. No dialog text
enters a page's HTML. Whether a page gets the placeholder is decided on the finished response, so only a full HTML page
answered 200 to a GET can carry it; a redirect, a POST, JSON, a fragment, an error page and the sign-in round trip
never do (`_wants_prompt`), and the machine APIs never do either.

Who: `dashboard_user.locale IS NULL`, existing users included. The browser's `Accept-Language` is read here and only
here, to *preselect* a language (`locale_service.suggest_locale`); with no supported match the dialog preselects the
language the page is rendered in (the admin's default). Nothing is stored until the user presses Save, and Save is the
selector's own route (`preferences.set_locale`: same validation, same `user_locale_change` audit, then a redirect back
to the page, which now renders in the chosen language). `select_locale()` is untouched.

"Closed without saving" lives in the Flask session only (`SESSION_FLAG`, the user's id): the dialog does not come back
on the next page view and does come back at the next sign-in (logout clears the flag). The flag is written when the
placeholder is placed, so closing needs no request of its own, as for the what's-new window. No migration.

No stacked dialogs: this handler must run before `whats_new.add_window` and `hints.add_placeholder`, which both skip
a page that carries this placeholder. Flask runs after-request handlers in reverse registration order, so app.py
registers this blueprint after those two (pinned by a test). The what's-new window then shows on the next page view.
"""
from flask import Blueprint, make_response, render_template, request, session, url_for
from flask_babel import force_locale
from flask_login import current_user, login_required

from services.locale_service import (API_BLUEPRINTS, API_ENDPOINTS, LOCALE_NAMES, SUPPORTED_LOCALES, default_locale,
                                     suggest_locale)

locale_prompt_bp = Blueprint('locale_prompt', __name__, url_prefix='/locale-prompt')

SESSION_FLAG = 'locale_prompt_closed_for'
SHELL_MARKER = b'data-app-shell'
MARKER = b'data-locale-prompt-src'
# Pages the dialog must not cover: its own fragment, the other windows' fragments and the sign-in round trip.
EXCLUDED_ENDPOINTS = {'locale_prompt.fragment', 'whats_new.window', 'auth.login', 'auth.callback',
                      'auth.dev_login', 'auth.logout', 'static', 'userdocs.home', 'userdocs.page',
                      'userdocs.offline_zip'}


def never_chose_a_language(user) -> bool:
    """`locale IS NULL`: the user never used the selector. A stored value, even an old unsupported one, is a choice."""
    return bool(getattr(user, 'is_authenticated', False)) and getattr(user, 'locale', None) is None


@locale_prompt_bp.route('', methods=['GET'])
@login_required
def fragment():
    """The dialog for the signed-in user, rendered in the language it suggests; 204 when there is nothing to ask.

    Takes no parameters and writes nothing. The suggestion comes from this request's Accept-Language (a browser sends
    it with every fetch); with no supported match it is the language the pages render in now.
    """
    if not never_chose_a_language(current_user):
        return _no_store(make_response('', 204))
    suggested = suggest_locale(request.accept_languages)
    preselected = suggested or default_locale()
    # The dialog speaks the language it suggests (a Turkish browser gets Turkish text on an English-default
    # instance). The language names are endonyms and never translated, so the list stays readable either way.
    with force_locale(preselected):
        html = render_template('partials/locale_prompt_modal.html', preselected=preselected,
                               from_browser=suggested is not None,
                               choices=[(code, LOCALE_NAMES[code]) for code in SUPPORTED_LOCALES],
                               set_locale_url=url_for('preferences.set_locale'))
    return _no_store(make_response(html))


def _no_store(response):
    response.headers['Cache-Control'] = 'no-store'
    return response


def _wants_prompt(response):
    if request.method != 'GET' or response.status_code != 200 or response.mimetype != 'text/html':
        return False
    if response.direct_passthrough or response.is_streamed:
        return False
    if request.blueprint in API_BLUEPRINTS or request.endpoint in API_ENDPOINTS:
        return False
    if request.endpoint in EXCLUDED_ENDPOINTS or request.headers.get('HX-Request') \
            or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return False
    return never_chose_a_language(current_user)


@locale_prompt_bp.after_app_request
def add_placeholder(response):
    if not _wants_prompt(response):
        return response
    if session.get(SESSION_FLAG) == str(current_user.get_id()):
        return response
    body = response.get_data()
    at = body.rfind(b'</body>')
    if at < 0 or SHELL_MARKER not in body:
        return response
    # A fixed URL and nothing else: no user data, no dialog text.
    placeholder = f'<div hidden data-locale-prompt-src="{url_for("locale_prompt.fragment")}"></div>'.encode('utf-8')
    response.set_data(body[:at] + placeholder + body[at:])
    session[SESSION_FLAG] = str(current_user.get_id())
    return response
