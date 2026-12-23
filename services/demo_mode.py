"""The shared account of a public demo (deploy/demo/README.md).

One account is used by every visitor at once, and anybody can be a visitor. `DEMO_SHARED_ACCOUNT` (the account's e-mail;
unset everywhere else, and then nothing in this module does anything) names it. The rules, each decided here and nowhere
else:

- **It changes nothing.** `refusal()` is asked by the guard that runs before every view (services/read_only_guard.py): a
  request that is not a GET passes only when its endpoint is in `demo_routes.OPEN_WRITES`, and a GET only when it is in
  `demo_routes.OPEN_PAGES`. A new route is closed until somebody lists it.
- **It reads as a security administrator.** The role on its row stays the read-only `manager`. `account_for_request()`
  hands the request a `DemoVisitor` in place of the row, whose `role` answers `sec_admin` while an open page is being
  read, and the stored role at any other time. Without the variable, or without this module, the account is a manager.
- **It does not learn who else has an account.** `mask_response()` takes the names and e-mail addresses of real accounts
  and the prefixes of API tokens out of everything it is sent.
- **It has no API token** (`owns_token`, asked by services/api_token_service.py).
- What the dashboard keeps "for the person" would be kept for all of them: the language is kept in the visitor's own
  session (preferences.set_locale, locale_service.select_locale), and the what's-new window is not shown.

`DEMO_REQUEST_URL` (optional) is where a refusal sends somebody who wants more.

The shared account is also shown a small card asking for a star on the product's public repository (`ask_card`), with
`DEMO_LINKEDIN_URL` (optional) for a comment.
"""
import html
import json
import logging
import os
import re
from urllib.parse import quote

from flask import flash, g, has_request_context, jsonify, redirect, request
from flask_babel import gettext
from markupsafe import Markup

from services.demo_routes import CLOSED_ARGUMENTS, INVENTED_PERSON, OPEN_PAGES, OPEN_SETTINGS, OPEN_WRITES
from services.product_identity import source_code_url

logger = logging.getLogger(__name__)

#: The Flask session key of the shared account's language.
LOCALE_SESSION_KEY = 'demo_locale'

SAFE_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS'})
#: What the shared account reads as. Never written anywhere.
READING_ROLE = 'sec_admin'
#: The code of a refusal in JSON.
REFUSAL_ERROR = 'demo_read_only'


def shared_address() -> str:
    return (os.environ.get('DEMO_SHARED_ACCOUNT') or '').strip().lower()


def is_shared_account(user) -> bool:
    address = shared_address()
    if not address:
        return False
    return (getattr(user, 'email', None) or '').strip().lower() == address


def owns_token(token) -> bool:
    """Whether the shared account made this API token. Such a token is never made and never accepted."""
    address = shared_address()
    return bool(address) and (getattr(token, 'created_by_email', None) or '').strip().lower() == address


# -- what it may open and send --------------------------------------------------------------------------------------

def page_is_open(endpoint, view_args=None, arguments=()) -> bool:
    """Whether the shared account may GET this page."""
    if endpoint not in OPEN_PAGES:
        return False
    if endpoint == 'config.settings' and (view_args or {}).get('category') not in OPEN_SETTINGS:
        return False
    if endpoint == 'profile.person_profile' and not str((view_args or {}).get('user_id')).startswith(INVENTED_PERSON):
        return False
    return not any(name in arguments for name in CLOSED_ARGUMENTS.get(endpoint, ()))


def _reading() -> bool:
    return (has_request_context() and request.method in SAFE_METHODS
            and page_is_open(request.endpoint, request.view_args, [k for k, v in request.args.items() if v.strip()]))


class DemoVisitor:
    """The shared account's row as one request sees it: the same values, read only, and `role` as described above."""

    __slots__ = ('_account',)

    def __init__(self, account):
        object.__setattr__(self, '_account', account)

    @property
    def role(self):
        # Asked on every read, never remembered: outside an open page the answer is the stored role.
        return READING_ROLE if is_shared_account(self._account) and _reading() else self._account.role

    def __getattr__(self, name):
        return getattr(self._account, name)

    def __setattr__(self, name, value):
        raise AttributeError(f'the shared demo account is read only ({name})')

    def __eq__(self, other):
        return self._account == getattr(other, '_account', other)

    def __hash__(self):
        return hash(self._account)


def account_for_request(user):
    """What the login manager hands out for `user`: the row itself, for everybody but the shared account."""
    return DemoVisitor(user) if is_shared_account(user) else user


# -- the refusal ------------------------------------------------------------------------------------------------------

def _web_address(value) -> str:
    """`value` when it is an http(s) address, else ''."""
    address = (value or '').strip()
    return address if address.lower().startswith(('https://', 'http://')) else ''


def request_url() -> str:
    """Where to ask for a demo of one's own, or '' (only an http(s) address is one)."""
    return _web_address(os.environ.get('DEMO_REQUEST_URL'))


def _with_link(sentence):
    address = request_url()
    if not address:
        return Markup.escape(sentence)
    return Markup('%s <a href="%s" class="alert-link" target="_blank" rel="noopener noreferrer">%s</a>') % (
        sentence, address, gettext('Request a demo'))


def _is_navigation() -> bool:
    """Whether the browser will show the answer as a page. Browsers say so; for one that does not, the usual rule."""
    from routes.errors import wants_json
    mode = request.headers.get('Sec-Fetch-Mode')
    return mode == 'navigate' if mode else not wants_json()


def refusal():
    """The answer to a request the shared account may not make, or None when the request may go on (and always None for
    everybody else, without looking at who it is while no shared account is named)."""
    if not shared_address() or request.endpoint == 'static':
        return None
    from flask_login import current_user
    if not getattr(current_user, 'is_authenticated', False) or not is_shared_account(current_user):
        return None
    reads = request.method in SAFE_METHODS
    if request.endpoint in OPEN_WRITES or (reads and (request.endpoint is None or _reading())):
        return None
    logger.info('Demo account refused: %s %s (endpoint %s)', request.method, request.path, request.endpoint)
    g.upload_rejection_skip = True      # the API's list of refused uploads (upload_rejection_service) is a row as well
    sentence = gettext('This page is not open in the demo.') if reads else \
        gettext('This is a demo; changes are switched off.')
    if not _is_navigation():
        address = request_url()
        text = f'{sentence} {gettext("Request a demo")}: {address}' if address else sentence
        return jsonify({'ok': False, 'success': False, 'code': REFUSAL_ERROR, 'error': text, 'message': text,
                        'detail': text}), 403
    if reads:
        from routes.errors import error_page
        return error_page(403, note=_with_link(sentence))
    from utils.safe_redirect import safe_referrer
    flash(_with_link(sentence), 'warning')
    return redirect(safe_referrer() or '/', code=303)


# -- what it is asked for ---------------------------------------------------------------------------------------------

def ask_card(user):
    """What the card asking for a star and a comment links to (partials/demo_ask.html), or None for no card: it is the
    shared account's alone, and only where the product names its public repository."""
    if not is_shared_account(user):
        return None
    # The product's own repository, never the operator's SOURCE_CODE_URL: the card asks a star for the product.
    repository = source_code_url()
    if not repository:
        return None
    return {'repository_url': repository, 'linkedin_url': _web_address(os.environ.get('DEMO_LINKEDIN_URL'))}


# -- what it is sent --------------------------------------------------------------------------------------------------

#: The invented people of the demo have addresses here: RFC 2606 keeps these domains free, so no real person has one.
_INVENTED = re.compile(r'@example\.(com|org|net)$', re.IGNORECASE)
#: A token's readable beginning (`api_token_service.generate_api_token`).
_TOKEN = re.compile(r'sec_live_[0-9a-f]+')
_MASKED_TYPES = ('text/', 'application/json', 'application/xml')


def _spellings(value):
    """`value` as it can stand in a page: as it is, escaped for HTML, inside a JSON string, in an address."""
    return {value, html.escape(value), str(Markup.escape(value)), json.dumps(value)[1:-1], quote(value),
            quote(value, safe='')}


def _real_accounts():
    """(addresses, names) of the accounts that are neither invented nor the shared one."""
    from models import db
    from models.dashboard import User
    from models.native import NativeAppUser
    rows = [(email, name) for email, name in db.session.query(User.email, User.name)]
    rows += [(email or username, f'{first or ""} {last or ""}') for email, username, first, last in db.session.query(
        NativeAppUser.email, NativeAppUser.username, NativeAppUser.first_name, NativeAppUser.last_name)]
    addresses, names = set(), set()
    for email, name in rows:
        email, name = (email or '').strip(), ' '.join((name or '').split())
        if _INVENTED.search(email) or email.lower() == shared_address():
            continue
        if '@' in email:
            addresses.add(email)
        # One word alone ("Admin") is also a word of the interface.
        if ' ' in name:
            names.add(name)
    return addresses, names


def _mask(text, addresses, names):
    text = _TOKEN.sub('sec_live_***', text)
    for values, shown in ((addresses, '***@***'), (names, '***')):
        spellings = {spelling for value in values for spelling in _spellings(value)}
        if spellings:
            longest_first = '|'.join(re.escape(spelling) for spelling in sorted(spellings, key=len, reverse=True))
            text = re.sub(r'(?<![\w@])(?:' + longest_first + r')(?!\w)', shown, text, flags=re.IGNORECASE)
    return text


def mask_response(response):
    """`after_request`: what the shared account is sent, without other people's names, addresses and token prefixes. When
    that cannot be done the page is not sent."""
    if not shared_address() or request.endpoint == 'static':
        return response
    from flask_login import current_user
    if not is_shared_account(current_user) or response.direct_passthrough or \
            not (response.mimetype or '').startswith(_MASKED_TYPES):
        return response
    try:
        text = response.get_data(as_text=True)
        masked = _mask(text, *_real_accounts())
        if masked != text:
            response.set_data(masked)
        return response
    except Exception as exc:
        from models import db
        from routes.errors import error_page
        from utils.errors import log_internal_error
        db.session.rollback()
        return error_page(500, reference=log_internal_error('DEMO_MASK', exc))
