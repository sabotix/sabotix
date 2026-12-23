import os
import re
import uuid
import logging
from urllib.parse import urlencode
from datetime import datetime, timezone
from flask import Blueprint, render_template, redirect, url_for, session, current_app, request, make_response
from authlib.integrations.flask_client import OAuth
from flask_login import login_user, logout_user, login_required, current_user
from models import db, User
from services import rate_limiter, user_identity, whats_new
from utils.display_name import resolve_display_name
from utils.errors import log_internal_error
from utils.role_mapping import configured_manager_group, role_from_groups
from utils.safe_redirect import safe_local_path

auth_bp = Blueprint('auth', __name__)
oauth = OAuth()
logger = logging.getLogger(__name__)

def setup_oauth(app):
    import requests
    from services.settings_service import SettingsService
    settings = SettingsService(app)
    
    oauth.init_app(app)
    
    # 1. Keycloak (Dynamic)
    keycloak_url = settings.get('KEYCLOAK_URL', os.environ.get('KEYCLOAK_URL', 'http://localhost:8080')).rstrip('/')
    realm = settings.get('KEYCLOAK_REALM', os.environ.get('KEYCLOAK_REALM', 'master'))
    client_id_kc = settings.get('KEYCLOAK_CLIENT_ID', os.environ.get('KEYCLOAK_CLIENT_ID'))
    # SEC-24: no default here. `get()` already answers the environment when there is no row, and a stored secret
    # that cannot be opened answers the default: with the environment's value as the default it would become that
    # other credential.
    client_secret_kc = settings.get('KEYCLOAK_CLIENT_SECRET')
    verify_ssl = os.environ.get('OIDC_VERIFY_SSL', 'true').lower() == 'true'
    
    if client_id_kc:
        metadata_url = f"{keycloak_url}/realms/{realm}/.well-known/openid-configuration"
        metadata = None
        try:
            resp = requests.get(metadata_url, verify=verify_ssl, timeout=10)
            if resp.status_code == 200:
                metadata = resp.json()
                logger.info(f"Successfully fetched Keycloak metadata from {keycloak_url}")
        except Exception:
            pass

        oauth.register(
            name='keycloak',
            client_id=client_id_kc,
            client_secret=client_secret_kc,
            server_metadata_url=metadata_url,
            server_metadata_dict=metadata,
            client_kwargs={'scope': 'openid profile email', 'verify': verify_ssl}
        )
        if metadata and 'end_session_endpoint' in metadata:
            app.config['KEYCLOAK_LOGOUT_URL'] = metadata['end_session_endpoint']

    # GitLab dynamic auth removed. Application now explicitly relies on Keycloak 
    # as an Identity Broker to manage GitLab integrations.

# LOGIN-02 (internal plan LOGIN-02): /auth/login is a page, not a springboard. GET draws it;
# "Continue" POSTs to auth.start, which starts the OIDC flow; every callback failure and the logout land back on the
# page with a one-time state carried in the session (PRG), never in the URL. Nothing on the page forwards by itself.
# LOGIN-04 (internal plan LOGIN-04): every sign-in goes through Keycloak and the dashboard
# never collects identity input. "Continue" sends `kc_idp_hint` (services/login_idp_hint.py) so Keycloak goes straight
# to the identity provider; "Other sign-in options" and "Sign in with a different account" send an empty
# `kc_idp_hint=` so Keycloak's own page is shown even when its Identity Provider Redirector has a default provider. A
# person the application refuses (deactivated here, no e-mail address in the token, or LOGIN-08 step 2: an unverified
# e-mail that matched an account linked to another Keycloak subject) is signed out of Keycloak at
# once with the id_token of that very sign-in, so Continue does not silently bring the same identity back.

#: The states the page can show. 'signed_out_local' is drawn as 'signed_out' with the "could not be told" sentence.
#: 'unverified_email' is LOGIN-08 step 2: an unverified e-mail that matched an account linked to another subject.
LOGIN_STATES = ('unreachable', 'access_denied', 'expired', 'deactivated', 'no_email', 'unverified_email',
                'signed_out', 'signed_out_local')
#: The refusals that end Keycloak's session (LOGIN-04 D3a); each carries `local: True` when Keycloak could not be told.
REFUSED_STATES = ('deactivated', 'no_email', 'unverified_email')


def _role_home(user):
    """Where a signed-in user lands without a `next`: the 'user' role on My Security, every other role (admin, sec_admin, po, manager) on Projects."""
    if getattr(user, 'role', None) == 'user':
        return url_for('dashboard.developer_home')
    return url_for('dashboard.index')


def _render_login(notice=None, next_path=None, has_hint=False):
    """The sign-in page. `notice` is the one-time {'state': …, 'ref': …, 'local': …} dict from the session; an unknown
    or malformed one draws the default page. `next_path` must already have passed safe_local_path. `has_hint` says
    whether Continue goes straight to an identity provider; without one, "Other sign-in options" would be the same
    button twice and is not drawn (LOGIN-04, P1-4)."""
    state = notice.get('state') if isinstance(notice, dict) else None
    if state not in LOGIN_STATES:
        state = None
    reference = None
    if state == 'unreachable':
        ref = notice.get('ref')
        reference = f'LOGIN-{ref}' if isinstance(ref, str) and re.fullmatch(r'[0-9a-f]{12}', ref) else None
    local_only = state == 'signed_out_local' or (state in REFUSED_STATES and notice.get('local') is True)
    html = render_template(
        'login.html',
        state='signed_out' if state == 'signed_out_local' else state,
        local_only=local_only,
        reference=reference,
        next_path=next_path,
        has_hint=bool(has_hint),
    )
    return make_response(html)


@auth_bp.after_request
def _no_store(response):
    """Nothing under /auth is cached: the page carries a CSRF token and a one-time state ("signed out" must not come
    back stale from the back button), and the redirects carry the OIDC state."""
    response.headers['Cache-Control'] = 'no-store'
    return response


@auth_bp.route('/login', methods=['GET'])
@rate_limiter.limiter.limit(lambda: rate_limiter.LOGIN_LIMIT)
def login():
    """The sign-in page. A signed-in visitor is sent on (K-T7). `next` is checked here, put in a hidden field and
    checked again on POST and at the callback; it never reaches the sign-in service."""
    next_arg = request.args.get('next')
    next_path = safe_local_path(next_arg)
    if next_arg and not next_path:
        logger.warning("Blocked open redirect attempt to: %r", next_arg)

    if current_user.is_authenticated:
        # A notice left by a callback replayed while signed in (a second tab, the back button) is not theirs to see.
        session.pop('login_notice', None)
        return redirect(next_path or _role_home(current_user))

    notice = session.pop('login_notice', None)
    from services.login_idp_hint import resolve_idp_hint
    return _render_login(notice=notice, next_path=next_path, has_hint=resolve_idp_hint() is not None)


@auth_bp.route('/login', methods=['POST'], endpoint='start')
@rate_limiter.limiter.limit(lambda: rate_limiter.LOGIN_LIMIT)
def start():
    """The "Continue" button: start the OIDC flow (CSRF-protected by CSRFProtect), straight to the identity provider
    when there is a hint (`kc_idp_hint`, services/login_idp_hint.py). `other=1` ("Other sign-in options") and
    `switch=1` ("Sign in with a different account", the deactivated page) start it with an **empty** `kc_idp_hint=`:
    Keycloak shows its own page (the break-glass account, another provider) even when its Identity Provider Redirector
    has a default provider (LOGIN-04, D1a). No `prompt=login` any more (D3a): a refused person is signed out of
    Keycloak by the callback itself. An `email` field posted by a page from before 0.8.3 is ignored."""
    next_arg = request.form.get('next')
    next_path = safe_local_path(next_arg)
    if next_arg and not next_path:
        logger.warning("Blocked open redirect attempt to: %r", next_arg)

    if current_user.is_authenticated:
        return redirect(next_path or _role_home(current_user))

    session.pop('next_url', None)
    if next_path:
        session['next_url'] = next_path
        logger.info("Capture next_url for redirect: %r", next_path)

    from services.login_idp_hint import EMPTY_HINT, resolve_idp_hint
    params = {}
    if request.form.get('switch') == '1' or request.form.get('other') == '1':
        params['kc_idp_hint'] = EMPTY_HINT
    else:
        idp_hint = resolve_idp_hint()
        if idp_hint:
            params['kc_idp_hint'] = idp_hint

    logger.info("Initiating login flow via Keycloak Broker (kc_idp_hint=%r)", params.get('kc_idp_hint'))
    try:
        return oauth.keycloak.authorize_redirect(url_for('auth.callback', _external=True), **params)
    except Exception as exc:
        session['login_notice'] = {'state': 'unreachable', 'ref': log_internal_error('LOGIN', exc)}
        return redirect(url_for('auth.login'))


#: OAuth errors that are Keycloak's answer, not a crash of ours (LOGIN-05): logged at WARNING with the reference.
#: login_required and interaction_required come back only for prompt=none, which the app never sends.
_PROVIDER_ANSWERS = ('login_required', 'interaction_required', 'server_error')


def _classify_callback_error(exc):
    """The page state for a failed callback (plan §3.4), as the one-time `login_notice` dict. Each failure is also
    counted by class in the shared cache for Job Health's Sign-in card (LOGIN-05, services/login_signals.py)."""
    from services.login_signals import count_callback_failure
    cls, notice = _callback_failure(exc)
    count_callback_failure(cls)
    return notice


def _callback_failure(exc):
    """(failure class, notice). authlib raises OAuthError for `?error=` *before* it checks `state`, so the error code
    and its description can be made up by anyone: the description is never shown and is logged only as a truncated
    repr, and the class comes from a fixed list. An unexpected failure gets a reference that is also in the log."""
    from authlib.integrations.base_client.errors import MismatchingStateError, MissingTokenError, OAuthError

    if isinstance(exc, (MismatchingStateError, MissingTokenError)):
        logger.warning("Sign-in callback: state missing or not ours (%s)", type(exc).__name__)
        return 'state', {'state': 'expired'}
    if isinstance(exc, OAuthError):
        code = exc.error if isinstance(exc.error, str) else ''
        description = exc.description if isinstance(exc.description, str) else ''
        if code == 'access_denied':
            logger.warning("Sign-in callback: access_denied (%r)", description[:200])
            return 'access_denied', {'state': 'access_denied'}
        if code in ('temporarily_unavailable', 'invalid_grant'):
            # temporarily_unavailable is Keycloak's authentication_expired; invalid_grant an expired or used code.
            logger.warning("Sign-in callback: %s (%r)", code, description[:200])
            return 'expired', {'state': 'expired'}
        ref = uuid.uuid4().hex[:12]
        provider_answer = code in _PROVIDER_ANSWERS
        log = logger.warning if provider_answer else logger.error
        log("[LOGIN] [correlation_id=%s] OAuthError error=%r description=%r", ref, code[:64], description[:200])
        return ('provider_error' if provider_answer else 'oauth_error'), {'state': 'unreachable', 'ref': ref}
    # The rest: the token or discovery endpoint unreachable (requests errors, HTTP 5xx), an id_token that does not
    # validate, or oauth.keycloak missing (AttributeError: KEYCLOAK_CLIENT_ID is empty). Logged with the traceback.
    return 'exception', {'state': 'unreachable', 'ref': log_internal_error('LOGIN', exc)}


#: What the sign-in callback still needs from the session that existed before it.
_KEPT_ACROSS_SIGN_IN = ('next_url',)


def _rotate_session_id():
    """A new session id for the signed-in user (session fixation): the id the browser arrived with is dead afterwards.

    Flask-Session's server-side interface (production: Redis) has `regenerate`; the signed-cookie session of a
    deployment without Redis has no id to rotate and is left alone. The old session's other contents are dropped, so
    nothing planted under a known id comes along; `next_url` is carried over. `regenerate` does nothing for an empty
    session, and authlib has just taken its state out of this one, so it is marked first.
    """
    regenerate = getattr(current_app.session_interface, 'regenerate', None)
    if regenerate is None:
        return
    kept = {key: session[key] for key in _KEPT_ACROSS_SIGN_IN if key in session}
    session.permanent = True
    regenerate(session)
    session.clear()
    session.update(kept)


@auth_bp.route('/callback')
@rate_limiter.limiter.limit(lambda: rate_limiter.CALLBACK_LIMIT)
def callback():
    try:
        # We only use Keycloak now
        token = oauth.keycloak.authorize_access_token()
        user_info = token.get('userinfo')

        user_id = str(user_info.get('sub'))
        user_email = user_info.get('email')
        # KC-02: the real name, not the login name (KC-01 users sign in with their e-mail).
        user_name = resolve_display_name(
            name=user_info.get('name'),
            given_name=user_info.get('given_name'),
            family_name=user_info.get('family_name'),
            username=user_info.get('preferred_username'),
            email=user_email,
        )

        # Clean old tokens if present
        session.pop('gitlab_token', None)

    except Exception as exc:
        # PRG: the page is drawn at /auth/login, once, and never forwards by itself, so a failing token endpoint no
        # longer bounces the browser between the sign-in service and this callback.
        session['login_notice'] = _classify_callback_error(exc)
        return redirect(url_for('auth.login'))

    if not user_email:
        # LOGIN-04 (P2-1): the e-mail is the identity (KC-02). Without one there is nobody to match, and
        # `filter_by(email=None)` would have found any row with a NULL e-mail. Not signed in; Keycloak is told to end
        # its session, or Continue would bring the same identity straight back through SSO.
        logger.warning("Sign-in refused: the token for subject %r carries no e-mail address", user_id)
        from utils.audit import log_action
        log_action('login_blocked', target_type='user', target_id=user_id,
                   detail="Sign-in refused: the identity carries no e-mail address")
        return _leave_sign_in_service(token.get('id_token'), {'state': 'no_email'},
                                      local_notice={'state': 'no_email', 'local': True})

    # The e-mail is the person (KC-02); then the row linked to this subject (an e-mail changed in Keycloak); else a new
    # row. LOGIN-06: the row's id is the local key and is never rewritten. A new subject for a known e-mail (an account
    # deleted and re-created in Keycloak, a changed IdP link) is recorded in `keycloak_subject` and audited below.
    match = user_identity.match_email(db.session, user_email)  # LOGIN-07: case-insensitive; F2: exact match first
    if match.refused:
        # LOGIN-07-F2: rows that differ only by the case of their e-mail, one of them deactivated. Whichever row this
        # sign-in picked, it could be the deactivated person coming in through the active twin, so it is refused like
        # a deactivated account: no row is changed or linked, and Keycloak's session is ended. No actor: which of the
        # rows is the person is exactly what cannot be told.
        logger.warning("Login blocked: the e-mail matches %d accounts that differ only by case and one is "
                       "deactivated (local id %s)", match.count, match.user.id)
        from utils.audit import log_action
        log_action('login_blocked', target_type='user', target_id=match.user.id,
                   detail=(f"Sign-in refused: the e-mail address matches {match.count} accounts that differ only by "
                           f"the case of their e-mail, and one of them is deactivated in this application"))
        refused_state = user_identity.email_verified_state(user_info)
        if refused_state:
            _record_unverified_match(match.user, refused_state,
                                     user_identity.subject_change(match.user, user_id) is None,
                                     'Refused sign-in', actor=None)
        return _leave_sign_in_service(token.get('id_token'), {'state': 'deactivated'},
                                      local_notice={'state': 'deactivated', 'local': True})
    user = match.user
    matched_by_email = user is not None
    # LOGIN-08 step 1: observed. 'false'/'absent' for an e-mail match without a verified e-mail, else None.
    unverified_state = user_identity.email_verified_state(user_info) if matched_by_email else None
    if matched_by_email and user_identity.unverified_link_refused(user, user_id, unverified_state):
        # LOGIN-08 step 2: before anything on the row is touched, and before the deactivated check, because this
        # identity is not shown to be the account's person and learns nothing about the account's state.
        return _refuse_unverified_link(user, user_id, unverified_state, token.get('id_token'))
    if not user:
        user = user_identity.find_by_subject(db.session, user_id)

    subject_change = None
    is_new_account = not user
    if not user:
        user = user_identity.new_user(db.session, user_id, user_name, user_email)
        db.session.add(user)
    else:
        if user_name:
            user.name = user_name  # never overwrite a stored name with an empty one
        if user_identity.normalize_email(user.email) != user_identity.normalize_email(user_email):
            # Review 086 A1 (LOGIN-08): a row found by its subject takes the token's new e-mail only when Keycloak has
            # verified it; an unverified address would make this row the owner of somebody else's e-mail for every
            # e-mail-keyed reader. Kept, and recorded like LOGIN-08's observations.
            kept_state = None if matched_by_email else user_identity.email_verified_state(user_info)
            if kept_state:
                _record_unverified_email_kept(user, kept_state)
            else:
                user.email = user_identity.normalize_email(user_email)  # LOGIN-07: a case-only difference never rewrites it
        subject_change = user_identity.subject_change(user, user_id)
        if subject_change:
            user_identity.warn_subject_change(user, subject_change, 'sign-in')
            user_identity.record_subject(user, user_id)

    if user and user.role == 'deactivated':
        # Not signed in: no id_token in the session, no login_user. LOGIN-04 (D3a): Keycloak's session is ended at
        # once with this sign-in's id_token, so Continue does not bring the same identity straight back through SSO;
        # the page says the organisation's own provider may still remember them. The button on the page
        # ("Sign in with a different account", auth.start switch=1) sends the empty hint, which shows Keycloak's page.
        change_detail = (user_identity.change_detail(user, subject_change, 'refused sign-in, not recorded')
                         if subject_change else None)
        db.session.rollback()
        logger.warning("Login blocked for deactivated account: user id %s", user.id)
        from utils.audit import log_action
        if change_detail:
            # LOGIN-06: the link is not recorded for a refused person, so every refused attempt says it again.
            log_action(user_identity.SUBJECT_CHANGED_ACTION, target_type='user', target_id=user.id,
                       detail=change_detail, actor=user)
        log_action('login_blocked', target_type='user', target_id=user.id,
                   detail="Sign-in refused: the account is deactivated in this application", actor=user)
        if unverified_state:
            # LOGIN-07-F3 (LOGIN-08 step 1): a refused sign-in matched by e-mail is counted too, under its own source,
            # so step 2 is judged on every e-mail match and not only on the accepted ones.
            _record_unverified_match(user, unverified_state, subject_change is None, 'Refused sign-in', actor=user)
        return _leave_sign_in_service(token.get('id_token'), {'state': 'deactivated'},
                                      local_notice={'state': 'deactivated', 'local': True})

    _rotate_session_id()

    # Enforce the 30-minute TTL configured in app.py
    session.permanent = True
    # Keep ONLY the ID token string in session to prevent 4KB CSRF cookie limits. Written for an accepted user only.
    session['id_token'] = token.get('id_token')
    session.pop('login_notice', None)

    # Dynamic role mapping from the 'groups' claim (a Group Membership mapper on the client: an array of group paths).
    # LOGIN-04 (P2-2): one rule with the sync (utils/role_mapping.py): the last path segment, so a nested group gives
    # the same role here and in KeycloakService.sync_local_users.
    keycloak_groups = user_info.get('groups', [])
    # Log non-sensitive group info only at debug level
    logger.debug(f"Keycloak groups for {user_email}: {keycloak_groups}")
    # KC-03: the manager group is a setting (KEYCLOAK_MANAGER_GROUP), read here as the sync reads it.
    previous_role = user.role
    user.role = role_from_groups(keycloak_groups, configured_manager_group())
    if not is_new_account and previous_role != user.role:
        # KC-03: a role the sign-in changes is recorded like the one the sync job changes (`role_change`, SIEM 1001),
        # in the sign-in's own transaction. The change comes from the person's Keycloak groups, not from a choice of
        # theirs, so the actor is the sign-in's role mapping and not the person. A sign-in that finds the same role,
        # and a first sign-in (no earlier role), write nothing.
        from utils.audit import log_action, system_actor
        log_action('role_change', target_type='user', target_id=user.id,
                   detail=f"Changed {user.name} ({user.email}) from '{previous_role}' to '{user.role}' "
                          f"(Keycloak sign-in)",
                   session=db.session, commit=False, actor=system_actor('keycloak_sign_in'))

    user.last_login = datetime.now(timezone.utc)
    if subject_change:
        # LOGIN-06: the new link and its audit row commit together (decision mode); SIEM gets it through the outbox.
        from utils.audit import log_action
        log_action(user_identity.SUBJECT_CHANGED_ACTION, target_type='user', target_id=user.id,
                   detail=user_identity.change_detail(user, subject_change, 'sign-in'),
                   session=db.session, commit=False, actor=user)
    db.session.commit()

    if unverified_state:
        # LOGIN-08 step 1: after the sign-in's own commit and best-effort, so the observation can never refuse anyone.
        _record_unverified_match(user, unverified_state, subject_change is None, 'Sign-in', actor=user)

    logger.info(f"User logged in via Keycloak Broker: {user_name} ({user_email}) | Role: {user.role}")
    login_user(user)

    from utils.audit import log_action
    log_action('login', detail=f"User logged in via Keycloak | Role: {user.role}")

    # Checked again here: a session captured before the check above was
    # tightened can still hold an unsafe value.
    next_url = safe_local_path(session.pop('next_url', None))
    if next_url:
        logger.info("Redirecting user to saved next_url: %r", next_url)
        return redirect(next_url)

    # 'user' role lands on their personal security overview by default --
    # admin/sec_admin/po keep the org-wide Products dashboard, since they
    # manage/oversee across products rather than working their own assigned
    # set.
    return redirect(_role_home(user))

def _refuse_unverified_link(user, subject, state, id_token):
    """LOGIN-08 step 2: the e-mail matched an account linked to another Keycloak subject and Keycloak has not verified
    the address. Not signed in, no row changed, no subject recorded; Keycloak's session is ended with this sign-in's
    id_token, as for a deactivated account. No actor: that the identity is the account's person is exactly what is not
    shown. An administrator who verifies the e-mail in Keycloak lets the next sign-in link the account (LOGIN-06)."""
    db.session.rollback()   # nothing is staged; a refusal must not leave anything for a later commit either way
    user_identity.warn_refused_link(user, subject, state, 'Sign-in')
    from utils.audit import log_action
    log_action('login_blocked', target_type='user', target_id=user.id,
               detail=user_identity.refused_link_detail(user, subject, state, 'Sign-in'))
    _record_unverified_match(user, state, False, 'Refused sign-in', actor=None, refused_link=True)
    return _leave_sign_in_service(id_token, {'state': 'unverified_email'},
                                  local_notice={'state': 'unverified_email', 'local': True})


def _record_unverified_email_kept(user, state):
    """Review 086 A1: a sign-in found this row by its Keycloak subject with a changed, unverified e-mail; the stored
    e-mail was kept. Logged and audited (best-effort, own session); no e-mail address in either."""
    try:
        user_identity.warn_unverified_email_kept(user, 'Sign-in', state)
        from utils.audit import log_action
        log_action(user_identity.UNVERIFIED_MATCH_ACTION, target_type='user', target_id=user.id,
                   detail=user_identity.unverified_email_kept_detail('Sign-in', state), actor=user)
    except Exception as exc:
        logger.error("LOGIN-08: the kept e-mail could not be recorded (%s)", type(exc).__name__)


def _record_unverified_match(user, state, same_subject, source, actor, refused_link=False):
    """LOGIN-08 step 1: an e-mail match without a verified e-mail, logged and audited (best-effort, own session).

    Never changes the outcome: a failure is logged by its class only. `source` is 'Sign-in' for an accepted sign-in
    and 'Refused sign-in' for a refused one (LOGIN-07-F3), so the observation query tells them apart; `refused_link`
    marks LOGIN-08 step 2's refusal (an unverified e-mail with another subject)."""
    try:
        user_identity.warn_unverified_match(user, source, state, same_subject)
        from utils.audit import log_action
        log_action(user_identity.UNVERIFIED_MATCH_ACTION, target_type='user', target_id=user.id,
                   detail=user_identity.unverified_match_detail(source, state, same_subject, refused_link),
                   actor=actor)
    except Exception as exc:
        logger.error("LOGIN-08: the unverified e-mail match could not be recorded (%s)", type(exc).__name__)


@auth_bp.route('/dev_login')
def dev_login():
    """Development-only login for local testing."""
    if not current_app.debug:
        # Return 404 in production to not reveal the endpoint exists
        from flask import abort
        abort(404)
    
    logger.warning("Development backdoor login accessed.")
    user = User("dev-id", "Dev User", "dev@example.com")
    if db.session.get(User, user.id) is None:   # only a new row: merge would overwrite the stored value
        user.whats_new_dismissed_version = whats_new.version_for_new_account()
    user.last_login = datetime.now(timezone.utc)
    db.session.merge(user)
    db.session.commit()
    login_user(user)
    return redirect(url_for('dashboard.index'))

def _end_session_endpoint():
    """The sign-in service's RP-initiated logout URL, read when it is needed (K-T5): from the provider metadata, which
    authlib loads (and retries) on first use, else the boot-time snapshot. None when neither is known."""
    try:
        endpoint = oauth.keycloak.load_server_metadata().get('end_session_endpoint')
        if isinstance(endpoint, str) and endpoint:
            return endpoint
    except Exception as exc:
        logger.warning("Logout: provider metadata unavailable (%s)", type(exc).__name__)
    endpoint = current_app.config.get('KEYCLOAK_LOGOUT_URL')
    return endpoint if isinstance(endpoint, str) and endpoint else None


def _leave_sign_in_service(id_token, notice, local_notice):
    """RP-initiated logout at the sign-in service, landing on /auth/login with the one-time `notice` (K-T5; LOGIN-04
    D3a for a refused person).

    With the end-session endpoint known and an id_token in hand the browser is sent there; Keycloak ends its session
    and comes back to exactly /auth/login (no query string: the value registered on the client, LOGIN-03, matched as
    is), where `notice` is drawn. Otherwise the page is drawn at once with `local_notice` and never forwards by
    itself: the service's session may still be alive, and the page says so."""
    logout_url = _end_session_endpoint()
    if logout_url and id_token:
        session['login_notice'] = notice
        params = urlencode({
            'post_logout_redirect_uri': url_for('auth.login', _external=True),
            'id_token_hint': id_token,
        })
        logger.info("Redirecting to Keycloak for remote logout (%s)", notice.get('state'))
        return redirect(f"{logout_url}?{params}")
    session['login_notice'] = local_notice
    return redirect(url_for('auth.login'))


@auth_bp.route('/logout', methods=['POST'])
@login_required
def logout():
    name = current_user.name
    from utils.audit import log_action
    log_action('logout', detail=f"User {name} initiated logout")

    id_token = session.get('id_token')
    logout_user()
    # The whole session goes (next_url, id_token, WN-01's whats_new_shown_for, I18N-11's
    # locale_prompt_closed_for, flask-login's keys); only the one-time
    # page state is written back.
    session.clear()
    logger.info(f"User {name} logged out successfully.")

    # The sign-in service could not be told: 'signed_out_local' says so, and the page does not forward (its session
    # may still be alive).
    return _leave_sign_in_service(id_token, {'state': 'signed_out'}, {'state': 'signed_out_local'})
