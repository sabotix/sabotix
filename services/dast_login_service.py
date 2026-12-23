"""DAST-20-D: a Product's scan logins (`n_dast_login`), the credentials an authenticated DAST scan gets its bearer token
with.

Plan: internal plan DAST-20, section 3 (option A, bearer token injection) and part D of section 9; owner
decision DAST-20 Q4 a (a Keycloak scan client with client credentials, or a scan user with the password grant; browser
login later).

- **Who writes.** The same people as the Product's DAST host list (owner decision Q1): the Product's owner, an admin,
  a sec_admin (`dast_scan_host_service.can_manage_product_hosts`). Anyone who reads the routing page reads the list:
  name, host, kind and client id, never the secret, never the token endpoint's path or the user name.
- **What a row says.** One exact host it may be sent to (the host must be on the Product's or the installation's DAST
  host list when the row is written: the SEC-04/SEC-14 rule "the host decides where a credential is sent"), the kind
  (`client_credentials` or `password`), the https token endpoint (on an allow-listed host or the installation's
  Keycloak host), the client id, the user name (password kind), an optional OIDC scope.
- **The secret** (the client secret, or the scan user's password) is the `system_setting` row
  `DAST_LOGIN_<id>_SECRET` (`is_secret`, SET-04 `OWN_EDITOR`: the generic settings form refuses it; the registry-login
  pattern of `PACKAGE_REGISTRY_<id>_SECRET`). It is written here, read only by `dispatch_material` into the attempt's
  Kubernetes Secret, and deleted with the row. It never reaches a page, a manifest, the job snapshot, an audit detail,
  a log line or an API answer.
- **The definition** keeps a login as its `login` option (kind `dast_login`): `assert_usable` refuses a login of
  another Product, a disabled one, or one whose host is not the definition's target host. A run checks it again at
  enqueue (`dast_scan_service.prepare_and_enqueue_dast`) and at dispatch (`dispatch_material`).
- **Audit.** Every change (`dast_login_added`, `_removed`, `_disabled`, `_enabled`, `_secret_replaced`) commits together
  with its audit row; the detail names the login, its host and its kind, never the secret.
"""

from __future__ import annotations

import functools
import re
import unicodedata
from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from services import dast_target
from utils.errors import N_, LocalizedError

KIND_CLIENT_CREDENTIALS = 'client_credentials'
KIND_PASSWORD = 'password'
KINDS = (KIND_CLIENT_CREDENTIALS, KIND_PASSWORD)

NAME_MAX_LENGTH = 64
CLIENT_ID_MAX_LENGTH = 255
USERNAME_MAX_LENGTH = 255
SCOPE_MAX_LENGTH = 500
SECRET_MAX_LENGTH = 4096

_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$')
#: Keycloak's client ids and user names are free text; ours take no space, quote or control character.
_IDENTIFIER = re.compile(r'^[A-Za-z0-9._@+:/-]+$')
#: OIDC scope: space-separated scope tokens (RFC 6749 3.3, printable ASCII without `"` and `\\`).
_SCOPE = re.compile(r'^[\x21\x23-\x5b\x5d-\x7e]+( [\x21\x23-\x5b\x5d-\x7e]+)*$')

ACTION_ADDED = 'dast_login_added'
ACTION_REMOVED = 'dast_login_removed'
ACTION_DISABLED = 'dast_login_disabled'
ACTION_ENABLED = 'dast_login_enabled'
ACTION_SECRET_REPLACED = 'dast_login_secret_replaced'

#: What the runner reports about the login of a ZAP task (`manual_scan_task.dast_auth`, the upload's `dast_auth`).
AUTH_YES = 'yes'
AUTH_NOT_CHECKED = 'not_checked'
AUTH_GRANT_REFUSED = 'grant_refused'
AUTH_GRANT_FAILED = 'grant_failed'
AUTH_TARGET_REFUSED = 'target_refused'
AUTH_LOGIN_MISSING = 'login_missing'
AUTH_STATES = (AUTH_YES, AUTH_NOT_CHECKED, AUTH_GRANT_REFUSED, AUTH_GRANT_FAILED, AUTH_TARGET_REFUSED,
               AUTH_LOGIN_MISSING)
#: The states in which nothing was scanned (the runner's exit 78), with the sentence the scan page shows.
AUTH_FAILURES = {
    # DAST-20-D-F1: never "token" followed by a long word ("token endpoint"): the scan page masks these sentences with
    # scan_log_service.redact_log, whose `token <credential>` shape turned it into "The token [REDACTED] refused".
    AUTH_GRANT_REFUSED: N_('The identity provider refused the scan login (exit code 78), so nothing was scanned. Check '
                           "the login's client id, secret, user and scope on the Hosts tab of the product's DAST "
                           'routing page, and the client in Keycloak.'),
    AUTH_GRANT_FAILED: N_('The scan login got no token (exit code 78): the identity provider did not answer from the '
                          'scan runner, or its answer held no usable token, so nothing was scanned.'),
    AUTH_TARGET_REFUSED: N_('The target did not accept the scan login at its check address (exit code 78), so nothing '
                            'was scanned. The target may not take a bearer token, or the login lacks a role it needs.'),
    AUTH_LOGIN_MISSING: N_('The scan login did not reach the ZAP container (exit code 78), so nothing was scanned. Run '
                           'the scan again; if it repeats, report it with the scan number.'),
}

#: DAST-20-D-F2: the refusals a second attempt would meet again (a wrong secret or scope, a target that does not take
#: the token, a login that never reached the container). The job goes to dead letter at once; with the password grant a
#: retry would also cost a second failed login at the identity provider. `grant_failed` (no answer, no usable token) is
#: a passing fault and keeps the one budgeted retry.
AUTH_NO_RETRY = (AUTH_GRANT_REFUSED, AUTH_TARGET_REFUSED, AUTH_LOGIN_MISSING)
NO_RETRY_SENTENCE = N_('This scan was not retried: the same login would be refused again. Correct the login or the '
                       'target, then run the scan again.')

#: The sentences `dispatch_material` fails a job with (it raises them with the same `N_` literals: a raise must carry
#: its own literal, `tests/test_i18n_09_localized_errors.py`). The scan page's rail reads their msgids to put such a job
#: on the Login step (nothing ran, and the login is why); a test holds the two in step.
LOGIN_GONE_SENTENCE = N_('The DAST login %(name)s this scan was queued with is gone, turned off or no longer for this '
                         'host; the scan was not started. Check the logins on the Hosts tab of the product\'s DAST '
                         'routing page and run the scan again.')
LOGIN_SECRET_UNSET_SENTENCE = N_('The secret of the DAST login %(name)s is not set; the scan was not started.')
DISPATCH_LOGIN_MSGIDS = (LOGIN_GONE_SENTENCE, LOGIN_SECRET_UNSET_SENTENCE)


def refused_state(job):
    """The refusal word (`AUTH_FAILURES`) a ZAP task of `job` reported, or None."""
    for task in getattr(job, 'tasks', None) or []:
        if getattr(task, 'scanner', None) == 'ZAP' and getattr(task, 'dast_auth', None) in AUTH_FAILURES:
            return task.dast_auth
    return None


def no_retry_errors(job):
    """What a DAST job's failure and its dead letter say when a refused login ends it without a retry: the refusal's
    own sentence, then why there was no retry. None when the job is not that case (another scanner, another kind of
    failure, `grant_failed`)."""
    if getattr(job, 'kind', None) != 'dast':
        return None
    state = refused_state(job)
    if state not in AUTH_NO_RETRY:
        return None
    return [LocalizedError(AUTH_FAILURES[state]), LocalizedError(NO_RETRY_SENTENCE)]


def failed_before_the_pod(task):
    """True when the task's stored error is one of `dispatch_material`'s sentences (no pod ever ran for it)."""
    i18n = getattr(task, 'error_i18n', None)
    items = i18n if isinstance(i18n, list) else [i18n]
    return any(isinstance(item, dict) and item.get('msgid') in DISPATCH_LOGIN_MSGIDS for item in items)


#: The mount of the attempt's login Secret in `scanner-zap` (and nowhere else), and its file names.
SECRET_KEYS = ('kind', 'token_url', 'client_id', 'secret', 'username', 'scope')


class DastLoginError(LocalizedError):
    """A login row or a login choice is refused."""
    http_status = 422


class DastLoginForbidden(LocalizedError):
    http_status = 403


class DastLoginNotFound(LocalizedError):
    http_status = 404


class DastLoginConflict(LocalizedError):
    http_status = 409


# ---------------------------------------------------------------------------------------------------------------------
# Authority and reads
# ---------------------------------------------------------------------------------------------------------------------

def can_manage(user, product_type_id) -> bool:
    """The host list's writers write its logins (owner decision Q1)."""
    from services import dast_scan_host_service as hosts
    return hosts.can_manage_product_hosts(user, product_type_id)


def _require(user, product_type_id):
    if not can_manage(user, product_type_id):
        raise DastLoginForbidden(N_("Only the product's owners, an admin or a security admin may change its DAST "
                                    'logins.'))


def secret_key_for(login_id) -> str:
    """The `system_setting` key of a login's secret (SET-04 `OWN_EDITOR` family `DAST_LOGIN_{}_SECRET`)."""
    return f'DAST_LOGIN_{int(login_id)}_SECRET'


def list_rows(session, product_type_id) -> list:
    from models.native import NativeDastLogin
    return (session.query(NativeDastLogin).filter(NativeDastLogin.product_type_id == product_type_id)
            .order_by(func.lower(NativeDastLogin.name), NativeDastLogin.id).all())


def get_row(session, login_id, *, for_update=False):
    from models.native import NativeDastLogin
    row = None
    if isinstance(login_id, int) and not isinstance(login_id, bool):
        query = session.query(NativeDastLogin).filter(NativeDastLogin.id == login_id)
        row = (query.with_for_update() if for_update else query).first()
    if row is None:
        raise DastLoginNotFound(N_('DAST login not found.'))
    return row


def choices_for_project(session, project_id) -> list:
    """The enabled logins a definition of `project_id` may keep: its Product's. `{'id', 'name', 'host'}` only."""
    from models.native import NativeProject
    project = session.get(NativeProject, project_id) if project_id else None
    product_type_id = getattr(project, 'prod_type_id', None)
    if product_type_id is None:
        return []
    return [{'id': row.id, 'name': row.name, 'host': row.host}
            for row in list_rows(session, product_type_id) if row.disabled_at is None]


def has_secret(session, row) -> bool:
    """Whether the login's secret row holds a value (a sealed one that cannot be opened counts: it is set). Reads no
    value."""
    from models.dashboard import SystemSetting
    stored = session.get(SystemSetting, secret_key_for(row.id))
    return stored is not None and bool((stored.value or '').strip())


def secret_state(session, row) -> str:
    """SEC-24: `settings_service.SECRET_SET`, `SECRET_UNSET` or `SECRET_UNREADABLE` for the login's secret, without
    handing it out."""
    from models.dashboard import SystemSetting
    from services.settings_service import stored_state
    key = secret_key_for(row.id)
    stored = session.get(SystemSetting, key)
    return stored_state(key, stored.value if stored is not None else None)


def describe(row) -> str:
    """The audit detail and the log line of a login: name, host, kind and client id. Never the secret."""
    return f'DAST login {row.name} for host {row.host} ({row.kind}, client {row.client_id})'


# ---------------------------------------------------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------------------------------------------------

def _clean(value, *, maximum, pattern, empty, bad, allow_empty=False):
    text = value.strip() if isinstance(value, str) else ''
    if not text:
        if allow_empty:
            return None
        raise DastLoginError(empty)
    if len(text) > maximum or not pattern.match(text) or any(unicodedata.category(c)[0] == 'C' for c in text):
        raise DastLoginError(bad, max=maximum)
    return text


def _normalize_host(host) -> str:
    text = host.strip().lower() if isinstance(host, str) else ''
    if not text:
        raise DastLoginError(N_('Enter the host the login is for.'))
    if any(char in text for char in ':/@?#*') or any(char.isspace() for char in text):
        raise DastLoginError(N_('Enter the host name only, without a scheme, a path, a port or a wildcard.'))
    try:
        return dast_target.normalize_hostname(text)
    except dast_target.TargetRefused as exc:
        raise DastLoginError(dast_target.REFUSALS[exc.code], **exc.params) from None


def _host_listed(session, product_type_id, host) -> bool:
    """Whether an enabled row of the Product's or the installation's DAST host list names `host` (any port, any scheme)."""
    from services import dast_scan_host_service as hosts
    target = dast_target.parse_target(f'https://{host}/')
    return bool(hosts.matching_rows(session, product_type_id, target))


def _keycloak_host(settings_service=None) -> str | None:
    """The host of the installation's own Keycloak (KEYCLOAK_URL), or None when it is not a usable DNS name."""
    from urllib.parse import urlsplit
    if settings_service is None:
        from services.settings_service import SettingsService
        settings_service = SettingsService()
    raw = str(settings_service.get('KEYCLOAK_URL', '') or '').strip()
    try:
        return dast_target.normalize_hostname(urlsplit(raw).hostname or '') if raw else None
    except (dast_target.TargetRefused, ValueError):
        return None


def _normalize_token_url(session, product_type_id, value, settings_service=None) -> str:
    """An https address with a DNS name (no IP literal, no localhost, no user info, no query) on a host of the
    Product's or the installation's DAST host list, or on the installation's Keycloak host."""
    text = value.strip() if isinstance(value, str) else ''
    if not text:
        raise DastLoginError(N_('Enter the token endpoint of the login.'))
    try:
        target = dast_target.parse_target(text)
    except dast_target.TargetRefused as exc:
        raise DastLoginError(dast_target.REFUSALS[exc.code], **exc.params) from None
    if target.scheme != 'https':
        raise DastLoginError(N_('The token endpoint must be an https:// address.'))
    if not (_host_listed(session, product_type_id, target.host) or target.host == _keycloak_host(settings_service)):
        raise DastLoginError(N_('The token endpoint %(host)s is neither on the DAST host list nor the Keycloak of this '
                                'installation. List its host first, so the secret is sent only where its owner '
                                'allowed.'), host=target.host)
    return target.url


def _normalize_secret(secret) -> str:
    if not isinstance(secret, str) or not secret.strip():
        raise DastLoginError(N_('Enter the secret of the login: the client secret, or the password of the scan user.'))
    if len(secret) > SECRET_MAX_LENGTH or any(unicodedata.category(c)[0] == 'C' for c in secret):
        raise DastLoginError(N_('The secret may not hold a line break or another control character, and is at most '
                                '%(max)s characters.'), max=SECRET_MAX_LENGTH)
    from services.settings_service import SEALED_MARKER_MSGID, carries_sealed_marker
    if carries_sealed_marker(secret):
        # SEC-24: stored, it would be taken for an encrypted value and be unreadable at once.
        raise DastLoginError(SEALED_MARKER_MSGID)
    return secret


# ---------------------------------------------------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------------------------------------------------

def _rolls_back(write):
    """A refused or failed write leaves nothing behind in the session."""
    @functools.wraps(write)
    def wrapper(session, *args, **kwargs):
        try:
            return write(session, *args, **kwargs)
        except Exception:
            session.rollback()
            raise
    return wrapper


def _now():
    return datetime.now(timezone.utc)


def _store_secret(session, row, secret):
    from models.dashboard import SystemSetting
    key = secret_key_for(row.id)
    stored = session.get(SystemSetting, key)
    if stored is None:
        session.add(SystemSetting(key=key, value=secret, description=f'Secret of DAST login {row.name}',
                                  is_secret=True))
    else:
        stored.value = secret
        stored.is_secret = True
    row.secret_setting_key = key


def _commit(session, row_id, action, actor, detail):
    from utils.audit import commit_audited_transaction
    commit_audited_transaction(action, target_type='dast_login', target_id=str(row_id), detail=detail,
                               session=session, actor=actor)


@_rolls_back
def add_login(session, user, *, product_type_id, name, host, kind, token_url, client_id, secret, username=None,
              scope=None, settings_service=None):
    """Add a login to the Product. The host must be listed (Product or installation rows), the token endpoint https on
    a listed host or the installation's Keycloak host; one name per Product whatever its case (a concurrent writer that
    wins is a conflict, SQLSTATE 23505; any other integrity error is raised as it is). The row, its secret setting and
    the `dast_login_added` audit row commit together."""
    from models.native import NativeDastLogin, NativeProduct
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import human_actor
    if session.get(NativeProduct, product_type_id) is None:
        raise DastLoginNotFound(N_('Product not found.'))
    _require(user, product_type_id)
    actor = human_actor(user)
    name = _clean(name, maximum=NAME_MAX_LENGTH, pattern=_NAME, empty=N_('Enter a name for the login.'),
                  bad=N_('The name starts with a letter or digit and holds letters, digits, spaces, dots, hyphens and '
                         'underscores, at most %(max)s characters.'))
    host = _normalize_host(host)
    if not _host_listed(session, product_type_id, host):
        raise DastLoginError(N_('%(host)s is not on the DAST host list of this product or of the installation. List '
                                'the host first; a login is sent only to a listed host.'), host=host)
    if kind not in KINDS:
        raise DastLoginError(N_('The kind is a scan client (client credentials) or a scan user (password).'))
    token_url = _normalize_token_url(session, product_type_id, token_url, settings_service)
    client_id = _clean(client_id, maximum=CLIENT_ID_MAX_LENGTH, pattern=_IDENTIFIER,
                       empty=N_('Enter the client id of the login.'),
                       bad=N_('The client id holds a character it may not hold, or is longer than %(max)s characters.'))
    if kind == KIND_PASSWORD:
        username = _clean(username, maximum=USERNAME_MAX_LENGTH, pattern=_IDENTIFIER,
                          empty=N_('A scan user login needs the user name.'),
                          bad=N_('The user name holds a character it may not hold, or is longer than %(max)s '
                                 'characters.'))
    else:
        username = None
    scope = _clean(scope, maximum=SCOPE_MAX_LENGTH, pattern=_SCOPE, empty='', allow_empty=True,
                   bad=N_('The scope is space-separated scope names, at most %(max)s characters.'))
    secret = _normalize_secret(secret)
    if (session.query(NativeDastLogin.id)
            .filter(NativeDastLogin.product_type_id == product_type_id,
                    func.lower(NativeDastLogin.name) == name.lower()).first()) is not None:
        raise DastLoginConflict(N_('This product already has a DAST login called %(name)s.'), name=name)
    row = NativeDastLogin(product_type_id=product_type_id, name=name, host=host, kind=kind, token_url=token_url,
                          client_id=client_id, username=username, scope=scope,
                          created_by_email=actor.email or None, created_at=_now())
    session.add(row)
    try:
        with session.begin_nested():
            session.flush()
    except IntegrityError as exc:
        session.rollback()
        if _is_unique_violation(exc):
            raise DastLoginConflict(N_('This product already has a DAST login called %(name)s.'), name=name) from None
        raise
    _store_secret(session, row, secret)
    session.flush()
    _commit(session, row.id, ACTION_ADDED, actor, describe(row))
    return row


def _own_row(session, user, product_type_id, login_id):
    row = get_row(session, login_id, for_update=True)
    if row.product_type_id != product_type_id:
        raise DastLoginNotFound(N_('DAST login not found.'))
    _require(user, row.product_type_id)
    return row


@_rolls_back
def replace_secret(session, user, product_type_id, login_id, secret):
    """Write a new secret for the login (rotation). The old value is overwritten; the audit row says so, without
    either value."""
    from utils.audit import human_actor
    row = _own_row(session, user, product_type_id, login_id)
    secret = _normalize_secret(secret)
    actor = human_actor(user)
    _store_secret(session, row, secret)
    session.flush()
    _commit(session, row.id, ACTION_SECRET_REPLACED, actor, describe(row) + ': secret replaced')
    return row


@_rolls_back
def set_disabled(session, user, product_type_id, login_id, disabled: bool):
    """Switch a login off or on. A definition keeps it, but a run refuses an off login. No change, no audit row."""
    from utils.audit import human_actor
    row = _own_row(session, user, product_type_id, login_id)
    if bool(row.disabled_at) == bool(disabled):
        session.rollback()
        return row
    actor = human_actor(user)
    row.disabled_at = _now() if disabled else None
    session.flush()
    _commit(session, row.id, ACTION_DISABLED if disabled else ACTION_ENABLED, actor, describe(row))
    return row


@_rolls_back
def remove_login(session, user, product_type_id, login_id):
    """Remove a login and its secret setting. A definition that kept it is refused at its next save and run."""
    from models.dashboard import SystemSetting
    from utils.audit import human_actor
    row = _own_row(session, user, product_type_id, login_id)
    actor = human_actor(user)
    detail = describe(row)
    session.query(SystemSetting).filter(SystemSetting.key == secret_key_for(row.id)).delete(synchronize_session=False)
    session.delete(row)
    session.flush()
    _commit(session, login_id, ACTION_REMOVED, actor, detail)


# ---------------------------------------------------------------------------------------------------------------------
# Definitions and runs
# ---------------------------------------------------------------------------------------------------------------------

def assert_usable(session, product_type_id, login_id, target_host):
    """The login row a definition (or a run) of the Product may use for `target_host`: it exists, is the Product's, is
    turned on and names exactly that host. `DastLoginError` with a sentence otherwise."""
    from models.native import NativeDastLogin
    row = session.get(NativeDastLogin, login_id) if isinstance(login_id, int) and not isinstance(login_id, bool) else None
    if row is None or row.product_type_id != product_type_id:
        raise DastLoginError(N_('The DAST login chosen is not a login of this product.'))
    if row.disabled_at is not None:
        raise DastLoginError(N_('The DAST login %(name)s is turned off.'), name=row.name)
    if row.host != target_host:
        raise DastLoginError(N_('The DAST login %(name)s is for %(login_host)s; it cannot be sent to %(host)s.'),
                             name=row.name, login_host=row.host, host=target_host)
    return row


def snapshot_entry(row) -> dict:
    """What a job freezes about its login: identity only, never the secret or the token endpoint's path."""
    return {'id': row.id, 'name': row.name, 'host': row.host, 'kind': row.kind}


def dispatch_material(session, job):
    """The attempt's login Secret data for a DAST job that froze a login, or None for one without. The row is read
    again now: gone, turned off, moved to another host or moved to another Product, or its secret unset, and the job
    fails with a sentence (`ManualScanConflict`). The secret is read from its setting here and goes only into the
    returned dict, which the dispatcher writes into the Kubernetes Secret: never into the manifest, the snapshot, a
    log line or a sentence."""
    from models.dashboard import SystemSetting
    from models.native import NativeDastLogin, NativeProject
    from services import manual_scan_service as ms
    snapshot = getattr(job, 'config_snapshot', None) or {}
    frozen = snapshot.get('dast_login')
    if not frozen:
        return None
    name = str(frozen.get('name') or '')
    login_id = frozen.get('id')
    row = session.get(NativeDastLogin, login_id) if isinstance(login_id, int) and not isinstance(login_id, bool) else None
    project = session.get(NativeProject, job.project_id) if getattr(job, 'project_id', None) else None
    if (row is None or row.disabled_at is not None or row.host != frozen.get('host')
            or row.host != getattr(job, 'target_host', None)
            or row.product_type_id != getattr(project, 'prod_type_id', None)):
        # The text is also LOGIN_GONE_SENTENCE (the rail reads its msgid); raises carry the N_ literal itself.
        raise ms.ManualScanConflict(N_('The DAST login %(name)s this scan was queued with is gone, turned off or no '
                                       'longer for this host; the scan was not started. Check the logins on the '
                                       "Hosts tab of the product's DAST routing page and run the scan again."),
                                    name=name)
    key = secret_key_for(row.id)
    stored = session.get(SystemSetting, key)
    secret = (stored.value or '') if stored is not None else ''
    if secret:
        # SEC-24: a sealed secret is opened here, in memory; one that does not open refuses the scan with the fixed
        # sentence (raised outside the handler) instead of reading as "not set".
        from services.secret_seal import SecretUnreadable
        from services.settings_service import open_stored
        try:
            secret = open_stored(key, secret) or ''
        except SecretUnreadable:
            secret = None
        if secret is None:
            ms.raise_credential_unreadable()
    if not secret.strip():
        raise ms.ManualScanConflict(N_('The secret of the DAST login %(name)s is not set; the scan was not started.'),
                                    name=row.name)
    data = {'kind': row.kind, 'token_url': row.token_url, 'client_id': row.client_id, 'secret': secret}
    if row.kind == KIND_PASSWORD and row.username:
        data['username'] = row.username
    if row.scope:
        data['scope'] = row.scope
    return data
