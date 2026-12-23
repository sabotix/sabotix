"""LOGIN-05: is signing in possible right now? An unauthenticated probe of the Keycloak side of the sign-in.

Every sign-in goes through Keycloak; the dashboard never authenticates anyone (user, 2026-10-05). With
`KEYCLOAK_IDP_HINT` set, Continue sends `kc_idp_hint=<alias>` and Keycloak redirects to `/broker/<alias>/login` and on
to the identity provider. When the alias drifts (renamed, disabled, its case changed), Keycloak silently shows its own
form instead: HTTP 200, no message, and nothing in the application notices. This module notices.

The assertions live here once, for two callers that must not drift apart:

- the `login_probe` job (`run_login_probe_job`, every LOGIN_PROBE_INTERVAL_MINUTES; services/schedule.py), whose
  failure is the Job Health run's error and whose last result the Sign-in card on Job Health shows;
- `scripts/login_smoke_check.py`, run from an operator's laptop after a deploy, which adds the app-side steps
  (`check_login_page`, `check_continue`).

The steps against the configured issuer (`run_probe`):

(a) discovery answers 200, its `issuer` is the configured one and it has an `end_session_endpoint`;
(b) with an alias, the authorization endpoint with `kc_idp_hint=<alias>` redirects to a path ending in
    `/broker/<alias>/login`;
(c) that broker URL redirects to a host other than Keycloak's (not followed further);
(d) without a hint the page answers 200 and shows the provider's button (`id="social-<alias>"`, the markup of the
    stock keycloak.v2 theme and of the repo's theme, which inherits it); a missing button is a warning;
(e) with an empty `kc_idp_hint=` the page answers 200 (the escape hatch "Other sign-in options" relies on).

Without an alias (b)-(d) are skipped and the result says so. Every request is a GET with redirects off and
LOGIN_PROBE_TIMEOUT_SECONDS; no credential, no admin API, no form is submitted. A probe costs Keycloak one
authentication session, which expires by itself.

Importable without Flask: the script runs with `requests` alone. The job's part imports the application lazily.
Plan: internal plan LOGIN-05.
"""
from __future__ import annotations

import logging
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import parse_qs, urljoin, urlsplit

logger = logging.getLogger(__name__)

#: How often the job probes. The timetable (services/schedule.py, `login_probe_job`) fires on these minutes; a test
#: holds the two together. A code constant: nobody tunes it.
LOGIN_PROBE_INTERVAL_MINUTES = 15
#: Seconds each request of the probe may take.
LOGIN_PROBE_TIMEOUT_SECONDS = 5

PROBE_JOB_NAME = 'login_probe'
#: The shared cache key of the last result (a dict, `ProbeResult.to_dict`), for the Sign-in card.
LAST_RESULT_CACHE_KEY = 'login_probe:last'
#: How long the last result is kept: long enough to outlive a stopped scheduler by a day, so the card shows the
#: stale time instead of nothing.
LAST_RESULT_TTL_SECONDS = 48 * 3600

#: Where the application's OIDC callback is, under its public URL (routes/auth.py, blueprint at /auth).
CALLBACK_PATH = '/auth/callback'
LOGIN_PATH = '/auth/login'

#: The statuses Keycloak redirects with. It answers 303 (seeOther) today; 302 is accepted so a version that changes
#: the code does not read as a broken sign-in.
REDIRECT_STATUSES = (302, 303)

_ALIAS = re.compile(r'[A-Za-z0-9._-]{1,255}')


def valid_alias(value) -> bool:
    return isinstance(value, str) and _ALIAS.fullmatch(value) is not None


def issuer_of(keycloak_url: str, realm: str) -> str:
    """The issuer the app's OIDC client is registered with (routes/auth.py: setup_oauth)."""
    return f"{keycloak_url.rstrip('/')}/realms/{realm}"


@dataclass(frozen=True)
class ProbeTarget:
    issuer: str
    client_id: str
    redirect_uri: str
    alias: Optional[str] = None
    verify: bool = True


@dataclass
class ProbeResult:
    checked_at: datetime
    alias: Optional[str] = None
    failures: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    #: Steps not run, and why (no alias configured; no authorization endpoint to probe).
    skipped: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures

    def to_dict(self) -> dict:
        return {'checked_at': self.checked_at.isoformat(), 'alias': self.alias, 'ok': self.ok,
                'failures': list(self.failures), 'warnings': list(self.warnings), 'skipped': list(self.skipped)}

    @classmethod
    def from_dict(cls, data) -> Optional['ProbeResult']:
        """The result back from `to_dict`; None for anything that is not one (an empty or foreign cache value)."""
        if not isinstance(data, dict):
            return None
        try:
            checked_at = datetime.fromisoformat(data['checked_at'])
        except (KeyError, TypeError, ValueError):
            return None
        if checked_at.tzinfo is None:
            checked_at = checked_at.replace(tzinfo=timezone.utc)

        def strings(key):
            value = data.get(key)
            return [str(item) for item in value] if isinstance(value, list) else []
        alias = data.get('alias')
        return cls(checked_at=checked_at, alias=alias if isinstance(alias, str) else None,
                   failures=strings('failures'), warnings=strings('warnings'), skipped=strings('skipped'))


class ProbeError(Exception):
    """A request of the probe did not get an answer (connection, TLS, timeout). Its text is a class name only."""


def _new_http():
    import requests
    return requests.Session()


def _request(http, method, url, *, verify=True, **kwargs):
    try:
        return getattr(http, method)(url, allow_redirects=False, timeout=LOGIN_PROBE_TIMEOUT_SECONDS,
                                     verify=verify, **kwargs)
    except Exception as exc:
        # The exception's text can carry the URL with its query; the class says enough.
        raise ProbeError(type(exc).__name__) from exc


def _location(response, base):
    """The redirect target as an absolute URL, or None."""
    location = response.headers.get('Location') if response.headers is not None else None
    return urljoin(base, location) if location else None


def _path(url):
    """A URL without its query (session codes, tab ids) for a message."""
    parts = urlsplit(url)
    return f'{parts.scheme}://{parts.netloc}{parts.path}' if parts.netloc else parts.path


def _forget_cookies(http):
    cookies = getattr(http, 'cookies', None)
    if cookies is not None and hasattr(cookies, 'clear'):
        cookies.clear()


def run_probe(target: ProbeTarget, http=None, now=None) -> ProbeResult:
    """Steps (a)-(e) against `target`. Never raises: an unanswered request is a failure naming the error class, and
    the steps that need its answer are skipped."""
    result = ProbeResult(checked_at=now or datetime.now(timezone.utc), alias=target.alias)
    http = http or _new_http()
    try:
        auth_endpoint = _discovery(http, target, result)
        if auth_endpoint is None:
            result.skipped.append('Steps after discovery were not run: there is no authorization_endpoint to probe.')
            return result
        if target.alias:
            _hinted_redirect(http, target, auth_endpoint, result)
            _forget_cookies(http)
            _page_without_hint(http, target, auth_endpoint, result)
        else:
            result.skipped.append('No identity provider alias is configured (KEYCLOAK_IDP_HINT), so Continue sends '
                                  'no hint: the broker redirect and the provider button were not checked.')
        _forget_cookies(http)
        _empty_hint(http, target, auth_endpoint, result)
    except ProbeError as exc:
        result.failures.append(f'Keycloak did not answer the probe ({exc}).')
    return result


def _discovery(http, target, result):
    """(a). The authorization endpoint for the next steps, or None."""
    issuer = target.issuer.rstrip('/')
    url = f'{issuer}/.well-known/openid-configuration'
    response = _request(http, 'get', url, verify=target.verify)
    if response.status_code != 200:
        result.failures.append(f'OIDC discovery at {url} answered HTTP {response.status_code}, expected 200.')
        return None
    try:
        meta = response.json()
    except ValueError:
        meta = None
    if not isinstance(meta, dict):
        result.failures.append(f'OIDC discovery at {url} did not answer JSON (not JSON).')
        return None
    if meta.get('issuer') != issuer:
        result.failures.append(f"OIDC discovery names the issuer {meta.get('issuer')!r}, not the configured "
                               f"{issuer!r}: tokens would not validate.")
    if not meta.get('end_session_endpoint'):
        result.failures.append('OIDC discovery has no end_session_endpoint: signing out would end only the '
                               "dashboard's session.")
    endpoint = meta.get('authorization_endpoint')
    if not isinstance(endpoint, str) or not endpoint.startswith(('https://', 'http://')):
        result.failures.append('OIDC discovery has no authorization_endpoint.')
        return None
    return endpoint


def _auth_params(target, hint):
    params = {'client_id': target.client_id, 'redirect_uri': target.redirect_uri, 'response_type': 'code',
              'scope': 'openid', 'state': secrets.token_urlsafe(16)}
    if hint is not None:
        params['kc_idp_hint'] = hint
    return params


def _hinted_redirect(http, target, auth_endpoint, result):
    """(b) and (c)."""
    alias = target.alias
    response = _request(http, 'get', auth_endpoint, params=_auth_params(target, alias), verify=target.verify)
    status = response.status_code
    if status == 200:
        result.failures.append(f"Continue would show the Keycloak page: alias '{alias}' is not redirected to its "
                               f"broker (renamed, disabled, or its case changed in Keycloak?).")
        return
    if status == 400:
        result.failures.append(f'Keycloak refused the sign-in request (HTTP 400): the redirect_uri '
                               f'{target.redirect_uri} may no longer be registered on client {target.client_id!r}.')
        return
    broker = _location(response, auth_endpoint) if status in REDIRECT_STATUSES else None
    if broker is None:
        result.failures.append(f"The sign-in request with alias '{alias}' answered HTTP {status}, expected a redirect "
                               f"to /broker/{alias}/login.")
        return
    if not urlsplit(broker).path.endswith(f'/broker/{alias}/login'):
        result.failures.append(f"The sign-in request with alias '{alias}' was redirected to {_path(broker)}, not to "
                               f"/broker/{alias}/login.")
        return
    _broker_hands_over(http, target, auth_endpoint, broker, result)


def _broker_hands_over(http, target, auth_endpoint, broker, result):
    """(c): one GET of the broker URL, its redirect not followed."""
    alias = target.alias
    response = _request(http, 'get', broker, verify=target.verify)
    status = response.status_code
    destination = _location(response, broker) if status in REDIRECT_STATUSES else None
    if destination is None:
        result.failures.append(f"The broker for alias '{alias}' answered HTTP {status} instead of handing over to "
                               f"the identity provider.")
        return
    keycloak_host = urlsplit(auth_endpoint).hostname
    if urlsplit(destination).hostname in (None, keycloak_host):
        result.failures.append(f"The broker for alias '{alias}' redirected back to Keycloak ({_path(destination)}) "
                               f"instead of to the identity provider.")


def _shows_button(html, alias):
    """The provider's button: `id="social-<alias>"` (keycloak.v2's social-providers.ftl, which the repo's theme
    inherits), or a link to its broker."""
    return (re.search(r'id\s*=\s*["\']social-' + re.escape(alias) + r'["\']', html) is not None
            or f'/broker/{alias}/login' in html)


def _page_without_hint(http, target, auth_endpoint, result):
    """(d)."""
    alias = target.alias
    response = _request(http, 'get', auth_endpoint, params=_auth_params(target, None), verify=target.verify)
    status = response.status_code
    if status in REDIRECT_STATUSES:
        # A Keycloak-side Identity Provider Redirector default: Continue still arrives. Whether "Other sign-in
        # options" can still reach the form is step (e)'s question.
        result.warnings.append('Keycloak redirects without a hint (an Identity Provider Redirector default?); '
                               'the provider button was not checked.')
        return
    if status != 200:
        result.failures.append(f'The Keycloak page without a hint answered HTTP {status}, expected 200.')
        return
    if not _shows_button(response.text or '', alias):
        result.warnings.append(f"The Keycloak page shows no button for '{alias}' (hidden on the login page, "
                               f"disabled, or the theme changed).")


def _empty_hint(http, target, auth_endpoint, result):
    """(e)."""
    response = _request(http, 'get', auth_endpoint, params=_auth_params(target, ''), verify=target.verify)
    if response.status_code != 200:
        result.failures.append(f'An empty kc_idp_hint answered HTTP {response.status_code}, expected the Keycloak '
                               f'page (200): "Other sign-in options" may not reach the sign-in form.')


# -- the app-side steps of the smoke script -------------------------------------------------------------------------

_CSRF_INPUT = re.compile(r'<input\b[^>]*\bname\s*=\s*["\']csrf_token["\'][^>]*>', re.IGNORECASE)
_VALUE = re.compile(r'\bvalue\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE)
#: Identity input the dashboard never collects (sign-in is Keycloak's).
IDENTITY_FIELDS = ('email', 'username', 'password')


def check_login_page(http, app_url, failures, verify=True):
    """(f) `GET <app>/auth/login`: 200, `Cache-Control: no-store`, a CSRF token, no identity field. Returns the CSRF
    token, or None."""
    url = app_url.rstrip('/') + LOGIN_PATH
    response = _request(http, 'get', url, verify=verify)
    if response.status_code != 200:
        failures.append(f'GET {url} answered HTTP {response.status_code}, expected 200.')
        return None
    if 'no-store' not in (response.headers.get('Cache-Control') or ''):
        failures.append(f'GET {url} has no "Cache-Control: no-store".')
    html = response.text or ''
    for name in IDENTITY_FIELDS:
        if re.search(r'name\s*=\s*["\']' + name + r'["\']', html, re.IGNORECASE):
            failures.append(f'The sign-in page has an identity field name="{name}".')
    match = _CSRF_INPUT.search(html)
    token = _VALUE.search(match.group(0)) if match else None
    if not token or not token.group(1):
        failures.append('The sign-in page has no name="csrf_token" field.')
        return None
    return token.group(1)


def _post_continue(http, app_url, token, extra, verify):
    url = app_url.rstrip('/') + LOGIN_PATH
    data = dict({'csrf_token': token}, **extra)
    # Flask-WTF checks the Referer on HTTPS: the page's own address, as a browser sends it.
    return url, _request(http, 'post', url, data=data, headers={'Referer': url}, verify=verify)


def check_continue(http, app_url, token, alias, failures, issuer=None, client_id=None, verify=True):
    """(g) POST the Continue form (no credentials), then the same with `other=1`. Returns (issuer, client_id) as
    Continue's redirect names them, for the Keycloak steps; (None, None) when it did not redirect.

    Continue: 302 to the issuer's authorization endpoint with `client_id`, `redirect_uri=<app>/auth/callback`,
    `kc_idp_hint=<alias>` when an alias is expected, and no `login_hint`. Other: no alias in `kc_idp_hint`; absent and
    empty both pass (before and after LOGIN-04)."""
    callback = app_url.rstrip('/') + CALLBACK_PATH
    url, response = _post_continue(http, app_url, token, {}, verify)
    location = _location(response, url) if response.status_code == 302 else None
    if location is None:
        failures.append(f'POST {url} (Continue) answered HTTP {response.status_code}, expected 302 to Keycloak.')
        return None, None
    query = parse_qs(urlsplit(location).query, keep_blank_values=True)
    found_issuer = location.split('/protocol/openid-connect/auth')[0] if '/protocol/openid-connect/auth' in location \
        else None
    if issuer and not location.startswith(issuer.rstrip('/') + '/'):
        failures.append(f'Continue redirected to {_path(location)}, not to the issuer {issuer}.')
    elif not found_issuer:
        failures.append(f'Continue redirected to {_path(location)}, not to an OIDC authorization endpoint.')
    found_client = (query.get('client_id') or [None])[0]
    if not found_client:
        failures.append('Continue sent no client_id.')
    elif client_id and found_client != client_id:
        failures.append(f'Continue sent client_id {found_client!r}, expected {client_id!r}.')
    if (query.get('redirect_uri') or [None])[0] != callback:
        failures.append(f'Continue sent redirect_uri {(query.get("redirect_uri") or [None])[0]!r}, expected '
                        f'{callback!r}.')
    hint = (query.get('kc_idp_hint') or [None])[0]
    if alias and hint != alias:
        failures.append(f'Continue sent kc_idp_hint={hint!r}, expected {alias!r}.')
    if 'login_hint' in query:
        failures.append('Continue sent a login_hint: the dashboard collects no identity input.')

    url, response = _post_continue(http, app_url, token, {'other': '1'}, verify)
    other = _location(response, url) if response.status_code == 302 else None
    if other is None:
        failures.append(f'POST {url} with other=1 answered HTTP {response.status_code}, expected 302 to Keycloak.')
    else:
        other_hint = (parse_qs(urlsplit(other).query, keep_blank_values=True).get('kc_idp_hint') or [''])[0]
        if other_hint:
            failures.append(f'"Other sign-in options" (other=1) sent kc_idp_hint={other_hint!r}; it must send no '
                            f'alias (absent or empty).')
    return (issuer or found_issuer), (client_id or found_client)


# -- the scheduled job ------------------------------------------------------------------------------------------------


def _settings(settings=None):
    if settings is not None:
        return settings
    from flask import current_app
    from services.settings_service import SettingsService
    return current_app.config.get('SETTINGS_SERVICE') or SettingsService(current_app._get_current_object())


def keycloak_client_id(settings=None):
    """The OIDC client id the app signs in with, or '' when the Keycloak client is not configured (tests, local dev):
    then there is nothing to probe."""
    settings = _settings(settings)
    return str(settings.get('KEYCLOAK_CLIENT_ID') or '').strip()


def probe_switched_off(settings) -> bool:
    """Whether the job does nothing (and records no run) because the Keycloak client is not configured: Job Health
    then does not call it overdue."""
    return not keycloak_client_id(settings)


def configured_target(settings=None) -> Optional[ProbeTarget]:
    """The probe's target from the app's own configuration (routes/auth.py: setup_oauth reads the same keys); None
    without a client id."""
    settings = _settings(settings)
    client_id = keycloak_client_id(settings)
    if not client_id:
        return None
    keycloak_url = str(settings.get('KEYCLOAK_URL', 'http://localhost:8080') or 'http://localhost:8080')
    realm = str(settings.get('KEYCLOAK_REALM', 'master') or 'master')
    from services.login_idp_hint import resolve_idp_hint
    from services.settings_service import get_dashboard_url
    dashboard_url = get_dashboard_url().rstrip('/')
    verify = os.environ.get('OIDC_VERIFY_SSL', 'true').lower() == 'true'
    return ProbeTarget(issuer=issuer_of(keycloak_url, realm), client_id=client_id,
                       redirect_uri=dashboard_url + CALLBACK_PATH, alias=resolve_idp_hint(), verify=verify)


def store_last_result(result: ProbeResult, cache=None):
    """Keep the result for the Sign-in card. A cache failure is logged and ignored."""
    try:
        if cache is None:
            from flask import current_app
            cache = current_app.config.get('CACHE')
        if cache is not None:
            cache.set(LAST_RESULT_CACHE_KEY, result.to_dict(), timeout=LAST_RESULT_TTL_SECONDS)
    except Exception as exc:
        logger.warning('[LOGIN_PROBE] The last result could not be cached (%s).', type(exc).__name__)


def last_result(cache=None) -> Optional[ProbeResult]:
    """The last result the job stored, or None (none yet, expired, or the cache cannot be read)."""
    try:
        if cache is None:
            from flask import current_app
            cache = current_app.config.get('CACHE')
        return ProbeResult.from_dict(cache.get(LAST_RESULT_CACHE_KEY)) if cache is not None else None
    except Exception as exc:
        logger.warning('[LOGIN_PROBE] The last result could not be read (%s).', type(exc).__name__)
        return None


def failure_message(result: ProbeResult) -> str:
    """The Job Health run's error: every failure, separated by ' | '."""
    return 'Sign-in probe failed: ' + ' | '.join(result.failures)


def run_login_probe_job(app, now=None, http=None):
    """The scheduled probe. Returns the result, or None when it did not run: no Keycloak client configured, or another
    scheduler holds this window (a claim per run, not only the boot-time lock).

    A failed assertion raises a JobHealthMessage inside `job_run`, so the run is recorded failed with the reason;
    warnings leave it a success and show on the card."""
    from models import db
    from services.job_claim_service import claim_time_window
    from services.job_health_service import JobHealthMessage, job_run

    with app.app_context():
        if probe_switched_off(_settings()):
            return None
        if not claim_time_window(db.session, PROBE_JOB_NAME, LOGIN_PROBE_INTERVAL_MINUTES * 60, now=now):
            return None
        result = None
        try:
            with job_run(PROBE_JOB_NAME) as outcome:
                target = configured_target()
                result = run_probe(target, http=http, now=now)
                store_last_result(result)
                if not result.ok:
                    logger.warning('[LOGIN_PROBE] %s', failure_message(result))
                    raise JobHealthMessage(failure_message(result))
                outcome.report(succeeded=1)
        except JobHealthMessage:
            pass
        return result
