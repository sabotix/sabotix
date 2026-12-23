"""services/integrations/http.py -- the one HTTP client the SCM and issue tracker integrations go through (INTG-03 §3.2).

`IntegrationHttp(connection, secret=...)` holds one `requests.Session` for one connection:

- `trust_env` is on, so `HTTPS_PROXY`, `NO_PROXY` and `REQUESTS_CA_BUNDLE` come from the pod (the intel feed client's
  rule). TLS is always verified; a connection's own CA bundle (`ca_bundle_pem`), when it has one, is what its
  requests are verified against (written once per process to a file named by its hash, so an edited bundle is a new
  file). There is no switch that turns verification off (O3).
- The credential goes in through an `AuthBase`, so a `.netrc` is never read, and its header follows the connection's
  `auth_kind`: `private_token` -> `PRIVATE-TOKEN`, `bearer` -> `Authorization: Bearer`, `basic_email_token` (Jira
  Cloud, INTG-05 part C) -> `Authorization: Basic <e-mail:API token>` with the connection's `username`, `basic_pat` (an
  Azure DevOps personal access token, INTG-07) -> `Authorization: Basic base64(":" + PAT)`, Bitbucket's three kinds
  (INTG-08: `bitbucket_api_token`, `bitbucket_access_token`, `bitbucket_http_token`) -> `Authorization: Bearer`, and
  `auto`, the bridge's legacy GitLab connection, guesses from the token's form exactly as
  `GitLabService._get_auth_header` does today. A
  Microsoft Entra connection (`entra_secret`, `entra_certificate`) is not a kind this client takes: its secret is
  traded for a token, which its provider sends as a request header (INTG-07 D4).
- What is read of an answer is bounded (sec-082b L5): at most `RESPONSE_MAX_BYTES` unless the call names its own
  `max_bytes` (a larger answer is refused, never cut: half a JSON body is no answer), at most `ERROR_BODY_MAX_BYTES` of
  a refusal (it only goes to the log), and each attempt has `REQUEST_DEADLINE_SECONDS` from sending to the body's last
  byte (`READ_TIMEOUT` is per socket read, so a dripping answer would otherwise hold the thread). A `stream=True` call
  reads its own body (`scm._common.read_capped`, the same deadline); its refusal's body is read here.
- Every request has `CONNECT_TIMEOUT`/`READ_TIMEOUT`, follows no redirect (a 3xx comes back as it is) and goes only to
  the connection's own origin, which is https (plain http only to loopback, for the tests' server: U1, the bridge's
  legacy GitLab connection included). The User-Agent is requests' own (organizer, 2026-10-04: a fixed product name
  would break the white-label rule until one is chosen).
- Retries are off unless the caller turns them on (D6: the paths part C2 moves do not retry today). When on, reads
  (GET, HEAD, PUT, PATCH) retry 429, 502, 503, 504 and a transport failure; a POST retries only a 429 and a connection
  that was never made, since a timeout or a 5xx may mean the tracker already created the issue. `Retry-After` is
  honoured, and all waits of one call stay within `RETRY_BUDGET_SECONDS`.
- No credential reaches a log line, an error sentence or a repr (SEC-10): one DEBUG line per request names the
  connection, the method, the address without its query, the status and the time; a refusal's body is logged under a
  reference by `failure()` with the credential masked out; a transport failure raises `IntegrationRequestError`, whose
  sentence carries only a reference, with the exception's text logged masked, without the query of any address in it
  (sec-082b I11: a search term such as an assignee's e-mail), and not chained. Besides the credential, the redactor
  masks what `redact_also` names (the Entra token client's client secret and assertion, sec-082b I5), a private key
  block and anything JWT-shaped (a bearer token).
- `RateLimit-*` / `X-RateLimit-*` headers are kept in memory (`rate_limit`); no column is written for them (D12).

`provider_failure` is the sentence-and-reference rule `services.issue_tracker.base.provider_error` delegates to.

Callers: the connection test (Integrations › Connections) and, since part C2, every GitLab call (`services.gitlab_service.GitLabService`, one client per call). Its
session is made in `IntegrationHttp._new_session`, which `services/outbound_registry.py` lists under the GitLab and
Renovate rows (AIR-01).
"""
import base64
import hashlib
import ipaddress
import logging
import os
import random
import re
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

import requests

from services.integrations import errors, providers
from services.integrations.providers import (AUTH_AUTO, AUTH_BASIC_EMAIL_TOKEN, AUTH_BASIC_PAT, AUTH_BEARER,
                                            AUTH_GITHUB_APP, AUTH_NONE, AUTH_PAT, AUTH_PRIVATE_TOKEN,
                                            BITBUCKET_AUTH_KINDS)

logger = logging.getLogger(__name__)

#: Seconds to connect and to wait for the answer; the longest of the per-call values the moved paths use today.
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 20
TIMEOUT = (CONNECT_TIMEOUT, READ_TIMEOUT)

#: Retries, when a caller turns them on (§3.11; code constants, not settings).
MAX_ATTEMPTS_READ = 3
BACKOFF_SECONDS = (0.5, 2.0)
BACKOFF_JITTER = 0.25
RETRY_BUDGET_SECONDS = 10
RETRY_STATUSES = frozenset({429, 502, 503, 504})
RETRYABLE_METHODS = frozenset({'GET', 'HEAD', 'PUT', 'PATCH'})

SECRET_MAX_LEN = 512
PEM_MAX_LEN = 64 * 1024

#: sec-082b L5 (code constants, not settings): the most of an answer's body a call reads unless it names its own
#: `max_bytes`; a larger answer is refused. GitHub's recursive tree, the largest ordinary answer, is at most 7 MB.
RESPONSE_MAX_BYTES = 8 * 1024 * 1024
#: What is read of a refusal's (or a redirect's) body: it goes to the log only, cut there at 2000 characters.
ERROR_BODY_MAX_BYTES = 64 * 1024
#: The longest one attempt may take from sending the request to the last byte of its body.
REQUEST_DEADLINE_SECONDS = 60
_READ_CHUNK = 64 * 1024

LOG_TAG = 'INTEGRATION_HTTP'

_AUTH_KINDS = frozenset({AUTH_PRIVATE_TOKEN, AUTH_BEARER, AUTH_AUTO, AUTH_NONE, AUTH_GITHUB_APP, AUTH_PAT,
                         AUTH_BASIC_EMAIL_TOKEN, AUTH_BASIC_PAT, *BITBUCKET_AUTH_KINDS})
#: The user name of a Basic credential (a Jira e-mail): one line, no colon (it ends the user name), at most this long.
USERNAME_MAX_LEN = 255
_GITLAB_TOKEN_PREFIXES = ('glpat-', 'gloas-', 'glptt-')
_CREDENTIALS_IN_URL = re.compile(r'([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@')
#: The query of an address quoted in an exception's text (`...?query=<e-mail>`), up to the next blank or quote.
_QUERY_IN_TEXT = re.compile(r'(/[^\s\'"?#]*)\?[^\s\'")]*')
#: A private key block, from its BEGIN line to its END line (or the end of the text, for a cut one).
PEM_BLOCK = re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)', re.DOTALL)
#: A JWT: three base64url parts, the first starting as every JSON header does (`eyJ`).
JWT_TEXT = re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')
#: A secret shorter than this is not searched for in log text: replacing every "abc" would mangle the line and hide
#: nothing a real credential would be.
_MIN_REDACTABLE = 6


# -- the sentence and the reference (SEC-10) ----------------------------------------------------------------------

def header_value(headers, name):
    """`name` from a requests/urllib headers object or a plain dict, case-insensitively; None when absent."""
    if not headers:
        return None
    try:
        value = headers.get(name)
    except AttributeError:
        return None
    if value is None and isinstance(headers, dict):
        lowered = {str(k).lower(): v for k, v in headers.items()}
        value = lowered.get(name.lower())
    return value


def provider_failure(provider, log_tag, status, body, project_ref=None, headers=None, *, log=None, redact=None):
    """What a caller may show when a provider refused a request (SEC-10; `provider_error`'s rule, unchanged).

    The provider's answer (`body`) goes to `log` (this module's logger by default) under a reference, after `redact`
    when given; the returned sentence carries only the provider's name, the HTTP status and that reference. A 401, a
    403 and a 404 are named, since a person can act on them; `project_ref` is the target the person typed, so it may
    be echoed. A `Retry-After` in `headers` is kept, and a 403 whose headers say the rate limit is spent (GitHub's
    `x-ratelimit-remaining: 0`, or any 403 with `Retry-After`) is a rate limit, not a lost permission.
    """
    log = log or logger
    reference = uuid.uuid4().hex[:12]
    text = str(body)
    if redact is not None:
        text = redact(text)
    log.warning("[%s] [correlation_id=%s] HTTP %s: %s", log_tag, reference, status, text[:2000])
    retry_after = errors.parse_retry_after(header_value(headers, 'Retry-After'))
    error_class = None
    if status == 403 and (retry_after is not None or header_value(headers, 'X-RateLimit-Remaining') == '0'):
        error_class = errors.RATE_LIMITED
    if status == 401:
        message = f"{provider} rejected the configured credential (reference {reference})."
    elif status == 403 and project_ref and error_class is None:
        message = f"{provider} denied access to {project_ref} (reference {reference})."
    elif status == 404 and project_ref:
        message = f"{provider} could not find {project_ref} (reference {reference})."
    else:
        message = f"{provider} returned HTTP {status} (reference {reference})."
    return errors.IntegrationFailure(message, status=status, error_class=error_class, retry_after=retry_after)


def transport_failure(provider, log_tag, exc, *, log=None, redact=None):
    """A call that got no HTTP answer: a transient failure whose sentence carries a reference; the exception's
    class and (redacted) text go to the log under it. No traceback is logged: its frames hold the request."""
    log = log or logger
    reference = uuid.uuid4().hex[:12]
    text = without_queries(str(exc))
    if redact is not None:
        text = redact(text)
    log.warning("[%s] [correlation_id=%s] %s: %s", log_tag, reference, type(exc).__name__, text[:500])
    return errors.transient(f"The request to {provider} failed (reference {reference}).")


def without_queries(text):
    """`text` with the query taken off every address in it (sec-082b I11): requests names the URL it failed on, query
    included, and a query can carry a search term (Jira's assignable-user search sends an e-mail)."""
    return _QUERY_IN_TEXT.sub(r'\1', str(text))


def _too_slow(provider, log_tag, *, log=None):
    log = log or logger
    reference = uuid.uuid4().hex[:12]
    log.warning("[%s] [correlation_id=%s] the answer took longer than %s seconds; it is not read further", log_tag,
                reference, REQUEST_DEADLINE_SECONDS)
    return errors.transient(f"{provider} took too long to answer (reference {reference}).")


def read_limited(response, limit, *, deadline=None, clock=None, provider='The provider', redact=None):
    """`(data, over)`: at most `limit` bytes of `response`'s body, and whether it had more. A body already read (a
    recorded answer) is cut, not read again. `deadline` is a `clock()` value (monotonic by default): past it the read
    stops with `IntegrationRequestError`, as does a transport failure part-way (sec-082b L5)."""
    content = getattr(response, '_content', False)
    if getattr(response, '_content_consumed', False) and isinstance(content, (bytes, bytearray)):
        return bytes(content[:limit]), len(content) > limit
    clock = clock or time.monotonic
    chunks, size = [], 0
    try:
        for chunk in response.iter_content(chunk_size=_READ_CHUNK):
            if deadline is not None and clock() > deadline:
                raise IntegrationRequestError(_too_slow(provider, LOG_TAG))
            if not chunk:
                continue
            chunks.append(chunk[:limit + 1 - size])
            size += len(chunks[-1])
            if size > limit:
                break
    except requests.RequestException as exc:
        raise IntegrationRequestError(transport_failure(provider, LOG_TAG, exc, redact=redact)) from None
    data = b''.join(chunks)
    return data[:limit], size > limit


def _keep_body(response, data, over):
    """`data` becomes `response`'s body (`.content`, `.text`, `.json()` read it). An answer cut short has its
    connection closed, so the unread rest is never taken for the next answer on it."""
    if over:
        raw = getattr(response, 'raw', None)
        if raw is not None:
            try:
                raw.close()
            except Exception:
                pass
    response._content = data
    response._content_consumed = True


def body_text(response, limit=ERROR_BODY_MAX_BYTES):
    """At most `limit` bytes of `response`'s body as text, for a refusal's log line (sec-082b L5): what was read
    already, or a capped read of a streamed body (which then is the response's body). '' when it cannot be read."""
    if not isinstance(response, requests.Response):
        try:
            return str(response.text or '')[:limit]
        except Exception:
            return ''
    consumed = getattr(response, '_content_consumed', False)
    try:
        data, over = read_limited(response, limit)
    except Exception:
        return ''
    if not consumed:
        _keep_body(response, data, over)
    return data.decode(response.encoding or 'utf-8', errors='replace')


class IntegrationRequestError(Exception):
    """A request that got no answer. `failure` is the transient `IntegrationFailure`; the text is its sentence."""

    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


# -- the credential -------------------------------------------------------------------------------------------------

def gitlab_auto_header(token):
    """Today's guess (`GitLabService._get_auth_header`): GitLab's token prefixes, or anything shorter than 40
    characters, go in `PRIVATE-TOKEN`; anything else is taken for an OAuth token and sent as a Bearer token."""
    if token.startswith(_GITLAB_TOKEN_PREFIXES) or len(token) < 40:
        return 'PRIVATE-TOKEN', token
    return 'Authorization', f'Bearer {token}'


def basic_value(username, secret):
    """`Basic <base64(username:secret)>`: RFC 7617, the user name and the token in UTF-8."""
    import base64
    return 'Basic ' + base64.b64encode(f'{username}:{secret}'.encode('utf-8')).decode('ascii')


def check_username(username):
    """`username` stripped, or ValueError naming the rule (never the value): one line, no colon, not too long."""
    if not isinstance(username, str) or not username.strip():
        raise ValueError('a Basic credential needs its user name (the e-mail)')
    username = username.strip()
    if len(username) > USERNAME_MAX_LEN or ':' in username or any(
            ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in username):
        raise ValueError(f'the user name is one line of at most {USERNAME_MAX_LEN} characters, without spaces or '
                         f'a colon')
    return username


def credential_header(kind, secret, username=None):
    """(header name, value) for `kind` and `secret`, or None when nothing is to be sent. `username` is the user name a
    Basic credential carries (`basic_email_token`: Jira's account e-mail; C-1); no other kind reads it."""
    if not secret or kind == AUTH_NONE:
        return None
    if kind == AUTH_BASIC_EMAIL_TOKEN:
        return 'Authorization', basic_value(check_username(username), secret)
    if kind == AUTH_PRIVATE_TOKEN:
        return 'PRIVATE-TOKEN', secret
    if kind in (AUTH_BEARER, AUTH_PAT, AUTH_GITHUB_APP) or kind in BITBUCKET_AUTH_KINDS:
        # INTG-04: a GitHub PAT, and a GitHub App's installation token (never its private key: D4), are Bearer tokens.
        # INTG-08 (D3): so are Bitbucket's API token, access token and Data Center HTTP access token.
        return 'Authorization', f'Bearer {secret}'
    if kind == AUTH_BASIC_PAT:
        # INTG-07: Azure DevOps takes a PAT as Basic with an empty user name [A15].
        return 'Authorization', f'Basic {basic_pat_value(secret)}'
    if kind == AUTH_AUTO:
        return gitlab_auto_header(secret)
    raise ValueError(f'unknown credential kind {kind!r}')


def basic_pat_value(pat):
    """`base64(":" + pat)`: the Basic credential of an Azure DevOps PAT (no user name)."""
    return base64.b64encode(f':{pat}'.encode('utf-8')).decode('ascii')


class _CredentialAuth(requests.auth.AuthBase):
    """The connection's credential header, set on every request. As the session's auth it also keeps requests from
    reading a `.netrc` (it does so only when no auth is set). Its repr names the kind, never the value."""

    def __init__(self, kind, secret, username=None):
        self.__kind = kind
        self.__secret = secret
        self.__username = username

    def __call__(self, request):
        header = credential_header(self.__kind, self.__secret, self.__username)
        if header is not None:
            request.headers[header[0]] = header[1]
        return request

    def __repr__(self):
        return f'<credential {self.__kind}{"" if self.__secret else ", empty"}>'

    __str__ = __repr__


# -- a connection's own CA bundle ------------------------------------------------------------------------------------

_CA_LOCK = threading.Lock()
_CA_FILES = {}
_CA_DIRECTORY = None


def ca_bundle_file(pem):
    """The path of a file holding `pem`, written once per process and content. ValueError when `pem` is not a list of
    PEM certificates (or is longer than `PEM_MAX_LEN`)."""
    if not isinstance(pem, str) or not pem.strip():
        raise ValueError('the CA bundle is empty')
    data = pem.encode('utf-8')
    if len(data) > PEM_MAX_LEN:
        raise ValueError('the CA bundle is too long')
    from cryptography import x509
    try:
        certificates = x509.load_pem_x509_certificates(data)
    except ValueError:
        raise ValueError('the CA bundle is not a list of PEM certificates') from None
    if not certificates:
        raise ValueError('the CA bundle holds no certificate')
    digest = hashlib.sha256(data).hexdigest()
    global _CA_DIRECTORY
    with _CA_LOCK:
        path = _CA_FILES.get(digest)
        if path and os.path.exists(path):
            return path
        if _CA_DIRECTORY is None or not os.path.isdir(_CA_DIRECTORY):
            _CA_DIRECTORY = tempfile.mkdtemp(prefix='secops-integration-ca-')
        path = os.path.join(_CA_DIRECTORY, f'{digest}.pem')
        staging = f'{path}.{os.getpid()}.tmp'
        with open(staging, 'wb') as handle:
            handle.write(data)
        os.replace(staging, path)
        _CA_FILES[digest] = path
        return path


# -- the client -----------------------------------------------------------------------------------------------------

def _is_loopback(host):
    if (host or '').lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _int_or_none(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _redactor(secret, also=()):
    """A function masking `secret`, its Azure DevOps Basic form (`base64(":" + secret)`), each text in `also` (a Jira
    Basic header's encoded value; the Entra token client's client secret and assertion), any `user:password@` in an
    address, a private key block and anything JWT-shaped (an Entra bearer token: sec-082b I5), out of a text."""
    hidden = [value for value in (secret, *also) if value and len(value) >= _MIN_REDACTABLE]
    if secret and len(secret) >= _MIN_REDACTABLE:
        hidden.append(basic_pat_value(secret))
    hidden.sort(key=len, reverse=True)

    def redact(text):
        text = _CREDENTIALS_IN_URL.sub(r'\1***@', str(text))
        for value in hidden:
            text = text.replace(value, '***')
        text = PEM_BLOCK.sub('***', text)
        return JWT_TEXT.sub('***', text)
    return redact


def _never_connected(exc):
    """Whether a transport failure happened before the request could have reached the provider: a connect timeout,
    or a refused or unresolvable connection. A reset, a read timeout or a TLS failure may come after the provider
    acted."""
    if isinstance(exc, requests.exceptions.SSLError) or isinstance(exc, requests.exceptions.ProxyError):
        return False
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return True
    if not isinstance(exc, requests.exceptions.ConnectionError):
        return False
    from urllib3.exceptions import MaxRetryError, NewConnectionError
    for cause in exc.args:
        reason = cause.reason if isinstance(cause, MaxRetryError) else cause
        if isinstance(reason, NewConnectionError):
            return True
    return False


class IntegrationHttp:
    """One connection's HTTP client; see the module docstring.

    `connection` needs `provider`, `id` (None for the bridge's virtual connection), `api_url`, `auth_kind` and
    `ca_bundle_pem`; `legacy` marks the bridge's virtual connection. Every address is https, or http to loopback for
    the tests' server (U1: the legacy one too; production's `GITLAB_URL` is https). `secret` is the credential
    (`connections.secret_of`). `retries` is the number of extra attempts (0, the default, to `MAX_ATTEMPTS_READ - 1`).
    `redact_also` names texts the log must not show though they are not this client's credential (sec-082b I5: the
    Entra token request's client secret). `sleep`, `jitter` and `clock` are for tests.

    Not for concurrent use from many threads at once: one run or one request makes its calls one after another.
    """

    def __init__(self, connection, *, secret=None, retries=0, sleep=None, jitter=None, clock=None, redact_also=()):
        self.connection = connection
        self.provider = str(getattr(connection, 'provider', '') or '')
        self.provider_label = providers.label_of(self.provider)
        self.connection_id = getattr(connection, 'id', None)
        self.legacy = bool(getattr(connection, 'legacy', False))
        self.api_url, self._origin = self._checked_api_url(getattr(connection, 'api_url', None))

        self.auth_kind = getattr(connection, 'auth_kind', None) or (AUTH_AUTO if self.legacy else AUTH_NONE)
        if self.auth_kind not in _AUTH_KINDS:
            raise ValueError(f'unknown credential kind {self.auth_kind!r}')
        secret = secret or None
        if secret is not None:
            if not isinstance(secret, str) or len(secret) > SECRET_MAX_LEN or any(
                    ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in secret):
                raise ValueError('the credential is not a single line of at most '
                                 f'{SECRET_MAX_LEN} characters without spaces')
        #: C-1: a Basic credential's user name (Jira's e-mail), checked here so a malformed one is refused before
        #: any request; not a secret, but kept out of the repr anyway.
        username = getattr(connection, 'username', None)
        if self.auth_kind == AUTH_BASIC_EMAIL_TOKEN:
            username = check_username(username)
        else:
            username = None
        #: Masks the credential (and any `user:password@` in an address) out of text bound for the log. A closure, so
        #: the credential is not an attribute of this object (`vars()` of a client shows no secret).
        encoded = (basic_value(username, secret)[len('Basic '):],) if username and secret else ()
        self._redact = _redactor(secret, encoded + tuple(str(value) for value in redact_also if value))

        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise ValueError('retries is a count of extra attempts, 0 or more')
        self.retries = min(retries, MAX_ATTEMPTS_READ - 1)

        pem = getattr(connection, 'ca_bundle_pem', None)
        self._verify = ca_bundle_file(pem) if pem else True

        self._sleep = sleep or time.sleep
        self._jitter = jitter or (lambda: random.uniform(1 - BACKOFF_JITTER, 1 + BACKOFF_JITTER))
        self._clock = clock or time.monotonic
        #: The last rate limit the provider reported: {'remaining': int|None, 'reset': int|None}; {} until one does.
        self.rate_limit = {}
        self._session = self._new_session(_CredentialAuth(self.auth_kind, secret, username))

    # -- identity -----------------------------------------------------------------------------------------------

    @property
    def key(self):
        """The connection's key for pacing and caches: its id; `unsaved:<provider>:<random>` for an add form's test
        before save (INTG-TBS-F1: it shares nothing with the bridge's connection); else `legacy:<provider>`."""
        if self.connection_id is not None:
            return str(self.connection_id)
        unsaved = getattr(self.connection, 'unsaved_key', None)
        return str(unsaved) if unsaved else f'legacy:{self.provider}'

    @property
    def label(self):
        return f"{self.provider}#{self.connection_id if self.connection_id is not None else 'legacy'}"

    def __repr__(self):
        return f'<IntegrationHttp {self.label} {self.api_url}>'

    __str__ = __repr__

    def _checked_api_url(self, api_url):
        if not isinstance(api_url, str) or not api_url.strip():
            raise ValueError('the connection has no API address')
        api_url = api_url.strip().rstrip('/')
        try:
            parts = urlsplit(api_url)
            hostname = parts.hostname
            parts.port      # noqa: B018 -- raises on a malformed port
        except ValueError:
            raise ValueError('the API address could not be read') from None
        scheme = parts.scheme.lower()
        if scheme not in ('http', 'https') or not hostname:
            raise ValueError('the API address is an absolute https address')
        if parts.username is not None or parts.password is not None:
            raise ValueError('the API address may not carry a credential')
        if scheme == 'http' and not _is_loopback(hostname):
            raise ValueError('a connection is reached over https (plain http only to loopback)')
        return api_url, (scheme, parts.netloc.lower())

    # -- the session ----------------------------------------------------------------------------------------------

    def _new_session(self, auth):
        """The connection's HTTP session: the one place this package reaches another host (Connected features,
        the GitLab row). `auth` carries the credential; nothing else here holds it."""
        session = requests.Session()
        session.trust_env = True            # HTTPS_PROXY, NO_PROXY and REQUESTS_CA_BUNDLE from the pod
        session.verify = True               # never turned off
        # No redirect is followed (allow_redirects=False on every request). Without a redirect target requests does
        # not even prepare the next request of a 3xx answer: the 3xx comes back as it is.
        session.get_redirect_target = lambda response: None
        session.max_redirects = 0
        session.auth = auth
        return session

    def close(self):
        self._session.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- requests -------------------------------------------------------------------------------------------------

    def get(self, path, **kwargs):
        return self.request('GET', path, **kwargs)

    def post(self, path, **kwargs):
        return self.request('POST', path, **kwargs)

    def put(self, path, **kwargs):
        return self.request('PUT', path, **kwargs)

    def patch(self, path, **kwargs):
        return self.request('PATCH', path, **kwargs)

    def request(self, method, path, *, params=None, json=None, data=None, headers=None, stream=False,
                max_bytes=None):
        """Send one call, with the retries the client was built with; the `requests.Response`, whatever its status.

        `path` is relative to the connection's API address (`/projects/...`), or an absolute address on the same
        origin (ValueError otherwise: a credential never goes to a second host). A call that gets no answer raises
        `IntegrationRequestError`. The body is read here, at most `max_bytes` (`RESPONSE_MAX_BYTES` when None): a
        larger answer, or one that is still arriving `REQUEST_DEADLINE_SECONDS` after it was asked for, raises
        `IntegrationRequestError` too; a refusal's body is read up to `ERROR_BODY_MAX_BYTES` (sec-082b L5).
        `stream=True` leaves a 2xx body unread, for a caller that reads only so much of it (`scm._common.read_capped`)
        and closes the response itself (INTG-04 part C: a file read is cut at 1 MiB).
        """
        method = str(method).upper()
        url = self._url(path)
        attempts = 1 + self.retries
        waited = 0.0
        attempt = 0
        limit = RESPONSE_MAX_BYTES if max_bytes is None else int(max_bytes)
        while True:
            attempt += 1
            last = attempt >= attempts
            started = self._clock()
            try:
                # Always streamed to requests: the body is read below, capped, instead of whole by requests itself.
                response = self._send(method, url, params=params, json=json, data=data, headers=headers, stream=True)
            except requests.RequestException as exc:
                wait = None if last or not self._may_retry_error(method, exc) else self._backoff(attempt)
                if wait is not None and waited + wait <= RETRY_BUDGET_SECONDS:
                    waited += wait
                    self._sleep(wait)
                    continue
                failure = transport_failure(self.provider_label, LOG_TAG, exc, redact=self._redact)
                raise IntegrationRequestError(failure) from None
            if not last and self._may_retry_status(method, response.status_code):
                wait = errors.parse_retry_after(header_value(response.headers, 'Retry-After'))
                if wait is None:
                    wait = self._backoff(attempt)
                if waited + wait <= RETRY_BUDGET_SECONDS:
                    response.close()
                    waited += wait
                    self._sleep(wait)
                    continue
            status = getattr(response, 'status_code', 0) or 0
            if status >= 300:
                self._read_body(response, min(limit, ERROR_BODY_MAX_BYTES), started, refuse=False)
            elif not stream:
                self._read_body(response, limit, started, refuse=True)
            return response

    def _read_body(self, response, limit, started, *, refuse):
        """Read `response`'s body now, at most `limit` bytes, within the attempt's deadline. Over the limit, a refusal's
        body is kept cut (it only goes to the log) and an answer is refused (`IntegrationRequestError`)."""
        if not isinstance(response, requests.Response):
            return
        try:
            data, over = read_limited(response, limit, deadline=started + REQUEST_DEADLINE_SECONDS,
                                      clock=self._clock, provider=self.provider_label, redact=self._redact)
        except IntegrationRequestError:
            response.close()
            raise
        if over and refuse:
            response.close()
            reference = uuid.uuid4().hex[:12]
            logger.warning('[%s] [correlation_id=%s] %s: the answer is larger than %d bytes; it is not read',
                           LOG_TAG, reference, self.label, limit)
            raise IntegrationRequestError(errors.IntegrationFailure(
                f'{self.provider_label} sent a larger answer than is read (reference {reference}).',
                status=response.status_code, error_class=errors.TRANSIENT))
        _keep_body(response, data, over)

    def failure(self, response, log_tag, project_ref=None):
        """The `IntegrationFailure` for a refusal: the provider's sentence and a reference; its body (at most
        `ERROR_BODY_MAX_BYTES`) in the log under that reference, with the credential masked out."""
        body = body_text(response)
        return provider_failure(self.provider_label, log_tag, response.status_code, body, project_ref,
                                getattr(response, 'headers', None), redact=self._redact)

    def _send(self, method, url, **kwargs):
        """One attempt. The only call this package makes to another host."""
        started = self._clock()
        try:
            response = self._session.request(method, url, timeout=TIMEOUT, verify=self._verify,
                                             allow_redirects=False, **kwargs)
        except requests.RequestException as exc:
            logger.debug('[%s] %s %s %s -> %s (%d ms)', LOG_TAG, self.label, method, self._loggable(url),
                         type(exc).__name__, (self._clock() - started) * 1000)
            raise
        self._note_rate_limit(response.headers)
        logger.debug('[%s] %s %s %s -> %s (%d ms)', LOG_TAG, self.label, method, self._loggable(url),
                     response.status_code, (self._clock() - started) * 1000)
        return response

    # -- helpers ----------------------------------------------------------------------------------------------------

    def _url(self, path):
        if not isinstance(path, str) or not path:
            raise ValueError('a request needs a path')
        if '://' in path:
            parts = urlsplit(path)
            if (parts.scheme.lower(), parts.netloc.lower()) != self._origin:
                raise ValueError("a request goes to its connection's own address only")
            return path
        return f"{self.api_url}/{path.lstrip('/')}"

    @staticmethod
    def _loggable(url):
        """`url` without its query and fragment (a search term is not for the log) and without a credential."""
        parts = urlsplit(url)
        netloc = parts.netloc.rsplit('@', 1)[-1]
        return urlunsplit((parts.scheme, netloc, parts.path, '', ''))

    def _backoff(self, attempt):
        return BACKOFF_SECONDS[min(attempt - 1, len(BACKOFF_SECONDS) - 1)] * self._jitter()

    @staticmethod
    def _may_retry_status(method, status):
        if method in RETRYABLE_METHODS:
            return status in RETRY_STATUSES
        return status == 429

    @staticmethod
    def _may_retry_error(method, exc):
        if method in RETRYABLE_METHODS:
            return (isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.Timeout))
                    and not isinstance(exc, requests.exceptions.SSLError))
        return _never_connected(exc)

    def _note_rate_limit(self, headers):
        remaining = header_value(headers, 'RateLimit-Remaining')
        if remaining is None:
            remaining = header_value(headers, 'X-RateLimit-Remaining')
        reset = header_value(headers, 'RateLimit-Reset')
        if reset is None:
            reset = header_value(headers, 'X-RateLimit-Reset')
        if remaining is None and reset is None:
            return
        self.rate_limit = {'remaining': _int_or_none(remaining), 'reset': _int_or_none(reset)}
