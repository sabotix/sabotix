"""services/integrations/azure_devops_auth.py -- an Azure DevOps connection's credential and addresses (INTG-07 part A,
plan §3.1, §3.2, §3.10).

Shared by `services/integrations/scm/azure_devops.py` (Repos) and, from INTG-05 part D on, the Azure Boards adapter:
one connection carries both (D17). Nothing here sends a request to Azure DevOps itself; the one request it makes is the
Microsoft Entra token request.

The credential (K21 a), stored as the connection's write-only secret `INTEGRATION_CONNECTION_<id>_SECRET`:

- **Personal access token** (`basic_pat`; Services' fallback, Server's only kind). `IntegrationHttp` sends it as
  `Authorization: Basic base64(":" + PAT)` (`http.credential_header`). Its usual shape (84 characters, `AZDO` at
  76-80 [A15]) only warns (`pat_warning`): an older Server's PATs may differ.
- **Microsoft Entra service principal** (`entra_secret`, `entra_certificate`; Services only [A14]). The connection
  holds the directory (`tenant_id`) and the application (client) ID (`app_id`, D7); the secret is the client secret,
  or the certificate's private key and the certificate as one PEM (`load_certificate`: RSA, unencrypted, the key
  matching the certificate, not expired, at most `PEM_MAX_LEN`). `access_token` trades it for an access token at
  `POST {ENTRA_AUTHORITY}/{tenant}/oauth2/v2.0/token` (`client_credentials`, scope `ENTRA_SCOPE`); a certificate
  signs a client assertion (`client_assertion`: RS256 with the certificate's `x5t`, `aud` the token endpoint, `iss`
  and `sub` the client id, `nbf` 60 s back, `exp` 540 s ahead: at most 600 s in all). The token is opaque (never
  decoded) and longer than `IntegrationHttp`'s 512-character secret, so it is sent as a request header
  (`headers_for`, D4) through a client that has no credential of its own (`application_http`).

The tokens are kept in this process only (D5, `_TOKENS`), keyed by the connection, its last save, its directory and
client id and a digest of its secret, and replaced `TOKEN_REFRESH_MARGIN_SECONDS` before they expire. A failed token
request holds the next one of that key for `TOKEN_FAILURE_COOLDOWN_SECONDS` (or Entra's `Retry-After`; sec-082b I6):
meanwhile the same failure is answered without a request. A new save or secret is a new key, and the connection test
(`fresh`) asks anyway. Never in
Valkey: a bearer token in a shared cache is a second copy of a credential. The authority is a constant (D4: no
sovereign cloud, nothing an administrator types). No log line, error sentence, `repr` or audit detail carries the
client secret, the key or a token; the token endpoint's answer is logged as its error codes and Entra's correlation
and trace ids only, under a reference.

Addresses (§3.1, §3.3): `services_web_url` reads a Services address (`https://dev.azure.com/<org>`, or the legacy
`https://<org>.visualstudio.com`, which becomes the former), `server_web_url` a Server collection address;
`api_version_of` is Services' `7.1` or the Server connection's own (K20 a: 2020, 2022, 2022.1 and later), and
`base_path` the `_apis` path of the organization or collection, or of one project in it.
"""
import base64
import hashlib
import logging
import math
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import quote, unquote, urlsplit

from services.integrations import errors, providers
from services.integrations.errors import IntegrationFailure
from services.integrations.http import (PEM_MAX_LEN, IntegrationHttp, IntegrationRequestError, basic_pat_value,
                                        header_value)
from services.integrations.providers import (AUTH_BASIC_PAT, AUTH_ENTRA_CERTIFICATE, AUTH_ENTRA_SECRET, AUTH_NONE,
                                             SELF_HOSTED)
from services.integrations.scm._common import JWT_TEXT, PEM_BLOCK

logger = logging.getLogger(__name__)

# -- code constants (plan §3.8, §3.13; not settings) -------------------------------------------------------------------

ENTRA_AUTHORITY = 'https://login.microsoftonline.com'
#: Azure DevOps' resource id in Microsoft Entra [A19]; the scope a token for it asks for.
AZURE_DEVOPS_RESOURCE_ID = '499b84ac-1321-427f-aa17-267ca6975798'
ENTRA_SCOPE = f'{AZURE_DEVOPS_RESOURCE_ID}/.default'
CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
#: Services' REST version; a Server connection names its own (`SERVER_API_VERSIONS`).
AZURE_DEVOPS_API_VERSION = '7.1'
#: K20 (a): the Server versions a connection can name, newest first, with the REST version each knows [A10].
SERVER_API_VERSIONS = (
    ('7.1', 'Azure DevOps Server 2022.1, 2022.2 and 2025'),
    ('7.0', 'Azure DevOps Server 2022'),
    ('6.0', 'Azure DevOps Server 2020'),
)
#: Extra attempts per request (3 in all; `http.MAX_ATTEMPTS_READ`).
RETRIES = 2
TOKEN_REFRESH_MARGIN_SECONDS = 300
#: A scan runner's token (part C) is handed out at dispatch and must outlive the clone, the Job's first container,
#: minutes later: this process's token is given to a runner only while it has at least this long left, else a new
#: one is asked for (GitHub's `github_app.RUNNER_TOKEN_MIN_LIFETIME_SECONDS`; Entra's tokens live about an hour).
RUNNER_TOKEN_MIN_LIFETIME_SECONDS = 45 * 60
#: The client assertion's lifetime and how far its `nbf` is set back (Entra: at most 10 minutes).
JWT_LIFETIME_SECONDS = 540
JWT_BACKDATE_SECONDS = 60
#: The pause after the token endpoint's 429 when it names none.
ENTRA_TOKEN_RETRY_AFTER_DEFAULT = 60
TOKEN_CACHE_MAX_ENTRIES = 256
#: sec-082b I6: after a token request fails, the connection's next one waits this long (or the `Retry-After` of a
#: throttled answer): a wrong secret or a throttled directory is not asked again on every Azure DevOps call meanwhile.
TOKEN_FAILURE_COOLDOWN_SECONDS = 60
#: A PAT's usual shape [A15]: 84 characters, `AZDO` at 76-80. Anything else warns, never refuses.
PAT_LENGTH = 84
PAT_SIGNATURE = ('AZDO', 76, 80)
PAT_SHAPE_UNUSUAL = 'pat_shape'

TOKEN_LOG_TAG = 'AZURE_DEVOPS_ENTRA_TOKEN'

_GUID = re.compile(r'^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$')
#: A directory named by its domain (`contoso.onmicrosoft.com`, a verified custom domain).
_TENANT_DOMAIN = re.compile(r'^(?=.{4,100}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
                            r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$')
#: An organization name: letters, digits and dashes, starting and ending with a letter or digit [A21].
_ORGANIZATION = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$')
#: An encrypted token (JWE: five parts, the second may be empty) is masked as well as a JWT.
_JWE_TEXT = re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
                       r'(?:\.[A-Za-z0-9_-]+)?')
_SAFE_ID = re.compile(r'^[0-9A-Za-z_-]{1,64}$')
#: A secret line shorter than this is not searched for in log text (it would mangle the line and hide nothing).
_MIN_REDACTABLE = 16


def is_tenant_id(value):
    """Whether `value` names a directory: its GUID or one of its domain names."""
    value = str(value or '').strip()
    return bool(_GUID.match(value) or _TENANT_DOMAIN.match(value))


def is_client_id(value):
    """Whether `value` is an application (client) ID: a GUID."""
    return bool(_GUID.match(str(value or '').strip()))


def pat_warning(pat):
    """`PAT_SHAPE_UNUSUAL` when `pat` is not shaped as Azure DevOps Services' PATs are, else None. Never a refusal."""
    pat = str(pat or '')
    signature, start, end = PAT_SIGNATURE
    if len(pat) != PAT_LENGTH or pat[start:end] != signature:
        return PAT_SHAPE_UNUSUAL
    return None


def redact(text, secret=None, tokens=()):
    """`text` without a private key block, a JWT or an encrypted token, without `secret`'s lines (and a PAT's Basic
    form) and without `tokens`: what may go to the log."""
    text = PEM_BLOCK.sub('***', str(text))
    text = _JWE_TEXT.sub('***', text)
    text = JWT_TEXT.sub('***', text)
    for token in tokens:
        if token and len(token) >= _MIN_REDACTABLE:
            text = text.replace(token, '***')
    for line in {line.strip() for line in str(secret or '').splitlines()}:
        if len(line) >= _MIN_REDACTABLE and not line.startswith('-----'):
            text = text.replace(line, '***').replace(basic_pat_value(line), '***')
    return text


# -- addresses ---------------------------------------------------------------------------------------------------------

class AddressError(ValueError):
    """An address that is not an Azure DevOps organization or collection; the text is a reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


#: `AddressError` reasons.
SERVICES_ADDRESS = 'services_address'      # not https://dev.azure.com/<org> nor https://<org>.visualstudio.com
SERVICES_HOST_ON_SERVER = 'services_host'  # a Services host typed for a Server connection
COLLECTION_MISSING = 'collection'          # a Server address without a collection segment
NOT_AN_ADDRESS = 'not_an_address'


def _split(url):
    try:
        parts = urlsplit(str(url or '').strip())
        host = (parts.hostname or '').rstrip('.').lower()
        port = parts.port
    except ValueError:
        raise AddressError(NOT_AN_ADDRESS) from None
    if parts.scheme.lower() != 'https' or not host or parts.username is not None or parts.password is not None \
            or parts.query or parts.fragment:
        raise AddressError(NOT_AN_ADDRESS)
    return parts, host, port


def _is_services_host(host):
    return host == providers.AZURE_DEVOPS_SERVICES_HOST or host.endswith(providers.AZURE_DEVOPS_LEGACY_SUFFIX)


def services_web_url(url):
    """(`https://dev.azure.com/<org>`, whether it was written as `https://<org>.visualstudio.com`) for a Services
    address; `AddressError` for anything else. The legacy host may carry `DefaultCollection` and nothing more; the
    organization keeps the case it was typed in on `dev.azure.com` and is lower case from the legacy host."""
    parts, host, port = _split(url)
    segments = [segment for segment in parts.path.split('/') if segment]
    if port not in (None, 443):
        raise AddressError(SERVICES_ADDRESS)
    if host == providers.AZURE_DEVOPS_SERVICES_HOST:
        if len(segments) != 1 or not _ORGANIZATION.match(unquote(segments[0])):
            raise AddressError(SERVICES_ADDRESS)
        return f'https://{providers.AZURE_DEVOPS_SERVICES_HOST}/{unquote(segments[0])}', False
    if host.endswith(providers.AZURE_DEVOPS_LEGACY_SUFFIX):
        organization = host[:-len(providers.AZURE_DEVOPS_LEGACY_SUFFIX)]
        if not _ORGANIZATION.match(organization) or \
                [segment.lower() for segment in segments] not in ([], ['defaultcollection']):
            raise AddressError(SERVICES_ADDRESS)
        return f'https://{providers.AZURE_DEVOPS_SERVICES_HOST}/{organization}', True
    raise AddressError(SERVICES_ADDRESS)


def server_web_url(url):
    """A Server collection address as stored (`https://<server>[:port]/<virtual directory>/<collection>`, no trailing
    slash); `AddressError` without a collection segment, or for a Services host."""
    parts, host, _port = _split(url)
    if _is_services_host(host):
        raise AddressError(SERVICES_HOST_ON_SERVER)
    segments = [segment for segment in parts.path.split('/') if segment]
    if not segments or any(segment in ('.', '..') for segment in segments):
        raise AddressError(COLLECTION_MISSING)
    return f"https://{parts.netloc.lower()}/{'/'.join(segments)}"


def organization_of(connection):
    """A Services connection's organization (lower case), or None for a Server connection."""
    if getattr(connection, 'edition', None) == SELF_HOSTED:
        return None
    return providers.azure_devops_organization(getattr(connection, 'web_url', None))


def api_version_of(connection):
    """The `api-version` every request of `connection` names: Services' `7.1`, or the Server connection's own (one of
    `SERVER_API_VERSIONS`; `7.1` when it names none it knows)."""
    if getattr(connection, 'edition', None) == SELF_HOSTED:
        version = str(getattr(connection, 'api_version', None) or '').strip()
        if version in {known for known, _label in SERVER_API_VERSIONS}:
            return version
    return AZURE_DEVOPS_API_VERSION


def base_path(connection, project=None):
    """The REST path under the connection's address: `/_apis` for the organization or collection, `/<project>/_apis`
    for one project in it (the name percent-encoded: a `/` in it cannot split the path)."""
    if project is None:
        return '/_apis'
    return f"/{quote(str(project), safe='')}/_apis"


# -- the certificate (D22) ---------------------------------------------------------------------------------------------

#: `CertificateError` reasons.
EMPTY = 'empty'
TOO_LONG = 'too_long'
UNREADABLE = 'unreadable'
ENCRYPTED = 'encrypted'
NOT_RSA = 'not_rsa'
NO_KEY = 'no_key'
NO_CERTIFICATE = 'no_certificate'
MISMATCH = 'mismatch'
EXPIRED = 'expired'

_PEM_BLOCKS = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----', re.DOTALL)


class CertificateError(ValueError):
    """The certificate PEM cannot be used: `reason` is one of the codes above. The text is the code, never the PEM."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class CertificateInfo:
    """What the page shows of a certificate credential: never the key."""

    thumbprint: str         # SHA-1 of the certificate, hex upper case: Entra's "Thumbprint" column
    x5t: str                # the same digest, base64url: the client assertion's header
    not_after: datetime
    bits: int


@dataclass(frozen=True)
class CertificateCredential:
    info: CertificateInfo
    key: object = field(repr=False, compare=False)
    certificate: object = field(repr=False, compare=False)


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def load_certificate(pem, *, now=None):
    """The `CertificateCredential` of a PEM holding an RSA private key and the certificate Entra has for it (in either
    order; the first certificate is the client's). `CertificateError` when it is empty, over `PEM_MAX_LEN` bytes,
    misses the key or the certificate, cannot be read, is protected by a password, is not RSA, when the key does not
    match the certificate or the certificate has expired."""
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    if not isinstance(pem, str) or not pem.strip():
        raise CertificateError(EMPTY)
    if len(pem.encode('utf-8')) > PEM_MAX_LEN:
        raise CertificateError(TOO_LONG)
    blocks = [(match.group(1), match.group(0)) for match in _PEM_BLOCKS.finditer(pem)]
    keys = [block for label, block in blocks if label.endswith('PRIVATE KEY')]
    certificates = [block for label, block in blocks if label == 'CERTIFICATE']
    if not keys:
        raise CertificateError(NO_KEY)
    if not certificates:
        raise CertificateError(NO_CERTIFICATE)
    try:
        key = serialization.load_pem_private_key(keys[0].encode('utf-8'), password=None)
    except TypeError:
        raise CertificateError(ENCRYPTED) from None
    except (ValueError, UnsupportedAlgorithm):
        raise CertificateError(UNREADABLE) from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CertificateError(NOT_RSA)
    try:
        certificate = x509.load_pem_x509_certificate(certificates[0].encode('utf-8'))
        public = certificate.public_key()
    except (ValueError, UnsupportedAlgorithm):
        raise CertificateError(UNREADABLE) from None
    if not isinstance(public, rsa.RSAPublicKey) or public.public_numbers() != key.public_key().public_numbers():
        raise CertificateError(MISMATCH)
    now = now or datetime.now(timezone.utc)
    if certificate.not_valid_after_utc <= now:
        raise CertificateError(EXPIRED)
    digest = hashlib.sha1(certificate.public_bytes(serialization.Encoding.DER)).digest()     # noqa: S324 -- x5t
    info = CertificateInfo(thumbprint=digest.hex().upper(), x5t=_b64url(digest),
                           not_after=certificate.not_valid_after_utc, bits=key.key_size)
    return CertificateCredential(info=info, key=key, certificate=certificate)


def certificate_info(pem):
    """`CertificateInfo` of a stored certificate credential, or None when there is none or it cannot be used."""
    try:
        return load_certificate(pem).info
    except CertificateError:
        return None


# -- the access token (D4, D5) -----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class EntraToken:
    """An access token Entra issued for Azure DevOps. The token itself is out of the repr (and of every log line)."""

    token: str = field(repr=False)
    expires_at: datetime
    expires_in: int

    def usable(self, now=None, margin=TOKEN_REFRESH_MARGIN_SECONDS):
        now = now or datetime.now(timezone.utc)
        return (self.expires_at - now).total_seconds() > margin


class EntraTokenError(Exception):
    """No token: `failure` is the classified `IntegrationFailure` (a sentence with a reference, never the secret)."""

    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


def token_url(tenant_id):
    """The token endpoint of a directory (the client assertion's `aud`)."""
    return f"{ENTRA_AUTHORITY}/{quote(str(tenant_id or '').strip(), safe='')}/oauth2/v2.0/token"


def token_endpoint_label(tenant_id):
    """The token endpoint as the test card names it: host and path, no scheme."""
    return token_url(tenant_id).split('://', 1)[-1]


_CACHE_LOCK = threading.Lock()
_TOKENS = {}
_FAILURES = {}      # cache key -> (epoch seconds the hold ends, the IntegrationFailure)


def _owner(connection):
    """The first part of a cache key: the connection's id, or an add form's test before save's own `unsaved_key`
    (INTG-TBS-F1), which no saved connection's key can equal and `forget_tokens(unsaved_key)` drops."""
    return getattr(connection, 'id', None) or getattr(connection, 'unsaved_key', None)


def cache_key(connection, secret):
    """The cache key of a token: the connection, its last save, its directory, client id and credential kind, and a
    digest of its secret. A new secret, certificate, directory or application therefore never gets the old token."""
    updated = getattr(connection, 'updated_at', None)
    return (_owner(connection), updated.isoformat() if updated else None,
            str(getattr(connection, 'tenant_id', None) or '').strip().lower(),
            str(getattr(connection, 'app_id', None) or '').strip().lower(), getattr(connection, 'auth_kind', None),
            hashlib.sha256(str(secret or '').encode('utf-8')).hexdigest())


def cached_token(key, now=None, margin=TOKEN_REFRESH_MARGIN_SECONDS):
    with _CACHE_LOCK:
        token = _TOKENS.get(key)
    return token if token is not None and token.usable(now, margin) else None


def keep_token(key, token, now=None):
    now = now or datetime.now(timezone.utc)
    with _CACHE_LOCK:
        for stale in [k for k, t in _TOKENS.items() if t.expires_at <= now]:
            del _TOKENS[stale]
        while len(_TOKENS) >= TOKEN_CACHE_MAX_ENTRIES:
            del _TOKENS[min(_TOKENS, key=lambda k: _TOKENS[k].expires_at)]
        _TOKENS[key] = token


def forget_tokens(connection_id=None):
    """Drop this process's tokens and held failures of one connection (every connection when None): after its
    credential changes."""
    with _CACHE_LOCK:
        for store in (_TOKENS, _FAILURES):
            for key in [k for k in store if connection_id is None or k[0] == connection_id]:
                del store[key]


def _hold_failure(key, failure, now):
    seconds = failure.retry_after if failure.retry_after else TOKEN_FAILURE_COOLDOWN_SECONDS
    with _CACHE_LOCK:
        for stale in [k for k, (until, _f) in _FAILURES.items() if until <= now]:
            del _FAILURES[stale]
        while len(_FAILURES) >= TOKEN_CACHE_MAX_ENTRIES:
            del _FAILURES[min(_FAILURES, key=lambda k: _FAILURES[k][0])]
        _FAILURES[key] = (now + seconds, failure)


def _held_failure(key, now):
    """The failure a token request of `key` ended with, while its hold lasts (`retry_after` the seconds left), or
    None."""
    with _CACHE_LOCK:
        held = _FAILURES.get(key)
        if held is not None and held[0] <= now:
            del _FAILURES[key]
            held = None
    if held is None:
        return None
    until, failure = held
    return IntegrationFailure(str(failure), status=failure.status, error_class=failure.error_class,
                              retry_after=int(math.ceil(until - now)), settled=failure.settled)


def _entra_ids(connection):
    tenant = str(getattr(connection, 'tenant_id', None) or '').strip()
    app_id = str(getattr(connection, 'app_id', None) or '').strip()
    if not tenant or not app_id:
        raise EntraTokenError(IntegrationFailure(
            'The tenant ID and the application (client) ID are needed.', error_class=errors.REJECTED))
    return tenant, app_id


def client_assertion(connection, pem, *, clock=None):
    """The signed client assertion for a certificate connection (RS256, `x5t`; `CertificateError` when the PEM cannot
    be used). It exists only while the token request is built; it is never logged."""
    from joserfc import jwt
    from joserfc.jwk import RSAKey

    credential = load_certificate(pem)
    tenant, app_id = _entra_ids(connection)
    now = int((clock or time.time)())
    header = {'alg': 'RS256', 'typ': 'JWT', 'x5t': credential.info.x5t}
    claims = {'aud': token_url(tenant), 'iss': app_id, 'sub': app_id, 'jti': uuid.uuid4().hex,
              'nbf': now - JWT_BACKDATE_SECONDS, 'iat': now - JWT_BACKDATE_SECONDS, 'exp': now + JWT_LIFETIME_SECONDS}
    return jwt.encode(header, claims, RSAKey.import_key(credential.key))


def access_token(connection, secret, *, clock=None, margin=TOKEN_REFRESH_MARGIN_SECONDS, fresh=False):
    """An access token for an Entra connection: this process's while it has more than `margin` seconds left (unless
    `fresh`: the connection test asks for a new one), otherwise a new one from the token endpoint. `EntraTokenError`
    when none can be had."""
    clock = clock or time.time
    if not secret:
        raise EntraTokenError(errors.not_configured('No Microsoft Entra credential is set.'))
    tenant, app_id = _entra_ids(connection)
    key = cache_key(connection, secret)
    now = datetime.fromtimestamp(clock(), timezone.utc)
    if not fresh:
        token = cached_token(key, now, margin)
        if token is not None:
            return token
        held = _held_failure(key, clock())
        if held is not None:
            raise EntraTokenError(held)
    try:
        token = _request_token(connection, secret, tenant, app_id, clock)
    except EntraTokenError as exc:
        _hold_failure(key, exc.failure, clock())
        raise
    keep_token(key, token, now)
    return token


def _request_token(connection, secret, tenant, app_id, clock):
    form = {'grant_type': 'client_credentials', 'client_id': app_id, 'scope': ENTRA_SCOPE}
    certificate = getattr(connection, 'auth_kind', None) == AUTH_ENTRA_CERTIFICATE
    if certificate:
        try:
            form.update(client_assertion_type=CLIENT_ASSERTION_TYPE,
                        client_assertion=client_assertion(connection, secret, clock=clock))
        except CertificateError:
            raise EntraTokenError(IntegrationFailure(
                'The stored certificate cannot be used: paste the private key and the certificate again.',
                error_class=errors.REJECTED)) from None
    else:
        form['client_secret'] = secret
    view = SimpleNamespace(provider='azure_devops', id=getattr(connection, 'id', None),
                           api_url=f"{ENTRA_AUTHORITY}/{quote(tenant, safe='')}", auth_kind=AUTH_NONE,
                           ca_bundle_pem=None, legacy=False, unsaved_key=getattr(connection, 'unsaved_key', None))
    # sec-082b I5: the client has no credential of its own, so its redactor is told what the form carries: the client
    # secret (or the certificate's lines) and the signed assertion. A JWT-shaped text is masked anyway.
    hidden = tuple(line.strip() for line in str(secret).splitlines() if line.strip() and not line.startswith('-----'))
    hidden += tuple(value for value in (form.get('client_assertion'),) if value)
    try:
        with IntegrationHttp(view, retries=RETRIES, redact_also=hidden) as http:
            response = http.request('POST', '/oauth2/v2.0/token', data=form, headers={'Accept': 'application/json'})
            try:
                return _token_of(response, clock, certificate)
            finally:
                response.close()
    except IntegrationRequestError as exc:
        raise EntraTokenError(exc.failure) from None
    except ValueError:
        # The directory does not make an address (IntegrationHttp names the rule, never a value).
        raise EntraTokenError(IntegrationFailure(
            'The tenant ID does not make a token endpoint address.', error_class=errors.REJECTED)) from None


def _json(response):
    try:
        body = response.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _token_of(response, clock, certificate):
    body = _json(response)
    if response.status_code != 200:
        raise EntraTokenError(_token_refusal(response, body, certificate))
    token = body.get('access_token') if body else None
    try:
        expires_in = int(body.get('expires_in')) if body else 0
    except (TypeError, ValueError):
        expires_in = 0
    if not isinstance(token, str) or not token or any(ch.isspace() for ch in token) or expires_in <= 0:
        raise EntraTokenError(IntegrationFailure(
            f'Microsoft Entra answered HTTP {response.status_code}, but without an access token.',
            status=response.status_code, error_class=errors.REJECTED))
    issued = clock()
    expires_at = datetime.fromtimestamp(issued + expires_in, timezone.utc)
    logger.debug('[%s] a token for Azure DevOps, %s s', TOKEN_LOG_TAG, expires_in)
    return EntraToken(token=token, expires_at=expires_at, expires_in=expires_in)


#: AADSTS codes [A26] and what they mean for the connection.
_NO_APPLICATION = frozenset({700016})
_NO_DIRECTORY = frozenset({90002, 900023, 90013})
_BAD_SECRET = frozenset({7000215, 7000222, 7000216})
_BAD_ASSERTION = frozenset({700027, 700024, 700023, 7000274, 7000215})


def _safe_id(value):
    value = str(value or '')
    return value if _SAFE_ID.match(value) else '-'


def _token_refusal(response, body, certificate):
    """The `IntegrationFailure` for a refused token request: a fixed sentence and a reference. The log gets Entra's
    error name, its AADSTS codes and its correlation and trace ids, never its description (which repeats ids) or
    the request."""
    reference = uuid.uuid4().hex[:12]
    status = response.status_code
    body = body or {}
    codes = {code for code in (body.get('error_codes') or []) if isinstance(code, int)}
    error = str(body.get('error') or '')
    logger.warning('[%s] [correlation_id=%s] HTTP %s: error=%s AADSTS%s (Entra correlation_id %s, trace_id %s)',
                   TOKEN_LOG_TAG, reference, status, _safe_id(error),
                   ','.join(str(code) for code in sorted(codes)) or '-', _safe_id(body.get('correlation_id')),
                   _safe_id(body.get('trace_id')))
    retry_after = None
    if status == 429:
        error_class = errors.RATE_LIMITED
        retry_after = errors.parse_retry_after(header_value(response.headers, 'Retry-After'))
        if retry_after is None:
            retry_after = ENTRA_TOKEN_RETRY_AFTER_DEFAULT
        sentence = 'Microsoft Entra asked for a pause before the next token request'
    elif status >= 500:
        error_class = errors.TRANSIENT
        sentence = f'Microsoft Entra did not answer the token request (HTTP {status})'
    elif codes & _NO_APPLICATION:
        error_class = errors.REJECTED
        sentence = ('Microsoft Entra found no such application in the directory: check the application (client) ID '
                    'and the tenant ID')
    elif codes & _NO_DIRECTORY:
        error_class = errors.REJECTED
        sentence = 'Microsoft Entra found no such directory: check the tenant ID'
    elif certificate and (codes & _BAD_ASSERTION or error == 'invalid_client'):
        error_class = errors.AUTH
        sentence = ("Microsoft Entra rejected the certificate assertion: check that this certificate is uploaded to "
                    "the app registration, and this server's clock")
    elif not certificate and (codes & _BAD_SECRET or error == 'invalid_client'):
        error_class = errors.AUTH
        sentence = 'Microsoft Entra rejected the client secret: check it, and whether it has expired'
    else:
        error_class = errors.classify_status(status)
        sentence = f'Microsoft Entra refused the token request (HTTP {status})'
    return IntegrationFailure(f'{sentence} (reference {reference}).', status=status, error_class=error_class,
                              retry_after=retry_after)


# -- the clients -------------------------------------------------------------------------------------------------------

def is_entra(connection):
    return getattr(connection, 'auth_kind', None) in (AUTH_ENTRA_SECRET, AUTH_ENTRA_CERTIFICATE)


def headers_for(connection, secret, *, clock=None, fresh=False):
    """The request headers that carry an Entra connection's credential (`Authorization: Bearer <access token>`); {}
    for a PAT connection, whose client carries its own. `EntraTokenError` when no token can be had."""
    if not is_entra(connection):
        return {}
    return {'Authorization': f'Bearer {access_token(connection, secret, clock=clock, fresh=fresh).token}'}


def application_http(connection, secret, *, retries=RETRIES):
    """The connection's client for Azure DevOps calls: a PAT connection's sends its PAT as Basic; an Entra
    connection's has no credential of its own (`headers_for` adds the token to each request, D4). ValueError when the
    address or the PAT cannot be used (the message names the rule, never the value)."""
    entra = is_entra(connection)
    view = SimpleNamespace(provider='azure_devops', id=getattr(connection, 'id', None),
                           api_url=connection.effective_api_url, auth_kind=AUTH_NONE if entra else AUTH_BASIC_PAT,
                           ca_bundle_pem=getattr(connection, 'ca_bundle_pem', None),
                           legacy=bool(getattr(connection, 'legacy', False)),
                           unsaved_key=getattr(connection, 'unsaved_key', None))
    return IntegrationHttp(view, secret=None if entra else secret, retries=retries)
