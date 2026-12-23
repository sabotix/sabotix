"""services/integrations/github_app.py -- a GitHub App connection's credential (INTG-04 part A, plan §3.2).

A GitHub App connection stores one secret, the App's private key (PEM), as the write-only setting
`INTEGRATION_CONNECTION_<id>_SECRET` (D1). This module is everything done with that key, and nothing that sends a
request (the requests are `services/integrations/scm/github.py`'s):

- `load_private_key` reads and checks it when it is saved (D2): PEM, RSA, unencrypted, at most `PEM_MAX_LEN` bytes. A
  refusal is a `PrivateKeyError` whose text is a reason code, never a part of the key. `KeyInfo` is what the page shows
  instead of the key: its size in bits and the fingerprint GitHub lists next to the App's keys (SHA-256 of the public
  key, base64), derived from the stored key every time it is shown, never stored.
- `GitHubApp.jwt()` signs the App's JWT, RS256 (`iat` 60 s back for clock skew, `exp` 9 minutes ahead: GitHub's limit
  is 10). It is sent as a request header on the two App calls (`GET /app` and the token request), never handed to
  `IntegrationHttp` as its credential (D4), and never logged.
- `APPLICATION_PROFILE` and `runner_profile()` are the two ways a token is narrowed (D6): the application's calls get
  Metadata, Contents and Pull requests, read, over every repository of the installation; a scan runner's clone gets
  Contents read on its one repository (part C). INTG-05 part B adds `issues_profile()`: the issue tracker's calls get
  Issues write and Metadata read on the one repository they concern.
- The installation tokens are kept in this process only (D5), keyed by the connection, its App fields, a digest of its
  key and the profile, and used until `TOKEN_REFRESH_MARGIN_SECONDS` before they expire. Never in Valkey: a bearer
  token in a shared cache is a second copy of a credential. Every worker mints its own: at most one per worker and
  profile per hour, far below any limit.

No log line, error sentence, `repr` or audit detail carries the key, the JWT or a token: the key is kept in a closure
(`vars()` of a `GitHubApp` holds no key), `InstallationToken` leaves its token out of its repr, and the JWT exists only
while a request is built.
"""
import base64
import hashlib
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from services.integrations.http import PEM_MAX_LEN

#: §3.7: the JWT's lifetime and how far its `iat` is set back (GitHub: at most 10 minutes, `iat` 60 s back).
JWT_LIFETIME_SECONDS = 540
JWT_BACKDATE_SECONDS = 60
#: An installation token (one hour) is replaced this long before it expires.
TOKEN_REFRESH_MARGIN_SECONDS = 300
#: A scan runner's token (part C) is minted at dispatch and must outlive the clone, the Job's first container, minutes
#: later: the process's token for the same repository is reused only while it has at least this long left.
RUNNER_TOKEN_MIN_LIFETIME_SECONDS = 45 * 60
#: How many tokens one process keeps at most; the expired ones go first.
TOKEN_CACHE_MAX_ENTRIES = 256

#: `PrivateKeyError` reasons.
EMPTY = 'empty'
TOO_LONG = 'too_long'
UNREADABLE = 'unreadable'
ENCRYPTED = 'encrypted'
NOT_RSA = 'not_rsa'

APPLICATION_PERMISSIONS = (('contents', 'read'), ('metadata', 'read'), ('pull_requests', 'read'))
RUNNER_PERMISSIONS = (('contents', 'read'),)
#: INTG-05 part B: the issue tracker's token (create, close, reopen, comment, read back, search), on one repository.
ISSUES_PERMISSIONS = (('issues', 'write'), ('metadata', 'read'))


class PrivateKeyError(ValueError):
    """The private key cannot be used: `reason` is one of the codes above. The text is the code, never the key."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class KeyInfo:
    """What the page shows of a private key: never the key."""

    bits: int
    fingerprint: str        # 'SHA256:<base64>', as GitHub lists an App's private keys


def normalise_pem(text):
    """A pasted key as stored: line ends made `\\n`, surrounding blanks gone, one final newline. '' for nothing."""
    if not isinstance(text, str):
        return ''
    text = text.replace('\r\n', '\n').replace('\r', '\n').strip()
    return f'{text}\n' if text else ''


def load_private_key(pem):
    """(the key object, `KeyInfo`) for a PEM text; `PrivateKeyError` when it is empty, longer than `PEM_MAX_LEN`
    bytes, not a readable PEM private key, protected by a password, or not RSA (GitHub's App keys are RSA)."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    if not isinstance(pem, str) or not pem.strip():
        raise PrivateKeyError(EMPTY)
    data = pem.encode('utf-8')
    if len(data) > PEM_MAX_LEN:
        raise PrivateKeyError(TOO_LONG)
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except TypeError:
        # cryptography's "Password was not given but private key is encrypted".
        raise PrivateKeyError(ENCRYPTED) from None
    except (ValueError, UnsupportedAlgorithm):
        raise PrivateKeyError(UNREADABLE) from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise PrivateKeyError(NOT_RSA)
    public = key.public_key().public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(public).digest()).decode('ascii')
    return key, KeyInfo(bits=key.key_size, fingerprint=fingerprint)


def key_info(pem):
    """`KeyInfo` of a stored key, or None when there is none or it cannot be read (the page then says so)."""
    try:
        return load_private_key(pem)[1]
    except PrivateKeyError:
        return None


def jwt_issuer(app_id):
    """The JWT's `iss`: the App ID as a number when it is one, otherwise the Client ID as it is (GitHub takes both
    and recommends the Client ID)."""
    app_id = str(app_id or '').strip()
    return int(app_id) if app_id.isdigit() else app_id


@dataclass(frozen=True)
class TokenProfile:
    """How an installation token is narrowed (D6): its permissions and, for a runner, its one repository."""

    name: str
    permissions: tuple                  # ((permission, level), ...), sorted
    repositories: tuple = ()            # repository names (without the owner); () is every repository installed

    def body(self):
        """The token request's body (`POST /app/installations/{id}/access_tokens`)."""
        body = {'permissions': dict(self.permissions)}
        if self.repositories:
            body['repositories'] = list(self.repositories)
        return body

    @property
    def key(self):
        return (self.name, self.permissions, self.repositories)


APPLICATION_PROFILE = TokenProfile('application', APPLICATION_PERMISSIONS)


def runner_profile(repository_name):
    """A scan runner's clone (part C): Contents read on one repository, by its name without the owner."""
    name = str(repository_name or '').strip().strip('/').rsplit('/', 1)[-1]
    if name.endswith('.git'):
        name = name[:-4]
    if not name:
        raise ValueError('a runner token is for one named repository')
    return TokenProfile('runner', RUNNER_PERMISSIONS, (name,))


def issues_profile(repository_name):
    """INTG-05 part B: the issue tracker's calls on one repository (`owner/repo` or its name): Issues write and
    Metadata read, narrowed to that repository. The App needs the Issues permission; without it GitHub refuses the
    token request and no issue call is made."""
    name = str(repository_name or '').strip().strip('/').rsplit('/', 1)[-1]
    if not name:
        raise ValueError('an issues token is for one named repository')
    return TokenProfile('issues', ISSUES_PERMISSIONS, (name,))


@dataclass(frozen=True)
class InstallationToken:
    """An installation token GitHub minted. The token itself is out of the repr (and of every log line)."""

    token: str = field(repr=False)
    expires_at: datetime
    permissions: dict = field(default_factory=dict, compare=False, hash=False)
    repository_selection: str | None = None

    def usable(self, now=None, margin=TOKEN_REFRESH_MARGIN_SECONDS):
        now = now or datetime.now(timezone.utc)
        return (self.expires_at - now).total_seconds() > margin


def parse_expires_at(value):
    """GitHub's `expires_at` (`2026-10-04T12:00:00Z`) as an aware datetime; None when it cannot be read."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class GitHubApp:
    """One connection's App: its App ID (or Client ID), its Installation ID and a signer over its private key.

    `pem` is the stored key (`connections.secret_of`); `PrivateKeyError` when it cannot be used. `clock` returns epoch
    seconds (tests).
    """

    def __init__(self, connection, pem, *, clock=None):
        from joserfc import jwt
        from joserfc.jwk import RSAKey

        key, info = load_private_key(pem)
        self.connection_id = getattr(connection, 'id', None)
        self.app_id = str(getattr(connection, 'app_id', None) or '').strip()
        installation_id = getattr(connection, 'installation_id', None)
        self.installation_id = int(installation_id) if installation_id not in (None, '') else None
        self.key_info = info
        self._clock = clock or time.time
        signing_key = RSAKey.import_key(key)
        # A closure, so the key is no attribute of this object: `vars(app)` shows the App ID and the fingerprint.
        self._sign = lambda claims: jwt.encode({'alg': 'RS256', 'typ': 'JWT'}, claims, signing_key)

    def __repr__(self):
        return f'<GitHubApp {self.app_id or "?"} installation {self.installation_id} {self.key_info.fingerprint}>'

    __str__ = __repr__

    def jwt(self):
        """The App's JWT (RS256), valid for `JWT_LIFETIME_SECONDS` from now, backdated by `JWT_BACKDATE_SECONDS`."""
        if not self.app_id:
            raise ValueError('a GitHub App connection needs its App ID or Client ID')
        now = int(self._clock())
        return self._sign({'iat': now - JWT_BACKDATE_SECONDS, 'exp': now + JWT_LIFETIME_SECONDS,
                           'iss': jwt_issuer(self.app_id)})


# -- the process's installation tokens (D5) ---------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_TOKENS = {}


def _owner(connection):
    """The first part of a cache key: the connection's id, or an add form's test before save's own `unsaved_key`
    (INTG-TBS-F1), which no saved connection's key can equal and `forget_tokens(unsaved_key)` drops."""
    return getattr(connection, 'id', None) or getattr(connection, 'unsaved_key', None)


def cache_key(connection, pem, profile):
    """The cache key of a token: the connection, its App fields, its addresses, its last save, a digest of its key and
    the profile. A new key, App, installation or address therefore never gets a token minted for the old one; the
    addresses matter for a test before save, whose unsaved connection has neither an id nor a last save."""
    updated = getattr(connection, 'updated_at', None)
    return (_owner(connection), updated.isoformat() if updated else None,
            str(getattr(connection, 'app_id', None) or ''), getattr(connection, 'installation_id', None),
            str(getattr(connection, 'web_url', None) or ''), str(getattr(connection, 'api_url', None) or ''),
            hashlib.sha256(str(pem or '').encode('utf-8')).hexdigest(), profile.key)


def cached_token(key, now=None, margin=TOKEN_REFRESH_MARGIN_SECONDS):
    """The token kept under `key` while it has more than `margin` seconds left, else None. A scan runner's token asks
    for more (`RUNNER_TOKEN_MIN_LIFETIME_SECONDS`): it has to outlive the clone."""
    with _CACHE_LOCK:
        token = _TOKENS.get(key)
    return token if token is not None and token.usable(now, margin) else None


def keep_token(key, token, now=None):
    """Keep `token` under `key`; expired tokens go, and the oldest go when there are too many."""
    now = now or datetime.now(timezone.utc)
    with _CACHE_LOCK:
        for stale in [k for k, t in _TOKENS.items() if t.expires_at <= now]:
            del _TOKENS[stale]
        while len(_TOKENS) >= TOKEN_CACHE_MAX_ENTRIES:
            del _TOKENS[min(_TOKENS, key=lambda k: _TOKENS[k].expires_at)]
        _TOKENS[key] = token


def forget_tokens(connection_id=None):
    """Drop this process's tokens of one connection (every connection when None): after its key or App changes."""
    with _CACHE_LOCK:
        for key in [k for k in _TOKENS if connection_id is None or k[0] == connection_id]:
            del _TOKENS[key]
