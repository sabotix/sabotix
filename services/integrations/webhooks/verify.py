"""INTG-09 part D: is this delivery from the provider the connection names? (plan §3.6, the signature table.)

Every comparison is `hmac.compare_digest`. The verdict carries a reason the connection row counts
(`webhook_rejected_reason`) and the log names; it never carries the secret, the signing token, the signature or the
body.

| Provider        | Header                                             | Rule                                           |
|-----------------|----------------------------------------------------|------------------------------------------------|
| GitLab, signing | `webhook-signature: v1,<base64>` (several, spaced), | HMAC-SHA256(key, "{webhook-id}.{webhook-        |
| token           | `webhook-id`, `webhook-timestamp`                  | timestamp}.{body}"), base64; any v1 may match;  |
|                 |                                                    | key = base64 decoding of the GitLab-generated   |
|                 |                                                    | signing token after `whsec_`;                   |
|                 |                                                    | |now - timestamp| <= GITLAB_TIMESTAMP_WINDOW    |
| GitLab, secret  | `X-Gitlab-Token: <secret>`                         | equal to our secret; used only when no          |
| token           |                                                    | `webhook-signature` is present (D10)            |
| GitHub          | `X-Hub-Signature-256: sha256=<hex>`                | HMAC-SHA256(secret, body); the SHA-1            |
|                 |                                                    | `X-Hub-Signature` alone is refused (D10)        |
| Jira, Bitbucket | `X-Hub-Signature: sha256=<hex>`                    | HMAC-SHA256(secret, body)                       |
| Azure DevOps    | `Authorization: Basic base64("webhook:<secret>")`  | user name and password compared (K38 a)         |

GitLab's signing token (INTG-09 follow-up of part F). GitLab *generates* it ("Generate signing token", shown once;
introduced in GitLab 19.0 behind a feature flag, generally available in 19.1); the administrator cannot choose it, so
our own secret can never be the key. It is pasted into the connection's Webhooks card and stored write-only
(`connections.store_webhook_signing_token`). The scheme is Standard Webhooks' symmetric one: strip `whsec_`,
base64-decode the rest, HMAC-SHA256 over `"{webhook-id}.{webhook-timestamp}.{body}"`, base64, compared with every
space-separated `v1,<sig>` entry of `webhook-signature`. Sources (read 2026-10-05):
- GitLab, Webhooks, "Signing token" / "Verify the signature": https://docs.gitlab.com/user/project/integrations/webhooks/
- Standard Webhooks specification, "Signature scheme" (`whsec_`, secrets of 24 to 64 bytes, space-delimited
  signatures, constant-time comparison, "within some allowable tolerance"):
  https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
- The test vector in tests/test_intg_09_gitlab_signing.py is the reference library's `test_sign_function`:
  https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/python/tests/test_webhooks.py

A delivery that carries `webhook-signature` is judged by that signature alone (D10): with no signing token stored it
is refused as `no_signing_token`, and `X-Gitlab-Token` is not consulted, even when GitLab sends both.
"""
import base64
import binascii
import hashlib
import hmac
import re
import time
from dataclasses import dataclass

#: How far a signed GitLab delivery's `webhook-timestamp` may be from now, either way, in seconds (plan §3.9). This is
#: our choice: GitLab only says to check the timestamp "is recent", and Standard Webhooks "within some allowable
#: tolerance"; neither gives a number.
GITLAB_TIMESTAMP_WINDOW = 300

#: A signing token as GitLab shows it: `whsec_` and standard base64 (with its padding). The decoded key must be 24 to
#: 64 bytes (Standard Webhooks' range for a symmetric secret).
SIGNING_TOKEN_PREFIX = 'whsec_'
SIGNING_KEY_MIN_BYTES = 24
SIGNING_KEY_MAX_BYTES = 64
_SIGNING_TOKEN_RE = re.compile(r'whsec_[A-Za-z0-9+/]+={0,2}', re.ASCII)
_TIMESTAMP_RE = re.compile(r'[0-9]{1,12}', re.ASCII)

#: Azure DevOps service hooks' basic-authentication user name the administrator is told to use (the mock's steps).
AZURE_BASIC_USER = 'webhook'

MISSING_SIGNATURE = 'missing_signature'
BAD_SIGNATURE = 'bad_signature'
STALE_TIMESTAMP = 'stale_timestamp'
SHA1_REFUSED = 'sha1_refused'
BAD_CREDENTIALS = 'bad_credentials'
UNSUPPORTED_PROVIDER = 'unsupported_provider'
#: A GitLab delivery signed with a signing token, but none is stored for the connection.
NO_SIGNING_TOKEN = 'no_signing_token'

#: What each rejection reason means, for the connection page (routes/integration_connections.py translates).
REASONS = (MISSING_SIGNATURE, BAD_SIGNATURE, STALE_TIMESTAMP, SHA1_REFUSED, BAD_CREDENTIALS, UNSUPPORTED_PROVIDER,
           NO_SIGNING_TOKEN)


@dataclass(frozen=True)
class Verdict:
    ok: bool
    reason: str = ''

    def __bool__(self):
        return self.ok


ACCEPTED = Verdict(True)


def _secret_bytes(secret):
    return (secret or '').encode('utf-8')


def _hex_digest(secret, body):
    return hmac.new(_secret_bytes(secret), body, hashlib.sha256).hexdigest()


def _header(headers, name):
    value = headers.get(name)
    return value.strip() if isinstance(value, str) else ''


def _sha256_prefixed(value, secret, body):
    """`sha256=<hex>` against HMAC-SHA256(secret, body)."""
    scheme, _, digest = value.partition('=')
    if scheme.strip().lower() != 'sha256' or not digest:
        return Verdict(False, BAD_SIGNATURE)
    expected = _hex_digest(secret, body)
    try:
        offered = digest.strip().lower().encode('ascii')
    except UnicodeEncodeError:
        # WSGI header values are latin-1 text: a non-ASCII digest can never equal a hex digest, and it must not
        # raise (a 500 for anyone who knows the hook URL, with no signature needed).
        return Verdict(False, BAD_SIGNATURE)
    return ACCEPTED if hmac.compare_digest(expected.encode('ascii'), offered) else Verdict(False, BAD_SIGNATURE)


def signing_key(token):
    """The HMAC key of a GitLab signing token (`whsec_<base64>`), or None when the text is not one: the base64
    decoding of the part after `whsec_`, strictly (standard alphabet, correct padding, 24 to 64 bytes). Our own
    secret (`whsec_` + URL-safe text without padding) is not one."""
    if not isinstance(token, str) or len(token) > 120 or not _SIGNING_TOKEN_RE.fullmatch(token):
        return None
    try:
        key = base64.b64decode(token[len(SIGNING_TOKEN_PREFIX):], validate=True)
    except (binascii.Error, ValueError):
        return None
    return key if SIGNING_KEY_MIN_BYTES <= len(key) <= SIGNING_KEY_MAX_BYTES else None


def _verify_gitlab_signature(signing_token, signature, headers, body, now):
    if not signing_token:
        return Verdict(False, NO_SIGNING_TOKEN)
    key = signing_key(signing_token)
    if key is None:
        return Verdict(False, BAD_SIGNATURE)
    webhook_id = _header(headers, 'webhook-id')
    timestamp = _header(headers, 'webhook-timestamp')
    if not webhook_id or not _TIMESTAMP_RE.fullmatch(timestamp):
        return Verdict(False, BAD_SIGNATURE)
    if abs(int(now if now is not None else time.time()) - int(timestamp)) > GITLAB_TIMESTAMP_WINDOW:
        return Verdict(False, STALE_TIMESTAMP)
    signed = f'{webhook_id}.{timestamp}.'.encode('utf-8') + body
    expected = hmac.new(key, signed, hashlib.sha256).digest()
    matched = False
    for entry in signature.split():
        version, _, encoded = entry.partition(',')
        if version != 'v1' or not encoded:
            continue
        try:
            offered = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            continue
        matched = hmac.compare_digest(expected, offered) or matched
    return ACCEPTED if matched else Verdict(False, BAD_SIGNATURE)


def verify_gitlab(secret, headers, body, now=None, signing_token=None):
    """A signed delivery (`webhook-signature`) against the stored signing token; otherwise `X-Gitlab-Token` against
    our secret."""
    signature = _header(headers, 'webhook-signature')
    if signature:
        return _verify_gitlab_signature(signing_token, signature, headers, body, now)
    token = _header(headers, 'X-Gitlab-Token')
    if not token:
        return Verdict(False, MISSING_SIGNATURE)
    return ACCEPTED if hmac.compare_digest(_secret_bytes(secret), token.encode('utf-8')) \
        else Verdict(False, BAD_SIGNATURE)


def verify_github(secret, headers, body, now=None):
    signature = _header(headers, 'X-Hub-Signature-256')
    if not signature and headers.get('X-Hub-Signature-256') is not None:
        return Verdict(False, BAD_SIGNATURE)  # sent, but empty: a signature that cannot match
    if not signature:
        return Verdict(False, SHA1_REFUSED if _header(headers, 'X-Hub-Signature') else MISSING_SIGNATURE)
    return _sha256_prefixed(signature, secret, body)


def verify_atlassian(secret, headers, body, now=None):
    """Jira Cloud, Jira Data Center and Bitbucket (Cloud and Data Center): the same header and digest."""
    signature = _header(headers, 'X-Hub-Signature')
    if not signature:
        return Verdict(False, MISSING_SIGNATURE)
    return _sha256_prefixed(signature, secret, body)


def verify_azure_devops(secret, headers, body, now=None):
    authorization = _header(headers, 'Authorization')
    scheme, _, encoded = authorization.partition(' ')
    if scheme.lower() != 'basic' or not encoded:
        return Verdict(False, MISSING_SIGNATURE)
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode('utf-8')
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return Verdict(False, BAD_CREDENTIALS)
    user, _, password = decoded.partition(':')
    user_ok = hmac.compare_digest(user.encode('utf-8'), AZURE_BASIC_USER.encode('utf-8'))
    password_ok = hmac.compare_digest(password.encode('utf-8'), _secret_bytes(secret))
    return ACCEPTED if (user_ok and password_ok) else Verdict(False, BAD_CREDENTIALS)


VERIFIERS = {
    'gitlab': verify_gitlab,
    'github': verify_github,
    'jira': verify_atlassian,
    'bitbucket': verify_atlassian,
    'azure_devops': verify_azure_devops,
}


def verify(provider, secret, headers, body, now=None, signing_token=None):
    """The verdict for a delivery of `provider` signed with `secret`. `headers` is any mapping with `.get`
    (case-insensitive, as Werkzeug's); `body` the raw bytes; `now` epoch seconds (tests); `signing_token` GitLab's
    signing token when one is stored (GitLab only)."""
    verifier = VERIFIERS.get(provider)
    if verifier is None:
        return Verdict(False, UNSUPPORTED_PROVIDER)
    if not secret:
        return Verdict(False, MISSING_SIGNATURE)
    if provider == 'gitlab':
        return verify_gitlab(secret, headers, body, now, signing_token=signing_token)
    return verifier(secret, headers, body, now)
