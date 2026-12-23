"""The minisign verification core the intel feed (INT-02) and the licence file (INT-03) share.

Two signed JSON documents are read by the same rules: the feed's `manifest.json` (`services/intel_feed_service.py`,
docs/intel-feed-format.md) and the licence's `licence.json` (`services/licence_service.py`,
docs/intel-licence-format.md). Both are signed in minisign's `ED` format, both name their key by minisign's key id,
and both are parsed only after the signature has verified, strictly (a key once, no `NaN`), with RFC 3339 UTC times
and a trusted comment of `name=value` tokens.

What is shared is the mechanism, not the words. Every check here raises `MinisignError` with a code; each caller turns
the code into its own refusal (`FeedRejected`, `LicenceRejected`) with its own text and reason. A licence is never
refused in the feed's words, nor a manifest in the licence's, and neither document's key list is read here: the caller
passes its own (`intel_feed_keys.TRUSTED_KEYS`, `licence_keys.LICENCE_KEYS`).
"""
import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from services.intel_feed_keys import KEY_ID_BYTES, key_id_hex, normalize_key_id

#: minisign's `ED`: Ed25519 over the BLAKE2b-512 of the file. The legacy `Ed` (over the file itself) is parsed, so a
#: caller can refuse it by name, but never verified here.
SIGNATURE_ALGORITHM = 'ED'
LEGACY_ALGORITHM = 'Ed'
#: The largest signature file either document accepts.
MAX_SIGNATURE_BYTES = 16 * 1024
SIGNATURE_BYTES = 2 + KEY_ID_BYTES + 64
GLOBAL_SIGNATURE_BYTES = 64
UNTRUSTED_PREFIX = 'untrusted comment: '
TRUSTED_PREFIX = 'trusted comment: '
MAX_TRUSTED_COMMENT = 8192

#: `MinisignError.code` values.
MISSING = 'missing'                                 # no signature file, or an empty one
MALFORMED = 'malformed'                             # not minisign's four-line format
UNSUPPORTED_ALGORITHM = 'unsupported_algorithm'     # neither `ED` nor `Ed`
REVOKED_KEY = 'revoked_key'                         # the key id is in the caller's revoked list
UNKNOWN_KEY = 'unknown_key'                         # the key id is not in the caller's key list
INVALID_PUBLIC_KEY = 'invalid_public_key'           # a listed key that is not an Ed25519 public key
BAD_SIGNATURE = 'bad_signature'                     # the signature over the file does not verify
BAD_GLOBAL_SIGNATURE = 'bad_global_signature'       # the signature over the trusted comment does not verify

_RFC3339_UTC = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|\+00:00)$')


class MinisignError(Exception):
    """A signature check failed; `code` says which (the constants above). Carries no text for people: the caller
    words it for its own document."""

    def __init__(self, code, *, key_id=None):
        self.code = code
        self.key_id = key_id
        super().__init__(code)


@dataclass(frozen=True)
class MinisigSignature:
    """A parsed `.minisig`: what was signed with which key, and the trusted comment bound to it."""

    algorithm: str             # 'ED' (prehashed) or 'Ed' (legacy)
    key_id: str                # 16 upper-case hex digits (intel_feed_keys.key_id_hex)
    signature: bytes           # 64 bytes
    trusted_comment: str
    global_signature: bytes    # 64 bytes: over signature || trusted comment
    untrusted_comment: str


def _b64(line):
    try:
        return base64.b64decode(line.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise MinisignError(MALFORMED) from None


def parse_minisig(data, *, max_bytes=MAX_SIGNATURE_BYTES) -> MinisigSignature:
    """Parse minisign's signature file: an untrusted comment line, base64(algorithm || key id || signature), a trusted
    comment line and base64(global signature). `\\n` or `\\r\\n` line ends; nothing but blank lines after the fourth.
    Checks structure only, not the signature. Raises MinisignError (MISSING, MALFORMED, UNSUPPORTED_ALGORITHM)."""
    if not isinstance(data, (bytes, bytearray)) or not bytes(data).strip():
        raise MinisignError(MISSING)
    if len(data) > max_bytes:
        raise MinisignError(MALFORMED)
    try:
        text = bytes(data).decode('utf-8')
    except UnicodeDecodeError:
        raise MinisignError(MALFORMED) from None
    lines = [line[:-1] if line.endswith('\r') else line for line in text.split('\n')]
    if len(lines) < 4 or any(line.strip() for line in lines[4:]):
        raise MinisignError(MALFORMED)
    untrusted, signature_line, trusted, global_line = lines[:4]
    if not untrusted.startswith(UNTRUSTED_PREFIX) or not trusted.startswith(TRUSTED_PREFIX):
        raise MinisignError(MALFORMED)
    trusted_comment = trusted[len(TRUSTED_PREFIX):]
    if len(trusted_comment) > MAX_TRUSTED_COMMENT:
        raise MinisignError(MALFORMED)
    raw = _b64(signature_line)
    global_signature = _b64(global_line)
    if len(raw) != SIGNATURE_BYTES or len(global_signature) != GLOBAL_SIGNATURE_BYTES:
        raise MinisignError(MALFORMED)
    algorithm = raw[:2].decode('latin-1')
    if algorithm not in (SIGNATURE_ALGORITHM, LEGACY_ALGORITHM):
        raise MinisignError(UNSUPPORTED_ALGORITHM)
    return MinisigSignature(algorithm=algorithm, key_id=key_id_hex(raw[2:2 + KEY_ID_BYTES]),
                            signature=raw[2 + KEY_ID_BYTES:], trusted_comment=trusted_comment,
                            global_signature=global_signature, untrusted_comment=untrusted[len(UNTRUSTED_PREFIX):])


def matching_keys(key_id, keys, revoked_key_ids) -> list:
    """The entries of `keys` (objects with a `key_id`, e.g. `FeedKey`) that are key `key_id`, in list order.

    A revoked id is refused first, whatever the list says (REVOKED_KEY); an id with no entry is UNKNOWN_KEY. Ids are
    compared as `normalize_key_id` writes them, so two spellings of one id match. Whether a key may be used on a given
    day is the caller's rule: the feed asks about today, the licence about the day it was issued.
    """
    if key_id in {normalize_key_id(value) for value in revoked_key_ids}:
        raise MinisignError(REVOKED_KEY, key_id=key_id)
    matching = [key for key in keys if normalize_key_id(key.key_id) == key_id]
    if not matching:
        raise MinisignError(UNKNOWN_KEY, key_id=key_id)
    return matching


def verify(key, data, signature: MinisigSignature) -> None:
    """Check an `ED` signature with `key` (its `public_bytes()`): Ed25519 over BLAKE2b-512 of `data`, then the global
    signature over the signature and the trusted comment. Raises MinisignError (INVALID_PUBLIC_KEY, BAD_SIGNATURE,
    BAD_GLOBAL_SIGNATURE); returns nothing when both verify. The caller has refused a legacy `Ed` signature already."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        public_key = Ed25519PublicKey.from_public_bytes(key.public_bytes())
    except ValueError:
        # An embedded key that is not a key verifies nothing; the caller refuses rather than guess.
        raise MinisignError(INVALID_PUBLIC_KEY, key_id=key.key_id) from None
    try:
        public_key.verify(signature.signature, hashlib.blake2b(bytes(data), digest_size=64).digest())
    except InvalidSignature:
        raise MinisignError(BAD_SIGNATURE, key_id=signature.key_id) from None
    try:
        public_key.verify(signature.global_signature,
                          signature.signature + signature.trusted_comment.encode('utf-8'))
    except InvalidSignature:
        raise MinisignError(BAD_GLOBAL_SIGNATURE, key_id=signature.key_id) from None


# ---------------------------------------------------------------------------
# Reading a signed JSON document, once its signature has verified
# ---------------------------------------------------------------------------

def unique_keys(pairs):
    """`object_pairs_hook` that refuses a key given twice in one object (JSON allows it; these documents do not)."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate key')
        obj[key] = value
    return obj


def no_constants(name):
    """`parse_constant` that refuses `NaN`, `Infinity` and `-Infinity`, which are not JSON."""
    raise ValueError(f'{name} is not JSON')


def loads_strict(text):
    """`json.loads` with a key once per object and no `NaN`/`Infinity`. Raises ValueError (or RecursionError)."""
    return json.loads(text, object_pairs_hook=unique_keys, parse_constant=no_constants)


def is_int(value):
    """An integer, and not a bool (JSON's `true` is not `1`)."""
    return isinstance(value, int) and not isinstance(value, bool)


def utc_timestamp(value):
    """An RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.ffffff]` then `Z` or `+00:00`) as an aware datetime, or
    None."""
    if not isinstance(value, str) or not _RFC3339_UTC.match(value):
        return None
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)
    except ValueError:
        return None


def comment_fields(comment):
    """A trusted comment's space-separated `name=value` tokens as a dict; the first of a repeated name counts, and a
    token without `=` is ignored."""
    fields = {}
    for token in comment.split():
        name, sep, value = token.partition('=')
        if sep and name not in fields:
            fields[name] = value
    return fields
