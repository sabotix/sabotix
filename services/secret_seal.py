"""SEC-24: the stored form of a secret setting, and the only place that seals and opens one.

A secret row of `system_setting` is stored as

    sealed:v1:<kid>:<base64url(nonce || ciphertext || tag), no padding>

- AES-256-GCM (`AESGCM`), a fresh 12-byte nonce from `os.urandom` for every seal, a 16-byte tag.
- The master key is `SETTINGS_ENCRYPTION_KEY` in the environment: 64 hexadecimal characters (32 bytes). It is never
  stored in the database. HKDF-SHA256 derives two values from it: the encryption key (`info = b'system_setting/v1/enc'`,
  32 bytes) and the key identifier `kid` (`info = b'system_setting/v1/kid'`, 4 bytes, written as 8 lowercase hex).
- The associated data binds a value to its row: `b'system_setting\\x00v1\\x00' + kid + b'\\x00' + row name`. A sealed
  value copied to another row does not open there. The installation is not part of it, so a dump restored next to the
  same key opens.
- `SETTINGS_ENCRYPTION_KEY_PREVIOUS` is the key before a rotation: accepted for opening, never used for sealing.

What this module answers, and nothing more:

- `is_sealed(stored)`: the value starts with the `sealed:` marker. A value without it is an old clear value; a value
  with it is never read as clear text: broken, or of a version this code does not know (`sealed:v2:`, after a rollback
  from a later release), it is `damaged`. Sealing writes only `sealed:v1:`.
- `seal(name, plain)` returns the stored form, or raises `SecretKeyUnavailable` (no current key).
- `open_value(name, stored)` returns the plain text, raises `NotSealed` for a value without the marker (the caller
  decides what a clear value means; this module never hands the stored text back as if it were opened), or raises
  `SecretUnreadable(name, reason)` with reason `no_key`, `unknown_key` or `damaged`.
- `load_keys()` / `key_status()` read the two environment names and say what was found: `present` (with its `kid`),
  `absent`, or `malformed`. A malformed key counts as absent and has its own log line, which never quotes the key.
- `kid_of(stored)`: the identifier a well-formed sealed value names, for counting values per key.

Nothing here carries a plain value, a stored value or key material in an exception, a log line, a `repr` or a `str`:
exceptions hold only the row name and a reason code, and they are raised outside the handler of the library error, so
no chained exception (a codec error quotes the bytes it failed on) travels with them.

Release A of SEC-24 only reads: nothing calls `seal` on a write path yet (release B adds the write listener and the
boot pass). This module is the only one that touches the cipher primitive; `tests/test_sec_24_secret_seal.py` checks it.
"""
import base64
import binascii
import logging
import os
import re
from typing import NamedTuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from services.settings_service import SettingUnreadable

logger = logging.getLogger(__name__)

#: The environment names. Both are ENV_ONLY in `services/setting_key_policy.py`: never a row of `system_setting`.
KEY_ENV = 'SETTINGS_ENCRYPTION_KEY'
PREVIOUS_KEY_ENV = 'SETTINGS_ENCRYPTION_KEY_PREVIOUS'

#: Every sealed value starts with MARKER, whatever its version; this code writes and opens only VERSION_PREFIX.
MARKER = 'sealed:'
VERSION_PREFIX = 'sealed:v1:'
_FORMAT = re.compile(r'sealed:v1:([0-9a-f]{8}):([A-Za-z0-9_-]+)')
_MASTER_FORMAT = re.compile(r'[0-9a-fA-F]{64}')

_NONCE_BYTES = 12
_TAG_BYTES = 16
_ENC_INFO = b'system_setting/v1/enc'
_KID_INFO = b'system_setting/v1/kid'
_AAD_PREFIX = b'system_setting\x00v1\x00'

#: Why a sealed value did not open. `no_key`: the installation has no key at all. `unknown_key`: it has a key, but not
#: the one the value names. `damaged`: the value is broken, was moved to another row, or does not match its key.
NO_KEY = 'no_key'
UNKNOWN_KEY = 'unknown_key'
DAMAGED = 'damaged'
REASONS = frozenset({NO_KEY, UNKNOWN_KEY, DAMAGED})

#: What `key_status()` says about each environment name.
KEY_PRESENT = 'present'
KEY_ABSENT = 'absent'
KEY_MALFORMED = 'malformed'


class SecretKeyUnavailable(Exception):
    """A secret was to be sealed and the installation has no settings encryption key. Nothing was sealed."""

    def __init__(self):
        super().__init__('this installation has no settings encryption key')


class SecretUnreadable(SettingUnreadable):
    """A sealed value did not open. Carries the row name and a reason code from `REASONS`, nothing else."""

    def __init__(self, name, reason):
        super().__init__(name, reason)
        self.name = name
        self.reason = reason

    def __str__(self):
        return f'{self.name}: {self.reason}'


class NotSealed(ValueError):
    """`open_value` was given a value without the sealed marker: an old clear value, or not a value at all."""

    def __init__(self):
        super().__init__('the stored value is not in the sealed format')


class KeyStatus(NamedTuple):
    """What the environment holds: each name `present`, `absent` or `malformed`, and the `kid` of a present key. A
    `kid` is public (every sealed value carries it in clear); it identifies a key without revealing anything of it."""
    current: str
    current_kid: str | None
    previous: str
    previous_kid: str | None

    @property
    def can_seal(self):
        return self.current == KEY_PRESENT


class _Key:
    """One master key, reduced to what sealing needs: its `kid` and the cipher built on the derived key. Neither the
    master key nor the derived key is kept as an attribute, and nothing of either is in `repr`, `str` or a pickle."""
    __slots__ = ('kid', '_cipher')

    def __init__(self, master):
        self.kid = HKDF(algorithm=hashes.SHA256(), length=4, salt=None, info=_KID_INFO).derive(master).hex()
        self._cipher = AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_ENC_INFO).derive(master))

    def __repr__(self):
        return f'<settings encryption key {self.kid}>'

    __str__ = __repr__

    def __reduce_ex__(self, protocol):
        raise TypeError('a settings encryption key cannot be copied or pickled')


class _Keyring(NamedTuple):
    current: _Key | None
    keys: tuple          # current first, then previous; the ones that loaded
    status: KeyStatus


_loaded = None


def _parse(raw, env_name):
    """(state, key) for one environment value. Surrounding whitespace is ignored (a Secret written from a file often
    ends in a newline). The log line names the variable and the kind of fault, never the value or its length."""
    text = (raw or '').strip()
    if not text:
        return KEY_ABSENT, None
    if _MASTER_FORMAT.fullmatch(text) is None:
        fault = 'not hexadecimal' if len(text) == 64 else 'not 64 characters long'
        logger.error('SEC-24: %s is malformed (%s; expected 64 hexadecimal characters); it is treated as absent.',
                     env_name, fault)
        return KEY_MALFORMED, None
    return KEY_PRESENT, _Key(bytes.fromhex(text))


def load_keys():
    """Read both environment names again, replace the loaded keys and return the `KeyStatus`. Called on first use;
    call it again only where the environment changed (tests)."""
    global _loaded
    current_state, current = _parse(os.environ.get(KEY_ENV), KEY_ENV)
    previous_state, previous = _parse(os.environ.get(PREVIOUS_KEY_ENV), PREVIOUS_KEY_ENV)
    if current_state == KEY_ABSENT:
        logger.info('SEC-24: %s is not set; secret settings cannot be sealed or opened.', KEY_ENV)
    keys = tuple(key for key in (current, previous) if key is not None)
    status = KeyStatus(current_state, current.kid if current else None,
                       previous_state, previous.kid if previous else None)
    _loaded = _Keyring(current, keys, status)     # one assignment: a reader sees the old ring or the new one
    return status


def _keyring():
    ring = _loaded
    if ring is None:                # two threads loading at once both read the same environment
        load_keys()
        ring = _loaded
    return ring


def key_status():
    """The `KeyStatus` of the loaded keys (loading them on first use)."""
    return _keyring().status


def is_sealed(stored):
    """Whether `stored` starts with the sealed marker `sealed:` (any version, exact case). Such a value is opened or
    reported unreadable, never used as is."""
    return isinstance(stored, str) and stored.startswith(MARKER)


def kid_of(stored):
    """The key identifier a well-formed sealed value names, or None."""
    match = _FORMAT.fullmatch(stored) if isinstance(stored, str) else None
    return match.group(1) if match else None


def _encoded_name(name):
    encoded = None
    if isinstance(name, str) and name:
        try:
            encoded = name.encode('utf-8')
        except UnicodeEncodeError:
            encoded = None
    if encoded is None:
        raise ValueError('a setting name is a non-empty text')
    return encoded


def _aad(kid, encoded_name):
    return _AAD_PREFIX + kid.encode('ascii') + b'\x00' + encoded_name


def seal(name, plain):
    """The stored form of `plain` for the row `name`. A different text on every call (fresh nonce). Raises
    `SecretKeyUnavailable` without a current key, and `ValueError` (fixed text) for an empty or non-text value: an
    empty value means "cleared" and is stored as it is."""
    encoded_name = _encoded_name(name)
    data = None
    if isinstance(plain, str) and plain:
        try:
            data = plain.encode('utf-8')
        except UnicodeEncodeError:      # its message quotes the character; it must not travel with ours
            data = None
    if data is None:
        raise ValueError('only a non-empty text value is sealed')
    key = _keyring().current
    if key is None:
        raise SecretKeyUnavailable()
    nonce = os.urandom(_NONCE_BYTES)
    body = key._cipher.encrypt(nonce, data, _aad(key.kid, encoded_name))
    return f'{VERSION_PREFIX}{key.kid}:{base64.urlsafe_b64encode(nonce + body).rstrip(b"=").decode("ascii")}'


def _decoded(text):
    """The bytes of the unpadded base64url body, or None when it is not valid."""
    try:
        blob = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    return blob if len(blob) > _NONCE_BYTES + _TAG_BYTES else None


def open_value(name, stored):
    """The plain text of the sealed value `stored` of the row `name`.

    Raises `NotSealed` when `stored` has no sealed marker (the caller treats an old clear value as clear; this never
    returns the stored text itself), and `SecretUnreadable(name, reason)` when it has the marker and does not open:
    `damaged` (broken, of a version this code does not open, moved to another row, or failing its tag), `no_key` (no key loaded), `unknown_key` (the key it
    names is not loaded). The `kid` is compared as plain text: it is public, so the comparison needs no secrecy.
    """
    encoded_name = _encoded_name(name)
    if not is_sealed(stored):
        raise NotSealed()
    match = _FORMAT.fullmatch(stored)
    blob = _decoded(match.group(2)) if match else None
    if blob is None:
        raise SecretUnreadable(name, DAMAGED)
    kid = match.group(1)
    ring = _keyring()
    if not ring.keys:
        raise SecretUnreadable(name, NO_KEY)
    candidates = [key for key in ring.keys if key.kid == kid]
    if not candidates:
        raise SecretUnreadable(name, UNKNOWN_KEY)
    nonce, body, aad = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], _aad(kid, encoded_name)
    for key in candidates:          # two loaded keys may share a 32-bit kid; try each
        try:
            data = key._cipher.decrypt(nonce, body, aad)
        except InvalidTag:
            continue
        try:
            return data.decode('utf-8')
        except UnicodeDecodeError:  # its message quotes the bytes; raise ours outside this handler
            break
    raise SecretUnreadable(name, DAMAGED)
