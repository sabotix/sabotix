"""INT-02: the public keys the intel feed's manifests are signed with (docs/intel-feed-format.md, section 6).

Public keys only; nothing here is secret. The private keys never enter this repository or the application: they live
with the producer's pipeline (INT-05).

Rotation (user decision K5 = A, 2026-09-30): the keys ship with the application.
- A release adds the new key, `valid_from` = the release date, and gives the key it replaces
  `valid_to` = that date + `KEY_OVERLAP_DAYS` (180).
- The producer keeps signing with the old key until the active installations run that release (at most 60 days), then
  switches to the new one.
- An installation that never updates stops accepting the feed when the old key's window ends ("unknown key: update the
  application"); what it already applied stays.
- A later release deletes the old key.

Revocation: an emergency release adds the key id to `REVOKED_KEY_IDS`; the feed service no longer serves anything
signed with it (INT-05). Data already applied is not undone; the admin applies a snapshot signed with the new key.

The feed key is not the licence-signing key (K6 = A): a leak of one leaves the other standing.
"""
import base64
import binascii
import re
from dataclasses import dataclass
from datetime import date

#: minisign's key id is 8 random bytes; its public key is the 32-byte Ed25519 key.
KEY_ID_BYTES = 8
PUBLIC_KEY_BYTES = 32
#: How long a replaced key stays trusted after the release that adds its successor (K5 = A).
KEY_OVERLAP_DAYS = 180

#: minisign's public key file: `Ed` + key id + key, base64, on the line after the comment.
_PUBLIC_KEY_ALGORITHM = b'Ed'
_MINISIGN_PUBLIC_KEY_BYTES = len(_PUBLIC_KEY_ALGORITHM) + KEY_ID_BYTES + PUBLIC_KEY_BYTES


def key_id_hex(raw: bytes) -> str:
    """A key id the way minisign prints it: the 8 bytes read as a little-endian integer, 16 upper-case hex digits.

    minisign writes it without leading zeros (`minisign public key 1A2B...` in the `.pub` comment); this form pads to 16
    so two spellings of one id compare equal.
    """
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != KEY_ID_BYTES:
        raise ValueError('a minisign key id is 8 bytes')
    return f'{int.from_bytes(raw, "little"):016X}'


def normalize_key_id(value) -> str | None:
    """`value` as 16 upper-case hex digits, or None when it is not a key id."""
    if not isinstance(value, str):
        return None
    text = value.strip().upper()
    if not text or len(text) > 16 or not re.fullmatch(r'[0-9A-F]+', text):
        return None
    return text.rjust(16, '0')


@dataclass(frozen=True)
class FeedKey:
    """One trusted feed key: its minisign key id, its Ed25519 public key and the days it may be used on (UTC)."""

    key_id: str            # 16 upper-case hex digits, as `key_id_hex` writes it
    public_key: str        # base64 of the 32 raw Ed25519 public key bytes
    valid_from: date
    valid_to: date | None = None
    note: str = ''         # e.g. "feed 2026-10"

    def public_bytes(self) -> bytes:
        """The raw 32-byte public key. Raises ValueError when the embedded value is not one."""
        try:
            raw = base64.b64decode(self.public_key, validate=True)
        except (binascii.Error, ValueError, TypeError) as exc:
            raise ValueError('the feed key is not base64') from exc
        if len(raw) != PUBLIC_KEY_BYTES:
            raise ValueError('an Ed25519 public key is 32 bytes')
        return raw

    def usable_on(self, day: date) -> bool:
        return self.valid_from <= day and (self.valid_to is None or day <= self.valid_to)


#: The keys this version of the application trusts, newest last.
#:
#: Empty until the production feed key exists (INT-05 creates it; its public half is added here in a release). With no
#: trusted key every manifest is rejected as signed by an unknown key: the feed fails closed, and the data already in
#: the database stays as it is.
TRUSTED_KEYS: tuple[FeedKey, ...] = ()

#: Key ids that are never accepted again, whatever their dates say (16 upper-case hex digits).
REVOKED_KEY_IDS: frozenset[str] = frozenset()


def key_from_minisign_public_key(text: str, *, valid_from: date, valid_to: date | None = None,
                                 note: str = '') -> FeedKey:
    """A `FeedKey` from a minisign public key file (`minisign -G` writes it): the comment line, then
    base64(`Ed` || key id || public key). Raises ValueError when `text` is not one.

    How a new production key is added: run this on its `.pub` file and paste the result into `TRUSTED_KEYS`.
    """
    lines = [line.strip() for line in (text or '').replace('\r', '').split('\n') if line.strip()]
    encoded = lines[-1] if lines and not lines[-1].startswith('untrusted comment:') else None
    if encoded is None:
        raise ValueError('no public key line')
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError('the public key line is not base64') from exc
    if len(raw) != _MINISIGN_PUBLIC_KEY_BYTES or raw[:2] != _PUBLIC_KEY_ALGORITHM:
        raise ValueError('not a minisign Ed25519 public key')
    key_id = key_id_hex(raw[2:2 + KEY_ID_BYTES])
    public_key = base64.b64encode(raw[2 + KEY_ID_BYTES:]).decode('ascii')
    return FeedKey(key_id=key_id, public_key=public_key, valid_from=valid_from, valid_to=valid_to, note=note)
