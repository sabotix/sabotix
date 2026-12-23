"""INT-03: the public keys licence files are signed with (docs/intel-licence-format.md, section 4).

Public keys only; nothing here is secret. The private key never enters this repository or the application: it lives
with the licence issuer (INT-05's CRM and its key ceremony).

A separate list from the feed's (`intel_feed_keys.TRUSTED_KEYS`, plan decision K6 = A): a leak of one key leaves the
other standing, and a key that is only in one list verifies only that list's document. The entries are the same
`FeedKey` records: a minisign key id, the Ed25519 public key, and the days the key may sign on.

The dates mean something else than the feed's (K4). A feed manifest lives 60 days, so its key must be valid today. A
licence lives a year or more, so its key must have been valid on the day the licence was **issued** (`issued_at`):
- Rotation: a release adds the new key (`valid_from` = the day the issuer starts using it) and gives the old key a
  `valid_to` (the last day it signs). Licences the old key signed before that stay valid until their own `not_after`,
  so a rotation never switches an installation off. A licence issued after its key's `valid_to`, or before its
  `valid_from`, is refused (`key_not_valid_at_issue`).
- Revocation: a leaked key goes into `REVOKED_LICENCE_KEY_IDS` in an emergency release. Every licence it signed stops
  verifying at once, whatever its dates, and the installation's licence state becomes `invalid` until a licence
  signed with another key is installed (the issuer re-issues it with a new `issued_at`).

Empty until the licence-signing key exists (INT-05 creates it; its public half is added here in a release, with
`intel_feed_keys.key_from_minisign_public_key`). With no key every licence file is refused as signed by an unknown
key: no licence can be installed, and nothing depends on one.
"""
from services.intel_feed_keys import FeedKey

#: The keys this version of the application trusts to sign licences, newest last.
LICENCE_KEYS: tuple[FeedKey, ...] = ()

#: Key ids never accepted again, whatever their dates say (16 upper-case hex digits).
REVOKED_LICENCE_KEY_IDS: frozenset[str] = frozenset()
