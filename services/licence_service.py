"""INT-03 part 1: the licence -- a signed file that says what an installation may use, checked offline.

The format is docs/intel-licence-format.md; "section N" below refers to it. Plan: internal plan INT-03,
section 2 (format, K1-K5) and section 3 (state and its effects).

- `verify_licence` checks a licence file (a JSON envelope holding `licence.json` and its minisign signature) against
  `licence_keys.LICENCE_KEYS`, with the minisign core the intel feed shares (`services/minisign_core.py`). Nothing of
  `licence.json` is read before its signature has verified. A refusal is a `LicenceRejected` with a fixed reason.
- `install_licence` stores a verified, unexpired licence in `system_setting` `INTEL_LICENCE` when it was issued after
  the installed one. The same licence again changes nothing; an older one is refused. The row and its audit entry are
  one transaction, and the shared cache is dropped after it.
- `licence_status` says what the installed licence means now (section 7): `not_installed`, `active`, `invalid`,
  `not_yet_valid`, `expired` or `inactive`, with the day it began and the 14-day expiry reminder.
- `allows(right)` is the one question the rest of the application asks (K1 = 2, K3 = 1).

The licence form on the Vuln Intelligence card (part 2, `POST /config/vuln-intel/licence`) installs through
`install_licence` and shows `refusal_text(reason)` for a refusal; the daily download renews it from the feed service
(part 4). Its effects (part 6): AI review's one gate (`ai_review_service.should_trigger_ai_review`) asks
`allows('ai_review')`, the feed upload refuses a package while a licence in force is not active or leaves the
`intel_feed` right out (K8), `intel_band` is the band above every page (K10: the licence paused, and for an admin or
security admin the feed not downloading and the licence ending), and `state_text` says why in a sentence. While
`LICENCE_KEYS` is empty no licence can be installed, and `allows` answers yes for as long as `SECOPS_LICENCE_REQUIRED`
is unset, as before.

PROD-05 adds two fields to `licence.json` (format v1, additive): `kind` (`trial` or `subscription`) and `limits` (the
number of Projects and the number of AI reviews, with the review's period). What they do is in `services/licence_gate.py`
(an installation without a valid licence opens only the licence page), `services/licence_usage_service.py` (the
Project ledger and the AI review counter) and `routes/licence.py` (the page); all of it only while
`SECOPS_LICENCE_REQUIRED` is set.

PROD-05-F adds two things, both behind the same flag. The licence page can fetch the signed licence from the feed
service with the installation's licence key (`services/licence_fetch_service.py`; the file goes through
`install_licence`, so it is verified before any field is read and only a newer one replaces the installed one). And a
clock moved backwards is noticed: `note_trusted_time` keeps the highest time that signed data named (a verified
licence's `issued_at`, a verified feed package's `created_at`), and `_evaluate` reads an installed licence as
`invalid` with reason `clock_rollback` while the server clock is more than `CLOCK_ROLLBACK_TOLERANCE` behind it.
A second floor (PROD-05 review M2, user decision 2026-10-14 (b)) is the server clock's own last seen time for the
installed licence (`INTEL_LICENCE_LAST_SEEN`), ratcheted by `licence_status` and capped at that licence's `not_after`,
so a trial with no feed cannot be stretched by setting the clock back; a newly issued licence starts its own.
"""
import time
import base64
import binascii
import hashlib
import json
import logging
import os
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from flask_babel import gettext, lazy_gettext
from sqlalchemy.exc import SQLAlchemyError

from services import licence_keys, minisign_core
from services.job_health_service import JobHealthMessage
from services.minisign_core import MinisignError
from services.settings_service import parse_bool
from utils.errors import LocalizedError, N_
from utils.stored_text import i18n_text

logger = logging.getLogger(__name__)

#: The file a customer receives (an envelope) and the document it carries (sections 1 and 2).
FILE_FORMAT = 'secops-licence-file'
LICENCE_FORMAT = 'secops-licence'
FORMAT_VERSION = 1

#: Limits. Constants, not settings: nobody tunes them.
MAX_FILE_BYTES = 64 * 1024
MAX_LICENCE_BYTES = 16 * 1024
MAX_SIGNATURE_BYTES = minisign_core.MAX_SIGNATURE_BYTES
MAX_RIGHTS = 32
MAX_RIGHT_LENGTH = 64
MAX_CUSTOMER_NAME = 200
#: K4: `issued_at` may be ahead of this server's clock by a day, and a licence counts from a day before its
#: `not_before`. There is no grace after `not_after`: the issuer writes any grace into it (INT-00, "tolerance in the
#: CRM").
CLOCK_SKEW = timedelta(hours=24)
#: PROD-05-F: how far the server clock may be behind the highest trusted time before the licence reads as `invalid`
#: (`clock_rollback`). The same day as CLOCK_SKEW, on purpose: `verify_licence` accepts a licence issued up to a day
#: ahead of the clock, so a licence that installs can never lock the installation in the same minute, and a clock that
#: is a few hours off (no NTP, a restored snapshot) does not lock a valid installation.
CLOCK_ROLLBACK_TOLERANCE = CLOCK_SKEW
#: K4: the state says `expiring` this long before `not_after`.
EXPIRY_REMINDER = timedelta(days=14)
#: A licence signature's trusted comment starts with this; a feed manifest's starts with `feed=` (section 3).
COMMENT_PREFIX = 'licence='

#: K3 = 1: what a licence can grant. A right a licence names that is not one of these is ignored.
RIGHT_INTEL_FEED = 'intel_feed'
RIGHT_AI_REVIEW = 'ai_review'
RIGHTS = (RIGHT_INTEL_FEED, RIGHT_AI_REVIEW)

#: PROD-05 (format v1, additive): what kind of licence it is, and the limits it carries (docs/intel-licence-format.md,
#: section 2). A licence with neither is a subscription without limits, as every licence before them.
KIND_TRIAL = 'trial'
KIND_SUBSCRIPTION = 'subscription'
KINDS = (KIND_TRIAL, KIND_SUBSCRIPTION)
#: The AI review limit's periods: a UTC calendar month (it starts again on the 1st), or the licence's whole life.
PERIOD_MONTH = 'month'
PERIOD_LICENCE = 'licence'
PERIODS = (PERIOD_MONTH, PERIOD_LICENCE)
#: Upper bounds, so a typo cannot read as "unlimited by size": 1,000,000 Projects, a billion reviews.
MAX_PROJECT_LIMIT = 1_000_000
MAX_AI_REVIEW_LIMIT = 1_000_000_000

#: K1 = 2: the deployment flag that makes a licence required. Read from the environment only (SET-04 `ENV_ONLY`):
#: the customer's chart sets it, and no page can.
REQUIRED_ENV = 'SECOPS_LICENCE_REQUIRED'

#: The installed licence: one `system_setting` row holding JSON {file, installed_at, source, installed_by} and, since
#: PROD-05, `feed_runs_seen` (the newest closed download run at install time: a 402 up to it no longer holds the
#: installation closed). Every pod reads it from the database (no local file: the logo rule).
SETTING_KEY = 'INTEL_LICENCE'
SETTING_DESCRIPTION = 'The installed licence file (INT-03): replaced only by a newer licence.'
#: How a licence was installed: the upload form (part 2) or the renewal from the feed service (part 4, K5 = 1).
SOURCE_UPLOAD = 'upload'
SOURCE_FEED_SERVICE = 'feed_service'
SOURCES = (SOURCE_UPLOAD, SOURCE_FEED_SERVICE)
#: What `install_licence` did.
INSTALLED, UNCHANGED = 'installed', 'unchanged'

#: PROD-05-F: the highest time that signed data has named, one `system_setting` row (UTC, `YYYY-MM-DDTHH:MM:SSZ`, which
#: sorts as text). Written only through `note_trusted_time`, only while the flag is set, and only ever upwards. Never
#: the server's own clock: a clock that once ran ahead must not lock the installation when it is right again.
TRUSTED_TIME_KEY = 'LICENCE_TRUSTED_TIME'
TRUSTED_TIME_DESCRIPTION = 'The highest time named by a verified licence or feed package (PROD-05-F clock check).'
_TRUSTED_TIME_SHAPE = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z')
_TRUSTED_TIME_SQL_SHAPE = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'   # the same, for PostgreSQL's !~
#: The `reason` of an `invalid` state whose licence verifies but whose clock is behind the trusted time.
CLOCK_ROLLBACK = 'clock_rollback'

#: PROD-05 review M2 (user decision 2026-10-14 (b)): the highest wall-clock time `licence_status` has seen for the
#: installed licence, capped at its `not_after`. One `system_setting` row: `YYYY-MM-DDTHH:MM:SSZ <owner>`, where the
#: owner is the licence's id and `issued_at` (`_last_seen_owner`), so a newly issued licence starts a ratchet of its own
#: and a clock that once ran ahead locks at most until the clock is right again or a newer licence is installed. Only
#: while the flag is set, only from the real clock (never a `now` a caller passes), only ever upwards for one owner.
LAST_SEEN_KEY = 'INTEL_LICENCE_LAST_SEEN'
LAST_SEEN_DESCRIPTION = ('The latest server time seen while the installed licence was in place, capped at its end '
                         '(PROD-05 clock check).')
_LAST_SEEN_SHAPE = re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) (\S+ \S+)')
_LAST_SEEN_SQL_SHAPE = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z [^ ]+ [^ ]+$'
#: The ratchet is written at most once per this much clock time (the tolerance is a day, so an hour loses nothing),
#: so a request costs no write; the conditional upsert keeps two pods from moving it down.
LAST_SEEN_STEP = timedelta(hours=1)
#: After a failed write, the next try waits this long (seconds, per process), so a database problem is one warning,
#: not one per request.
LAST_SEEN_RETRY_SECONDS = 300
_last_seen_retry_at = 0.0

#: Licence states (plan section 3, K6).
NOT_INSTALLED = 'not_installed'
ACTIVE = 'active'
INVALID = 'invalid'
NOT_YET_VALID = 'not_yet_valid'
EXPIRED = 'expired'
INACTIVE = 'inactive'
STATES = (NOT_INSTALLED, ACTIVE, INVALID, NOT_YET_VALID, EXPIRED, INACTIVE)
#: The reasons the feed service gives with a 402 (docs/intel-feed-format.md, section 13). Another value is not kept.
SERVICE_REASONS = ('unpaid', 'expired', 'suspended', 'revoked')

#: The shared cache (Valkey in production: an install on one pod is seen by all at once): the installed licence as
#: raw values, never text, never a datetime. The state is worked out from it on every read, so an expiry is seen at
#: once, not up to 300 s late.
CACHE_KEY = 'intel_licence:state'
CACHE_TTL = 300
_SNAPSHOT_VERSION = 4   # 2: `kind` and `limits` (PROD-05); 3: `trusted_time` (PROD-05-F); 4: `last_seen` (review M2)

#: One install at a time across every pod: a transaction lock, keyed by schema like the feed's apply lock, so parallel
#: test workers sharing a database do not wait on each other.
INSTALL_LOCK_NAME = 'intel_licence_install'
_INSTALL_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext(coalesce(current_schema(), '') || ':' || :name))"

_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class LicenceRejected(LocalizedError, JobHealthMessage):
    """A licence file refused: nothing of it was installed (section 5).

    `reason` is a stable code for callers and tests (the table in docs/intel-licence-format.md). The text is written
    for the person reading the flash, the card or Job Health; it names the licence and key by their ids and never
    carries another exception's text.
    """

    def __init__(self, reason, msgid, **params):
        self.reason = reason
        super().__init__(msgid, **params)


def _not_a_licence():
    return LicenceRejected('not_a_licence', N_('The file is not a licence file (a JSON file holding licence.json and '
                                               'its signature).'))


def _format_version(version):
    return LicenceRejected('format_version', N_('Licence format version %(version)s is not supported; this version '
                                                'of the application reads format %(supported)s.'),
                           version=version, supported=FORMAT_VERSION)


def _field_error(name):
    return LicenceRejected('bad_licence', N_('The licence field %(field)s is missing or invalid.'), field=name)


def _not_json():
    return LicenceRejected('bad_licence', N_('The licence (licence.json) is not valid JSON.'))


def _unknown_key(key_id):
    return LicenceRejected('unknown_key', N_('The licence is signed with key %(key_id)s, which this version of the '
                                             'application does not know. Update the application.'), key_id=key_id)


def _comment_mismatch(name):
    return LicenceRejected('comment_mismatch', N_('The trusted comment of the licence signature does not match the '
                                                  'licence (%(field)s).'), field=name)


#: What a person is told when a licence file is refused (INT-03 part 2, the licence form): one fixed sentence per
#: reason, in the reader's language, with nothing taken from the file. `str(exc)` keeps the detailed English sentence
#: (ids, dates, the key) for the log and Job Health. tests/test_int_03_settings.py holds this table to every reason
#: raised above and below.
REFUSAL_TEXTS = {
    'not_a_licence': lazy_gettext('The file is not a licence file (a JSON file holding licence.json and its '
                                  'signature).'),
    'too_large': lazy_gettext('The licence file is too large.'),
    'format_version': lazy_gettext('This version of the application does not read this licence format. Update the '
                                   'application.'),
    'malformed_signature': lazy_gettext('The licence signature is not a minisign signature.'),
    'unsupported_algorithm': lazy_gettext('The licence signature uses an algorithm this application does not know.'),
    'legacy_signature': lazy_gettext('The licence is signed without prehashing (minisign "Ed"); only "ED" signatures '
                                     'are accepted.'),
    'unknown_key': lazy_gettext('The licence is signed with a key this version of the application does not know. '
                                'Update the application.'),
    'revoked_key': lazy_gettext('The licence is signed with a key that has been revoked. Ask for a new licence.'),
    'bad_signature': lazy_gettext('The licence signature does not verify: the file was changed or damaged.'),
    'bad_licence': lazy_gettext('The licence has a missing or invalid field.'),
    'key_not_valid_at_issue': lazy_gettext('The licence was issued outside the dates of the key that signed it.'),
    'from_future': lazy_gettext("The licence was issued later than this server's clock allows. Check the server "
                                'clock.'),
    'comment_mismatch': lazy_gettext('The trusted comment of the licence signature does not match the licence.'),
    'expired': lazy_gettext('The licence has expired. Ask for a renewed licence.'),
    'older_licence': lazy_gettext('The licence is not newer than the installed licence.'),
}
_REFUSED = lazy_gettext('The licence file was refused.')
#: The reasons an installed licence reads as `invalid` for that are not a refusal of a file (a file is never refused for
#: them): kept apart, so REFUSAL_TEXTS stays one entry per reason `LicenceRejected` raises.
STATE_REASON_TEXTS = {
    CLOCK_ROLLBACK: lazy_gettext("The server's clock is behind a time that a signed licence or feed package named, or "
                                 'that the clock itself already showed. Correct the clock of the server.'),
}


def refusal_text(reason) -> str:
    """The fixed sentence for a refusal `reason`, or for the reason an installed licence reads as `invalid` for, in the
    request's language (a plain str, which Jinja escapes)."""
    if reason in REFUSAL_TEXTS:
        return str(REFUSAL_TEXTS[reason])
    return str(STATE_REASON_TEXTS.get(reason, _REFUSED))


# ---------------------------------------------------------------------------
# The licence file and its verification (sections 1-5)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, eq=False)
class Licence:
    """A verified licence. Only `verify_licence` makes one."""

    file: bytes = field(repr=False)    # the licence file as it was given (the envelope)
    raw: bytes = field(repr=False)     # licence.json: the bytes the signature covers
    data: dict = field(repr=False)     # licence.json, parsed
    key_id: str
    trusted_comment: str
    licence_id: str
    customer_id: str
    customer_name: str
    issued_at: datetime                # aware, UTC
    not_before: datetime               # aware, UTC
    not_after: datetime                # aware, UTC
    rights: frozenset                  # the rights of RIGHTS it grants; any other right it names is ignored (K3)
    kind: str = KIND_SUBSCRIPTION      # PROD-05: `trial` or `subscription` (absent: subscription)
    limits: dict = field(default_factory=dict)   # PROD-05: {'projects': n, 'ai_reviews': {'count': n, 'period': p}}

    def grants(self, right) -> bool:
        return right in self.rights

    def summary(self) -> dict:
        """The licence as raw values (strings, lists), for the cache and the state."""
        return _summary(vars(self), key_id=self.key_id)


def _utc(now):
    if now is None:
        return datetime.now(timezone.utc)
    return now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)


def _format_time(value):
    return value.strftime('%Y-%m-%dT%H:%M:%SZ')


def _open_file(data):
    """(licence.json bytes, signature bytes) of a licence file. The envelope is only a container and is not signed; it
    is read strictly all the same. Raises LicenceRejected (not_a_licence, too_large, format_version)."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise _not_a_licence()
    if len(data) > MAX_FILE_BYTES:
        raise LicenceRejected('too_large', N_('The licence file is larger than %(limit)s bytes.'),
                              limit=MAX_FILE_BYTES)
    try:
        # A byte order mark, which an editor may add on the way, is not part of the envelope.
        envelope = minisign_core.loads_strict(bytes(data).decode('utf-8-sig'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _not_a_licence() from None
    if not isinstance(envelope, dict) or envelope.get('format') != FILE_FORMAT:
        raise _not_a_licence()
    version = envelope.get('format_version')
    if not minisign_core.is_int(version):
        raise _not_a_licence()
    if version != FORMAT_VERSION:
        raise _format_version(version)
    licence, signature = envelope.get('licence'), envelope.get('signature')
    if not isinstance(licence, str) or not isinstance(signature, str):
        raise _not_a_licence()
    try:
        raw = base64.b64decode(licence, validate=True)
    except (binascii.Error, ValueError):
        raise _not_a_licence() from None
    if not raw:
        raise _not_a_licence()
    if len(raw) > MAX_LICENCE_BYTES:
        raise LicenceRejected('too_large', N_('The licence (licence.json) is larger than %(limit)s bytes.'),
                              limit=MAX_LICENCE_BYTES)
    return raw, signature.encode('utf-8')


def _parse_signature(signature_bytes):
    """The envelope's minisign signature, `ED` only. Raises LicenceRejected."""
    try:
        signature = minisign_core.parse_minisig(signature_bytes, max_bytes=MAX_SIGNATURE_BYTES)
    except MinisignError as exc:
        if exc.code == minisign_core.UNSUPPORTED_ALGORITHM:
            raise LicenceRejected('unsupported_algorithm', N_('The licence signature uses an algorithm this '
                                                              'application does not know.')) from None
        raise LicenceRejected('malformed_signature', N_('The licence signature is not a minisign '
                                                        'signature.')) from None
    if signature.algorithm != minisign_core.SIGNATURE_ALGORITHM:
        raise LicenceRejected('legacy_signature', N_('The licence is signed without prehashing (minisign "Ed"); only '
                                                     '"ED" signatures are accepted.'))
    return signature


def _matching_keys(key_id, keys, revoked_key_ids):
    """The `LICENCE_KEYS` entries for `key_id` (entries with one id are one key). Raises LicenceRejected."""
    keys = licence_keys.LICENCE_KEYS if keys is None else tuple(keys)
    revoked = licence_keys.REVOKED_LICENCE_KEY_IDS if revoked_key_ids is None else revoked_key_ids
    try:
        return minisign_core.matching_keys(key_id, keys, revoked)
    except MinisignError as exc:
        if exc.code == minisign_core.REVOKED_KEY:
            raise LicenceRejected('revoked_key', N_('The licence is signed with key %(key_id)s, which has been '
                                                    'revoked.'), key_id=key_id) from None
        raise _unknown_key(key_id) from None


def _check_signature(key, raw, signature):
    try:
        minisign_core.verify(key, raw, signature)
    except MinisignError as exc:
        if exc.code == minisign_core.INVALID_PUBLIC_KEY:
            # An embedded key that is not a key verifies nothing; refuse rather than guess.
            logger.error('[LICENCE] licence key %s is not a valid Ed25519 public key', key.key_id)
            raise _unknown_key(key.key_id) from None
        if exc.code == minisign_core.BAD_GLOBAL_SIGNATURE:
            raise LicenceRejected('bad_signature', N_('The signature over the trusted comment of the licence did not '
                                                      'verify (key %(key_id)s).'), key_id=signature.key_id) from None
        raise LicenceRejected('bad_signature', N_('The licence signature did not verify (key %(key_id)s).'),
                              key_id=signature.key_id) from None


def _read_licence(raw) -> dict:
    """licence.json's fields, checked (section 2): the values `Licence` holds, and `data`. An unknown field is
    ignored, and so is an unknown right. Raises LicenceRejected (bad_licence, format_version)."""
    try:
        data = minisign_core.loads_strict(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _not_json() from None
    if not isinstance(data, dict):
        raise _not_json()
    # The format first: a feed manifest signed by a key that is (wrongly) in both lists stops here.
    if data.get('format') != LICENCE_FORMAT:
        raise _field_error('format')
    version = data.get('format_version')
    if not minisign_core.is_int(version):
        raise _field_error('format_version')
    if version != FORMAT_VERSION:
        raise _format_version(version)
    fields = {'data': data}
    for name in ('licence_id', 'customer_id'):
        value = data.get(name)
        if not isinstance(value, str) or not _ID.fullmatch(value):
            raise _field_error(name)
        fields[name] = value
    customer_name = data.get('customer_name')
    if (not isinstance(customer_name, str) or not customer_name.strip() or len(customer_name) > MAX_CUSTOMER_NAME
            or any(unicodedata.category(char) == 'Cc' for char in customer_name)):
        raise _field_error('customer_name')
    fields['customer_name'] = customer_name
    for name in ('issued_at', 'not_before', 'not_after'):
        moment = minisign_core.utc_timestamp(data.get(name))
        if moment is None:
            raise _field_error(name)
        fields[name] = moment
    if not fields['not_before'] < fields['not_after']:
        raise _field_error('not_after')
    rights = data.get('rights')
    if (not isinstance(rights, list) or len(rights) > MAX_RIGHTS
            or not all(isinstance(right, str) and 0 < len(right) <= MAX_RIGHT_LENGTH for right in rights)):
        raise _field_error('rights')
    fields['rights'] = frozenset(right for right in rights if right in RIGHTS)
    fields['kind'] = _read_kind(data)
    fields['limits'] = _read_limits(data)
    return fields


def _read_kind(data) -> str:
    """`kind` (PROD-05): `trial` or `subscription`; absent is `subscription`. Raises LicenceRejected (bad_licence)."""
    if 'kind' not in data:
        return KIND_SUBSCRIPTION
    kind = data['kind']
    if not isinstance(kind, str) or kind not in KINDS:
        raise _field_error('kind')
    return kind


def _read_limits(data) -> dict:
    """`limits` (PROD-05), checked and normalised: {} when the licence names none (no limit at all), else a dict that
    holds only the limits it names: `projects` (an integer, 0 to MAX_PROJECT_LIMIT) and `ai_reviews`
    ({'count': an integer, 0 to MAX_AI_REVIEW_LIMIT, 'period': `month` or `licence`}). An unknown key is ignored, so a
    later counter does not need a new format. A known key with a wrong value is `bad_licence`; a JSON null counts as
    absent. Raises LicenceRejected."""
    if 'limits' not in data or data['limits'] is None:
        return {}
    named = data['limits']
    if not isinstance(named, dict):
        raise _field_error('limits')
    limits = {}
    projects = named.get('projects')
    if projects is not None:
        if not minisign_core.is_int(projects) or not 0 <= projects <= MAX_PROJECT_LIMIT:
            raise _field_error('limits.projects')
        limits['projects'] = projects
    reviews = named.get('ai_reviews')
    if reviews is not None:
        if not isinstance(reviews, dict):
            raise _field_error('limits.ai_reviews')
        count, period = reviews.get('count'), reviews.get('period')
        if not minisign_core.is_int(count) or not 0 <= count <= MAX_AI_REVIEW_LIMIT:
            raise _field_error('limits.ai_reviews')
        if not isinstance(period, str) or period not in PERIODS:
            raise _field_error('limits.ai_reviews')
        limits['ai_reviews'] = {'count': count, 'period': period}
    return limits


def verify_licence(data, *, keys=None, revoked_key_ids=None, now=None) -> Licence:
    """Verify a licence file; return the licence. Raises LicenceRejected (section 5).

    1. The envelope: at most 64 KiB, strict JSON, `format` and `format_version`, `licence` strict base64 of at most
       16 KiB, `signature` a string.
    2. The signature file (minisign's four lines); only `ED`.
    3. The key (`keys`, default `licence_keys.LICENCE_KEYS`): known and not revoked.
    4. The signature over BLAKE2b-512 of licence.json's bytes, then the global signature over it and the trusted
       comment (`minisign_core.verify`, which the feed's manifest uses too).
    5. Only now licence.json: strict JSON and its fields.
    6. The key was valid on the day the licence was issued (not today: K4).
    7. `issued_at` is at most 24 hours ahead of this server's clock.
    8. The trusted comment starts with `licence=` and names the same licence, customer and `not_after`.

    An expired licence verifies: expiry is a state (`licence_status`), and a refusal only when installing. `now`
    (aware or naive UTC) is for tests; default the current time.
    """
    now = _utc(now)
    raw, signature_bytes = _open_file(data)
    signature = _parse_signature(signature_bytes)
    matching = _matching_keys(signature.key_id, keys, revoked_key_ids)
    _check_signature(matching[0], raw, signature)

    fields = _read_licence(raw)
    issued_at = fields['issued_at']
    if not any(key.usable_on(issued_at.date()) for key in matching):
        raise LicenceRejected('key_not_valid_at_issue', N_('Licence %(licence_id)s was issued at %(issued_at)s, '
                                                           'outside the dates of its signing key %(key_id)s.'),
                              licence_id=fields['licence_id'], issued_at=_format_time(issued_at),
                              key_id=signature.key_id)
    if issued_at > now + CLOCK_SKEW:
        raise LicenceRejected('from_future', N_("Licence %(licence_id)s was issued at %(issued_at)s, later than this "
                                                "server's clock allows (%(now)s). Check the server clock."),
                              licence_id=fields['licence_id'], issued_at=_format_time(issued_at),
                              now=_format_time(now))
    comment = signature.trusted_comment
    if not comment.startswith(COMMENT_PREFIX):
        raise _comment_mismatch('licence')
    named = minisign_core.comment_fields(comment)
    for name, expected in (('licence', fields['licence_id']), ('customer', fields['customer_id']),
                           ('not_after', fields['data']['not_after'])):
        if named.get(name) != expected:
            raise _comment_mismatch(name)
    return Licence(file=bytes(data), raw=raw, key_id=signature.key_id, trusted_comment=comment, **fields)


def _summary(fields, *, key_id=None) -> dict:
    """A licence's identity, dates and rights as raw values: what the cache holds and the card shows."""
    named = fields['data'].get('rights')
    ignored = sorted({right for right in named if right not in RIGHTS}) if isinstance(named, list) else []
    summary = {'licence_id': fields['licence_id'], 'customer_id': fields['customer_id'],
               'customer_name': fields['customer_name'], 'issued_at': fields['issued_at'].isoformat(),
               'not_before': fields['not_before'].isoformat(), 'not_after': fields['not_after'].isoformat(),
               'rights': sorted(fields['rights']), 'ignored_rights': ignored, 'key_id': key_id}
    # PROD-05: only a licence that has a kind other than the default or names limits carries them, so the summary of
    # every licence written before them is exactly what it was. Readers use .get() with the defaults.
    if fields.get('kind', KIND_SUBSCRIPTION) != KIND_SUBSCRIPTION:
        summary['kind'] = fields['kind']
    if fields.get('limits'):
        summary['limits'] = fields['limits']
    return summary


def _unverified(file_bytes):
    """What a licence file says, without trusting it: (fields, key id), or (None, None) when it cannot be read. For
    the installed licence only, to name it when it no longer verifies and to keep installs in order."""
    try:
        raw, signature_bytes = _open_file(file_bytes)
        fields = _read_licence(raw)
    except LicenceRejected:
        return None, None
    try:
        key_id = minisign_core.parse_minisig(signature_bytes, max_bytes=MAX_SIGNATURE_BYTES).key_id
    except MinisignError:
        key_id = None
    return fields, key_id


# ---------------------------------------------------------------------------
# The trusted time (PROD-05-F): the clock must not run behind what signed data has already named
# ---------------------------------------------------------------------------

_NOTE_TRUSTED_TIME_SQL = """
INSERT INTO system_setting (key, value, description, is_secret, updated_at)
VALUES (:key, :value, :description, false, (now() AT TIME ZONE 'utc'))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
WHERE system_setting.value IS NULL OR system_setting.value !~ :shape OR system_setting.value < EXCLUDED.value
"""


def note_trusted_time(moment, *, session=None, commit=True) -> bool:
    """Remember `moment`, a time that SIGNED data named (a verified licence's `issued_at`, a verified feed package's
    `created_at`), when it is later than the highest one remembered. True when it was written.

    Only while `SECOPS_LICENCE_REQUIRED` is set: without it this returns on its first line and nothing is read or
    written. Never the server's own clock, and never a time from an unverified file: the callers pass what
    `verify_licence` and `intel_feed_service.verify_manifest` returned. The row only ever moves up (one conditional
    upsert; text compares as time in this format), so two pods cannot move it down.

    Best effort: it never raises (a feed run or an install does not fail for it) and logs a warning instead. With
    `commit=False` the write joins the caller's transaction (under a savepoint of its own); with `commit=True` it is
    committed here, so call it with no pending work of your own. The shared cache is dropped when the row moved.
    """
    if not licence_required():
        return False
    from sqlalchemy import text
    from models import db
    session = db.session if session is None else session
    if not isinstance(moment, datetime):
        return False
    value = _format_time(_utc(moment))
    try:
        with session.begin_nested():
            result = session.execute(text(_NOTE_TRUSTED_TIME_SQL),
                                     {'key': TRUSTED_TIME_KEY, 'value': value, 'description': TRUSTED_TIME_DESCRIPTION,
                                      'shape': _TRUSTED_TIME_SQL_SHAPE})
        moved = bool(result.rowcount)
        if commit:
            session.commit()
    except Exception:
        logger.warning('[LICENCE] could not record the trusted time', exc_info=True)
        if commit:
            try:
                session.rollback()
            except Exception:
                pass
        return False
    if moved:
        invalidate_cache()
    return moved


def _read_trusted_time(session):
    """The remembered trusted time as the stored text, or None (none yet, or not in the stored form)."""
    from models import SystemSetting
    row = session.get(SystemSetting, TRUSTED_TIME_KEY)
    value = row.value if row is not None else None
    return value if isinstance(value, str) and _TRUSTED_TIME_SHAPE.fullmatch(value) else None


def _trusted_floor(snapshot, licence):
    """The time the clock may not run behind, as the state knows it: the highest time signed data named (the remembered
    one and the installed licence's own `issued_at`, so an installation that began to count before it had a row is held
    to its licence at least) and the clock's own last seen time for this licence (review M2, `_last_seen_for`)."""
    candidates = [moment for moment in (_moment(snapshot.get('trusted_time')),
                                        licence.get('issued_at') if licence else None,
                                        _last_seen_for(snapshot, licence)) if moment is not None]
    return max(candidates) if candidates else None


_NOTE_LAST_SEEN_SQL = """
INSERT INTO system_setting (key, value, description, is_secret, updated_at)
VALUES (:key, :value, :description, false, (now() AT TIME ZONE 'utc'))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
WHERE system_setting.value IS NULL OR system_setting.value !~ :shape
   OR substr(system_setting.value, 22) <> substr(EXCLUDED.value, 22)
   OR left(system_setting.value, 20) < left(EXCLUDED.value, 20)
"""


def _last_seen_owner(licence):
    """Whose ratchet a last seen row is: the licence's id and `issued_at`. The same licence re-signed under another key
    (R3) keeps it; a newly issued one (a later `issued_at`) starts its own."""
    issued = licence.get('issued_at') if licence else None
    if isinstance(issued, str):
        issued = _moment(issued)
    if not licence or not isinstance(licence.get('licence_id'), str) or not isinstance(issued, datetime):
        return None
    return f"{licence['licence_id']} {_format_time(_utc(issued))}"


def _read_last_seen(session):
    """The last seen row as the stored text, or None (none yet, or not in the stored form)."""
    from models import SystemSetting
    row = session.get(SystemSetting, LAST_SEEN_KEY)
    value = row.value if row is not None else None
    return value if isinstance(value, str) and _LAST_SEEN_SHAPE.fullmatch(value) else None


def _last_seen_for(snapshot, licence):
    """The clock's last seen time for `licence` (the snapshot's raw values or `_evaluate`'s parsed ones), as an aware
    datetime; None when the row belongs to another licence, is missing or is not in the stored form."""
    match = _LAST_SEEN_SHAPE.fullmatch(snapshot.get('last_seen') or '') if snapshot else None
    owner = _last_seen_owner(licence)
    if match is None or owner is None or match.group(2) != owner:
        return None
    return _moment(match.group(1).replace('Z', '+00:00'))


def _write_last_seen(value) -> bool:
    """Move the last seen row to `value` (its own short transaction on its own connection, so the caller's session and
    whatever it has pending are never touched). True when it moved. Best effort: never raises; a failure is one warning
    and the next try waits `LAST_SEEN_RETRY_SECONDS`."""
    global _last_seen_retry_at
    if time.monotonic() < _last_seen_retry_at:
        return False
    from sqlalchemy import text
    from models import db
    try:
        with db.engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '2s'"))
            result = conn.execute(text(_NOTE_LAST_SEEN_SQL), {'key': LAST_SEEN_KEY, 'value': value,
                                                               'description': LAST_SEEN_DESCRIPTION,
                                                               'shape': _LAST_SEEN_SQL_SHAPE})
        return bool(result.rowcount)
    except Exception:
        _last_seen_retry_at = time.monotonic() + LAST_SEEN_RETRY_SECONDS
        logger.warning('[LICENCE] could not record the last seen time', exc_info=True)
        return False


def _ratchet_last_seen(snapshot, now):
    """Review M2: remember the real clock's `now` for the installed licence, capped at its `not_after`, when it is at
    least `LAST_SEEN_STEP` past the remembered one. Returns the snapshot `_evaluate` should use. Only an installed licence
    that verifies has a ratchet; a time behind the remembered one (a clock set back) is never written."""
    summary = snapshot.get('licence') if snapshot.get('installed') and snapshot.get('reason') is None else None
    not_after = _moment(summary.get('not_after')) if summary else None
    owner = _last_seen_owner(summary)
    if not_after is None or owner is None:
        return snapshot
    candidate = min(now, not_after).replace(microsecond=0)
    seen = _last_seen_for(snapshot, summary)
    if seen is not None and candidate < seen + LAST_SEEN_STEP:
        return snapshot
    value = f'{_format_time(candidate)} {owner}'
    if not _write_last_seen(value):
        return snapshot
    invalidate_cache()
    return dict(snapshot, last_seen=value)


# ---------------------------------------------------------------------------
# The installed licence (section 6)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class InstallResult:
    """What `install_licence` did: `INSTALLED` or `UNCHANGED` (the same licence was installed already). `previous` is
    the licence installed before, as `summary` values, or None."""

    status: str
    licence: Licence
    previous: dict | None


def _stored_file(value):
    """The licence file bytes a `system_setting` value holds, or None when it holds none (empty, or not a record)."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        record = json.loads(value)
    except ValueError:
        return b''                      # a row that is not a record: installed, and unreadable
    if not isinstance(record, dict) or not isinstance(record.get('file'), str):
        return b''
    return record['file'].encode('utf-8')


def _stored_record(value):
    try:
        record = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return record if isinstance(record, dict) else {}


def _describe(fields, key_id):
    rights = ', '.join(sorted(fields['rights'])) or 'none'
    ignored = _summary(fields)['ignored_rights']
    return (f"{fields['licence_id']} for customer {fields['customer_id']} ({fields['customer_name']}), issued "
            f"{_format_time(fields['issued_at'])}, valid {_format_time(fields['not_before'])} to "
            f"{_format_time(fields['not_after'])}, rights: {rights}"
            + (f" (ignored: {', '.join(ignored)})" if ignored else '')
            + f", kind {fields.get('kind', KIND_SUBSCRIPTION)}, limits: {_describe_limits(fields.get('limits'))}"
            + f', key {key_id}')


def _describe_limits(limits) -> str:
    if not limits:
        return 'none'
    parts = []
    if 'projects' in limits:
        parts.append(f"projects {limits['projects']}")
    if 'ai_reviews' in limits:
        parts.append(f"ai_reviews {limits['ai_reviews']['count']}/{limits['ai_reviews']['period']}")
    return ', '.join(parts) or 'none'


def _newest_closed_feed_run(session):
    """The id of the newest closed intel feed download run, or None (none yet, or the table cannot be read). An install
    records it: a 402 verdict from a run up to it was answered before this licence and no longer holds the installation
    closed (R2); a run after it is the service's answer to this licence and does."""
    try:
        from sqlalchemy import func
        from models.native import NativeIntelFeedFetch as Fetch
        from services.intel_feed_client import RUNNING
        with session.begin_nested():
            return session.query(func.max(Fetch.id)).filter(Fetch.status != RUNNING).scalar()
    except Exception:
        logger.warning('[LICENCE] could not read the newest download run for the install record', exc_info=True)
        return None


def install_supersedes_run(run_id, session=None) -> bool:
    """Whether the installed licence was installed after the download run `run_id` (R2): it was seen as closed when the
    licence was installed. False for no run, a licence installed before this field existed, or no licence."""
    if run_id is None:
        return False
    seen = _snapshot(session).get('feed_runs_seen')
    return isinstance(seen, int) and not isinstance(seen, bool) and run_id <= seen


def _stored_verifies(value, *, keys=None, revoked_key_ids=None, now=None) -> bool:
    """Whether the licence file a `system_setting` value holds verifies now (the same check `licence_status` makes)."""
    file_bytes = _stored_file(value)
    if not file_bytes:
        return False
    try:
        verify_licence(file_bytes, keys=keys, revoked_key_ids=revoked_key_ids, now=now)
    except LicenceRejected:
        return False
    return True


def install_licence(data, *, source, actor, session=None, now=None, keys=None, revoked_key_ids=None) -> InstallResult:
    """Verify a licence file and install it (section 6). Raises LicenceRejected, with nothing changed.

    - It must verify (`verify_licence`) and not have expired (`expired`; no grace).
    - It replaces the installed licence only when it was issued after it (`issued_at`, strictly). The same licence
      (same `licence_id` and `issued_at`) changes nothing and writes no audit entry: the daily renewal may bring it
      every day. That holds only while the installed file still verifies; the same licence re-signed under a valid key
      replaces one whose key was revoked or dropped (R3). Anything else is `older_licence`: an old licence never
      wins back what a newer one took away.
    - The row (`system_setting` `INTEL_LICENCE`: the file, when, how and by whom) and its audit entry
      (`intel_licence_installed` for an upload, `intel_licence_renewed` from the feed service) are one transaction;
      then the shared cache is dropped.

    `source` is `upload` or `feed_service`; `actor` the person (their user or `human_actor`) or `system_actor(...)`.
    One install at a time across every pod (a transaction lock). The session must hold no pending work of the
    caller's: it is committed or rolled back here.
    """
    from sqlalchemy import text
    from models import SystemSetting, db
    from utils.audit import commit_audited_transaction, principal_label
    if source not in SOURCES:
        raise ValueError(f'unknown licence source {source!r}')
    session = db.session if session is None else session
    now = _utc(now)
    licence = verify_licence(data, keys=keys, revoked_key_ids=revoked_key_ids, now=now)
    if now >= licence.not_after:
        raise LicenceRejected('expired', N_('Licence %(licence_id)s expired at %(not_after)s (server time %(now)s).'),
                              licence_id=licence.licence_id, not_after=_format_time(licence.not_after),
                              now=_format_time(now))
    fields = vars(licence)
    try:
        session.execute(text(_INSTALL_LOCK_SQL), {'name': INSTALL_LOCK_NAME})
        row = session.get(SystemSetting, SETTING_KEY, populate_existing=True)
        current, current_key = _unverified(_stored_file(row.value) if row is not None else None)
        previous = _summary(current, key_id=current_key) if current is not None else None
        same_licence = (current is not None and current['licence_id'] == licence.licence_id
                        and current['issued_at'] == licence.issued_at)
        if same_licence and _stored_verifies(row.value, keys=keys, revoked_key_ids=revoked_key_ids, now=now):
            # (PROD-05-F) The licence verified just now: its `issued_at` is trusted time, kept even though nothing else
            # changes (an installation that began to count after this licence was installed has none yet).
            if note_trusted_time(licence.issued_at, session=session, commit=False):
                session.commit()
            else:
                session.rollback()
            return InstallResult(status=UNCHANGED, licence=licence, previous=previous)
        if current is not None and not same_licence:
            # (PROD-05 R3) The same licence that no longer verifies (its key was revoked or dropped) is not "newer", but
            # it is not "unchanged" either: the file the issuer re-signed under a valid key replaces it, below.
            if licence.issued_at <= current['issued_at']:
                raise LicenceRejected(
                    'older_licence', N_('Licence %(licence_id)s (issued %(issued_at)s) is not newer than the '
                                        'installed licence %(installed_id)s (issued %(installed_issued_at)s).'),
                    licence_id=licence.licence_id, issued_at=_format_time(licence.issued_at),
                    installed_id=current['licence_id'], installed_issued_at=_format_time(current['issued_at']))
        record = {'file': licence.file.decode('utf-8-sig'), 'installed_at': now.isoformat(),
                  'source': source, 'installed_by': principal_label(actor)}
        seen = _newest_closed_feed_run(session)
        if seen is not None:
            record['feed_runs_seen'] = seen
        value = json.dumps(record, sort_keys=True)
        if row is None:
            session.add(SystemSetting(key=SETTING_KEY, value=value, description=SETTING_DESCRIPTION,
                                      is_secret=False))
        else:
            row.value, row.description, row.is_secret = value, SETTING_DESCRIPTION, False
        note_trusted_time(licence.issued_at, session=session, commit=False)      # same transaction (PROD-05-F)
        detail = f'Licence {_describe(fields, licence.key_id)} installed from {source}.'
        if current is not None:
            detail += f" It replaces {current['licence_id']} (issued {_format_time(current['issued_at'])})."
            if current['customer_id'] != licence.customer_id:
                detail += f" The customer changes from {current['customer_id']} to {licence.customer_id}."
        action = 'intel_licence_installed' if source == SOURCE_UPLOAD else 'intel_licence_renewed'
        commit_audited_transaction(action, target_type='intel_licence', target_id=licence.licence_id, detail=detail,
                                   session=session, actor=actor)
    except BaseException:
        session.rollback()
        raise
    invalidate_cache()
    logger.info('[LICENCE] %s', detail)
    return InstallResult(status=INSTALLED, licence=licence, previous=previous)


# ---------------------------------------------------------------------------
# State (section 7) and the one question: allows(right)
# ---------------------------------------------------------------------------

def _cache():
    """The app's shared cache (Valkey/Redis in production), or None outside an app context or without one."""
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return current_app.config.get('CACHE')
    except Exception:
        pass
    return None


def invalidate_cache():
    """Drop the cached licence, so every pod reads the row again. Installing calls it; so must anything else that
    changes what the state is worked out from."""
    _forget_request_snapshot()
    cache = _cache()
    if cache:
        try:
            cache.delete(CACHE_KEY)
        except Exception:
            logger.warning('[LICENCE] could not drop the cached licence state', exc_info=True)


def _keys_fingerprint():
    """Which key lists a cached verdict was reached with. A release that revokes or drops a key does not read the
    entry the release before it wrote: the installed licence is checked again at once, not up to 300 s later."""
    keys = sorted((key.key_id, key.public_key, str(key.valid_from), str(key.valid_to))
                  for key in licence_keys.LICENCE_KEYS)
    revoked = sorted(licence_keys.REVOKED_LICENCE_KEY_IDS)
    return hashlib.sha256(json.dumps([keys, revoked]).encode('utf-8')).hexdigest()[:16]


def _read_snapshot(session, fingerprint):
    """The installed licence as raw values: whether there is one, whether it still verifies (and why not), what it
    says, and how it was installed."""
    from models import SystemSetting, db
    session = db.session if session is None else session
    # Read on its own, not folded into the feed settings' get_many() (`intel_feed_client._read_enabled_snapshot`),
    # on purpose (MCON-07-F1, decided 2026-10-08): get_many() answers a database error with the keys' defaults, and
    # for this row that would be "no licence installed", cached for CACHE_TTL. A failed read here must raise.
    row = session.get(SystemSetting, SETTING_KEY)
    value = row.value if row is not None else None
    file_bytes = _stored_file(value)
    if file_bytes is None:
        return {'version': _SNAPSHOT_VERSION, 'keys': fingerprint, 'installed': False}
    # PROD-05-F: read only while the flag is set (and, like the licence row above, a failed read raises: "no trusted
    # time" must not be cached as an open clock). The same for the clock's last seen time (review M2).
    required = licence_required()
    trusted = _read_trusted_time(session) if required else None
    last_seen = _read_last_seen(session) if required else None
    record = _stored_record(value)
    try:
        licence = verify_licence(file_bytes)
        reason, summary = None, licence.summary()
    except LicenceRejected as exc:
        fields, key_id = _unverified(file_bytes)
        reason, summary = exc.reason, (_summary(fields, key_id=key_id) if fields is not None else None)
    return {'version': _SNAPSHOT_VERSION, 'keys': fingerprint, 'installed': True, 'reason': reason,
            'licence': summary,
            'installed_at': record.get('installed_at') if isinstance(record.get('installed_at'), str) else None,
            'source': record.get('source') if record.get('source') in SOURCES else None,
            'installed_by': record.get('installed_by') if isinstance(record.get('installed_by'), str) else None,
            'feed_runs_seen': record.get('feed_runs_seen') if isinstance(record.get('feed_runs_seen'), int) else None,
            'trusted_time': trusted, 'last_seen': last_seen}


_REQUEST_SNAPSHOT = 'dashboard.licence_snapshot'   # no product name in a new key (PROD-03 inventory)


def _request_environ():
    """The current request's WSGI environ, or None outside a request. The memo lives on the request itself and not on
    `flask.g`: `g` belongs to the application context, and a request made while an application context is already
    pushed (every test that keeps one, a CLI or a job that serves a request) reuses that context, so a `g` memo would
    outlive the request and hide an install or a clock change from the next one."""
    try:
        from flask import has_request_context, request
        return request.environ if has_request_context() else None
    except Exception:  # noqa: BLE001
        return None


def _forget_request_snapshot():
    """Drop the licence state this request already read, so what an install, a removal or the clock ratchet changes
    is read again at once (`invalidate_cache` calls it). Outside a request there is no memo to drop."""
    environ = _request_environ()
    if environ is not None:
        environ.pop(_REQUEST_SNAPSHOT, None)


def _snapshot(session):
    """The installed licence as raw values: read at most once per request, from the shared cache when it has it,
    from the row otherwise. The request memo is what keeps an installation without the shared cache (or with a cold
    one) from reading the same row once for the sidebar, once for the band and once for a card; the 300 s cache
    still decides what a later request sees. A failed read is not memoized."""
    fingerprint = _keys_fingerprint()
    environ = _request_environ()
    if environ is not None:
        held = environ.get(_REQUEST_SNAPSHOT)
        if isinstance(held, tuple) and held[0] == fingerprint:
            return held[1]
    snapshot = _snapshot_from_cache_or_row(session, fingerprint)
    if environ is not None:
        environ[_REQUEST_SNAPSHOT] = (fingerprint, snapshot)
    return snapshot


def _snapshot_from_cache_or_row(session, fingerprint):
    """The shared cache's entry when it is current, else the row (and the cache is filled)."""
    cache = _cache()
    if cache:
        try:
            cached = cache.get(CACHE_KEY)
        except Exception:
            logger.warning('[LICENCE] could not read the cached licence state', exc_info=True)
            cached = None
        if (isinstance(cached, dict) and cached.get('version') == _SNAPSHOT_VERSION
                and cached.get('keys') == fingerprint):
            return cached
    snapshot = _read_snapshot(session, fingerprint)
    if cache:
        try:
            cache.set(CACHE_KEY, snapshot, timeout=CACHE_TTL)
        except Exception:
            logger.warning('[LICENCE] could not cache the licence state', exc_info=True)
    return snapshot


def licence_required() -> bool:
    """K1 = 2: whether the deployment requires a licence (`SECOPS_LICENCE_REQUIRED` is 1, true, yes or on)."""
    return parse_bool(os.environ.get(REQUIRED_ENV), False, key=REQUIRED_ENV)


def _moment(value):
    """An ISO time the snapshot holds as an aware datetime, or None."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def _day(value):
    """The day a feed service verdict began (a date, a datetime or `YYYY-MM-DD`) as midnight UTC, or None."""
    if isinstance(value, datetime):
        return _utc(value)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, str):
        try:
            day = date.fromisoformat(value)
        except ValueError:
            return None
        return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    return None


def _evaluate(snapshot, *, now, required, service_verdict=None) -> dict:
    """The state of the installed licence at `now` (plan section 3):

    | state | when | `since` |
    |---|---|---|
    | not_installed | no licence | -- |
    | invalid | the installed licence no longer verifies (`reason`: why), or, with the flag set, the clock is behind the |
    |   | highest time signed data named or the clock's own last seen time for this licence (`reason`: | -- |
    |   | `clock_rollback`, and `trusted_time`; PROD-05-F, review M2) | -- |
    | not_yet_valid | now < not_before - 24 h | not_before |
    | expired | now >= not_after | not_after |
    | inactive | the feed service's newest answer is a 402 (`service_verdict`; `reason`: its code) | the day it gives |
    | active | otherwise; `expiring` within 14 days of not_after | -- |

    `service_verdict` is the verdict or None, or a function that returns it, called only when the row above
    `inactive` has been passed (`licence_status` hands over the runs' read this way).
    """
    installed = bool(snapshot.get('installed'))
    summary = snapshot.get('licence') if installed else None
    licence = None
    if summary is not None:
        licence = dict(summary, **{name: _moment(summary.get(name)) for name in ('issued_at', 'not_before',
                                                                                 'not_after')})
        licence['rights'] = frozenset(summary.get('rights') or ())
        licence['kind'] = summary.get('kind') if summary.get('kind') in KINDS else KIND_SUBSCRIPTION
        licence['limits'] = summary.get('limits') if isinstance(summary.get('limits'), dict) else {}
    state = {'status': NOT_INSTALLED, 'reason': None, 'since': None, 'expiring': False, 'days_left': None,
             'required': required, 'in_force': installed or required, 'licence': licence,
             'installed_at': _moment(snapshot.get('installed_at')) if installed else None,
             'installed_source': snapshot.get('source') if installed else None,
             'installed_by': snapshot.get('installed_by') if installed else None}
    if not installed:
        return state
    if (snapshot.get('reason') is not None or licence is None
            or None in (licence['not_before'], licence['not_after'])):
        state.update(status=INVALID, reason=snapshot.get('reason') or 'not_a_licence')
        return state
    if required:
        # PROD-05-F: a clock behind what signed data has already named is not a time to judge a licence by (an expired
        # licence would read as running again). Fail closed; the state keeps the time, the page says it. Before the
        # date checks on purpose.
        floor = _trusted_floor(snapshot, licence)
        if floor is not None and now < floor - CLOCK_ROLLBACK_TOLERANCE:
            state.update(status=INVALID, reason=CLOCK_ROLLBACK, trusted_time=floor)
            return state
    if now < licence['not_before'] - CLOCK_SKEW:
        state.update(status=NOT_YET_VALID, since=licence['not_before'])
        return state
    if now >= licence['not_after']:
        state.update(status=EXPIRED, since=licence['not_after'])
        return state
    left = licence['not_after'] - now
    state['days_left'] = left.days
    if callable(service_verdict):
        # Read only now: the verdict matters to an installed licence that verifies and is within its dates, and
        # to nothing else (INT-03 part 6: an installation without a licence never reads the runs).
        service_verdict = service_verdict()
    if service_verdict is not None:
        verdict = service_verdict if isinstance(service_verdict, dict) else {}
        reason = verdict.get('reason')
        state.update(status=INACTIVE, reason=reason if reason in SERVICE_REASONS else None,
                     since=_day(verdict.get('since')))
        return state
    state.update(status=ACTIVE, expiring=left <= EXPIRY_REMINDER)
    return state


#: `licence_status`'s default for `service_verdict`: the feed service's newest word, as the download runs recorded
#: it (INT-03 part 4). A caller that knows better (the run itself, a test) passes a verdict or None.
FROM_RUNS = object()


def _verdict_from_runs(session):
    """The newest 402 verdict the download runs recorded (`intel_feed_client.current_service_verdict`, through the
    shared cache), or None: outside an app context with no session, and when the runs cannot be read (one warning;
    the licence then stands on its own dates, as it did before the runs existed).

    Never touches the caller's transaction: the read runs under a savepoint of its own (`_read_client_snapshot`), so
    a failure leaves the session, and the work a caller such as an import has pending in it, exactly as they were.
    No rollback here, ever: one would discard that pending work.
    """
    from flask import has_app_context
    if session is None and not has_app_context():
        return None
    try:
        from services.intel_feed_client import standing_service_verdict
        return standing_service_verdict(session)
    except Exception:
        logger.warning('[LICENCE] could not read the feed service verdict from the download runs', exc_info=True)
        return None


def licence_status(session=None, *, now=None, service_verdict=FROM_RUNS) -> dict:
    """What the installed licence means now, as raw values (dates as aware datetimes); the text is built where it is
    shown, never cached.

    `status` is one of STATES; `reason` says why for `invalid` (a LicenceRejected reason) and `inactive` (the feed
    service's code, when it gave a known one); `since` is when `not_yet_valid`, `expired` or `inactive` began;
    `expiring` and `days_left` are the 14-day reminder (K4); `required` is `SECOPS_LICENCE_REQUIRED` and `in_force`
    whether this licence decides at all (installed, or required: K1 = 2); `licence` is its identity, dates and the
    rights it grants (`rights`, known ones only) or None; `installed_at`, `installed_source`, `installed_by` say how
    it came.

    The installed licence is read through the shared cache (300 s, `invalidate_cache`) and checked again with this
    release's keys whenever the cache is filled. The entry names the key lists it was checked with, so a release that
    revokes or drops the licence's key makes it `invalid` at once. The time is applied on every call. With the flag
    set and no `now` given, the call also ratchets the clock's last seen time for the installed licence (review M2,
    `_ratchet_last_seen`: at most one small write an hour, on its own connection, never raises).
    `service_verdict` is the feed service's newest answer about the licence: a 402's `{reason, since}` makes an
    otherwise active licence `inactive`. By default (FROM_RUNS) it is what the download runs recorded (INT-03 part
    4, through their own shared cache, so a warm cache costs no query); the run passes its own, and a test may pass
    None. The runs are read only when the answer depends on them: an installed licence that verifies and is within
    its dates. Without a licence (every installation that sets no SECOPS_LICENCE_REQUIRED and installs none) this
    is one cached read and nothing else, which is what AI review's gate and the band pay on every call (part 6).
    """
    if service_verdict is FROM_RUNS:
        service_verdict = lambda: _verdict_from_runs(session)  # noqa: E731 -- read by _evaluate only when needed
    wall_clock = now is None
    now = _wall_clock() if wall_clock else _utc(now)
    snapshot = _snapshot(session)
    required = licence_required()
    if required and wall_clock:
        # Review M2: only the real clock moves the ratchet; a `now` a caller passes ("what would it be then") never does.
        snapshot = _ratchet_last_seen(snapshot, now)
    return _evaluate(snapshot, now=now, required=required, service_verdict=service_verdict)


def in_force(session=None) -> bool:
    """Whether a licence decides anything on this installation (K1 = 2): one is installed, or the deployment requires
    one. The one answer for the places that only need to know whether the licence is part of this installation's
    picture at all (the sidebar's Licence item, the Vuln Intelligence key notices), so that none re-derives it from
    the flag and the installed file. Without a licence and without `SECOPS_LICENCE_REQUIRED` it is False.

    Reads `licence_status` (the shared cache, no feed-run read). A licence state that cannot be read counts as in
    force: such a place then shows what it showed before, it never hides something because a read failed.
    """
    try:
        return bool(licence_status(session, service_verdict=None)['in_force'])
    except Exception:  # noqa: BLE001
        logger.warning('[LICENCE] could not tell whether a licence is in force', exc_info=True)
        return True


def section_shown(session=None) -> bool:
    """Whether Vuln Intelligence draws its Licence section (the state, the sentence and the install form).

    It is drawn when a licence can matter on this installation: one is in force (`in_force`: installed, or the
    deployment requires one), or this build can verify a licence at all (it trusts at least one key in
    `licence_keys.LICENCE_KEYS`, the list `verify_licence` and `install_licence` use by default). A build that trusts
    no key and has no licence in force would show a form that refuses every file, so it shows no section. A licence
    state that cannot be read counts as in force (see `in_force`): a failed read never takes the section away.

    The one definition for that page's route (`routes/config.py::_intel_feed_card`); the template only reads the
    flag the route passes, and the places that link to the section (the status band, the AI Review note) are only
    produced while a licence is in force, which this function counts as shown.
    """
    if licence_keys.LICENCE_KEYS:
        return True
    return in_force(session)


def _wall_clock():
    """The server's clock (a function, so a test can set it back)."""
    return datetime.now(timezone.utc)


def allows(right, *, session=None, now=None, service_verdict=FROM_RUNS) -> bool:
    """May this installation use `right` (one of RIGHTS) now? K1 = 2 and K3 = 1:

    - a licence is installed: only while it is `active` and grants the right;
    - no licence, and `SECOPS_LICENCE_REQUIRED` is on: no;
    - no licence, and the flag is off: yes, as before there were licences.
    """
    if right not in RIGHTS:
        raise ValueError(f'unknown licence right {right!r}')
    state = licence_status(session, now=now, service_verdict=service_verdict)
    if state['status'] == NOT_INSTALLED:
        return not state['required']
    return state['status'] == ACTIVE and right in state['licence']['rights']


def not_granted(right, state) -> bool:
    """Whether a licence in force and active leaves `right` out (K3 = 1), for `state` from `licence_status`. The page of
    that feature says so (the AI Review settings page, part 6; the intel feed upload's refusal, K8), and
    `state_text(state, right)` says it in a sentence; a licence that is not active has the band instead."""
    return bool(state['in_force'] and state['status'] == ACTIVE and right not in state['licence']['rights'])


# ---------------------------------------------------------------------------
# What a person reads about it (INT-03 part 6): the band, the feed upload's refusal, the card
# ---------------------------------------------------------------------------

#: K10 = 1: everyone signed in reads that the licence is not active; these roles also read why, get a link to the
#: licence (on Vuln Intelligence, their page), and are reminded before it ends. They alone read that the feed is not
#: downloading (part 6 follow-up), with a link to the feed on the same page.
BAND_MANAGER_ROLES = ('admin', 'sec_admin')
#: The band's kinds (`data-status-band` on the page).
BAND_NOT_ACTIVE = 'licence_not_active'
BAND_EXPIRING = 'licence_expiring'
BAND_FEED_FAILING = 'feed_failing'
BAND_AI_LIMIT = 'ai_review_limit'

#: What an active licence that leaves a right out says, for the feature that was tried (`state_text(state, right)`).
#: Only the intel feed has a sentence: AI review says it in a note of its own on its settings page.
RIGHT_TEXTS = {RIGHT_INTEL_FEED: lazy_gettext('The licence does not include the intel feed.')}

#: The feed service's 402 reasons (docs/intel-feed-format.md, section 13) as a person reads them. The body's own
#: words are never shown: only a known code gets past the client.
SERVICE_REASON_TEXTS = {
    'unpaid': lazy_gettext('The feed service reports the licence as unpaid.'),
    'expired': lazy_gettext('The feed service reports the licence as expired.'),
    'suspended': lazy_gettext('The feed service reports the licence as suspended.'),
    'revoked': lazy_gettext('The feed service reports the licence as revoked.'),
}
_SERVICE_REASON_OTHER = lazy_gettext('The feed service reports the licence as not active.')


def _date_text(moment):
    from services.locale_service import format_ldate
    return format_ldate(moment, 'yMMMd')


def state_text(state, right=None):
    """Why the licence is not active, in the request's language (a plain str, which Jinja escapes), or None when there
    is nothing to explain (it is active, or not in force). `state` is `licence_status()`'s.

    With `right` (one of RIGHTS), an active licence that leaves it out (`not_granted`) is explained too, when the right
    has a sentence (RIGHT_TEXTS: the intel feed). A licence that is not active is explained by its state as before,
    whatever the right: nothing is granted then.

    For the band (admin and security admin), the intel feed upload's refusal (K8) and the card (part 7). Only fixed
    sentences and dates: nothing of the licence file, and nothing of a 402's body beyond its known reason code.
    """
    if right is not None and not_granted(right, state):
        return str(RIGHT_TEXTS[right]) if right in RIGHT_TEXTS else None
    status = state['status']
    if status == NOT_INSTALLED:
        return gettext('This installation requires a licence, and none is installed.') if state['required'] else None
    if status == INVALID:
        if state['reason'] == CLOCK_ROLLBACK:
            return clock_rollback_text(state)
        return gettext('The installed licence no longer verifies. %(reason)s', reason=refusal_text(state['reason']))
    if status == NOT_YET_VALID:
        return gettext('The licence is valid from %(date)s.', date=_date_text(state['since']))
    if status == EXPIRED:
        return gettext('The licence expired on %(date)s.', date=_date_text(state['since']))
    if status == INACTIVE:
        return str(SERVICE_REASON_TEXTS.get(state['reason'], _SERVICE_REASON_OTHER))
    return None


def clock_rollback_text(state):
    """The sentence for a `clock_rollback` state, in the request's language: the clock of the server is behind the time
    that signed data named or that it already showed for this licence (the date), so the licence cannot be judged.
    Only a date and fixed words."""
    trusted = state.get('trusted_time')
    if trusted is None:
        return refusal_text(CLOCK_ROLLBACK)
    return gettext("The server's clock is behind %(date)s, a time that a signed licence or feed package named, or that "
                   'the clock itself already showed. Correct the clock of the server.', date=_date_text(trusted))


def _paused_text(since):
    if since is not None:
        return gettext('Threat intelligence updates and AI review have been paused since %(date)s because the licence '
                       'is not active. Findings, scans, risk acceptance and reports keep working.',
                       date=_date_text(since))
    return gettext('Threat intelligence updates and AI review are paused because the licence is not active. Findings, '
                   'scans, risk acceptance and reports keep working.')


def _feed_failing(session, now):
    """The raw facts `intel_feed_client.failing_feed` gives about the feed, or None. A failure to tell is logged and
    means no feed band, never no licence band; a database error still propagates, for the caller's rollback."""
    try:
        from services.intel_feed_client import failing_feed
        return failing_feed(session, now=now)
    except SQLAlchemyError:
        raise
    except Exception:
        logger.warning('[LICENCE] could not tell whether the intel feed is failing', exc_info=True)
        return None


def _feed_failing_texts(failing):
    """(message, detail) of the feed band: since when, and why. The why is the last failed check's own sentence, as the
    run stored it (written for the card and Job Health, no key in it), in the reader's language; with no failed check
    to quote, that no check has finished."""
    message = gettext('The intel feed has not been downloaded since %(date)s.', date=_date_text(failing['since']))
    if failing['error']:
        return message, i18n_text(failing['error'], failing['error_i18n'])
    return message, gettext('No check has completed since then.')


def _ai_review_cap_reached(state, session, now):
    """PROD-05-E: whether the band says the AI review limit is used up: the licence is active, grants AI review, and
    the cheap cached look at the counter says reached. Without the flag this returns before any read."""
    if not licence_required() or state['status'] != ACTIVE or not_granted(RIGHT_AI_REVIEW, state):
        return False
    from services import licence_usage_service
    if not licence_usage_service.ai_review_cap_reached(session, now=now):
        return False
    # The limit stops only the included AI service (INT-06 K3 a): with one of the customer's own providers usable
    # nothing waits, so the band stays away (the AI Review settings page still shows the count).
    from services.ai_review_service import own_provider_usable
    return not own_provider_usable()


def intel_band(user, *, session=None, now=None):
    """The band `base.html` draws above every page (plan, section 11; K10 = 1) for `user`, or None when it says
    nothing. A dict: `kind` (BAND_NOT_ACTIVE, BAND_FEED_FAILING, BAND_AI_LIMIT, BAND_EXPIRING), `tone` (warning, info),
    `status` (the licence state), `message`, and for an admin or security admin `detail` (why), `href` and `link_label` (the licence,
    or the feed, on Vuln Intelligence).

    One band at most, the first that applies:

    - The licence is in force and not active: everyone signed in reads one line (what is paused, since when, what
      keeps working); an admin or security admin also reads why.
    - An admin or security admin, the feed is on and nothing has been downloaded for two days
      (`intel_feed_client.failing_feed`: since when, and the last failed check's own sentence). Not while the licence
      band stands: that is the reason, and it says so.
    - An admin or security admin, the licence is active and grants AI review, and the period's AI review limit is used
      up (PROD-05-E, `licence_usage_service.ai_review_cap_reached`: the cheap cached look, false without
      SECOPS_LICENCE_REQUIRED and without a limit, so no page pays a count query for it). Links to the licence page.
    - The licence is active and ends within 14 days: an admin or security admin reads when (K4's reminder). After the
      feed band, which is the more urgent, and whose fix (the feed renews the licence) may make it unnecessary.
    - Otherwise nothing: without a licence and without SECOPS_LICENCE_REQUIRED, and with the feed off, there is never
      a band.

    Built on caches that already exist: the licence (`licence_status`), the download runs and whether the feed is on
    (`intel_feed_client`). A warm cache costs no query. The role is applied after that read (the feed is not asked
    about for anyone else), and the text is built here, in the reader's language, and never cached. Needs a request
    context for the link.
    """
    if user is None or not getattr(user, 'is_authenticated', False):
        return None
    manager = getattr(user, 'role', None) in BAND_MANAGER_ROLES
    now = _utc(now)
    state = licence_status(session, now=now)
    paused = state['in_force'] and state['status'] != ACTIVE
    failing = _feed_failing(session, now) if manager and not paused else None
    ai_limit = manager and not paused and failing is None and _ai_review_cap_reached(state, session, now)
    if paused:
        since = state['since'] if state['since'] is not None and state['since'] <= now else None
        band = {'kind': BAND_NOT_ACTIVE, 'tone': 'warning', 'message': _paused_text(since),
                'detail': state_text(state) if manager else None}
        anchor = 'intel-licence'
    elif failing is not None:
        message, detail = _feed_failing_texts(failing)
        band = {'kind': BAND_FEED_FAILING, 'tone': 'warning', 'message': message, 'detail': detail}
        anchor = 'intel-feed'
    elif ai_limit:
        band = {'kind': BAND_AI_LIMIT, 'tone': 'warning',
                'message': gettext('The included AI service has reached its review limit for this period'),
                'detail': gettext('Reviews through the included AI service wait until the limit allows them again.')}
        anchor = 'ai-limit'
    elif manager and state['status'] == ACTIVE and state['expiring']:
        band = {'kind': BAND_EXPIRING, 'tone': 'info',
                'message': gettext('The licence expires on %(date)s.', date=_date_text(state['licence']['not_after'])),
                'detail': gettext('Install a renewed licence before then.')}
        anchor = 'intel-licence'
    else:
        return None
    band.update(status=state['status'], href=None, link_label=None)
    if manager:
        from flask import url_for
        if anchor == 'ai-limit':
            band.update(href=url_for('licence.page'), link_label=gettext('Open the licence'))
        else:
            band.update(href=url_for('config.config_vuln_intel', _anchor=anchor),
                        link_label=gettext('Open the intel feed') if anchor == 'intel-feed'
                        else gettext('Open the licence'))
    return band
