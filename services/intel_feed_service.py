"""INT-02: the intel feed -- verify a signed package, apply it section by section, report its state.

The format is the contract in docs/intel-feed-format.md; "section N" below refers to it.

- `verify_manifest` checks the minisign signature over the manifest's raw bytes, then its fields. Until it has passed,
  no blob is read and nothing is written (section 7).
- `apply_feed` is the one ingest path, for an uploaded bundle (`BundleBlobSource`, here) and for the download client
  INT-03 adds (`HttpBlobSource`). Each section goes to the ingest function a manual upload uses today, with
  `mode='feed'`. Sections are independent: a blob with the wrong size or digest fails its own section, and the others
  are still applied (the run is then `partial`).
- `n_intel_feed_apply` (`NativeIntelFeedApply`, migration 181) records every attempt; `feed_status` reads it for the
  Vuln Intelligence card, readiness, INT-03's licence band and INT-07's data sources page.
- INT-03 K20: a delta's apply can first fill, from its base snapshot, a section this installation lacks (one that
  failed in the snapshot, or an ecosystem selected since); the download asks `fill_needed` and passes the snapshot
  as `apply_feed(fill_from=)`.
- The upload form's half of the path (`store_upload`, `verify_upload`, `start_upload_apply`, at the end): the file is
  copied to a temporary file, its manifest and signature are checked while the admin waits, and the apply runs in a
  background thread under Job Health (`intel_feed_apply`).
"""
import gzip
import hashlib
import io
import json
import logging
import os
import re
import tempfile
import threading
import zipfile
import zlib
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import BinaryIO, Protocol

from services import intel_feed_keys, minisign_core
# The signature checks and the strict JSON, time and trusted-comment reading live in the core the licence (INT-03)
# shares; the names below keep this module's own spelling of them.
from services.minisign_core import (SIGNATURE_ALGORITHM, MinisigSignature, MinisignError,
                                    comment_fields as _comment_fields, is_int as _is_int,
                                    no_constants as _no_constants, unique_keys as _unique_keys,
                                    utc_timestamp as _timestamp)
from services.job_health_service import JobHealthMessage, job_run
from utils.errors import LocalizedError, N_, log_internal_error

logger = logging.getLogger(__name__)

FEED_NAME = 'secops-intel'
FORMAT_VERSION = 1

MANIFEST_MEMBER = 'manifest.json'
SIGNATURE_MEMBER = 'manifest.json.minisig'
BLOB_DIR = 'blobs/sha256/'

#: Limits of the small files themselves. Constants, not settings: nobody tunes them.
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_ATTRIBUTION_BYTES = 1024 * 1024
#: K8: the producer writes not_after = created_at + 60 days, and a manifest may not claim a longer life. created_at
#: may be ahead of this server's clock by at most a day (clock skew).
MAX_MANIFEST_LIFETIME = timedelta(days=60)
CLOCK_SKEW = timedelta(hours=24)

# minisign's `ED` (SIGNATURE_ALGORITHM, imported above): Ed25519 over the BLAKE2b-512 of the file. The legacy `Ed`
# (over the file itself) is refused.

KINDS = ('snapshot', 'delta')
SOURCES = ('upload', 'download')

#: The advisory lock one apply holds from start to end, on every pod. Keyed by the schema the feed tables live in
#: (`hashtext(current_schema() || ':' || LOCK_NAME)`): one lock in production, and one per test worker's schema, so
#: parallel test workers sharing a database do not take each other's lock.
LOCK_NAME = 'intel_feed_apply'
_LOCK_SQL = "SELECT {function}(hashtext(coalesce(current_schema(), '') || ':' || :name))"
#: The Job Health name of the job that runs an apply (the upload thread, INT-03's download job).
JOB_NAME = 'intel_feed_apply'

#: Run statuses (`n_intel_feed_apply.status`) and section statuses (`sections[<name>].status`).
RUNNING, SUCCESS, PARTIAL, FAILED = 'running', 'success', 'partial', 'failed'
APPLIED, SKIPPED, SECTION_FAILED, RECORDED = 'applied', 'skipped', 'failed', 'recorded'

#: Section order (section 9). Unknown sections come after these and are skipped with a warning (K3).
#: `nvd-cve` (CPE-02 part 13) comes after the advisory sections: the CPE check reads the name verdicts their sweeps write.
#: `package-versions` (INT-09 part 3) comes after `content-index`, as the content check reads its lists.
#: INT-09 part 9: `nvd-datafeed`, `retirejs` and `dc-suppressions` are Dependency-Check's data for the scanner database
#: volume; they come after `trivy-db` and before `runner-image`, and are only recorded, as `osv-scanner` is.
#: FEED-ENRICH-01 part 3: `advisory-enrichment` comes last of the advisory sections, so the verdict and content sweeps
#: that run after them read its rows.
SECTION_ORDER = ('kev', 'osv', 'ghsa', 'content-index', 'package-versions', 'advisory-enrichment', 'epss', 'nvd-cve',
                 'release-digest', 'osv-scanner', 'trivy-db', 'nvd-datafeed', 'retirejs', 'dc-suppressions',
                 'runner-image')
#: The kinds each section may have; in a snapshot a data section is always `full`.
_SECTION_KINDS = {
    'kev': ('full',),
    'osv': ('full', 'delta'),
    'ghsa': ('full', 'delta'),
    'content-index': ('full', 'delta'),
    'package-versions': ('full',),
    'advisory-enrichment': ('full', 'delta'),
    'epss': ('full',),
    'nvd-cve': ('full', 'delta'),
    'release-digest': ('full', 'delta'),
    'osv-scanner': ('ref',),
    'trivy-db': ('oci',),
    'nvd-datafeed': ('full', 'delta'),
    'retirejs': ('full',),
    'dc-suppressions': ('full',),
    'runner-image': ('oci',),
}
#: Sections that carry nothing for the application to ingest: it records what they say (`feed_status()['scanner_refs']`),
#: and the scanner database volume is filled from the package by `export_scanner_db.py` (`scan-runner/vendor/scripts/intel_feed/export_scanner_db.py`).
RECORDED_SECTIONS = ('osv-scanner', 'trivy-db', 'nvd-datafeed', 'retirejs', 'dc-suppressions', 'runner-image')
#: The files each Dependency-Check section may name: a logical path under its own directory.
_DEPCHECK_ROOTS = {'nvd-datafeed': 'nvd-datafeed/', 'retirejs': 'retirejs/', 'dc-suppressions': 'dc-suppressions/'}
MAX_DEPCHECK_FILES = 100
#: Sections after which the advisory verdict and content sweeps run, as the daily advisory job runs them. The
#: `package-versions` lists are what the content check reads to choose the advisory version to compare.
_ADVISORY_SECTIONS = ('osv', 'ghsa', 'content-index', 'package-versions', 'advisory-enrichment')
#: Sections whose rows the CPE check reads (CPE-02 part 13): after an apply that changed one, its sweep runs.
_CPE_SECTIONS = ('nvd-cve', 'release-digest')
#: The sections a delta's apply fills from its base snapshot when this installation lacks them (INT-03 K20;
#: `apply_feed(fill_from=)`): the data sections, those a snapshot carries in full. `osv` is filled per ecosystem;
#: The recorded sections carry no data, so a delta has nothing to fill (`nvd-datafeed` has a `full` kind, but its files go
#: to the volume, not into a table).
FILLED_SECTIONS = tuple(name for name in SECTION_ORDER
                        if 'full' in _SECTION_KINDS[name] and name not in RECORDED_SECTIONS)

#: How many recent rows the state is derived from. An apply is daily at most, so this is months of history.
STATE_HISTORY_ROWS = 200

_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_OCI_DIGEST = re.compile(r'^sha256:[0-9a-f]{64}$')
#: INT-09 part 7: a `runner-image` repository is a path on the feed's own OCI front, never a host: lowercase path
#: components, and no component of the first position that could read as a registry address (`ghcr.io/...`).
_OCI_REPOSITORY = re.compile(r'^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$')
_OCI_TAG = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$')
MAX_RUNNER_IMAGE_NOTES = 500
_PATH = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$')
#: INT-09 part 3: a `package-versions` file is named for its ecosystem; the attribution has one entry per such file.
_PACKAGE_VERSIONS_FILE = re.compile(r'^package-versions/(npm|pypi|maven|nuget)\.jsonl(?:\.gz)?$')
#: FEED-ENRICH-01 part 3: an `advisory-enrichment` file is JSON lines under the section's own directory.
_ENRICHMENT_FILE = re.compile(r'^advisory-enrichment/[A-Za-z0-9_][A-Za-z0-9._-]*\.jsonl(?:\.gz)?$')
_MAX_PATH = 300
_CHUNK = 1024 * 1024
_SPOOL_BYTES = 16 * 1024 * 1024


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class FeedRejected(LocalizedError, JobHealthMessage):
    """A package, or its manifest, refused as a whole: nothing it carries was read or applied (section 7).

    `reason` is a stable code for callers and tests. The text is written for the person reading the card, the flash
    or Job Health, and never carries another exception's text.
    """

    def __init__(self, reason, msgid, **params):
        self.reason = reason
        super().__init__(msgid, **params)


class FeedBusy(LocalizedError, JobHealthMessage):
    """Another apply holds the lock; nothing was done."""

    reason = 'busy'


class BlobMissing(LookupError):
    """A blob source has no blob with that digest."""


class BlobUnavailable(LocalizedError, JobHealthMessage):
    """A blob source could not deliver a blob now: the feed service refused the request or failed, or the download ran
    out of time (INT-03's `HttpBlobSource`). The package is not at fault, so this is never recorded as a refusal: a
    section whose blob is unavailable fails on its own, and the attribution file's makes `apply_feed` raise it with
    nothing recorded, for the download run to record.

    `reason` is a stable code (`services/intel_feed_client.py` lists them). The text names the blob as `%(path)s`;
    `_fetch_blob` puts the manifest's logical path there.
    """

    def __init__(self, reason, msgid, **params):
        self.reason = reason
        super().__init__(msgid, **params)

    def for_path(self, path):
        """The same error, naming the blob by `path`."""
        return BlobUnavailable(self.reason, self.msgid, **dict(self.params, path=path))


class _SectionFailed(LocalizedError):
    """One section cannot be applied (a blob missing or damaged, a malformed entry); the others go on."""


class _StoredMessage(LocalizedError):
    """A message the apply stores on its row (an interrupted or unexpectedly failed run, a failed-sections count)."""


def _field_error(name):
    return FeedRejected('bad_manifest', N_('The feed manifest field %(field)s is missing or invalid.'), field=name)


def _malformed_signature():
    return FeedRejected('malformed_signature',
                        N_('The feed signature file (manifest.json.minisig) is not a minisign signature.'))


# ---------------------------------------------------------------------------
# Signature (section 5) and manifest (section 2)
# ---------------------------------------------------------------------------

def parse_minisig(data) -> MinisigSignature:
    """Parse minisign's signature file: an untrusted comment line, base64(algorithm || key id || signature), a trusted
    comment line and base64(global signature). Raises FeedRejected; checks structure only, not the signature.

    The parsing is `minisign_core.parse_minisig`, which the licence shares; the refusals are the feed's own."""
    try:
        return minisign_core.parse_minisig(data, max_bytes=MAX_SIGNATURE_BYTES)
    except MinisignError as exc:
        if exc.code == minisign_core.MISSING:
            raise FeedRejected('missing_signature', N_('The feed package has no signature '
                                                       '(manifest.json.minisig).')) from None
        if exc.code == minisign_core.UNSUPPORTED_ALGORITHM:
            raise FeedRejected('unsupported_algorithm', N_('The feed signature uses an algorithm this application '
                                                           'does not know.')) from None
        raise _malformed_signature() from None


@dataclass(frozen=True)
class FeedFile:
    """One entry of the manifest's `files`: a logical path and the blob it is (`blobs/sha256/<sha256>`)."""

    path: str
    sha256: str
    size: int
    media_type: str


@dataclass(frozen=True, eq=False)
class Manifest:
    """A verified manifest. Only `verify_manifest` makes one."""

    raw: bytes = field(repr=False)
    data: dict = field(repr=False)
    key_id: str
    trusted_comment: str
    sequence: int
    kind: str
    base_sequence: int | None
    created_at: datetime        # aware, UTC
    not_after: datetime         # aware, UTC
    sections: dict = field(repr=False)
    files: dict = field(repr=False)     # logical path -> FeedFile
    attribution: str                    # logical path of attribution.json

    @property
    def snapshot_sequence(self) -> int:
        """The snapshot this package's data rests on: itself, or a delta's base."""
        return self.sequence if self.kind == 'snapshot' else self.base_sequence


def _unknown_key(key_id):
    return FeedRejected('unknown_key', N_('The feed manifest is signed with key %(key_id)s, which this version of '
                                          'the application does not know. Update the application.'), key_id=key_id)


def _usable_key(key_id, keys, revoked_key_ids, now):
    keys = intel_feed_keys.TRUSTED_KEYS if keys is None else tuple(keys)
    revoked = intel_feed_keys.REVOKED_KEY_IDS if revoked_key_ids is None else revoked_key_ids
    try:
        matching = minisign_core.matching_keys(key_id, keys, revoked)
    except MinisignError as exc:
        if exc.code == minisign_core.REVOKED_KEY:
            raise FeedRejected('revoked_key', N_('The feed manifest is signed with key %(key_id)s, which has been '
                                                 'revoked.'), key_id=key_id) from None
        raise _unknown_key(key_id) from None
    today = now.date()
    for key in matching:
        if key.usable_on(today):
            return key
    key = matching[0]
    if today < key.valid_from:
        raise FeedRejected('key_not_yet_valid', N_('Feed key %(key_id)s is valid only from %(valid_from)s.'),
                           key_id=key_id, valid_from=key.valid_from.isoformat())
    raise FeedRejected('key_expired', N_('Feed key %(key_id)s expired on %(valid_to)s. Update the application.'),
                       key_id=key_id, valid_to=key.valid_to.isoformat())


def _check_signature(key, manifest_bytes, signature):
    """The signature over BLAKE2b-512 of the manifest bytes, then the global signature over the signature and the
    trusted comment (`minisign_core.verify`), refused in the feed's words."""
    try:
        minisign_core.verify(key, manifest_bytes, signature)
    except MinisignError as exc:
        if exc.code == minisign_core.INVALID_PUBLIC_KEY:
            # An embedded key that is not a key verifies nothing; refuse rather than guess.
            logger.error('[INTEL-FEED] trusted key %s is not a valid Ed25519 public key', key.key_id)
            raise _unknown_key(key.key_id) from None
        if exc.code == minisign_core.BAD_GLOBAL_SIGNATURE:
            raise FeedRejected('bad_signature', N_('The signature over the trusted comment did not verify (key '
                                                   '%(key_id)s).'), key_id=signature.key_id) from None
        raise FeedRejected('bad_signature', N_('The feed manifest signature did not verify (key %(key_id)s).'),
                           key_id=signature.key_id) from None


def _logical_path(value):
    return isinstance(value, str) and len(value) <= _MAX_PATH and bool(_PATH.match(value))


def _files(value):
    if not isinstance(value, list):
        raise _field_error('files')
    files = {}
    for index, item in enumerate(value):
        name = f'files[{index}]'
        if not isinstance(item, dict):
            raise _field_error(name)
        path, sha256, size = item.get('path'), item.get('sha256'), item.get('size')
        media_type = item.get('media_type', 'application/octet-stream')
        if not _logical_path(path) or path in files:
            raise _field_error(f'{name}.path')
        if not isinstance(sha256, str) or not _SHA256.match(sha256):
            raise _field_error(f'{name}.sha256')
        if not _is_int(size) or size < 0:
            raise _field_error(f'{name}.size')
        if not isinstance(media_type, str):
            raise _field_error(f'{name}.media_type')
        files[path] = FeedFile(path=path, sha256=sha256, size=size, media_type=media_type)
    return files


def _format_time(value):
    return value.strftime('%Y-%m-%dT%H:%M:%SZ')


def verify_manifest(manifest_bytes, minisig_bytes, *, keys=None, revoked_key_ids=None, now=None) -> Manifest:
    """Verify a feed manifest and its minisign signature; return the manifest. Raises FeedRejected (section 7).

    1. Parse the `.minisig` (four lines, base64 lengths, algorithm, key id); only `ED` is accepted.
    2. Find the key (`keys`, default `intel_feed_keys.TRUSTED_KEYS`): not revoked, and usable today.
    3. Check the signature over BLAKE2b-512 of the raw manifest bytes, then the global signature over the signature
       and the trusted comment.
    4. Only then parse the JSON and check its fields, and that the trusted comment names the same feed, sequence,
       kind and creation time.

    `now` (aware or naive UTC) is for tests; default the current time.
    """
    now = datetime.now(timezone.utc) if now is None else (
        now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc))
    if not isinstance(manifest_bytes, (bytes, bytearray)) or not manifest_bytes:
        raise FeedRejected('bad_manifest', N_('The feed package has no manifest (manifest.json).'))
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise FeedRejected('bad_manifest', N_('The feed manifest is larger than %(limit)s bytes.'),
                           limit=MAX_MANIFEST_BYTES)
    manifest_bytes = bytes(manifest_bytes)

    signature = parse_minisig(minisig_bytes)
    if signature.algorithm != SIGNATURE_ALGORITHM:
        raise FeedRejected('legacy_signature', N_('The feed manifest is signed without prehashing (minisign "Ed"); '
                                                  'only "ED" signatures are accepted.'))
    key = _usable_key(signature.key_id, keys, revoked_key_ids, now)
    _check_signature(key, manifest_bytes, signature)

    try:
        data = json.loads(manifest_bytes.decode('utf-8'), object_pairs_hook=_unique_keys,
                          parse_constant=_no_constants)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise FeedRejected('bad_manifest', N_('The feed manifest is not valid JSON.')) from None
    if not isinstance(data, dict):
        raise FeedRejected('bad_manifest', N_('The feed manifest is not valid JSON.'))
    return _checked_manifest(manifest_bytes, data, signature, now)


def _checked_manifest(raw, data, signature, now):
    version = data.get('format_version')
    if not _is_int(version):
        raise _field_error('format_version')
    if version != FORMAT_VERSION:
        raise FeedRejected('format_version', N_('Feed format version %(version)s is not supported; this version of '
                                                'the application reads format %(supported)s.'),
                           version=version, supported=FORMAT_VERSION)
    if data.get('feed') != FEED_NAME:
        raise FeedRejected('wrong_feed', N_('The manifest is not for the %(feed)s feed.'), feed=FEED_NAME)
    sequence = data.get('sequence')
    if not _is_int(sequence) or sequence < 1:
        raise _field_error('sequence')
    kind = data.get('kind')
    if kind not in KINDS:
        raise _field_error('kind')
    base_sequence = data.get('base_sequence')
    if kind == 'delta':
        if not _is_int(base_sequence) or not 1 <= base_sequence < sequence:
            raise _field_error('base_sequence')
    elif base_sequence is not None:
        raise _field_error('base_sequence')
    created_at = _timestamp(data.get('created_at'))
    if created_at is None:
        raise _field_error('created_at')
    not_after = _timestamp(data.get('not_after'))
    if not_after is None or not created_at < not_after <= created_at + MAX_MANIFEST_LIFETIME:
        raise _field_error('not_after')
    if created_at > now + CLOCK_SKEW:
        raise FeedRejected('from_future', N_('The feed manifest was created at %(created)s, later than this '
                                             "server's clock allows (%(now)s). Check the server clock."),
                           created=_format_time(created_at), now=_format_time(now))
    if now >= not_after:
        raise FeedRejected('expired', N_('The feed manifest expired at %(not_after)s (server time %(now)s).'),
                           not_after=_format_time(not_after), now=_format_time(now))
    producer = data.get('producer')
    if producer is not None and not isinstance(producer, dict):
        raise _field_error('producer')
    sections = data.get('sections')
    if not isinstance(sections, dict) or not all(isinstance(value, dict) for value in sections.values()):
        raise _field_error('sections')
    files = _files(data.get('files'))
    attribution = data.get('attribution')
    if not isinstance(attribution, str) or attribution not in files:
        raise FeedRejected('attribution', N_('The feed manifest names no attribution file, or one it does not '
                                             'list.'))
    fields = _comment_fields(signature.trusted_comment)
    for name, expected in (('feed', data['feed']), ('sequence', str(sequence)), ('kind', kind),
                           ('created', data['created_at'])):
        if fields.get(name) != expected:
            raise FeedRejected('comment_mismatch', N_('The trusted comment of the signature does not match the '
                                                      'manifest (%(field)s).'), field=name)
    return Manifest(raw=raw, data=data, key_id=signature.key_id, trusted_comment=signature.trusted_comment,
                    sequence=sequence, kind=kind, base_sequence=base_sequence, created_at=created_at,
                    not_after=not_after, sections=sections, files=files, attribution=attribution)


# ---------------------------------------------------------------------------
# Blob sources (section 1)
# ---------------------------------------------------------------------------

class BlobSource(Protocol):
    """Where a package's blobs come from.

    `open` returns a binary stream of the blob named by its SHA-256, or raises BlobMissing. The caller reads at most
    `size` + 1 bytes and checks the digest itself, so a source never has to trust or buffer a blob. INT-03's
    `HttpBlobSource` answers `GET blobs/sha256/<hex>` the same way; it may also raise BlobUnavailable from `open`, and
    its stream raises an OSError from `read` when the download breaks off.
    """

    def open(self, sha256: str, size: int) -> BinaryIO:  # pragma: no cover - protocol
        ...


class BundleBlobSource:
    """An uploaded feed bundle: a zip holding manifest.json, manifest.json.minisig and blobs/sha256/<hex>.

    The same three paths as the HTTP layout, at the zip's root. Member names are looked up exactly; nothing is
    extracted to disk by name.
    """

    def __init__(self, file):
        try:
            self._zip = zipfile.ZipFile(file)
        except (zipfile.BadZipFile, OSError, EOFError, ValueError):
            raise FeedRejected('not_a_bundle', N_('The file is not an intel feed package (a zip with manifest.json '
                                                  'and its signature).')) from None

    def close(self):
        self._zip.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _member(self, name, limit):
        """At most `limit` + 1 bytes of member `name`, or None when there is no such member."""
        try:
            info = self._zip.getinfo(name)
        except KeyError:
            return None
        try:
            with self._zip.open(info) as stream:
                return stream.read(limit + 1)
        except (zipfile.BadZipFile, zlib.error, OSError, EOFError):
            raise FeedRejected('not_a_bundle', N_('The file is not an intel feed package (a zip with manifest.json '
                                                  'and its signature).')) from None

    def manifest_and_signature(self):
        """(manifest bytes, signature bytes or None). Raises FeedRejected when there is no manifest."""
        manifest = self._member(MANIFEST_MEMBER, MAX_MANIFEST_BYTES)
        if manifest is None:
            raise FeedRejected('bad_manifest', N_('The feed package has no manifest (manifest.json).'))
        return manifest, self._member(SIGNATURE_MEMBER, MAX_SIGNATURE_BYTES)

    def open(self, sha256, size):
        try:
            info = self._zip.getinfo(BLOB_DIR + sha256)
        except KeyError:
            raise BlobMissing(sha256) from None
        return self._zip.open(info)


def verify_bundle(bundle, *, keys=None, revoked_key_ids=None, now=None) -> Manifest:
    """Read a bundle's manifest and signature and verify them (`verify_manifest`). A missing `.minisig` is a
    missing signature: the package is refused."""
    manifest, signature = bundle.manifest_and_signature()
    return verify_manifest(manifest, signature, keys=keys, revoked_key_ids=revoked_key_ids, now=now)


def _fetch_blob(blobs, feed_file):
    """The blob of `feed_file` as a temporary file at position 0, read at most size + 1 bytes and checked against
    its size and digest. Raises _SectionFailed, or BlobUnavailable naming `feed_file.path` when a download source
    could not deliver the blob; the caller closes the file."""
    try:
        stream = blobs.open(feed_file.sha256, feed_file.size)
    except BlobMissing:
        raise _SectionFailed(N_('%(path)s is not in the package.'), path=feed_file.path) from None
    except BlobUnavailable as exc:
        raise exc.for_path(feed_file.path) from None
    digest = hashlib.sha256()
    spool = tempfile.SpooledTemporaryFile(max_size=_SPOOL_BYTES)
    read = 0
    try:
        with stream:
            while read <= feed_file.size:
                chunk = stream.read(min(_CHUNK, feed_file.size + 1 - read))
                if not chunk:
                    break
                read += len(chunk)
                digest.update(chunk)
                spool.write(chunk)
    except (OSError, EOFError, zipfile.BadZipFile, zlib.error) as exc:
        spool.close()
        unavailable = getattr(exc, 'unavailable', None)
        if isinstance(unavailable, BlobUnavailable):         # a download that broke off and could not resume
            raise unavailable.for_path(feed_file.path) from None
        raise _SectionFailed(N_('%(path)s could not be read from the package.'), path=feed_file.path) from None
    if read != feed_file.size:
        spool.close()
        raise _SectionFailed(N_('%(path)s is not the size the manifest gives.'), path=feed_file.path)
    if digest.hexdigest() != feed_file.sha256:
        spool.close()
        raise _SectionFailed(N_('%(path)s does not match its digest in the manifest.'), path=feed_file.path)
    spool.seek(0)
    return spool


# ---------------------------------------------------------------------------
# Applying a package (sections 3, 4 and 9 of the plan)
# ---------------------------------------------------------------------------

@dataclass
class _Apply:
    manifest: Manifest
    blobs: BlobSource
    session: object
    uploaded_by_id: int | None
    ecosystems: frozenset        # lower-case OSV names this installation syncs
    force: bool
    last_applied: dict           # section -> its newest applied entry (the unchanged rule)
    fill_from: Manifest | None = None                   # the delta's base snapshot, when sections are filled (K20)
    fills: dict = field(default_factory=dict)           # section key -> the snapshot's entry for it (`_fill_plan`)


@dataclass(frozen=True)
class ApplyResult:
    """What one `apply_feed` did. `succeeded`/`failed` count sections, for `JobOutcome.report`. `filled_from` is the
    base snapshot the apply filled sections from (INT-03 K20), or None when it filled none."""

    apply_id: int
    sequence: int
    kind: str
    status: str
    sections: dict
    forced: bool = False
    previous_sequence: int | None = None
    rollback: bool = False
    swept: bool = False
    filled_from: int | None = None

    @property
    def succeeded(self) -> int:
        return sum(1 for entry in self.sections.values() if entry.get('status') in (APPLIED, RECORDED))

    @property
    def failed(self) -> int:
        return sum(1 for entry in self.sections.values() if entry.get('status') == SECTION_FAILED)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive(value):
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value is not None else None


def _stored(error, limit=2000):
    """(English text, {msgid, params} or None): a stored error a page can show in the viewer's language."""
    return str(error)[:limit], (error.i18n if isinstance(error, LocalizedError) else None)


def _text(value, limit=200):
    return value[:limit] if isinstance(value, str) and value else None


def _entry(status, **fields):
    return {'status': status, **{key: value for key, value in fields.items() if value is not None}}


def _failure(error, **fields):
    text, i18n = _stored(error, limit=1000)
    return _entry(SECTION_FAILED, error=text, error_i18n=i18n, **fields)


def _info(ctx, entry, kind, *, filled_from=None):
    """The entry's own facts. `sequence` is always the package being applied (the row's), also for a section filled
    from its base snapshot, which `filled_from` names (K20)."""
    records = entry.get('records')
    return {'kind': kind, 'sequence': ctx.manifest.sequence, 'source_version': _text(entry.get('source_version')),
            'as_of': _text(entry.get('as_of')), 'records': records if _is_int(records) else None,
            'filled_from': filled_from}


def _check_kind(ctx, name, entry, package=None):
    """The entry's kind, if its package (default: the one being applied) allows it for the section."""
    kind = entry.get('kind')
    allowed = _SECTION_KINDS[name]
    if (package or ctx.manifest).kind == 'snapshot' and 'full' in allowed:
        allowed = ('full',)
    if kind not in allowed:
        raise _SectionFailed(N_('The %(section)s section has kind %(kind)s, which is not allowed here.'),
                             section=name, kind=str(kind))
    return kind


def _section_files(ctx, name, entry, *, single=False, package=None):
    """The files the entry names, from its package's manifest (default: the one being applied)."""
    listed = (package or ctx.manifest).files
    paths = entry.get('files')
    if (not isinstance(paths, list) or not paths or not all(isinstance(path, str) for path in paths)
            or (single and len(paths) != 1)):
        raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
    for path in paths:
        if path not in listed:
            raise _SectionFailed(N_('The %(section)s section names %(path)s, which the manifest does not list.'),
                                 section=name, path=path)
    return [listed[path] for path in paths]


def _filled_from(ctx, key):
    """The base snapshot's sequence when section `key` (`osv/<Ecosystem>` for OSV) is filled from it in this apply
    (K20), else None."""
    return ctx.fill_from.sequence if key in ctx.fills else None


def _parts(ctx, name, entry):
    """What section `name` takes, in order, as (package, entry, kind): when it is filled (K20), its base snapshot's
    entry first, then this package's own `entry` (None when the package does not carry the section)."""
    parts = []
    if name in ctx.fills:
        parts.append((ctx.fill_from, ctx.fills[name], _check_kind(ctx, name, ctx.fills[name], ctx.fill_from)))
    if entry is not None:
        parts.append((ctx.manifest, entry, _check_kind(ctx, name, entry)))
    return parts


def _parts_files(ctx, name, parts):
    """Every file the parts name, in order: the snapshot's before the package's own."""
    return [feed_file for package, entry, _kind in parts
            for feed_file in _section_files(ctx, name, entry, package=package)]


def _digests(files):
    return [feed_file.sha256 for feed_file in files]


def _unchanged(ctx, name, files):
    """A full file whose digest is the one last applied is skipped, unless the apply is forced."""
    last = ctx.last_applied.get(name) or {}
    return not ctx.force and last.get('sha256') == _digests(files)


def _apply_kev(ctx, name, entry):
    """Always the full catalog: `ingest_kev_file` fails closed on anything less (it unlists what a file omits).
    Filled from the base snapshot (K20) only when the package carries no catalog of its own."""
    from services.vuln_intel_service import ingest_kev_file
    package, entry, kind = _parts(ctx, name, entry)[-1]
    info = _info(ctx, entry, kind, filled_from=ctx.fill_from.sequence if package is ctx.fill_from else None)
    files = _section_files(ctx, name, entry, single=True, package=package)
    if _unchanged(ctx, name, files):
        return {name: _entry(SKIPPED, reason='unchanged', sha256=_digests(files), **info)}
    with _fetch_blob(ctx.blobs, files[0]) as blob:
        result = ingest_kev_file(blob, ctx.session, mode='feed', uploaded_by_id=ctx.uploaded_by_id)
    if result.get('rejected'):
        raise _SectionFailed(N_('The KEV catalog was not applied: %(reason)s'), reason=result['rejected'])
    return {name: _entry(APPLIED, processed=result.get('processed'), updated=result.get('updated'),
                         sha256=_digests(files), **info)}


def _ingest_advisory_blobs(ctx, name, files):
    """Verify every blob of the entry first, then ingest them: a damaged file fails the entry before any is read."""
    from services.vuln_intel_service import ingest_advisory_file
    processed = deleted = 0
    with ExitStack() as stack:
        blobs = [stack.enter_context(_fetch_blob(ctx.blobs, feed_file)) for feed_file in files]
        for feed_file, blob in zip(files, blobs):
            if not zipfile.is_zipfile(blob):
                raise _SectionFailed(N_('%(path)s is not a zip archive.'), path=feed_file.path)
            blob.seek(0)
        for blob in blobs:
            result = ingest_advisory_file(blob, ctx.session, mode='feed', uploaded_by_id=ctx.uploaded_by_id)
            processed += result.get('processed', 0)
            deleted += result.get('deleted', 0)
    return processed, deleted


def _apply_osv(ctx, name, entry):
    """One result per ecosystem (`osv/<Ecosystem>`); an ecosystem this installation does not sync is skipped. An
    ecosystem filled from the base snapshot (K20) takes the snapshot's dump first and then the package's own, if the
    package carries one; `entry` is None when the package carries no OSV section and only fills one."""
    kind, ecosystems = None, {}
    if entry is not None:
        kind = _check_kind(ctx, name, entry)
        ecosystems = entry.get('ecosystems')
        if not isinstance(ecosystems, dict) or not ecosystems:
            raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
    filled = {key.split('/', 1)[1] for key in ctx.fills if key.split('/', 1)[0] == name}
    results = {}
    for ecosystem in sorted(set(ecosystems) | filled):
        key = f'{name}/{ecosystem}'
        filled_from = _filled_from(ctx, key)
        try:
            parts = []
            if filled_from is not None:
                parts.append((ctx.fill_from, ctx.fills[key],
                              _check_kind(ctx, name, ctx.fill_from.sections[name], ctx.fill_from)))
            if ecosystem in ecosystems:
                sub = ecosystems[ecosystem]
                if not isinstance(sub, dict):
                    raise _SectionFailed(N_('The %(section)s section is malformed.'), section=key)
                parts.append((ctx.manifest, sub, kind))
            info = _info(ctx, parts[-1][1], parts[-1][2], filled_from=filled_from)
            if ecosystem.lower() not in ctx.ecosystems:
                results[key] = _entry(SKIPPED, reason='not_selected', **info)
                continue
            files = _parts_files(ctx, key, parts)
            processed, deleted = _ingest_advisory_blobs(ctx, key, files)
            results[key] = _entry(APPLIED, processed=processed, withdrawn_deleted=deleted or None, sha256=_digests(files), **info)
        except LocalizedError as exc:
            own_kind = kind if ecosystem in ecosystems else _text(ctx.fill_from.sections[name].get('kind'))
            results[key] = _failure(exc, kind=own_kind, sequence=ctx.manifest.sequence, filled_from=filled_from)
        except Exception as exc:
            results[key] = _unexpected(ctx, key, exc)
    return results


def _apply_ghsa(ctx, name, entry):
    """The github-reviewed advisories of every GHSA ecosystem (K11 = A, K12), in one or more zips; when filled (K20),
    the base snapshot's zips first."""
    parts = _parts(ctx, name, entry)
    info = _info(ctx, parts[-1][1], parts[-1][2], filled_from=_filled_from(ctx, name))
    files = _parts_files(ctx, name, parts)
    processed, deleted = _ingest_advisory_blobs(ctx, name, files)
    return {name: _entry(APPLIED, processed=processed, withdrawn_deleted=deleted or None, sha256=_digests(files), **info)}


def _apply_content_index(ctx, name, entry):
    """ADV-15's package, unchanged; its inner manifest names the source (`feed:feed-<sequence>`). When filled (K20),
    the base snapshot's package goes in first."""
    from services.content_index_package_service import ingest_content_index
    parts = _parts(ctx, name, entry)
    info = _info(ctx, parts[-1][1], parts[-1][2], filled_from=_filled_from(ctx, name))
    files = _parts_files(ctx, name, parts)
    counts = {}
    with ExitStack() as stack:
        blobs = [stack.enter_context(_fetch_blob(ctx.blobs, feed_file)) for feed_file in files]
        for feed_file, blob in zip(files, blobs):
            stats = ingest_content_index(ctx.session, blob, filename=feed_file.path,
                                         uploaded_by_id=ctx.uploaded_by_id, mode='feed')
            for key, value in stats.items():
                if _is_int(value):
                    counts[key] = counts.get(key, 0) + value
                elif key == 'source':
                    counts['source'] = value
    processed = sum(counts.get(key, 0) for key in ('versions', 'paths_added', 'paths_replaced'))
    return {name: _entry(APPLIED, processed=processed, content_index=counts, sha256=_digests(files), **info)}


def _apply_package_versions(ctx, name, entry):
    """INT-09 part 3: the released versions of the packages the advisories name, one file per registry
    (`package-versions/<ecosystem>.jsonl.gz`), into `n_package_versions` as `source='feed:<sequence>'`. A package's
    list replaces the stored one; a package the file lacks keeps its row (and its age: the No-Fix check stops trusting
    a list after 7 days). Every file is fetched and checked before any is loaded. Whole in every package, so it is
    filled from the base snapshot (K20) only when a delta carries none."""
    from services.content_index_package_service import ingest_package_versions
    package, entry, kind = _parts(ctx, name, entry)[-1]
    info = _info(ctx, entry, kind, filled_from=ctx.fill_from.sequence if package is ctx.fill_from else None)
    files = _section_files(ctx, name, entry, package=package)
    ecosystems = []
    for feed_file in files:
        match = _PACKAGE_VERSIONS_FILE.match(feed_file.path)
        if match is None or match.group(1) in ecosystems:
            raise _SectionFailed(N_('%(path)s is not a package version file.'), path=feed_file.path)
        ecosystems.append(match.group(1))
    if _unchanged(ctx, name, files):
        return {name: _entry(SKIPPED, reason='unchanged', sha256=_digests(files), **info)}
    source = f'feed:{package.sequence}'
    counts, rejected = {}, 0
    with ExitStack() as stack:
        blobs = [stack.enter_context(_fetch_blob(ctx.blobs, feed_file)) for feed_file in files]
        for ecosystem, blob in zip(ecosystems, blobs):
            stats = ingest_package_versions(ctx.session, blob, ecosystem, source=source, mode='feed',
                                            uploaded_by_id=ctx.uploaded_by_id)
            counts[ecosystem] = stats['versions']
            rejected += stats['rejected']
    return {name: _entry(APPLIED, processed=sum(counts.values()), package_versions=counts,
                         rejected=rejected or None, sha256=_digests(files), **info)}


def _apply_advisory_enrichment(ctx, name, entry):
    """FEED-ENRICH-01 part 3: the advisory enrichment rows (`advisory-enrichment/*.jsonl.gz`) into
    `n_advisory_enrichment`, through the one writer an import uses too (`advisory_enrichment_service.apply_rows`), as
    `feed:<sequence>`. Every file is fetched and checked before any line is read. A part of kind `full` (a snapshot's
    file, or the base snapshot of a fill, K20) makes the apply drop the feed rows it did not write; a delta only adds
    and updates. A model's row that no person reviewed is skipped and counted (`unreviewed`), as are lines of an
    unknown kind (a newer producer's), so an older installation reads what it knows."""
    from services import advisory_enrichment_service as enrichment
    parts = _parts(ctx, name, entry)
    info = _info(ctx, parts[-1][1], parts[-1][2], filled_from=_filled_from(ctx, name))
    files = _parts_files(ctx, name, parts)
    if any(not _ENRICHMENT_FILE.match(feed_file.path) for feed_file in files):
        raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
    full = any(kind == 'full' for _package, _entry_, kind in parts)
    with ExitStack() as stack:
        blobs = [stack.enter_context(_fetch_blob(ctx.blobs, feed_file)) for feed_file in files]
        try:
            stats = enrichment.apply_streams(ctx.session, blobs, origin=f'{enrichment.FEED_ORIGIN_PREFIX}'
                                             f'{ctx.manifest.sequence}', replace='feed' if full else None)
        except enrichment.EnrichmentFileError as exc:
            ctx.session.rollback()
            raise _SectionFailed(N_('The advisory enrichment section was not applied: %(reason)s'),
                                 reason=str(exc)) from None
    ctx.session.commit()
    skipped = stats['skipped']
    return {name: _entry(APPLIED, processed=stats['written'], lines=stats['lines'],
                         skipped_lines=sum(skipped.values()) or None, skipped=dict(sorted(skipped.items())) or None,
                         dropped=stats['dropped'] or None, enrichment_kinds=dict(sorted(stats['kinds'].items())) or None,
                         sha256=_digests(files), **info)}


def _looks_like_epss(data):
    """FIRST's scores file, plain or gzipped: optional `#` lines, then a `cve,epss,...` header."""
    head = data[:65536]
    if data[:2] == b'\x1f\x8b':
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as unpacked:
                head = unpacked.read(65536)
        except (OSError, EOFError, zlib.error):
            return False
    for line in head.decode('utf-8', errors='replace').splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            return line.lower().replace(' ', '').startswith('cve,epss')
    return False


def _apply_epss(ctx, name, entry):
    """FIRST's full daily file in every package (K10 = B), applied as a manual upload would be. Filled from the base
    snapshot (K20) only when the package carries no file of its own."""
    from services.vuln_intel_service import ingest_epss_file
    package, entry, kind = _parts(ctx, name, entry)[-1]
    info = _info(ctx, entry, kind, filled_from=ctx.fill_from.sequence if package is ctx.fill_from else None)
    files = _section_files(ctx, name, entry, single=True, package=package)
    if _unchanged(ctx, name, files):
        return {name: _entry(SKIPPED, reason='unchanged', sha256=_digests(files), **info)}
    with _fetch_blob(ctx.blobs, files[0]) as blob:
        data = blob.read()
    if not _looks_like_epss(data):
        raise _SectionFailed(N_('%(path)s is not an EPSS scores file.'), path=files[0].path)
    result = ingest_epss_file(data, ctx.session, mode='feed', uploaded_by_id=ctx.uploaded_by_id)
    return {name: _entry(APPLIED, processed=result.get('processed'), updated=result.get('updated'),
                         sha256=_digests(files), **info)}


def _apply_nvd_cve(ctx, name, entry):
    """CPE-02 part 13: NVD's reduced CVE records and the CNA's packages, replaced per CVE (`ingest_feed_file`). When
    filled (K20), the base snapshot's file goes in first, then the package's own. Every blob is fetched and checked
    before any is read; the rows the feed wrote are marked current at the end, changed or not.

    CPE-02-F4: every line also feeds the product map (`nvd_product_map`), dated with its part's `as_of`. After a part of
    kind `full` (a snapshot's file, or the base snapshot of a fill) the map drops the feed rows no snapshot of this
    sequence wrote: CVEs NVD no longer ties to an application product. A delta never drops anything."""
    from services import nvd_cve_service as nvd
    from services import nvd_product_map
    parts = _parts(ctx, name, entry)
    info = _info(ctx, parts[-1][1], parts[-1][2], filled_from=_filled_from(ctx, name))
    files = _parts_files(ctx, name, parts)
    dates = [_timestamp(part_entry.get('as_of')) for package, part_entry, _kind in parts
             for _file in _section_files(ctx, name, part_entry, package=package)]
    full = any(kind == 'full' for _package, _entry_, kind in parts)
    source = f'{nvd.FEED_PREFIX}{ctx.manifest.sequence}'
    totals = {'lines': 0, 'skipped_lines': 0, 'matched': 0, 'written': 0, 'map_cves': 0, 'map_pairs': 0}
    in_scope = 0
    with ExitStack() as stack:
        blobs = [stack.enter_context(_fetch_blob(ctx.blobs, feed_file)) for feed_file in files]
        for blob, as_of in zip(blobs, dates):
            try:
                stats = nvd.ingest_feed_file(blob, ctx.session, source=source, mode='feed',
                                             uploaded_by_id=ctx.uploaded_by_id,
                                             as_of=as_of.replace(tzinfo=None) if as_of else None)
            except nvd.NvdFeedError as exc:
                raise _SectionFailed(N_('The NVD section was not applied: %(reason)s'), reason=str(exc)) from None
            in_scope = stats['in_scope']
            for key in totals:
                totals[key] += stats[key]
    dropped = nvd_product_map.finish_snapshot(ctx.session, source=source) if full else 0
    checked = nvd.mark_feed_checked(ctx.session)
    ctx.session.commit()
    return {name: _entry(APPLIED, processed=totals['written'], in_scope=in_scope, matched=totals['matched'],
                         skipped_lines=totals['skipped_lines'] or None, checked=checked, sha256=_digests(files),
                         products_mapped=totals['map_cves'], map_pairs=totals['map_pairs'],
                         map_dropped=dropped or None, **info)}


def _apply_release_digest(ctx, name, entry):
    """CPE-02 part 13: the Maven releases the CPE check compares, written to `n_artifact_release_digest` through the
    sweep's own writer (`cpe_artifact_service.ingest_feed_file`). A release this installation already holds is kept; a
    package's version list is replaced when the feed's is newer. When filled (K20), the base snapshot's file goes in
    first, then the package's own."""
    from services import cpe_artifact_service as artifacts
    parts = _parts(ctx, name, entry)
    info = _info(ctx, parts[-1][1], parts[-1][2], filled_from=_filled_from(ctx, name))
    files = _parts_files(ctx, name, parts)
    totals = {'lines': 0, 'skipped_lines': 0, 'written': 0, 'kept': 0, 'other_ecosystems': 0}
    with ExitStack() as stack:
        blobs = [stack.enter_context(_fetch_blob(ctx.blobs, feed_file)) for feed_file in files]
        for blob in blobs:
            try:
                stats = artifacts.ingest_feed_file(blob, ctx.session, source=f'{artifacts.FEED_PREFIX}{ctx.manifest.sequence}')
            except artifacts.ReleaseFeedError as exc:
                ctx.session.rollback()
                raise _SectionFailed(N_('The release digest section was not applied: %(reason)s'),
                                     reason=str(exc)) from None
            for key in totals:
                totals[key] += stats[key]
    return {name: _entry(APPLIED, processed=totals['written'], kept=totals['kept'] or None,
                         skipped_lines=totals['skipped_lines'] or None,
                         other_ecosystems=totals['other_ecosystems'] or None, sha256=_digests(files), **info)}


def _oci_reference(part):
    if not isinstance(part, dict):
        return None
    repository, tag, digest, created = (part.get('repository'), part.get('tag'), part.get('digest'),
                                        part.get('created'))
    if not (isinstance(repository, str) and repository and isinstance(tag, str) and tag
            and isinstance(digest, str) and _OCI_DIGEST.match(digest) and _timestamp(created)):
        return None
    return {'repository': repository[:500], 'tag': tag[:100], 'digest': digest, 'created': created}


def _layout_ecosystem(target):
    """The ecosystem a layout path (`osv/osv-scalibr/<Ecosystem>/all.zip`) names, or None."""
    parts = target.split('/')
    return parts[-2] if len(parts) >= 3 and parts[-1] == 'all.zip' else None


def _base_dump_dates(session, base_sequence):
    """{ecosystem: date text} the applied base snapshot `base_sequence` recorded for its dumps (INT-02-F6), or {}
    (an older record has none)."""
    from models.native import NativeIntelFeedApply
    rows = (session.query(NativeIntelFeedApply.sections)
            .filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)),
                    NativeIntelFeedApply.sequence == base_sequence)
            .order_by(NativeIntelFeedApply.id.desc()).limit(STATE_HISTORY_ROWS).all())
    for (sections,) in rows:
        recorded = sections.get('osv-scanner') if isinstance(sections, dict) else None
        dumps = recorded.get('dumps') if isinstance(recorded, dict) else None
        if isinstance(dumps, dict) and dumps:
            return dumps
    return {}


def _scanner_dump_dates(ctx, layout, package_as_of):
    """{ecosystem: RFC 3339 text}: the date of each OSV dump a volume filled from this package holds (INT-02-F6), so
    readiness can tell one stale ecosystem from a fresh one. A snapshot dates a dump by its own `osv.ecosystems.<Eco>.as_of`
    (the newest advisory it holds), else by the package's `osv-scanner.as_of`. A delta points at its base's dumps: each is
    dated by what the base recorded, and as new as the delta's own date for that ecosystem once its records are merged
    (`export_scanner_db.py --delta`). A dump with no known date is left out, and an empty result is not stored."""
    osv = ctx.manifest.sections.get('osv')
    own = osv.get('ecosystems') if isinstance(osv, dict) else None
    own = own if isinstance(own, dict) else {}

    def stamp(ecosystem):
        found = own.get(ecosystem)
        value = found.get('as_of') if isinstance(found, dict) else None
        return value if isinstance(value, str) and _timestamp(value) is not None else None

    base = _base_dump_dates(ctx.session, ctx.manifest.base_sequence) if ctx.manifest.kind == 'delta' else {}
    dumps = {}
    for target in layout:
        ecosystem = _layout_ecosystem(target)
        if not ecosystem:
            continue
        if ctx.manifest.kind == 'delta':
            held = base.get(ecosystem)
            if not isinstance(held, str) or _timestamp(held) is None:
                continue
            merged = stamp(ecosystem)
            dumps[ecosystem] = merged if merged and _timestamp(merged) > _timestamp(held) else held
        else:
            value = stamp(ecosystem) or package_as_of
            if value:
                dumps[ecosystem] = value
    return dict(sorted(dumps.items()))


def _note_scanner_refs(ctx, name, entry):
    """`osv-scanner` and `trivy-db` carry no data to ingest: record what they point at, for readiness and the
    scanner database export (section 12)."""
    kind = _check_kind(ctx, name, entry)
    if name == 'osv-scanner':
        layout = entry.get('layout')
        if not isinstance(layout, dict) or not layout:
            raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
        digests = {}
        for target, source in sorted(layout.items()):
            if not _logical_path(target) or not isinstance(source, str):
                raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
            if source not in ctx.manifest.files:
                raise _SectionFailed(N_('The %(section)s section names %(path)s, which the manifest does not '
                                        'list.'), section=name, path=source)
            digests[target] = ctx.manifest.files[source].sha256
        # `as_of` is optional and informational: the newest date among the dumps the layout points at. Readiness
        # compares it with the last scan's database; a value that is not an RFC 3339 time is not kept.
        as_of = entry.get('as_of') if _timestamp(entry.get('as_of')) is not None else None
        return {name: _entry(RECORDED, kind=kind, sequence=ctx.manifest.sequence, as_of=as_of,
                             layout=dict(sorted(layout.items())), digests=digests,
                             dumps=_scanner_dump_dates(ctx, layout, as_of) or None)}
    database = _oci_reference(entry)
    java = _oci_reference(entry.get('java')) if entry.get('java') is not None else None
    if database is None or (entry.get('java') is not None and java is None):
        raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
    return {name: _entry(RECORDED, kind=kind, sequence=ctx.manifest.sequence, db=database, java=java)}


def _note_depcheck_data(ctx, name, entry):
    """`nvd-datafeed`, `retirejs` and `dc-suppressions` (INT-09 part 9) are Dependency-Check's data. Nothing is ingested:
    the scanner reads the files from the scanner database volume, which `export_scanner_db.py --depcheck` fills from the
    package. The application records the section as `osv-scanner` is recorded: its kind, `as_of`, and the files with
    their SHA-256 (`files`: logical path -> digest), so a later readiness row can say how fresh the volume's data
    should be. The files must be listed in the manifest and lie under the section's own directory."""
    kind = _check_kind(ctx, name, entry)
    files = _section_files(ctx, name, entry)
    root = _DEPCHECK_ROOTS[name]
    if len(files) > MAX_DEPCHECK_FILES or any(not file.path.startswith(root) for file in files):
        raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
    as_of = entry.get('as_of') if _timestamp(entry.get('as_of')) is not None else None
    records = entry.get('records')
    return {name: _entry(RECORDED, kind=kind, sequence=ctx.manifest.sequence, as_of=as_of,
                         source_version=_text(entry.get('source_version')),
                         records=records if _is_int(records) else None,
                         files={file.path: file.sha256 for file in sorted(files, key=lambda file: file.path)})}


def _note_runner_image(ctx, name, entry):
    """`runner-image` (INT-09 part 7) carries no data either: it records the image the feed offers, `{repository, tag,
    digest, created, notes}`. Recording it changes nothing the scans use: `MANUAL_SCAN_AGENT_IMAGE` and its digest
    change only when an administrator approves the offer (`runner_image_offer_service`). The repository must be a
    path on the feed's OCI front: a host in it (`ghcr.io/...`) would send the pull to another address, so the section
    is refused."""
    kind = _check_kind(ctx, name, entry)
    image = _oci_reference(entry)
    notes = entry.get('notes')
    if (image is None or not _OCI_REPOSITORY.match(image['repository'])
            or ('/' in image['repository'] and '.' in image['repository'].split('/', 1)[0])
            or not _OCI_TAG.match(image['tag'])
            or (notes is not None and not (isinstance(notes, str) and len(notes) <= MAX_RUNNER_IMAGE_NOTES))):
        raise _SectionFailed(N_('The %(section)s section is malformed.'), section=name)
    fields = {'notes': notes} if notes else {}
    return {name: _entry(RECORDED, kind=kind, sequence=ctx.manifest.sequence, image=image, **fields)}


_HANDLERS = {
    'kev': _apply_kev,
    'osv': _apply_osv,
    'ghsa': _apply_ghsa,
    'content-index': _apply_content_index,
    'package-versions': _apply_package_versions,
    'advisory-enrichment': _apply_advisory_enrichment,
    'epss': _apply_epss,
    'nvd-cve': _apply_nvd_cve,
    'release-digest': _apply_release_digest,
    'osv-scanner': _note_scanner_refs,
    'trivy-db': _note_scanner_refs,
    'nvd-datafeed': _note_depcheck_data,
    'retirejs': _note_depcheck_data,
    'dc-suppressions': _note_depcheck_data,
    'runner-image': _note_runner_image,
}


def _unexpected(ctx, name, exc):
    """An exception no handler expected: the section fails with a reference; the text stays in the log (SEC-10)."""
    try:
        ctx.session.rollback()
    except Exception:
        logger.warning('[INTEL-FEED] rollback after a failed section did not complete', exc_info=True)
    reference = log_internal_error(f'INTEL_FEED {name}', exc)
    return _failure(_SectionFailed(N_('The %(section)s section failed unexpectedly (reference %(reference)s).'),
                                   section=name, reference=reference), sequence=ctx.manifest.sequence,
                    filled_from=_filled_from(ctx, name))


def _run_section(ctx, name, entry):
    """One section of the package (`entry`), or, with `entry` None, one it does not carry and only fills (K20)."""
    handler = _HANDLERS.get(name)
    if handler is None:
        logger.warning('[INTEL-FEED] package %s: unknown section %r skipped', ctx.manifest.sequence, name)
        return {name: _entry(SKIPPED, reason='unknown_section', sequence=ctx.manifest.sequence)}
    try:
        return handler(ctx, name, entry)
    except LocalizedError as exc:
        own = entry if entry is not None else ctx.fills.get(name) or {}
        return {name: _failure(exc, kind=_text(own.get('kind')), sequence=ctx.manifest.sequence,
                               filled_from=_filled_from(ctx, name))}
    except Exception as exc:
        return {name: _unexpected(ctx, name, exc)}


def _ordered_sections(sections):
    known = [name for name in SECTION_ORDER if name in sections]
    return known + sorted(name for name in sections if name not in SECTION_ORDER)


def _run_advisory_sweeps(session):
    """What the daily advisory job runs after its ingest (app.py, `advisory_intel_fetch_job`), in the same order.

    Each sweep keeps its own daily claim: on a day it has already run it skips, and the next day's run reads the new
    rows. A sweep's failure is logged; the sections are already applied.
    """
    from services.advisory_content_service import run_advisory_content_sweep
    from services.advisory_verdict_service import run_advisory_verdict_sweep
    for label, sweep in (('verdict', run_advisory_verdict_sweep), ('content', run_advisory_content_sweep)):
        try:
            sweep()
        except Exception:
            logger.exception('[INTEL-FEED] advisory %s sweep after the feed apply failed', label)
            session.rollback()


def _run_cpe_sweep(session):
    """What the nightly chain's step 5 runs (CPE-02 part 7), after a feed apply that changed the NVD records: the CPE
    check over the findings in its scope. It returns at once while CPE_CHECK_ENABLED is off, takes today's claim
    otherwise (so the chain's own step skips), and keeps its own `job_run`. A failure is logged; the sections are
    already applied."""
    from flask import current_app
    try:
        from services.cpe_check_service import run_cpe_check_sweep
        run_cpe_check_sweep(current_app._get_current_object())
    except Exception:
        logger.exception('[INTEL-FEED] the CPE check sweep after the feed apply failed')
        session.rollback()


def _apply_sections(ctx, apply_id):
    from models.native import NativeIntelFeedApply
    results = {}
    swept = False

    def sweep_if_due():
        nonlocal swept
        if swept:
            return
        advisory_applied = any(entry.get('status') == APPLIED and name.split('/', 1)[0] in _ADVISORY_SECTIONS
                               for name, entry in results.items())
        if advisory_applied:
            _run_advisory_sweeps(ctx.session)
            swept = True

    # The package's sections, and those it does not carry but fills from its base snapshot (K20), in one order.
    names = set(ctx.manifest.sections) | {key.split('/', 1)[0] for key in ctx.fills}
    for name in _ordered_sections(names):
        if name not in _ADVISORY_SECTIONS and name != 'kev':
            sweep_if_due()
        # Nothing is pending here: end the transaction earlier reads began, so that no transaction stays open while
        # the section waits for its blobs (a download fetches them over the network, INT-03).
        ctx.session.commit()
        results.update(_run_section(ctx, name, ctx.manifest.sections.get(name)))
        # Progress on the row as each section finishes, so the card shows it and a pod that dies leaves a trace.
        row = ctx.session.get(NativeIntelFeedApply, apply_id)
        row.sections = dict(results)
        ctx.session.commit()
    sweep_if_due()
    # The CPE check reads the advisory verdicts the sweeps above write, so it runs last.
    if any(entry.get('status') == APPLIED and name.split('/', 1)[0] in _CPE_SECTIONS
           and (name != 'release-digest' or entry.get('processed'))
           for name, entry in results.items()):
        _run_cpe_sweep(ctx.session)
    return results, swept


def _run_status(results):
    statuses = [entry.get('status') for entry in results.values()]
    if SECTION_FAILED not in statuses:
        return SUCCESS
    return PARTIAL if APPLIED in statuses else FAILED


def _summary_error(results):
    failed = [name for name, entry in results.items() if entry.get('status') == SECTION_FAILED]
    if not failed:
        return None, None
    return _stored(_StoredMessage(N_('Sections that failed: %(names)s (%(failed)s of %(total)s).'),
                                  names=', '.join(failed), failed=len(failed), total=len(results)))


def _selected_ecosystems(ecosystems):
    if ecosystems is None:
        from services.settings_service import SettingsService
        from services.vuln_intel_service import DEFAULT_ADVISORY_ECOSYSTEMS
        configured = SettingsService().get('VULN_INTEL_ADVISORY_ECOSYSTEMS')
        ecosystems = configured.split(',') if isinstance(configured, str) and configured.strip() \
            else DEFAULT_ADVISORY_ECOSYSTEMS
    return frozenset(value.strip().lower() for value in ecosystems if isinstance(value, str) and value.strip())


def _recent_rows(session, *, applied_only=False):
    from models.native import NativeIntelFeedApply
    query = session.query(NativeIntelFeedApply)
    if applied_only:
        query = query.filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)))
    return query.order_by(NativeIntelFeedApply.id.desc()).limit(STATE_HISTORY_ROWS).all()


def _current_row(session):
    """The applied state: the newest run that applied something (`success` or `partial`). Asked directly, not from
    a window of recent rows: a long run of refusals must not hide the applied package from the order rules."""
    from models.native import NativeIntelFeedApply
    return (session.query(NativeIntelFeedApply)
            .filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)))
            .order_by(NativeIntelFeedApply.id.desc()).first())


def _last_applied(session):
    """Each section's newest applied entry, for the unchanged rule."""
    last = {}
    for row in _recent_rows(session, applied_only=True):
        for name, entry in (row.sections or {}).items():
            if isinstance(entry, dict) and entry.get('status') == APPLIED and name not in last:
                last[name] = entry
    return last


# -- K20: filling a section the applied snapshot carries but this installation lacks (INT-03 part 8) --------------

def _holds_whole(entry, snapshot_sequence):
    """Whether a section entry of a run at or after snapshot `snapshot_sequence` left the section whole: it applied a
    full file (a snapshot's, the KEV catalog or EPSS file every package carries, a delta's `full` dump), found that
    file unchanged, or was filled from a snapshot at or after it. A delta's own `delta` entry adds only what changed
    since its base: on a section whose snapshot part is missing it does not make the section whole."""
    if not isinstance(entry, dict):
        return False
    status = entry.get('status')
    if status != APPLIED and not (status == SKIPPED and entry.get('reason') == 'unchanged'):
        return False
    filled_from = entry.get('filled_from')
    return entry.get('kind') == 'full' or (_is_int(filled_from) and filled_from >= snapshot_sequence)


def _whole_sections(session, snapshot_sequence):
    """The section keys (`osv/<Ecosystem>` for OSV) this installation holds whole as of snapshot `snapshot_sequence`,
    from the runs that applied a package at or after it (`_holds_whole`)."""
    from models.native import NativeIntelFeedApply
    rows = (session.query(NativeIntelFeedApply.sections)
            .filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)),
                    NativeIntelFeedApply.sequence >= snapshot_sequence)
            .order_by(NativeIntelFeedApply.id.desc()).limit(STATE_HISTORY_ROWS).all())
    whole = set()
    for (sections,) in rows:
        if isinstance(sections, dict):
            whole.update(name for name, entry in sections.items() if _holds_whole(entry, snapshot_sequence))
    return whole


def _fill_plan(snapshot_sections, delta_sections, whole, ecosystems):
    """K20: {section key: the base snapshot's entry} for each section a delta's apply fills first -- every data section
    (FILLED_SECTIONS; OSV per ecosystem) the snapshot carries, that this installation applies (an OSV ecosystem it
    syncs), that it does not hold whole (`whole`), and that the delta does not carry in full itself: a `full` entry
    of its own restores the section anyway, and KEV and EPSS, which have no delta kind, are filled only when the
    delta carries none. In the order the sections are applied."""
    fills = {}
    for name in _ordered_sections(snapshot_sections):
        entry = snapshot_sections[name]
        if name not in FILLED_SECTIONS or not isinstance(entry, dict):
            continue
        own = delta_sections.get(name) if isinstance(delta_sections.get(name), dict) else None
        if name != 'osv':
            carried_in_full = own is not None and (own.get('kind') == 'full' or 'delta' not in _SECTION_KINDS[name])
            if name not in whole and not carried_in_full:
                fills[name] = entry
            continue
        subs = entry.get('ecosystems')
        if not isinstance(subs, dict):
            continue
        own_subs = own.get('ecosystems') if own is not None and isinstance(own.get('ecosystems'), dict) else {}
        own_full = own is not None and own.get('kind') == 'full'
        for ecosystem in sorted(subs):
            key = f'{name}/{ecosystem}'
            if (isinstance(subs[ecosystem], dict) and ecosystem.lower() in ecosystems and key not in whole
                    and not (own_full and ecosystem in own_subs)):
                fills[key] = subs[ecosystem]
    return fills


def _applied_snapshot_manifest(session, sequence):
    """The manifest the newest run that applied snapshot `sequence` stored, or None."""
    from models.native import NativeIntelFeedApply
    row = (session.query(NativeIntelFeedApply.manifest)
           .filter(NativeIntelFeedApply.kind == 'snapshot', NativeIntelFeedApply.sequence == sequence,
                   NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)))
           .order_by(NativeIntelFeedApply.id.desc()).first())
    return row[0] if row is not None else None


def fill_needed(session, manifest, *, ecosystems=None) -> bool:
    """K20: whether applying delta `manifest` now would fill a section from its base snapshot (`apply_feed(...,
    fill_from=)`), judged from the base's own record: the manifest the snapshot's apply stored says which sections
    it carries. The download asks this before it fetches the base's manifest again, so a day with nothing missing
    costs no request; `apply_feed` decides again from the verified manifest. False for a snapshot, or when the base
    was never applied here. `ecosystems` defaults to the installation's `VULN_INTEL_ADVISORY_ECOSYSTEMS`."""
    if manifest.kind != 'delta':
        return False
    stored = _applied_snapshot_manifest(session, manifest.base_sequence)
    sections = stored.get('sections') if isinstance(stored, dict) else None
    if not isinstance(sections, dict):
        return False
    return bool(_fill_plan(sections, manifest.sections, _whole_sections(session, manifest.base_sequence),
                           _selected_ecosystems(ecosystems)))


def _check_order(manifest, current, force):
    """Section 4: never backwards without `force`; a delta only on top of its own snapshot."""
    if current is not None and manifest.sequence <= (current.sequence or 0) and not force:
        raise FeedRejected('not_newer', N_('Package %(sequence)s is not newer than the applied package '
                                           '%(applied)s.'), sequence=manifest.sequence, applied=current.sequence)
    if manifest.kind == 'delta':
        applied_snapshot = None
        if current is not None:
            applied_snapshot = current.sequence if current.kind == 'snapshot' else current.base_sequence
        if applied_snapshot != manifest.base_sequence:
            raise FeedRejected('snapshot_needed', N_('This delta builds on snapshot %(base)s, which is not the applied '
                                                     'snapshot. Apply snapshot %(base)s first.'),
                               base=manifest.base_sequence)


def _required_attribution(manifest):
    """Every data section needs an attribution entry; `osv` needs one per ecosystem (`osv/<Ecosystem>`),
    `package-versions` one per registry (`package-versions/<ecosystem>`), and `osv-scanner` none of its own (it
    points at the `osv` blobs). Unknown sections are not applied, so not checked."""
    required = []
    for name, entry in manifest.sections.items():
        if name == 'osv':
            ecosystems = entry.get('ecosystems')
            if isinstance(ecosystems, dict):     # a malformed one fails its own section when applied
                required.extend(f'osv/{ecosystem}' for ecosystem in sorted(ecosystems))
        elif name == 'package-versions':
            # One entry per registry file, as OSV has one per ecosystem; a malformed one fails its own section.
            files = entry.get('files')
            if isinstance(files, list):
                for path in files:
                    match = _PACKAGE_VERSIONS_FILE.match(path) if isinstance(path, str) else None
                    if match:
                        required.append(f'package-versions/{match.group(1)}')
        elif name in _SECTION_KINDS and name != 'osv-scanner':
            required.append(name)
    return required


def _read_attribution(manifest, blobs):
    """The package's attribution.json, checked before anything is applied (K20: missing = refused)."""
    feed_file = manifest.files[manifest.attribution]
    if feed_file.size > MAX_ATTRIBUTION_BYTES:
        raise FeedRejected('attribution', N_('The attribution file is missing, damaged or not JSON.'))
    try:
        with _fetch_blob(blobs, feed_file) as blob:
            data = json.loads(blob.read().decode('utf-8'))
    except (_SectionFailed, UnicodeDecodeError, ValueError):
        raise FeedRejected('attribution', N_('The attribution file is missing, damaged or not JSON.')) from None
    sources = data.get('sources') if isinstance(data, dict) else None
    if not isinstance(sources, list):
        raise FeedRejected('attribution', N_('The attribution file is missing, damaged or not JSON.'))
    covered = {source.get('section') for source in sources
               if isinstance(source, dict) and isinstance(source.get('name'), str) and source['name'].strip()
               and isinstance(source.get('license'), str) and source['license'].strip()}
    for section in _required_attribution(manifest):
        if section not in covered:
            raise FeedRejected('attribution', N_('The attribution file has no entry for the %(section)s section.'),
                               section=section)
    return data


@contextmanager
def advisory_lock(session, name, busy):
    """Hold the advisory lock `name` (`pg_try_advisory_lock`, keyed by schema and `name`) for the whole block, on one
    connection of its own; raise `busy` (an exception instance) when another process has it.

    Session-level, so the commits the block makes do not drop it; taken and released on the same pinned connection
    (the lesson of `run_migrations`). Its transaction is committed at once, so the connection idles outside a
    transaction instead of holding one open for the length of the block. The apply lock (`_apply_lock`) and INT-03's
    download lock are both this, under their own names, so one never waits on the other.
    """
    from sqlalchemy import text
    bind = session.get_bind()
    engine = getattr(bind, 'engine', bind)
    connection = engine.connect()
    held = False
    try:
        held = bool(connection.execute(text(_LOCK_SQL.format(function='pg_try_advisory_lock')),
                                       {'name': name}).scalar())
        connection.commit()
        if not held:
            raise busy
        yield
    finally:
        released = not held
        if held:
            try:
                released = bool(connection.execute(text(_LOCK_SQL.format(function='pg_advisory_unlock')),
                                                   {'name': name}).scalar())
                connection.commit()
            except Exception:
                logger.warning('[INTEL-FEED] could not release the %s lock', name, exc_info=True)
        if not released:
            # Never return a connection that may still hold the lock to the pool: closing it for good makes the
            # server drop the lock.
            connection.invalidate()
        connection.close()


def _apply_lock(session):
    """The apply lock (LOCK_NAME) for the whole apply. Raises FeedBusy when another apply has it."""
    return advisory_lock(session, LOCK_NAME, FeedBusy(N_('Another intel feed package is being applied. Try again '
                                                         'when it has finished.')))


def _close_interrupted(session):
    """Rows still `running` while this apply holds the lock belong to a process that died; close them `failed`."""
    from models.native import NativeIntelFeedApply
    rows = session.query(NativeIntelFeedApply).filter(NativeIntelFeedApply.status == RUNNING).all()
    for row in rows:
        row.status, row.finished_at = FAILED, _now()
        row.error, row.error_i18n = _stored(_StoredMessage(N_('The apply stopped before it finished (the process '
                                                              'ended).')))
        logger.warning('[INTEL-FEED] closed interrupted apply %s (package %s)', row.id, row.sequence)
    if rows:
        session.commit()


def _audit(action, *, sequence, detail, actor):
    from utils.audit import log_action
    log_action(action, target_type='intel_feed', target_id=sequence, detail=detail, actor=actor)


def _default_actor(actor):
    if actor is not None:
        return actor
    from utils.audit import system_actor
    return system_actor(JOB_NAME)


def record_rejection(session, error, *, source, actor=None, manifest=None, key_id=None, forced=False,
                     uploaded_by_id=None):
    """Record a refused package: a `failed` row (the card's "last failed attempt") and an `intel_feed_rejected`
    audit entry. `apply_feed` calls it for what it refuses; a caller calls it for a `verify_manifest` refusal, which
    has no trusted manifest (pass the signature's `key_id` when it parsed). Only a FeedRejected: its text is written
    for people, and another exception's text must not reach the card (SEC-10)."""
    from models.native import NativeIntelFeedApply
    if not isinstance(error, FeedRejected):
        raise TypeError('record_rejection records a FeedRejected')
    if source not in SOURCES:
        raise ValueError(f'unknown feed source {source!r}')
    now = _now()
    row = NativeIntelFeedApply(source=source, status=FAILED, forced=bool(forced), started_at=now, finished_at=now,
                               uploaded_by_id=uploaded_by_id, key_id=(manifest.key_id if manifest else key_id))
    if manifest is not None:
        row.sequence, row.kind, row.base_sequence = manifest.sequence, manifest.kind, manifest.base_sequence
        row.created_at, row.not_after = _naive(manifest.created_at), _naive(manifest.not_after)
        row.manifest = manifest.data
    row.error, row.error_i18n = _stored(error)
    session.add(row)
    session.commit()
    reason = error.reason
    what = f'package {manifest.sequence}' if manifest is not None else 'package'
    _audit('intel_feed_rejected', sequence=manifest.sequence if manifest else None, actor=_default_actor(actor),
           detail=f'Intel feed {what} refused ({source}{", forced" if forced else ""}): {reason}: {error}')
    return row


def apply_feed(manifest, blobs, session, *, source, actor=None, ecosystems=None, force=False,
               uploaded_by_id=None, fill_from=None) -> ApplyResult:
    """Apply a verified package, section by section, through today's ingest functions (`mode='feed'`).

    - One apply at a time across every pod (`_apply_lock`); FeedBusy otherwise, with nothing recorded.
    - Refused, with a `failed` row and an `intel_feed_rejected` audit entry (FeedRejected): a package not newer than
      the applied one unless `force` (the upload form's "allow older", section 11 of the plan; a download is never
      forced); a delta whose base is not the applied snapshot; an attribution file that is missing or lacks a
      section.
    - Otherwise every section runs, in `SECTION_ORDER`; a failed section does not stop the others (`partial`). The
      advisory sweeps run after the advisory sections. Audited as `intel_feed_applied` (`success` or `partial`),
      `intel_feed_rollback` (a forced package older than the applied one) or `intel_feed_failed` (nothing applied).
    - A download source that cannot deliver the attribution file raises BlobUnavailable before any row is written:
      nothing is recorded, since nothing about the package was wrong; the download run records it (INT-03).
    - `fill_from` (INT-03 K20; the download passes it) is the verified manifest of a delta's base snapshot, which the
      order rules make the applied snapshot. Every section `_fill_plan` finds missing -- carried by the snapshot,
      applied here, not held whole since the snapshot, not carried in full by the delta -- takes the snapshot's
      file(s) first and then the delta's own, as one section of this run's single row, its entry marked
      `filled_from: <snapshot sequence>`; a section the delta does not carry is filled alone. Its blobs are fetched and
      checked before either is ingested, so a fill that fails fails the whole section, which the next delta's apply
      fills again. `blobs` must deliver the snapshot's blobs too (a download source does: blobs are content-addressed).

    `ecosystems` defaults to the installation's `VULN_INTEL_ADVISORY_ECOSYSTEMS`; `actor` to the system actor
    `intel_feed_apply`. The session is committed as the ingest goes: call with no pending work of your own. It is also
    committed before the attribution file and each section are read, so no transaction is open while a download
    waits on the network.
    """
    from models.native import NativeIntelFeedApply
    if source not in SOURCES:
        raise ValueError(f'unknown feed source {source!r}')
    if force and source != 'upload':
        raise ValueError('only an uploaded package may be forced; the download never goes backwards')
    if fill_from is not None and not (manifest.kind == 'delta' and fill_from.kind == 'snapshot'
                                      and fill_from.sequence == manifest.base_sequence):
        raise ValueError('fill_from is the base snapshot of the delta being applied')
    actor = _default_actor(actor)
    with _apply_lock(session):
        _close_interrupted(session)
        # PROD-05-F: the manifest is verified (every caller verifies first), so its `created_at` is signed time, kept for
        # the licence's clock check whatever the apply does with the package. Only while SECOPS_LICENCE_REQUIRED is set.
        from services import licence_service
        licence_service.note_trusted_time(manifest.created_at, session=session)
        current = _current_row(session)
        previous_sequence = current.sequence if current is not None else None
        try:
            _check_order(manifest, current, force)
            session.commit()        # end the reads' transaction: the attribution file may come over the network
            attribution = _read_attribution(manifest, blobs)
        except FeedRejected as exc:
            record_rejection(session, exc, source=source, actor=actor, manifest=manifest, forced=force,
                             uploaded_by_id=uploaded_by_id)
            raise
        row = NativeIntelFeedApply(
            sequence=manifest.sequence, kind=manifest.kind, base_sequence=manifest.base_sequence,
            created_at=_naive(manifest.created_at), not_after=_naive(manifest.not_after), key_id=manifest.key_id,
            source=source, forced=bool(force), started_at=_now(), status=RUNNING, sections={},
            manifest=manifest.data, attribution=attribution, uploaded_by_id=uploaded_by_id)
        session.add(row)
        session.commit()
        apply_id = row.id
        try:
            selected = _selected_ecosystems(ecosystems)
            fills = (_fill_plan(fill_from.sections, manifest.sections,
                                _whole_sections(session, fill_from.sequence), selected)
                     if fill_from is not None else {})
            ctx = _Apply(manifest=manifest, blobs=blobs, session=session, uploaded_by_id=uploaded_by_id,
                         ecosystems=selected, force=bool(force), last_applied=_last_applied(session),
                         fill_from=fill_from if fills else None, fills=fills)
            results, swept = _apply_sections(ctx, apply_id)
            status = _run_status(results)
            row = session.get(NativeIntelFeedApply, apply_id)
            row.sections, row.status, row.finished_at = dict(results), status, _now()
            row.error, row.error_i18n = _summary_error(results)
            session.commit()
        except Exception as exc:
            session.rollback()
            reference = log_internal_error('INTEL_FEED apply', exc)
            row = session.get(NativeIntelFeedApply, apply_id)
            if row is not None:
                row.status, row.finished_at = FAILED, _now()
                row.error, row.error_i18n = _stored(_StoredMessage(
                    N_('The apply failed unexpectedly (reference %(reference)s).'), reference=reference))
                session.commit()
            _audit('intel_feed_failed', sequence=manifest.sequence, actor=actor,
                   detail=f'Intel feed package {manifest.sequence} from {source} failed unexpectedly '
                          f'(reference {reference})')
            raise

    rollback = bool(force and previous_sequence is not None and manifest.sequence < previous_sequence)
    base = f' (delta of {manifest.base_sequence})' if manifest.kind == 'delta' else ''
    summary = ', '.join(f'{name} {entry.get("status")}'
                        + (f' (fill from snapshot {entry["filled_from"]})' if entry.get('filled_from') else '')
                        for name, entry in results.items()) or 'no sections'
    # The action names the outcome: a run that applied nothing is not "applied", nor a rollback.
    if status == FAILED:
        action = 'intel_feed_failed'
        detail = (f'Intel feed {manifest.kind} {manifest.sequence}{base} from {source}'
                  f'{" (forced)" if force else ""}: nothing applied; {summary}')
    elif rollback:
        action = 'intel_feed_rollback'
        detail = (f'Intel feed rolled back from {previous_sequence} to {manifest.sequence} ({manifest.kind}{base}, '
                  f'forced {source}): {status}; {summary}')
    else:
        action = 'intel_feed_applied'
        detail = (f'Intel feed {manifest.kind} {manifest.sequence}{base} applied from {source}'
                  f'{" (forced)" if force else ""}: {status}; {summary}')
    _audit(action, sequence=manifest.sequence, detail=detail, actor=actor)
    logger.info('[INTEL-FEED] %s', detail)
    return ApplyResult(apply_id=apply_id, sequence=manifest.sequence, kind=manifest.kind, status=status,
                       sections=dict(results), forced=bool(force), previous_sequence=previous_sequence,
                       rollback=rollback, swept=swept, filled_from=fill_from.sequence if fills else None)


# ---------------------------------------------------------------------------
# State (section 11 of the plan)
# ---------------------------------------------------------------------------

def _row_summary(row):
    if row is None:
        return None
    snapshot = row.sequence if row.kind == 'snapshot' else row.base_sequence
    return {'id': row.id, 'sequence': row.sequence, 'kind': row.kind, 'base_sequence': row.base_sequence,
            'snapshot_sequence': snapshot, 'created_at': row.created_at, 'not_after': row.not_after,
            'key_id': row.key_id, 'source': row.source, 'forced': row.forced, 'status': row.status,
            'started_at': row.started_at, 'finished_at': row.finished_at, 'error': row.error,
            'error_i18n': row.error_i18n}


def feed_status(session) -> dict:
    """What the feed has done, from `n_intel_feed_apply`: the applied package, a running apply, the last refused or
    failed attempt, each section's newest applied entry and last outcome, the applied package's attribution, and
    the scanner database references (section 12)."""
    rows = _recent_rows(session)
    current = _current_row(session)
    sections = {}
    for row in rows:
        if row.status == RUNNING:
            continue
        for name, entry in (row.sections or {}).items():
            if not isinstance(entry, dict):
                continue
            state = sections.setdefault(name, {'applied': None, 'last': None})
            if state['last'] is None:
                state['last'] = dict(entry, at=row.finished_at)
            if (state['applied'] is None and entry.get('status') in (APPLIED, RECORDED)
                    and row.status in (SUCCESS, PARTIAL)):
                state['applied'] = dict(entry, at=row.finished_at)
    attribution = (current.attribution or {}) if current is not None else {}
    return {
        'applied': _row_summary(current),
        'running': _row_summary(next((row for row in rows if row.status == RUNNING), None)),
        'last_failure': _row_summary(next((row for row in rows if row.status == FAILED), None)),
        'sections': sections,
        'attribution': list(attribution.get('sources') or []) if isinstance(attribution, dict) else [],
        'scanner_refs': {name: sections[name]['applied']
                         for name in ('osv-scanner', 'trivy-db', 'nvd-datafeed', 'retirejs', 'dc-suppressions',
                                      'runner-image')
                         if name in sections and sections[name]['applied'] is not None},
    }


def osv_scanner_reference(session):
    """What the newest applied package says an OSV-Scanner database volume filled from it would hold: `{'sequence',
    'as_of', 'dumps'}` (`as_of` an aware datetime, `dumps` {ecosystem: aware datetime}, empty for a record that has no
    per-dump dates, INT-02-F6), or None when no applied package has an `osv-scanner` section with a date.

    Readiness reads it on every scan page, so it takes only the `sections` of the applied runs, not the manifests and
    attribution files `feed_status` loads for the card. It answers as `feed_status()['scanner_refs']['osv-scanner']`
    does: the newest applied entry decides, so an older package's date is never used once a newer one has none.
    """
    from models.native import NativeIntelFeedApply
    rows = (session.query(NativeIntelFeedApply.sequence, NativeIntelFeedApply.sections)
            .filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)))
            .order_by(NativeIntelFeedApply.id.desc()).limit(STATE_HISTORY_ROWS).all())
    for sequence, sections in rows:
        entry = sections.get('osv-scanner') if isinstance(sections, dict) else None
        if isinstance(entry, dict) and entry.get('status') == RECORDED:
            moment = _timestamp(entry.get('as_of'))
            if moment is None:
                return None
            dumps = entry.get('dumps') if isinstance(entry.get('dumps'), dict) else {}
            dates = {eco: when for eco, value in dumps.items() for when in [_timestamp(value)] if when is not None}
            return {'sequence': sequence, 'as_of': moment, 'dumps': dates}
    return None


def runner_image_reference(session):
    """The runner image the newest applied package that has a `runner-image` section offers (INT-09 part 7): `{'sequence',
    'at', 'repository', 'tag', 'digest', 'created' (aware datetime), 'notes'}`, or None.

    Reads only the `sections` of the applied runs, as `osv_scanner_reference` does, and answers as
    `feed_status()['scanner_refs']['runner-image']` does: the newest applied entry decides. It is an offer, nothing
    more: the settings the scans use are not touched by an apply.
    """
    from models.native import NativeIntelFeedApply
    rows = (session.query(NativeIntelFeedApply.sequence, NativeIntelFeedApply.sections,
                          NativeIntelFeedApply.finished_at)
            .filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)))
            .order_by(NativeIntelFeedApply.id.desc()).limit(STATE_HISTORY_ROWS).all())
    for sequence, sections, finished_at in rows:
        entry = sections.get('runner-image') if isinstance(sections, dict) else None
        if not (isinstance(entry, dict) and entry.get('status') == RECORDED):
            continue
        image = _oci_reference(entry.get('image'))
        created = _timestamp(image['created']) if image else None
        if image is None or created is None:
            return None
        return {'sequence': sequence, 'at': finished_at, 'repository': image['repository'], 'tag': image['tag'],
                'digest': image['digest'], 'created': created, 'notes': entry.get('notes')}
    return None


def trivy_db_reference(session):
    """INT-09 part 6: what the newest applied package says the Trivy database in the feed's OCI front is: `{'sequence',
    'created'}` (an aware datetime, the database image's `created`), or None when no applied package has a `trivy-db`
    section with a date. Read like `osv_scanner_reference`: the newest applied entry decides."""
    from models.native import NativeIntelFeedApply
    rows = (session.query(NativeIntelFeedApply.sequence, NativeIntelFeedApply.sections)
            .filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)))
            .order_by(NativeIntelFeedApply.id.desc()).limit(STATE_HISTORY_ROWS).all())
    for sequence, sections in rows:
        entry = sections.get('trivy-db') if isinstance(sections, dict) else None
        if isinstance(entry, dict) and entry.get('status') == RECORDED:
            database = entry.get('db')
            moment = _timestamp(database.get('created')) if isinstance(database, dict) else None
            return None if moment is None else {'sequence': sequence, 'created': moment}
    return None


def depcheck_reference(session):
    """INT-09 part 9: what the newest applied package says the NVD data in its `nvd-datafeed` section is as of:
    `{'sequence', 'as_of'}` (an aware datetime), or None when no applied package has that section with a date. Read like
    `osv_scanner_reference`: the newest applied entry decides. Readiness compares it with the date the last
    Dependency-Check scan read from the volume."""
    from models.native import NativeIntelFeedApply
    rows = (session.query(NativeIntelFeedApply.sequence, NativeIntelFeedApply.sections)
            .filter(NativeIntelFeedApply.status.in_((SUCCESS, PARTIAL)))
            .order_by(NativeIntelFeedApply.id.desc()).limit(STATE_HISTORY_ROWS).all())
    for sequence, sections in rows:
        entry = sections.get('nvd-datafeed') if isinstance(sections, dict) else None
        if isinstance(entry, dict) and entry.get('status') == RECORDED:
            moment = _timestamp(entry.get('as_of'))
            return None if moment is None else {'sequence': sequence, 'as_of': moment}
    return None


def section_sort_key(name):
    """Apply order for a section name as `feed_status` keys it (`osv/<Ecosystem>` sorts under `osv`), then by name."""
    base = name.split('/', 1)[0]
    return (SECTION_ORDER.index(base) if base in SECTION_ORDER else len(SECTION_ORDER), name)


def section_rows(status) -> list:
    """The Vuln Intelligence card's rows from `feed_status()`: one per section, in apply order, with `last` (the newest
    outcome) and `applied` (the newest applied entry), and the applied entry's `as_of` read as a datetime when it is a
    timestamp (`as_of_text` keeps whatever the manifest said)."""
    rows = []
    for name in sorted(status.get('sections') or {}, key=section_sort_key):
        state = status['sections'][name]
        applied = state.get('applied')
        as_of_text = (applied or {}).get('as_of')
        rows.append({'name': name, 'last': state.get('last'), 'applied': applied,
                     'as_of': _timestamp(as_of_text), 'as_of_text': as_of_text})
    return rows


# ---------------------------------------------------------------------------
# Upload: the admin form's half of the path (section 10 of the plan)
# ---------------------------------------------------------------------------

#: The largest bundle the upload form takes. A constant, not a setting: nobody tunes it, and a snapshot with npm is a
#: few hundred MB (plan, section 13).
FEED_BUNDLE_MAX_BYTES = 1024 ** 3
#: The upload thread's name: Job Health's `intel_feed_apply` runs in it, and a test finds it by name to join it.
UPLOAD_THREAD_NAME = 'intel-feed-apply'


class FeedTooLarge(LocalizedError):
    """The uploaded file is over FEED_BUNDLE_MAX_BYTES."""


def _too_large():
    return FeedTooLarge(N_('The intel feed package is larger than the %(limit)s limit.'),
                        limit=f'{FEED_BUNDLE_MAX_BYTES // 1024 ** 3} GiB')


def check_upload_size(declared):
    """Refuse on the declared Content-Length before anything is copied (`routes/branding.py::_reject_oversized`).

    `store_upload` holds the same limit on the bytes it reads: a chunked upload declares no length.
    """
    if declared is not None and declared > FEED_BUNDLE_MAX_BYTES:
        raise _too_large()


def discard_upload(path):
    """Delete an upload's temporary file. A file that is already gone is fine; it is a clean-up, never an error."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError:
        logger.warning('[INTEL-FEED] could not delete the temporary upload %s', path, exc_info=True)


def store_upload(stream) -> str:
    """Copy an uploaded file into a private temporary file and return its path.

    The pod's temporary directory, not a shared volume: the thread that applies the package runs in this same
    process, so another pod never needs the file. At most FEED_BUNDLE_MAX_BYTES are copied; past that the partial file
    is deleted and FeedTooLarge raised. The caller hands the path to `start_upload_apply`, or to `discard_upload`.
    """
    descriptor, path = tempfile.mkstemp(prefix='intel-feed-', suffix='.zip')
    try:
        with os.fdopen(descriptor, 'wb') as out:
            copied = 0
            while True:
                chunk = stream.read(_CHUNK)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > FEED_BUNDLE_MAX_BYTES:
                    raise _too_large()
                out.write(chunk)
    except BaseException:
        discard_upload(path)
        raise
    return path


def check_order(session, manifest, *, force=False):
    """The order rules (section 4) against the state as it is now, without the lock: for a caller that wants to refuse
    at once (the upload form). `apply_feed` checks again under the lock, and that check decides."""
    _check_order(manifest, _current_row(session), force)


def _claimed_key_id(error, signature):
    """The key id a refused signature names, for the card's record: the one the refusal carries, else the one the
    signature file parses to. Only what the file claims: nothing about it has been trusted."""
    key_id = error.params.get('key_id')
    if key_id:
        return key_id
    try:
        return parse_minisig(signature).key_id
    except FeedRejected:
        return None


def verify_upload(session, path, *, actor=None, uploaded_by_id=None, force=False) -> Manifest:
    """What the upload form can answer before the apply starts: the file is a bundle, its manifest and signature verify
    against the trusted keys, no other apply is running, and the package comes in the right order. Nothing is applied.

    A refusal (FeedRejected) is recorded as the card's "last failed attempt" and audited, as `apply_feed` does for the
    refusals it makes. FeedBusy is not recorded: nothing about the package was wrong. It is asked before the order
    rules, because while an apply runs the applied package is about to change: a snapshot's delta uploaded a minute
    after it would otherwise be recorded as refused for a snapshot that is being applied. The busy check only asks;
    the thread's own `apply_feed` still takes the lock, and a second upload that gets past both at once ends as a
    failed `intel_feed_apply` run in Job Health.

    There is no `keys` argument: the trusted keys are `intel_feed_keys.TRUSTED_KEYS`, and a test sets that.
    """
    manifest = signature = None
    try:
        with BundleBlobSource(path) as bundle:
            manifest_bytes, signature = bundle.manifest_and_signature()
            manifest = verify_manifest(manifest_bytes, signature)
    except FeedRejected as exc:
        record_rejection(session, exc, source='upload', actor=actor, key_id=_claimed_key_id(exc, signature),
                         forced=force, uploaded_by_id=uploaded_by_id)
        raise
    with _apply_lock(session):      # raises FeedBusy while another apply holds the lock; released again at once
        pass
    try:
        check_order(session, manifest, force=force)
    except FeedRejected as exc:
        record_rejection(session, exc, source='upload', actor=actor, manifest=manifest, forced=force,
                         uploaded_by_id=uploaded_by_id)
        raise
    return manifest


def _run_upload_apply(app, path, manifest, actor, uploaded_by_id, force):
    """The upload thread: apply the verified package in an app context of its own, under Job Health, and delete the
    temporary file however it ends."""
    try:
        with app.app_context():
            from models import db
            try:
                with job_run(JOB_NAME) as outcome:
                    with BundleBlobSource(path) as source:
                        result = apply_feed(manifest, source, db.session, source='upload', actor=actor, force=force,
                                            uploaded_by_id=uploaded_by_id)
                    outcome.report(succeeded=result.succeeded, failed=result.failed)
            except (FeedRejected, FeedBusy) as exc:
                # A refusal is already on the card (`apply_feed` recorded it); a busy lock records nothing. Job Health
                # has the text, since both are JobHealthMessages.
                logger.warning('[INTEL-FEED] uploaded package %s was not applied: %s', manifest.sequence, exc)
            except Exception:
                # `apply_feed` closed its row `failed` and logged the traceback under a reference, and `job_run` logged
                # it again for Job Health; this line names the thread.
                logger.error('[INTEL-FEED] uploaded package %s failed unexpectedly', manifest.sequence)
            finally:
                db.session.remove()
    finally:
        discard_upload(path)


def start_upload_apply(app, path, manifest, *, actor, uploaded_by_id=None, force=False):
    """Apply a verified upload in a background thread, and take over its temporary file.

    A snapshot with npm takes minutes and a request may not (gunicorn's 120 s), so the route answers "started" and the
    card shows the outcome. The thread has an app context of its own and runs `apply_feed` inside
    `job_run('intel_feed_apply')`. It deletes `path` when it ends; if it cannot even start, this deletes it. Returns
    the thread.
    """
    thread = threading.Thread(target=_run_upload_apply, args=(app, path, manifest, actor, uploaded_by_id, force),
                              name=UPLOAD_THREAD_NAME, daemon=True)
    try:
        thread.start()
    except BaseException:
        discard_upload(path)
        raise
    return thread
