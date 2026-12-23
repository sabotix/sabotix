"""K8S-1 A1: `runner.py scanner-data-update`, the one writer of the scanner database volume (user decision U-07).

Design: the K8S-1 scanner data updater plan, sections 2 (layout), 3.4 (steps), 3.5 (the licence key), 4.1 (this
command), 5.3 (rollback) and 5.4 (drift). The CronJob that runs it is the K8S-1 updater CronJob (deployment
configuration); scan Jobs mount the same volume read-only and download nothing.

    scanner-data-update --volume=/db --feed-public-key=<feed.pub> --licence-key-file=<file> [--docker-config-dir=<dir>]
                        [--allow-older]
    scanner-data-update --volume=/db --rollback=<osv|trivy-db|trivy-java-db|depcheck|maven> [--to=<generation id>]
    scanner-data-update --volume=/db --every=<duration> [the options of an update]

`--every=6h` (RUNNER-01 part 2.4, for Docker Compose, where there is no CronJob) runs the update now and again after each
interval (`30m`, `6h`, `1d`, or a number of seconds; at least 60 seconds and at most 7 days), until SIGTERM or SIGINT: a
run in progress finishes first. A run that fails (exit 1) does not end the loop; a refused invocation (exit 2, for
example no licence key) does, and ends it at once.

The volume (README 2.1):

    osv      -> gen/osv/<id>                    the links the scan Jobs' subPaths resolve; swapped atomically
    trivy/db -> ../gen/trivy-db/<id>, trivy/java-db -> ../gen/trivy-java-db/<id>
    depcheck -> gen/depcheck/<id>
    maven    -> gen/maven/<id>                  POM files only, in a Maven repository's layout (INT-09-MVN-B)
    gen/<component>/<id>/                       a generation: written once, never changed, `.complete` lists its files
    .stage/<run>/                               where a generation is built; scans never see it
    .state/status.json, .state/history.jsonl    the last result per component, and one line per run or rollback
    .cache/feed/blobs/sha256/<hex>              feed blobs kept between runs (the snapshot's dumps are not fetched daily)
    .lock/, .trash/

Steps, in this order, each behind its switch: OSV-Scanner (`UPDATE_OSV`), Trivy DB and Trivy Java DB (`UPDATE_TRIVY`),
Dependency-Check (`UPDATE_DEPCHECK`), the Maven POM repository (`UPDATE_MAVEN`). A step that fails leaves its component on
the generation it had (the Maven step publishes the POMs it verified before the repository stopped answering), and the next
step still runs; the command exits 1 when any step failed or a live generation no longer matches its `.complete`.

Maven (INT-09-MVN-B, owner decision t54): Trivy's `--offline-scan` cannot read a dependency version from a parent POM or a
BOM it does not find in the local Maven repository. The step fills `maven` with the POM closure of the parents and BOMs
in MAVEN_POM_SEEDS, from MAVEN_REPOSITORY_URL (Maven Central by default), each POM checked against the repository's
`.sha1`; scan Jobs in feed mode mount it read-only at Trivy's `$HOME/.m2/repository`. No licence key is involved.

Trivy (task A2): the signed manifest's `trivy-db` section names two OCI images on the feed's registry front (INT-08) by
digest. The step pulls each one with a small OCI client of its own (no Trivy binary, no flag that has not been measured):
the image manifest by digest, whose bytes must hash to the signed digest before they are read; then its single layer, whose
size and SHA-256 must match the manifest before one byte of it is unpacked; the unpacked `trivy.db` / `trivy-java.db` and
`metadata.json` become a new generation like any other. No section in the manifest: "nothing to do".

Fail closed: the feed's manifests are verified with the feed's public key before any blob is read; the files are
written by `export_scanner_db.py` (a copy is in this repository under `scan-runner/vendor/scripts/intel_feed/` and in the image under `vendor/`; run with `--pub`) into a
stage directory seeded with the live generation's files, so its refusal of an older package still applies; the stage
becomes a generation by one rename, and the link moves by one more. Nothing a scan reads is ever changed in place.

The licence key is read from a file and is never printed, written to the volume or put into an error text (INT-03):
every line this command writes, and every value it stores, passes through `scrub()` too.
"""
import argparse
import base64
import errno
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree
from xml.parsers import expat

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(HERE, 'vendor')
EXPORT_SCRIPT = os.path.join(VENDOR, 'scripts', 'intel_feed', 'export_scanner_db.py')
RUNNER_SCRIPT = os.path.join(HERE, 'runner.py')

COMPONENTS = ('osv', 'trivy-db', 'trivy-java-db', 'depcheck', 'maven')
#: The components whose data comes from the intel feed (they need the licence key and the feed's public key).
FEED_COMPONENTS = ('osv', 'trivy-db', 'trivy-java-db', 'depcheck')
#: Where each component's link is, relative to the volume: the paths the scan Jobs mount (k8s_scan_job_service.py).
LINKS = {'osv': 'osv', 'trivy-db': 'trivy/db', 'trivy-java-db': 'trivy/java-db', 'depcheck': 'depcheck',
         'maven': 'maven',
         # RUNNER-01 part 2.4: Grype's database, kept only by a runner in `scanner_data: cache` mode
         # (runner_agent/datacache.py, which reuses this layout). Not in COMPONENTS: this command never writes it, so
         # no step, retention pass or rollback of the updater reaches it.
         'grype': 'grype'}
SWITCHES = {'osv': 'UPDATE_OSV', 'trivy-db': 'UPDATE_TRIVY', 'trivy-java-db': 'UPDATE_TRIVY',
            'depcheck': 'UPDATE_DEPCHECK', 'maven': 'UPDATE_MAVEN'}
SWITCH_DEFAULTS = {'UPDATE_OSV': True, 'UPDATE_TRIVY': True, 'UPDATE_DEPCHECK': False, 'UPDATE_MAVEN': True}

EXIT_OK = 0
EXIT_FAILED = 1      # a step failed, a rollback did not happen, or a live generation does not match its .complete
EXIT_REFUSED = 2     # the invocation or a precondition is wrong; nothing was done

COMPLETE = '.complete'
COMPLETE_SCHEMA = 1
#: Large enough for a Maven POM repository's `.complete` (one line of about 200 bytes per POM, MAVEN_MAX_POMS of them).
MAX_COMPLETE_BYTES = 32 * 1024 * 1024
GENERATION_ID = re.compile(r'\A(?P<stamp>[0-9]{8}T[0-9]{6}Z)-(?P<label>[A-Za-z0-9][A-Za-z0-9._-]{0,63})\Z')
STAMP_FORMAT = '%Y%m%dT%H%M%SZ'
_ECOSYSTEM = re.compile(r'\A[A-Za-z][A-Za-z0-9._-]*\Z')

LEASE_STALE_SECONDS = 15 * 60
HEARTBEAT_SECONDS = 60

# The feed's HTTP contract (docs/intel-feed-format.md, section 13), as services/intel_feed_client.py keeps it.
READ_TIMEOUT = 60
SMALL_FILE_DEADLINE = 60
BLOB_DEADLINE_BASE = 120
BLOB_MIN_RATE = 256 * 1024
ATTEMPTS = 3
BACKOFF = (5, 20)
RETRY_AFTER_MAX = 120
RESUMES_PER_BLOB = 3
LATEST_RETRY_WAIT = 30
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_KEY_FILE_BYTES = 4096
MAX_LICENCE_KEY = 512
CHUNK = 1024 * 1024
LOOPBACK_HOSTS = frozenset({'127.0.0.1', '::1', 'localhost'})
USER_AGENT = 'secops-center/scanner-data-update intel-feed/1'
_BEARER_TOKEN = re.compile(r'\A[A-Za-z0-9\-._~+/]+=*\Z')
_CONTENT_RANGE = re.compile(r'\Abytes (\d+)-(\d+)/(\d+|\*)\Z')
_SHA256 = re.compile(r'\A[0-9a-f]{64}\Z')

# Trivy's databases on the registry front (task A2). Sizes are caps, not measurements: the layers are 126 MB and 980 MB
# compressed (INT-08 B8); the unpacked sizes are measured on the first real run (README section 7).
MAX_OCI_MANIFEST_BYTES = 64 * 1024
MAX_TOKEN_BYTES = 64 * 1024
MAX_TOKEN_CHARS = 8192
MAX_LAYER_BYTES = 4 * 1024 ** 3
MAX_EXTRACTED_BYTES = 8 * 1024 ** 3
MAX_METADATA_BYTES = 64 * 1024
TOKEN_REFRESHES = 4
DEFAULT_REGISTRY_USERNAME = 'licence'
OCI_MANIFEST_TYPE = 'application/vnd.oci.image.manifest.v1+json'
#: component -> (layer media type, the files its layer holds, the schema `metadata.json` must name)
TRIVY_LAYERS = {
    'trivy-db': ('application/vnd.aquasec.trivy.db.layer.v1.tar+gzip', ('trivy.db', 'metadata.json'), 2),
    'trivy-java-db': ('application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip', ('trivy-java.db', 'metadata.json'), 1),
}
_OCI_NAME = re.compile(r'\A[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*\Z')
_OCI_DIGEST = re.compile(r'\Asha256:([0-9a-f]{64})\Z')
_REGISTRY_USER = re.compile(r'\A[A-Za-z0-9._-]{1,64}\Z')
_REGISTRY_HOST = re.compile(r'\A[A-Za-z0-9.-]+(?::[0-9]{1,5})?\Z')

# The Maven POM repository (INT-09-MVN-B, owner decision t54): POM files only, from Maven Central, for Trivy's
# `--offline-scan`. Budgets are constants on purpose (nobody tunes them per installation); a run that reaches one publishes
# what it verified and the next run continues.
DEFAULT_MAVEN_REPOSITORY = 'https://repo.maven.apache.org/maven2/'
MAVEN_USER_AGENT = 'secops-center/scanner-data-update maven-pom/1'
MAVEN_MAX_SEEDS = 200
MAVEN_MAX_FETCHES_PER_RUN = 12000        # requests per run, every one counted (a POM and its .sha1 are two): ~6000 POMs
MAVEN_REQUEST_INTERVAL = 0.25            # seconds between two requests: at most four a second, one at a time
MAVEN_MAX_POM_BYTES = 2 * 1024 * 1024
MAVEN_MAX_CHECKSUM_BYTES = 1024
MAVEN_MAX_VALUE_CHARS = 1000            # a property value or an expanded `${...}` string longer than this is not used
MAVEN_MAX_REPOSITORY_BYTES = 1024 ** 3
MAVEN_MAX_POMS = 100_000
MAVEN_MISSING_RETRY_DAYS = 7             # a POM the repository answered 404 for is not asked for again before this
MAVEN_MAX_PARENT_DEPTH = 32
MAVEN_SUMMARY = '.secops-maven.json'     # in the generation's root; Trivy only opens coordinate paths
MAVEN_LISTED = 100                       # at most this many coordinates per list in the summary
#: The scopes whose dependencies the closure follows. Test, system and import are left out, as Maven and Trivy leave them
#: out; provided is followed although a resolution leaves it out of a dependency's tree: one POM too many costs a request,
#: one too few loses a subtree.
MAVEN_FOLLOWED_SCOPES = ('', 'compile', 'runtime', 'provided')
#: Why a run stopped asking the repository. The first three are budgets (the step still succeeds), the others failures.
MAVEN_BUDGET_STOPS = ('budget', 'deadline', 'size')

EXPORT_TIMEOUT_SECONDS = 3 * 3600
MESSAGE_CHARS = 500
#: A manifest's `created_at` may be this far ahead of this machine's clock (format section 2, `from_future`), as the
#: application's `CLOCK_SKEW` allows.
CLOCK_SKEW = timedelta(hours=24)

#: Patched by the tests: the waits between attempts, and the clock that dates generations.
SLEEP = time.sleep


def _now():
    return datetime.now(timezone.utc)


# -- output: everything goes through scrub() ------------------------------------------------------------------------

_SECRETS = []
_URL_LOGIN = re.compile(r'(?i)(https?://)[^\s/@:]+:[^\s/@]+@')


def remember_secret(value, username=DEFAULT_REGISTRY_USERNAME):
    """Mask `value` (and the forms it travels in: a Basic credential for the registry front's login) in everything this
    command writes from now on."""
    for form in (value, base64.b64encode(f'{username}:{value}'.encode()).decode(),
                 base64.b64encode(f'{DEFAULT_REGISTRY_USERNAME}:{value}'.encode()).decode()):
        if form and form not in _SECRETS:
            _SECRETS.append(form)


def scrub(text):
    text = str(text)
    for secret in _SECRETS:
        text = text.replace(secret, '[REDACTED]')
    return _URL_LOGIN.sub(r'\1[REDACTED]@', text)


def say(message):
    print(f'scanner-data-update: {scrub(message)}', file=sys.stderr, flush=True)


def _short(text):
    text = ' '.join(scrub(text).split())
    return text if len(text) <= MESSAGE_CHARS else text[:MESSAGE_CHARS - 3] + '...'


def _scrubbed(value):
    """A JSON value with every string scrubbed: what goes into status.json and history.jsonl."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, dict):
        return {scrub(key): _scrubbed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrubbed(item) for item in value]
    return value


def _problem(exc):
    """An exception the operator did not write, as a short text: its class, and its text scrubbed."""
    return _short(f'{type(exc).__name__}: {exc}')


class Refused(Exception):
    """The invocation or a precondition is wrong; nothing was changed (exit 2)."""


class StepFailed(Exception):
    """This step could not finish; its component stays on the generation it had. The message is for the operator."""


class FeedError(StepFailed):
    """The feed could not be read. The message names the path and the reason, never a credential."""


class TooLarge(FeedError):
    """A small file was larger than its limit."""


class LayoutProblem(StepFailed):
    """The volume is not in the layout this command writes (a link, a generation or its `.complete`)."""


# -- the vendored intel_feed modules ---------------------------------------------------------------------------------

def intel_feed():
    """`(export_scanner_db, sign, common)` from the copy next to this file (`vendor/`, the image's only copy). Appended
    to the path, so the repository's own `scripts` package, where there is one, keeps precedence (they are equal)."""
    if VENDOR not in sys.path:
        sys.path.append(VENDOR)
    from scripts.intel_feed import common, export_scanner_db, sign
    return export_scanner_db, sign, common


# -- small file helpers ------------------------------------------------------------------------------------------------

def _sha256_file(path, sync=False):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b''):
            digest.update(chunk)
        if sync:
            os.fsync(handle.fileno())
    return digest.hexdigest()


def _fsync_directory(path):
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.ENOTSUP, errno.EACCES):
            return
        raise
    try:
        os.fsync(descriptor)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(descriptor)


def _write_atomic(path, data):
    temporary = f'{path}.tmp-{uuid.uuid4().hex[:8]}'
    try:
        with open(temporary, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.remove(temporary)
    _fsync_directory(os.path.dirname(path))


def _link_or_copy(source, target):
    """`target` as a hard link to `source` (no space, and the file is never written again), or a copy where the
    file system has no hard links; the copy keeps the time, which the export compares."""
    try:
        os.link(source, target)
    except OSError as exc:
        if exc.errno not in (errno.EXDEV, errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EMLINK, errno.ENOSYS):
            raise
        shutil.copy2(source, target)


def _seed_tree(source, target):
    """`target` as a tree of links to every file under `source` (no symlink is followed or made)."""
    for directory, names, files in os.walk(source):
        relative = os.path.relpath(directory, source)
        destination = os.path.join(target, relative) if relative != '.' else target
        os.makedirs(destination, exist_ok=True)
        for name in files:
            path = os.path.join(directory, name)
            if name == COMPLETE and relative == '.':
                continue
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            _link_or_copy(path, os.path.join(destination, name))
        names[:] = [name for name in names if not os.path.islink(os.path.join(directory, name))]


# -- settings ---------------------------------------------------------------------------------------------------------

@dataclass
class Settings:
    feed_url: str
    switches: dict
    ecosystems: list
    keep_generations: int
    min_generation_age_hours: int
    stale_stage_hours: int
    fetch_deadline_minutes: int
    depcheck_java_opts: str
    registry_front: str = ''
    registry_username: str = DEFAULT_REGISTRY_USERNAME
    maven_seeds: list = field(default_factory=list)
    maven_repository_url: str = DEFAULT_MAVEN_REPOSITORY


def _switch(environ, name):
    raw = environ.get(name)
    if raw is None or not raw.strip():
        return SWITCH_DEFAULTS[name]
    value = raw.strip().lower()
    if value in ('1', 'true', 'yes', 'on'):
        return True
    if value in ('0', 'false', 'no', 'off'):
        return False
    raise Refused(f'{name} is {raw[:20]!r}: write 1 or 0')


def _integer(environ, name, default, low, high):
    raw = (environ.get(name) or '').strip()
    if not raw:
        return default
    if not re.fullmatch(r'[0-9]{1,6}', raw) or not low <= int(raw) <= high:
        raise Refused(f'{name} is {raw[:20]!r}: write a whole number from {low} to {high}')
    return int(raw)


def read_settings(environ):
    """The updater's settings from its environment (the ConfigMap, `03-configmap.yaml`). A value that is not one this
    command understands refuses the run: a typo must not turn a step off or shorten the retention."""
    ecosystems = [name.strip() for name in (environ.get('OSV_ECOSYSTEMS') or '').split(',') if name.strip()]
    for name in ecosystems:
        if not _ECOSYSTEM.fullmatch(name):
            raise Refused(f'OSV_ECOSYSTEMS names {name[:40]!r}, which is not an ecosystem name')
    return Settings(
        feed_url=(environ.get('FEED_URL') or '').strip(),
        switches={name: _switch(environ, name) for name in SWITCH_DEFAULTS},
        ecosystems=ecosystems,
        # At least the live generation and the one before it, so a rollback always has somewhere to go.
        keep_generations=_integer(environ, 'KEEP_GENERATIONS', 3, 2, 20),
        # Above the longest scan (MANUAL_SCAN_JOB_TIMEOUT_MINUTES, 60 by default): a pod reads its generation to the end.
        min_generation_age_hours=_integer(environ, 'MIN_GENERATION_AGE_HOURS', 48, 2, 24 * 30),
        stale_stage_hours=_integer(environ, 'STALE_STAGE_HOURS', 6, 1, 24 * 7),
        fetch_deadline_minutes=_integer(environ, 'FETCH_DEADLINE_MINUTES', 120, 1, 600),
        depcheck_java_opts=(environ.get('DEPCHECK_JAVA_OPTS') or '').strip(),
        registry_front=(environ.get('REGISTRY_FRONT') or '').strip(),
        registry_username=_registry_username(environ),
        maven_seeds=_maven_seeds(environ),
        maven_repository_url=checked_base_url((environ.get('MAVEN_REPOSITORY_URL') or '').strip()
                                              or DEFAULT_MAVEN_REPOSITORY, 'MAVEN_REPOSITORY_URL'),
    )


def _maven_seeds(environ):
    """MAVEN_POM_SEEDS: `groupId:artifactId:version` of parents and BOMs, separated by commas or white space. A seed that
    is not a plain coordinate refuses the run (a typo must not quietly leave a parent out)."""
    seeds = []
    for text in re.split(r'[\s,]+', environ.get('MAVEN_POM_SEEDS') or ''):
        if not text:
            continue
        parts = text.split(':')
        coordinate = maven_coordinate(*parts) if len(parts) == 3 else None
        if coordinate is None:
            raise Refused(f'MAVEN_POM_SEEDS names {text[:80]!r}, which is not groupId:artifactId:version')
        if coordinate not in seeds:
            seeds.append(coordinate)
    if len(seeds) > MAVEN_MAX_SEEDS:
        raise Refused(f'MAVEN_POM_SEEDS names {len(seeds)} coordinates; at most {MAVEN_MAX_SEEDS}')
    return seeds


def _registry_username(environ):
    value = (environ.get('REGISTRY_USERNAME') or '').strip() or DEFAULT_REGISTRY_USERNAME
    if not _REGISTRY_USER.fullmatch(value):
        raise Refused('REGISTRY_USERNAME is not a plain user name (letters, digits, . _ -, at most 64 characters)')
    return value


def read_licence_key(path):
    """The licence key from its file (the Secret's `licence-key`), checked to be a bearer token. No message names it."""
    try:
        if os.path.getsize(path) > MAX_KEY_FILE_BYTES:
            raise Refused(f'the licence key file {path} is larger than {MAX_KEY_FILE_BYTES} bytes')
        with open(path, 'rb') as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError as exc:
        raise Refused(f'the licence key file {path} cannot be read ({exc.strerror or type(exc).__name__})') from None
    try:
        key = data.decode('ascii').strip()
    except UnicodeDecodeError:
        raise Refused(f'the licence key file {path} does not hold a key in the form of a bearer token') from None
    if key:
        remember_secret(key)
    if not key or len(key) > MAX_LICENCE_KEY or not _BEARER_TOKEN.fullmatch(key):
        raise Refused(f'the licence key file {path} does not hold a key in the form of a bearer token (RFC 6750 '
                      f'b64token, at most {MAX_LICENCE_KEY} characters)')
    return key


def read_public_key(path):
    """The feed's public key file (the `scanner-data-updater-feed-key` ConfigMap), checked to be a minisign key."""
    _, sign, common = intel_feed()
    try:
        if os.path.getsize(path) > MAX_KEY_FILE_BYTES:
            raise Refused(f'the feed public key file {path} is larger than {MAX_KEY_FILE_BYTES} bytes')
        with open(path, encoding='utf-8') as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise Refused(f'the feed public key file {path} cannot be read ({type(exc).__name__})') from None
    try:
        sign.parse_public_key(text)
    except common.ProducerError as exc:
        raise Refused(f'the feed public key file {path} is {exc} (does the ConfigMap still hold its placeholder?)') from None
    return text


# -- the feed over HTTP (docs/intel-feed-format.md, section 13) ----------------------------------------------------------

class _Retry(Exception):
    def __init__(self, error, after=None):
        super().__init__(str(error))
        self.error, self.after = error, after


class _Broken(Exception):
    """A blob's body ended before its size: resume it."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """No redirect is followed: the 3xx comes back as an HTTPError, unread, and nothing goes to its `Location`."""

    def redirect_request(self, *args, **kwargs):
        return None


def checked_base_url(value, name='FEED_URL'):
    """The feed address with a trailing `/`: https, or http to this machine (the tests' server); a host; no login,
    query or fragment. Refused otherwise, before any request."""
    text = (value or '').strip()
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.hostname
        parts.port                              # noqa: B018 -- raises ValueError for a port that is not one
    except ValueError:
        host = None
    if not text or not host or parts.username is not None or parts.password is not None or parts.query \
            or parts.fragment or '@' in parts.netloc:
        raise Refused(f'{name} is not a usable https address')
    scheme = parts.scheme.lower()
    if scheme != 'https' and not (scheme == 'http' and host.lower() in LOOPBACK_HOSTS):
        raise Refused(f'{name} must use https (http only to this machine)')
    return text if text.endswith('/') else text + '/'


def registry_base_url(front, feed_url):
    """`<origin>/v2/` of the registry front (INT-08): REGISTRY_FRONT (a host, or an origin URL with no path), else the
    origin of FEED_URL (the front is served on the feed's host). The same https rule as the feed's; refused otherwise."""
    if front:
        if '://' in front:
            origin = checked_base_url(front, 'REGISTRY_FRONT')
        elif _REGISTRY_HOST.fullmatch(front):
            origin = checked_base_url('https://' + front, 'REGISTRY_FRONT')
        else:
            origin = None
        if origin is None or urllib.parse.urlsplit(origin).path != '/':
            raise Refused('REGISTRY_FRONT must be a host (or an https origin) with no path, query or login')
    else:
        parts = urllib.parse.urlsplit(checked_base_url(feed_url))
        origin = f'{parts.scheme}://{parts.netloc}/'
    return origin + 'v2/'


def _retry_after(headers):
    value = (headers.get('Retry-After') if headers is not None else None) or ''
    value = value.strip()
    if not value:
        return None
    if value.isdigit():
        return float(value)
    try:
        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max(0.0, (moment - datetime.now(timezone.utc)).total_seconds())


def _content_length(response):
    value = response.headers.get('Content-Length')
    return int(value) if value is not None and value.strip().isdigit() else None


def _transport_problem(exc):
    reason = getattr(exc, 'reason', None)
    return type(reason).__name__ if isinstance(reason, BaseException) else type(exc).__name__


class FeedClient:
    """One run's requests to the feed service: GET only, the licence key as `Bearer`, no redirect, https only, three
    attempts on a transient failure, a blob resumed from where it broke off, and no new request after the run's
    deadline or after a 401/402 (`stopped`). HTTPS_PROXY / NO_PROXY and REQUESTS_CA_BUNDLE come from the environment."""

    user_agent = USER_AGENT

    def __init__(self, base_url, licence_key, *, run_seconds, clock=None):
        self.base = checked_base_url(base_url)
        self.__key = licence_key
        self._clock = clock or time.monotonic
        self._deadline = self._clock() + run_seconds
        self.stopped = None
        self.requests = 0
        try:
            context = ssl.create_default_context(cafile=os.environ.get('REQUESTS_CA_BUNDLE') or None)
        except (OSError, ssl.SSLError) as exc:
            raise Refused(f'REQUESTS_CA_BUNDLE cannot be read as a CA file ({type(exc).__name__})') from None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler(),
                                                   urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def _authorization(self, path):
        return 'Bearer ' + self.__key

    def _extra_headers(self, path):
        return {}

    def _admit(self, path):
        if self.stopped is not None:
            raise FeedError(f'GET {path} was not made: {self.stopped}')
        if self._clock() >= self._deadline:
            raise FeedError(f'GET {path} was not made: the run is past FETCH_DEADLINE_MINUTES')

    def _request(self, path, *, start=0):
        """One GET; 200 (and 206 when `start`) comes back with its body unread. Raises _Retry or FeedError."""
        self._admit(path)
        headers = {'User-Agent': self.user_agent, 'Accept-Encoding': 'identity', **self._extra_headers(path)}
        authorization = self._authorization(path)
        if authorization is not None:
            headers['Authorization'] = authorization
        if path.startswith('latest/'):
            headers['Cache-Control'] = 'no-cache'
        if start:
            headers['Range'] = f'bytes={start}-'
        request = urllib.request.Request(self.base + path, headers=headers, method='GET')
        self.requests += 1
        try:
            response = self._opener.open(request, timeout=READ_TIMEOUT)
        except urllib.error.HTTPError as exc:
            status, after = exc.code, _retry_after(exc.headers)
            exc.close()
            raise self._status_error(path, status, after) from None
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            raise _Retry(FeedError(f'GET {path} failed ({_transport_problem(exc)})')) from None
        status = response.status
        if status == 200 or (start and status == 206):
            return response
        response.close()
        raise FeedError(f'GET {path}: the feed service answered HTTP {status}, which it never sends here')

    def _status_error(self, path, status, after):
        if status in (408, 429) or 500 <= status < 600:
            return _Retry(FeedError(f'GET {path}: HTTP {status}'), after)
        if status == 401:
            self.stopped = FeedError(f'GET {path}: the feed service did not accept the licence key (HTTP 401); no '
                                     'further request is made in this run')
            return self.stopped
        if status == 402:
            self.stopped = FeedError(f'GET {path}: the feed service says the licence is not active (HTTP 402); no '
                                     'further request is made in this run')
            return self.stopped
        if 300 <= status < 400:
            return FeedError(f'GET {path}: the feed service answered a redirect (HTTP {status}); a redirect is never '
                             'followed')
        if status in (404, 410):
            return FeedError(f'GET {path}: not found (HTTP {status})')
        return FeedError(f'GET {path}: HTTP {status}')

    def _with_retries(self, path, attempt, deadline=None):
        error = None
        for number in range(1, ATTEMPTS + 1):
            self._admit(path)
            try:
                return attempt()
            except _Retry as retry:
                error = retry.error
                if number >= ATTEMPTS or (retry.after is not None and retry.after > RETRY_AFTER_MAX):
                    break
                wait = max(BACKOFF[min(number, len(BACKOFF)) - 1], retry.after or 0)
                if self._clock() + wait > min(value for value in (deadline, self._deadline) if value is not None):
                    break
                say(f'GET {path}: attempt {number} of {ATTEMPTS} failed ({error}); next in {wait:.0f} s')
                SLEEP(wait)
        raise error

    def fetch_small(self, path, limit):
        """A manifest or a signature: at most `limit` bytes."""
        def attempt():
            deadline = self._clock() + SMALL_FILE_DEADLINE
            response = self._request(path)
            try:
                declared = _content_length(response)
                if declared is not None and declared > limit:
                    raise TooLarge(f'GET {path}: larger than {limit} bytes')
                body = bytearray()
                while True:
                    if self._clock() > deadline:
                        raise _Retry(FeedError(f'GET {path}: took longer than {SMALL_FILE_DEADLINE} s'))
                    try:
                        chunk = response.read(min(CHUNK, limit + 1 - len(body)))
                    except (http.client.HTTPException, OSError) as exc:
                        raise _Retry(FeedError(f'GET {path}: the body broke off ({type(exc).__name__})')) from None
                    if not chunk:
                        break
                    body += chunk
                    if len(body) > limit:
                        raise TooLarge(f'GET {path}: larger than {limit} bytes')
                if declared is not None and len(body) != declared:
                    raise _Retry(FeedError(f'GET {path}: the body broke off'))
                return bytes(body)
            finally:
                response.close()
        return self._with_retries(path, attempt)

    def fetch_blob(self, sha256, size, destination, path=None):
        """The blob into `destination`; FeedError unless it is exactly `size` bytes with this SHA-256."""
        if not _SHA256.fullmatch(sha256):
            raise FeedError('a manifest names a blob that is not a SHA-256')
        path = path or f'blobs/sha256/{sha256}'
        deadline = self._clock() + BLOB_DEADLINE_BASE + size / BLOB_MIN_RATE
        state = {'digest': hashlib.sha256(), 'received': 0}

        def first():
            response = self._request(path)
            declared = _content_length(response)
            if declared is not None and declared > size:
                response.close()
                raise FeedError(f'GET {path}: larger than the manifest says ({size} bytes)')
            return response

        def resume():
            return self._request(path, start=state['received'])

        with open(destination, 'wb') as out:
            response = self._with_retries(path, first, deadline)
            resumes = 0
            try:
                while True:
                    try:
                        self._drain(path, response, out, state, size, deadline)
                        break
                    except _Broken:
                        response.close()
                        if resumes >= RESUMES_PER_BLOB:
                            raise FeedError(f'GET {path}: the body broke off {resumes + 1} times') from None
                        resumes += 1
                        response = self._with_retries(path, resume if state['received'] else first, deadline)
                        if response.status == 200:                 # the range was ignored: start again
                            out.seek(0)
                            out.truncate()
                            state['digest'], state['received'] = hashlib.sha256(), 0
                        else:
                            match = _CONTENT_RANGE.fullmatch(response.headers.get('Content-Range') or '')
                            if not match or int(match.group(1)) != state['received']:
                                raise FeedError(f'GET {path}: the resumed answer does not start where the body '
                                                'broke off')
            finally:
                response.close()
            out.flush()
            os.fsync(out.fileno())
        if state['received'] != size or state['digest'].hexdigest() != sha256:
            raise FeedError(f'GET {path}: the blob is not the one the manifest names (size or SHA-256)')

    def _drain(self, path, response, out, state, size, deadline):
        while True:
            if self._clock() > deadline:
                raise FeedError(f'GET {path}: took longer than its time budget')
            try:
                chunk = response.read(CHUNK)
            except (http.client.HTTPException, OSError):
                raise _Broken() from None
            if not chunk:
                if state['received'] < size:
                    # http.client's read(n) ends a body that broke off with b'', not an error: what is left of the
                    # declared Content-Length tells the two apart. All of it arrived: the blob is another file.
                    if _content_length(response) is not None and getattr(response, 'length', None) == 0:
                        raise FeedError(f'GET {path}: the blob is not the one the manifest names (size or SHA-256)')
                    raise _Broken()
                return
            state['received'] += len(chunk)
            if state['received'] > size:
                raise FeedError(f'GET {path}: larger than the manifest says ({size} bytes)')
            state['digest'].update(chunk)
            out.write(chunk)


class OciClient(FeedClient):
    """The registry front's pull API (INT-08 section 3), with FeedClient's transport rules: GET only, https only, no
    redirect, three attempts, blobs resumed, no new request after the run's deadline or after a refused login.

    Login: `GET /v2/token?service=<host>&scope=repository:<name>:pull` with `Authorization: Basic <user>:<licence key>`,
    to the front's own host and never to an address a response names; the answer's token is a Bearer for that
    repository. A token that stops working mid-download (it lives 300 s, a Java database takes longer) is replaced at
    most TOKEN_REFRESHES times per run; a token that is refused when it is new ends the run's requests (HTTP 401).
    The key and the token are masked in everything this command writes (`remember_secret`)."""

    def __init__(self, base_url, licence_key, username, *, run_seconds, clock=None):
        super().__init__(base_url, licence_key, run_seconds=run_seconds, clock=clock)
        self.__basic = base64.b64encode(f'{username}:{licence_key}'.encode()).decode()
        remember_secret(licence_key, username)
        self.service = urllib.parse.urlsplit(self.base).netloc
        self._tokens, self._fresh, self._refreshes = {}, set(), 0

    @staticmethod
    def _repository_of(path):
        return re.split(r'/(?:manifests|blobs)/', path, maxsplit=1)[0]

    def _authorization(self, path):
        if path.startswith('token?'):
            return 'Basic ' + self.__basic
        return 'Bearer ' + self._token(self._repository_of(path))

    def _extra_headers(self, path):
        return {'Accept': OCI_MANIFEST_TYPE} if '/manifests/' in path else {}

    def _token(self, repository):
        if repository in self._tokens:
            return self._tokens[repository]
        query = urllib.parse.urlencode({'service': self.service, 'scope': f'repository:{repository}:pull'})
        body = self.fetch_small('token?' + query, MAX_TOKEN_BYTES)
        try:
            answer = json.loads(body.decode('utf-8'))
        except (ValueError, RecursionError):
            raise FeedError('the registry front\'s token endpoint answered something that is not JSON') from None
        token = (answer.get('token') or answer.get('access_token')) if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS or not _BEARER_TOKEN.fullmatch(token):
            raise FeedError('the registry front\'s token endpoint answered no usable token')
        remember_secret(token)
        self._tokens[repository] = token
        self._fresh.add(repository)
        return token

    def _request(self, path, *, start=0):
        response = super()._request(path, start=start)
        if not path.startswith('token?'):
            self._fresh.discard(self._repository_of(path))
        return response

    def _status_error(self, path, status, after):
        if status == 401 and not path.startswith('token?'):
            repository = self._repository_of(path)
            if repository in self._tokens and repository not in self._fresh and self._refreshes < TOKEN_REFRESHES:
                del self._tokens[repository]
                self._refreshes += 1
                return _Retry(FeedError(f'GET {path}: the registry token was not accepted (HTTP 401); asking for a new '
                                        'one'), 0)
        return super()._status_error(path, status, after)

    def fetch_manifest(self, repository, digest):
        """The image manifest `digest` names, as bytes: its SHA-256 is computed here and must be the signed digest
        before anything is read from it (the registry's own `Docker-Content-Digest` header is not consulted)."""
        body = self.fetch_small(f'{repository}/manifests/{digest}', MAX_OCI_MANIFEST_BYTES)
        if 'sha256:' + hashlib.sha256(body).hexdigest() != digest:
            raise FeedError(f'the manifest the registry served for {repository} is not the one the signed feed manifest '
                            f'names ({digest[:19]}...); nothing in it was used')
        return body

    def fetch_layer(self, repository, sha256, size, destination):
        self.fetch_blob(sha256, size, destination, path=f'{repository}/blobs/sha256:{sha256}')


@dataclass
class Package:
    """A verified manifest: its bytes, its signature and its parsed JSON."""

    prefix: str
    manifest_bytes: bytes
    signature_bytes: bytes
    manifest: dict

    @property
    def sequence(self):
        return self.manifest['sequence']

    @property
    def kind(self):
        return self.manifest['kind']

    @property
    def base_sequence(self):
        return self.manifest.get('base_sequence')


class Feed:
    """The packages this run applies: `latest/`, and for a delta its base snapshot. Each manifest is verified with the
    feed's public key before anything in it is used (format section 7: no blob is read for a refused manifest)."""

    def __init__(self, client, public_key_text):
        self.client = client
        self.public_key_text = public_key_text
        self._cache = {}

    def _get(self, name, load):
        if name not in self._cache:
            try:
                self._cache[name] = (load(), None)
            except StepFailed as exc:
                self._cache[name] = (None, exc)
        package, error = self._cache[name]
        if error is not None:
            raise error
        return package

    def latest(self):
        return self._get('latest', lambda: self._verified('latest/', retry=True))

    def base(self):
        """The delta's base snapshot (None when `latest/` is a snapshot)."""
        latest = self.latest()
        if latest.kind != 'delta':
            return None

        def load():
            package = self._verified(f'snapshots/{latest.base_sequence}/')
            if package.kind != 'snapshot' or package.sequence != latest.base_sequence:
                raise FeedError(f'snapshots/{latest.base_sequence}/ holds a {package.kind} with sequence '
                                f'{package.sequence}, not the base of the delta (not_the_base)')
            return package
        return self._get('base', load)

    def referenced_blobs(self):
        """The SHA-256 of every file the manifests read in this run list; None when `latest/` was not read."""
        packages = [package for package, _ in self._cache.values() if package is not None]
        if 'latest' not in self._cache or self._cache['latest'][0] is None:
            return None
        return {entry.get('sha256') for package in packages for entry in package.manifest.get('files') or []
                if isinstance(entry, dict)}

    def _verified(self, prefix, retry=False):
        exporter, sign, common = intel_feed()
        manifest_bytes = self.client.fetch_small(prefix + 'manifest.json', MAX_MANIFEST_BYTES)
        signature = self.client.fetch_small(prefix + 'manifest.json.minisig', MAX_SIGNATURE_BYTES)
        try:
            sign.verify_signature(manifest_bytes, signature, self.public_key_text)
        except common.ProducerError as exc:
            if not retry:
                raise FeedError(f'{prefix}manifest.json does not verify with the feed public key ({exc}); nothing in '
                                'it was used') from None
            # The two files of latest/ change together, but a reader can fall between them (format section 13).
            say(f'{prefix}manifest.json does not verify ({exc}); asking again in {LATEST_RETRY_WAIT} s')
            SLEEP(LATEST_RETRY_WAIT)
            return self._verified(prefix)
        try:
            manifest = exporter.load_manifest(manifest_bytes)
        except common.ProducerError as exc:
            raise FeedError(f'{prefix}manifest.json: {exc}') from None
        sequence, kind, base = manifest.get('sequence'), manifest.get('kind'), manifest.get('base_sequence')
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise FeedError(f'{prefix}manifest.json has no usable sequence')
        if kind not in ('snapshot', 'delta'):
            raise FeedError(f'{prefix}manifest.json is a {kind!r}, neither a snapshot nor a delta')
        if kind == 'delta' and (isinstance(base, bool) or not isinstance(base, int) or not 1 <= base < sequence):
            raise FeedError(f'{prefix}manifest.json is a delta without a usable base_sequence')
        # The package's lifetime (format sections 2 and 7: `expired`, `from_future`), checked here, before a blob is
        # asked for: the export refuses an expired package too, but only after every blob was fetched. A replayed
        # signed package therefore has 60 days at most, and the sequence check above bounds it further.
        now = _now()
        created, expires = common.parse_timestamp(manifest.get('created_at')), \
            common.parse_timestamp(manifest.get('not_after'))
        if created is None or expires is None or expires <= created:
            raise FeedError(f'{prefix}manifest.json has no usable created_at and not_after; nothing in it was used')
        if expires < now:
            raise FeedError(f'{prefix}manifest.json expired on {expires:%Y-%m-%dT%H:%M:%SZ} (sequence {sequence}); '
                            'nothing in it was used')
        if created > now + CLOCK_SKEW:
            raise FeedError(f'{prefix}manifest.json was created at {created:%Y-%m-%dT%H:%M:%SZ}, more than a day '
                            f'ahead of this clock (sequence {sequence}); nothing in it was used')
        return Package(prefix, manifest_bytes, signature, manifest)


class BlobCache:
    """Feed blobs on the volume, by SHA-256, kept between runs: a delta's day fetches only its own small files."""

    def __init__(self, root, client):
        self.root = root
        self.client = client
        self.used = set()

    def get(self, sha256, size):
        # Before the digest becomes a path: the manifests are signed and the export's planner has checked every entry,
        # but a name that is not a digest must never reach `os.path.join` (a cache miss removes what it names).
        if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
            raise FeedError('a manifest names a blob that is not a SHA-256')
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise FeedError('a manifest names a blob without a usable size')
        os.makedirs(self.root, exist_ok=True)
        path = os.path.join(self.root, sha256)
        self.used.add(sha256)
        if os.path.isfile(path) and not os.path.islink(path):
            if os.path.getsize(path) == size and _sha256_file(path) == sha256:
                return path
            say(f'the cached blob {sha256[:12]} is not the one the manifest names; fetching it again')
            os.remove(path)
        partial = os.path.join(self.root, f'.{sha256}.part')
        try:
            self.client.fetch_blob(sha256, size, partial)
            os.chmod(partial, 0o644)
            os.replace(partial, path)
        finally:
            if os.path.lexists(partial):
                os.remove(partial)
        _fsync_directory(self.root)
        return path

    def prune(self, keep):
        """Remove every cached blob not in `keep` (the blobs this run's manifests point at)."""
        if not os.path.isdir(self.root):
            return 0
        removed = 0
        for name in os.listdir(self.root):
            if name not in keep:
                path = os.path.join(self.root, name)
                if os.path.isfile(path) or os.path.islink(path):
                    os.remove(path)
                    removed += 1
        return removed


def make_package_directory(target, package, blobs):
    """`target` as a package directory the export reads: the verified manifest, its signature, and the blobs given
    ({sha256: cached path}) as `blobs/sha256/<hex>`."""
    os.makedirs(os.path.join(target, 'blobs', 'sha256'))
    with open(os.path.join(target, 'manifest.json'), 'wb') as out:
        out.write(package.manifest_bytes)
    with open(os.path.join(target, 'manifest.json.minisig'), 'wb') as out:
        out.write(package.signature_bytes)
    for sha256, path in blobs.items():
        _link_or_copy(path, os.path.join(target, 'blobs', 'sha256', sha256))
    return target


# -- the volume ----------------------------------------------------------------------------------------------------------

def link_target(component, generation):
    """The relative link the volume holds for `component`: `gen/osv/<id>`, `../gen/trivy-db/<id>`."""
    return ('../' if '/' in LINKS[component] else '') + f'gen/{component}/{generation}'


def generation_time(generation):
    return datetime.strptime(GENERATION_ID.fullmatch(generation)['stamp'], STAMP_FORMAT).replace(tzinfo=timezone.utc)


class Volume:

    def __init__(self, root):
        self.root = os.path.abspath(root)

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def check(self):
        """The volume is mounted and writable (a real file is written: a read-only mount may still say W_OK)."""
        if not os.path.isdir(self.root):
            raise Refused(f'{self.root} is not a directory: mount the scanner database volume there (it is not created '
                          'here, so a wrong path cannot fill the wrong disk)')
        probe = self.path(f'.write-test-{uuid.uuid4().hex[:8]}')
        try:
            with open(probe, 'wb'):
                pass
            os.remove(probe)
        except OSError as exc:
            raise Refused(f'{self.root} is not writable ({exc.strerror or type(exc).__name__})') from None
        for name in ('.lock', '.state', '.stage', '.trash', '.cache', 'gen'):
            os.makedirs(self.path(name), exist_ok=True)

    def generation_path(self, component, generation):
        return self.path('gen', component, generation)

    def current(self, component):
        """The id of the generation `component`'s link points at; None when there is no link yet."""
        link = self.path(LINKS[component])
        if not os.path.lexists(link):
            return None
        if not os.path.islink(link):
            raise LayoutProblem(f'{LINKS[component]} on the volume is not a generation link but a '
                                f'{"directory" if os.path.isdir(link) else "file"}: it was written by hand or by an '
                                'older tool. Move it aside when no scan runs (nothing was changed)')
        target = os.readlink(link)
        match = re.fullmatch(r'(?:\.\./)?gen/' + re.escape(component) + r'/(?P<id>[^/]+)', target)
        if not match or not GENERATION_ID.fullmatch(match['id']) or target != link_target(component, match['id']):
            raise LayoutProblem(f'{LINKS[component]} points at {target[:120]!r}, not at a generation of {component}')
        if not os.path.isdir(self.generation_path(component, match['id'])) or \
                os.path.islink(self.generation_path(component, match['id'])):
            raise LayoutProblem(f'{LINKS[component]} points at generation {match["id"]}, which is not there')
        return match['id']

    def generations(self, component):
        directory = self.path('gen', component)
        if not os.path.isdir(directory):
            return []
        return sorted(name for name in os.listdir(directory)
                      if GENERATION_ID.fullmatch(name) and os.path.isdir(os.path.join(directory, name))
                      and not os.path.islink(os.path.join(directory, name)))

    def read_complete(self, component, generation):
        path = os.path.join(self.generation_path(component, generation), COMPLETE)
        try:
            if os.path.islink(path) or os.path.getsize(path) > MAX_COMPLETE_BYTES:
                raise LayoutProblem(f'generation {component}/{generation} has an unusable {COMPLETE}')
            with open(path, encoding='utf-8') as handle:
                complete = json.load(handle)
        except FileNotFoundError:
            raise LayoutProblem(f'generation {component}/{generation} has no {COMPLETE}: it was never finished') from None
        except (OSError, ValueError, RecursionError):
            raise LayoutProblem(f'generation {component}/{generation} has an unreadable {COMPLETE}') from None
        files = complete.get('files') if isinstance(complete, dict) else None
        if complete.get('schema') != COMPLETE_SCHEMA or complete.get('component') != component \
                or complete.get('generation') != generation or not isinstance(files, dict):
            raise LayoutProblem(f'{COMPLETE} of generation {component}/{generation} does not describe it')
        return complete

    @staticmethod
    def inventory(directory, sync=False):
        """{relative path: {size, sha256}} of every file under `directory` but `.complete`. A symlink or anything that
        is not a file or a directory is a LayoutProblem: a generation holds plain files only."""
        files = {}
        for current, names, entries in os.walk(directory):
            for name in names + entries:
                path = os.path.join(current, name)
                if os.path.islink(path):
                    raise LayoutProblem(f'{os.path.relpath(path, directory)} is a symbolic link; a generation holds '
                                        'plain files only')
            for name in entries:
                path = os.path.join(current, name)
                relative = os.path.relpath(path, directory).replace(os.sep, '/')
                if relative == COMPLETE:
                    continue
                if not os.path.isfile(path):
                    raise LayoutProblem(f'{relative} is not a plain file')
                files[relative] = {'size': os.path.getsize(path), 'sha256': _sha256_file(path, sync=sync)}
            if sync:
                _fsync_directory(current)
        return files

    def verify(self, component, generation, complete):
        """What no longer matches `.complete` in that generation (missing, changed or extra files); [] when it all does."""
        try:
            actual = self.inventory(self.generation_path(component, generation))
        except LayoutProblem as exc:
            return [str(exc)]
        expected = complete['files']
        problems = [f'{path} is missing' for path in sorted(set(expected) - set(actual))]
        problems += [f'{path} changed' for path in sorted(set(expected) & set(actual)) if expected[path] != actual[path]]
        problems += [f'{path} is not in {COMPLETE}' for path in sorted(set(actual) - set(expected))]
        if len(problems) > 5:
            problems = problems[:5] + [f'and {len(problems) - 5} more']
        return [f'generation {component}/{generation}: {problem}' for problem in problems]

    def promote(self, component, directory, label, source):
        """Make the finished stage `directory` a generation: write `.complete`, sync, one rename. Returns its id."""
        label = re.sub(r'[^A-Za-z0-9._-]', '-', str(label))[:48].lstrip('.-_') or 'x'
        files = self.inventory(directory, sync=True)
        if not files:
            raise StepFailed(f'the new generation of {component} holds no file; the live generation stays')
        parent = self.path('gen', component)
        os.makedirs(parent, exist_ok=True)
        stamp = _now().strftime(STAMP_FORMAT)
        generation, number = f'{stamp}-{label}', 1
        while os.path.lexists(os.path.join(parent, generation)):
            number += 1
            generation = f'{stamp}-{label}.{number}'
        complete = {'schema': COMPLETE_SCHEMA, 'component': component, 'generation': generation,
                    'created_at': _now().strftime('%Y-%m-%dT%H:%M:%SZ'), 'source': _scrubbed(source), 'files': files}
        with open(os.path.join(directory, COMPLETE), 'w', encoding='utf-8') as out:
            json.dump(complete, out, indent=1, sort_keys=True)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
        os.chmod(directory, 0o755)
        _fsync_directory(directory)
        os.rename(directory, os.path.join(parent, generation))
        _fsync_directory(parent)
        return generation

    def swap(self, component, generation, run_id):
        """Point `component`'s link at `generation` in one step: a new link, renamed over the old one."""
        link = self.path(LINKS[component])
        parent = os.path.dirname(link)
        os.makedirs(parent, exist_ok=True)
        temporary = os.path.join(parent, f'.{os.path.basename(link)}.new-{run_id}')
        if os.path.lexists(temporary):
            os.remove(temporary)
        os.symlink(link_target(component, generation), temporary)
        try:
            os.replace(temporary, link)
        finally:
            if os.path.lexists(temporary):
                os.remove(temporary)
        _fsync_directory(parent)

    def discard(self, path, run_id):
        """Move `path` to `.trash/` (a single rename: nothing half-deleted stays visible), then delete it."""
        target = self.path('.trash', f'{os.path.basename(path)}-{run_id}-{uuid.uuid4().hex[:6]}')
        os.rename(path, target)
        shutil.rmtree(target, ignore_errors=True)


# -- the lock (README 2.4) ------------------------------------------------------------------------------------------------

class VolumeLock:
    """`flock` on `.lock/updater.lock`; where the file system has no `flock`, a lease directory whose heartbeat a
    thread renews every minute (stale after 15 minutes). It covers the CronJob, hand-started Jobs and rollbacks."""

    def __init__(self, volume, run_id):
        self.directory = volume.path('.lock')
        self.volume = volume
        self.run_id = run_id
        self._handle = None
        self._lease = None
        self._stop = threading.Event()
        self._thread = None

    def acquire(self):
        os.makedirs(self.directory, exist_ok=True)
        handle = open(os.path.join(self.directory, 'updater.lock'), 'a+')
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                return False
            if exc.errno in (errno.ENOLCK, errno.ENOSYS, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                say('the volume has no flock; taking the lease directory instead')
                return self._take_lease()
            raise
        self._handle = handle
        return True

    def _take_lease(self):
        lease = os.path.join(self.directory, 'lease')
        for attempt in (1, 2):
            try:
                os.mkdir(lease)
                break
            except FileExistsError:
                heartbeat = os.path.join(lease, 'heartbeat')
                try:
                    age = time.time() - os.stat(heartbeat if os.path.exists(heartbeat) else lease).st_mtime
                except OSError:
                    age = 0
                if attempt == 2 or age <= LEASE_STALE_SECONDS:
                    return False
                say(f'the lease was not renewed for {age / 60:.0f} minutes: its run is gone; taking it over')
                try:
                    self.volume.discard(lease, self.run_id)
                except OSError:
                    return False
        with open(os.path.join(lease, 'owner'), 'w', encoding='utf-8') as out:
            out.write(self.run_id + '\n')
        with open(os.path.join(lease, 'heartbeat'), 'w', encoding='utf-8'):
            pass
        self._lease = lease
        self._thread = threading.Thread(target=self._beat, name='scanner-data-update-lease', daemon=True)
        self._thread.start()
        return True

    def _beat(self):
        while not self._stop.wait(HEARTBEAT_SECONDS):
            try:
                os.utime(os.path.join(self._lease, 'heartbeat'))
            except OSError:
                pass

    def release(self):
        if self._thread is not None:
            self._stop.set()
            self._thread.join(10)
            self._thread = None
        if self._lease is not None:
            try:
                with open(os.path.join(self._lease, 'owner'), encoding='utf-8') as handle:
                    mine = handle.read().strip() == self.run_id
                if mine:
                    shutil.rmtree(self._lease, ignore_errors=True)
            except OSError:
                pass
            self._lease = None
        if self._handle is not None:
            self._handle.close()
            self._handle = None


# -- state: status.json and history.jsonl (README 2.5) ---------------------------------------------------------------------

def read_status(volume):
    path = volume.path('.state', 'status.json')
    try:
        with open(path, encoding='utf-8') as handle:
            status = json.load(handle)
        if isinstance(status, dict) and isinstance(status.get('components'), dict):
            return status
        say('.state/status.json is not in this command\'s format; starting a new one')
    except FileNotFoundError:
        pass
    except (OSError, ValueError, RecursionError):
        say('.state/status.json cannot be read; starting a new one')
    return {'schema': 1, 'components': {}}


def write_state(volume, status, event):
    status = _scrubbed(status)
    _write_atomic(volume.path('.state', 'status.json'), (json.dumps(status, indent=1, sort_keys=True) + '\n').encode())
    with open(volume.path('.state', 'history.jsonl'), 'a', encoding='utf-8') as out:
        out.write(json.dumps(_scrubbed(event), sort_keys=True) + '\n')
        out.flush()
        os.fsync(out.fileno())


# -- one run ---------------------------------------------------------------------------------------------------------------

@dataclass
class StepResult:
    component: str
    result: str                      # updated, unchanged, nothing_to_do, held, disabled, failed
    message: str
    generation: str | None = None
    source: dict | None = None
    drift: list = field(default_factory=list)

    @property
    def failed(self):
        return self.result == 'failed' or bool(self.drift)


def run_export(argv):
    """Run export_scanner_db.py; (exit code, stdout, stderr). A function of its own so the tests can run it in their
    own process with a fixed clock."""
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': os.environ.get('HOME', '/tmp'), 'LANG': 'C.UTF-8'}
    if os.environ.get('TMPDIR'):
        env['TMPDIR'] = os.environ['TMPDIR']
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=EXPORT_TIMEOUT_SECONDS,
                                   check=False)
    except subprocess.TimeoutExpired:
        return 124, '', f'the export took longer than {EXPORT_TIMEOUT_SECONDS} s and was stopped'
    return completed.returncode, completed.stdout, completed.stderr


def run_depcheck_update(volume_root, java_opts):
    """`runner.py depcheck-update --volume <stage>`: Dependency-Check builds its database in the stage. Its output goes to
    the log line by line, scrubbed. Returns its exit code."""
    argv = [sys.executable, '-B', RUNNER_SCRIPT, 'depcheck-update', f'--volume={volume_root}']
    if java_opts:
        argv.append(f'--java-opts={java_opts}')
    try:
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace')
    except OSError as exc:
        say(f'depcheck-update could not be started ({type(exc).__name__})')
        return 127
    with process.stdout:
        for line in process.stdout:
            print(f'  {scrub(line.rstrip())}', file=sys.stderr, flush=True)
    return process.wait()



# -- Trivy's databases from the registry front (task A2) ---------------------------------------------------------------

def common_timestamp(value):
    return intel_feed()[2].parse_timestamp(value)


def trivy_reference(section, component):
    """`{repository, tag, digest, created}` for `component` from the signed `trivy-db` section (the `java` entry for the
    Java database), every field checked: the repository is a path on the front (no host, no `..`), the digest a SHA-256,
    the time one this clock can believe. StepFailed otherwise."""
    entry = section.get('java') if component == 'trivy-java-db' else section
    if not isinstance(entry, dict):
        raise StepFailed('the signed trivy-db section has no java entry; the live generation stays')
    if entry.get('kind') not in (None, 'oci') or section.get('kind') not in (None, 'oci'):
        raise StepFailed('the signed trivy-db section is not an OCI reference; the live generation stays')
    repository, tag, digest, created = (entry.get(name) for name in ('repository', 'tag', 'digest', 'created'))
    if not isinstance(repository, str) or len(repository) > 255 or not _OCI_NAME.fullmatch(repository) \
            or '.' in repository.split('/', 1)[0]:
        raise StepFailed('the signed trivy-db section names a repository that is not a path on the registry front '
                         '(no host, lower case); the live generation stays')
    if not isinstance(tag, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', tag):
        raise StepFailed('the signed trivy-db section names a tag that is not an OCI tag; the live generation stays')
    if not isinstance(digest, str) or not _OCI_DIGEST.fullmatch(digest):
        raise StepFailed('the signed trivy-db section names a digest that is not sha256:<64 hex>; the live generation '
                         'stays')
    moment = common_timestamp(created)
    if moment is None or moment > _now() + CLOCK_SKEW:
        raise StepFailed('the signed trivy-db section has no usable created time; the live generation stays')
    return {'repository': repository, 'tag': tag, 'digest': digest, 'created': created}


def trivy_layer(manifest_bytes, component):
    """The one layer of a verified image manifest as `{sha256, size}`: an OCI image manifest with a single layer of the
    media type `component`'s database has, within MAX_LAYER_BYTES. StepFailed otherwise."""
    media_type = TRIVY_LAYERS[component][0]
    try:
        manifest = json.loads(manifest_bytes.decode('utf-8'))
    except (ValueError, RecursionError):
        raise StepFailed('the image manifest is not JSON; the live generation stays') from None
    layers = manifest.get('layers') if isinstance(manifest, dict) else None
    if not isinstance(manifest, dict) or manifest.get('schemaVersion') != 2 \
            or manifest.get('mediaType', OCI_MANIFEST_TYPE) != OCI_MANIFEST_TYPE \
            or not isinstance(layers, list) or len(layers) != 1 or not isinstance(layers[0], dict):
        raise StepFailed('the image manifest is not an OCI image manifest with one layer; the live generation stays')
    layer = layers[0]
    match = _OCI_DIGEST.fullmatch(layer.get('digest') if isinstance(layer.get('digest'), str) else '')
    size = layer.get('size')
    if layer.get('mediaType') != media_type or not match or isinstance(size, bool) or not isinstance(size, int) \
            or not 1 <= size <= MAX_LAYER_BYTES:
        raise StepFailed(f'the image manifest\'s layer is not a {media_type} layer of a usable digest and size '
                         f'(at most {MAX_LAYER_BYTES} bytes); the live generation stays')
    return {'sha256': match.group(1), 'size': size}


def unpack_trivy_layer(layer_path, destination, component):
    """Unpack the verified layer (a tar.gz) into `destination`: exactly the database file and `metadata.json` of
    `component`, regular files at the top level, nothing else, within MAX_EXTRACTED_BYTES; no member is ever passed to
    `extract` (each is copied by name from this list). `metadata.json` must name the schema this Trivy reads. Returns
    its parsed content."""
    _, expected, schema = TRIVY_LAYERS[component]
    written, total = {}, 0
    try:
        with tarfile.open(layer_path, mode='r|gz') as archive:
            for member in archive:
                name = member.name[2:] if member.name.startswith('./') else member.name
                if member.isdir() and name in ('', '.'):
                    continue
                if not member.isreg() or name not in expected or name in written:
                    raise StepFailed(f'the layer holds {name[:60]!r}, which is not one of {", ".join(expected)} (or '
                                     'not a plain file, or twice); nothing of it was kept')
                # tarfile takes a size from a pax `GNU.sparse.realsize`/`size` record as it is: a negative one reads as
                # an empty file and would lower the running total, a sparse map makes up content. Neither is in a
                # Trivy layer.
                if member.size < 0 or member.sparse is not None or member.type == tarfile.GNUTYPE_SPARSE \
                        or any(key.startswith('GNU.sparse.') for key in member.pax_headers):
                    raise StepFailed(f'the layer holds {name!r} as a sparse file or with a size that is not one; '
                                     'nothing of it was kept')
                total += member.size
                if total > MAX_EXTRACTED_BYTES:
                    raise StepFailed(f'the layer unpacks to more than {MAX_EXTRACTED_BYTES} bytes; nothing of it was kept')
                source = archive.extractfile(member)
                descriptor = os.open(os.path.join(destination, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                copied = 0
                with os.fdopen(descriptor, 'wb') as out:
                    for chunk in iter(lambda: source.read(CHUNK), b''):
                        copied += len(chunk)
                        if copied > member.size:
                            raise StepFailed(f'the layer\'s {name!r} is longer than its header says; nothing of it '
                                             'was kept')
                        out.write(chunk)
                    out.flush()
                    os.fsync(out.fileno())
                if copied != member.size:
                    raise StepFailed(f'the layer\'s {name!r} is shorter than its header says; nothing of it was kept')
                written[name] = member.size
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        raise StepFailed(f'the layer cannot be unpacked ({type(exc).__name__}); nothing of it was kept') from None
    missing = [name for name in expected if not written.get(name)]
    if missing:
        raise StepFailed(f'the layer lacks {", ".join(missing)} (or it is empty); nothing of it was kept')
    try:
        with open(os.path.join(destination, 'metadata.json'), 'rb') as handle:
            data = handle.read(MAX_METADATA_BYTES + 1)
        metadata = json.loads(data.decode('utf-8')) if len(data) <= MAX_METADATA_BYTES else None
    except (OSError, ValueError, RecursionError):
        metadata = None
    version = metadata.get('Version') if isinstance(metadata, dict) else None
    if isinstance(version, bool) or version != schema:
        raise StepFailed(f'metadata.json does not name schema version {schema} (the one this Trivy reads); nothing of '
                         'the layer was kept')
    return {key: (value if isinstance(value, (str, int)) and not isinstance(value, bool) else None)
            for key, value in metadata.items() if key in ('Version', 'UpdatedAt', 'NextUpdate', 'DownloadedAt')}


# -- the Maven POM repository (INT-09-MVN-B, owner decision t54) ---------------------------------------------------------
#
# Trivy's `--offline-scan` reads a Maven project's parents and BOMs from the local repository only (Trivy 0.77.0 still
# has no CLI flag or environment variable for it — verified in `pkg/dependency/parser/java/pom/{parse,settings}.go`; it
# reads `$HOME/.m2/repository`, measured on 0.74.0 in internal review evidence INT-09). This
# step keeps such a repository on the volume, POM files only, filled from MAVEN_REPOSITORY_URL (Maven Central by
# default) for the parents and BOMs the operator lists in MAVEN_POM_SEEDS. Each seed is opened as a BOM: its parents,
# the BOMs it imports, and every artifact its dependencyManagement manages, with their dependencies, transitively (a
# project dependency without a version takes it from that list, so its POM and its subtree are in the closure).

_MAVEN_GROUP = re.compile(r'\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\Z')
_MAVEN_ARTIFACT = re.compile(r'\A[A-Za-z0-9_][A-Za-z0-9_.-]*\Z')
_MAVEN_VERSION = re.compile(r'\A[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z')
_MAVEN_PROPERTY = re.compile(r'\$\{([^${}]{1,200})\}')
_MAVEN_SHA1 = re.compile(rb'\A\s*([0-9a-fA-F]{40})(?:\s|\Z)')
_MAVEN_EXACT_RANGE = re.compile(r'\A\[([^\[\](),\s]+)\]\Z')       # `[1.2.3]`: exactly 1.2.3


def maven_coordinate(group, artifact, version):
    """`(groupId, artifactId, version)` when all three are plain coordinates that can become a path and a URL safely
    (letters, digits, `_`, `-`, `.`, and `+` in a version; no `..`, no empty group segment); None otherwise. Nothing that
    is not one ever becomes a path or a request."""
    if not all(isinstance(value, str) for value in (group, artifact, version)):
        return None
    if len(group) > 200 or len(artifact) > 200 or len(version) > 100:
        return None
    if not (_MAVEN_GROUP.fullmatch(group) and _MAVEN_ARTIFACT.fullmatch(artifact)
            and _MAVEN_VERSION.fullmatch(version)) or '..' in artifact or '..' in version:
        return None
    return group, artifact, version


def maven_label(coordinate):
    return ':'.join(coordinate)


def maven_pom_path(coordinate):
    """The coordinate's path in a Maven repository: `org/example/lib/1.0/lib-1.0.pom`."""
    group, artifact, version = coordinate
    return '/'.join(group.split('.') + [artifact, version, f'{artifact}-{version}.pom'])


class PomRefused(Exception):
    """A POM this command does not keep; the message says why (it goes into the summary)."""


class MavenMissing(FeedError):
    """The Maven repository has no such file (HTTP 404 or 410)."""


class MavenRateLimited(FeedError):
    """The Maven repository asked us to slow down (HTTP 429)."""


@dataclass
class RawPom:
    """What this command reads from a POM, as written (properties not yet replaced)."""

    group: str | None
    artifact: str | None
    version: str | None
    parent: tuple | None
    properties: dict
    management: list
    dependencies: list


def _local_name(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


def _xml_children(element, name):
    return [] if element is None else [item for item in element if _local_name(item.tag) == name]


def _xml_child(element, name):
    found = _xml_children(element, name)
    return found[0] if found else None


def _xml_text(element, name):
    item = _xml_child(element, name)
    text = (item.text or '').strip() if item is not None else ''
    return text or None


def _pom_dependencies(element):
    return [{'group': _xml_text(item, 'groupId'), 'artifact': _xml_text(item, 'artifactId'),
             'version': _xml_text(item, 'version'), 'type': _xml_text(item, 'type') or 'jar',
             'classifier': _xml_text(item, 'classifier') or '', 'scope': (_xml_text(item, 'scope') or '').lower(),
             'optional': (_xml_text(item, 'optional') or '').lower() == 'true'}
            for item in _xml_children(_xml_child(element, 'dependencies'), 'dependency')]


def _refuse_dtd(*_ignored):
    raise PomRefused('it declares a DTD or an entity')


def _check_no_dtd(data):
    """Expat reads `data` once with a handler for a DOCTYPE and one for an entity declaration, each of which refuses; the
    parser that builds the tree is never given a document that has either. Whatever the document's encoding (the byte
    check in `parse_pom` only sees ASCII and UTF-8 spellings), a DTD is found here, and nothing is ever expanded."""
    checker = expat.ParserCreate()
    checker.StartDoctypeDeclHandler = _refuse_dtd
    checker.EntityDeclHandler = _refuse_dtd
    try:
        checker.Parse(data, True)
    except expat.ExpatError:
        raise PomRefused('it is not well-formed XML') from None


def parse_pom(data):
    """A POM's coordinates, parent, properties, dependencyManagement and dependencies (profiles are not read). Refused
    (PomRefused): more than MAVEN_MAX_POM_BYTES, input that is not UTF-8 (a NUL byte or a UTF-16/UTF-32 byte order mark),
    a DTD or an entity declaration in any encoding (a POM has neither: expat's DOCTYPE and entity-declaration handlers
    refuse before the tree is built, so nothing is ever expanded), XML that is not well formed, or a root element that is
    not `<project>`. A property value longer than MAVEN_MAX_VALUE_CHARS is dropped (read as not defined)."""
    if len(data) > MAVEN_MAX_POM_BYTES:
        raise PomRefused(f'larger than {MAVEN_MAX_POM_BYTES} bytes')
    if b'\x00' in data or data.startswith((b'\xff\xfe', b'\xfe\xff')):
        raise PomRefused('it is not UTF-8 (a NUL byte or a UTF-16/UTF-32 byte order mark)')
    lowered = data.lower()
    if b'<!doctype' in lowered or b'<!entity' in lowered:
        raise PomRefused('it declares a DTD or an entity')
    try:
        _check_no_dtd(data)
        root = ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, RecursionError):
        raise PomRefused('it is not well-formed XML') from None
    if _local_name(root.tag) != 'project':
        raise PomRefused('its root element is not <project>')
    parent = _xml_child(root, 'parent')
    properties = {}
    for item in _xml_children(root, 'properties')[:1]:
        for entry in item:
            name = _local_name(entry.tag)
            value = (entry.text or '').strip()
            if name and len(value) <= MAVEN_MAX_VALUE_CHARS:
                properties[name] = value
    return RawPom(
        group=_xml_text(root, 'groupId'), artifact=_xml_text(root, 'artifactId'), version=_xml_text(root, 'version'),
        parent=None if parent is None else (_xml_text(parent, 'groupId'), _xml_text(parent, 'artifactId'),
                                             _xml_text(parent, 'version')),
        properties=properties, management=_pom_dependencies(_xml_child(root, 'dependencyManagement')),
        dependencies=_pom_dependencies(root))


def _interpolate(value, context):
    """`value` with every `${name}` that `context` knows replaced, repeatedly (a property may name another); an unknown
    one stays, so the result is not a coordinate and is never asked for. The expansion keeps a running length and stops
    as soon as the result would pass MAVEN_MAX_VALUE_CHARS: `value` is then returned as it was given (it still holds its
    `${`, so it is never a coordinate), and a value that is already longer than that is not expanded at all."""
    if not isinstance(value, str) or '${' not in value:
        return value
    if len(value) > MAVEN_MAX_VALUE_CHARS:
        return value
    current = value
    for _ in range(10):
        pieces, length, position = [], 0, 0
        for match in _MAVEN_PROPERTY.finditer(current):
            pieces.append(current[position:match.start()])
            replacement = context.get(match.group(1), match.group(0))
            length += (match.start() - position) + len(replacement)
            if length > MAVEN_MAX_VALUE_CHARS:
                return value
            pieces.append(replacement)
            position = match.end()
        pieces.append(current[position:])
        length += len(current) - position
        if length > MAVEN_MAX_VALUE_CHARS:
            return value
        expanded = ''.join(pieces)
        if expanded == current:
            break
        current = expanded
    return current


@dataclass
class EffectivePom:
    """A POM after inheritance and imports, as far as the repository's content depends on it."""

    coordinate: tuple
    properties: dict          # the parent's properties, overridden by this POM's (not yet replaced)
    raw_management: list      # this POM's dependencyManagement entries, then the inherited ones it does not override
    raw_dependencies: list    # likewise for dependencies (a parent's dependencies are inherited)
    management: dict          # (groupId, artifactId) -> version, imported BOMs included (the first declaration wins)
    dependencies: list        # (groupId, artifactId, version or None, scope, optional)


def _entry_key(entry):
    return entry['group'], entry['artifact'], entry['type'], entry['classifier']


class PomResolver:
    """Maven's effective model, as far as this repository needs it: the parent's properties, dependencyManagement and
    dependencies are inherited (this POM's own entries win), every `${...}` is replaced in this POM's context
    (`project.version` is this POM's), and the BOMs imported with `<scope>import</scope>` add the entries not managed
    yet. `closure(seeds)` walks what a project with one of the seeds as its parent (or imported BOM) may need."""

    def __init__(self, store):
        self.store = store
        self.unusable = set()
        self._models = {}

    def _note_unusable(self, group, artifact, version, why):
        if len(self.unusable) < 10 * MAVEN_LISTED:
            self.unusable.add(_short(f'{group}:{artifact}:{version} ({why})')[:300])

    def effective(self, coordinate, chain=()):
        if coordinate in self._models:
            return self._models[coordinate]
        if coordinate in chain or len(chain) > MAVEN_MAX_PARENT_DEPTH:
            self._note_unusable(*coordinate, 'a parent or import cycle, or too long a chain')
            return None
        raw = self.store.pom(coordinate)
        model = None if raw is None else self._build(coordinate, raw, chain + (coordinate,))
        self._models[coordinate] = model
        return model

    def _build(self, coordinate, raw, chain):
        parent = None
        if raw.parent is not None:
            parent_coordinate = maven_coordinate(*(_interpolate(value, raw.properties) for value in raw.parent))
            if parent_coordinate is None:
                self._note_unusable(*raw.parent, 'a parent that is not a plain coordinate')
            else:
                parent = self.effective(parent_coordinate, chain)
        properties = dict(parent.properties) if parent is not None else {}
        properties.update(raw.properties)
        context = dict(properties)
        own = {'groupId': raw.group or (raw.parent[0] if raw.parent else None), 'artifactId': raw.artifact,
               'version': raw.version or (raw.parent[2] if raw.parent else None)}
        for prefix in ('', 'pom.', 'project.'):
            context.update({prefix + name: value for name, value in own.items() if value})
        if raw.parent is not None:
            for prefix in ('parent.', 'project.parent.'):
                context.update({prefix + name: value for name, value in zip(('groupId', 'artifactId', 'version'),
                                                                            raw.parent) if value})
        inherited_management = parent.raw_management if parent is not None else []
        inherited_dependencies = parent.raw_dependencies if parent is not None else []
        own_keys = {_entry_key(entry) for entry in raw.management}
        raw_management = list(raw.management) + [entry for entry in inherited_management
                                                 if _entry_key(entry) not in own_keys]
        own_keys = {_entry_key(entry) for entry in raw.dependencies}
        raw_dependencies = list(raw.dependencies) + [entry for entry in inherited_dependencies
                                                     if _entry_key(entry) not in own_keys]
        management, imports = {}, []
        for entry in raw_management:
            group, artifact, version = (_interpolate(entry[name], context) for name in ('group', 'artifact', 'version'))
            if entry['scope'] == 'import' and _interpolate(entry['type'], context) == 'pom':
                imported = maven_coordinate(group, artifact, version)
                if imported is None:
                    self._note_unusable(group, artifact, version, 'an imported BOM that is not a plain coordinate')
                else:
                    imports.append(imported)
            elif group and artifact and version:
                management.setdefault((group, artifact), version)
        for imported in imports:
            model = self.effective(imported, chain)
            if model is not None:
                for key, value in model.management.items():
                    management.setdefault(key, value)
        dependencies = []
        for entry in raw_dependencies:
            group, artifact = _interpolate(entry['group'], context), _interpolate(entry['artifact'], context)
            version = _interpolate(entry['version'], context) if entry['version'] else management.get((group, artifact))
            dependencies.append((group, artifact, version, entry['scope'], entry['optional']))
        return EffectivePom(coordinate, properties, raw_management, raw_dependencies, management, dependencies)

    def closure(self, seeds):
        """Every POM a project with one of `seeds` as its parent (or imported BOM) may need: the seed's own chain and
        imports, each managed artifact, and their followed dependencies, transitively. A dependency's version is the
        seed's managed one (the root's dependencyManagement applies to the whole tree) and the one its POM declares;
        both are taken when they differ, so the repository holds whichever one Trivy picks."""
        for seed in seeds:
            root = self.effective(seed)
            if root is None:
                continue
            pending = deque((group, artifact, version) for (group, artifact), version in root.management.items())
            pending.extend((group, artifact, version) for group, artifact, version, scope, optional in root.dependencies
                           if scope in MAVEN_FOLLOWED_SCOPES and not optional)
            seen = set()
            while pending:
                group, artifact, version = pending.popleft()
                exact = _MAVEN_EXACT_RANGE.fullmatch(version) if isinstance(version, str) else None
                coordinate = maven_coordinate(group, artifact, exact.group(1) if exact else version)
                if coordinate is None:
                    self._note_unusable(group, artifact, version, 'not a plain coordinate (an unknown property, a '
                                        'version range or no version)')
                    continue
                if coordinate in seen:
                    continue
                seen.add(coordinate)
                model = self.effective(coordinate)
                if model is None:
                    continue
                for d_group, d_artifact, d_version, scope, optional in model.dependencies:
                    if scope not in MAVEN_FOLLOWED_SCOPES or optional:
                        continue
                    candidates = [value for value in dict.fromkeys((root.management.get((d_group, d_artifact)),
                                                                    d_version)) if value]
                    if not candidates:
                        self._note_unusable(d_group, d_artifact, None, 'no version')
                    pending.extend((d_group, d_artifact, value) for value in candidates)


class MavenClient(FeedClient):
    """GET requests to a Maven repository (MAVEN_REPOSITORY_URL): FeedClient's transport rules (https only, no redirect,
    three attempts on a transient failure, no request after the run's deadline), no credential, and one request at a
    time, at most one every MAVEN_REQUEST_INTERVAL seconds. 404/410 is MavenMissing; a 429 is tried again after its
    Retry-After when that is at most RETRY_AFTER_MAX, else it ends the step's requests; 401/403 end them too."""

    user_agent = MAVEN_USER_AGENT

    def __init__(self, base_url, *, run_seconds, clock=None):
        super().__init__(checked_base_url(base_url, 'MAVEN_REPOSITORY_URL'), None, run_seconds=run_seconds, clock=clock)
        self._last_request = None

    def _authorization(self, path):
        return None

    def _request(self, path, *, start=0):
        if self._last_request is not None:
            wait = MAVEN_REQUEST_INTERVAL - (self._clock() - self._last_request)
            if wait > 0:
                SLEEP(wait)
        self._last_request = self._clock()
        return super()._request(path, start=start)

    def _status_error(self, path, status, after):
        if status in (404, 410):
            return MavenMissing(f'GET {path}: not found (HTTP {status})')
        if status == 429:
            return _Retry(MavenRateLimited(f'GET {path}: the Maven repository asked to slow down (HTTP 429)'), after)
        if status in (401, 403):
            self.stopped = FeedError(f'GET {path}: the Maven repository refused the request (HTTP {status}); no further '
                                     'request is made in this run')
            return self.stopped
        if 300 <= status < 400:
            return FeedError(f'GET {path}: the Maven repository answered a redirect (HTTP {status}); a redirect is never '
                             'followed')
        return super()._status_error(path, status, after)

    def stop_reason(self, exc):
        if self._clock() >= self._deadline:
            return 'deadline'
        if isinstance(exc, MavenRateLimited):
            return 'rate_limited'
        if self.stopped is not None:
            return 'denied'
        return 'unreachable'


class PomStore:
    """Where the closure's POMs come from, in this order: the stage (taken already in this run), the live generation (as
    a hard link: a released POM never changes), the repository (a download, verified). Every POM taken lands in the
    stage at its coordinate path, so the stage ends up holding exactly the closure. Once the repository stops answering
    (or a budget is spent) the walk goes on with what the live generation has; what it still lacks is `pending`."""

    def __init__(self, root, live, client, known_missing, today):
        self.root, self.live, self.client, self.today = root, live, client, today
        self.known_missing = {label: day for label, day in (known_missing or {}).items()
                              if isinstance(label, str) and isinstance(day, str)}
        self.missing, self.refused = {}, {}
        self.files, self.pending = set(), set()
        self.bytes = self.fetched = self.linked = 0
        self.stopped = None                       # (reason, message)
        self._taken = {}

    def stop(self, reason, message):
        if self.stopped is None:
            self.stopped = (reason, _short(message))
            say(f'maven: {_short(message)}; no further request to the Maven repository in this run')

    def pom(self, coordinate):
        relative = maven_pom_path(coordinate)
        if relative not in self._taken:
            self._taken[relative] = self._take(coordinate, relative)
        return self._taken[relative]

    def _room(self, size):
        if len(self.files) >= MAVEN_MAX_POMS or self.bytes + size > MAVEN_MAX_REPOSITORY_BYTES:
            self.stop('size', f'the repository reached its size cap ({MAVEN_MAX_POMS} POMs or '
                              f'{MAVEN_MAX_REPOSITORY_BYTES} bytes)')
            return False
        return True

    def _keep(self, relative, size):
        self.files.add(relative)
        self.bytes += size

    def _take(self, coordinate, relative):
        label = maven_label(coordinate)
        target = os.path.join(self.root, *relative.split('/'))
        held = os.path.join(self.live, *relative.split('/')) if self.live else None
        if held and os.path.isfile(held) and not os.path.islink(held):
            if not self._room(os.path.getsize(held)):
                self.pending.add(label)
                return None
            os.makedirs(os.path.dirname(target), exist_ok=True)
            _link_or_copy(held, target)
            with open(target, 'rb') as handle:
                data = handle.read(MAVEN_MAX_POM_BYTES + 1)
            try:
                raw = parse_pom(data)
            except PomRefused as exc:
                os.remove(target)
                self.refused[label] = str(exc)
                return None
            self._keep(relative, len(data))
            self.linked += 1
            return raw
        day = self.known_missing.get(label)
        if day is not None and self._recent(day):
            self.missing[label] = day
            return None
        data = self._download(relative, label)
        if data is None:
            return None
        try:
            raw = parse_pom(data)
        except PomRefused as exc:
            self.refused[label] = str(exc)
            return None
        os.makedirs(os.path.dirname(target), exist_ok=True)
        temporary = f'{target}.part'
        with open(temporary, 'wb') as out:
            out.write(data)
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
        self._keep(relative, len(data))
        return raw

    def _recent(self, day):
        try:
            seen = datetime.strptime(day, '%Y-%m-%d').date()
        except ValueError:
            return False
        return timedelta(0) <= self.today - seen < timedelta(days=MAVEN_MISSING_RETRY_DAYS)

    def _download(self, relative, label):
        """The POM's bytes, once their SHA-1 matched the repository's `.sha1` (that catches a damaged or cut transfer;
        authenticity is TLS's); None when it is missing, refused, or not asked for (a stop, a budget)."""
        if self.client is None or self.stopped is not None:
            self.pending.add(label)
            return None
        if self.client.requests + 2 > MAVEN_MAX_FETCHES_PER_RUN:
            # Every request counts (a 404, a refused POM and a retry too), and a POM takes two (it and its .sha1): one
            # that could not be finished is not started.
            self.stop('budget', f'{self.client.requests} requests were made to the Maven repository in this run (the '
                                f'per-run budget is {MAVEN_MAX_FETCHES_PER_RUN})')
            self.pending.add(label)
            return None
        if not self._room(0):
            self.pending.add(label)
            return None
        body = None
        try:
            body = self.client.fetch_small(relative, MAVEN_MAX_POM_BYTES)
            self.fetched += 1
            checksum = self.client.fetch_small(relative + '.sha1', MAVEN_MAX_CHECKSUM_BYTES)
        except MavenMissing:
            if body is None:
                self.missing[label] = self.today.isoformat()
            else:
                self.refused[label] = 'the repository has no .sha1 for it'
            return None
        except TooLarge:
            self.refused[label] = 'larger than this command keeps' if body is None else 'its .sha1 is too large'
            return None
        except FeedError as exc:
            self.stop(self.client.stop_reason(exc), str(exc))
            self.pending.add(label)
            return None
        match = _MAVEN_SHA1.match(checksum)
        if match is None:
            self.refused[label] = 'its .sha1 does not hold a SHA-1'
            return None
        if match.group(1).decode().lower() != hashlib.sha1(body, usedforsecurity=False).hexdigest():
            self.refused[label] = 'its SHA-1 is not the one the repository\'s .sha1 names'
            say(f'maven: refused {label}: its SHA-1 is not the one the repository\'s .sha1 names')
            return None
        return body

    def summary(self, seeds, repository, unusable):
        """`.secops-maven.json`: what this generation was built from and what it lacks."""
        return {
            'schema': 1, 'repository': repository, 'seeds': [maven_label(seed) for seed in seeds],
            'poms': len(self.files), 'bytes': self.bytes,
            'complete': self.stopped is None and not self.pending,
            'stopped': self.stopped[0] if self.stopped else None, 'pending': len(self.pending),
            'missing': dict(sorted(self.missing.items())),
            'refused': dict(sorted(self.refused.items())[:MAVEN_LISTED]), 'refused_count': len(self.refused),
            'unusable': sorted(unusable)[:MAVEN_LISTED], 'unusable_count': len(unusable),
        }


def read_maven_summary(generation_directory):
    try:
        with open(os.path.join(generation_directory, MAVEN_SUMMARY), encoding='utf-8') as handle:
            summary = json.load(handle)
    except (OSError, ValueError, RecursionError):
        return {}
    return summary if isinstance(summary, dict) else {}


class Run:

    def __init__(self, args, settings, volume, run_id, feed=None, cache=None, oci=None, maven=None):
        self.oci = oci
        self.maven_client = maven
        self.args = args
        self.settings = settings
        self.volume = volume
        self.run_id = run_id
        self.feed = feed
        self.cache = cache
        self.status = read_status(volume)
        self.stage = volume.path('.stage', run_id)

    # -- helpers shared by the steps

    def _live(self, component):
        """(current id, its .complete, drift) for a component; a link that is not ours raises LayoutProblem."""
        current = self.volume.current(component)
        if current is None:
            return None, None, []
        try:
            complete = self.volume.read_complete(component, current)
        except LayoutProblem as exc:
            return current, None, [str(exc)]
        return current, complete, self.volume.verify(component, current, complete)

    def _decide(self, component, current, complete, drift, sequence, selection):
        """A result when there is nothing to build (held by a rollback, up to date, older than the live data); None to
        build. A drifting live generation is built again whatever its sequence."""
        entry = self.status['components'].get(component) or {}
        held = entry.get('skip_through_sequence')
        if isinstance(held, int) and not isinstance(held, bool) and sequence <= held:
            return StepResult(component, 'held', f'sequence {sequence} is not above {held}, which was rolled back on '
                              f'{entry.get("rolled_back_at")}; the live generation stays until the feed publishes a newer '
                              'package', current, (complete or {}).get('source'), drift)
        if complete is None or drift:
            return None
        source = complete.get('source') or {}
        live = source.get('sequence')
        if live == sequence and source.get('selection') == selection:
            return StepResult(component, 'unchanged', f'already at sequence {sequence}', current, source)
        if isinstance(live, int) and sequence < live and not self.args.allow_older:
            return StepResult(component, 'failed', f'the feed\'s sequence {sequence} is older than the live generation\'s '
                              f'{live}: applying it would roll the scanner back. --allow-older applies it (recovery only)',
                              current, source)
        return None

    def _stage_directory(self, component):
        path = os.path.join(self.stage, component)
        os.makedirs(path)
        return path

    def _fetch(self, package, targets):
        """The blobs of `targets` (export Targets) from the cache or the feed, as a package directory for the export."""
        blobs = {target.sha256: self.cache.get(target.sha256, target.size) for target in targets}
        return make_package_directory(os.path.join(self.stage, 'packages', f'{package.sequence}-{uuid.uuid4().hex[:6]}'),
                                      package, blobs)

    def _export(self, argv, what):
        command = [sys.executable, '-I', '-B', EXPORT_SCRIPT, *argv, '--pub', self.args.feed_public_key,
                   '--no-maven-directory']
        if self.args.allow_older:
            command.append('--allow-older')
        code, out, err = run_export(command)
        for line in (err or '').splitlines():
            print(f'  {scrub(line)}', file=sys.stderr, flush=True)
        if code != 0:
            raise StepFailed(f'export_scanner_db.py refused or failed {what} (exit {code}; its lines are above); the live '
                             'generation stays')
        try:
            summary = json.loads(out)
        except ValueError:
            raise StepFailed(f'export_scanner_db.py wrote no summary {what}; the live generation stays') from None
        return summary if isinstance(summary, dict) else {}

    def _publish(self, component, directory, label, source):
        generation = self.volume.promote(component, directory, label, source)
        if component == 'maven':
            self._replace_kubelet_directory()          # as late as possible: a long fill leaves no window without it
        self.volume.swap(component, generation, self.run_id)
        return generation

    # -- the steps (README 3.4)

    def osv(self):
        component = 'osv'
        exporter, _, common = intel_feed()
        current, complete, drift = self._live(component)
        latest, base = self.feed.latest(), self.feed.base()
        snapshot = base or latest
        selection = ','.join(self.settings.ecosystems) or None
        decided = self._decide(component, current, complete, drift, latest.sequence, selection)
        if decided is not None:
            return decided
        try:
            targets = exporter.plan_targets(snapshot.manifest, self.settings.ecosystems or None)
            merge = exporter.plan_merge(snapshot.manifest, latest.manifest, targets) if base is not None else None
        except common.ProducerError as exc:
            raise StepFailed(f'the signed manifest cannot be exported: {exc}') from None
        directory = self._stage_directory(component)
        root = os.path.join(directory, 'root')
        os.makedirs(os.path.join(root, 'osv'))
        if complete is not None and not drift:
            # The live dumps, as links: the export then refuses a package older than them, and replaces each by rename.
            live = self.volume.generation_path(component, current)
            for target in targets:
                held = os.path.join(live, target.path[len('osv/'):])
                if os.path.isfile(held) and not os.path.islink(held):
                    os.makedirs(os.path.dirname(os.path.join(root, target.path)), exist_ok=True)
                    _link_or_copy(held, os.path.join(root, target.path))
        argv = [self._fetch(snapshot, targets), root]
        if merge is not None:
            argv += ['--delta', self._fetch(latest, list(merge.files.values()))]
        if self.settings.ecosystems:
            argv += ['--ecosystems', selection]
        summary = self._export(argv, 'the OSV dumps')
        source = {'sequence': latest.sequence, 'kind': latest.kind, 'snapshot_sequence': snapshot.sequence,
                  'selection': selection, 'as_of': summary.get('as_of'), 'signature': summary.get('signature'),
                  'overrides': summary.get('overrides')}
        generation = self._publish(component, os.path.join(root, 'osv'), latest.sequence, source)
        return StepResult(component, 'updated', f'sequence {latest.sequence} ({latest.kind}), dumps as of '
                          f'{summary.get("as_of")}', generation, source, drift)

    def trivy(self, component):
        """Task A2: Trivy's database (`trivy-db`) or Java database (`trivy-java-db`), pulled from the registry front by the
        digest the signed manifest's `trivy-db` section names. Nothing to do while the manifest has no such section
        (U-09); a section that is malformed fails the step, and the live generation stays."""
        current, complete, drift = self._live(component)
        latest = self.feed.latest()
        section = (latest.manifest.get('sections') or {}).get('trivy-db')
        if not isinstance(section, dict):
            return StepResult(component, 'nothing_to_do', 'the signed manifest has no trivy-db section (U-09): Trivy\'s '
                              'database is not updated by the feed yet', current, None, drift)
        reference = trivy_reference(section, component)
        decided = self._decide_trivy(component, current, complete, drift, latest.sequence, reference)
        if decided is not None:
            return decided
        directory = self._stage_directory(component)
        download, root = os.path.join(directory, 'download'), os.path.join(directory, 'root')
        os.makedirs(download)
        os.makedirs(root)
        layer = os.path.join(download, 'layer.tar.gz')
        say(f'{component}: pulling {reference["repository"]}@{reference["digest"][:19]}... from the registry front')
        manifest = self.oci.fetch_manifest(reference['repository'], reference['digest'])
        descriptor = trivy_layer(manifest, component)
        say(f'{component}: downloading the layer ({descriptor["size"] / 1e6:.0f} MB)')
        self.oci.fetch_layer(reference['repository'], descriptor['sha256'], descriptor['size'], layer)
        # The layer's size and SHA-256 are the manifest's, and the manifest's digest is the signed one: only now is
        # one byte of it unpacked.
        metadata = unpack_trivy_layer(layer, root, component)
        os.remove(layer)
        source = {'sequence': latest.sequence, 'kind': latest.kind, 'repository': reference['repository'],
                  'tag': reference['tag'], 'digest': reference['digest'], 'created': reference['created'],
                  'layer_digest': 'sha256:' + descriptor['sha256'], 'layer_size': descriptor['size'],
                  'schema_version': metadata['Version'], 'db_updated_at': metadata.get('UpdatedAt'),
                  'db_next_update': metadata.get('NextUpdate')}
        label = f'{reference["tag"]}-{reference["digest"][7:19]}'
        generation = self._publish(component, root, label, source)
        return StepResult(component, 'updated', f'{reference["repository"]}:{reference["tag"]} '
                          f'{reference["digest"][:19]}... created {reference["created"]}', generation, source, drift)

    def _decide_trivy(self, component, current, complete, drift, sequence, reference):
        """A result when there is nothing to build; None to build. Like `_decide`, with the registry digest as the
        identity: the same digest is up to date whatever the feed's sequence, an older `created` than the live one is
        refused (a rolled-back database is `--allow-older`'s), and a digest that was rolled back from is held."""
        entry = self.status['components'].get(component) or {}
        held = entry.get('skip_through_sequence')
        if isinstance(held, int) and not isinstance(held, bool) and sequence <= held:
            return StepResult(component, 'held', f'sequence {sequence} is not above {held}, which was rolled back on '
                              f'{entry.get("rolled_back_at")}; the live generation stays until the feed publishes a newer '
                              'package', current, (complete or {}).get('source'), drift)
        rolled_back_from = entry.get('rolled_back_from')
        if rolled_back_from and GENERATION_ID.fullmatch(str(rolled_back_from)) and \
                rolled_back_from in self.volume.generations(component):
            try:
                refused = self.volume.read_complete(component, rolled_back_from).get('source') or {}
            except LayoutProblem:
                refused = {}
            if refused.get('digest') == reference['digest'] and current != rolled_back_from:
                return StepResult(component, 'held', f'{reference["digest"][:19]}... is the database generation '
                                  f'{rolled_back_from} that was rolled back from; the live generation stays until the '
                                  'feed names another digest', current, (complete or {}).get('source'), drift)
        if complete is None:
            if current is not None:
                say(f'{component}: the live generation {current} has no readable {COMPLETE}; the older-database guard '
                    'cannot apply to this pull')
            return None
        source = complete.get('source') or {}
        if not drift and source.get('digest') == reference['digest']:
            return StepResult(component, 'unchanged', f'already at {reference["digest"][:19]}...', current, source)
        # A drifting live generation is built again, but not from an older image: its `.complete` still says what
        # it was.
        live = common_timestamp(source.get('created'))
        if live is not None and common_timestamp(reference['created']) < live and not self.args.allow_older:
            return StepResult(component, 'failed', f'the registry image\'s created {reference["created"]} is older than '
                              f'the live generation\'s {source.get("created")}: applying it would roll the database back. '
                              '--allow-older applies it (recovery only)', current, source, drift)
        return None

    def depcheck(self):
        component = 'depcheck'
        exporter, _, common = intel_feed()
        current, complete, drift = self._live(component)
        latest = self.feed.latest()
        if not exporter.has_depcheck_data(latest.manifest):
            return StepResult(component, 'nothing_to_do', 'the signed manifest has no Dependency-Check sections',
                              current, None, drift)
        decided = self._decide(component, current, complete, drift, latest.sequence, None)
        if decided is not None:
            return decided
        directory = self._stage_directory(component)
        root = os.path.join(directory, 'root')
        feed_directory = os.path.join(root, 'depcheck', 'feed')
        os.makedirs(feed_directory)
        if complete is not None and not drift:
            _seed_tree(self.volume.generation_path(component, current), os.path.join(root, 'depcheck'))
        held_snapshot = None
        try:
            with open(os.path.join(feed_directory, 'feed-manifest.json'), encoding='utf-8') as handle:
                held_snapshot = json.load(handle).get('snapshot_sequence')
        except (OSError, ValueError, AttributeError):
            pass
        # A delta of this data is written over the snapshot the stage holds; a stage without it takes the snapshot first.
        packages = [latest] if latest.kind == 'snapshot' or held_snapshot == latest.base_sequence \
            else [self.feed.base(), latest]
        for package in packages:
            try:
                targets = exporter.plan_depcheck_targets(package.manifest, root if package.kind == 'delta' else None)
            except common.ProducerError as exc:
                raise StepFailed(f'the Dependency-Check data of sequence {package.sequence} cannot be exported: {exc}') \
                    from None
            self._export([self._fetch(package, targets), root, '--depcheck', '--no-osv'],
                         f'the Dependency-Check data of sequence {package.sequence}')
        code = run_depcheck_update(root, self.settings.depcheck_java_opts)
        if code != 0:
            raise StepFailed(f'depcheck-update exited {code} (2: refused, 1: failed); the live generation stays')
        built = os.path.join(root, 'depcheck')
        for leftover in ('data.old', 'data.new', 'work'):
            shutil.rmtree(os.path.join(built, leftover), ignore_errors=True)
        for name in os.listdir(built):
            if name == '.update.lock' or name.startswith('.write-test-'):
                os.remove(os.path.join(built, name))
        if not os.path.isfile(os.path.join(built, 'data', 'odc.mv.db')):
            raise StepFailed('depcheck-update left no database; the live generation stays')
        source = {'sequence': latest.sequence, 'kind': latest.kind,
                  'snapshot_sequence': latest.base_sequence if latest.kind == 'delta' else latest.sequence,
                  'selection': None}
        generation = self._publish(component, built, latest.sequence, source)
        return StepResult(component, 'updated', f'sequence {latest.sequence} ({latest.kind})', generation, source, drift)

    def maven(self, disabled=False):
        """INT-09-MVN-B: the Maven POM repository Trivy reads in feed mode (scan Jobs mount `maven` at
        `$HOME/.m2/repository`). The link always exists after this step, also with UPDATE_MAVEN=0 or no seed (an empty
        repository, no request), so a scan's subPath is never missing. The new generation holds exactly the closure of
        today's seeds: POMs the live generation has are linked, the others downloaded and verified. Nothing downloaded and
        the same files and summary: `unchanged`. A budget spent: what was verified is published and the next run goes
        on (`updated`). The repository stopped answering: the same, but the step reports `failed`."""
        component = 'maven'
        if self._kubelet_directory():
            current, complete, drift = None, None, []       # no generation yet; the directory goes just before the swap
        else:
            current, complete, drift = self._live(component)
        if disabled and current is not None:
            return StepResult(component, 'disabled', 'UPDATE_MAVEN is 0', current)
        seeds = [] if disabled else self.settings.maven_seeds
        usable = complete is not None and not drift
        live = self.volume.generation_path(component, current) if usable else None
        live_summary = read_maven_summary(live) if live else {}
        root = os.path.join(self._stage_directory(component), 'root')
        os.makedirs(root)
        store = PomStore(root, live, None if disabled else self.maven_client, live_summary.get('missing'),
                         _now().date())
        resolver = PomResolver(store)
        if seeds:
            say(f'maven: {len(seeds)} seed(s) from MAVEN_POM_SEEDS, POMs from {self.settings.maven_repository_url}')
        resolver.closure(seeds)
        summary = _scrubbed(json.loads(json.dumps(store.summary(seeds, self.settings.maven_repository_url,
                                                                resolver.unusable))))
        with open(os.path.join(root, MAVEN_SUMMARY), 'w', encoding='utf-8') as out:
            json.dump(summary, out, indent=1, sort_keys=True)
            out.write('\n')
        failed = store.stopped is not None and store.stopped[0] not in MAVEN_BUDGET_STOPS
        if disabled:
            message = 'UPDATE_MAVEN is 0; an empty repository was made so the scans\' maven directory exists'
        elif not seeds:
            message = 'MAVEN_POM_SEEDS is empty: the repository holds no POM (feed-mode scans resolve as without it)'
        else:
            message = (f'{len(store.files)} POMs for {len(seeds)} seed(s): {store.fetched} downloaded, '
                       f'{store.linked} kept; {len(store.missing)} not in the repository, {len(store.refused)} refused')
        if store.stopped is not None:
            message += (f'; stopped asking the repository ({store.stopped[1]}); {len(store.pending)} POM(s) still to '
                        'fetch, the next run goes on')
        live_files = set(complete['files']) - {MAVEN_SUMMARY} if usable else None
        if failed and usable and len(store.files) < len(live_files):
            # The repository stopped answering (denied, unreachable, rate limited) and this run holds fewer POMs than the
            # live generation: publishing it would take POMs away from the scans. The live generation stays.
            return StepResult(component, 'failed', f'{message}; this run holds {len(store.files)} POMs, the live '
                              f'generation {len(live_files)}: nothing was published, the live generation stays', current,
                              complete.get('source'))
        # A POM refused again (each run asks for it once more) or a 404 asked again adds no file: only the file set and
        # the summary decide whether there is a new generation.
        if usable and live_files == store.files and live_summary == summary:
            return StepResult(component, 'failed' if failed else 'unchanged', message, current,
                              complete.get('source'))
        source = {'repository': self.settings.maven_repository_url, 'seeds': len(seeds), 'poms': len(store.files),
                  'bytes': store.bytes, 'downloaded': store.fetched, 'complete': summary['complete'],
                  'stopped': summary['stopped'], 'pending': len(store.pending), 'missing': len(store.missing),
                  'refused': len(store.refused)}
        # One label for every generation: two in the same second become `poms` and `poms.2`, which sort in time order
        # (a count would not: `10-poms` sorts before `9-poms`).
        generation = self._publish(component, root, 'poms', source)
        result = 'disabled' if disabled else 'failed' if failed else 'updated'
        return StepResult(component, result, message, generation, source, drift)

    def _kubelet_directory(self):
        """True when `maven` on the volume is an empty plain directory (what kubelet makes for a missing `subPath`, or
        `export_scanner_db.py` for a hand-filled volume)."""
        link = self.volume.path(LINKS['maven'])
        return os.path.isdir(link) and not os.path.islink(link) and not os.listdir(link)

    def _replace_kubelet_directory(self):
        """A scan Job that mounted `maven` before this command made the link, on a volume the host mounts writable, left
        kubelet's empty directory there (K8S-1 README, Pod 3). Only for this component, and only an empty directory, it
        is removed so the link can take its place; anything else stays a LayoutProblem. Called by `_publish` just before
        the link swap, not at the start of the step, so the directory is there while the generation is being built."""
        link = self.volume.path(LINKS['maven'])
        if self._kubelet_directory():
            try:
                os.rmdir(link)
            except OSError as exc:
                raise LayoutProblem(f'maven on the volume is an empty directory that cannot be removed '
                                    f'({exc.strerror or type(exc).__name__}); remove it when no scan runs') from None
            say('maven: removed the empty directory kubelet made at maven for a scan that ran before this command; the '
                'generation link takes its place')

    # -- the run

    def step(self, component):
        switch = SWITCHES[component]
        enabled = self.settings.switches[switch]
        if not enabled and component != 'maven':
            try:
                current = self.volume.current(component)
            except LayoutProblem:
                current = None
            return StepResult(component, 'disabled', f'{switch} is 0', current)
        say(f'{component}: starting' if enabled else f'{component}: {switch} is 0; checking that its link exists')
        try:
            if component == 'osv':
                result = self.osv()
            elif component == 'depcheck':
                result = self.depcheck()
            elif component == 'maven':
                result = self.maven(disabled=not enabled)
            else:
                result = self.trivy(component)
        except StepFailed as exc:
            result = StepResult(component, 'failed', _short(exc))
        except Exception as exc:                     # noqa: BLE001 -- one step's bug must not stop the others
            result = StepResult(component, 'failed', f'unexpected error: {_problem(exc)}')
        finally:
            stage = os.path.join(self.stage, component)
            if os.path.isdir(stage):
                shutil.rmtree(stage, ignore_errors=True)
        if result.generation is None and result.result == 'failed':
            try:
                result.generation = self.volume.current(component)
            except LayoutProblem:
                pass
        for problem in result.drift:
            say(f'{component}: DRIFT {problem}')
        say(f'{component}: {result.result}: {result.message}')
        return result

    def record(self, results, started):
        components = self.status.setdefault('components', {})
        checked = _now().strftime('%Y-%m-%dT%H:%M:%SZ')
        for result in results:
            entry = dict(components.get(result.component) or {})
            entry.update({'result': result.result, 'message': _short(result.message), 'generation': result.generation,
                          'drift': [_short(problem) for problem in result.drift], 'checked_at': checked})
            if result.source is not None:
                entry['source'] = result.source
            if result.result == 'updated':
                for key in ('skip_through_sequence', 'rolled_back_at', 'rolled_back_from'):
                    entry.pop(key, None)
            components[result.component] = entry
        outcome = 'failed' if any(result.failed for result in results) else 'ok'
        self.status.update({'schema': 1, 'updated_at': checked,
                            'run': {'id': self.run_id, 'host': os.environ.get('HOSTNAME'), 'started_at': started,
                                    'finished_at': checked, 'result': outcome}})
        write_state(self.volume, self.status, {
            'event': 'update', 'run': self.run_id, 'started_at': started, 'finished_at': checked, 'result': outcome,
            'components': {result.component: {'result': result.result, 'generation': result.generation,
                                              'message': _short(result.message)} for result in results}})
        return outcome


# -- retention and housekeeping (README 2.3) ---------------------------------------------------------------------------

def retention_plan(volume, component, settings, now):
    """[(generation, current?, deletable?)] in id order. Deletable: older than the live one, beyond KEEP_GENERATIONS
    (the live one counted), and replaced at least MIN_GENERATION_AGE_HOURS ago (by the generation after it). A
    generation newer than the live one (rolled back from) is kept."""
    try:
        current = volume.current(component)
    except LayoutProblem:
        current = None
    generations = volume.generations(component)
    if current is None:
        return [(generation, False, False) for generation in generations]
    older = [generation for generation in generations if generation < current]
    deletable = set()
    for rank, generation in enumerate(reversed(older), start=2):
        if rank <= settings.keep_generations:
            continue
        index = generations.index(generation)
        replaced = generation_time(generations[index + 1])
        if now - replaced >= timedelta(hours=settings.min_generation_age_hours):
            deletable.add(generation)
    return [(generation, generation == current, generation in deletable) for generation in generations]


def apply_retention(volume, settings, run_id, now):
    removed = []
    for component in COMPONENTS:
        for generation, _, deletable in retention_plan(volume, component, settings, now):
            if deletable:
                volume.discard(volume.generation_path(component, generation), run_id)
                removed.append(f'{component}/{generation}')
    return removed


def housekeeping(volume, settings, run_id, now):
    """Under the lock: empty `.trash/`, remove stage directories of runs that died more than STALE_STAGE_HOURS ago."""
    for name in os.listdir(volume.path('.trash')):
        path = volume.path('.trash', name)
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            os.remove(path)
    for name in os.listdir(volume.path('.stage')):
        path = volume.path('.stage', name)
        age = now.timestamp() - os.lstat(path).st_mtime
        if age > settings.stale_stage_hours * 3600:
            say(f'removing the stage of a run that died {age / 3600:.0f} h ago ({name})')
            volume.discard(path, run_id)
        else:
            say(f'.stage/{name} is from a run that ended {age / 3600:.1f} h ago; it is removed after '
                f'STALE_STAGE_HOURS={settings.stale_stage_hours}')


def print_table(volume, settings, now):
    """The generation table (README 2.5): component, id, age, live?, deletable?"""
    rows = []
    for component in COMPONENTS:
        for generation, current, deletable in retention_plan(volume, component, settings, now):
            age = (now - generation_time(generation)).total_seconds() / 3600
            rows.append((component, generation, f'{age:.0f} h', 'yes' if current else '', 'yes' if deletable else ''))
    say(f'generations (KEEP_GENERATIONS={settings.keep_generations}, '
        f'MIN_GENERATION_AGE_HOURS={settings.min_generation_age_hours}):')
    header = ('component', 'generation', 'age', 'live', 'deletable')
    for row in [header] + rows:
        print(f'  {row[0]:<14} {row[1]:<36} {row[2]:>7}  {row[3]:<4}  {row[4]}', file=sys.stderr, flush=True)
    if not rows:
        print('  (none)', file=sys.stderr, flush=True)


# -- the commands ---------------------------------------------------------------------------------------------------------

def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog='runner.py scanner-data-update', allow_abbrev=False,
        description='Fill the scanner database volume from the intel feed, one generation per component, or point a '
                    'component back at an earlier generation. Settings come from the environment (FEED_URL, UPDATE_OSV, '
                    'UPDATE_TRIVY, UPDATE_DEPCHECK, OSV_ECOSYSTEMS, KEEP_GENERATIONS, MIN_GENERATION_AGE_HOURS, '
                    'STALE_STAGE_HOURS, FETCH_DEADLINE_MINUTES, DEPCHECK_JAVA_OPTS, REGISTRY_FRONT, REGISTRY_USERNAME, '
                    'UPDATE_MAVEN, MAVEN_POM_SEEDS, MAVEN_REPOSITORY_URL, HTTPS_PROXY).')
    parser.add_argument('--volume', default='/db', help='the scanner database volume, mounted writable (default /db)')
    parser.add_argument('--feed-public-key', help='the feed\'s minisign public key file (required for an update)')
    parser.add_argument('--licence-key-file', help='the file holding the licence key (required for an update)')
    parser.add_argument('--docker-config-dir',
                        help='accepted and not used (task A2): the Trivy step signs in to the registry front itself, with '
                             'the licence key, and writes no config.json')
    parser.add_argument('--allow-older', action='store_true',
                        help='recovery only: apply a package older than the live generation (passed to the export too)')
    parser.add_argument('--every', type=_every_seconds, metavar='DURATION',
                        help='run the update now and then after each interval (30m, 6h, 1d or seconds; 60 s to 7 days) '
                             'until stopped, for Docker Compose; without it one run is made, as the CronJob does')
    parser.add_argument('--rollback', choices=COMPONENTS, help='point this component back at an earlier generation')
    parser.add_argument('--to', help='with --rollback: the generation id (default: the newest one older than the live one)')
    args = parser.parse_args(argv)
    if args.to and not args.rollback:
        parser.error('--to needs --rollback')
    if args.to and not GENERATION_ID.fullmatch(args.to):
        parser.error('--to is not a generation id (YYYYMMDDTHHMMSSZ-<label>, as the generation table prints it)')
    if args.rollback and args.allow_older:
        parser.error('--allow-older is for an update, not a rollback')
    if args.rollback and args.every:
        parser.error('--every is for an update, not a rollback')
    return args


EVERY_PATTERN = re.compile(r'\A([0-9]{1,6})([smhd]?)\Z')
EVERY_UNITS = {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400}
EVERY_MIN_SECONDS = 60
EVERY_MAX_SECONDS = 7 * 24 * 3600


def _every_seconds(text):
    """`--every`'s value in seconds: a whole number and an optional unit (s, m, h, d), between a minute and a week."""
    match = EVERY_PATTERN.fullmatch((text or '').strip().lower())
    seconds = int(match[1]) * EVERY_UNITS[match[2]] if match else None
    if seconds is None or not EVERY_MIN_SECONDS <= seconds <= EVERY_MAX_SECONDS:
        raise argparse.ArgumentTypeError(
            f'{(text or "")[:20]!r} is not an interval: write a whole number with s, m, h or d, from 1m to 7d')
    return seconds


def _new_run_id():
    return f'{_now().strftime(STAMP_FORMAT)}-{uuid.uuid4().hex[:8]}'


def update(args):
    settings = read_settings(os.environ)
    volume = Volume(args.volume)
    volume.check()
    enabled = [component for component in COMPONENTS if settings.switches[SWITCHES[component]]]
    feed = cache = oci = maven = None
    if any(component in FEED_COMPONENTS for component in enabled):
        if not args.licence_key_file or not args.feed_public_key:
            raise Refused('--licence-key-file and --feed-public-key are required while a feed step is on (UPDATE_OSV, '
                          'UPDATE_TRIVY, UPDATE_DEPCHECK)')
        key = read_licence_key(args.licence_key_file)
        public_key = read_public_key(args.feed_public_key)
        client = FeedClient(settings.feed_url, key, run_seconds=settings.fetch_deadline_minutes * 60)
        feed = Feed(client, public_key)
        cache = BlobCache(volume.path('.cache', 'feed', 'blobs', 'sha256'), client)
        if settings.switches['UPDATE_TRIVY']:
            # Same run deadline as the feed's; the registry front is a second address with the same https rules.
            oci = OciClient(registry_base_url(settings.registry_front, settings.feed_url), key,
                            settings.registry_username, run_seconds=max(0.0, client._deadline - client._clock()),
                            clock=client._clock)
    if 'maven' in enabled and settings.maven_seeds:
        # INT-09-MVN-B: a second address (Maven Central by default), no credential, within the same run deadline.
        remaining = max(0.0, feed.client._deadline - feed.client._clock()) if feed is not None \
            else settings.fetch_deadline_minutes * 60
        maven = MavenClient(settings.maven_repository_url, run_seconds=remaining,
                            clock=feed.client._clock if feed is not None else None)
    run_id = _new_run_id()
    lock = VolumeLock(volume, run_id)
    if not lock.acquire():
        say('another run holds the lock on this volume; nothing to do')
        return EXIT_OK
    try:
        started = _now().strftime('%Y-%m-%dT%H:%M:%SZ')
        housekeeping(volume, settings, run_id, _now())
        run = Run(args, settings, volume, run_id, feed, cache, oci, maven)
        if not enabled:
            say('every step is off (UPDATE_OSV, UPDATE_TRIVY, UPDATE_DEPCHECK, UPDATE_MAVEN)')
        try:
            results = [run.step(component) for component in COMPONENTS]
        finally:
            if os.path.isdir(run.stage):
                volume.discard(run.stage, run_id)
        outcome = run.record(results, started)
        keep = feed.referenced_blobs() if feed is not None else None
        if keep is not None and not any(result.result == 'failed' for result in results):
            removed = cache.prune(keep | cache.used)
            if removed:
                say(f'removed {removed} cached blob(s) no current manifest points at')
        for name in apply_retention(volume, settings, run_id, _now()):
            say(f'removed generation {name}')
        print_table(volume, settings, _now())
        return EXIT_FAILED if outcome == 'failed' else EXIT_OK
    finally:
        lock.release()


def rollback(args):
    component = args.rollback
    volume = Volume(args.volume)
    volume.check()
    run_id = _new_run_id()
    lock = VolumeLock(volume, run_id)
    if not lock.acquire():
        say('another run holds the lock on this volume; nothing was changed. Try again when it has finished')
        return EXIT_FAILED
    try:
        try:
            current = volume.current(component)
        except LayoutProblem as exc:
            say(f'rollback refused: {exc}')
            return EXIT_FAILED
        generations = volume.generations(component)
        target = args.to
        if target is None:
            older = [generation for generation in generations if current is None or generation < current]
            if not older:
                say(f'rollback refused: {component} has no generation older than the live one ({current})')
                return EXIT_FAILED
            target = older[-1]
        if target not in generations:
            say(f'rollback refused: {component} has no generation {target}')
            return EXIT_FAILED
        if target == current:
            say(f'{component} is already on generation {target}; nothing was changed')
            return EXIT_OK
        try:
            complete = volume.read_complete(component, target)
        except LayoutProblem as exc:
            say(f'rollback refused: {exc}')
            return EXIT_FAILED
        problems = volume.verify(component, target, complete)
        if problems:
            for problem in problems:
                say(f'rollback refused: {problem}')
            return EXIT_FAILED
        previous_source = {}
        if current is not None:
            try:
                previous_source = volume.read_complete(component, current).get('source') or {}
            except LayoutProblem:
                previous_source = {}
        volume.swap(component, target, run_id)
        now = _now().strftime('%Y-%m-%dT%H:%M:%SZ')
        status = read_status(volume)
        entry = dict(status['components'].get(component) or {})
        entry.update({'result': 'rolled_back', 'generation': target, 'source': complete.get('source'),
                      'message': f'rolled back from {current} to {target}', 'checked_at': now, 'drift': [],
                      'rolled_back_from': current, 'rolled_back_at': now})
        sequence = previous_source.get('sequence')
        if isinstance(sequence, int) and not isinstance(sequence, bool):
            # The next update must not apply the same package again the same night (README 5.3).
            entry['skip_through_sequence'] = max(sequence, entry.get('skip_through_sequence') or 0)
        status['components'][component] = entry
        status['updated_at'] = now
        write_state(volume, status, {'event': 'rollback', 'run': run_id, 'at': now, 'component': component,
                                     'from': current, 'to': target})
        say(f'{component}: rolled back from {current} to {target}'
            + (f'; updates wait for a package newer than sequence {entry["skip_through_sequence"]}'
               if 'skip_through_sequence' in entry else ''))
        try:
            settings = read_settings(os.environ)
        except Refused:
            settings = read_settings({})
        print_table(volume, settings, _now())
        return EXIT_OK
    finally:
        lock.release()


def run_once(args):
    """One update or rollback, as the command has always made it: an exit code, never an exception."""
    try:
        return rollback(args) if args.rollback else update(args)
    except Refused as exc:
        say(f'refused: {exc}')
        return EXIT_REFUSED
    except Exception as exc:                         # noqa: BLE001 -- no traceback: every line goes through scrub()
        say(f'failed: {_problem(exc)}; a component whose link did not move is on the generation it had')
        return EXIT_FAILED


def run_every(args, stop=None, install_handlers=True):
    """`--every`: `run_once` now and after each interval until `stop` (an Event) is set, which SIGTERM and SIGINT do. A run
    that is under way finishes first. Exit 2 (a refused invocation) ends the loop at once; any other result goes on."""
    stop = stop or threading.Event()
    if install_handlers:
        import signal
        for name in ('SIGTERM', 'SIGINT'):
            signal.signal(getattr(signal, name), lambda _number, _frame: stop.set())
    while not stop.is_set():
        code = run_once(args)
        if code == EXIT_REFUSED:
            return code
        if stop.is_set():
            break
        say(f'next run in {args.every} seconds' if args.every < 120 else f'next run in {args.every // 60} minutes')
        stop.wait(args.every)
    say('stopped')
    return EXIT_OK


def main(argv):
    args = parse_args(argv)
    if args.every:
        return run_every(args)
    return run_once(args)
