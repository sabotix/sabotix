"""INT-03: the intel feed's download client -- `FeedHttpClient`, `HttpBlobSource` for `apply_feed` (part 3), and the
download run `_run_fetch` with its record `n_intel_feed_fetch` (part 4).

The contract with the feed service (INT-05's Worker) is section 13 of docs/intel-feed-format.md; "the plan" below is
internal plan INT-03 (section 5 for the client, sections 1, 6, 7 and 8 for the run).

The client:

- One `requests.Session` per client, made in `FeedHttpClient._new_session` and nowhere else: that function is the
  `intel_feed` path of Integrations › Connected features (`services/outbound_registry.py`).
- `trust_env` is on, so the proxy (`HTTPS_PROXY`, `NO_PROXY`) and a corporate CA bundle (`REQUESTS_CA_BUNDLE`) come
  from the pod's environment. The key is set by an `AuthBase`, so a `.netrc` is never read and cannot replace it.
- GET only and no redirects: a 3xx answer is an error, and no request goes to a second address. TLS verification is
  always on. The address is https; http only to this machine (the tests' server).
- The licence key is in no log line, error text or stored value. An exception's own text goes to the log only,
  masked (`mask_credentials`: a proxy address may carry a login), under a reference that the error names.

Answers (K6): 402 with a JSON body = the licence is not active; 401 = the key was not accepted; both stop every later
request of the client (the breaker). 403 is refused, never a licence state. 408, 429 and 5xx are tried again.

The run (`_run_fetch`, at the end of this module): under the download lock it renews the licence from the feed
service (K5), holds the licence gate (K1, K3), fetches and verifies `latest/`, catches up with at most two packages
(the base snapshot, then the delta; section 7), applies them through `intel_feed_service.apply_feed` with
`HttpBlobSource` -- a delta on the applied snapshot also filling, from that snapshot, the sections this installation
lacks (K20, part 8) -- and records the run on `n_intel_feed_fetch` (`NativeIntelFeedFetch`, section 8). It takes no
daily claim and records no Job Health run itself: `run_scheduled_fetch` (the first step of the nightly threat intel
chain, services/intel_chain_service.py) and `run_manual_check` ("Check now"; part 5) wrap it in `job_run` under
FETCH_JOB_NAME and CHECK_JOB_NAME. `feed_enabled` is K9's "the feed is on", which the direct EPSS, KEV and OSV
downloads and Connected features read. `feed_client_status` reads the runs for the card and the band, through the
shared cache; `licence_service.licence_status` takes the feed service's newest 402 verdict from the same place, and
`failing_feed` is what the band asks: whether the feed is on and has downloaded nothing for two days.

The limits are constants, not settings (K13: nobody tunes them); the tests shrink them. They are read when used.
"""
import base64
import http.client
import json
import logging
import random
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import requests
import urllib3

from services import intel_feed_keys, intel_feed_service as feed, licence_service, product_identity
from services.intel_feed_service import (MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES, BlobMissing, BlobUnavailable,
                                         MANIFEST_MEMBER, SIGNATURE_MEMBER, FeedBusy, FeedRejected)
from services.job_health_service import JobHealthMessage
from utils.errors import LocalizedError, N_, log_internal_error

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Limits (K13)
# ---------------------------------------------------------------------------

#: Seconds to connect, and between two bytes of an answer.
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 60
#: One attempt at a small file (a manifest, its signature, the licence), from the request to the last byte.
SMALL_FILE_DEADLINE = 60
#: A blob, from its first request to its last byte, retries and resumes included: 120 s + size / 256 KiB/s
#: (npm's 217 MB: about 16 minutes).
BLOB_DEADLINE_BASE = 120
BLOB_MIN_RATE = 256 * 1024
#: From the client's start: after it no new file or blob request begins (a blob in progress may finish). Under Job
#: Health's two-hour limit for the run.
RUN_DEADLINE = 100 * 60
#: Attempts per request, and the wait before the second and the third, each ±20 %.
ATTEMPTS = 3
BACKOFF = (5, 20)
BACKOFF_JITTER = 0.2
#: A `Retry-After` up to this is waited for; a longer one gives the request up for this run.
RETRY_AFTER_MAX = 120
#: Times a blob's body may be resumed with `Range` after the connection breaks off.
RESUMES_PER_BLOB = 3
#: Size limits of the small files: the manifest and its signature are INT-02's.
MAX_LICENCE_BYTES = 64 * 1024
MAX_VERDICT_BYTES = 4 * 1024
#: The most one read asks the connection for.
_CHUNK = 1024 * 1024

# ---------------------------------------------------------------------------
# The HTTP layout (docs/intel-feed-format.md, section 13)
# ---------------------------------------------------------------------------

LATEST = 'latest/'
LICENCE_PATH = 'licence'
LOOPBACK_HOSTS = frozenset({'127.0.0.1', '::1', 'localhost'})
#: The 402 answer's `reason` codes kept; anything else in the body is not.
VERDICT_REASONS = frozenset({'unpaid', 'expired', 'suspended', 'revoked'})

_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_PATH = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*/?$')
#: RFC 6750's b64token, the form of a bearer token: nothing in it can break a header line.
_BEARER_TOKEN = re.compile(r'^[A-Za-z0-9\-._~+/]+=*$')
_MAX_KEY = 512
_CUSTOMER_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_CONTENT_RANGE = re.compile(r'^bytes (\d+)-(\d+)/(\d+|\*)$')
_DATE = re.compile(r'^\d{4}-\d{2}-\d{2}$')

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

#: `FeedHttpError.reason`, and `BlobUnavailable.reason` for a blob. Stable codes for the download run and the tests.
LICENCE = 'licence'                 # 402 with a JSON body: the licence is not active (the breaker opens)
KEY = 'key'                         # 401: the key was not accepted (the breaker opens)
REFUSED = 'refused'                 # 403: the service or its infrastructure refused; never a licence state
NOT_FOUND = 'not_found'             # 404, 410 (a blob's is BlobMissing)
HTTP = 'http'                       # any other answer: a redirect, another 4xx, a 402 without a JSON body
NETWORK = 'network'                 # no usable answer after the attempts: a connection, TLS or proxy error, a
#                                     timeout, a body that broke off, 408, 429, 5xx
TOO_LARGE = 'too_large'             # larger than the limit, or than the manifest says
DEADLINE = 'deadline'               # out of time: the file's, the blob's or the run's
INSECURE_URL = 'insecure_url'       # the address is not https (http only to this machine)
NOT_CONFIGURED = 'not_configured'   # no usable address or key

_TRANSPORT_ERRORS = (requests.RequestException, urllib3.exceptions.HTTPError, http.client.HTTPException, OSError)


class FeedHttpError(LocalizedError, JobHealthMessage):
    """A request to the feed service that did not deliver its file.

    `reason` is one of the codes above; `status` the HTTP status when there was an answer; `verdict`, for `licence`,
    the 402 answer's `{reason, since}` (known codes and a date only: free text is never kept); `skipped` is true when
    no request was made (the breaker is open). The text names the file as `%(path)s` and never carries the key or
    another exception's text.
    """

    def __init__(self, reason, msgid, *, verdict=None, skipped=False, **params):
        self.reason = reason
        self.verdict = verdict
        self.skipped = skipped
        super().__init__(msgid, **params)

    @property
    def status(self):
        return self.params.get('status')

    def for_path(self, path, *, skipped=False):
        """The same error for another request (the breaker answering in its place)."""
        return FeedHttpError(self.reason, self.msgid, verdict=self.verdict, skipped=skipped,
                             **dict(self.params, path=path))

    def unavailable(self):
        """This error as `intel_feed_service.BlobUnavailable`, for a blob."""
        return BlobUnavailable(self.reason, self.msgid, **self.params)


class _Retry(Exception):
    """A transient failure of one attempt: `error` if it is the last, `after` from a `Retry-After` header."""

    def __init__(self, error, after=None):
        super().__init__(str(error))
        self.error = error
        self.after = after


class _BodyBroken(OSError):
    """A blob's body broke off and could not be resumed. An OSError, as `_fetch_blob` expects from `read()`; it reads
    `unavailable` for the section's text."""

    def __init__(self, unavailable):
        super().__init__(str(unavailable))
        self.unavailable = unavailable


def _mask(text):
    from services.outbound_registry import mask_credentials
    return mask_credentials(text)


def _status_error(path, status):
    """The final error for an answer that is neither a success nor worth another attempt."""
    if status == 403:
        return FeedHttpError(REFUSED, N_('%(path)s was not downloaded: the feed service refused the request (HTTP '
                                         '403).'), path=path, status=status)
    if status in (404, 410):
        return FeedHttpError(NOT_FOUND, N_('%(path)s is not on the feed service (HTTP %(status)s).'), path=path,
                             status=status)
    if 300 <= status < 400:
        return FeedHttpError(HTTP, N_('%(path)s was not downloaded: the feed service answered with a redirect (HTTP '
                                      '%(status)s), which is not followed.'), path=path, status=status)
    return FeedHttpError(HTTP, N_('%(path)s was not downloaded: the feed service answered HTTP %(status)s.'),
                         path=path, status=status)


def _too_large(path, limit):
    return FeedHttpError(TOO_LARGE, N_('%(path)s is larger than %(limit)s bytes.'), path=path, limit=limit)


def _blob_too_large(path, size):
    return FeedHttpError(TOO_LARGE, N_('%(path)s is larger than the manifest says (%(size)s bytes).'), path=path,
                         size=size)


def _out_of_time(path, seconds):
    return FeedHttpError(DEADLINE, N_('%(path)s was not downloaded within %(seconds)s seconds.'), path=path,
                         seconds=int(seconds))


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _content_length(response):
    value = (response.headers.get('Content-Length') or '').strip()
    return int(value) if value.isdigit() else None


def _retry_after(response):
    """Seconds a `Retry-After` header asks for (a number or an HTTP date), or None."""
    value = (response.headers.get('Retry-After') or '').strip()
    if not value:
        return None
    if value.isdigit():
        return int(value)
    try:
        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max(0, (moment - datetime.now(timezone.utc)).total_seconds())


def _content_range(value):
    """(start, total or None) of a `Content-Range: bytes <start>-<end>/<total>`, or None."""
    match = _CONTENT_RANGE.fullmatch((value or '').strip())
    if not match:
        return None
    return int(match.group(1)), (int(match.group(3)) if match.group(3) != '*' else None)


def _valid_date(value):
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def blob_path(sha256):
    """`blobs/sha256/<hex>`: where the feed service serves a blob."""
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise ValueError('a blob is named by its SHA-256 in lower-case hex')
    return f'blobs/sha256/{sha256}'


def snapshot_prefix(sequence):
    """`snapshots/<sequence>/`: where a snapshot's manifest and signature stay while deltas build on it."""
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError('a snapshot sequence is a positive integer')
    return f'snapshots/{sequence}/'


def _checked_base_url(value):
    """The feed address with a trailing `/`. Raises FeedHttpError(INSECURE_URL or NOT_CONFIGURED) before any request:
    https, or http to this machine only; a host; no login, query or fragment."""
    text = value.strip() if isinstance(value, str) else ''
    try:
        parts = urlsplit(text)
        host = parts.hostname
        parts.port                              # noqa: B018 -- raises ValueError for a port that is not one
    except ValueError:
        host = None
    if not text or not host or parts.username is not None or parts.password is not None or parts.query \
            or parts.fragment or '@' in parts.netloc:
        raise FeedHttpError(NOT_CONFIGURED, N_('The intel feed address is not a usable https address.'))
    scheme = parts.scheme.lower()
    if scheme != 'https' and not (scheme == 'http' and host.lower() in LOOPBACK_HOSTS):
        raise FeedHttpError(INSECURE_URL, N_('The intel feed address must use https (http only to this machine).'))
    return text if text.endswith('/') else text + '/'


def is_usable_address(value) -> bool:
    """Whether the client would take `value` as the feed address (`_checked_base_url` raises nothing). The settings
    page holds a saved address to this, and to https (INT-03 part 2): it never stores the loopback http the client
    keeps for the tests' server."""
    try:
        _checked_base_url(value)
    except FeedHttpError:
        return False
    return True


def is_licence_key(value) -> bool:
    """Whether `value` has the form the client sends as the bearer token: RFC 6750's b64token (letters, digits and
    `-._~+/`, then `=` padding only), at most 512 characters. The settings page holds a saved key to the same rule."""
    return isinstance(value, str) and len(value) <= _MAX_KEY and bool(_BEARER_TOKEN.fullmatch(value))


class _BearerAuth(requests.auth.AuthBase):
    """`Authorization: Bearer <key>`. As the session's auth it keeps requests from reading a `.netrc`, and it is set
    last, so no other header can replace it. The key is kept here only, and its repr does not show it."""

    def __init__(self, key):
        self.__key = key

    def __call__(self, request):
        request.headers['Authorization'] = f'Bearer {self.__key}'
        return request

    def __repr__(self):
        return '<bearer token>'


class _BasicAuth(requests.auth.AuthBase):
    """`Authorization: Basic base64(<user>:<key>)` for the registry front's token endpoint (INT-08 part 4, K2 a and
    K4 a: the licence key is the password, the user name any non-empty word). Like `_BearerAuth` it keeps requests
    from reading a `.netrc`, and its repr does not show the key."""

    def __init__(self, username, key):
        self.__header = 'Basic ' + base64.b64encode(f'{username}:{key}'.encode('utf-8')).decode('ascii')

    def __call__(self, request):
        request.headers['Authorization'] = self.__header
        return request

    def __repr__(self):
        return '<basic credentials>'


#: INT-08 part 4: the user name sent with the licence key to the registry front (K4 a: the front ignores it, and it
#: must not be empty or containerd's GET fallback does not run). docs/feed-registry-setup.md uses the same word.
REGISTRY_USERNAME = 'licence'
#: Seconds to connect to and to hear from the registry front's token endpoint: a readiness page waits for it.
REGISTRY_TOKEN_TIMEOUT = (5, 10)
#: A repository path on the registry front (lower case, `/`-separated, OCI's name grammar).
_REPOSITORY = re.compile(r'^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$')


# ---------------------------------------------------------------------------
# The client
# ---------------------------------------------------------------------------

class FeedHttpClient:
    """One download run's connection to the feed service (plan, section 5; K12, K13).

    `base_url` is the feed address; `licence_key` the installation's key. `customer_id` (from the installed licence,
    INT-03 part 1) goes in `X-Customer-Id`, for the service's logs and support only. `clock` (monotonic seconds),
    `sleep` and `jitter` (a factor near 1) are for the tests. Not for concurrent use: a run makes its requests one
    after another. After a 401 or 402 no further request is made (`stopped_by` says why).
    """

    def __init__(self, base_url, licence_key, *, customer_id=None, version=None, clock=None, sleep=None,
                 jitter=None, attempts=None):
        self.base_url = _checked_base_url(base_url)
        #: Attempts per request; None: ATTEMPTS. A person waiting on a page asks for one (PROD-05-F).
        self._attempts = attempts
        if not is_licence_key(licence_key):
            raise FeedHttpError(NOT_CONFIGURED, N_('The intel feed licence key is empty or not in the form of a '
                                                   'bearer token.'))
        if customer_id is not None and not (isinstance(customer_id, str) and _CUSTOMER_ID.fullmatch(customer_id)):
            raise ValueError('customer_id is not a licence customer id')
        if version is None:
            from utils.helpers import get_app_version
            version = get_app_version()
        self.user_agent = product_identity.feed_client_user_agent(re.sub(r'[^A-Za-z0-9._+-]', '-', str(version)))
        self.customer_id = customer_id
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep
        self._jitter = jitter or (lambda: random.uniform(1 - BACKOFF_JITTER, 1 + BACKOFF_JITTER))
        self._run_deadline = self._clock() + RUN_DEADLINE
        #: What the run reports: bytes received, the last HTTP status seen, and the error that stopped the client.
        self.bytes_downloaded = 0
        self.last_status = None
        self.stopped_by = None
        self._session = self._new_session(_BearerAuth(licence_key))
        self.__registry_auth = _BasicAuth(REGISTRY_USERNAME, licence_key)

    def _new_session(self, auth):
        """The client's HTTP session: the one place this module reaches another host (Connected features,
        `intel_feed`)."""
        session = requests.Session()
        session.trust_env = True            # HTTPS_PROXY, NO_PROXY and REQUESTS_CA_BUNDLE from the environment
        session.verify = True               # never turned off
        # No redirect is followed (allow_redirects=False on every request). Even then requests prepares the next
        # request of a 3xx answer, reading the whole answer body first, and with max_redirects = 0 it raises
        # TooManyRedirects instead of returning the answer. Seeing no redirect target, it does neither: the 3xx
        # comes back unread, and `_request` refuses it.
        session.get_redirect_target = lambda response: None
        session.max_redirects = 0
        session.auth = auth
        session.headers.update({'User-Agent': self.user_agent, 'Accept-Encoding': 'identity'})
        if self.customer_id:
            session.headers['X-Customer-Id'] = self.customer_id
        return session

    def close(self):
        self._session.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def out_of_time(self):
        """Whether the run's deadline has passed: no new request would be admitted (`_admit`)."""
        return self._clock() >= self._run_deadline

    # -- what a run asks for ---------------------------------------------------------------------------------------

    def fetch_file(self, path, *, limit):
        """A small file (a manifest, a signature, the licence) of at most `limit` bytes, as bytes. Raises
        FeedHttpError."""
        path = self._checked_path(path)

        def attempt():
            deadline = self._clock() + SMALL_FILE_DEADLINE
            response = self._request(path)
            try:
                declared = _content_length(response)
                if declared is not None and declared > limit:
                    raise _too_large(path, limit)
                return self._read_body(path, response, limit, deadline)
            finally:
                response.close()
        return self._with_retries(path, attempt)

    def fetch_manifest(self, prefix):
        """(manifest bytes, signature bytes) under `prefix`: `LATEST` or `snapshot_prefix(n)`. Nothing is verified
        here; the run hands both to `verify_manifest`."""
        manifest = self.fetch_file(prefix + MANIFEST_MEMBER, limit=MAX_MANIFEST_BYTES)
        signature = self.fetch_file(prefix + SIGNATURE_MEMBER, limit=MAX_SIGNATURE_BYTES)
        return manifest, signature

    def open_blob(self, sha256, size):
        """A blob's body as a stream (`_ResumableStream`); the request is made here. Raises FeedHttpError."""
        path = blob_path(sha256)
        budget = BLOB_DEADLINE_BASE + size / BLOB_MIN_RATE
        deadline = self._clock() + budget

        def attempt():
            response = self._request(path)
            declared = _content_length(response)
            if declared is not None and declared > size:
                response.close()
                raise _blob_too_large(path, size)
            return response
        response = self._with_retries(path, attempt, deadline=deadline)
        return _ResumableStream(self, path, response, size, deadline, budget)

    def registry_token(self, repository):
        """INT-08 part 4: whether the feed's registry front gives this key a pull token for `repository` (a path on
        the front, such as `secops-center/scan-runner`). One `GET /v2/token` on the feed address' host with Basic
        credentials (`REGISTRY_USERNAME`, the licence key), one attempt, short timeouts, no redirect; the token itself
        is never read. Returns None when the front answers 200; raises FeedHttpError otherwise: `licence` (402 with
        its verdict), `key` (401), `network`, or `http`/`refused`/`not_found` with the status."""
        if not isinstance(repository, str) or len(repository) > 255 or not _REPOSITORY.match(repository):
            raise ValueError('a registry repository is a lower-case OCI repository path')
        path = 'v2/token'
        self._admit(path)
        parts = urlsplit(self.base_url)
        url = f'{parts.scheme}://{parts.netloc}/{path}'
        session = self._new_session(self.__registry_auth)
        try:
            try:
                response = session.get(url, params={'service': parts.netloc, 'scope': f'repository:{repository}:pull'},
                                       stream=True, allow_redirects=False, verify=True,
                                       timeout=REGISTRY_TOKEN_TIMEOUT)
            except _TRANSPORT_ERRORS as exc:
                raise self._network_error(path, exc) from None
            try:
                status = response.status_code
                self.last_status = status
                if status == 200:
                    return None
                if status == 402:
                    verdict = self._verdict(path, response)
                    if verdict is not None:
                        raise FeedHttpError(LICENCE, N_('%(path)s was not downloaded: the feed service says the '
                                                        'licence is not active.'), verdict=verdict, path=path,
                                            status=status)
                if status == 401:
                    raise FeedHttpError(KEY, N_('%(path)s was not downloaded: the feed service did not accept the '
                                                'licence key (HTTP 401).'), path=path, status=status)
                logger.warning('[INTEL-FEED] GET %s on the registry front: HTTP %s', path, status)
                raise _status_error(path, status)
            finally:
                response.close()
        finally:
            session.close()

    # -- one request ----------------------------------------------------------------------------------------------

    def _checked_path(self, path):
        if not isinstance(path, str) or not _PATH.match(path) or '..' in path.split('/'):
            raise ValueError('a feed path is relative, without "..": latest/..., snapshots/..., blobs/..., licence')
        return path

    def _url(self, path):
        return self.base_url + path

    def _admit(self, path, *, new=True):
        """Before a request: none after a 401 or 402 (the breaker), and no new one once the run is out of time."""
        if self.stopped_by is not None:
            logger.info('[INTEL-FEED] GET %s not made: the feed service answered %s earlier in this run', path,
                        self.stopped_by.status)
            raise self.stopped_by.for_path(path, skipped=True)
        if new and self._clock() >= self._run_deadline:
            raise FeedHttpError(DEADLINE, N_('%(path)s was not requested: the download ran out of time.'), path=path)

    def _stop(self, error):
        if self.stopped_by is None:
            self.stopped_by = error
            logger.warning('[INTEL-FEED] the feed service answered HTTP %s (%s): no further request in this run',
                           error.status, error.reason)

    def _network_error(self, path, exc):
        """A transport failure, logged with its text masked under a reference; the error names only its class."""
        reference = uuid.uuid4().hex[:12]
        logger.warning('[INTEL-FEED] GET %s failed: %s: %s (reference %s)', path, type(exc).__name__,
                       _mask(str(exc))[:500], reference)
        return FeedHttpError(NETWORK, N_('%(path)s could not be downloaded (%(problem)s, reference %(reference)s).'),
                             path=path, problem=type(exc).__name__, reference=reference)

    def _request(self, path, headers=None, *, partial=False):
        """One GET. A success (200, and 206 when `partial`) comes back with its body unread; an answer worth another
        attempt raises _Retry; any other raises FeedHttpError."""
        request_headers = dict(headers or {})
        if path.startswith(LATEST) or path == LICENCE_PATH:
            request_headers['Cache-Control'] = 'no-cache'   # no proxy on the way may answer with an old one
        try:
            response = self._session.get(self._url(path), headers=request_headers, stream=True,
                                         allow_redirects=False, verify=True,
                                         timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        except _TRANSPORT_ERRORS as exc:
            raise _Retry(self._network_error(path, exc)) from None
        status = response.status_code
        self.last_status = status
        if status == 200 or (partial and status == 206):
            return response
        try:
            if status in (408, 429) or 500 <= status < 600:
                after = _retry_after(response)
                reference = uuid.uuid4().hex[:12]
                logger.warning('[INTEL-FEED] GET %s: HTTP %s%s (reference %s)', path, status,
                               f', Retry-After {after:g} s' if after is not None else '', reference)
                raise _Retry(FeedHttpError(NETWORK, N_('%(path)s could not be downloaded (%(problem)s, reference '
                                                       '%(reference)s).'), path=path, status=status,
                                           problem=f'HTTP {status}', reference=reference), after=after)
            if status == 402:
                verdict = self._verdict(path, response)
                if verdict is None:
                    error = _status_error(path, status)
                else:
                    error = FeedHttpError(LICENCE, N_('%(path)s was not downloaded: the feed service says the licence '
                                                      'is not active.'), verdict=verdict, path=path, status=status)
                self._stop(error)
                raise error
            if status == 401:
                error = FeedHttpError(KEY, N_('%(path)s was not downloaded: the feed service did not accept the '
                                              'licence key (HTTP 401).'), path=path, status=status)
                self._stop(error)
                raise error
            logger.warning('[INTEL-FEED] GET %s: HTTP %s', path, status)
            raise _status_error(path, status)
        finally:
            response.close()

    def _with_retries(self, path, attempt, *, deadline=None, new=True):
        """`attempt()` up to ATTEMPTS times: after a transient failure wait BACKOFF (±20 %) or the answer's
        `Retry-After`, whichever is longer. A `Retry-After` over RETRY_AFTER_MAX, or a wait that would pass the
        deadline (the blob's, and for a new request the run's), gives the request up."""
        error = None
        attempts = ATTEMPTS if self._attempts is None else self._attempts
        for number in range(1, attempts + 1):
            self._admit(path, new=new)
            try:
                return attempt()
            except _Retry as retry:
                error = retry.error
                if number >= attempts or (retry.after is not None and retry.after > RETRY_AFTER_MAX):
                    break
                wait = max(BACKOFF[min(number, len(BACKOFF)) - 1] * self._jitter(), retry.after or 0)
                limits = [value for value in (deadline, self._run_deadline if new else None) if value is not None]
                if limits and self._clock() + wait > min(limits):
                    break
                logger.info('[INTEL-FEED] GET %s: attempt %s of %s failed, next in %.0f s', path, number, attempts,
                            wait)
                self._sleep(wait)
        raise error

    def _read_body(self, path, response, limit, deadline):
        body = bytearray()
        while True:
            if self._clock() > deadline:
                raise _Retry(_out_of_time(path, SMALL_FILE_DEADLINE))
            try:
                chunk = response.raw.read1(min(_CHUNK, limit + 1 - len(body)), decode_content=False)
            except _TRANSPORT_ERRORS as exc:
                raise _Retry(self._network_error(path, exc)) from None
            if not chunk:
                return bytes(body)
            self.bytes_downloaded += len(chunk)
            body += chunk
            if len(body) > limit:
                raise _too_large(path, limit)

    def _verdict(self, path, response):
        """The 402 answer's JSON object, as `{'reason', 'since'}` with only known reason codes and a date; None when
        the body is not a JSON object of at most MAX_VERDICT_BYTES."""
        declared = _content_length(response)
        if declared is not None and declared > MAX_VERDICT_BYTES:
            return None
        try:
            body = self._read_body(path, response, MAX_VERDICT_BYTES, self._clock() + SMALL_FILE_DEADLINE)
            data = json.loads(body.decode('utf-8'))
        except (_Retry, FeedHttpError, UnicodeDecodeError, ValueError, RecursionError):
            return None
        if not isinstance(data, dict):
            return None
        reason, since = data.get('reason'), data.get('since')
        return {'reason': reason if reason in VERDICT_REASONS else None,
                'since': since if _valid_date(since) else None}


class _ResumableStream:
    """A blob's body for `_fetch_blob` (K15). When the connection breaks off, the rest is asked for again with
    `Range: bytes=<bytes read>-`, at most RESUMES_PER_BLOB times and within the blob's deadline. A 206 must start at
    that byte; a 200 (the server ignored the Range) starts again at byte 0, and the bytes already read are skipped:
    the blob is content-addressed, so they are the same bytes, and `_fetch_blob` checks the digest of the whole.
    A break after the last byte (`position == size`) is the end of the blob: no request is made, and the caller's size
    and digest check follows. Every failure is an OSError (`_BodyBroken`) that carries the BlobUnavailable for the
    section's text. Nothing is kept between runs: a blob that fails is fetched from byte 0 the next time."""

    def __init__(self, client, path, response, size, deadline, budget):
        self._client, self._path, self._response = client, path, response
        self._size, self._deadline, self._budget = size, deadline, budget
        self._position = 0          # bytes handed to the reader
        self._skip = 0              # bytes of the current answer to drop (a 200 answer to a Range request)
        self._resumes = 0
        self._complete = False      # the connection broke off after the last byte: nothing is left to ask for

    def read(self, amount=-1):
        if self._complete:
            return b''
        if self._response is None:
            raise ValueError('read from a closed blob stream')
        if amount is None or amount < 0:
            amount = _CHUNK
        if amount == 0:
            return b''
        while True:
            if self._client._clock() > self._deadline:
                raise _BodyBroken(_out_of_time(self._path, self._budget).unavailable())
            want = amount if not self._skip else max(amount, min(self._skip, _CHUNK))
            try:
                chunk = self._response.raw.read1(want, decode_content=False)
            except _TRANSPORT_ERRORS as exc:
                if self._position >= self._size:
                    # Every byte the manifest names was handed over before the connection broke (the end of the body
                    # was lost, not data): a `Range: bytes=<size>-` would be answered with 416, or with the whole
                    # blob again. The size and SHA-256 check of the caller decides whether the blob is the right one.
                    self._release()
                    self._complete = True
                    return b''
                self._resume(exc)
                continue
            if not chunk:
                return b''
            self._client.bytes_downloaded += len(chunk)
            if self._skip:
                dropped = min(self._skip, len(chunk))
                self._skip -= dropped
                chunk = chunk[dropped:]
                if not chunk:
                    continue
            self._position += len(chunk)
            return chunk

    def _resume(self, exc):
        error = self._client._network_error(self._path, exc)
        self._release()
        if self._resumes >= RESUMES_PER_BLOB:
            raise _BodyBroken(error.unavailable()) from None
        self._resumes += 1
        position = self._position
        headers = {'Range': f'bytes={position}-'} if position else None
        logger.info('[INTEL-FEED] GET %s broke off after %s bytes; resuming (%s of %s)', self._path, position,
                    self._resumes, RESUMES_PER_BLOB)

        def attempt():
            response = self._client._request(self._path, headers, partial=bool(position))
            declared = _content_length(response)
            if response.status_code == 206:
                content_range = _content_range(response.headers.get('Content-Range'))
                if (content_range is None or content_range[0] != position
                        or content_range[1] not in (None, self._size)):
                    response.close()
                    raise FeedHttpError(HTTP, N_('%(path)s was not downloaded: the feed service answered with a range '
                                                 'that was not asked for.'), path=self._path, status=206)
                remaining = self._size - position
            else:
                remaining = self._size
            if declared is not None and declared > remaining:
                response.close()
                raise _blob_too_large(self._path, self._size)
            return response
        try:
            response = self._client._with_retries(self._path, attempt, deadline=self._deadline, new=False)
        except FeedHttpError as failure:
            raise _BodyBroken(failure.unavailable()) from None
        self._skip = position if response.status_code == 200 else 0
        self._response = response

    def _release(self):
        response, self._response = self._response, None
        if response is not None:
            try:
                response.close()
            except Exception:           # closing a broken connection is a clean-up, never an error
                logger.debug('[INTEL-FEED] closing %s did not complete', self._path, exc_info=True)

    def readable(self):
        return True

    def close(self):
        self._release()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class HttpBlobSource:
    """`intel_feed_service.BlobSource` over the feed service: `GET blobs/sha256/<hex>` (K15).

    The request is made in `open()`, since only the answer's status can tell a missing blob: 404 and 410 are
    BlobMissing, and every other failure there is BlobUnavailable (the breaker, the run's deadline and a body larger
    than the manifest says included). A body that breaks off and cannot resume raises an OSError from `read()`.
    """

    def __init__(self, client):
        self.client = client

    def open(self, sha256, size):
        try:
            return self.client.open_blob(sha256, size)
        except FeedHttpError as exc:
            if exc.reason == NOT_FOUND:
                raise BlobMissing(sha256) from None
            raise exc.unavailable() from None


# ---------------------------------------------------------------------------
# The download run (INT-03 part 4; plan sections 1, 6, 7 and 8)
# ---------------------------------------------------------------------------

#: Job Health names (K17): the scheduled run and an admin's "Check now". Part 5 wraps `_run_fetch` in
#: `job_run(FETCH_JOB_NAME)` and `job_run(CHECK_JOB_NAME)`, each in a `with` of its own, so the registry test
#: (tests/test_job_health.py) can read both names from this file.
FETCH_JOB_NAME = 'intel_feed_fetch'
CHECK_JOB_NAME = 'intel_feed_check'
#: The daily claim the scheduled job takes before it runs (`ScheduledJobClaim`, `claim_daily_fetch_slot`), and the
#: download lock every run holds while it runs: an advisory lock keyed by schema, like the apply lock, under its own
#: name, so a run and an apply never wait on each other.
FETCH_CLAIM_NAME = 'intel_feed_fetch_job'
FETCH_LOCK_NAME = 'intel_feed_fetch'
#: How a run was started (`n_intel_feed_fetch.trigger`).
TRIGGER_SCHEDULE, TRIGGER_MANUAL = 'schedule', 'manual'
TRIGGERS = (TRIGGER_SCHEDULE, TRIGGER_MANUAL)
#: Seconds before `latest/` is fetched once more when its manifest and signature did not belong together (section
#: 7.6: at publication the two files may briefly be another package's).
LATEST_RETRY_WAIT = 30
#: At most this many packages in one run: the base snapshot and the delta (section 7).
MAX_PACKAGES_PER_RUN = 2

#: Run statuses (`n_intel_feed_fetch.status`).
RUNNING = 'running'
UP_TO_DATE = 'up_to_date'
APPLIED = 'applied'
PARTIAL = 'partial'
FAILED = 'failed'
LICENCE_INACTIVE = 'licence_inactive'
SKIPPED = 'skipped'
STATUSES = (RUNNING, UP_TO_DATE, APPLIED, PARTIAL, FAILED, LICENCE_INACTIVE, SKIPPED)
#: The statuses of a run that reached the feed service and did what there was to do.
SUCCESS_STATUSES = (UP_TO_DATE, APPLIED, PARTIAL)
#: The statuses of a run that did not: "failing since" counts them.
FAILURE_STATUSES = (FAILED, LICENCE_INACTIVE)

#: Reasons (`n_intel_feed_fetch.reason`): fixed codes the card turns into a sentence (section 8). Those a feed
#: service answer gives share the client's codes above (REFUSED, NOT_FOUND, NETWORK, TOO_LARGE, DEADLINE,
#: INSECURE_URL, NOT_CONFIGURED).
NO_FEED_KEY = 'no_feed_key'                 # this release trusts no feed key: no request is made
LICENCE_MISSING = 'licence_missing'         # a licence is required (K1 = 2) and none is installed
LICENCE_INVALID = 'licence_invalid'         # the installed licence no longer verifies
LICENCE_EXPIRED = 'licence_expired'
LICENCE_NOT_YET_VALID = 'licence_not_yet_valid'
NO_RIGHT = 'no_right'                       # the licence is active but does not grant intel_feed (K3)
PAYMENT_REQUIRED = 'payment_required'       # the feed service answered 402: the licence is not active
KEY_REJECTED = 'key_rejected'               # 401
SNAPSHOT_MISSING = 'snapshot_missing'       # the delta's base snapshot is not on the service (404)
HTTP_ERROR = 'http_error'                   # another answer: a redirect, another 4xx, a 402 without JSON
REJECTED = 'rejected'                       # a package refused (verify_manifest or apply_feed recorded it)
BUSY = 'busy'                               # the download lock, or the apply lock between two packages
UNEXPECTED = 'unexpected'                   # an exception, logged under a reference
INTERRUPTED = 'interrupted'                 # the process ended before the run did (closed by the next run)
NOTHING_APPLIED = 'nothing_applied'         # the package was downloaded, but every section failed
REASONS = (NOT_CONFIGURED, INSECURE_URL, NO_FEED_KEY, LICENCE_MISSING, LICENCE_INVALID, LICENCE_EXPIRED,
           LICENCE_NOT_YET_VALID, NO_RIGHT, PAYMENT_REQUIRED, KEY_REJECTED, REFUSED, NOT_FOUND, SNAPSHOT_MISSING,
           HTTP_ERROR, NETWORK, TOO_LARGE, REJECTED, DEADLINE, BUSY, UNEXPECTED, INTERRUPTED, NOTHING_APPLIED)

#: The run's reason for each client error reason (FeedHttpError, BlobUnavailable).
_RUN_REASON = {LICENCE: PAYMENT_REQUIRED, KEY: KEY_REJECTED, REFUSED: REFUSED, NOT_FOUND: NOT_FOUND, HTTP: HTTP_ERROR,
               NETWORK: NETWORK, TOO_LARGE: TOO_LARGE, DEADLINE: DEADLINE, INSECURE_URL: INSECURE_URL,
               NOT_CONFIGURED: NOT_CONFIGURED}
#: The run's reason for each licence state that closes the gate (licence_service, section 3 of the plan).
_LICENCE_REASON = {licence_service.NOT_INSTALLED: LICENCE_MISSING, licence_service.INVALID: LICENCE_INVALID,
                   licence_service.EXPIRED: LICENCE_EXPIRED, licence_service.NOT_YET_VALID: LICENCE_NOT_YET_VALID,
                   licence_service.INACTIVE: PAYMENT_REQUIRED}
#: The refusals of `latest/` that may be the two files' momentary mismatch (section 7.6), worth one more fetch.
_LATEST_RACE_REASONS = ('bad_signature', 'comment_mismatch')

#: The shared cache (Valkey in production) of the runs' state: raw values only (strings, numbers, lists), never
#: text. Every run drops it when its row opens and when it closes, so a "running" row and the outcome show at once.
CLIENT_CACHE_KEY = 'intel_feed:state'
CLIENT_CACHE_TTL = 300
_CLIENT_SNAPSHOT_VERSION = 1
#: How many closed runs the state carries for the card's table, and how far back the licence verdict is looked for.
RECENT_RUNS = 5
_VERDICT_ROWS = 60

#: The band says the feed is failing (`failing_feed`) when the feed is on and nothing has been downloaded for this
#: long. A constant, not a setting: nobody tunes it (K13's rule).
FAILING_AFTER = timedelta(hours=48)
#: Whether the feed is on (`feed_enabled`), and since when its settings were saved, in the shared cache: what the band
#: asks on every page, where the settings themselves would cost a query each time. The three settings drop it when
#: they are saved or reset (`SettingSpec.invalidates`, services/setting_registry.py), and it ends by itself after the
#: TTL, which is also how a value from the environment is picked up. Raw values only, and never the key: only whether
#: it is set.
ENABLED_CACHE_KEY = 'intel_feed:enabled'
ENABLED_CACHE_TTL = 300
_ENABLED_SNAPSHOT_VERSION = 1
#: The three settings `feed_enabled` is made of. Named one by one so the SET-04 scan (tests/settings_key_scan.py) can
#: read off the source which keys `_read_enabled_snapshot` looks up: it does not follow a tuple it is handed whole.
SWITCH_SETTING = 'INTEL_FEED_ENABLED'
ADDRESS_SETTING = 'INTEL_FEED_URL'
KEY_SETTING = 'INTEL_FEED_LICENCE_KEY'
FEED_SETTING_KEYS = (SWITCH_SETTING, ADDRESS_SETTING, KEY_SETTING)


class FetchFailed(LocalizedError, JobHealthMessage):
    """A run stopped by something other than a feed service answer: the configuration, this release's keys, the
    licence, the catch-up rules, the lock, or a package that applied nothing. `reason` is one of REASONS. The text
    is written for the card and Job Health and carries no key and no other exception's text."""

    def __init__(self, reason, msgid, **params):
        self.reason = reason
        super().__init__(msgid, **params)


@dataclass(frozen=True)
class FetchResult:
    """What one `_run_fetch` did, for the caller that wraps it in `job_run` (part 5) and for the tests.

    `status` and `reason` are the row's. `row_id` is None when the download lock was busy (nothing recorded). `error`
    is the LocalizedError the row stores, a JobHealthMessage: raising it inside `job_run` marks the run failed with
    the same text; None for a run that did what there was to do. `applies` are the `ApplyResult`s of the packages
    applied, in order; `succeeded` and `failed` count their sections for `JobOutcome.report`.
    """

    status: str
    reason: str | None
    row_id: int | None
    trigger: str
    latest_sequence: int | None = None
    applies: tuple = ()
    error: Exception | None = None
    service_verdict: dict | None = None
    bytes_downloaded: int = 0

    @property
    def succeeded(self) -> int:
        return sum(result.succeeded for result in self.applies)

    @property
    def failed(self) -> int:
        return sum(result.failed for result in self.applies)

    @property
    def ok(self) -> bool:
        return self.status in SUCCESS_STATUSES


@dataclass
class _Run:
    """One run's state while it goes; `_close_row` writes it to the row."""

    session: object
    row_id: int
    trigger: str
    actor: object
    sleep: object
    client: FeedHttpClient | None = None
    status: str = FAILED
    reason: str | None = None
    error: Exception | None = None
    latest_sequence: int | None = None
    applies: list = field(default_factory=list)
    licence: dict = field(default_factory=dict)       # {'licence_id', 'customer_id'} of the installed licence
    service_verdict: dict | None = None
    #: K20: (reason, error) when the delta's missing sections needed its base snapshot and the run could not have it.
    unfilled: tuple | None = None

    def stop(self, status, reason=None, error=None, *, verdict=None):
        self.status, self.reason, self.error = status, reason, error
        if verdict is not None:
            self.service_verdict = verdict

    def stop_answer(self, exc):
        """The run ends on a feed service answer or transport failure: a FeedHttpError, or the BlobUnavailable that
        carries one. A 402 makes the run `licence_inactive` with the service's verdict."""
        verdict = getattr(exc, 'verdict', None)
        if verdict is None and self.client is not None and self.client.stopped_by is not None:
            verdict = self.client.stopped_by.verdict
        status = LICENCE_INACTIVE if exc.reason == LICENCE else FAILED
        self.stop(status, _RUN_REASON.get(exc.reason, HTTP_ERROR), exc, verdict=verdict if exc.reason == LICENCE
                  else None)


def _licence_identity(state):
    licence = state.get('licence') or {}
    return {'licence_id': licence.get('licence_id'), 'customer_id': licence.get('customer_id')}


def _licence_gate_error(state):
    """The sentence a run stores when the licence closes the gate (plan, section 3)."""
    status = state['status']
    licence = state.get('licence') or {}
    licence_id = licence.get('licence_id') or '?'
    if status == licence_service.NOT_INSTALLED:
        return FetchFailed(LICENCE_MISSING, N_('This installation requires a licence and none is installed; the intel '
                                               'feed is not downloaded.'))
    if status == licence_service.INVALID:
        return FetchFailed(LICENCE_INVALID, N_('The installed licence does not verify (%(reason)s); the intel feed '
                                               'is not downloaded.'), reason=state.get('reason') or 'not_a_licence')
    if status == licence_service.EXPIRED:
        return FetchFailed(LICENCE_EXPIRED, N_('Licence %(licence_id)s expired on %(date)s; the intel feed is not '
                                               'downloaded.'), licence_id=licence_id, date=_day_text(state['since']))
    if status == licence_service.NOT_YET_VALID:
        return FetchFailed(LICENCE_NOT_YET_VALID, N_('Licence %(licence_id)s is valid from %(date)s; the intel feed '
                                                     'is not downloaded before then.'), licence_id=licence_id,
                           date=_day_text(state['since']))
    return FetchFailed(PAYMENT_REQUIRED, N_('The feed service says the licence is not active; the intel feed is not '
                                            'downloaded.'))


def _day_text(moment):
    return moment.strftime('%Y-%m-%d') if isinstance(moment, datetime) else '?'


def _run_fetch(session, *, trigger=TRIGGER_SCHEDULE, actor=None, requested_by_id=None, clock=None, sleep=None,
               jitter=None) -> FetchResult:
    """One download run of the intel feed (plan, section 1), recorded on `n_intel_feed_fetch`.

    Under the download lock (`FETCH_LOCK_NAME`; busy: `skipped`/`busy`, nothing recorded), it closes runs a dead
    process left `running`, opens its row, and then:

    1. reads the address and key (`INTEL_FEED_URL`, `INTEL_FEED_LICENCE_KEY`) and this release's feed keys: missing
       or unusable, the run is `failed` with `not_configured`, `insecure_url` or `no_feed_key`, and no request is made;
    2. asks the feed service for the licence (K5 = 1) and installs it when it is newer than the installed one; 404
       is passed over, 401 and 402 end the run;
    3. holds the licence gate (K1 = 2, K3 = 1): a licence that is in force and not active, or one without the
       `intel_feed` right, ends the run as `licence_inactive`, and nothing more is asked of the service;
    4. fetches and verifies `latest/` (a refusal is recorded with `record_rejection(source='download')`; a signature
       mismatch is fetched once more after LATEST_RETRY_WAIT); an applied package at or past it ends the run as
       `up_to_date`, with no blob asked for and no apply row;
    5. catches up with at most two packages (section 7): the base snapshot when the applied one is not the delta's,
       then the delta, each through `apply_feed` with `HttpBlobSource`; a 402 or 401 on a blob ends the run after
       the package it interrupted. A delta on the applied snapshot fills the sections this installation lacks from
       that snapshot (K20): when `intel_feed_service.fill_needed` says one is missing, the snapshot's manifest is
       fetched again from `snapshots/<base>/`, verified, and passed as `apply_feed(fill_from=)`; if it cannot be had,
       the delta is applied without it and the run is `partial` with the reason (a 401 or 402 ends the run);
    6. closes the row, drops the cached state, and audits a change of the licence's standing once
       (`intel_licence_inactive` / `intel_licence_active`), not every day.

    Takes no daily claim and records no Job Health run: the scheduled job and "Check now" (part 5) do both around it.
    `actor` defaults to the system actor of FETCH_JOB_NAME; `requested_by_id` is the admin who pressed "Check now";
    `clock`, `sleep` and `jitter` go to the client (the tests'). The session must hold no pending work of the
    caller's: it is committed as the run goes. Never raises for what the feed service or the network does; an
    exception nothing expected is logged under a reference and closes the row `failed`/`unexpected`.
    """
    if trigger not in TRIGGERS:
        raise ValueError(f'unknown fetch trigger {trigger!r}')
    if actor is None:
        from utils.audit import system_actor
        actor = system_actor(FETCH_JOB_NAME if trigger == TRIGGER_SCHEDULE else CHECK_JOB_NAME)
    sleep = sleep or time.sleep
    busy = FetchFailed(BUSY, N_('Another intel feed check is running. Try again when it has finished.'))
    try:
        with feed.advisory_lock(session, FETCH_LOCK_NAME, busy):
            return _locked_run(session, trigger, actor, requested_by_id, clock, sleep, jitter)
    except FetchFailed as exc:
        if exc is not busy:
            raise
        logger.info('[INTEL-FEED] %s check skipped: another check holds the download lock', trigger)
        return FetchResult(status=SKIPPED, reason=BUSY, row_id=None, trigger=trigger, error=exc)


def _locked_run(session, trigger, actor, requested_by_id, clock, sleep, jitter):
    from models.native import NativeIntelFeedFetch
    _close_interrupted(session)
    row = NativeIntelFeedFetch(trigger=trigger, started_at=feed._now(), status=RUNNING,
                               requested_by_id=requested_by_id)
    session.add(row)
    session.commit()
    run = _Run(session=session, row_id=row.id, trigger=trigger, actor=actor, sleep=sleep)
    invalidate_client_cache()                   # the card sees the running row at once
    before = _signal_before(session, run.row_id)
    try:
        _fetch(run, clock, jitter)
    except Exception as exc:
        session.rollback()
        reference = log_internal_error('INTEL_FEED fetch', exc)
        run.stop(FAILED, UNEXPECTED, FetchFailed(UNEXPECTED, N_('The intel feed check failed unexpectedly (reference '
                                                                '%(reference)s).'), reference=reference))
    finally:
        if run.client is not None:
            run.client.close()
    _close_row(run)
    invalidate_client_cache()
    _audit_transition(run, before)
    logger.info('[INTEL-FEED] %s check %s: %s%s', trigger, run.row_id, run.status,
                f' ({run.reason})' if run.reason else '')
    return FetchResult(status=run.status, reason=run.reason, row_id=run.row_id, trigger=trigger,
                       latest_sequence=run.latest_sequence, applies=tuple(run.applies), error=run.error,
                       service_verdict=run.service_verdict,
                       bytes_downloaded=run.client.bytes_downloaded if run.client is not None else 0)


def _close_interrupted(session):
    """Rows still `running` while this run holds the download lock belong to a process that died: close them."""
    from models.native import NativeIntelFeedFetch
    rows = session.query(NativeIntelFeedFetch).filter(NativeIntelFeedFetch.status == RUNNING).all()
    for row in rows:
        row.status, row.reason, row.finished_at = FAILED, INTERRUPTED, feed._now()
        row.error, row.error_i18n = feed._stored(FetchFailed(INTERRUPTED, N_('The intel feed check stopped before it '
                                                                             'finished (the process ended).')))
        logger.warning('[INTEL-FEED] closed interrupted check %s (%s)', row.id, row.trigger)
    if rows:
        session.commit()


def _fetch(run, clock, jitter):
    """The run's body, from the configuration to the applies; every outcome goes to `run.stop`."""
    from services.settings_service import SettingsService
    session = run.session
    stored_verdict = standing_service_verdict(session)
    state = licence_service.licence_status(session, service_verdict=stored_verdict)
    run.licence = _licence_identity(state)
    settings = SettingsService()
    try:
        client = FeedHttpClient(settings.get('INTEL_FEED_URL'), settings.get('INTEL_FEED_LICENCE_KEY'),
                                customer_id=run.licence.get('customer_id'), clock=clock, sleep=run.sleep,
                                jitter=jitter)
    except FeedHttpError as exc:
        return run.stop_answer(exc)
    run.client = client
    if not intel_feed_keys.TRUSTED_KEYS:
        return run.stop(FAILED, NO_FEED_KEY, FetchFailed(NO_FEED_KEY, N_('This version of the application trusts no '
                                                                        'feed key, so no package could be verified. '
                                                                        'Update the application.')))
    try:
        _renew_licence(run)
    except FeedHttpError as exc:                # 401 or 402: the breaker is open, nothing more is asked
        return run.stop_answer(exc)
    # The gate (plan, section 3). The service's answer to the licence request is its newest word on the licence:
    # 200 or 404 supersede an earlier 402; any other answer leaves the recorded verdict standing.
    answered = client.last_status
    verdict_now = None if answered is not None and (200 <= answered < 300 or answered == 404) else stored_verdict
    state = licence_service.licence_status(session, service_verdict=verdict_now)
    run.licence = _licence_identity(state)
    if state['in_force'] and state['status'] != licence_service.ACTIVE:
        return run.stop(LICENCE_INACTIVE, _LICENCE_REASON[state['status']], _licence_gate_error(state),
                        verdict=verdict_now if state['status'] == licence_service.INACTIVE else None)
    if state['in_force'] and licence_service.RIGHT_INTEL_FEED not in state['licence']['rights']:
        return run.stop(LICENCE_INACTIVE, NO_RIGHT, FetchFailed(NO_RIGHT, N_('Licence %(licence_id)s does not include '
                                                                            'the intel feed.'),
                                                                licence_id=run.licence.get('licence_id')))
    latest = _verified_latest(run)
    if latest is None:
        return None
    # PROD-05-F: a verified package is signed time, even when there is nothing to apply today. Only while the flag is set.
    licence_service.note_trusted_time(latest.created_at, session=session)
    run.latest_sequence = latest.sequence
    applied = feed.feed_status(session)['applied']
    if applied is not None and latest.sequence <= applied['sequence']:
        # Also when an admin uploaded a newer package by hand: the download never goes backwards, and asking
        # apply_feed would record a refusal (not_newer) every day.
        return run.stop(UP_TO_DATE)
    packages, fill_from = [latest], None
    if latest.kind == 'delta' and (applied is None or applied['snapshot_sequence'] != latest.base_sequence):
        base = _verified_base(run, latest)
        if base is None:
            return None
        packages.insert(0, base)
    elif latest.kind == 'delta' and feed.fill_needed(session, latest):
        # K20: the applied snapshot carries a section this installation lacks (it failed there, or its ecosystem was
        # selected since). The delta's apply fills it from the snapshot first. Not in the run that applies the
        # snapshot itself: that failure is minutes old, and the next day's run tries again.
        fill_from, problem = _base_snapshot(run, latest)
        if isinstance(problem, FeedHttpError) and problem.reason in (LICENCE, KEY):
            return run.stop_answer(problem)         # the breaker: nothing more is asked
        if problem is not None:
            run.unfilled = _unfilled(latest, problem)
    return _apply_packages(run, packages, fill_from=fill_from)


def _renew_licence(run):
    """K5 = 1: the service's newest licence file for this key, installed when it is newer than the installed one.
    A 404 means the service serves none; another failure is logged and the run goes on to `latest/`. Raises the
    FeedHttpError of a 401 or 402, which ends the run."""
    try:
        data = run.client.fetch_file(LICENCE_PATH, limit=licence_service.MAX_FILE_BYTES)
    except FeedHttpError as exc:
        if exc.reason in (LICENCE, KEY):
            raise
        (logger.info if exc.reason == NOT_FOUND else logger.warning)(
            '[INTEL-FEED] no licence from the feed service: %s', exc)
        return
    try:
        result = licence_service.install_licence(data, source=licence_service.SOURCE_FEED_SERVICE, actor=run.actor,
                                                 session=run.session)
    except licence_service.LicenceRejected as exc:
        logger.warning('[INTEL-FEED] the licence the feed service sent was not installed: %s: %s', exc.reason, exc)
        return
    if result.status == licence_service.INSTALLED:
        logger.info('[INTEL-FEED] licence %s installed from the feed service', result.licence.licence_id)


def _verify(run, manifest_bytes, signature_bytes):
    return feed.verify_manifest(manifest_bytes, signature_bytes)


def _refuse(run, exc, signature_bytes, manifest=None):
    """A refused manifest: the card's "last failed attempt" and the audit entry."""
    feed.record_rejection(run.session, exc, source='download', actor=run.actor, manifest=manifest,
                          key_id=None if manifest is not None else feed._claimed_key_id(exc, signature_bytes))


def _record(run, exc, signature_bytes, manifest=None):
    """A refused manifest, recorded (`_refuse`); then the run ends `rejected`."""
    _refuse(run, exc, signature_bytes, manifest)
    run.stop(FAILED, REJECTED, exc)


def _verified_latest(run):
    """The verified `latest/` manifest, or None when the run ended here."""
    client = run.client
    try:
        manifest_bytes, signature_bytes = client.fetch_manifest(LATEST)
    except FeedHttpError as exc:
        run.stop_answer(exc)
        return None
    try:
        return _verify(run, manifest_bytes, signature_bytes)
    except FeedRejected as exc:
        if exc.reason not in _LATEST_RACE_REASONS:
            _record(run, exc, signature_bytes)
            return None
        first = exc
    # Section 7.6: at publication latest/'s two files may for a moment belong to different packages. Once more.
    logger.info('[INTEL-FEED] latest/ did not verify (%s); fetching it once more in %s s', first.reason,
                LATEST_RETRY_WAIT)
    run.sleep(LATEST_RETRY_WAIT)
    try:
        manifest_bytes, signature_bytes = client.fetch_manifest(LATEST)
    except FeedHttpError as exc:
        run.stop_answer(exc)
        return None
    try:
        return _verify(run, manifest_bytes, signature_bytes)
    except FeedRejected as exc:
        _record(run, exc, signature_bytes)
        return None


def _base_snapshot(run, latest):
    """The verified base snapshot of `latest` (a delta) from `snapshots/<base>/`, as (manifest, None); or (None, why
    not): the FeedHttpError of the service's answer (a 404 included), or the FeedRejected, already recorded
    (`_refuse`), of a manifest that does not verify or is another package than that snapshot."""
    prefix = snapshot_prefix(latest.base_sequence)
    run.session.commit()            # nothing is pending: end the reads' transaction before the network wait
    try:
        manifest_bytes, signature_bytes = run.client.fetch_manifest(prefix)
    except FeedHttpError as exc:
        return None, exc
    try:
        base = _verify(run, manifest_bytes, signature_bytes)
    except FeedRejected as exc:
        _refuse(run, exc, signature_bytes)
        return None, exc
    if base.kind != 'snapshot' or base.sequence != latest.base_sequence:
        exc = FeedRejected('not_the_base', N_('%(prefix)s holds %(kind)s %(sequence)s, not snapshot %(base)s.'),
                           prefix=prefix, kind=base.kind, sequence=base.sequence, base=latest.base_sequence)
        _refuse(run, exc, signature_bytes, manifest=base)
        return None, exc
    return base, None


def _verified_base(run, latest):
    """The base snapshot to catch up with before `latest` (a delta; section 7), or None when the run ended here."""
    base, problem = _base_snapshot(run, latest)
    if problem is None:
        return base
    if isinstance(problem, FeedRejected):
        run.stop(FAILED, REJECTED, problem)
    elif problem.reason == NOT_FOUND:
        run.stop(FAILED, SNAPSHOT_MISSING, FetchFailed(SNAPSHOT_MISSING, N_('Delta %(sequence)s builds on snapshot '
                                                                          '%(base)s, which the feed service no '
                                                                          'longer serves.'),
                                                       sequence=latest.sequence, base=latest.base_sequence))
    else:
        run.stop_answer(problem)
    return None


def _unfilled(latest, problem):
    """K20: the run's (reason, error) when the base snapshot a fill needs could not be had. The delta is applied
    without the fill, the run is `partial` with this reason, and the next run tries the fill again."""
    if isinstance(problem, FeedRejected):
        return REJECTED, problem
    if problem.reason == NOT_FOUND:
        return SNAPSHOT_MISSING, FetchFailed(SNAPSHOT_MISSING, N_('Delta %(sequence)s was applied, but the missing '
                                                                  'sections could not be filled from snapshot '
                                                                  '%(base)s: the feed service no longer serves it.'),
                                             sequence=latest.sequence, base=latest.base_sequence)
    return _RUN_REASON.get(problem.reason, HTTP_ERROR), problem


def _apply_packages(run, packages, fill_from=None):
    """The catch-up (section 7): the packages in order, each through `apply_feed` with `HttpBlobSource`. `fill_from`
    (K20) is the base snapshot the last package, a delta, fills its missing sections from."""
    client, session = run.client, run.session
    for index, manifest in enumerate(packages[:MAX_PACKAGES_PER_RUN]):
        if index and client.out_of_time():
            return run.stop(PARTIAL, DEADLINE, FetchFailed(DEADLINE, N_('Snapshot %(base)s was applied, but delta '
                                                                       '%(sequence)s was not: the download ran out '
                                                                       'of time.'),
                                                           base=packages[0].sequence, sequence=manifest.sequence))
        try:
            result = feed.apply_feed(manifest, HttpBlobSource(client), session, source='download', actor=run.actor,
                                     fill_from=fill_from if manifest is packages[-1] else None)
        except FeedBusy as exc:                 # an upload is being applied: tomorrow, or "Check now"
            return run.stop(SKIPPED, BUSY, exc)
        except FeedRejected as exc:             # recorded by apply_feed (not_newer, snapshot_needed, attribution)
            return run.stop(FAILED, REJECTED, exc)
        except BlobUnavailable as exc:          # the attribution file: nothing recorded
            return run.stop_answer(exc)
        run.applies.append(result)
        if client.stopped_by is not None:       # a 402 or 401 on a blob: the package it interrupted is recorded
            return run.stop_answer(client.stopped_by)
        if result.status == feed.FAILED:
            # A snapshot that applied nothing leaves no base for its delta (apply_feed would refuse it,
            # snapshot_needed); the next run tries both again.
            break
    statuses = [result.status for result in run.applies]
    if all(status == feed.FAILED for status in statuses):
        return run.stop(FAILED, NOTHING_APPLIED, FetchFailed(NOTHING_APPLIED, N_('Package %(sequence)s was downloaded, '
                                                                                'but none of its sections could be '
                                                                                'applied.'),
                                                             sequence=run.applies[-1].sequence))
    if run.unfilled is not None:                # K20: the delta applied; the missing sections wait for the next run
        return run.stop(PARTIAL, *run.unfilled)
    if all(status == feed.SUCCESS for status in statuses):
        return run.stop(APPLIED)
    return run.stop(PARTIAL)


def _close_row(run):
    from models.native import NativeIntelFeedFetch
    session = run.session
    row = session.get(NativeIntelFeedFetch, run.row_id)
    row.status, row.reason, row.finished_at = run.status, run.reason, feed._now()
    if run.client is not None:
        row.http_status, row.bytes_downloaded = run.client.last_status, run.client.bytes_downloaded
    row.latest_sequence = run.latest_sequence
    row.applies = [dict({'apply_id': result.apply_id, 'sequence': result.sequence, 'kind': result.kind,
                         'status': result.status},
                        **({'filled_from': result.filled_from} if result.filled_from is not None else {}))
                   for result in run.applies]
    row.licence_id, row.customer_id = run.licence.get('licence_id'), run.licence.get('customer_id')
    row.service_verdict = run.service_verdict
    row.error, row.error_i18n = feed._stored(run.error) if run.error is not None else (None, None)
    session.commit()


def _licence_signal(status, http_status):
    """What a closed run says about the licence's standing: `inactive` (the run was stopped by the licence), `active`
    (the service accepted the key and served, or had nothing: 2xx or 404), or None (nothing learnt)."""
    if status == LICENCE_INACTIVE:
        return 'inactive'
    if http_status is not None and (200 <= http_status < 300 or http_status == 404):
        return 'active'
    return None


def _signal_before(session, row_id):
    """The newest earlier run's signal, for the transition audit."""
    from models.native import NativeIntelFeedFetch
    rows = (session.query(NativeIntelFeedFetch.status, NativeIntelFeedFetch.http_status)
            .filter(NativeIntelFeedFetch.id < row_id).order_by(NativeIntelFeedFetch.id.desc())
            .limit(_VERDICT_ROWS).all())
    for status, http_status in rows:
        signal = _licence_signal(status, http_status)
        if signal is not None:
            return signal
    return None


def _audit_transition(run, before):
    """`intel_licence_inactive` when the licence starts stopping the feed, `intel_licence_active` when it stops doing
    so; never on a day the standing did not change (plan, section 3)."""
    after = _licence_signal(run.status, run.client.last_status if run.client is not None else None)
    if after is None or after == before:
        return
    if after == 'inactive':
        action = 'intel_licence_inactive'
        detail = (f'Intel feed: the licence does not allow the download ({run.reason}): {run.error}. Threat '
                  f'intelligence updates from the feed stop until it does.')
    elif before == 'inactive':
        action = 'intel_licence_active'
        detail = 'Intel feed: the licence allows the download again; the feed service served this check.'
    else:
        return
    from utils.audit import log_action
    log_action(action, target_type='intel_licence', target_id=run.licence.get('licence_id'), detail=detail,
               actor=run.actor)


def claim_daily_fetch_slot(session, today):
    """The scheduled job's daily claim (K17): True for the one worker that runs today's download. The claim pattern
    of the other daily jobs (`ScheduledJobClaim`, atomic UPDATE then INSERT), under FETCH_CLAIM_NAME."""
    from services.vuln_intel_service import _claim_vuln_intel_daily_slot
    return _claim_vuln_intel_daily_slot(session, today, job_name=FETCH_CLAIM_NAME)


# -- the scheduled run and "Check now" (part 5; plan, sections 6 and 9) -------------------------------------------

#: The daemon thread an admin's "Check now" runs in (the upload's `UPLOAD_THREAD_NAME` pattern).
CHECK_THREAD_NAME = 'intel-feed-check'


def download_on(settings=None, strict=False) -> bool:
    """Whether the download switch, INTEL_FEED_ENABLED, is on. The scheduled run asks only this: a switch turned on
    without an address or a key still runs, and records `failed`/`not_configured`, so the card and Job Health say why
    nothing is downloaded.

    `strict` makes a failed read raise `settings_service.SettingUnreadable` instead of reading as the default (off):
    see `feed_enabled`."""
    from services.setting_registry import default_of
    from services.settings_service import (FALSE_VALUES, TRUE_VALUES, SettingsService, SettingUnreadable,
                                           parse_bool)
    settings = settings or SettingsService()
    value = settings.get_strict('INTEL_FEED_ENABLED') if strict else settings.get('INTEL_FEED_ENABLED')
    if strict and value is not None and not isinstance(value, bool):
        text = str(value).strip().lower()
        if text and text not in TRUE_VALUES and text not in FALSE_VALUES:
            # A value nobody can read is not "off" when the question is whether a path to a third party may open
            # (INT-09 review F2, organizer answer d). `parse_bool` itself keeps answering the default.
            raise SettingUnreadable('INTEL_FEED_ENABLED')
    return parse_bool(value, default_of('INTEL_FEED_ENABLED'), key='INTEL_FEED_ENABLED')


def feed_enabled(settings=None, strict=False) -> bool:
    """K9 = 1: "the feed is enabled" -- the switch is on and the feed service address and the licence key are both
    set (only whether the key is set is read, never its value). While this holds, the direct EPSS, KEV and OSV
    downloads and their Fetch now buttons are closed (services/intel_chain_service.py; user, 2026-10-09: an install on
    the feed contacts no other data source), Connected features shows their rows off, and "Check now" may start. The
    feed failing (the licence, the network) does not bring the direct downloads back: an admin turns the switch off
    for that, or uploads a package.

    Every decision that closes a path to a third-party host asks with ``strict=True`` (INT-09 review F2): a settings
    backend that cannot be read, or a switch value that is none of the recognised on/off words, raises
    ``SettingUnreadable`` there, and the caller refuses, because a failed read
    answered "off" and the request went out. A page that only describes the state keeps the lenient read."""
    from services.settings_service import SettingsService
    settings = settings or SettingsService()
    if not download_on(settings, strict=strict):
        return False
    return feed_configured(settings, strict=strict)


def feed_configured(settings=None, strict=False) -> bool:
    """Whether the feed address and the licence key are both set (only whether the key is set is read, never its
    value), whatever the switch says. The one definition of "the feed is configured": `feed_enabled` is this and the
    switch; the open-edition pages that say nothing about the feed until it is set up ask this (the AI gateway card, the
    Vuln Intelligence key notices). `strict` as in `feed_enabled`."""
    from services.settings_service import SettingsService
    settings = settings or SettingsService()
    read = settings.get_strict if strict else settings.get
    return all(str(read(key) or '').strip() for key in ('INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY'))


def _report(result, outcome):
    """The run's outcome for Job Health (plan, sections 6 and 11).

    A run that reached the service and did what there was to do reports its packages' sections and the packages as
    processed: `up_to_date` is a success with nothing processed and one thing skipped; `partial` is partial by its
    counts, and a partial run with a reason of its own counts what it left undone as one failure, so the panel shows
    partial, not success: the delta it had no time for (`deadline`), or the missing sections it could not fill
    because the base snapshot could not be had (K20). A run the licence stopped is a success that skipped one thing
    (not a fault: the band and the card explain; section 3), and so is a run that found a lock busy. A failed run
    raises the row's own error, a JobHealthMessage: `job_run` records it failed with that text and re-raises it, and
    the caller returns the result instead.
    """
    if result.status == FAILED:
        raise result.error or JobHealthMessage(f'The intel feed check failed ({result.reason or UNEXPECTED}).')
    if result.status in (LICENCE_INACTIVE, SKIPPED):
        outcome.report(skipped=1)
        return
    failed = result.failed + (1 if result.status == PARTIAL and result.reason is not None else 0)
    outcome.report(succeeded=result.succeeded, failed=failed, skipped=1 if result.status == UP_TO_DATE else 0,
                   processed=len(result.applies))


def _own_error(result, exc):
    """Whether `exc` is the failed run's own error, raised by `_report` for Job Health and re-raised by `job_run`:
    the caller returns the result then. Anything else propagates."""
    return result is not None and exc is result.error


def run_scheduled_fetch(app):
    """The daily run (K16, K17): the first step of the nightly threat intel chain (services/intel_chain_service.py;
    the time is the chain's, `intel_chain_job` in services/schedule.py), in an app context.

    Nothing while INTEL_FEED_ENABLED is off: no claim, no row, no Job Health run (`intel_feed_fetch` is a conditional
    job). One run a day across every worker and pod: the daily claim (`claim_daily_fetch_slot`, keyed by the UTC
    date, which at the chain's hour is the Turkish date too) comes before anything else, and a run that lost it
    records nothing. The run itself goes under `job_run(FETCH_JOB_NAME)`, the whole of it, with
    its outcome from the FetchResult (`_report`). No second try the same day (K19): a failed or missed day closes
    with the next morning's cumulative delta, and an admin in a hurry presses "Check now". Returns the FetchResult,
    or None when nothing ran.

    The two `with job_run(<constant>)` blocks here and in `run_manual_check` are written out in full, one constant
    each: the Job Health registry test reads the names from the code.
    """
    from models import db
    from services.job_claim_service import utc_today
    from services.job_health_service import job_run
    if not download_on(app.config.get('SETTINGS_SERVICE')):
        return None
    if not claim_daily_fetch_slot(db.session, utc_today()):
        logger.info("[INTEL-FEED] another worker already claimed today's download; skipping")
        return None
    result = None
    try:
        with job_run(FETCH_JOB_NAME) as outcome:
            result = _run_fetch(db.session, trigger=TRIGGER_SCHEDULE)
            _report(result, outcome)
    except Exception as exc:
        if not _own_error(result, exc):
            raise
    return result


def run_manual_check(app, *, actor, requested_by_id=None):
    """An admin's "Check now" (K17), in the calling thread and an app context: `_run_fetch` with the manual trigger
    under `job_run(CHECK_JOB_NAME)`, the person as the actor (`human_actor`) and on the row (`requested_by_id`). It
    takes no daily claim: the scheduled run still runs today. Returns the FetchResult; `row_id` is None when the
    download lock was busy (a skipped Job Health run, no row)."""
    from models import db
    from services.job_health_service import job_run
    result = None
    try:
        with job_run(CHECK_JOB_NAME) as outcome:
            result = _run_fetch(db.session, trigger=TRIGGER_MANUAL, actor=actor, requested_by_id=requested_by_id)
            _report(result, outcome)
    except Exception as exc:
        if not _own_error(result, exc):
            raise
    return result


def download_lock_free(session) -> bool:
    """Whether no run holds the download lock now: what the "Check now" route asks before it starts a thread, so a
    press during a run is refused with a flash instead of a thread that skips. The lock is the server's, so a run a
    dead process left `running` does not hold it (the next run closes its row)."""
    busy = FetchFailed(BUSY, N_('Another intel feed check is running. Try again when it has finished.'))
    try:
        with feed.advisory_lock(session, FETCH_LOCK_NAME, busy):
            return True
    except FetchFailed as exc:
        if exc is busy:
            return False
        raise


def _check_in_thread(app, actor, requested_by_id):
    """The "Check now" thread: the check in an app context of its own, under Job Health; a failure is logged by the
    run under a reference and by `job_run`, so this line only names the thread."""
    with app.app_context():
        from models import db
        try:
            run_manual_check(app, actor=actor, requested_by_id=requested_by_id)
        except Exception as exc:
            db.session.rollback()
            logger.error('[INTEL-FEED] the manual check failed unexpectedly (%s)', exc.__class__.__name__)
        finally:
            db.session.remove()


def start_manual_check(app, *, actor, requested_by_id=None):
    """Start "Check now" in a daemon thread (CHECK_THREAD_NAME): a run takes minutes and a request may not, so the
    route answers "started" and the card shows the outcome (the upload's pattern). Returns the thread."""
    thread = threading.Thread(target=_check_in_thread, args=(app, actor, requested_by_id), name=CHECK_THREAD_NAME,
                              daemon=True)
    thread.start()
    return thread


# -- the runs' state, for the card, the band and the licence (section 8) -----------------------------------------

def _cache():
    """The app's shared cache (Valkey/Redis in production), or None outside an app context or without one."""
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return current_app.config.get('CACHE')
    except Exception:
        pass
    return None


def invalidate_client_cache():
    """Drop the cached state of the runs, so every pod reads the rows again."""
    cache = _cache()
    if cache:
        try:
            cache.delete(CLIENT_CACHE_KEY)
        except Exception:
            logger.warning('[INTEL-FEED] could not drop the cached download state', exc_info=True)


def _iso(value):
    return value.isoformat() if isinstance(value, datetime) else None


def _run_summary(row):
    if row is None:
        return None
    return {'id': row.id, 'trigger': row.trigger, 'started_at': _iso(row.started_at),
            'finished_at': _iso(row.finished_at), 'status': row.status, 'reason': row.reason,
            'http_status': row.http_status, 'latest_sequence': row.latest_sequence, 'applies': row.applies or [],
            'bytes_downloaded': row.bytes_downloaded, 'licence_id': row.licence_id, 'customer_id': row.customer_id,
            'service_verdict': row.service_verdict, 'requested_by_id': row.requested_by_id, 'error': row.error,
            'error_i18n': row.error_i18n}


def _verdict_row(rows):
    """(verdict, index) of the row that gave the feed service's newest word, `(None, None)` when a newer answer (2xx
    or 404) came, or none said anything. `rows` are `(http_status, service_verdict)`, newest first."""
    for index, (http_status, service_verdict) in enumerate(rows):
        if http_status == 402 and isinstance(service_verdict, dict):
            reason, since = service_verdict.get('reason'), service_verdict.get('since')
            return {'reason': reason if reason in VERDICT_REASONS else None,
                    'since': since if _valid_date(since) else None}, index
        if 200 <= http_status < 300 or http_status == 404:
            return None, None
    return None, None


def _verdict_of(rows):
    """The feed service's newest word on the licence among closed runs, newest first: a 402's `{reason, since}`, or
    None once a newer answer (2xx or 404) came. Answers that say nothing about the licence (401, 403, 5xx, a 402
    without a JSON body) are passed over."""
    return _verdict_row(rows)[0]


def _read_client_snapshot(session):
    """The runs' state as raw values: the last closed run, a running one, the last successful one, since when and
    how many runs have failed, the feed service's newest verdict, and the last RECENT_RUNS closed runs.

    Read under a SAVEPOINT: `licence_status` asks for the verdict in the middle of imports and reviews (part 6), with
    the caller's work pending in the same session. A read that fails (the table not there yet in the window of a
    rolling update before migration 185 ran) rolls back the savepoint only; the caller's transaction and what it
    holds stay as they were, and its later commit goes through. The failure itself still propagates.
    """
    from models.native import NativeIntelFeedFetch as Fetch
    with session.begin_nested():
        recent = session.query(Fetch).order_by(Fetch.id.desc()).limit(RECENT_RUNS + 1).all()
        running = next((row for row in recent if row.status == RUNNING), None)
        closed = [row for row in recent if row.status != RUNNING][:RECENT_RUNS]
        success = (session.query(Fetch).filter(Fetch.status.in_(SUCCESS_STATUSES))
                   .order_by(Fetch.id.desc()).first())
        failing = session.query(Fetch).filter(Fetch.status.in_(FAILURE_STATUSES))
        if success is not None:
            failing = failing.filter(Fetch.id > success.id)
        first_failure = failing.order_by(Fetch.id.asc()).first()
        failing_count = failing.count() if first_failure is not None else 0
        answered = (session.query(Fetch.http_status, Fetch.service_verdict, Fetch.id)
                    .filter(Fetch.http_status.isnot(None), Fetch.status != RUNNING)
                    .order_by(Fetch.id.desc()).limit(_VERDICT_ROWS).all())
    verdict, verdict_index = _verdict_row([(status, body) for status, body, _ in answered])
    return {'version': _CLIENT_SNAPSHOT_VERSION, 'last': _run_summary(closed[0] if closed else None),
            'running': _run_summary(running), 'last_success': _run_summary(success),
            'failing_since': _iso(first_failure.started_at) if first_failure is not None else None,
            'failing_count': failing_count,
            'service_verdict': verdict,
            # PROD-05 (R2): the run that gave the verdict, so a licence installed after it can supersede it.
            'service_verdict_run': answered[verdict_index][2] if verdict_index is not None else None,
            'recent': [_run_summary(row) for row in closed]}


def _client_snapshot(session):
    from models import db
    session = db.session if session is None else session
    cache = _cache()
    if cache:
        try:
            cached = cache.get(CLIENT_CACHE_KEY)
        except Exception:
            logger.warning('[INTEL-FEED] could not read the cached download state', exc_info=True)
            cached = None
        if isinstance(cached, dict) and cached.get('version') == _CLIENT_SNAPSHOT_VERSION:
            return cached
    snapshot = _read_client_snapshot(session)
    if cache:
        try:
            cache.set(CLIENT_CACHE_KEY, snapshot, timeout=CLIENT_CACHE_TTL)
        except Exception:
            logger.warning('[INTEL-FEED] could not cache the download state', exc_info=True)
    return snapshot


def _moment(value):
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def _run_view(summary):
    if summary is None:
        return None
    return dict(summary, started_at=_moment(summary.get('started_at')), finished_at=_moment(summary.get('finished_at')))


def feed_client_status(session=None) -> dict:
    """What the download runs say (section 8), through the shared cache (CLIENT_CACHE_TTL; every run drops it):
    `last` (the last closed run), `running`, `last_success`, `failing_since` and `failing_count` (the failed and
    licence-stopped runs since the last successful one; skipped runs count for neither), `service_verdict` (the feed
    service's newest 402 verdict, until a newer 2xx or 404) and `recent` (the last RECENT_RUNS closed runs). Times
    are aware datetimes; the text of a reason is built where it is shown."""
    snapshot = _client_snapshot(session)
    return {'last': _run_view(snapshot.get('last')), 'running': _run_view(snapshot.get('running')),
            'last_success': _run_view(snapshot.get('last_success')),
            'failing_since': _moment(snapshot.get('failing_since')), 'failing_count': snapshot.get('failing_count') or 0,
            'service_verdict': snapshot.get('service_verdict'),
            'recent': [_run_view(summary) for summary in snapshot.get('recent') or []]}


def current_service_verdict(session=None):
    """The feed service's newest word on the licence, as the runs recorded it: a 402's `{reason, since}`, or None.
    `licence_service.licence_status` reads it by default (plan, section 3: `inactive` until a newer 200)."""
    return _client_snapshot(session).get('service_verdict')


def standing_service_verdict(session=None):
    """`current_service_verdict` unless a licence installed after the run that gave it supersedes it (PROD-05 R2): a
    renewed licence opens an `inactive` installation at once, and the next download run asks the service again, so a
    402 that is still the answer is recorded as a new run and locks it again. This is what the licence state and the
    run's own gate read."""
    snapshot = _client_snapshot(session)
    verdict = snapshot.get('service_verdict')
    if verdict is not None and licence_service.install_supersedes_run(snapshot.get('service_verdict_run'), session):
        return None
    return verdict


# -- is the feed failing? (the band's question; plan, section 11) --------------------------------------------------

def _read_enabled_snapshot(session):
    """Whether the feed is on (`feed_enabled`) and, when it is, the newest date one of its three settings was saved in
    the database (None when they all come from the environment, which has no date). Raw values: an ISO string."""
    from models import SystemSetting, db
    from services.settings_service import SettingsService
    session = db.session if session is None else session
    # One query for the three keys instead of one per key: get_many fills the per-request memo that the get() calls
    # inside feed_enabled() read from, with the same value and the same environment fallback. The INTEL_LICENCE row
    # is not added to this query: a database error must never be cached as "no licence" (see
    # `licence_service._read_snapshot`, MCON-07-F1).
    SettingsService().get_many([SWITCH_SETTING, ADDRESS_SETTING, KEY_SETTING])
    enabled = feed_enabled()
    saved = None
    if enabled:
        stamps = [_aware(moment) for (moment,) in session.query(SystemSetting.updated_at)
                  .filter(SystemSetting.key.in_((SWITCH_SETTING, ADDRESS_SETTING, KEY_SETTING)))
                  if moment is not None]
        saved = max(stamps) if stamps else None
    return {'version': _ENABLED_SNAPSHOT_VERSION, 'enabled': enabled, 'saved': _iso(saved)}


def _enabled_snapshot(session):
    cache = _cache()
    if cache:
        try:
            cached = cache.get(ENABLED_CACHE_KEY)
        except Exception:
            logger.warning('[INTEL-FEED] could not read the cached feed switch', exc_info=True)
            cached = None
        if isinstance(cached, dict) and cached.get('version') == _ENABLED_SNAPSHOT_VERSION:
            return cached
    snapshot = _read_enabled_snapshot(session)
    if cache:
        try:
            cache.set(ENABLED_CACHE_KEY, snapshot, timeout=ENABLED_CACHE_TTL)
        except Exception:
            logger.warning('[INTEL-FEED] could not cache the feed switch', exc_info=True)
    return snapshot


def invalidate_enabled_cache():
    """Drop the cached answer to "is the feed on", so every pod reads the settings again. Saving or resetting one of
    FEED_SETTING_KEYS does it (their `invalidates`); so must anything else that changes them."""
    cache = _cache()
    if cache:
        try:
            cache.delete(ENABLED_CACHE_KEY)
        except Exception:
            logger.warning('[INTEL-FEED] could not drop the cached feed switch', exc_info=True)


def _aware(moment):
    return moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)


def failing_feed(session=None, *, now=None):
    """The band's question: is the feed on and has it downloaded nothing for FAILING_AFTER (48 hours)? None when it
    has not; otherwise the raw facts (no text, nothing cached as text): `since` (when it was last downloaded; with no
    download at all, where the clock started), `downloaded` (whether it ever was), and the last failed check's
    `reason`, `error` and `error_i18n` (None when no check failed since).

    "On" is K9's `feed_enabled` (the switch, the address and the key). Both answers come from shared caches that
    already exist, so a warm cache costs no query (`_enabled_snapshot`, `feed_client_status`).

    **The clock** runs from the later of two moments. The end of the last successful check (`last_success`: an
    up-to-date, applied or partial run) is one. The other is the last time the feed's settings were saved (the newest
    `updated_at` among the database rows of FEED_SETTING_KEYS): that is how a feed that never downloaded at all counts
    from when it was turned on, and why a feed that was just turned on again, or given a new key, has two days to
    prove itself before it is called failing. A value from the environment has no date: a feed that has not downloaded
    and whose settings have none counts from its first failed check; with no check at all it cannot be told from one
    that is not yet due, and there is no date to count from, so it says nothing.
    """
    now = _aware(now) if now is not None else datetime.now(timezone.utc)
    snapshot = _enabled_snapshot(session)
    if not snapshot.get('enabled'):
        return None
    status = feed_client_status(session)
    success = status['last_success']
    downloaded = (success['finished_at'] or success['started_at']) if success else None
    marks = [moment for moment in (downloaded, _moment(snapshot.get('saved'))) if moment is not None]
    clock = max(marks) if marks else status['failing_since']
    if clock is None or now - clock < FAILING_AFTER:
        return None
    failure = next((run for run in status['recent'] if run['status'] in FAILURE_STATUSES), None)
    return {'since': downloaded or clock, 'downloaded': downloaded is not None,
            'reason': failure['reason'] if failure else None,
            'error': failure['error'] if failure else None, 'error_i18n': failure['error_i18n'] if failure else None}
