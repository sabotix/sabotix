"""services/integrations/errors.py -- what kind of failure a provider's refusal is (INTG-02 part C, R5; INTG-03 part A).

These classes were written for the issue trackers (INTG-02 part C) and moved here in INTG-03 part A so the SCM side
(`ScmProvider`, `IntegrationHttp`) sorts its failures the same way. `services/issue_tracker/errors.py` re-exports
every name, `TrackerFailure` included (it is `IntegrationFailure`), so no caller changed.

Before INTG-02 every refusal was a sentence and nothing else: a deleted issue, a project that moved, an expired token
and a rate limit were all "log it and try again in 20 minutes", for ever. The adapters now return an
`IntegrationFailure`: still the same sentence (a `str`, so every caller that shows or logs it keeps working, SEC-10
already applied), with the HTTP status and an error class next to it. What a class means for the delivery:

- `auth` (401) and `not_configured` (no credential): the whole tracker is unusable. The run stops calling it and
  hands the rest of its work back; the link records the class.
- `forbidden` (403): this target refused this credential. Retried with backoff, recorded on the link.
- `not_found` (404) is resolved by the caller into `issue_missing` (the target exists, the issue does not) or
  `target_missing` (the project, repository or key is gone, or the credential can no longer see it: GitLab answers
  404 for a project the token cannot read). Both make the link `orphaned`: nothing is retried, and the finding page
  offers a new issue.
- `rate_limited` (429, or GitHub's 403 with an exhausted rate limit) and `transient` (5xx, timeout, connection):
  the tracker is asked again after `retry_after` or the outbox's backoff; the run stops calling it meanwhile.
- `rejected` (400, 409, 422): the request or the tracker's configuration (a Jira transition, a required field).
  Retried with backoff until it is a dead letter; a person has to fix it. A `rejected` failure marked `settled`
  (INTG-06 part A, D7: a Jira transition requires a field nothing fills) is a dead letter on its first attempt instead:
  the same sentence three hours long tells nobody anything new.
- `unsupported`: the adapter cannot do this at all (reopening on Jira or Azure DevOps). Never retried.
- `target_refused`: the tracker answered, and the answer is that this target is not a place the issue may go (K10: a
  public GitHub repository). Only a definite answer is this class: a visibility that could not be read because of a
  5xx or a timeout is `transient`, and a 200 whose body does not say is `rejected`. The delivery settles it on its
  first attempt (a dead letter with the reason, which a person can requeue once the target is private); retrying
  within the outbox's three hours cannot change a repository's visibility.
"""
from dataclasses import dataclass, field

AUTH = 'auth'
FORBIDDEN = 'forbidden'
NOT_FOUND = 'not_found'
ISSUE_MISSING = 'issue_missing'
TARGET_MISSING = 'target_missing'
RATE_LIMITED = 'rate_limited'
TRANSIENT = 'transient'
REJECTED = 'rejected'
UNSUPPORTED = 'unsupported'
TARGET_REFUSED = 'target_refused'
NOT_CONFIGURED = 'not_configured'
UNKNOWN = 'unknown'

#: The classes that say the tracker as a whole cannot be used right now: a run that meets one stops calling it.
TRACKER_WIDE = frozenset({AUTH, NOT_CONFIGURED, RATE_LIMITED, TRANSIENT})

#: The classes that end a link: the issue is not there to write to (`orphaned`).
ORPHANING = frozenset({ISSUE_MISSING, TARGET_MISSING})

#: The classes retrying cannot change: the delivery settles the obligation on its first attempt, with the reason.
PERMANENT_REFUSALS = frozenset({TARGET_REFUSED})

#: The classes a later successful read of the issue does not disprove: a read that works says nothing about a
#: reopen the adapter cannot do, or a request the tracker refuses as malformed.
STICKY = frozenset({UNSUPPORTED, REJECTED})

#: Longest wait taken from a `Retry-After` header; a tracker asking for more is asked again after this.
MAX_RETRY_AFTER_SECONDS = 2 * 60 * 60


def classify_status(status):
    """The class of an HTTP status; None when there is no status (the caller knows better)."""
    if status is None:
        return None
    try:
        status = int(status)
    except (TypeError, ValueError):
        return UNKNOWN
    if status == 401:
        return AUTH
    if status == 403:
        return FORBIDDEN
    if status == 404:
        return NOT_FOUND
    if status == 429:
        return RATE_LIMITED
    if status in (400, 409, 422):
        return REJECTED
    if status >= 500:
        return TRANSIENT
    return UNKNOWN


def parse_retry_after(value):
    """Seconds from a `Retry-After` header (delta-seconds only; an HTTP date is ignored), capped; None otherwise."""
    if value in (None, ''):
        return None
    try:
        seconds = int(str(value).strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, MAX_RETRY_AFTER_SECONDS)


class IntegrationFailure(str):
    """A provider's refusal: the sentence a caller may show, with `status`, `error_class` and `retry_after`.

    A `str`, so it travels through every `(ok, error)` pair unchanged; formatting it into another string drops the
    class, so callers read `error_class_of(err)` before they wrap it. `services.issue_tracker.errors.TrackerFailure`
    is this class.
    """

    def __new__(cls, message, *, status=None, error_class=None, retry_after=None, settled=False):
        failure = super().__new__(cls, message)
        failure.status = status
        failure.error_class = error_class or classify_status(status) or UNKNOWN
        failure.retry_after = retry_after
        failure.settled = bool(settled)
        return failure


def error_class_of(error):
    """The class of whatever an adapter returned as its error: an `IntegrationFailure`'s own, `unsupported` for the
    base adapter's "does not support" sentence (a test's fake may return a plain one), otherwise `unknown`."""
    error_class = getattr(error, 'error_class', None)
    if error_class:
        return error_class
    if 'does not support' in str(error or ''):
        return UNSUPPORTED
    return UNKNOWN


def retry_after_of(error):
    return getattr(error, 'retry_after', None)


def unsupported(message):
    return IntegrationFailure(message, error_class=UNSUPPORTED)


def not_configured(message):
    return IntegrationFailure(message, error_class=NOT_CONFIGURED)


def transient(message):
    """A call that never got an HTTP answer: a timeout, a refused connection, an exception in the client."""
    return IntegrationFailure(message, error_class=TRANSIENT)


@dataclass(frozen=True)
class IntegrationResult:
    """The outcome of a connection test (`ScmProvider.test_connection`) and of the connection's health record.

    `message` is the sentence a person may see (SEC-10: fixed text and a reference); `detail` is for the log only and
    is kept out of the repr, so a result printed by accident shows nothing the provider said. `info` holds the facts a
    test card shows (part B: the projects the credential sees, the rate limit left); nothing in it comes from a
    provider's error body. The paths moved in part C2 keep their own `None`/`[]` contracts and do not return this.
    """

    ok: bool
    error_class: str | None = None
    message: str = ''
    status: int | None = None
    latency_ms: int | None = None
    detail: str = field(default='', repr=False)
    info: dict = field(default_factory=dict, compare=False, hash=False)
