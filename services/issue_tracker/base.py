import logging
import re
from abc import ABC, abstractmethod

from services.issue_tracker.errors import transient, unsupported

logger = logging.getLogger(__name__)

#: A title is cut to this many characters, ellipsis included. GitHub refuses a title over 256 characters and GitLab
#: one over 255 (a finding's title may be 511), so a longer title is a permanent refusal on every delivery.
TITLE_MAX_LEN = 250
_TITLE_BREAKS = re.compile(r'[\s\x00-\x1f\x7f-\x9f]+')


def fold_title(title, limit=TITLE_MAX_LEN, fallback='Finding'):
    """The title a tracker is sent: every run of whitespace and control characters (a line break, a tab, NUL) is one
    space, the ends are trimmed, and a title over `limit` characters is cut to it with a closing ellipsis. A short
    clean title comes back as it was; an empty one becomes `fallback` (an issue without a title is refused too)."""
    text = _TITLE_BREAKS.sub(' ', str(title if title is not None else '')).strip()
    if not text:
        return fallback
    if len(text) > limit:
        text = text[:limit - 1].rstrip() + '\u2026'
    return text


def provider_error(provider, log_tag, status, body, project_ref=None, headers=None):
    """What a caller may show when a tracker refused a request (SEC-10; the GitLab service's pattern).

    The provider's answer (`body`: the parsed error document, or whatever was read) goes to the log under a
    reference, and the returned sentence carries only the provider's name, the HTTP status and that reference. A
    401, a 403 and a 404 are named, since a person can act on them; `project_ref` is the target the person typed,
    so it may be echoed. GitHub's, Jira's and Azure DevOps' answers used to be returned as they were, and the issue
    form flashed them (INTG-01, H13).

    The sentence is a `TrackerFailure` (INTG-02 part C): the status and its error class travel with it, and a
    `Retry-After` from `headers` is kept. A 403 whose headers say the rate limit is spent (GitHub's
    `x-ratelimit-remaining: 0`, or any 403 with `Retry-After`) is a rate limit, not a lost permission.

    Since INTG-03 part A the rule lives in `services.integrations.http.provider_failure`, which the integrations'
    HTTP layer shares; this name, its signature and its logger (this module's) are unchanged.
    """
    from services.integrations.http import provider_failure
    return provider_failure(provider, log_tag, status, body, project_ref, headers, log=logger)


def request_failed(provider, log_tag, exc):
    """A call that got no HTTP answer (timeout, refused connection): a transient failure with a reference."""
    from utils.errors import log_internal_error
    reference = log_internal_error(log_tag, exc)
    return transient(f"The request to {provider} failed (reference {reference}).")


class _FromCapabilities:
    """A `SUPPORTS_*` flag read from `capabilities` (INTG-05 part E): `capability in capabilities`, on the class
    (`tracker_class(type).SUPPORTS_DUE_DATE`, asked before any adapter is built) and on an instance. Not a data
    descriptor, so a test's stand-in may still set the flag on itself."""

    def __init__(self, capability):
        self.capability = capability

    def __get__(self, instance, owner=None):
        capabilities = getattr(instance if instance is not None else owner, 'capabilities', None) or ()
        return self.capability in capabilities


class BaseIssueTrackerService(ABC):

    #: What the tracker can do (plan §3.6, D12; INTG-05 part E): the one source. `reopen`, `close_reason`,
    #: `due_date`, `labels`, `assignee`, `confidential`, `security_level`, `area_path`, `issue_type`, `priority`,
    #: `remote_link`, `read_back`, `marker_lookup`. `tests/test_intg_05_capabilities.py` pins each adapter's set to the
    #: plan's table. `issue_sync_service` sends a close reason only to a tracker whose set has `close_reason`;
    #: `issue_creation_service` hands the binding's fields only to one with `issue_type`; the finding page's issue card
    #: says what a linked issue's tracker cannot do (`due_date`, `reopen`). `registry.capabilities_of` asks the class.
    capabilities = frozenset()

    #: Whether `find_issues_by_marker` reaches the tracker (INTG-02, part A). A claim left behind by a crash can
    #: only be recovered on a tracker that can be searched for the marker; on any other it is released.
    SUPPORTS_MARKER_LOOKUP = _FromCapabilities('marker_lookup')

    #: Whether `update_issue_due_date` reaches the tracker (INTG-02, part B). A due-date obligation is staged only
    #: for a tracker that can take it; on any other the risk acceptance's comment goes alone, as before.
    SUPPORTS_DUE_DATE = _FromCapabilities('due_date')

    #: Whether `get_issue_state` reaches the tracker (INTG-02 part C): the drift sweep reads only these.
    SUPPORTS_READ_BACK = _FromCapabilities('read_back')

    @staticmethod
    def normalise_labels(labels):
        """The labels this tracker accepts, from the ones the caller wants. Empty ones are dropped, the rest kept as
        they are: GitLab and GitHub take spaces and colons (GitLab's scoped labels are `a::b`). A tracker with rules
        of its own overrides this (Jira takes no whitespace)."""
        return [label for label in (labels or []) if label]

    @staticmethod
    def embed_marker(description: str, marker: str) -> str:
        """`description` with the finding's stable marker (INTG-02, part A; R1, R12) at its end.

        The marker is what a recovery looks for when the issue was created but the link was never completed. In a
        Markdown body (GitLab, GitHub) it is an HTML comment: not rendered, still indexed by the tracker's search.
        A tracker whose body is plain text overrides this (Jira)."""
        return f"{(description or '').rstrip()}\n\n<!-- {marker} -->"

    @abstractmethod
    def create_issue(self, project_ref: str, title: str, description: str,
                     labels: list | None = None, assignee_email: str | None = None,
                     start_date: str | None = None, due_date: str | None = None) -> tuple[bool, dict]:
        """Create an issue. Returns (success, {'number': str, 'url': str, 'issue_id': str}) or
        (False, {'error': str}). `issue_id` is the tracker's own stable id of the issue (R12); GitLab also gives
        `project_id`."""

    def find_issues_by_marker(self, project_ref: str, marker: str,
                              created_after=None) -> tuple[bool, list | str]:
        """The issues of `project_ref` whose body carries `marker`, oldest first, as `create_issue` result dicts.

        Returns (True, [..]) -- an empty list when none carries it -- or (False, error_message) when the tracker
        could not be asked. `created_after` (a datetime) bounds the search: an issue created for a claim cannot be
        older than the claim. Not abstract: the adapters with `marker_lookup` implement it; the default answers "not
        supported", and `SUPPORTS_MARKER_LOOKUP` says so before the call.
        """
        return False, f"{type(self).__name__} does not support looking an issue up by its marker"

    @abstractmethod
    def close_issue(self, project_ref: str, issue_number: str, reason: str | None = None) -> tuple[bool, str]:
        """Close an issue. Returns (success, error_message_or_empty).

        `reason` is why the finding closed (`mitigated`, `false_p`, `duplicate`, `out_of_scope`, `risk_accepted`, or
        None): a tracker with the `close_reason` capability says it on the issue (GitHub's `state_reason`, INTG-05
        part B, D5); every other tracker ignores it."""

    def reopen_issue(self, project_ref: str, issue_number: str) -> tuple[bool, str]:
        """Reopen a previously-closed issue. Returns (success, error_message_or_empty).

        Not abstract: every adapter with `reopen` in its capabilities implements it (all four since INTG-05 part D);
        the default is a clear "not supported" error.
        """
        return False, unsupported(f"{type(self).__name__} does not support reopening issues")

    def update_issue_due_date(self, project_ref: str, issue_number: str, due_date: str | None) -> tuple[bool, str]:
        """Update an issue's due date. Returns (success, error_message_or_empty).

        Not abstract: the adapters with `due_date` in their capabilities (GitLab, Jira) implement it.
        """
        return False, unsupported(f"{type(self).__name__} does not support updating due dates")

    def get_issue_state(self, project_ref: str, issue_number: str) -> tuple[bool, object]:
        """The issue's state as the tracker has it now, read only (INTG-02 part C; K8 a).

        Returns (True, {'state': 'opened' | 'closed', ...}) or (False, TrackerFailure). Nothing is written: the
        tracker poll compares this with the state the application last applied and shows the difference, it never
        acts on it. The default answers "not supported", and `SUPPORTS_READ_BACK` says so before the call.

        INTG-09 part A1: the dict may also carry `detail` (the provider's own word for the state: GitHub's
        `state_reason`; None when it has none), `changed_at` (the tracker's own time of the change, an aware or naive
        UTC datetime, or None) and `moved_to` (the target the issue now lives in, when the tracker says it moved).
        """
        return False, unsupported(f"{type(self).__name__} does not support reading an issue's state")

    #: How many requests the last `get_issue_states` call made (INTG-09 part A2), for the poll's hourly budget: Jira
    #: Data Center's pages and re-sends, Azure's reads of a type's states count. None for an adapter that does not say
    #: (the poll counts one request a call, as GitLab's is).
    last_batch_requests = None

    def get_issue_states(self, project_ref: str, numbers, *, max_requests=None) -> tuple[bool, object]:
        """The states of several issues of `project_ref` in one request (INTG-09 part A1, the poll's batch lane).

        Returns (True, {number: state dict}) -- a number the tracker did not answer for is simply absent, and the
        caller verifies it with `get_issue_state` -- or (False, TrackerFailure) when the request itself failed. An
        adapter with `batch_read` in its capabilities implements it with the provider's batch endpoint (GitLab
        `iids[]`; Jira `bulkfetch` / `key in` search and Azure `workitemsbatch`, part A2); this default loops
        `get_issue_state`, one request per issue, and the poll does not call it for an adapter without `batch_read`.

        Part A2: `max_requests` (the connection's budget left) bounds the requests one call may make -- what is not
        asked for is absent, like any other number the tracker did not answer for -- and an adapter whose call can take
        more than one request (pages, a retry, the reads of a type's states) says how many in `last_batch_requests`.
        """
        states = {}
        for number in numbers:
            ok, answer = self.get_issue_state(project_ref, number)
            if not ok:
                return False, answer
            states[str(number)] = answer
        return True, states

    def list_issue_states_since(self, project_ref: str, since, *, max_pages: int = 1) -> tuple[bool, object]:
        """The issues of `project_ref` updated since `since` (a datetime; None for every issue), as
        (True, {'states': {number: state dict}, 'requests': n, 'complete': bool}) or (False, TrackerFailure).
        INTG-09 part A1, the poll's change lane for a tracker that lists by update time instead of fetching by id
        (GitHub, `since_read`). `complete` is False when `max_pages` ran out before the listing did. The default
        answers "not supported"."""
        return False, unsupported(f"{type(self).__name__} does not support listing issues by update time")

    def is_configured(self) -> bool:
        """Whether this adapter has what it needs to call its tracker (an address and a credential). An unattended
        read is never sent without it (AIR-01: nothing leaves the installation until it is configured)."""
        return True

    def target_exists(self, project_ref: str) -> bool | None:
        """Whether `project_ref` (the project, repository or key) still exists for this credential: True, False on
        a 404, None when the tracker could not be asked. Read only; what tells a deleted issue (`issue_missing`)
        from a deleted target (`target_missing`) after a 404."""
        return None

    @abstractmethod
    def add_comment(self, project_ref: str, issue_number: str, body: str) -> tuple[bool, str]:
        """Add a comment to an issue. Returns (success, error_message_or_empty)."""

    def get_user_by_email(self, email: str) -> str | None:
        """Return tracker-specific user identifier for the given email, or None."""
        return None

    @abstractmethod
    def build_issue_url(self, project_ref: str, issue_number: str) -> str:
        """Construct the web URL for an issue."""
