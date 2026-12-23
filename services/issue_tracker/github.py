"""services/issue_tracker/github.py -- GitHub Issues over a connection (INTG-05 part B, plan §3.3).

`GitHubTrackerService(connection, http=None)` serves one GitHub connection: a saved one (Integrations › Connections,
INTG-04: github.com, GHE.com or GitHub Enterprise Server, with Issues on), or the bridge's virtual one built from the
legacy `GITHUB_API_TOKEN` (`connections.legacy_github_connection`). The issue links that name no saved connection
(every GitHub issue opened before part B) keep going through the legacy one, as they always did: api.github.com with
that token, over the same `urllib` request as before (`_legacy_send`; its address, headers and 10-second timeout are
unchanged). Only what a request says changed for them: a close carries its `state_reason` and a reopen is made.

- **Address:** the connection's API address (`providers.api_url`: `https://api.github.com`, `https://api.<sub>.ghe.com`,
  `<web address>/api/v3`); issue addresses are built from its web address (`build_issue_url`), never taken from an
  answer.
- **Transport:** every request of a saved connection goes through its `IntegrationHttp` (https only, no redirect
  followed, the credential masked out of every log line), with GitHub's `Accept` and API version headers. An older
  Enterprise Server that refuses the API version header is asked once more without it. The legacy connection keeps
  its `urllib` request (`_legacy_send`) until the legacy setting is retired; since sec-082b L9 it goes through
  `no_redirect.urlopen` (a 3xx is a failure, never followed with the token) and reads its answer capped.
- **Credential** by the connection's `auth_kind`: a personal access token (and the legacy token) is a Bearer token; a
  GitHub App connection gets an installation token narrowed to Issues write and Metadata read on the one repository
  (`github_app.issues_profile`), minted by INTG-04's `GitHubScmProvider`. The App's private key never reaches
  `IntegrationHttp`, a log line or a sentence.
- **Close and reopen (D5):** `close_issue(..., reason=)` sends `state_reason`: `completed` for a mitigated finding (and
  when no reason is given), `not_planned` for a false positive, a duplicate, an out-of-scope or a risk-accepted one;
  `reopen_issue` sends `state: open, state_reason: reopened`.
- **K10:** no issue goes to a public repository: `create_issue` reads the repository first and refuses with
  `target_refused` (`_public_repository_refusal`); the binding's validation reads it the same way (`read_repository`).
- **Marker lookup (recovery only):** GitHub's issue search, at most `MARKER_SEARCH_PER_RUN` searches per adapter (one
  adapter per connection per run), with the exact token checked in each body (`41` is no match for `412`); when the
  search finds nothing, the repository's issues updated since the claim are read once more (search indexing lags).

Rate limits are the delivery's (`issue_delivery_service.WRITES_PER_MINUTE` / `WRITES_PER_HOUR`); a 403 with
`x-ratelimit-remaining: 0`, or a 429, is `rate_limited` with GitHub's `Retry-After` (or the time left until
`x-ratelimit-reset`).
"""
import json as jsonlib
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from types import SimpleNamespace

from services.issue_tracker import no_redirect
from services.issue_tracker.base import BaseIssueTrackerService, fold_title, request_failed
from services.issue_tracker.errors import (MAX_RETRY_AFTER_SECONDS, NOT_FOUND, RATE_LIMITED, REJECTED,
                                           TARGET_REFUSED, TrackerFailure, not_configured)

logger = logging.getLogger(__name__)

#: The legacy connection's request timeout (seconds), as before part B.
LEGACY_TIMEOUT = 10

#: The REST API version every request names (`services.integrations.scm.github.GITHUB_API_VERSION`).
GITHUB_API_VERSION = '2022-11-28'
GITHUB_HEADERS = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': GITHUB_API_VERSION}

#: D5 (K17 a): the finding's close reason -> GitHub's `state_reason`. Anything else, and no reason, is `completed`.
CLOSE_REASONS = {
    'mitigated': 'completed',
    'false_p': 'not_planned',
    'duplicate': 'not_planned',
    'out_of_scope': 'not_planned',
    'risk_accepted': 'not_planned',
}
DEFAULT_CLOSE_REASON = 'completed'

#: §3.10: searches one adapter makes at most (one adapter per connection and run). GitHub's search API allows 30 a
#: minute; a recovery that needs more finishes in the next sweep.
MARKER_SEARCH_PER_RUN = 10
MARKER_SEARCH_PER_PAGE = 10
#: The fallback listing when the search finds nothing: one page of the repository's issues updated since the claim.
MARKER_LISTING_PER_PAGE = 100

_LOG_TAG_REPO = 'GITHUB_REPO_READ'
_LOG_TAG_CREATE = 'GITHUB_ISSUE_CREATE'
_LOG_TAG_CLOSE = 'GITHUB_ISSUE_CLOSE'
_LOG_TAG_REOPEN = 'GITHUB_ISSUE_REOPEN'
_LOG_TAG_COMMENT = 'GITHUB_ISSUE_COMMENT'
_LOG_TAG_READ = 'GITHUB_ISSUE_READ'
_LOG_TAG_SEARCH = 'GITHUB_ISSUE_SEARCH'
_LOG_TAG_USER = 'GITHUB_USER_SEARCH'

_REPO_SEGMENT = re.compile(r'^[A-Za-z0-9_.-]+$')
#: What is masked out of a GitHub answer before it is logged, whatever the credential in use (INTG-04's rule).
_PEM_BLOCK = re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)', re.DOTALL)
_TOKEN_TEXT = re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})')
_JWT_TEXT = re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')


def _redact(text):
    text = _PEM_BLOCK.sub('***', str(text))
    text = _TOKEN_TEXT.sub('***', text)
    return _JWT_TEXT.sub('***', text)


def state_reason_for(reason):
    """GitHub's `state_reason` for a finding's close reason (D5)."""
    return CLOSE_REASONS.get(reason or '', DEFAULT_CLOSE_REASON)


class _Unavailable(Exception):
    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


class _Answer:
    """One GitHub answer: `status` (None when there was none), the parsed `body`, the `headers`, and the `failure`
    (a `TrackerFailure`) for anything that is not a success."""

    __slots__ = ('status', 'body', 'headers', 'failure')

    def __init__(self, status=None, body=None, headers=None, failure=None):
        self.status = status
        self.body = body
        self.headers = headers
        self.failure = failure


def _issue_result(issue, url):
    """A GitHub issue document as the common create/lookup result: `number` is per repository and follows a
    transferred issue; `issue_id` is its global id (R12)."""
    return {
        'number': str(issue.get('number', '')),
        'url': url,
        'issue_id': str(issue['id']) if issue.get('id') is not None else None,
        'raw': issue,
    }


class GitHubTrackerService(BaseIssueTrackerService):
    """GitHub Issues over one connection; see the module docstring. `project_ref` is `owner/repo`."""

    #: Plan §3.6 (D12): what this tracker does. `close_reason` is GitHub's own (`state_reason`). The `SUPPORTS_*` flags
    #: come from this set (part E).
    capabilities = frozenset({'reopen', 'close_reason', 'labels', 'assignee', 'read_back', 'marker_lookup',
                              'since_read'})

    def __init__(self, settings_service=None, *, connection=None, http=None, unavailable=None, clock=None):
        """Built from a connection (`registry.get_tracker` with a saved connection's id, `get_tracker_for`), or -- the
        INTG-02 shape, for the links without a saved connection -- from `settings_service`, which gives the legacy
        `GITHUB_API_TOKEN` connection. `http` is a ready client (tests); otherwise each call makes its own.
        `unavailable`, a `TrackerFailure`, is an adapter that answers every call with it and calls nobody."""
        self._settings = settings_service
        self._unavailable = unavailable
        self._http = http
        self._clock = clock or time.time
        self._version_header = True
        self._searches = 0
        if unavailable is None and connection is None:
            from services.integrations.connections import legacy_github_connection
            if settings_service is None:
                from services.settings_service import SettingsService
                settings_service = self._settings = SettingsService()
            connection = legacy_github_connection(settings_service)
        self._connection = connection

    def __repr__(self):
        connection = self._connection
        return f"<GitHubTrackerService {getattr(connection, 'key', None) or 'unavailable'}>"

    # -- identity ---------------------------------------------------------------------------------------------------

    @property
    def connection(self):
        """The connection the calls go through (saved or virtual), or None."""
        return self._connection

    @property
    def connection_id(self):
        """The saved connection's id, for `issue_link.connection_id`; None for the legacy (virtual) connection."""
        connection = self._connection
        if connection is None or getattr(connection, 'legacy', True):
            return None
        return connection.id

    @property
    def connection_key(self):
        """The pacing key of the connection (`registry.connection_key`)."""
        from services.issue_tracker.registry import adapter_connection_key
        return adapter_connection_key('github', self._connection, self.connection_id)

    @property
    def web_url(self):
        return str(getattr(self._connection, 'web_url', '') or 'https://github.com').rstrip('/')

    def is_configured(self):
        if self._unavailable is not None or self._connection is None:
            return False
        if self._http is not None:
            return True
        from services.integrations.connections import secret_of
        return bool(secret_of(self._connection, self._settings))

    # -- the client -------------------------------------------------------------------------------------------------

    @staticmethod
    def _not_configured():
        return not_configured("No GitHub credential is set for issues: set GITHUB_API_TOKEN, or turn Issues on for "
                              "a GitHub connection in Integrations › Connections.")

    @contextmanager
    def _client(self, project_ref):
        """The connection's `IntegrationHttp` for one call. A GitHub App connection's is made over an installation
        token for `project_ref`'s repository (`issues_profile`): the App's private key is read by INTG-04's provider,
        which signs the JWT; it is never this client's credential."""
        if self._unavailable is not None:
            raise _Unavailable(self._unavailable)
        if self._http is not None:
            yield self._http
            return
        connection = self._connection
        if connection is None:
            raise _Unavailable(self._not_configured())
        from services.integrations import connections, providers
        from services.integrations.http import IntegrationHttp
        if connection.auth_kind == providers.AUTH_GITHUB_APP:
            http = IntegrationHttp(self._client_view(connection, providers.AUTH_GITHUB_APP),
                                   secret=self._installation_token(project_ref))
        else:
            secret = connections.secret_of(connection, self._settings)
            if not secret:
                raise _Unavailable(self._not_configured())
            try:
                http = connections.http_for(connection, settings=self._settings, secret=secret)
            except ValueError as exc:
                raise _Unavailable(not_configured(f'The GitHub connection cannot be used: {exc}.')) from None
        try:
            yield http
        finally:
            http.close()

    @staticmethod
    def _client_view(connection, auth_kind):
        return SimpleNamespace(provider='github', id=connection.id, api_url=connection.effective_api_url,
                               auth_kind=auth_kind, ca_bundle_pem=getattr(connection, 'ca_bundle_pem', None),
                               legacy=bool(getattr(connection, 'legacy', False)),
                               unsaved_key=getattr(connection, 'unsaved_key', None))

    def _installation_token(self, project_ref):
        """The installation token's text for `project_ref`'s repository; `_Unavailable` when the App cannot get one
        (no key, no App fields, the App not installed there or without the Issues permission)."""
        from services.integrations import github_app
        from services.integrations.scm.github import GitHubCallError, GitHubScmProvider
        if self._repo_path(project_ref) is None:
            raise _Unavailable(TrackerFailure(f'{project_ref} is not a GitHub repository (owner/repo).',
                                              error_class=REJECTED))
        provider = GitHubScmProvider(self._connection, None, settings=self._settings)
        try:
            return provider.installation_token(github_app.issues_profile(project_ref)).token
        except GitHubCallError as exc:
            failure = exc.failure
            if getattr(failure, 'status', None) == 422:
                # GitHub refuses the token request for a repository the installation does not cover, or for a
                # permission the App was not granted: INTG-04's sentence names the SCM permissions, so it is replaced.
                found = re.search(r'reference ([0-9a-f]+)', str(failure))
                reference = f' (reference {found.group(1)})' if found else ''
                failure = TrackerFailure(
                    f'The GitHub App could not get a token for {project_ref}: check that it is installed on that '
                    f'repository and has the Issues permission{reference}.', status=422, error_class=REJECTED)
            raise _Unavailable(failure) from None

    # -- sending ----------------------------------------------------------------------------------------------------

    @staticmethod
    def _repo_path(project_ref):
        """`/repos/<owner>/<repo>` for an `owner/repo`; None for anything else (no request is made for it)."""
        parts = str(project_ref or '').strip().strip('/').split('/')
        if len(parts) != 2 or not all(_REPO_SEGMENT.match(part) and part not in ('.', '..') for part in parts):
            return None
        return '/repos/' + '/'.join(urllib.parse.quote(part, safe='') for part in parts)

    def _send(self, method, path, project_ref, log_tag, *, json=None, params=None):
        """One call: an `_Answer`. `path` is relative to the API address, or None when `project_ref` is not a
        repository (refused without a request)."""
        from services.integrations.http import IntegrationRequestError
        if path is None:
            return _Answer(failure=TrackerFailure(f'{project_ref} is not a GitHub repository (owner/repo).',
                                                  error_class=REJECTED))
        if self._unavailable is None and self._http is None and getattr(self._connection, 'legacy', False):
            return self._legacy_send(method, path, project_ref, log_tag, json=json, params=params)
        try:
            with self._client(project_ref) as http:
                response = self._request(http, method, path, json=json, params=params)
                try:
                    status = response.status_code
                    headers = getattr(response, 'headers', None)
                    try:
                        body = response.json() if response.content else None
                    except ValueError:
                        body = None
                    failure = None if 200 <= status < 300 else self._failure(http, response, log_tag, project_ref)
                    return _Answer(status, body, headers, failure)
                finally:
                    response.close()
        except IntegrationRequestError as exc:
            return _Answer(failure=exc.failure)
        except _Unavailable as exc:
            return _Answer(failure=exc.failure)

    def _legacy_send(self, method, path, project_ref, log_tag, *, json=None, params=None):
        """The legacy `GITHUB_API_TOKEN` connection's request, as before INTG-05 part B: `urllib`, the API address and
        `Authorization: Bearer <token>`, GitHub's headers, a 10-second timeout. An `_Answer`."""
        from services.integrations.connections import secret_of
        from services.integrations.http import provider_failure
        from services.issue_tracker.base import logger as base_logger
        token = secret_of(self._connection, self._settings)
        if not token:
            return _Answer(failure=self._not_configured())
        url = f"{str(self._connection.api_url).rstrip('/')}{path}"
        if params:
            url = f'{url}?{urllib.parse.urlencode(params)}'
        headers = dict(GITHUB_HEADERS, Authorization=f'Bearer {token}')
        headers['Content-Type'] = 'application/json'
        data = jsonlib.dumps(json).encode() if json else None
        request = urllib.request.Request(url, data=data, headers=headers, method=method)

        def failure_of(status, body, response_headers):
            return provider_failure('GitHub', log_tag, status, body, project_ref, response_headers,
                                    log=base_logger, redact=_redact)
        try:
            # sec-082b L9: no redirect is followed; urllib's own handler would carry the token to the address a 3xx
            # names (the Jira and Azure DevOps legacy paths' rule).
            with no_redirect.urlopen(request, timeout=LEGACY_TIMEOUT) as response:
                raw = no_redirect.read_answer(response)
                status = response.status
                response_headers = getattr(response, 'headers', None)
            try:
                body = jsonlib.loads(raw) if raw else None
            except ValueError:
                body = None
            failure = None if 200 <= status < 300 else failure_of(status, body, response_headers)
            return _Answer(status, body, response_headers, failure)
        except no_redirect.RedirectRefused as exc:
            return _Answer(exc.status, None, None, no_redirect.redirect_failure('GitHub', exc))
        except urllib.error.HTTPError as exc:
            try:
                body = jsonlib.loads(no_redirect.read_refusal(exc))
            except Exception:
                body = {'message': str(exc)}
            return _Answer(exc.code, body, exc.headers, self._with_reset(failure_of(exc.code, body, exc.headers),
                                                                         exc.headers))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return _Answer(failure=request_failed('GitHub', log_tag, exc))

    def _with_reset(self, failure, headers):
        """A spent rate limit without `Retry-After` waits until `x-ratelimit-reset`."""
        from services.integrations.http import header_value
        if failure.error_class != RATE_LIMITED or failure.retry_after is not None:
            return failure
        try:
            reset = int(str(header_value(headers, 'X-RateLimit-Reset')).strip())
        except (TypeError, ValueError):
            return failure
        seconds = min(max(reset - int(self._clock()), 1), MAX_RETRY_AFTER_SECONDS)
        return TrackerFailure(str(failure), status=failure.status, error_class=RATE_LIMITED, retry_after=seconds)

    def _request(self, http, method, path, *, json=None, params=None):
        headers = dict(GITHUB_HEADERS)
        if not self._version_header:
            headers.pop('X-GitHub-Api-Version')
        response = http.request(method, path, json=json, params=params, headers=headers)
        if (response.status_code == 400 and self._version_header
                and getattr(self._connection, 'edition', None) == 'self_hosted'):
            # An older Enterprise Server may refuse an API version it does not know: ask once more without it.
            response.close()
            self._version_header = False
            headers.pop('X-GitHub-Api-Version', None)
            response = http.request(method, path, json=json, params=params, headers=headers)
        return response

    def _failure(self, http, response, log_tag, project_ref):
        """The fixed sentence and its reference (SEC-10); GitHub's answer goes to the log under that reference, with
        the credential and anything token-shaped masked out. A spent rate limit without `Retry-After` waits until
        `x-ratelimit-reset`."""
        from services.integrations.http import provider_failure
        from services.issue_tracker.base import logger as base_logger
        try:
            body = response.text
        except Exception:
            body = ''
        headers = getattr(response, 'headers', None)
        own = getattr(http, '_redact', None) or (lambda text: text)
        failure = provider_failure('GitHub', log_tag, response.status_code, body, project_ref, headers,
                                   log=base_logger, redact=lambda text: _redact(own(text)))
        return self._with_reset(failure, headers)

    # -- the repository ---------------------------------------------------------------------------------------------

    def read_repository(self, project_ref):
        """`GET /repos/{owner}/{repo}`: (status, body dict or None, failure). Read only; what the binding's
        validation and the K10 check read."""
        answer = self._send('GET', self._repo_path(project_ref), project_ref, _LOG_TAG_REPO)
        body = answer.body if isinstance(answer.body, dict) else None
        return answer.status, body, answer.failure

    @staticmethod
    def visibility_of(body):
        """'private', 'internal', 'public' or None (the body does not say) for a repository document."""
        body = body if isinstance(body, dict) else {}
        visibility = str(body.get('visibility') or '').strip().lower() or None
        if body.get('private') is False or visibility == 'public':
            return 'public'
        if body.get('private') is True and visibility in (None, 'private', 'internal'):
            return visibility or 'private'
        return None

    def _public_repository_refusal(self, project_ref):
        """K10 (a), organizer 2026-10-04: no issue with a finding's details goes to a public repository, where it
        would be readable by anyone. The repository is read first, and nothing is created unless it is private or
        internal. None when it is.

        What the refusal's class says about retrying (INTG-02 follow-up): a repository GitHub says is public is
        `target_refused`, which the delivery settles at once. A read that failed keeps the class of its failure
        (a 5xx or a timeout is `transient`, a 401 `auth`, and so on) and is retried as any other. A 200 whose body
        does not say either way is `rejected`: not trusted to be private, not settled either.
        """
        _status, body, failure = self.read_repository(project_ref)
        if failure is not None:
            return failure
        visibility = self.visibility_of(body)
        if visibility in ('private', 'internal'):
            return None
        if visibility == 'public':
            return TrackerFailure(
                f"{project_ref} is a public GitHub repository; an issue with vulnerability details is not opened "
                f"there.", error_class=TARGET_REFUSED)
        return TrackerFailure(
            f"The visibility of {project_ref} could not be read from GitHub's answer; an issue with vulnerability "
            f"details is not opened there.", error_class=REJECTED)

    def target_exists(self, project_ref):
        if self._unavailable is not None:
            return None
        status, _body, _failure = self.read_repository(project_ref)
        if status == 200:
            return True
        if status == 404:
            return False
        return None

    # -- issues -----------------------------------------------------------------------------------------------------

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None,
                     start_date=None, due_date=None):
        if self._unavailable is not None:
            return False, {'error': self._unavailable}
        refusal = self._public_repository_refusal(project_ref)
        if refusal is not None:
            return False, {'error': refusal}
        payload = {'title': fold_title(title), 'body': description}
        labels = self.normalise_labels(labels)
        if labels:
            payload['labels'] = labels
        assignee = self.get_user_by_email(assignee_email, project_ref=project_ref) if assignee_email else None
        if assignee:
            payload['assignees'] = [assignee]
        answer = self._send('POST', f'{self._repo_path(project_ref)}/issues', project_ref, _LOG_TAG_CREATE,
                            json=payload)
        issue = answer.body if isinstance(answer.body, dict) else None
        if answer.status == 201 and issue is not None and issue.get('number') is not None:
            if labels:
                sent = {label.casefold() for label in labels}
                kept = {str(item.get('name') if isinstance(item, dict) else item).casefold()
                        for item in (issue.get('labels') or [])}
                if sent - kept:
                    # GitHub drops labels (and assignees) silently for an account without push access [G1]: logged
                    # once, not retried, not a refusal.
                    logger.info("GitHub issue #%s in %s was created without %s of its %s labels (no push access?).",
                                issue.get('number'), project_ref, len(sent - kept), len(sent))
            return True, _issue_result(issue, self.build_issue_url(project_ref, issue['number']))
        failure = answer.failure or TrackerFailure(f'GitHub answered HTTP {answer.status}, but not with an issue.',
                                                   status=answer.status, error_class=REJECTED)
        return False, {'error': failure}

    def close_issue(self, project_ref, issue_number, reason=None):
        """Close with GitHub's `state_reason` for the finding's close `reason` (D5)."""
        if self._unavailable is not None:
            return False, self._unavailable
        return self._patch_state(project_ref, issue_number,
                                 {'state': 'closed', 'state_reason': state_reason_for(reason)}, _LOG_TAG_CLOSE)

    def reopen_issue(self, project_ref, issue_number):
        if self._unavailable is not None:
            return False, self._unavailable
        return self._patch_state(project_ref, issue_number, {'state': 'open', 'state_reason': 'reopened'},
                                 _LOG_TAG_REOPEN)

    def _issue_path(self, project_ref, issue_number):
        repo = self._repo_path(project_ref)
        number = str(issue_number or '').strip()
        if repo is None or not number.isdigit():
            return None
        return f'{repo}/issues/{number}'

    def _patch_state(self, project_ref, issue_number, payload, log_tag):
        answer = self._send('PATCH', self._issue_path(project_ref, issue_number), project_ref, log_tag,
                            json=payload)
        if answer.status == 200:
            return True, ''
        return False, answer.failure

    def add_comment(self, project_ref, issue_number, body):
        if self._unavailable is not None:
            return False, self._unavailable
        path = self._issue_path(project_ref, issue_number)
        answer = self._send('POST', f'{path}/comments' if path else None, project_ref, _LOG_TAG_COMMENT,
                            json={'body': body})
        if answer.status == 201:
            return True, ''
        return False, answer.failure

    @staticmethod
    def _state_of(issue, moved_to=None):
        """The poll's state dict for a GitHub issue document (INTG-09 part A1): `closed` for every closed issue
        (`completed`, `not_planned`, `duplicate`), else `opened`; `detail` is GitHub's `state_reason`; `changed_at`
        `closed_at` for a closed issue, else `updated_at`."""
        issue = issue if isinstance(issue, dict) else {}
        closed = issue.get('state') == 'closed'
        reason = issue.get('state_reason')
        return {'state': 'closed' if closed else 'opened', 'detail': str(reason) if reason else None,
                'changed_at': (issue.get('closed_at') if closed else None) or issue.get('updated_at'),
                'moved_to': moved_to}

    @staticmethod
    def _repository_of(issue):
        """`owner/repo` from an issue document's `repository_url` (`.../repos/owner/repo`), or None."""
        url = str((issue or {}).get('repository_url') or '')
        parts = url.rstrip('/').split('/')
        if len(parts) >= 3 and parts[-3] == 'repos' and _REPO_SEGMENT.match(parts[-2]) and _REPO_SEGMENT.match(parts[-1]):
            return f'{parts[-2]}/{parts[-1]}'
        return None

    def get_issue_state(self, project_ref, issue_number):
        """The issue's state: `closed` for every closed issue (`completed`, `not_planned`), else `opened`, with its
        `state_reason` as `detail` and its `closed_at`/`updated_at` as `changed_at` (INTG-09 part A1).

        A 410 is GitHub's answer for a deleted issue: it is returned as `not_found`, so the poll resolves it the way
        it resolves a 404 (the repository still answers: `issue_missing`). A 301 is a transferred repository: the
        document GitHub points to (`url`, on the same API origin) is read once more, and `moved_to` names the new
        `owner/repo`, so the link can follow. Neither follow nor read happens on the legacy connection (no redirect
        target is read over `urllib`)."""
        if self._unavailable is not None:
            return False, self._unavailable
        answer = self._send('GET', self._issue_path(project_ref, issue_number), project_ref, _LOG_TAG_READ)
        if answer.status == 200:
            return True, self._state_of(answer.body)
        if answer.status == 410:
            return False, TrackerFailure(str(answer.failure), status=410, error_class=NOT_FOUND)
        if answer.status == 301 and (self._http is not None or not getattr(self._connection, 'legacy', False)):
            target = str((answer.body or {}).get('url') or '') if isinstance(answer.body, dict) else ''
            if target:
                try:
                    moved = self._send('GET', target, project_ref, _LOG_TAG_READ)
                except ValueError:
                    moved = None
                if moved is not None and moved.status == 200:
                    return True, self._state_of(moved.body, moved_to=self._repository_of(moved.body))
                if moved is not None:
                    return False, moved.failure
        return False, answer.failure

    #: `list_issue_states_since` asks for this many issues a page: GitHub's `per_page` maximum.
    LISTING_PER_PAGE = 100

    def list_issue_states_since(self, project_ref, since, *, max_pages=1):
        """`GET /repos/{owner}/{repo}/issues?state=all&sort=updated&direction=desc&per_page=100[&since=...]`, up to
        `max_pages` pages (INTG-09 part A1, `since_read`): the issues updated at or after `since` (every issue when
        it is None), newest change first. Pull requests come back in the same listing and are skipped. Returns
        (True, {'states': {number: state dict}, 'requests': pages read, 'complete': whether the listing ended})
        or (False, TrackerFailure)."""
        if self._unavailable is not None:
            return False, self._unavailable
        repo = self._repo_path(project_ref)
        if repo is None:
            return False, TrackerFailure(f'{project_ref} is not a GitHub repository (owner/repo).',
                                         error_class=REJECTED)
        params = {'state': 'all', 'sort': 'updated', 'direction': 'desc', 'per_page': self.LISTING_PER_PAGE}
        if since is not None:
            params['since'] = since.strftime('%Y-%m-%dT%H:%M:%SZ')
        states, requests, complete = {}, 0, False
        for page in range(1, max(1, int(max_pages)) + 1):
            answer = self._send('GET', f'{repo}/issues', project_ref, _LOG_TAG_READ, params=dict(params, page=page))
            requests += 1
            if answer.status != 200:
                return False, answer.failure
            rows = answer.body if isinstance(answer.body, list) else []
            for row in rows:
                if not isinstance(row, dict) or 'pull_request' in row or row.get('number') is None:
                    continue
                states[str(row['number'])] = self._state_of(row)
            if len(rows) < self.LISTING_PER_PAGE:
                complete = True
                break
        return True, {'states': states, 'requests': requests, 'complete': complete}

    def get_user_by_email(self, email, project_ref=None):
        """The login of the user whose public e-mail is `email`, or None.

        The query is one search string with two terms, `<email> in:email`, form-encoded as GitHub's own examples
        are (`q=tom+repos%3A%3E42`): a space between the terms, not `%2B` (INTG-01, H5). A GitHub App's token is
        made for a repository, so without `project_ref` an App connection asks nothing.
        """
        if not email or self._unavailable is not None:
            return None
        if project_ref is None and getattr(self._connection, 'auth_kind', None) == 'github_app':
            return None
        answer = self._send('GET', '/search/users', project_ref, _LOG_TAG_USER, params={'q': f'{email} in:email'})
        body = answer.body if isinstance(answer.body, dict) else {}
        if answer.status == 200 and body.get('total_count', 0) > 0 and body.get('items'):
            return body['items'][0].get('login')
        return None

    # -- recovery ---------------------------------------------------------------------------------------------------

    def find_issues_by_marker(self, project_ref, marker, created_after=None):
        """The issues of `project_ref` whose body carries `marker` as a whole token, oldest first (INTG-02 part A;
        plan §3.3, D15). One search (`in:body`, `repo:`), at most `MARKER_SEARCH_PER_RUN` per adapter; when it finds
        nothing and `created_after` is given, one page of the repository's issues updated since then, because a
        fresh issue may not be indexed yet. Pull requests are never matched."""
        if self._unavailable is not None:
            return False, str(self._unavailable)
        repo = self._repo_path(project_ref)
        if repo is None:
            return False, f'{project_ref} is not a GitHub repository (owner/repo).'
        if self._searches >= MARKER_SEARCH_PER_RUN:
            return False, (f"GitHub's issue search was used {MARKER_SEARCH_PER_RUN} times in this run; the claim is "
                           f"checked again in the next one.")
        exact = re.compile(re.escape(marker) + r'(?!\d)')

        def carrying(items):
            return [item for item in items if isinstance(item, dict) and 'pull_request' not in item
                    and exact.search(str(item.get('body') or ''))]

        self._searches += 1
        query = f'"{marker}" repo:{str(project_ref).strip().strip("/")} is:issue in:body'
        answer = self._send('GET', '/search/issues', project_ref, _LOG_TAG_SEARCH,
                            params={'q': query, 'per_page': MARKER_SEARCH_PER_PAGE, 'sort': 'created',
                                    'order': 'asc'})
        if answer.status != 200:
            return False, str(answer.failure)
        found = carrying((answer.body or {}).get('items') or [] if isinstance(answer.body, dict) else [])
        if not found and created_after is not None:
            listed = self._send('GET', f'{repo}/issues', project_ref, _LOG_TAG_SEARCH,
                                params={'state': 'all', 'since': created_after.strftime('%Y-%m-%dT%H:%M:%SZ'),
                                        'sort': 'created', 'direction': 'asc',
                                        'per_page': MARKER_LISTING_PER_PAGE})
            if listed.status != 200:
                return False, str(listed.failure)
            found = carrying(listed.body if isinstance(listed.body, list) else [])
        found.sort(key=lambda item: (str(item.get('created_at') or ''), int(item.get('number') or 0)))
        return True, [_issue_result(item, self.build_issue_url(project_ref, item.get('number'))) for item in found]

    def build_issue_url(self, project_ref, issue_number):
        return f"{self.web_url}/{str(project_ref or '').strip().strip('/')}/issues/{issue_number}"
