"""services/issue_tracker/jira.py -- Jira Cloud and Jira Data Center issues over a connection (INTG-05 part C, plan
§3.4; INTG-06 part B).

`JiraTrackerService(connection, http=None)` serves one Jira connection: a saved one (Integrations › Connections: Jira
Cloud with an e-mail and API token, or Jira Data Center with a personal access token), or the bridge's virtual one
built from the legacy `JIRA_URL` + `JIRA_EMAIL` + `JIRA_API_TOKEN` settings (`connections.legacy_jira_connection`). The
issue links that name no saved connection keep going through the legacy one, as they always did: the same address,
`Authorization: Basic <e-mail:token>`, `urllib` and a 10-second timeout (`_legacy_send`). Only what a request says
changed for them (an ADF body, closing by status category, reopening, the due date).

- **One class, two dialects (INTG-06 D3):** what Cloud (REST v3) and Data Center (REST v2) do differently -- the body
  (ADF or wiki markup), a user (`accountId` or `name`), the user search, the marker search's paging, the rate-limit
  headers -- is asked of `self.dialect` (`jira_dialect.py`). The paths, the transition documents, the status
  categories and the workflow engine are the same. The legacy connection keeps the Cloud dialect whatever its host.
- **Address (C-2):** the API version is part of the connection's API address (`<site>/rest/api/3` on Cloud,
  `<address>/rest/api/2` on Data Center, the context path kept: `providers._jira_api_url`); every path here is
  version-less (`/issue`, `/search`). Issue addresses are `<web address>/browse/<key>`, never taken from an answer.
- **Transport:** a saved connection's requests go through its `IntegrationHttp` (https only, no redirect followed, the
  credential masked out of every log line, the connection's CA bundle): `basic_email_token` on Cloud (the e-mail is
  the connection's `username`, the API token its secret, C-1), `pat` on Data Center (`Authorization: Bearer`, K21 a).
- **Create:** `issuetype {id}` from the binding (createmeta-validated), else `{name: Bug}` for a legacy target; the
  body as ADF or wiki markup (`render.py`); labels normalised (no whitespace, at most 255 characters, each once); the
  priority the binding maps the severity to (none when the project has no such priority, K15); the binding's security
  level (K10); the assignee only on an exact e-mail match (D7; `{accountId}` or `{name}`); the due date. Then a remote
  link back to the finding (D8, best effort, upserted by `globalId`).
- **Close and reopen (D6; INTG-06 part A):** through the workflow engine (`jira_workflow.py`). The issue's status is
  read first; an issue already in the target category is left alone (C-4). Otherwise the transitions are read and the
  engine picks one by category or by the binding's policy (`state_names['jira']`, looked up by this connection and
  the project key), fills its required fields (`resolution` from the close reason, the rest from the policy), and
  walks several steps only when the policy says so. A field nothing fills is `rejected` and `settled` (a dead letter
  on the first attempt). Cloud reads the transitions once more with `includeUnavailableTransitions=true` to say why
  none was offered; Data Center has no such parameter. After a reopen, a resolution the workflow kept is cleared (best
  effort). Legacy links (no saved connection) have no binding and take the default policy; the old close-transition
  setting is not read any more (D14).
- **Marker lookup (recovery only):** Cloud `POST /search/jql` (`nextPageToken` pages, no `total`), Data Center
  `POST /search` (`startAt`, `total`), at most `MARKER_SEARCH_PER_RUN` requests per adapter; Jira's `text ~` matches
  words, so each description is checked for the whole token (`41` is not `412`).
- **Batch read (INTG-09 part A2, the tracker poll):** `get_issue_states` reads up to 100 issues a request: Cloud
  `POST /issue/bulkfetch`, Data Center `POST /search` with `key in (...)` (`startAt` pages; a key Jira refuses as
  unknown is named in its 400, left out, and the query sent again, at most `BATCH_UNKNOWN_RETRIES` times). Only
  `_ISSUE_KEY`-shaped ASCII keys are put in a body or a JQL string. A key Jira does not answer for is absent; a moved
  or renamed issue answers under its new key and, when exactly one key and one answer are unmatched, is paired with it.
- **Connection test:** Cloud `GET /myself`, `GET /serverInfo`. Data Center (D12) `GET /serverInfo` first, without the
  token (the version floor, K22 a: below `JIRA_DC_MIN_VERSION` it is refused before the token is sent, below
  `JIRA_DC_WARN_BELOW` a warning), then `GET /myself` and `GET /project?maxResults=1`.

- **Scoped tokens (INTG-06 part C):** a saved Cloud connection whose API address is the Atlassian gateway
  (`https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3`, `providers.jira_gateway_cloud_id`) uses a scoped API token
  or a service account's: the same Basic credential, the same version-less paths, sent to that address; issue links
  stay on the connection's web address (the site). Its test adds a project read and shows the cloud id, and a 401 or
  403 whose answer speaks of a scope becomes a sentence that says the token's scopes do not allow the call, naming the
  scope when Atlassian's answer does (`JIRA_SCOPES_NEEDED` otherwise).

Rate limits are the delivery's (`issue_delivery_service.WRITES_PER_MINUTE['jira']`, Data Center too); a 429 is
`rate_limited` with Jira's `Retry-After`, and its `RateLimit-Reason` (Cloud) or its bucket headers (Data Center:
`X-RateLimit-Limit`, `-Interval-Seconds`, `-FillRate`; D13) go to the log.
"""
import base64
import json as jsonlib
import logging
import re
import time
import urllib.error
from datetime import datetime, timezone
import urllib.parse
import urllib.request
from contextlib import contextmanager

from services.integrations import providers
from services.issue_tracker import jira_dialect, jira_workflow, no_redirect
from services.issue_tracker.base import BaseIssueTrackerService, request_failed
from services.issue_tracker.errors import REJECTED, TrackerFailure, not_configured, transient

logger = logging.getLogger(__name__)

#: The legacy connection's request timeout (seconds), as before part C.
LEGACY_TIMEOUT = 10

#: Jira refuses a label with whitespace (the API answers 400 for the whole issue). A colon is legal but reads as a
#: scope on the other trackers, so it is folded the same way: any run of whitespace and colons is one hyphen.
_JIRA_LABEL_SEPARATORS = re.compile(r'[\s:]+')
LABEL_MAX_LEN = 255
SUMMARY_MAX_LEN = 255

#: K15 (a), user 2026-10-04: severity -> Jira priority name, one to one. A binding's `priority_map` holds only what
#: differs (a name, or None for "send no priority").
DEFAULT_PRIORITY_MAP = {'Critical': 'Highest', 'High': 'High', 'Medium': 'Medium', 'Low': 'Low', 'Info': 'Lowest'}
SEVERITIES = tuple(DEFAULT_PRIORITY_MAP)

#: The issue type a legacy target (no binding) is created with, as before part C.
LEGACY_ISSUE_TYPE = 'Bug'

#: D8: the remote link's application type, and the relationship Jira shows.
REMOTE_LINK_TYPE = 'security-dashboard'
REMOTE_LINK_RELATIONSHIP = 'tracks'

#: §3.10: requests one adapter's marker searches make at most (one adapter per connection and run).
MARKER_SEARCH_PER_RUN = 10
MARKER_SEARCH_PAGE = 10
#: The listing fallback reads the issues created since the claim, at most this far back (a day).
MARKER_LISTING_MAX_MINUTES = 24 * 60
#: §3.10: createmeta's page size.
CREATEMETA_PAGE = 200

#: INTG-09 part A2, the tracker poll's batch read: issues per request (Cloud's `bulkfetch` takes 100 by default [J7],
#: and a Data Center search page is asked for 100), pages of one Data Center chunk (a server may cap a page below the
#: 100 asked for), and how many times a query is sent again without the unknown key Jira refused it for.
BATCH_SIZE = 100
BATCH_PAGES = 5
BATCH_UNKNOWN_RETRIES = 3
#: The fields the state model reads: the status (its category is closed or not), its name and the resolution (the
#: detail), and the two dates (the tracker's own time of the change).
BATCH_FIELDS = ('status', 'resolution', 'resolutiondate', 'statuscategorychangedate')
_UNKNOWN_KEY = re.compile(r"issue with key '([^']{1,80})' does not exist", re.IGNORECASE)
#: Pages one createmeta read follows at most (a project with more issue types or fields than this is unusual).
MAX_PAGES = 5

#: The status categories (Cloud and Data Center use the same keys).
DONE, NEW, IN_PROGRESS = 'done', 'new', 'indeterminate'

#: K22 (a), INTG-06 D20: the Jira Data Center versions a connection takes. Personal access tokens exist from 8.14 [J15],
#: so an older Data Center is refused (its token would never be accepted). Atlassian supports a release for two years
#: after it ships [J19]; on 2026-10-04 the oldest supported Long Term Support release is 10.3 (until 2026-12-05), so
#: an older one is a warning. Code constants, revised once a year against Atlassian's end-of-life table.
JIRA_DC_MIN_VERSION = (8, 14)
JIRA_DC_WARN_BELOW = (10, 3)

#: The fields a create from here always fills, so a required one of them is not a refusal.
FILLED_FIELDS = frozenset({'summary', 'description', 'project', 'issuetype', 'reporter', 'labels'})

_LOG_TAG_PROJECT = 'JIRA_PROJECT_READ'
_LOG_TAG_CREATE = 'JIRA_ISSUE_CREATE'
_LOG_TAG_CLOSE = 'JIRA_ISSUE_CLOSE'
_LOG_TAG_REOPEN = 'JIRA_ISSUE_REOPEN'
_LOG_TAG_COMMENT = 'JIRA_ISSUE_COMMENT'
_LOG_TAG_READ = 'JIRA_ISSUE_READ'
_LOG_TAG_DUE = 'JIRA_ISSUE_DUE_DATE'
_LOG_TAG_SEARCH = 'JIRA_ISSUE_SEARCH'
_LOG_TAG_BULK = 'JIRA_ISSUE_BULK'
_LOG_TAG_USER = 'JIRA_USER_SEARCH'
_LOG_TAG_LINK = 'JIRA_REMOTE_LINK'
_LOG_TAG_META = 'JIRA_CREATE_META'
_LOG_TAG_TEST = 'JIRA_CONNECTION_TEST'

#: INTG-06 part C: the classic scopes a scoped token needs for what this connection does -- `read:jira-user` for
#: `GET /myself` and the user search, `read:jira-work` for projects, issue types, transitions and searches,
#: `write:jira-work` for creating, transitioning and commenting. Shown when Atlassian's answer does not name the missing
#: scope; granular scopes that cover the same calls work too. A code constant, revised with Atlassian's scope list.
JIRA_SCOPES_NEEDED = ('read:jira-user', 'read:jira-work', 'write:jira-work')
#: A scope as Atlassian writes one (`read:jira-work`, `read:issue:jira`): only text of this shape is ever quoted from an
#: answer.
_SCOPE_NAME = re.compile(r'(?<![\w:.-])(?:read|write|manage|delete|view|report):[a-z0-9._-]+(?::[a-z0-9._-]+)?(?![\w:])')

_KEY = re.compile(r'^[A-Z][A-Z0-9_]+$')
_ISSUE_KEY = re.compile(r'^[A-Z][A-Z0-9_]+-\d+$')
_TOKEN_TEXT = re.compile(r'\bATATT[A-Za-z0-9_=-]{16,}')


def _redact(text):
    """An Atlassian API token (`ATATT…`), whatever the credential in use, out of text bound for the log."""
    return _TOKEN_TEXT.sub('***', str(text))


def priority_for(severity, priority_map=None):
    """The Jira priority name a finding of `severity` gets: the binding's own choice when it made one (None: no
    priority), else the default one-to-one name."""
    severity = str(severity or '').strip().title()
    overrides = priority_map if isinstance(priority_map, dict) else {}
    if severity in overrides:
        return overrides[severity] or None
    return DEFAULT_PRIORITY_MAP.get(severity)


def required_unfilled(fields, filled=FILLED_FIELDS):
    """The names of the fields in a createmeta or transition field document (a list, or a dict by field id) that are
    required, have no default and are not filled from here: what makes Jira refuse the request."""
    missing = []
    items = list(fields.items()) if isinstance(fields, dict) else [(None, item) for item in (fields or [])]
    for field_id, item in items:
        if not isinstance(item, dict):
            continue
        key = str(item.get('fieldId') or item.get('key') or field_id or '')
        if item.get('required') and not item.get('hasDefaultValue') and key not in filled:
            missing.append(str(item.get('name') or key or '?'))
    return missing


class _Unavailable(Exception):
    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


class _Answer:
    """One Jira answer: `status` (None when there was none), the parsed `body`, the `headers`, and the `failure`
    (a `TrackerFailure`) for anything that is not a success."""

    __slots__ = ('status', 'body', 'headers', 'failure')

    def __init__(self, status=None, body=None, headers=None, failure=None):
        self.status = status
        self.body = body
        self.headers = headers
        self.failure = failure

    @property
    def ok(self):
        return self.status is not None and 200 <= self.status < 300


class JiraTrackerService(BaseIssueTrackerService):
    """Jira Cloud or Data Center issues over one connection; see the module docstring. `project_ref` is the project key
    (`SEC`)."""

    #: Plan §3.6 (D12); the `SUPPORTS_*` flags come from this set (part E). `issue_type` also tells the issue creation
    #: to hand over the binding's fields (`issue_fields`).
    #: INTG-06 part A: `close_reason`, so the sync says why a finding closed (`resolution` comes from it).
    capabilities = frozenset({'reopen', 'close_reason', 'due_date', 'labels', 'assignee', 'security_level',
                              'issue_type', 'priority', 'remote_link', 'read_back', 'marker_lookup', 'batch_read'})

    def __init__(self, settings_service=None, *, connection=None, http=None, unavailable=None, clock=None,
                 policy=None):
        """Built from a connection (`registry.get_tracker` with a saved connection's id, `get_tracker_for`), or -- the
        INTG-02 shape, for the links without a saved connection -- from `settings_service`, which gives the legacy
        `JIRA_URL` connection. `http` is a ready client (tests, the connection test); otherwise each call makes its
        own. `unavailable`, a `TrackerFailure`, is an adapter that answers every call with it and calls nobody.
        `policy` (a `jira_workflow.Policy`, or a function of the project key giving one) replaces the binding's
        workflow policy (tests, the dry run)."""
        self._settings = settings_service
        self._unavailable = unavailable
        self._http = http
        self._clock = clock or time.monotonic
        self._searches = 0
        self._policy = policy
        #: The Project whose binding's workflow policy governs the issues this adapter closes and reopens (SEC-082b L10):
        #: the sync sets it from the link's finding (`scope_to_project`); without one the policy is the default.
        self.policy_project_id = None
        #: The statuses the last close passed through on its way to Done (several steps, K20), for the audit row.
        self.last_steps = ()
        #: Data Center's rate-limit bucket as its last answer reported it (D13; `jira_dialect.rate_limit_facts`).
        self.rate_limit_facts = {}
        if unavailable is None and connection is None:
            from services.integrations.connections import legacy_jira_connection
            if settings_service is None:
                from services.settings_service import SettingsService
                settings_service = self._settings = SettingsService()
            connection = legacy_jira_connection(settings_service)
        self._connection = connection

    def __repr__(self):
        return f"<JiraTrackerService {getattr(self._connection, 'key', None) or 'unavailable'}>"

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
        return adapter_connection_key('jira', self._connection, self.connection_id)

    @property
    def legacy(self):
        return bool(getattr(self._connection, 'legacy', False))

    @property
    def web_url(self):
        return str(getattr(self._connection, 'web_url', '') or '').rstrip('/')

    @property
    def cloud_id(self):
        """The cloud id of a saved connection that uses a scoped token (its API address is the gateway's), else None."""
        connection = self._connection
        if connection is None or self.legacy:
            return None
        return providers.jira_gateway_cloud_id(getattr(connection, 'effective_api_url', None)
                                               or getattr(connection, 'api_url', None))

    @property
    def dialect(self):
        """What this connection's REST API does its own way (`jira_dialect.py`): Data Center for a saved
        `self_hosted` connection, Cloud otherwise."""
        return jira_dialect.dialect_of(self._connection)

    def is_configured(self):
        if self._unavailable is not None or self._connection is None:
            return False
        if self._http is not None:
            return True
        from services.integrations.connections import secret_of
        return bool(secret_of(self._connection, self._settings))

    @staticmethod
    def embed_marker(description, marker):
        """The marker is the body's last line (Jira would show an HTML comment as it is); the ADF writer makes it the
        last paragraph."""
        return f"{(description or '').rstrip()}\n\n{marker}"

    @staticmethod
    def normalise_labels(labels):
        """`Status: Open` -> `Status-Open`: Jira takes no whitespace in a label (INTG-01, H3). At most 255 characters;
        empty results are dropped and duplicates kept once, in order."""
        seen, result = set(), []
        for label in labels or []:
            folded = _JIRA_LABEL_SEPARATORS.sub('-', str(label or '').strip()).strip('-')[:LABEL_MAX_LEN]
            if folded and folded not in seen:
                seen.add(folded)
                result.append(folded)
        return result

    # -- the client -------------------------------------------------------------------------------------------------

    @staticmethod
    def _not_configured():
        return not_configured("No Jira credential is set for issues: set JIRA_URL and JIRA_API_TOKEN, or turn Issues "
                              "on for a Jira connection in Integrations › Connections.")

    @contextmanager
    def _client(self):
        if self._unavailable is not None:
            raise _Unavailable(self._unavailable)
        if self._http is not None:
            yield self._http
            return
        connection = self._connection
        if connection is None:
            raise _Unavailable(self._not_configured())
        from services.integrations import connections
        secret = connections.secret_of(connection, self._settings)
        if not secret:
            raise _Unavailable(self._not_configured())
        try:
            http = connections.http_for(connection, settings=self._settings, secret=secret)
        except ValueError as exc:
            raise _Unavailable(not_configured(f'The Jira connection cannot be used: {exc}.')) from None
        try:
            yield http
        finally:
            http.close()

    def _send(self, method, path, project_ref, log_tag, *, json=None, params=None):
        """One call: an `_Answer`. `path` is version-less, relative to the API address (`/issue/SEC-1`)."""
        from services.integrations.http import IntegrationRequestError
        if self._unavailable is None and self._http is None and self.legacy:
            return self._legacy_send(method, path, project_ref, log_tag, json=json, params=params)
        try:
            with self._client() as http:
                response = http.request(method, path, json=json, params=params, headers={'Accept': 'application/json'})
                try:
                    status = response.status_code
                    headers = getattr(response, 'headers', None)
                    try:
                        body = response.json() if response.content else None
                    except ValueError:
                        body = None
                    failure = None
                    rate = self.dialect.rate_limit_facts(headers)
                    if rate:
                        self.rate_limit_facts = rate
                    if not 200 <= status < 300:
                        failure = self._failure(log_tag, status, response.text, headers, project_ref,
                                                redact=getattr(http, '_redact', None))
                    return _Answer(status, body, headers, failure)
                finally:
                    response.close()
        except IntegrationRequestError as exc:
            return _Answer(failure=exc.failure)
        except _Unavailable as exc:
            return _Answer(failure=exc.failure)

    def _legacy_send(self, method, path, project_ref, log_tag, *, json=None, params=None):
        """The legacy `JIRA_URL` connection's request, as before INTG-05 part C: `urllib`, the address and
        `Authorization: Basic <JIRA_EMAIL:JIRA_API_TOKEN>`, JSON, a 10-second timeout. An `_Answer`."""
        from services.integrations.connections import secret_of
        token = secret_of(self._connection, self._settings)
        if not token:
            return _Answer(failure=self._not_configured())
        url = f"{str(self._connection.api_url).rstrip('/')}{path}"
        if params:
            url = f'{url}?{urllib.parse.urlencode(params)}'
        username = getattr(self._connection, 'username', None) or ''
        credential = base64.b64encode(f'{username}:{token}'.encode()).decode()
        headers = {'Authorization': f'Basic {credential}', 'Content-Type': 'application/json',
                   'Accept': 'application/json'}
        data = jsonlib.dumps(json).encode() if json is not None else None
        request = urllib.request.Request(url, data=data, headers=headers, method=method)

        def redact(text):
            return str(text).replace(token, '***').replace(credential, '***')
        try:
            with no_redirect.urlopen(request, timeout=LEGACY_TIMEOUT) as response:
                raw = no_redirect.read_answer(response)
                status = response.status
                response_headers = getattr(response, 'headers', None)
            try:
                body = jsonlib.loads(raw) if raw else None
            except ValueError:
                body = None
            failure = None
            if not 200 <= status < 300:
                failure = self._failure(log_tag, status, body, response_headers, project_ref, redact=redact)
            return _Answer(status, body, response_headers, failure)
        except no_redirect.RedirectRefused as exc:
            # A 3xx is not followed: urllib would carry the Basic credential to the address it names.
            return _Answer(exc.status, None, None, no_redirect.redirect_failure('Jira', exc))
        except urllib.error.HTTPError as exc:
            try:
                body = jsonlib.loads(no_redirect.read_refusal(exc))
            except Exception:
                body = {'errorMessages': [str(exc)]}
            return _Answer(exc.code, body, exc.headers,
                           self._failure(log_tag, exc.code, body, exc.headers, project_ref, redact=redact))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return _Answer(failure=request_failed('Jira', log_tag, exc))

    @staticmethod
    def _failure(log_tag, status, body, headers, project_ref, *, redact=None):
        """The fixed sentence and its reference (SEC-10); Jira's answer goes to the log under that reference, with the
        credential masked out. A 429's `RateLimit-Reason` (Cloud) or bucket headers (Data Center, D13) are logged
        with it."""
        from services.integrations.http import header_value, provider_failure
        from services.issue_tracker.base import logger as base_logger
        own = redact or (lambda text: text)
        failure = provider_failure('Jira', log_tag, status, body, project_ref, headers, log=base_logger,
                                   redact=lambda text: _redact(own(text)))
        reason = header_value(headers, 'RateLimit-Reason')
        if status == 429 and reason:
            logger.info('Jira rate limit (%s): %s', str(reason)[:80], failure)
        bucket = jira_dialect.DATA_CENTER.rate_limit_facts(headers) if status == 429 else {}
        if bucket:
            logger.info('Jira rate limit bucket (limit %s, interval %s s, fill rate %s): %s',
                        bucket.get('limit'), bucket.get('interval'), bucket.get('fill_rate'), failure)
        return failure

    @staticmethod
    def _project_path(project_ref):
        key = str(project_ref or '').strip()
        return f'/project/{urllib.parse.quote(key, safe="")}' if _KEY.match(key) else None

    @staticmethod
    def _issue_path(issue_number, suffix=''):
        key = str(issue_number or '').strip()
        if not (_ISSUE_KEY.match(key) or key.isdigit()):
            return None
        return f'/issue/{urllib.parse.quote(key, safe="")}{suffix}'

    @staticmethod
    def _refused_ref(project_ref):
        return _Answer(failure=TrackerFailure(f'{project_ref} is not a Jira project key or issue key.',
                                              error_class=REJECTED))

    def _call(self, method, path, project_ref, log_tag, **kwargs):
        if path is None:
            return self._refused_ref(project_ref)
        return self._send(method, path, project_ref, log_tag, **kwargs)

    # -- reading the project (validation) ---------------------------------------------------------------------------

    def read_project(self, project_ref):
        """`GET /project/{key}`: an `_Answer`. Read only."""
        return self._call('GET', self._project_path(project_ref), project_ref, _LOG_TAG_PROJECT)

    def _pages(self, path, project_ref, list_keys):
        """Every item of a paged createmeta answer (`startAt`/`maxResults`, `isLast` or `total`): (items, the failing
        `_Answer` or None)."""
        items, start = [], 0
        for _page in range(MAX_PAGES):
            answer = self._call('GET', path, project_ref, _LOG_TAG_META,
                                params={'startAt': start, 'maxResults': CREATEMETA_PAGE})
            if not answer.ok:
                return items, answer
            body = answer.body if isinstance(answer.body, dict) else {}
            page = next((body[key] for key in list_keys if isinstance(body.get(key), list)), [])
            items += [item for item in page if isinstance(item, dict)]
            start += len(page)
            total = body.get('total')
            if not page or body.get('isLast') is True or (isinstance(total, int) and start >= total):
                break
        return items, None

    def create_meta_issue_types(self, project_ref):
        """The issue types this account can create in the project (createmeta; Cloud's `issueTypes`, Data Center's
        `values`): (list of type documents, the failing `_Answer` or None)."""
        if self._project_path(project_ref) is None:
            return [], self._refused_ref(project_ref)
        key = urllib.parse.quote(str(project_ref).strip(), safe='')
        return self._pages(f'/issue/createmeta/{key}/issuetypes', project_ref, ('issueTypes', 'values'))

    def create_meta_fields(self, project_ref, issue_type_id):
        """The fields of one issue type's create screen: (list of field documents, the failing `_Answer` or None)."""
        if self._project_path(project_ref) is None or not str(issue_type_id or '').isdigit():
            return [], self._refused_ref(project_ref)
        key = urllib.parse.quote(str(project_ref).strip(), safe='')
        return self._pages(f'/issue/createmeta/{key}/issuetypes/{issue_type_id}', project_ref,
                           ('fields', 'results', 'values'))

    def project_statuses(self, project_ref):
        """`GET /project/{key}/statuses` (C-3): ([{id, name, statuses: [{name, statusCategory: {key}}]}] per issue
        type, None), or (None, the failing `_Answer`). Browse permission is enough; no issue is needed."""
        path = self._project_path(project_ref)
        answer = self._call('GET', f'{path}/statuses' if path else None, project_ref, _LOG_TAG_META)
        if not answer.ok:
            return None, answer
        return [item for item in (answer.body or []) if isinstance(item, dict)], None

    def target_exists(self, project_ref):
        if self._unavailable is not None:
            return None
        answer = self.read_project(project_ref)
        if answer.status == 200:
            return True
        if answer.status == 404:
            return False
        return None

    # -- issues -----------------------------------------------------------------------------------------------------

    def _link_prefix(self, issue_fields=None):
        """The dashboard's address: the only one a link in a body may point at."""
        url = (issue_fields or {}).get('dashboard_url')
        if url:
            return url
        try:
            from services.settings_service import get_dashboard_url
            return get_dashboard_url(fallback='')
        except Exception:
            return ''

    def _description(self, description, issue_fields):
        """The description in this connection's form: ADF on Cloud, wiki markup on Data Center."""
        from services.issue_tracker import render
        body = (issue_fields or {}).get('body')
        if isinstance(body, render.IssueBody):
            return self.dialect.issue_body(body)
        text, marker = render.split_marker(description)
        return self.dialect.markdown_body(text, link_prefix=self._link_prefix(issue_fields), marker=marker)

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None,
                     start_date=None, due_date=None, issue_fields=None):
        """Create the issue (see the module docstring). `issue_fields` is what the issue creation hands over: the
        binding's `issue_type_id`, `security_level_id` and `priority` (a name, or None), and the finding's
        `finding_id`, `finding_url`, `finding_title`, `severity`, `project_name`, `site_name`, `dashboard_url` and
        `body` (an `IssueBody`) for the description and the remote link."""
        if self._unavailable is not None:
            return False, {'error': self._unavailable}
        if self._project_path(project_ref) is None:
            return False, {'error': self._refused_ref(project_ref).failure}
        extra = dict(issue_fields or {})
        fields = {
            'project': {'key': str(project_ref).strip()},
            'summary': (' '.join(str(title or '').split()) or 'Finding')[:SUMMARY_MAX_LEN],
            'description': self._description(description, extra),
            'issuetype': ({'id': str(extra['issue_type_id'])} if extra.get('issue_type_id')
                          else {'name': LEGACY_ISSUE_TYPE}),
        }
        labels = self.normalise_labels(labels)
        if labels:
            fields['labels'] = labels
        if due_date:
            fields['duedate'] = str(due_date)[:10]
        if extra.get('priority'):
            fields['priority'] = {'name': str(extra['priority'])}
        if extra.get('security_level_id'):
            fields['security'] = {'id': str(extra['security_level_id'])}
        user_id = self.get_user_by_email(assignee_email, project_ref=project_ref) if assignee_email else None
        if user_id:
            fields['assignee'] = self.dialect.user_ref(user_id)

        answer = self._send('POST', '/issue', project_ref, _LOG_TAG_CREATE, json={'fields': fields})
        result = answer.body if isinstance(answer.body, dict) else None
        if answer.status == 201 and result is not None and result.get('key'):
            key = str(result['key'])
            self._remote_link(project_ref, key, extra)
            return True, {
                'number': key,
                'url': self.build_issue_url(project_ref, key),
                # The issue id next to the key (R12): a key changes when the issue moves to another project.
                'issue_id': str(result['id']) if result.get('id') is not None else None,
                'raw': result,
            }
        failure = answer.failure or TrackerFailure(f'Jira answered HTTP {answer.status}, but not with an issue.',
                                                   status=answer.status, error_class=REJECTED)
        return False, {'error': failure}

    @staticmethod
    def remote_link_body(extra):
        """D8: the remote link from the issue back to the finding's page, or None without an absolute page address.
        `globalId` makes a second post update the same link (Jira's upsert)."""
        url = str((extra or {}).get('finding_url') or '')
        if not re.match(r'^https?://[^/\s]+', url, re.IGNORECASE):
            return None
        host = urllib.parse.urlsplit(url).netloc.lower()
        finding_id = extra.get('finding_id')
        summary = ' · '.join(str(part) for part in (extra.get('severity'), extra.get('project_name')) if part)
        body = {
            'globalId': f'{host}:finding:{finding_id}',
            'application': {'type': REMOTE_LINK_TYPE, 'name': str(extra.get('site_name') or 'Security dashboard')},
            'relationship': REMOTE_LINK_RELATIONSHIP,
            'object': {'url': url, 'title': str(extra.get('finding_title') or f'Finding {finding_id}')[:255]},
        }
        if summary:
            body['object']['summary'] = summary[:255]
        return body

    def _remote_link(self, project_ref, key, extra):
        """Best effort (D8): one try; a refusal is logged at INFO and the creation still counts."""
        body = self.remote_link_body(extra)
        if body is None:
            return False
        answer = self._send('POST', f'/issue/{urllib.parse.quote(key, safe="")}/remotelink', project_ref,
                            _LOG_TAG_LINK, json=body)
        if answer.ok:
            return True
        logger.info('The remote link of Jira issue %s was not written: %s', key, answer.failure)
        return False

    def _transitions(self, project_ref, issue_number, log_tag, *, unavailable=False):
        """The issue's transitions with their screen fields: (list, None) or (None, failure). `unavailable` adds
        Cloud's `includeUnavailableTransitions=true` (the diagnosis and the dry run)."""
        path = self._issue_path(issue_number, '/transitions')
        params = {'expand': 'transitions.fields'}
        if unavailable:
            params['includeUnavailableTransitions'] = 'true'
        answer = self._call('GET', path, project_ref, log_tag, params=params)
        if not answer.ok:
            return None, answer.failure
        body = answer.body if isinstance(answer.body, dict) else {}
        return [item for item in body.get('transitions') or [] if isinstance(item, dict)], None

    @staticmethod
    def category_of(transition):
        return jira_workflow.category_of(transition)

    @property
    def cloud(self):
        """Whether the connection is Jira Cloud (`includeUnavailableTransitions` exists there only)."""
        return str(getattr(self._connection, 'edition', None) or 'cloud') == 'cloud'

    def _post_transition(self, project_ref, issue_number, transition_id, log_tag, fields=None):
        payload = {'transition': {'id': str(transition_id)}}
        if fields:
            payload['fields'] = fields
        answer = self._call('POST', self._issue_path(issue_number, '/transitions'), project_ref, log_tag, json=payload)
        if answer.status in (200, 204):
            return True, ''
        return False, answer.failure

    def scope_to_project(self, project_id):
        """Read the workflow policy from this Project's binding (the closing link's own Project)."""
        self.policy_project_id = project_id

    def workflow_policy(self, project_ref):
        """The workflow policy for issues of `project_ref` on this connection: (policy, None), or (None, failure)
        when it could not be read. The binding's (`issue_binding_service.jira_policy_for`); the default for a legacy
        link (it has no binding) and outside an application context."""
        if self._policy is not None:
            policy = self._policy(project_ref) if callable(self._policy) else self._policy
            return policy if isinstance(policy, jira_workflow.Policy) else jira_workflow.Policy(), None
        if self.connection_id is None:
            return jira_workflow.Policy(), None
        from flask import has_app_context
        if not has_app_context():
            return jira_workflow.Policy(), None
        try:
            from services.issue_binding_service import jira_policy_for
            return jira_policy_for(self.connection_id, project_ref, project_id=self.policy_project_id), None
        except Exception as exc:
            from utils.errors import log_internal_error
            reference = log_internal_error('JIRA_WORKFLOW_POLICY', exc)
            return None, transient(f"The Jira workflow policy could not be read (reference {reference}).")

    def _read_issue(self, project_ref, issue_number, fields='status'):
        """`GET /issue/{key}?fields=...`: (True, {'category', 'status', 'resolution'}) or (False, failure)."""
        answer = self._call('GET', self._issue_path(issue_number), project_ref, _LOG_TAG_READ,
                            params={'fields': fields})
        if answer.status != 200:
            return False, answer.failure
        body = answer.body if isinstance(answer.body, dict) else {}
        found = body.get('fields') or {}
        status = found.get('status') or {}
        return True, {'category': str((status.get('statusCategory') or {}).get('key') or ''),
                      'status': str(status.get('name') or ''), 'resolution': found.get('resolution'),
                      'project': str((found.get('project') or {}).get('key') or ''),
                      'issue_type': str((found.get('issuetype') or {}).get('id') or '')}

    def _move(self, goal, project_ref, issue_number, reason=None):
        """Close or reopen through the engine (module docstring): (ok, failure)."""
        self.last_steps = ()
        if self._unavailable is not None:
            return False, self._unavailable
        log_tag = _LOG_TAG_CLOSE if goal == jira_workflow.CLOSE else _LOG_TAG_REOPEN
        ok, state = self._read_issue(project_ref, issue_number,
                                     'status' if goal == jira_workflow.CLOSE else 'status,resolution')
        if not ok:
            return False, state
        if jira_workflow.already_there(goal, state['category']):
            return True, ''
        policy, failure = self.workflow_policy(project_ref)
        if failure is not None:
            return False, failure

        def read():
            return self._transitions(project_ref, issue_number, log_tag)

        def read_unavailable():
            return self._transitions(project_ref, issue_number, log_tag, unavailable=True)

        def post(plan):
            return self._post_transition(project_ref, issue_number, plan.transition_id, log_tag, plan.fields)

        result = jira_workflow.walk(goal, policy, reason, status=state['status'], category=state['category'],
                                    read=read, post=post, read_unavailable=read_unavailable if self.cloud else None,
                                    issue_number=issue_number)
        if 'policy_transition_unavailable' in result.notes:
            logger.info("Jira issue %s: the binding's %s transition is not offered for it; the status category "
                        "chose one.", issue_number, goal)
        if not result.ok:
            return False, result.failure
        self.last_steps = tuple(result.steps)
        if goal == jira_workflow.REOPEN and state.get('resolution'):
            self._clear_resolution(project_ref, issue_number)
        return True, ''

    def _clear_resolution(self, project_ref, issue_number):
        """D18: after a reopen, a resolution the workflow did not clear (no post function) is cleared, so the issue
        is not shown struck through. Best effort: a refusal (the field is not on the edit screen) is logged at INFO."""
        ok, state = self._read_issue(project_ref, issue_number, 'resolution')
        if not ok or not state.get('resolution'):
            return
        answer = self._call('PUT', self._issue_path(issue_number), project_ref, _LOG_TAG_REOPEN,
                            json={'fields': {'resolution': None}})
        if not answer.ok:
            logger.info('Jira issue %s keeps its resolution after the reopen: %s', issue_number, answer.failure)

    def close_issue(self, project_ref, issue_number, reason=None):
        """Into the Done category (D6), through the engine; `reason` (the sync's close reason) picks the resolution.
        An issue already there is left as it is (C-4)."""
        return self._move(jira_workflow.CLOSE, project_ref, issue_number, reason)

    def reopen_issue(self, project_ref, issue_number):
        """Into the To Do category, else In Progress (D6), through the engine. An issue that is not in Done is left as
        it is (C-4)."""
        return self._move(jira_workflow.REOPEN, project_ref, issue_number)

    def read_workflow(self, issue_key):
        """The dry run's reads (D9): the issue (status, type, project) and its transitions, Cloud's unavailable ones
        included. Nothing is written. (True, {'issue': ..., 'transitions': [...]}) or (False, failure)."""
        if self._unavailable is not None:
            return False, self._unavailable
        ok, state = self._read_issue(None, issue_key, 'status,issuetype,project')
        if not ok:
            return False, state
        transitions, failure = self._transitions(None, issue_key, _LOG_TAG_READ, unavailable=self.cloud)
        if failure is not None:
            return False, failure
        return True, {'issue': state, 'transitions': transitions}

    def add_comment(self, project_ref, issue_number, body):
        if self._unavailable is not None:
            return False, self._unavailable
        document = self.dialect.markdown_body(body, link_prefix=self._link_prefix())
        answer = self._call('POST', self._issue_path(issue_number, '/comment'), project_ref, _LOG_TAG_COMMENT,
                            json={'body': document})
        if answer.status in (200, 201):
            return True, ''
        return False, answer.failure

    def update_issue_due_date(self, project_ref, issue_number, due_date):
        """`PUT /issue/{key}` with `duedate` (None clears it): a risk acceptance's expiry reaches Jira too."""
        if self._unavailable is not None:
            return False, self._unavailable
        value = str(due_date)[:10] if due_date else None
        answer = self._call('PUT', self._issue_path(issue_number), project_ref, _LOG_TAG_DUE,
                            json={'fields': {'duedate': value}})
        if answer.status in (200, 204):
            return True, ''
        return False, answer.failure

    def get_issue_state(self, project_ref, issue_number):
        """Closed when the issue's status is in Jira's Done category, whatever the workflow names it (the engine's
        `already_there` rule: anything else, `undefined` included, is open). The answer carries the same fields as the
        poll's batch read (`state`, `detail`, `changed_at`, `moved_to`): the status name with the resolution, the date
        the status category changed (else `updated`), and the project of a moved issue's new key."""
        if self._unavailable is not None:
            return False, self._unavailable
        answer = self._call('GET', self._issue_path(issue_number), project_ref, _LOG_TAG_READ,
                            params={'fields': ','.join(BATCH_FIELDS + ('updated',))})
        if answer.status != 200:
            return False, answer.failure
        issue = answer.body if isinstance(answer.body, dict) else {}
        state = self._batch_state(issue)
        if not state['changed_at']:
            fields = issue.get('fields') if isinstance(issue.get('fields'), dict) else {}
            state['changed_at'] = fields.get('updated') or None
        # A moved or renamed issue answers under its new key: the link follows its project (as the batch read does).
        key = issue.get('key')
        if isinstance(key, str) and key.casefold() != str(issue_number).strip().casefold() and '-' in key:
            state['moved_to'] = key.rsplit('-', 1)[0]
        return True, state

    # -- the poll's batch read (INTG-09 part A2) -----------------------------------------------------------------------

    @staticmethod
    def _batch_state(issue):
        """The poll's state dict for an issue document with the `BATCH_FIELDS`: closed in the Done status category
        (the rule `get_issue_state` has), `detail` the status name with the resolution (`Done (Fixed)`), `changed_at`
        the resolution date of a closed issue, else the status category's change date."""
        fields = issue.get('fields') if isinstance(issue.get('fields'), dict) else {}
        status = fields.get('status') if isinstance(fields.get('status'), dict) else {}
        category = str((status.get('statusCategory') or {}).get('key') or '') if isinstance(
            status.get('statusCategory'), dict) else ''
        closed = jira_workflow.already_there(jira_workflow.CLOSE, category)
        name = str(status.get('name') or '').strip()
        resolution = fields.get('resolution') if isinstance(fields.get('resolution'), dict) else {}
        resolved = str(resolution.get('name') or '').strip()
        detail = f'{name} ({resolved})' if name and resolved else (name or resolved or None)
        changed = (fields.get('resolutiondate') if closed else None) or fields.get('statuscategorychangedate')
        return {'state': 'closed' if closed else 'opened', 'detail': detail, 'changed_at': changed or None,
                'moved_to': None}

    def _collect_batch(self, chunk, issues, states):
        """Put the answered issues in `states`, keyed by the key that was asked for. Jira answers a moved or renamed
        issue under its new key: when exactly one key asked for is unanswered and exactly one issue answered is not
        one we asked for, that issue is the moved one (the pairing is certain), and the link follows its project;
        with more than one of either the pairing is a guess, so they are left unanswered and the poll's single read
        settles them."""
        answered = {}
        for issue in issues:
            if isinstance(issue, dict) and isinstance(issue.get('key'), str):
                answered[issue['key']] = issue
        asked = set(chunk)
        for key in chunk:
            if key in answered:
                states[key] = self._batch_state(answered[key])
        missing = [key for key in chunk if key not in answered]
        extra = [key for key in answered if key not in asked]
        if len(missing) == 1 and len(extra) == 1:
            state = self._batch_state(answered[extra[0]])
            state['moved_to'] = extra[0].rsplit('-', 1)[0]
            states[missing[0]] = state

    def get_issue_states(self, project_ref, numbers, *, max_requests=None):
        """The states of up to many issues in as few requests as Jira allows (INTG-09 part A2, `batch_read`): Cloud
        `POST /issue/bulkfetch` (100 keys a request), Data Center `POST /search` with `key in (...)`, paged. Returns
        (True, {key: state dict}) -- a key Jira did not answer for is absent -- or (False, failure) on the first
        request that failed. Only keys that are issue keys (`_ISSUE_KEY`, ASCII) are sent; anything else is dropped
        before a body or a JQL string is built, and answers nothing. `last_batch_requests` says how many requests
        were made; `max_requests` bounds them."""
        self.last_batch_requests = 0
        if self._unavailable is not None:
            return False, self._unavailable
        keys = []
        for number in numbers:
            key = number.strip() if isinstance(number, str) else ''
            if key and key.isascii() and _ISSUE_KEY.fullmatch(key) and key not in keys:
                keys.append(key)
        states = {}
        for start in range(0, len(keys), BATCH_SIZE):
            chunk = keys[start:start + BATCH_SIZE]
            if max_requests is not None and self.last_batch_requests >= max_requests:
                break
            if self.dialect.bulk_fetch:
                failure = self._bulk_chunk(project_ref, chunk, states)
            else:
                failure = self._search_chunk(project_ref, chunk, states, max_requests)
            if failure is not None:
                return False, failure
        return True, states

    def _batch_failure(self, answer):
        return answer.failure or TrackerFailure(f'Jira answered HTTP {answer.status}, but not with issues.',
                                                status=answer.status, error_class=REJECTED)

    def _bulk_chunk(self, project_ref, chunk, states):
        """Cloud: one `bulkfetch` for `chunk`; the failure, or None."""
        answer = self._send('POST', '/issue/bulkfetch', project_ref, _LOG_TAG_BULK,
                            json={'issueIdsOrKeys': chunk, 'fields': list(BATCH_FIELDS)})
        self.last_batch_requests += 1
        if answer.status != 200:
            return self._batch_failure(answer)
        body = answer.body if isinstance(answer.body, dict) else {}
        self._collect_batch(chunk, body.get('issues') if isinstance(body.get('issues'), list) else [], states)
        return None

    def _search_chunk(self, project_ref, chunk, states, max_requests):
        """Data Center: `key in (...)` pages for `chunk`. Jira refuses the whole query for a key that does not exist
        and names it (`An issue with key 'SEC-9' does not exist for field 'key'`); that key, when it is one of the
        chunk's, is left out and the query sent again, at most `BATCH_UNKNOWN_RETRIES` times. The issues of every page
        are matched to the keys together, once (a moved issue's pairing needs the whole answer). The failure, or
        None."""
        dialect = self.dialect
        remaining = list(chunk)
        issues, retries, cursor, pages = [], 0, None, 0
        failure = None
        while remaining:
            if (max_requests is not None and self.last_batch_requests >= max_requests) or pages >= BATCH_PAGES:
                break
            jql = 'key in (' + ', '.join(f'"{key}"' for key in remaining) + ')'
            payload = dialect.search_payload(jql, BATCH_FIELDS, BATCH_SIZE, cursor)
            answer = self._send('POST', dialect.search_path, project_ref, _LOG_TAG_BULK, json=payload)
            self.last_batch_requests += 1
            if answer.status == 400 and retries < BATCH_UNKNOWN_RETRIES:
                body = answer.body if isinstance(answer.body, dict) else {}
                named = {match.group(1) for message in body.get('errorMessages') or []
                         for match in [_UNKNOWN_KEY.search(str(message))] if match}
                dropped = [key for key in remaining if key in named]
                if dropped:
                    retries += 1
                    remaining = [key for key in remaining if key not in dropped]
                    issues, cursor, pages = [], None, 0
                    continue
            if answer.status != 200:
                failure = self._batch_failure(answer)
                break
            body = answer.body if isinstance(answer.body, dict) else {}
            issues += body.get('issues') if isinstance(body.get('issues'), list) else []
            pages += 1
            cursor = dialect.next_cursor(body, cursor)
            if cursor is None:
                break
        if failure is not None:
            return failure
        self._collect_batch(remaining, issues, states)
        return None

    def get_user_by_email(self, email, project_ref=None):
        """D7: the id of the one assignable user whose visible e-mail is `email` (Cloud's `accountId`, Data Center's
        `name`, D10), or None. Zero or several results, or an e-mail Jira hides (Cloud's default [J4]; Data Center's
        "User email visibility"), assign nobody: a guess could assign the wrong person. The log says why, never the
        address."""
        if not email or self._unavailable is not None or self._project_path(project_ref) is None:
            return None
        dialect = self.dialect
        answer = self._send('GET', '/user/assignable/search', project_ref, _LOG_TAG_USER,
                            params=dialect.assignable_params(str(project_ref).strip(), email))
        users = answer.body if answer.status == 200 and isinstance(answer.body, list) else None
        if users is None:
            logger.info('Jira assignee skipped for an issue in %s: the user search was refused.', project_ref)
            return None
        if len(users) != 1 or not isinstance(users[0], dict):
            logger.info('Jira assignee skipped for an issue in %s: %s users matched.', project_ref, len(users))
            return None
        visible = str(users[0].get('emailAddress') or '')
        user_id = dialect.user_id(users[0])
        if not visible or visible.casefold() != str(email).casefold() or not user_id:
            logger.info('Jira assignee skipped for an issue in %s: the e-mail is hidden or does not match.',
                        project_ref)
            return None
        return user_id

    # -- recovery ---------------------------------------------------------------------------------------------------

    def find_issues_by_marker(self, project_ref, marker, created_after=None):
        """The issues of `project_ref` whose description carries `marker` as a whole token, oldest first (D15).
        A phrase search (Cloud `POST /search/jql` with `nextPageToken` pages, Data Center `POST /search` with
        `startAt`/`total`, D11), at most `MARKER_SEARCH_PER_RUN` requests per adapter. When the search finds nothing and `created_after` is given, the project's issues created since then
        are read once more (`created >= -<n>m`, relative, so no time zone is involved): Jira's index may not have the
        fresh issue yet, and a released claim would open a second one."""
        if self._unavailable is not None:
            return False, str(self._unavailable)
        if self._project_path(project_ref) is None:
            return False, f'{project_ref} is not a Jira project key.'
        if not re.match(r'^[A-Za-z0-9:_-]+$', str(marker or '')):
            return False, 'The marker is not one Jira can be searched for.'
        key = str(project_ref).strip()
        exact = re.compile(re.escape(marker) + r'(?!\d)')
        ok, found = self._search_pages(
            f'project = "{key}" AND text ~ "\\"{marker}\\"" ORDER BY created ASC', project_ref, exact)
        if ok and not found and created_after is not None:
            now = datetime.now(timezone.utc)
            since = created_after if created_after.tzinfo else created_after.replace(tzinfo=timezone.utc)
            minutes = min(max(int((now - since).total_seconds() // 60) + 2, 2), MARKER_LISTING_MAX_MINUTES)
            ok, found = self._search_pages(f'project = "{key}" AND created >= -{minutes}m ORDER BY created ASC',
                                           project_ref, exact)
        if not ok:
            return False, found
        found.sort(key=lambda issue: (str((issue.get('fields') or {}).get('created') or ''),
                                      int(issue.get('id') or 0) if str(issue.get('id') or '').isdigit() else 0))
        return True, [{'number': str(issue['key']), 'url': self.build_issue_url(project_ref, issue['key']),
                       'issue_id': str(issue['id']) if issue.get('id') is not None else None, 'raw': issue}
                      for issue in found]

    def _search_pages(self, jql, project_ref, exact):
        """(True, the issues of every page whose description matches `exact`) or (False, a sentence)."""
        dialect = self.dialect
        found, cursor = [], None
        while True:
            if self._searches >= MARKER_SEARCH_PER_RUN:
                return False, (f"Jira's issue search was used {MARKER_SEARCH_PER_RUN} times in this run; the claim is "
                               f"checked again in the next one.")
            self._searches += 1
            payload = dialect.search_payload(jql, ('summary', 'description', 'created'), MARKER_SEARCH_PAGE, cursor)
            answer = self._send('POST', dialect.search_path, project_ref, _LOG_TAG_SEARCH, json=payload)
            if answer.status != 200:
                return False, str(answer.failure)
            body = answer.body if isinstance(answer.body, dict) else {}
            for issue in body.get('issues') or []:
                if not isinstance(issue, dict) or not issue.get('key'):
                    continue
                if exact.search(dialect.body_text((issue.get('fields') or {}).get('description'))):
                    found.append(issue)
            cursor = dialect.next_cursor(body, cursor)
            if cursor is None:
                return True, found

    def build_issue_url(self, project_ref, issue_number):
        return f'{self.web_url}/browse/{issue_number}'

    # -- the connection test (C-5; INTG-06 D12) ------------------------------------------------------------------

    def test_connection(self):
        """Integrations › Connections' Test button for a Jira connection, step by step (`info['steps']`). Cloud:
        `GET /myself` (the credential) and `GET /serverInfo` (the site's deployment type and version). Data Center:
        `GET /serverInfo` first, without the token (the version floor), then `GET /myself` and `GET /project`. The
        first failing step ends the test with its class and a sentence carrying a reference; Jira's own answer is only
        in the log."""
        from services.integrations.errors import IntegrationResult
        started = self._clock()
        steps = []
        info = {'steps': steps}

        def result(failure=None):
            latency = int((self._clock() - started) * 1000)
            rate = getattr(self._http, 'rate_limit', None)
            if rate:
                info['rate_limit'] = dict(rate)
            if self.rate_limit_facts:
                info['jira_rate'] = dict(self.rate_limit_facts)
            if failure is None:
                return IntegrationResult(ok=True, status=200, latency_ms=latency, info=info)
            if getattr(failure, 'retry_after', None) is not None:
                info['retry_after'] = failure.retry_after
            return IntegrationResult(ok=False, error_class=failure.error_class, message=str(failure),
                                     status=getattr(failure, 'status', None), latency_ms=latency, info=info)

        if self.dialect is jira_dialect.DATA_CENTER:
            return result(self._test_data_center(steps, info))
        return result(self._test_cloud(steps, info))

    @staticmethod
    def _not_the_api(status):
        return TrackerFailure("Jira answered, but not with its API: check the connection's address.", status=status,
                              error_class=REJECTED)

    @staticmethod
    def _answer_text(body):
        """The words of a Jira error body (`message`, `errorMessages`, `errors`), for looking for a scope in it; never
        shown."""
        if not isinstance(body, dict):
            return str(body or '')[:2000]
        parts = [str(body.get('message') or '')]
        parts.extend(str(item) for item in (body.get('errorMessages') or ()) if isinstance(item, str))
        errors = body.get('errors')
        if isinstance(errors, dict):
            parts.extend(str(item) for item in errors.values())
        return ' '.join(parts)[:2000]

    def _scope_failure(self, answer, request):
        """`(failure, names)` when this is a scoped-token connection and Jira's 401 or 403 speaks of a scope: a sentence
        that says the token's scopes do not allow `request`, naming the scope when the answer does (only text shaped
        like a scope is taken from it). None otherwise: an expired or wrong token stays the plain credential failure."""
        if self.cloud_id is None or answer.status not in (401, 403) or answer.failure is None:
            return None
        text = self._answer_text(answer.body)
        if 'scope' not in text.lower():
            return None
        names = list(dict.fromkeys(_SCOPE_NAME.findall(text)))[:5]
        found = re.search(r'\(reference ([0-9a-f]{12})\)', str(answer.failure))
        reference = f' (reference {found.group(1)})' if found else ''
        if names:
            message = f"The token's scopes do not allow {request}: it lacks {', '.join(names)}{reference}."
        else:
            message = (f"The token's scopes do not allow {request}: Jira's answer does not say which scope is missing. "
                       f"The connection needs {', '.join(JIRA_SCOPES_NEEDED)}{reference}.")
        failure = TrackerFailure(message, status=answer.status, error_class=answer.failure.error_class)
        return failure, names

    def _failed_step(self, steps, key, request, answer, fallback=None):
        """Record a failed test step and give the failure that ends the test; a scoped token's scope refusal says so."""
        step = {'key': key, 'ok': False, 'request': request, 'status': answer.status}
        failure = answer.failure or fallback
        scope = self._scope_failure(answer, request)
        if scope is not None:
            failure, names = scope
            step['scope_error'] = True
            if names:
                step['missing_scopes'] = names
        steps.append(step)
        return failure

    def _test_cloud(self, steps, info):
        """Cloud's two steps (and, for a scoped token, a third: a project read); the failure, or None. A scoped-token
        connection also puts its cloud id in `info`."""
        if self.cloud_id:
            info['cloud_id'] = self.cloud_id
            info['scoped'] = True
        answer = self._send('GET', '/myself', None, _LOG_TAG_TEST)
        body = answer.body if isinstance(answer.body, dict) else {}
        if not answer.ok or not body.get('accountId'):
            return self._failed_step(steps, 'jira_myself', 'GET /myself', answer, self._not_the_api(answer.status))
        steps.append({'key': 'jira_myself', 'ok': True, 'request': 'GET /myself', 'status': answer.status,
                      'display_name': str(body.get('displayName') or '')[:120],
                      'account_type': str(body.get('accountType') or '')[:40]})
        answer = self._send('GET', '/serverInfo', None, _LOG_TAG_TEST)
        body = answer.body if isinstance(answer.body, dict) else {}
        if not answer.ok:
            return self._failed_step(steps, 'jira_server', 'GET /serverInfo', answer)
        deployment = str(body.get('deploymentType') or '')[:40]
        if deployment in ('DataCenter', 'Server'):
            steps.append({'key': 'jira_server', 'ok': False, 'request': 'GET /serverInfo', 'status': answer.status,
                          'deployment_type': deployment, 'version': str(body.get('version') or '')[:40]})
            return TrackerFailure('This address is a Jira Data Center (or Jira Server), not a Jira Cloud site: choose '
                                  'Jira Data Center.', status=answer.status, error_class=REJECTED)
        steps.append({'key': 'jira_server', 'ok': True, 'request': 'GET /serverInfo', 'status': answer.status,
                      'deployment_type': deployment, 'version': str(body.get('version') or '')[:40]})
        if not self.cloud_id:
            return None
        # A scoped token's third step: a project read, which needs a scope of its own (`read:jira-work`).
        path, params = self.dialect.project_probe
        request = f'GET {path}?maxResults=1'
        answer = self._send('GET', path, None, _LOG_TAG_TEST, params=params)
        if not answer.ok:
            return self._failed_step(steps, 'projects', request, answer)
        listed = answer.body.get('values') if isinstance(answer.body, dict) else None
        projects = listed if isinstance(listed, list) else []
        steps.append({'key': 'projects', 'ok': True, 'request': request, 'status': answer.status,
                      'count': min(len(projects), 2), 'more': len(projects) > 1, 'warning': not projects})
        return None

    def _anonymous_server_info(self):
        """`GET /serverInfo` without any credential (Data Center answers it to anyone, [J14]): an `_Answer`. A client of
        the connection's own address and CA bundle, closed here."""
        from services.integrations import connections
        from services.integrations.http import IntegrationRequestError
        if self._unavailable is not None or self._connection is None:
            return _Answer(failure=self._unavailable or self._not_configured())
        try:
            http = connections.http_for(self._connection, settings=self._settings, secret=None,
                                        retries=getattr(self._http, 'retries', 0) or 0)
        except ValueError as exc:
            return _Answer(failure=TrackerFailure(f'The Jira connection cannot be used: {exc}.', error_class=REJECTED))
        try:
            with http:
                response = http.request('GET', '/serverInfo', headers={'Accept': 'application/json'})
                try:
                    try:
                        body = response.json() if response.content else None
                    except ValueError:
                        body = None
                    failure = None
                    if not 200 <= response.status_code < 300:
                        failure = self._failure(_LOG_TAG_TEST, response.status_code, response.text, response.headers,
                                                None, redact=getattr(http, '_redact', None))
                    return _Answer(response.status_code, body, response.headers, failure)
                finally:
                    response.close()
        except IntegrationRequestError as exc:
            return _Answer(failure=exc.failure)

    def _read_server_info(self):
        """Data Center's `GET /serverInfo` the way the connection test and the binding's validation read it: without
        the token first, and again with it where an installation answers it only behind a login (401 or 403). Gives
        `(answer, body, version, credential_sent)`; `version` is `(major, minor[, patch])` or None."""
        answer = self._anonymous_server_info()
        credential_sent = False
        if answer.status in (401, 403):
            answer = self._send('GET', '/serverInfo', None, _LOG_TAG_TEST)
            credential_sent = True
        body = answer.body if isinstance(answer.body, dict) else {}
        return answer, body, _version_tuple(body.get('versionNumbers'), body.get('version')), credential_sent

    def data_center_version(self):
        """INTG-06 part D: what a Data Center connection's `serverInfo` says, for the binding's validation: `(shown,
        label, old)` -- the version as text (`10.3.4`), `Data Center` or `Server`, and whether it is below
        `JIRA_DC_WARN_BELOW` -- or None for a Cloud connection or an answer that holds no version (reading it never
        decides a validation)."""
        if self.dialect is not jira_dialect.DATA_CENTER:
            return None
        answer, body, version, _sent = self._read_server_info()
        deployment = str(body.get('deploymentType') or '')
        if not answer.ok or version is None or deployment == 'Cloud':
            return None
        label = 'Server' if deployment == 'Server' else 'Data Center'
        return '.'.join(str(part) for part in version)[:40], label, version < JIRA_DC_WARN_BELOW

    def _test_data_center(self, steps, info):
        """Data Center's three steps (D12; the mock's test card); the failure, or None. A 404 or an answer that is not
        Jira's API adds the context path hint (`info['context_path_hint']`)."""
        request = 'GET /serverInfo'
        answer, body, version, credential_sent = self._read_server_info()
        if not answer.ok or version is None:
            steps.append({'key': 'jira_server', 'ok': False, 'request': request, 'status': answer.status,
                          'credential_sent': credential_sent})
            if answer.status == 404 or (answer.ok and version is None):
                info['context_path_hint'] = True
            if answer.ok or answer.status == 404:
                return self._not_the_api(answer.status)
            return answer.failure
        shown = '.'.join(str(part) for part in version)[:40]
        deployment = str(body.get('deploymentType') or '')[:40]
        if deployment == 'Cloud':
            steps.append({'key': 'jira_server', 'ok': False, 'request': request, 'status': answer.status,
                          'deployment_type': deployment, 'version': shown, 'credential_sent': credential_sent})
            return TrackerFailure('This address is a Jira Cloud site: choose Jira Cloud.', status=answer.status,
                                  error_class=REJECTED)
        if version < JIRA_DC_MIN_VERSION:
            steps.append({'key': 'jira_server', 'ok': False, 'request': request, 'status': answer.status,
                          'deployment_type': deployment, 'version': shown, 'too_old': True,
                          'credential_sent': credential_sent})
            return TrackerFailure(f'Jira {shown} is older than 8.14: personal access tokens need Jira Data Center '
                                  f'8.14 or later. Upgrade it before connecting.', status=answer.status,
                                  error_class=REJECTED)
        warning = version < JIRA_DC_WARN_BELOW
        steps.append({'key': 'jira_server', 'ok': True, 'request': request, 'status': answer.status,
                      'deployment_type': deployment, 'version': shown, 'warning': warning,
                      'credential_sent': credential_sent})
        if warning:
            info['jira_version_warning'] = True

        answer = self._send('GET', '/myself', None, _LOG_TAG_TEST)
        body = answer.body if isinstance(answer.body, dict) else {}
        if not answer.ok or not body.get('name'):
            steps.append({'key': 'jira_myself', 'ok': False, 'request': 'GET /myself', 'status': answer.status})
            return answer.failure or self._not_the_api(answer.status)
        steps.append({'key': 'jira_myself', 'ok': True, 'request': 'GET /myself', 'status': answer.status,
                      'display_name': str(body.get('displayName') or body.get('name') or '')[:120],
                      'user_name': str(body.get('name') or '')[:120]})

        path, params = self.dialect.project_probe
        request = f'GET {path}?maxResults=1'
        answer = self._send('GET', path, None, _LOG_TAG_TEST, params=params)
        if not answer.ok:
            steps.append({'key': 'projects', 'ok': False, 'request': request, 'status': answer.status})
            return answer.failure
        projects = answer.body if isinstance(answer.body, list) else []
        steps.append({'key': 'projects', 'ok': True, 'request': request, 'status': answer.status,
                      'count': min(len(projects), 2), 'more': len(projects) > 1, 'warning': not projects})
        return None


def _version_tuple(numbers, text=None):
    """(major, minor[, patch]) from `serverInfo`'s `versionNumbers` (else its `version` text), or None when it holds
    no version."""
    if isinstance(numbers, list) and len(numbers) >= 2 and all(
            isinstance(part, int) and not isinstance(part, bool) for part in numbers[:3]):
        return tuple(numbers[:3])
    match = re.match(r'^\s*(\d+)\.(\d+)(?:\.(\d+))?', str(text or ''))
    if not match:
        return None
    return tuple(int(part) for part in match.groups() if part is not None)
