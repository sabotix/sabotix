"""services/issue_tracker/azure_devops.py -- Azure Boards work items over a connection (INTG-05 part D, plan §3.5,
D9-D11).

`AzureDevOpsTrackerService(connection=...)` serves one saved Azure DevOps connection (Integrations › Connections: Services
`https://dev.azure.com/<org>`, or a Server collection) with Issues on. A link without a saved connection
(`issue_link.connection_id` NULL, every link opened before this part) keeps the legacy `AZURE_DEVOPS_TOKEN` path as it
was: `urllib` through `no_redirect.urlopen` (a 3xx is never followed with the credential), `https://dev.azure.com/
<org>/<project>` from its `org/project` ref, `Authorization: Basic base64(":" + token)`, `api-version=7.1` and a
10-second timeout (`_send`). Only what a request says changed for those links (an HTML body, tags, the hyperlink, a
`7.1-preview.4` comment, a reopen to `New`); their close still writes `Resolved` (D9).

- **Transport and credential:** a saved connection's requests go through its shared client
  (`azure_devops_auth.application_http`, the one Repos uses): a personal access token is that client's Basic
  credential; an Entra service principal's client secret or certificate is traded for an access token
  (`azure_devops_auth.headers_for`), which each request carries as `Bearer`. The secret, the token and the encoded
  Basic value never reach a log line, a sentence or this object's attributes.
- **Address and version:** the organization or collection is the connection's address; `project_ref` is a project
  name (D11). An old `org/project` ref is read too, for the connection's own organization only (its address's last
  segment); another is refused without a request. Every request names `api-version` (`api_version_of`: Services 7.1,
  a Server connection's own); comments use `7.1-preview.4` with `format=html` on 7.1 and `<version>-preview.3`
  without `format` on an older Server.
- **Create:** `POST {project}/_apis/wit/workitems/${type}` (`application/json-patch+json`): the binding's work item
  type (else `Bug`), `System.Title`, `System.Description` as HTML (`render.to_html`, or the edited Markdown through
  `render.markdown_to_html`), `System.Tags` joined by semicolons, the binding's area and iteration paths, the priority
  the severity gives (`ADO_PRIORITY_MAP`, K15; left out when validation found the type has no Priority field), and a
  `Hyperlink` relation to the finding's page. Notifications are not suppressed.
- **Close and reopen (D9):** the work item's state and type are read first; one already where the goal would take it
  is left alone. The state names are the binding's (`state_names['azure_devops']`, written by validation) for that
  type, else read from `GET workitemtypes/{type}/states` (cached for this adapter, one per connection and run): close
  is the first `Completed` state, reopen the first `Proposed` (else `InProgress`). A refused state re-reads the states
  once; refused again, the failure is `rejected`. Read back: a state in the `Resolved`, `Completed` or `Removed`
  category is closed.
- **Batch read (INTG-09 part A2, the tracker poll):** `get_issue_states` reads up to 200 work items a request with
  `POST _apis/wit/workitemsbatch` (organization-level, `errorPolicy: Omit`: a deleted work item is a `null`, left out).
  The closed rule is the one above, so the states of each work item type are read once per type and adapter (the
  binding's names first); those reads count as requests (`last_batch_requests`), and `max_requests` bounds them.
  Only ASCII-digit ids are sent.
- **Marker lookup (recovery only):** WIQL (`[System.Description] CONTAINS WORDS '<marker>'` in the project, `$top=10`),
  then the descriptions of the hits are read and checked for the whole token (`41` is not `412`); when nothing is
  found and the claim's time is known, the project's work items created since then are read once. At most
  `MARKER_SEARCH_PER_RUN` searches per adapter.

Rate limits are the delivery's (`issue_delivery_service.WRITES_PER_MINUTE['azure_devops']`). A 429 (or a `TF400733`
refusal) is `rate_limited` with Azure DevOps' `Retry-After`; a `Retry-After` on a successful answer is kept
(`take_retry_after`) and the delivery holds the connection's next write that long [A6].
"""
import base64
import json as jsonlib
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urlsplit

from services.issue_tracker import no_redirect
from services.issue_tracker.base import BaseIssueTrackerService, provider_error, request_failed
from services.issue_tracker.errors import (AUTH, RATE_LIMITED, REJECTED, TrackerFailure, not_configured,
                                           parse_retry_after, unsupported)

logger = logging.getLogger(__name__)

#: The legacy `AZURE_DEVOPS_TOKEN` path: Services only, the organization in each link's `org/project` ref.
ADO_API = 'https://dev.azure.com'
LEGACY_API_VERSION = '7.1'
LEGACY_TIMEOUT = 10
#: What the legacy path writes on close (unchanged, D9) and tries on reopen.
LEGACY_CLOSE_STATE = 'Resolved'
LEGACY_REOPEN_STATE = 'New'

#: Work item states that read as closed on the legacy path: the Resolved, Completed and Removed categories of the
#: default processes (Agile, Scrum, CMMI, Basic).
CLOSED_STATES = frozenset({'resolved', 'closed', 'done', 'removed'})

#: State categories [A2]. A work item in one of `CLOSED_CATEGORIES` reads as closed (D9); a close goes to the first
#: `Completed` state and leaves one already in `DONE_CATEGORIES` alone; a reopen goes to the first `Proposed` state,
#: else the first `InProgress`.
CLOSED_CATEGORIES = frozenset({'Resolved', 'Completed', 'Removed'})
CLOSE_CATEGORY = 'Completed'
DONE_CATEGORIES = frozenset({'Completed', 'Removed'})
REOPEN_CATEGORIES = ('Proposed', 'InProgress')

#: The work item type without a binding (a legacy target), and the order validation proposes one (plan §3.5: the
#: Basic process has no Bug; its bugs are Issues).
LEGACY_WORK_ITEM_TYPE = 'Bug'
PREFERRED_TYPES = ('Bug', 'Issue')

#: K15 (user 2026-10-04): severity -> `Microsoft.VSTS.Common.Priority` (1 is the highest).
ADO_PRIORITY_MAP = {'Critical': 1, 'High': 2, 'Medium': 3, 'Low': 4, 'Info': 4}
PRIORITY_FIELD = 'Microsoft.VSTS.Common.Priority'

#: `System.Title` holds 255 characters; a tag at most 400, and `;` / `,` separate tags.
TITLE_MAX_LEN = 255
TAG_MAX_LEN = 400
_TAG_SEPARATORS = re.compile(r'[;,]+')

#: §3.10: searches one adapter makes at most (one adapter per connection and run), and the hits each one reads.
MARKER_SEARCH_PER_RUN = 10
MARKER_SEARCH_TOP = 10
#: The listing fallback reads the work items created since the claim, at most this far back (a day).
MARKER_LISTING_MAX_MINUTES = 24 * 60
#: The pause a `TF400733` refusal that names none is given.
THROTTLE_RETRY_AFTER = 60

#: INTG-09 part A2, the tracker poll's batch read: work items per `workitemsbatch` request (Azure DevOps' maximum
#: [A8]) and the fields the state model reads: the state (its category is closed or not), its reason (the detail), the
#: type (whose states give the category) and the date the state last changed.
BATCH_SIZE = 200
BATCH_FIELDS = ('System.State', 'System.Reason', 'System.WorkItemType', 'Microsoft.VSTS.Common.StateChangeDate')
STATE_CHANGE_FIELD = 'Microsoft.VSTS.Common.StateChangeDate'

#: INTG-09 follow-up: a type's states (when no binding holds the names) are kept an hour in `app.config['CACHE']`
#: (Valkey in production, so every pod shares them), keyed by connection id, project and type. A connection's entries
#: share a generation that a save replaces (`forget_cached_states`); the generation outlives the entries, so losing it
#: only starts a new one.
STATES_CACHE_SECONDS = 3600
STATES_GENERATION_SECONDS = 30 * 86400
_STATES_CACHE_PREFIX = 'tracker_poll:ado_states'

PATCH_CONTENT_TYPE = 'application/json-patch+json'

_LOG_TAG_PROJECT = 'ADO_PROJECT_READ'
_LOG_TAG_TYPES = 'ADO_WORKITEM_TYPES'
_LOG_TAG_CREATE = 'ADO_WORKITEM_CREATE'
_LOG_TAG_VALIDATE = 'ADO_WORKITEM_VALIDATE'
_LOG_TAG_CLOSE = 'ADO_WORKITEM_CLOSE'
_LOG_TAG_REOPEN = 'ADO_WORKITEM_REOPEN'
_LOG_TAG_COMMENT = 'ADO_WORKITEM_COMMENT'
_LOG_TAG_READ = 'ADO_WORKITEM_READ'
_LOG_TAG_SEARCH = 'ADO_WORKITEM_SEARCH'
_LOG_TAG_BATCH = 'ADO_WORKITEM_BATCH'

_THROTTLED = re.compile(r'\bTF400733\b')
_HTML = re.compile(r'^\s*(?:<!doctype html|<html)', re.IGNORECASE)
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
_MARKER = re.compile(r'^[A-Za-z0-9:_-]+$')
_REFERENCE = re.compile(r'reference [0-9a-f]{12}')
_WORK_ITEM_ID = re.compile(r'[0-9]{1,18}', re.ASCII)
_UNSET = object()


def priority_for(severity):
    """The Azure Boards priority (1-4) a finding of `severity` gets, or None for a severity the map does not know."""
    return ADO_PRIORITY_MAP.get(str(severity or '').strip().title())


def _shared_cache():
    from flask import current_app, has_app_context
    return current_app.config.get('CACHE') if has_app_context() else None


def _generation_key(connection_id):
    return f'{_STATES_CACHE_PREFIX}_gen:{int(connection_id)}'


def _generation(cache, connection_id):
    """The connection's current cache generation; a new one is started when there is none."""
    value = cache.get(_generation_key(connection_id))
    if not value:
        value = uuid.uuid4().hex
        cache.set(_generation_key(connection_id), value, timeout=STATES_GENERATION_SECONDS)
    return str(value)


def forget_cached_states(connection_id):
    """Forget every cached state list of a saved connection (a save may change what it reaches or how): its entries
    belong to a generation, and a new one is started. A cache outage is no failure (the entries die within the hour)."""
    cache = _shared_cache()
    if cache is None or connection_id is None:
        return
    try:
        cache.set(_generation_key(connection_id), uuid.uuid4().hex, timeout=STATES_GENERATION_SECONDS)
    except Exception as exc:  # pragma: no cover - a cache outage only leaves the entries to expire
        logger.debug('Azure DevOps state cache: not cleared for connection %s: %s', connection_id, exc)


def comments_api_version(api_version):
    """The comments API's version for a connection's `api-version`: `7.1-preview.4` (with `format`) on 7.1, an older
    Server's `<version>-preview.3` (no `format`; the text is taken as HTML there too)."""
    return f'{api_version}-preview.4' if api_version == '7.1' else f'{api_version}-preview.3'


def state_names_of(states):
    """{'close', 'reopen', 'closed', 'done'} from a type's states [(name, category)] (D9): close is the first
    `Completed` state, reopen the first `Proposed` (else `InProgress`); `closed` every state of a closed category (read
    back), `done` every `Completed` or `Removed` one (a close leaves those alone). A name is None when the type has no
    such state."""
    close = next((name for name, category in states if category == CLOSE_CATEGORY), None)
    reopen = next((name for wanted in REOPEN_CATEGORIES for name, category in states if category == wanted), None)
    return {'close': close, 'reopen': reopen,
            'closed': [name for name, category in states if category in CLOSED_CATEGORIES],
            'done': [name for name, category in states if category in DONE_CATEGORIES]}


class _Unavailable(Exception):
    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


class _Answer:
    """One Azure DevOps answer: `status` (None when there was none), the parsed `body`, the `headers`, the raw `text`
    (for a refusal's classification only; never shown) and the `failure` for anything that is not a success."""

    __slots__ = ('status', 'body', 'headers', 'text', 'failure')

    def __init__(self, status=None, body=None, headers=None, failure=None, text=''):
        self.status = status
        self.body = body
        self.headers = headers
        self.text = text
        self.failure = failure

    @property
    def ok(self):
        return self.status is not None and 200 <= self.status < 300 and self.failure is None


class AzureDevOpsTrackerService(BaseIssueTrackerService):
    """Azure Boards over one Azure DevOps connection, or the legacy `AZURE_DEVOPS_TOKEN`; see the module docstring.
    `project_ref` is the project name (a legacy link's is `org/project`)."""

    #: Plan §3.6 (D12); the `SUPPORTS_*` flags come from this set (part E). `issue_type` also tells the issue creation
    #: to hand over the binding's fields (`issue_fields`).
    #: No `close_reason` (Azure Boards has no reason field every process shares), no `assignee` (Graph, INTG-07), no
    #: `due_date`.
    capabilities = frozenset({'reopen', 'labels', 'area_path', 'issue_type', 'priority', 'remote_link', 'read_back',
                              'marker_lookup', 'batch_read'})

    #: Requests this adapter has sent (every `_call` that got as far as the network); the poll's batch read says how
    #: many one call took by the difference.
    _request_count = 0

    def __init__(self, settings_service=None, *, connection=None, http=None, unavailable=None, secret=_UNSET,
                 state_names=None):
        """Built from a saved connection (`registry.get_tracker` with its id, `get_tracker_for`), or -- the INTG-02
        shape, for the links without a saved connection -- from `settings_service`, which gives the legacy
        `AZURE_DEVOPS_TOKEN`. `http` is a ready client (tests, validation; its owner closes it); otherwise each call
        makes its own from the connection. `unavailable`, a `TrackerFailure`, is an adapter that answers every call
        with it and calls nobody. `secret` is the stored secret when the caller already read it. `state_names` (a
        dict, or a function of the project and the work item type giving one) replaces the binding's state names."""
        self._settings = settings_service
        self._unavailable = unavailable
        self._http = http
        self._connection = connection
        self._state_names = state_names
        #: The Project whose binding's state names this adapter reads (SEC-082b L10); set by `scope_to_project`.
        self.policy_project_id = None
        self._states_cache = {}
        self._searches = 0
        self._retry_after = None
        self._legacy_mode = unavailable is None and (connection is None or bool(getattr(connection, 'legacy', False)))
        if self._legacy_mode and settings_service is None:
            from services.settings_service import SettingsService
            self._settings = SettingsService()
        if secret is _UNSET:
            def read_secret():
                if self._legacy_mode:
                    return self._legacy_token()
                from services.integrations.connections import secret_of
                return secret_of(self._connection, self._settings)
        else:
            def read_secret():
                return secret
        # A closure, so the secret is no attribute of this object (`vars()` of an adapter shows none).
        self._read_secret = read_secret

    def __repr__(self):
        if self._legacy_mode:
            return '<AzureDevOpsTrackerService legacy>'
        return f"<AzureDevOpsTrackerService {getattr(self._connection, 'key', None) or 'unavailable'}>"

    # -- identity ---------------------------------------------------------------------------------------------------

    @property
    def connection(self):
        return self._connection

    @property
    def connection_id(self):
        """The saved connection's id, for `issue_link.connection_id`; None for the legacy token."""
        if self._legacy_mode or self._connection is None:
            return None
        value = getattr(self._connection, 'id', None)
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    @property
    def connection_key(self):
        from services.issue_tracker.registry import adapter_connection_key
        return adapter_connection_key('azure_devops', self._connection, self.connection_id)

    @property
    def legacy(self):
        return self._legacy_mode

    @property
    def web_url(self):
        return str(getattr(self._connection, 'web_url', '') or '').rstrip('/')

    @property
    def organization(self):
        """The organization (Services) or collection (Server) the connection's address names: its last segment."""
        segments = [segment for segment in urlsplit(self.web_url).path.split('/') if segment]
        return unquote(segments[-1]) if segments else ''

    @property
    def api_version(self):
        if self._legacy_mode or self._connection is None:
            return LEGACY_API_VERSION
        from services.integrations.azure_devops_auth import api_version_of
        return api_version_of(self._connection)

    def _legacy_token(self):
        value = self._settings.get('AZURE_DEVOPS_TOKEN', '') if self._settings is not None else ''
        return value.strip() if isinstance(value, str) else ''

    def is_configured(self):
        if self._unavailable is not None:
            return False
        if self._legacy_mode:
            return bool(self._legacy_token())
        if self._connection is None:
            return False
        if self._http is not None and not self._entra:
            return True         # a ready client carries its own credential (validation, tests)
        return bool(self._read_secret())

    @property
    def _entra(self):
        from services.integrations.azure_devops_auth import is_entra
        return is_entra(self._connection)

    def take_retry_after(self):
        """The longest `Retry-After` a successful answer carried since the last call (seconds), or None; cleared."""
        value, self._retry_after = self._retry_after, None
        return value

    @staticmethod
    def embed_marker(description, marker):
        """The marker is the body's last line; the HTML writer makes it the last `<code>` (Azure DevOps may drop an
        HTML comment)."""
        return f"{(description or '').rstrip()}\n\n{marker}"

    @staticmethod
    def tags_value(labels):
        """`System.Tags`: the labels joined by `; `, each once (case aside), a `;` or `,` inside one folded to a
        space (they separate tags), at most `TAG_MAX_LEN` characters each; None for none."""
        seen, tags = set(), []
        for label in labels or []:
            tag = ' '.join(_TAG_SEPARATORS.sub(' ', str(label or '')).split())[:TAG_MAX_LEN]
            if tag and tag.casefold() not in seen:
                seen.add(tag.casefold())
                tags.append(tag)
        return '; '.join(tags) or None

    # -- targets ----------------------------------------------------------------------------------------------------

    def _target(self, project_ref):
        """(organization, project) of `project_ref`; `_Unavailable` with a `rejected` failure for one this adapter
        does not serve. The legacy path reads `org/project` (a bare name is both, as before)."""
        ref = str(project_ref or '').strip().strip('/')
        if self._legacy_mode:
            parts = ref.split('/', 1)
            org, project = (parts[0], parts[1]) if len(parts) == 2 else (ref, ref)
        elif '/' in ref:
            org, project = ref.split('/', 1)
            if org.casefold() != self.organization.casefold():
                raise _Unavailable(TrackerFailure(
                    f'{project_ref} is not a project of the Azure DevOps organization this connection reaches.',
                    error_class=REJECTED))
        else:
            org, project = self.organization, ref
        # SEC-082b I4: `.` and `..` would normalise away in the request path (`/./_apis/...` is the organization's).
        if (not project or '/' in project or '\\' in project or _CONTROL.search(project) or _CONTROL.search(org)
                or set(project) == {'.'} or set(org) == {'.'}):
            raise _Unavailable(TrackerFailure(f'{project_ref} is not an Azure DevOps project.', error_class=REJECTED))
        return org, project

    def _project_key(self, project_ref):
        try:
            return self._target(project_ref)[1].casefold()
        except _Unavailable:
            return None

    # -- sending ----------------------------------------------------------------------------------------------------

    def _note_answer(self, headers):
        """A successful answer's `Retry-After` is kept for the delivery (Services sends one when it delays a caller
        [A6]); its TSTU headers go to the debug log."""
        from services.integrations.http import header_value
        seconds = parse_retry_after(header_value(headers, 'Retry-After'))
        if seconds:
            self._retry_after = max(self._retry_after or 0, seconds)
        remaining = header_value(headers, 'X-RateLimit-Remaining')
        if remaining is not None:
            logger.debug('Azure DevOps TSTU: %s of %s left (%s).', remaining,
                         header_value(headers, 'X-RateLimit-Limit'), header_value(headers, 'X-RateLimit-Resource'))

    @staticmethod
    def _not_configured():
        return not_configured("No Azure DevOps credential is set for work items: turn Issues on for an Azure DevOps "
                              "connection in Integrations › Connections, or set AZURE_DEVOPS_TOKEN.")

    @contextmanager
    def _client(self):
        """(client, the request headers that carry an Entra token, those tokens, the secret) for one call."""
        connection = self._connection
        if connection is None:
            raise _Unavailable(self._not_configured())
        from services.integrations import azure_devops_auth as auth
        if self._http is not None and not auth.is_entra(connection):
            try:
                secret = self._read_secret()      # only to mask it out of the log
            except Exception:
                secret = None
            yield self._http, {}, (), secret
            return
        secret = self._read_secret()
        if not secret:
            raise _Unavailable(self._not_configured())
        try:
            headers = auth.headers_for(connection, secret)
        except auth.EntraTokenError as exc:
            raise _Unavailable(exc.failure) from None
        tokens = tuple(value.split(' ', 1)[-1] for value in headers.values())
        if self._http is not None:
            yield self._http, headers, tokens, secret
            return
        try:
            http = auth.application_http(connection, secret, retries=0)
        except ValueError as exc:
            raise _Unavailable(not_configured(f'The Azure DevOps connection cannot be used: {exc}.')) from None
        try:
            yield http, headers, tokens, secret
        finally:
            http.close()

    def _call(self, method, project_ref, tail, log_tag, *, params=None, json=None, patch=False, api_version=None,
              org_level=False):
        """One call: an `_Answer`. `tail` is the path after the project (`_apis/wit/...`), or after the organization
        with `org_level`; `api-version` is added (`api_version`, else the connection's)."""
        if self._unavailable is not None:
            return _Answer(failure=self._unavailable)
        if tail is None:
            return _Answer(failure=TrackerFailure('That is not an Azure DevOps work item id.', error_class=REJECTED))
        try:
            org, project = self._target(project_ref)
        except _Unavailable as exc:
            return _Answer(failure=exc.failure)
        query = dict(params or {})
        query['api-version'] = api_version or self.api_version
        self._request_count += 1
        if self._legacy_mode:
            scope = f'{ADO_API}/{quote(org, safe="")}' + ('' if org_level else f'/{quote(project, safe="")}')
            url = f'{scope}/{tail}?{urllib.parse.urlencode(query, safe="$")}'
            return self._legacy_answer(method, url, json, patch, log_tag, project_ref)
        path = f'/{tail}' if org_level else f'/{quote(project, safe="")}/{tail}'
        return self._saved_answer(method, path, query, json, patch, log_tag, project_ref)

    def _saved_answer(self, method, path, query, json, patch, log_tag, project_ref):
        from services.integrations.http import IntegrationRequestError
        try:
            with self._client() as (http, auth_headers, tokens, secret):
                headers = {'Accept': 'application/json'}
                if patch:
                    headers['Content-Type'] = PATCH_CONTENT_TYPE
                headers.update(auth_headers)
                response = http.request(method, path, params=query, json=json, headers=headers)
                try:
                    status = response.status_code
                    response_headers = getattr(response, 'headers', None)
                    text = response.text or ''
                    try:
                        body = response.json() if response.content else None
                    except ValueError:
                        body = None
                finally:
                    response.close()
                if 200 <= status < 300 and not self._sign_in_page(response_headers, text):
                    self._note_answer(response_headers)
                    return _Answer(status, body, response_headers, text=text)
                failure = self._failure(log_tag, status, text, response_headers, project_ref,
                                        lambda value: self._redact(value, secret, tokens))
                return _Answer(status, body, response_headers, failure, text=text)
        except IntegrationRequestError as exc:
            return _Answer(failure=exc.failure)
        except _Unavailable as exc:
            return _Answer(failure=exc.failure)

    @staticmethod
    def _redact(text, secret, tokens=()):
        from services.integrations import azure_devops_auth
        return azure_devops_auth.redact(text, secret, tokens)

    @staticmethod
    def _sign_in_page(headers, text):
        from services.integrations.http import header_value
        media = str(header_value(headers, 'Content-Type') or '').split(';')[0].strip().lower()
        return media == 'text/html' or bool(_HTML.match(text or ''))

    @classmethod
    def _failure(cls, log_tag, status, text, headers, project_ref, redact=None):
        """The fixed sentence and its reference (SEC-10): Azure DevOps' answer goes to the log under that reference,
        every credential masked. A redirect or a sign-in page is `auth` (the credential was not taken); a `TF400733`
        refusal is a rate limit."""
        from services.integrations.http import header_value, provider_failure
        from services.issue_tracker.base import logger as base_logger
        failure = provider_failure('Azure DevOps', log_tag, status, text, project_ref, headers, log=base_logger,
                                   redact=redact)
        if 300 <= status < 400 or (status < 300 and cls._sign_in_page(headers, text)):
            match = _REFERENCE.search(str(failure))
            return TrackerFailure(f"Azure DevOps answered with a sign-in page: the credential was not accepted "
                                  f"({match.group(0) if match else 'no reference'}).", status=status,
                                  error_class=AUTH)
        if status != 429 and status >= 400 and _THROTTLED.search(text or ''):
            retry_after = parse_retry_after(header_value(headers, 'Retry-After'))
            return TrackerFailure(str(failure), status=status, error_class=RATE_LIMITED,
                                  retry_after=retry_after or THROTTLE_RETRY_AFTER)
        return failure

    # -- the legacy AZURE_DEVOPS_TOKEN path --------------------------------------------------------------------------

    def _headers(self, patch=False):
        token = self._legacy_token()
        credential = base64.b64encode(f':{token}'.encode()).decode()
        return {'Authorization': f'Basic {credential}',
                'Content-Type': PATCH_CONTENT_TYPE if patch else 'application/json',
                'Accept': 'application/json'}

    def _send(self, method, url, data=None, patch=False):
        """The legacy request, as before INTG-05 part D: (status, body, headers); status None and the exception as
        body when Azure DevOps could not be reached. No redirect is followed (the credential would go with it)."""
        body = jsonlib.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, headers=self._headers(patch=patch), method=method)
        try:
            with no_redirect.urlopen(req, timeout=LEGACY_TIMEOUT) as resp:
                raw = no_redirect.read_answer(resp)
                return resp.status, jsonlib.loads(raw) if raw else {}, getattr(resp, 'headers', None)
        except urllib.error.HTTPError as e:
            try:
                err = jsonlib.loads(no_redirect.read_refusal(e))
            except Exception:
                err = {'message': str(e)}
            return e.code, err, e.headers
        except (urllib.error.URLError, OSError, ValueError) as e:
            return None, e, None

    def _legacy_answer(self, method, url, json, patch, log_tag, project_ref):
        if not self._legacy_token():
            return _Answer(failure=self._not_configured())
        status, body, headers = self._send(method, url, json, patch=patch)
        if isinstance(body, no_redirect.RedirectRefused):
            return _Answer(body.status, None, None, no_redirect.redirect_failure('Azure DevOps', body))
        if status is None:
            return _Answer(failure=request_failed('Azure DevOps', log_tag, body))
        if 200 <= status < 300:
            self._note_answer(headers)
            return _Answer(status, body, headers)
        failure = provider_error('Azure DevOps', log_tag, status, body, project_ref, headers=headers)
        text = jsonlib.dumps(body) if isinstance(body, (dict, list)) else str(body)
        if status != 429 and _THROTTLED.search(text):
            failure = TrackerFailure(str(failure), status=status, error_class=RATE_LIMITED,
                                     retry_after=failure.retry_after or THROTTLE_RETRY_AFTER)
        return _Answer(status, body, headers, failure, text=text)

    # -- reading the project (validation) ---------------------------------------------------------------------------

    def read_project(self, project_ref):
        """`GET _apis/projects/{project}`: an `_Answer`. Read only."""
        try:
            _org, project = self._target(project_ref)
        except _Unavailable as exc:
            return _Answer(failure=exc.failure)
        return self._call('GET', project_ref, f'_apis/projects/{quote(project, safe="")}', _LOG_TAG_PROJECT,
                          org_level=True)

    def target_exists(self, project_ref):
        if self._unavailable is not None:
            return None
        answer = self.read_project(project_ref)
        if answer.status == 200:
            return True
        if answer.status == 404:
            return False
        return None

    def work_item_types(self, project_ref):
        """The project's enabled work item type names: (list, None), or (None, the failing `_Answer`)."""
        answer = self._call('GET', project_ref, '_apis/wit/workitemtypes', _LOG_TAG_TYPES)
        if not answer.ok:
            return None, answer
        body = answer.body if isinstance(answer.body, dict) else {}
        return [str(item['name']) for item in body.get('value') or []
                if isinstance(item, dict) and item.get('name') and not item.get('isDisabled')], None

    def type_states(self, project_ref, work_item_type, *, fresh=False):
        """[(name, category)] of a work item type's states, cached for this adapter: (list, None), or (None, the
        failing `_Answer`). `fresh` reads them again."""
        key = (self._project_key(project_ref), str(work_item_type).casefold())
        if not fresh and key in self._states_cache:
            return self._states_cache[key], None
        answer = self._call('GET', project_ref,
                            f'_apis/wit/workitemtypes/{quote(str(work_item_type), safe="")}/states', _LOG_TAG_TYPES)
        if not answer.ok:
            return None, answer
        body = answer.body if isinstance(answer.body, dict) else {}
        states = [(str(item['name']), str(item.get('category') or '')) for item in body.get('value') or []
                  if isinstance(item, dict) and item.get('name')]
        self._states_cache[key] = states
        return states, None

    def _shared_states_key(self, project_ref, work_item_type):
        """(cache, key) for a saved connection's type states, or (None, None): the legacy token has no connection
        id, and an unusable project has no key."""
        project = self._project_key(project_ref)
        connection_id = self.connection_id
        cache = _shared_cache()
        if cache is None or connection_id is None or project is None:
            return None, None
        try:
            generation = _generation(cache, connection_id)
        except Exception as exc:
            logger.debug('Azure DevOps state cache: not read for connection %s: %s', connection_id, exc)
            return None, None
        return cache, (f'{_STATES_CACHE_PREFIX}:{connection_id}:{generation}:{quote(project, safe="")}:'
                       f'{quote(str(work_item_type).casefold(), safe="")}')

    def _shared_states(self, project_ref, work_item_type):
        """[(name, category)] of the type from the shared cache, or None."""
        cache, key = self._shared_states_key(project_ref, work_item_type)
        if cache is None:
            return None
        try:
            found = cache.get(key)
        except Exception as exc:
            logger.debug('Azure DevOps state cache: not read for connection %s: %s', self.connection_id, exc)
            return None
        if not isinstance(found, list):
            return None
        try:
            return [(str(name), str(category)) for name, category in found]
        except (TypeError, ValueError):
            return None

    def _remember_states(self, project_ref, work_item_type):
        """Keep the states this adapter just read for the type in the shared cache, for an hour."""
        states = self._states_cache.get((self._project_key(project_ref), str(work_item_type).casefold()))
        cache, key = self._shared_states_key(project_ref, work_item_type)
        if cache is None or states is None:
            return
        try:
            cache.set(key, [list(item) for item in states], timeout=STATES_CACHE_SECONDS)
        except Exception as exc:  # pragma: no cover - a cache outage only costs the read next time
            logger.debug('Azure DevOps state cache: not written for connection %s: %s', self.connection_id, exc)

    # -- work items -------------------------------------------------------------------------------------------------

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
        from services.issue_tracker import render
        body = (issue_fields or {}).get('body')
        if isinstance(body, render.IssueBody):
            return body.to_html()
        text, marker = render.split_marker(description)
        return render.markdown_to_html(text, link_prefix=self._link_prefix(issue_fields), marker=marker)

    @staticmethod
    def _hyperlink(extra):
        """The `Hyperlink` relation back to the finding's page [A4], or None without an absolute page address."""
        url = str((extra or {}).get('finding_url') or '')
        if not re.match(r'^https?://[^/\s]+', url, re.IGNORECASE):
            return None
        site = str(extra.get('site_name') or 'Security dashboard')
        return {'rel': 'Hyperlink', 'url': url,
                'attributes': {'comment': f"{site} finding #{extra.get('finding_id')}"}}

    def create_operations(self, title, description, labels=None, issue_fields=None, *, validation=False):
        """The JSON patch a create sends; with `validation`, what `validateOnly` checks (no body, no relation)."""
        extra = dict(issue_fields or {})

        def add(field, value):
            return {'op': 'add', 'path': f'/fields/{field}', 'value': value}
        ops = [add('System.Title', (' '.join(str(title or '').split()) or 'Finding')[:TITLE_MAX_LEN])]
        if not validation:
            ops.append(add('System.Description', self._description(description, extra)))
        tags = self.tags_value(labels)
        if tags:
            ops.append(add('System.Tags', tags))
        if extra.get('area_path'):
            ops.append(add('System.AreaPath', str(extra['area_path'])))
        if extra.get('iteration_path'):
            ops.append(add('System.IterationPath', str(extra['iteration_path'])))
        priority = priority_for(extra.get('severity'))
        if priority is not None and extra.get('send_priority', True):
            ops.append(add(PRIORITY_FIELD, priority))
        relation = None if validation else self._hyperlink(extra)
        if relation is not None:
            ops.append({'op': 'add', 'path': '/relations/-', 'value': relation})
        return ops

    @staticmethod
    def _type_path(work_item_type):
        return f"_apis/wit/workitems/${quote(str(work_item_type), safe='')}"

    def validate_create(self, project_ref, work_item_type, labels=None, issue_fields=None):
        """`POST workitems/${type}?validateOnly=true` with the binding's fields: an `_Answer`. Nothing is created."""
        ops = self.create_operations('Validation by the security dashboard', '', labels, issue_fields,
                                     validation=True)
        return self._call('POST', project_ref, self._type_path(work_item_type), _LOG_TAG_VALIDATE,
                          params={'validateOnly': 'true'}, json=ops, patch=True)

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None,
                     start_date=None, due_date=None, issue_fields=None):
        """Create the work item (see the module docstring). `issue_fields` is what the issue creation hands over: the
        binding's `issue_type`, `area_path`, `iteration_path` and `send_priority`, and the finding's `finding_id`,
        `finding_url`, `severity`, `site_name`, `dashboard_url` and `body` (an `IssueBody`). The assignee is not set
        (no Graph lookup); the dates are not sent (no due date on Azure Boards here)."""
        if self._unavailable is not None:
            return False, {'error': self._unavailable}
        extra = dict(issue_fields or {})
        work_item_type = extra.get('issue_type') or LEGACY_WORK_ITEM_TYPE
        ops = self.create_operations(title, description, labels, extra)
        answer = self._call('POST', project_ref, self._type_path(work_item_type), _LOG_TAG_CREATE, json=ops,
                            patch=True)
        result = answer.body if isinstance(answer.body, dict) else None
        if answer.ok and result is not None and result.get('id'):
            number = str(result['id'])
            return True, {
                'number': number,
                'url': self.build_issue_url(project_ref, number),
                'issue_id': number,     # a work item id is stable across the organization (R12)
                'raw': result,
            }
        failure = answer.failure or TrackerFailure(
            f'Azure DevOps answered HTTP {answer.status}, but not with a work item.', status=answer.status,
            error_class=REJECTED)
        return False, {'error': failure}

    @staticmethod
    def _item_path(issue_number):
        number = str(issue_number or '').strip()
        return f'_apis/wit/workitems/{number}' if number.isdigit() else None

    def _read_item(self, project_ref, issue_number, log_tag=_LOG_TAG_READ, *, detail=False):
        """(True, {'state', 'type'}) or (False, failure); with `detail` also the work item's `reason` and the date its
        state last changed (`changed`), the fields the poll's batch read gives its `detail` and `changed_at`."""
        names = 'System.State,System.WorkItemType'
        if detail:
            names += f',System.Reason,{STATE_CHANGE_FIELD}'
        answer = self._call('GET', project_ref, self._item_path(issue_number), log_tag, params={'fields': names})
        if answer.status != 200 or answer.failure is not None:
            return False, answer.failure
        fields = (answer.body.get('fields') or {}) if isinstance(answer.body, dict) else {}
        item = {'state': str(fields.get('System.State') or ''),
                'type': str(fields.get('System.WorkItemType') or '')}
        if detail:
            item['reason'] = str(fields.get('System.Reason') or '').strip()
            item['changed'] = fields.get(STATE_CHANGE_FIELD) or None
        return True, item

    @staticmethod
    def _state_dict(closed, state, reason, changed):
        """The poll's state dict, as the batch read and the single read both give it: `detail` is the state with its
        reason (`Closed (Fixed)`), `changed_at` the date the state last changed."""
        state = str(state or '').strip()
        return {'state': 'closed' if closed else 'opened',
                'detail': f'{state} ({reason})' if reason else state,
                'changed_at': changed or None,
                'moved_to': None}

    def _set_state(self, project_ref, issue_number, state, log_tag):
        return self._call('PATCH', project_ref, self._item_path(issue_number), log_tag,
                          json=[{'op': 'add', 'path': '/fields/System.State', 'value': state}], patch=True)

    def scope_to_project(self, project_id):
        """Read the state names from this Project's binding (the closing link's own Project)."""
        self.policy_project_id = project_id

    def _stored_names(self, project_ref, work_item_type):
        """The binding's state names for this connection and project (`state_names['azure_devops']`) when they are
        for `work_item_type`, else None: validation wrote them for the binding's type; another type reads its own."""
        found = None
        if self._state_names is not None:
            found = self._state_names(project_ref, work_item_type) if callable(self._state_names) \
                else self._state_names
        elif self.connection_id is not None:
            from flask import has_app_context
            if has_app_context():
                try:
                    from services.issue_binding_service import ado_state_names_for
                    found = ado_state_names_for(self.connection_id, project_ref, project_id=self.policy_project_id)
                except Exception as exc:
                    from utils.errors import log_internal_error
                    log_internal_error('ADO_STATE_NAMES', exc)
                    found = None
        if not isinstance(found, dict) or str(found.get('type') or '').casefold() != work_item_type.casefold():
            return None
        if not found.get('close') or not isinstance(found.get('closed'), list):
            return None
        return found

    def _names(self, project_ref, work_item_type, *, fresh=False):
        """(names, None) or (None, failure): the binding's when they are for this type (unless `fresh`), else the
        ones the type's states give."""
        if not fresh:
            stored = self._stored_names(project_ref, work_item_type)
            if stored is not None:
                return stored, None
        states, failed = self.type_states(project_ref, work_item_type, fresh=fresh)
        if failed is not None:
            return None, failed.failure
        return state_names_of(states), None

    @staticmethod
    def _already_there(goal, item, names):
        """Whether the work item is where `goal` would take it: a `done` state (`Completed` or `Removed`) for a close,
        none of the `closed` states for a reopen. A `Resolved` work item reads as closed, but a close still moves it
        on. Names without `done` (an older binding's) count the close state alone."""
        state = item['state'].casefold()
        if goal == 'close':
            done = names.get('done')
            done = done if isinstance(done, list) else [names.get('close')]
            return state in {str(name or '').casefold() for name in done if name}
        return state not in {str(name).casefold() for name in names.get('closed') or []}

    def _move(self, goal, project_ref, issue_number):
        """Close (`goal` 'close') or reopen through the state names (D9): (ok, failure)."""
        if self._unavailable is not None:
            return False, self._unavailable
        log_tag = _LOG_TAG_CLOSE if goal == 'close' else _LOG_TAG_REOPEN
        if self._legacy_mode:
            return self._legacy_move(goal, project_ref, issue_number, log_tag)
        ok, item = self._read_item(project_ref, issue_number, log_tag)
        if not ok:
            return False, item
        names, failure = self._names(project_ref, item['type'])
        if failure is not None:
            return False, failure
        if self._already_there(goal, item, names):
            return True, ''
        tried, last = set(), None
        for fresh in (False, True):
            if fresh:
                names, failure = self._names(project_ref, item['type'], fresh=True)
                if failure is not None:
                    return False, failure
            target = names.get(goal)
            if not target:
                return False, TrackerFailure(
                    f"The work item type {item['type']} has no state to {goal} into.", error_class=REJECTED)
            if target in tried:
                break
            tried.add(target)
            answer = self._set_state(project_ref, issue_number, target, log_tag)
            if answer.ok:
                return True, ''
            last = answer.failure
            if answer.status != 400:
                return False, last
        return False, TrackerFailure(str(last), status=400, error_class=REJECTED)

    def _legacy_move(self, goal, project_ref, issue_number, log_tag):
        """The legacy path (D9): close writes `Resolved`, as before; reopen tries `New`, and a refusal is
        `unsupported` (the process has no such state: reopen by hand)."""
        if self._item_path(issue_number) is None:
            return False, TrackerFailure(f'{issue_number} is not an Azure DevOps work item id.', error_class=REJECTED)
        target = LEGACY_CLOSE_STATE if goal == 'close' else LEGACY_REOPEN_STATE
        answer = self._set_state(project_ref, issue_number, target, log_tag)
        if answer.ok:
            return True, ''
        if goal == 'reopen' and answer.status == 400:
            return False, unsupported(
                f"Azure DevOps refused the state {LEGACY_REOPEN_STATE} for this work item: reopen it by hand, or bind "
                f"the project to an Azure DevOps connection.")
        return False, answer.failure

    def close_issue(self, project_ref, issue_number, reason=None):
        """Into the type's first `Completed` state (D9); `reason` is not used (no `close_reason`)."""
        return self._move('close', project_ref, issue_number)

    def reopen_issue(self, project_ref, issue_number):
        """Into the type's first `Proposed` state, else its first `InProgress` (D9)."""
        return self._move('reopen', project_ref, issue_number)

    def get_issue_state(self, project_ref, issue_number):
        """Closed when the state is in a closed category (`Resolved`, `Completed`, `Removed`), whatever the process
        names it; the legacy path keeps its fixed names (`CLOSED_STATES`). The answer carries the same fields as the
        poll's batch read (`state`, `detail`, `changed_at`, `moved_to`)."""
        if self._unavailable is not None:
            return False, self._unavailable
        ok, item = self._read_item(project_ref, issue_number, detail=True)
        if not ok:
            return False, item
        if self._legacy_mode:
            closed = item['state'].strip().lower() in CLOSED_STATES
        else:
            names, failure = self._names(project_ref, item['type'])
            if failure is not None:
                return False, failure
            closed = item['state'].casefold() in {name.casefold() for name in names.get('closed') or []}
        return True, self._state_dict(closed, item['state'], item['reason'], item['changed'])

    # -- the poll's batch read (INTG-09 part A2) -----------------------------------------------------------------------

    def _batch_names(self, project_ref, work_item_type, names_by_type, budget_left):
        """(names, None), (None, None) when they cannot be had within the budget or the type has none, or (None,
        failure) when reading them failed in a way that concerns the whole connection. The binding's names and the
        ones read earlier by this adapter or an hour ago by any pod (`app.config['CACHE']`) cost no request; a type's
        states are otherwise read once per type and run, and kept for the next hour."""
        key = work_item_type.casefold()
        if key in names_by_type:
            return names_by_type[key], None
        names = self._stored_names(project_ref, work_item_type)
        if names is None:
            cached = self._states_cache.get((self._project_key(project_ref), key))
            names = state_names_of(cached) if cached is not None else None
        if names is None:
            # The shared cache (an hour, every pod): a hit costs no request.
            shared = self._shared_states(project_ref, work_item_type)
            if shared is not None:
                self._states_cache[(self._project_key(project_ref), key)] = shared
                names = state_names_of(shared)
        if names is None:
            if budget_left() < 1:
                return None, None
            names, failure = self._names(project_ref, work_item_type)
            if failure is not None:
                from services.issue_tracker.errors import TRACKER_WIDE, error_class_of
                return None, (failure if error_class_of(failure) in TRACKER_WIDE else None)
            self._remember_states(project_ref, work_item_type)
        names_by_type[key] = names
        return names, None

    def get_issue_states(self, project_ref, numbers, *, max_requests=None):
        """The states of up to many work items in as few requests as Azure DevOps allows (INTG-09 part A2,
        `batch_read`): `POST _apis/wit/workitemsbatch`, organization-level, 200 ids a request, `errorPolicy: Omit` (a
        deleted or unreadable work item is a `null`, left out of the answer for the poll's single read to settle). The
        closed rule is `get_issue_state`'s: the state's category in the type's states (`Resolved`, `Completed`,
        `Removed`), the binding's names first, else one read of the type's states per type (counted as requests); the
        legacy token keeps its fixed names. `detail` is the state with its reason (`Closed (Fixed)`), `changed_at` the
        state-change date. Only ids made of ASCII digits are sent. Returns (True, {id: state dict}) or (False,
        failure) on the first request that failed in a way that concerns the connection; `last_batch_requests` says how
        many requests were made, `max_requests` bounds them."""
        self.last_batch_requests = 0
        if self._unavailable is not None:
            return False, self._unavailable
        before = self._request_count

        def used():
            return self._request_count - before

        def budget_left():
            return (max_requests - used()) if max_requests is not None else 1

        try:
            ids = []
            for number in numbers:
                text = number.strip() if isinstance(number, str) else ''
                if text and _WORK_ITEM_ID.fullmatch(text) and int(text) not in ids:
                    ids.append(int(text))
            states, names_by_type = {}, {}
            for start in range(0, len(ids), BATCH_SIZE):
                chunk = ids[start:start + BATCH_SIZE]
                if budget_left() < 1:
                    break
                answer = self._call('POST', project_ref, '_apis/wit/workitemsbatch', _LOG_TAG_BATCH, org_level=True,
                                    json={'ids': chunk, 'fields': list(BATCH_FIELDS), 'errorPolicy': 'Omit'})
                if answer.status != 200 or answer.failure is not None:
                    return False, answer.failure or TrackerFailure(
                        f'Azure DevOps answered HTTP {answer.status}, but not with work items.',
                        status=answer.status, error_class=REJECTED)
                body = answer.body if isinstance(answer.body, dict) else {}
                asked = set(chunk)
                for item in body.get('value') if isinstance(body.get('value'), list) else []:
                    item_id = str(item.get('id', '')) if isinstance(item, dict) else ''
                    if not _WORK_ITEM_ID.fullmatch(item_id) or int(item_id) not in asked:
                        continue
                    fields = item.get('fields') if isinstance(item.get('fields'), dict) else {}
                    state = str(fields.get('System.State') or '').strip()
                    work_item_type = str(fields.get('System.WorkItemType') or '').strip()
                    if not state:
                        continue
                    if self._legacy_mode:
                        closed = state.lower() in CLOSED_STATES
                    else:
                        if not work_item_type:
                            continue
                        names, failure = self._batch_names(project_ref, work_item_type, names_by_type, budget_left)
                        if failure is not None:
                            return False, failure
                        if names is None:
                            continue
                        closed = state.casefold() in {str(name).casefold() for name in names.get('closed') or []}
                    states[item_id] = self._state_dict(closed, state, str(fields.get('System.Reason') or '').strip(),
                                                        fields.get(STATE_CHANGE_FIELD))
            return True, states
        finally:
            self.last_batch_requests = used()

    def add_comment(self, project_ref, issue_number, body):
        """`POST workitems/{id}/comments` (D10): HTML, through `7.1-preview.4` with `format=html` (an older Server:
        `<version>-preview.3`)."""
        if self._unavailable is not None:
            return False, self._unavailable
        path = self._item_path(issue_number)
        from services.issue_tracker import render
        version = self.api_version
        params = {'format': 'html'} if version == '7.1' else None
        answer = self._call('POST', project_ref, f'{path}/comments' if path else None, _LOG_TAG_COMMENT,
                            params=params, api_version=comments_api_version(version),
                            json={'text': render.markdown_to_html(body, link_prefix=self._link_prefix())})
        if answer.ok:
            return True, ''
        return False, answer.failure

    def get_user_by_email(self, email):
        return None  # Not reliably available without a Graph lookup (INTG-07)

    def build_issue_url(self, project_ref, issue_number):
        try:
            org, project = self._target(project_ref)
        except _Unavailable:
            org, project = self.organization, str(project_ref or '')
        base = f'{ADO_API}/{org}' if self._legacy_mode else self.web_url
        return f'{base}/{quote(project)}/_workitems/edit/{issue_number}'

    # -- recovery ---------------------------------------------------------------------------------------------------

    def find_issues_by_marker(self, project_ref, marker, created_after=None):
        """The work items of `project_ref` whose description carries `marker` as a whole token, oldest first (D15).
        WIQL `CONTAINS WORDS`, then the hits' descriptions; when nothing is found and `created_after` is given, the
        project's work items created since then are read once (the index may not have the fresh one yet, and a
        released claim would open a second one). At most `MARKER_SEARCH_PER_RUN` searches per adapter."""
        if self._unavailable is not None:
            return False, str(self._unavailable)
        if not _MARKER.match(str(marker or '')):
            return False, 'The marker is not one Azure DevOps can be searched for.'
        exact = re.compile(re.escape(marker) + r'(?!\d)')
        ok, found = self._search(project_ref, f"[System.Description] CONTAINS WORDS '{marker}'", exact)
        if ok and not found and created_after is not None:
            since = created_after if created_after.tzinfo else created_after.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            minutes = min(max(int((now - since).total_seconds() // 60) + 2, 2), MARKER_LISTING_MAX_MINUTES)
            since = datetime.fromtimestamp(now.timestamp() - minutes * 60, timezone.utc)
            ok, found = self._search(project_ref,
                                     f"[System.CreatedDate] >= '{since.strftime('%Y-%m-%dT%H:%M:%SZ')}'", exact,
                                     time_precision=True)
        if not ok:
            return False, found
        return True, [{'number': str(item['id']), 'url': self.build_issue_url(project_ref, item['id']),
                       'issue_id': str(item['id']), 'raw': item} for item in found]

    def _search(self, project_ref, condition, exact, *, time_precision=False):
        """(True, the work items the query finds whose description matches `exact`, oldest first) or (False, a
        sentence)."""
        if self._searches >= MARKER_SEARCH_PER_RUN:
            return False, (f"Azure DevOps' work item search was used {MARKER_SEARCH_PER_RUN} times in this run; the "
                           f"claim is checked again in the next one.")
        self._searches += 1
        query = ('SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND '
                 f'{condition} ORDER BY [System.CreatedDate] ASC')
        params = {'$top': MARKER_SEARCH_TOP}
        if time_precision:
            params['timePrecision'] = 'true'
        answer = self._call('POST', project_ref, '_apis/wit/wiql', _LOG_TAG_SEARCH, params=params,
                            json={'query': query})
        if answer.status != 200 or answer.failure is not None:
            return False, str(answer.failure)
        body = answer.body if isinstance(answer.body, dict) else {}
        ids = [int(item['id']) for item in body.get('workItems') or []
               if isinstance(item, dict) and str(item.get('id', '')).isdigit()][:MARKER_SEARCH_TOP]
        if not ids:
            return True, []
        answer = self._call('GET', project_ref, '_apis/wit/workitems', _LOG_TAG_SEARCH,
                            params={'ids': ','.join(str(number) for number in ids),
                                    'fields': 'System.Description,System.CreatedDate'})
        if answer.status != 200 or answer.failure is not None:
            return False, str(answer.failure)
        body = answer.body if isinstance(answer.body, dict) else {}
        found = [item for item in body.get('value') or [] if isinstance(item, dict) and item.get('id')
                 and exact.search(str((item.get('fields') or {}).get('System.Description') or ''))]
        found.sort(key=lambda item: (str((item.get('fields') or {}).get('System.CreatedDate') or ''),
                                     int(item['id'])))
        return True, found
