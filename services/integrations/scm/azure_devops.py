"""services/integrations/scm/azure_devops.py -- Azure DevOps as a `ScmProvider` (INTG-07 part A, plan §3.1-§3.3,
§3.8).

One class for Azure DevOps Services (`https://dev.azure.com/<org>`) and Azure DevOps Server (a collection address):
the API address is the web address (D1), every request path starts with `_apis` or `<project>/_apis`
(`azure_devops_auth.base_path`) and names `api-version` as a query parameter (`azure_devops_auth.api_version_of`:
Services' `7.1`, a Server connection's own). Every request goes through an `IntegrationHttp` of the connection (its
address, its CA bundle, https only, no redirect followed, requests' own User-Agent), with `Accept: application/json`.

The credential (`azure_devops_auth`): a PAT connection's client sends it as Basic; an Entra connection's client has
none of its own and each request carries `Authorization: Bearer <access token>` (D4). The client secret and the
certificate's key never reach `IntegrationHttp`, a log line, an error sentence or a scan runner.

Rate limits (§3.8; code constants, not settings): requests of one connection are made one after another, at least
`MIN_INTERVAL_SECONDS` apart; a `Retry-After` on any answer, a 200 included (Services sends one when it delays a
caller [A11]), holds the connection's next request that long (D15); a 429 or a `TF400733` refusal puts the connection
in a cool-down (`Retry-After`, else `THROTTLE_COOLDOWN_SECONDS`) during which a call answers `rate_limited` without a
request. The TSTU headers (`X-RateLimit-*`) are reported by the connection test; Server sends none.

Part A implements the connection test (`test_connection`, steps in `info['steps']`: the Entra token, the projects, the
repositories), the address rule (`repository_path`: the connection's own organization or collection only, §3.3) and
the clone address. Part B is discovery: `list_repositories` is one organization-level request (`GET
_apis/git/repositories`: every project's repositories, no paging [A1], the project's visibility in each item) and
`get_repository` reads one repository by GUID (or by `project/_git/repo`). A repository's address is built from the
connection and percent-encoded, never read from `webUrl` or `remoteUrl` (§3.8). Part C reads refs (`resolve_ref`:
`commits/{sha}`, or `refs?filter=…&peelTags=true` with an exact name match, D9), the tree (`list_tree`: one
`items?recursionLevel=full`, D10) and files (`get_file`: `items?path=…` raw, cut at 1 MiB, D11), and gives a scan
runner its credential (`clone_credential`: a PAT connection's PAT, sent as Basic; an Entra connection's access token,
sent as a bearer header, `clone_auth_scheme`, D12). Part D lists the dependency update pull requests
(`list_dependency_updates`: `pullrequests?searchCriteria.status=active`, at most three pages per repository, no
`ETag`, the reserve and `Retry-After` rules above); a file's web address is `urls.file_url`'s.

INTG-14 part C3: a working test also says what the credential is (`info['detected']`, the dictionary
`services/integrations/scopes.py` documents): who it signs in as (`GET _apis/connectionData`) and, with Issues on, whether
the organization answers a work item read (`GET _apis/wit/fields`, its status only). Azure DevOps cannot say what a personal
access token may do [A5] and an Entra service principal has no scopes, so `scopes` stays None, "not reported", never
"none". It is information only (K41 a): no answer to those requests fails the test, nothing of it is stored, and neither the
credential nor Azure DevOps' own text reaches a log line (only the path and the status).
"""
import json
import logging
import re
import time
import uuid
from contextlib import contextmanager
from urllib.parse import quote, unquote, urlsplit

from services.integrations import azure_devops_auth as auth
from services.integrations import errors, providers
from services.integrations.errors import IntegrationFailure, IntegrationResult
from services.integrations.http import IntegrationRequestError, body_text, header_value
from services.integrations.providers import CLOUD
from services.integrations.scm import _common
from services.integrations.scm.base import (CLONE_AUTH_BASIC, CLONE_AUTH_BEARER, VISIBILITY_PRIVATE,
                                            VISIBILITY_PUBLIC, RepositoryInfo, ScmProvider, private_of)
from services.integrations.urls import normalise_host

logger = logging.getLogger(__name__)

# -- §3.8: code constants ----------------------------------------------------------------------------------------------

#: Extra attempts per request (3 in all; `http.MAX_ATTEMPTS_READ`).
RETRIES = auth.RETRIES
#: The least time between two requests of one connection.
MIN_INTERVAL_SECONDS = 0.2
#: The cool-down after a 429 or a `TF400733` refusal that names no time of its own.
THROTTLE_COOLDOWN_SECONDS = 60
#: Below this many TSTUs left, the loops of parts B-D stop and resume on their next run (interactive single requests
#: do not count against it).
TSTU_RESERVE = 20
DISCOVERY_MAX_REPOSITORIES = 5_000
#: sec-082b L5: the repository list is one answer for the whole organization or collection (about a kilobyte a
#: repository), so it may be read past `http.RESPONSE_MAX_BYTES`, up to this.
DISCOVERY_MAX_BYTES = 32 * 1024 * 1024
#: Part D (§3.7): pages of open pull requests read per repository (`$top=PER_PAGE`, `$skip` a multiple of it).
DEPENDENCY_PR_MAX_PAGES = 3

#: Part C (§3.5, D10, D11): a tree past this many files is cut here and says so; a tree answer past this many bytes is
#: not read at all (half a JSON body is no tree); a file read stops after this many bytes (AI review reads a part).
TREE_MAX_ENTRIES = 50_000
TREE_MAX_BYTES = 32 * 1024 * 1024
FILE_READ_MAX_BYTES = 1024 * 1024
#: `refs?$top=`: enough for every branch or tag that starts with an asked name; the exact name is picked from them.
REFS_PAGE_SIZE = 1000

TEST_LOG_TAG = 'AZURE_DEVOPS_CONNECTION_TEST'
DISCOVERY_LOG_TAG = 'AZURE_DEVOPS_DISCOVERY'
REF_LOG_TAG = 'AZURE_DEVOPS_REF'
TREE_LOG_TAG = 'AZURE_DEVOPS_TREE'
FILE_LOG_TAG = 'AZURE_DEVOPS_FILE'
CLONE_LOG_TAG = 'AZURE_DEVOPS_CLONE_TOKEN'
DEPENDENCY_LOG_TAG = 'AZURE_DEVOPS_DEPENDENCY_PRS'
#: Why a discovery listing stopped before the answer's end (`last_listing['stopped']`).
STOPPED_REPOSITORY_CAP = 'repository_cap'
ACCEPT_JSON = {'Accept': 'application/json'}
#: A file's bytes as they are (`items?path=`), not Azure DevOps' JSON description of the item [A6].
ACCEPT_RAW = {'Accept': 'application/octet-stream'}

#: Part D (plan §3.7): a pull request is a dependency update when its source branch starts with one of these (Renovate's
#: branch prefix; Dependabot security updates' [A22][A23]) -- the value is the bot -- or its author's name says
#: Renovate or Dependabot (on Azure DevOps Renovate opens its pull requests as the user whose PAT it runs with), or it
#: carries one of the labels, or its title starts as Renovate's do.
DEPENDENCY_BRANCH_PREFIXES = {'refs/heads/renovate/': 'renovate', 'refs/heads/dependabot/': 'dependabot'}
DEPENDENCY_AUTHOR_WORDS = ('renovate', 'dependabot')
DEPENDENCY_LABELS = frozenset({'dependencies', 'renovate'})

#: The connection test's steps (`IntegrationResult.info['steps'][n]['key']`); the page names them (part A2).
STEP_ENTRA_TOKEN = 'entra_token'
STEP_PROJECTS = 'projects'
STEP_REPOSITORIES = 'repositories'

#: INTG-14 part C3: the two requests that say what the credential is (organization level; the connection's own client
#: and `api-version`). `connectionData` is a preview resource on Services: a 400 is asked again with `-preview`.
CONNECTION_DATA_PATH = 'connectionData'
WIT_FIELDS_PATH = 'wit/fields'
DETECTION_LOG_TAG = 'AZURE_DEVOPS_TOKEN_DETECTION'
LOGIN_MAX = 120

_THROTTLED = re.compile(r'\bTF400733\b')
_API_VERSION_REFUSED = re.compile(r'api-version|api version|VssVersionOutOfRange', re.IGNORECASE)
_HTML = re.compile(r'^\s*(?:<!doctype html|<html)', re.IGNORECASE)
_UNSET = object()
_GUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
_SHA = re.compile(r'[0-9a-f]{40}')
#: `_read`'s answer when no request could be made or none was answered.
_NO_ANSWER = object()
#: A dependency walk's answer for a repository it had to stop before.
_PAUSED = object()


# -- pacing, per connection, in this process ---------------------------------------------------------------------------

def reset_pacing(connection_key=None):
    """Forget the pacing, hold and cool-down of one connection (every connection when None)."""
    _common.reset_pacing(connection_key)


def reserve_reached(rate_limit):
    """Whether a loop should stop: Azure DevOps reported fewer than `TSTU_RESERVE` TSTUs left. False without a report
    (Server sends none)."""
    remaining = (rate_limit or {}).get('remaining')
    return remaining is not None and remaining < TSTU_RESERVE


class Pacer(_common.Pacer):
    """`MIN_INTERVAL_SECONDS` between requests; a `Retry-After` on any answer holds the next request (D15); a 429 or
    `TF400733` starts a cool-down."""

    def interval(self):
        return MIN_INTERVAL_SECONDS

    def note(self, response):
        """The cool-down's seconds when `response` is a throttling refusal; otherwise None, after holding the next
        request for a `Retry-After` the answer carries."""
        status = response.status_code
        headers = getattr(response, 'headers', None)
        retry_after = errors.parse_retry_after(header_value(headers, 'Retry-After'))
        throttled = status == 429
        if not throttled and status >= 400:
            try:
                throttled = bool(_THROTTLED.search(response.text or ''))
            except Exception:
                throttled = False
        if throttled:
            seconds = retry_after if retry_after else THROTTLE_COOLDOWN_SECONDS
            self.start_cooldown(seconds)
            return seconds
        if retry_after:
            self.hold(retry_after)
        return None


# -- addresses (§3.3) --------------------------------------------------------------------------------------------------

def _segments(path):
    """The decoded segments of a repository path, or None when one is empty, `.` or `..` (a `%2F` in a name stays in
    its segment: the path is split before it is decoded)."""
    raw = str(path or '').strip().strip('/')
    if raw.endswith('.git'):
        raw = raw[:-4]
    segments = [unquote(segment) for segment in raw.split('/')] if raw else []
    if not segments or any(segment in ('', '.', '..') for segment in segments):
        return None
    return segments


def _project_and_repository(rest):
    if len(rest) == 2 and rest[0] == '_git':
        return rest[1], rest[1]
    if len(rest) == 3 and rest[1] == '_git' and rest[0] != '_git':
        return rest[0], rest[2]
    return None


def repository_path(connection, path, host=None):
    """(project, repository) for a repository path on `host` (the connection's own host when None), or None.

    Only the connection's own organization or collection is read: on `dev.azure.com` the path's first segment is the
    organization (`{org}/{project}/_git/{repo}`, or `{org}/_git/{repo}` for a repository named after its project); on
    the organization's legacy host (`{org}.visualstudio.com`) the path has no organization and may start with
    `DefaultCollection`; on a Server the path starts with the collection address's own path
    (`tfs/{collection}/...`). Another organization or collection, a path without `_git`, or anything after the
    repository name (`.../pullrequests`), is None: no request goes to it (§3.9)."""
    segments = _segments(path)
    if segments is None:
        return None
    connection_host = normalise_host(getattr(connection, 'host', None))
    host = normalise_host(host) or connection_host
    if getattr(connection, 'edition', None) == CLOUD:
        organization = auth.organization_of(connection)
        if not organization:
            return None
        if host == providers.AZURE_DEVOPS_SERVICES_HOST:
            if segments[0].lower() != organization:
                return None
            rest = segments[1:]
        elif host == f'{organization}{providers.AZURE_DEVOPS_LEGACY_SUFFIX}':
            rest = segments[1:] if segments[0].lower() == 'defaultcollection' else segments
        else:
            return None
    else:
        if host != connection_host:
            return None
        prefix = [segment.lower() for segment in urlsplit(str(connection.web_url)).path.split('/') if segment]
        if not prefix or [segment.lower() for segment in segments[:len(prefix)]] != prefix:
            return None
        rest = segments[len(prefix):]
    return _project_and_repository(rest)


def repository_of(connection, repo_path):
    """(project, repository) of `repo_path` on the connection's host or its legacy alias (`{org}.visualstudio.com`),
    or None: what a provider call and a file link both read a repository path with."""
    for host in (getattr(connection, 'host', None),) + tuple(providers.host_aliases_for(connection)):
        found = repository_path(connection, repo_path, host)
        if found is not None:
            return found
    return None


def canonical_path(connection, path, host=None):
    """The one form a repository path of `connection` is kept in (a manual scan's `scm_project_path`, AI review's
    repository path), or None when `repository_path` refuses it: the connection's own address path, then
    `<project>/_git/<repository>` with both names percent-encoded. A Services organization's legacy address
    (`{org}.visualstudio.com/[DefaultCollection/]<project>/_git/<repo>`) and the `{org}/_git/<repo>` shape of a
    repository named after its project become `{org}/<project>/_git/<repo>`, so the host it was read on no longer
    decides how it is read (`fabrikam.visualstudio.com/fabrikam/_git/x` and `dev.azure.com/fabrikam/_git/x` are two
    repositories)."""
    found = repository_path(connection, path, host)
    if found is None:
        return None
    return canonical_of(connection, *found)


def canonical_of(connection, project, repository):
    """`canonical_path`'s form for a (project, repository) already read out of a path of `connection`."""
    if getattr(connection, 'edition', None) == CLOUD:
        prefix = auth.organization_of(connection)
    else:
        prefix = '/'.join(segment for segment in urlsplit(str(connection.web_url)).path.split('/') if segment)
    return f"{prefix}/{quote(project, safe='')}/_git/{quote(repository, safe='')}"


def dependency_bot(source_ref, created_by, labels, title):
    """(whether a pull request is a dependency update, the bot) by §3.7's rule, in this order: the source branch's
    prefix (`renovate/`, `dependabot/`), the author's display name or sign-in name, a label (`dependencies`,
    `renovate`), the title's prefix (`chore(deps):`, `fix(deps):`). The bot comes from the branch, else the author,
    else it is `unknown` (a label or a title does not name one)."""
    from services.integrations.scm import dependency_updates as deps
    branch = str(source_ref or '')
    for prefix, bot in DEPENDENCY_BRANCH_PREFIXES.items():
        if branch.startswith(prefix):
            return True, bot
    author = created_by if isinstance(created_by, dict) else {}
    names = ' '.join(str(author.get(key) or '') for key in ('displayName', 'uniqueName')).lower()
    for word in DEPENDENCY_AUTHOR_WORDS:
        if word in names:
            return True, word
    if DEPENDENCY_LABELS & {str(label).lower() for label in labels or ()}:
        return True, deps.BOT_UNKNOWN
    if str(title or '').startswith(deps.TITLE_PREFIXES):
        return True, deps.BOT_UNKNOWN
    return False, deps.BOT_UNKNOWN


class _Stop(Exception):
    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


class AzureDevOpsCallError(Exception):
    """An Azure DevOps call that failed: `failure` is the classified `IntegrationFailure` (a sentence with a
    reference, never Azure DevOps' own text)."""

    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


# -- discovery (part B) ------------------------------------------------------------------------------------------------

def repository_guid(value):
    """`value` as a repository GUID (lower case), or None."""
    text = str(value or '').strip().lower()
    return text if _GUID.match(text) else None


def _name(value):
    """A project or repository name as it is, or None when it is not usable in an address (empty, or with a `/`)."""
    if not isinstance(value, str) or not value.strip() or '/' in value:
        return None
    return value


def repository_info(body, connection):
    """One Azure DevOps repository object as `RepositoryInfo`, or None when it is not one (no GUID, or no usable
    project and repository name). The address is the connection's own plus the percent-encoded names, never the
    answer's `webUrl` or `remoteUrl` (§3.8). `namespace` is the project (the namespace of an Azure DevOps repository),
    `full_path` is `<project>/_git/<repository>`; visibility is the project's (`private`, `public`; anything else is
    unknown)."""
    if not isinstance(body, dict):
        return None
    rid = repository_guid(body.get('id'))
    project = body.get('project') if isinstance(body.get('project'), dict) else {}
    project_name, name = _name(project.get('name')), _name(body.get('name'))
    if rid is None or project_name is None or name is None:
        return None
    visibility = str(project.get('visibility') or '').strip().lower()
    visibility = visibility if visibility in (VISIBILITY_PRIVATE, VISIBILITY_PUBLIC) else None
    branch = body.get('defaultBranch')
    branch = branch[len('refs/heads/'):] if isinstance(branch, str) and branch.startswith('refs/heads/') else None
    return RepositoryInfo(
        id=rid, full_path=f'{project_name}/_git/{name}', namespace=project_name, name=name,
        web_url=f"{str(connection.web_url).rstrip('/')}/{quote(project_name, safe='')}/_git/{quote(name, safe='')}",
        default_branch=branch or None, private=private_of(visibility), visibility=visibility, archived=False,
        provider='azure_devops')


def _item_description(response, data):
    """Whether an `items?path=` answer is Azure DevOps' JSON description of an item (a folder, or a list of items)
    rather than a file's raw bytes: its media type is `application/json` and its shape an item's (`gitObjectType`,
    `isFolder`) or a list of them. A file that is itself JSON (`package.json`) comes as `application/octet-stream`,
    and one that does not have an item's shape is a file whatever its type."""
    media = str(header_value(getattr(response, 'headers', None), 'Content-Type') or '').split(';')[0].strip().lower()
    if media != 'application/json':
        return False
    try:
        body = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return False

    def described(entry):
        return isinstance(entry, dict) and isinstance(entry.get('path'), str) \
            and ('gitObjectType' in entry or 'isFolder' in entry)
    if isinstance(body, dict) and isinstance(body.get('value'), list):
        return all(described(entry) for entry in body['value'])
    return described(body)


class AzureDevOpsScmProvider(ScmProvider):
    """Azure DevOps over one connection. `http` is a PAT connection's client (`connections.http_for`); an Entra
    connection gets None and its clients are made here (`azure_devops_auth.application_http`). `secret` is the stored
    secret when the caller already read it (`connections.run_test`); otherwise it is read when needed."""

    provider = 'azure_devops'

    def __init__(self, connection, http=None, *, secret=_UNSET, settings=None, clock=None, wall_clock=None,
                 sleep=None):
        super().__init__(connection, http)
        if secret is _UNSET:
            def read_secret():
                from services.integrations.connections import secret_of
                return secret_of(connection, settings)
        else:
            def read_secret():
                return secret
        # A closure, so the secret is no attribute of this object (`vars()` of a provider shows none).
        self._read_secret = read_secret
        self._clock = clock or time.monotonic
        self._wall_clock = wall_clock or time.time
        self._pacer = Pacer(getattr(connection, 'key', None) or getattr(connection, 'id', None),
                            clock=self._clock, wall_clock=self._wall_clock, sleep=sleep)
        self._cooldown = None
        #: What the last `list_repositories` call saw (part B); None before one.
        self.last_listing = None

    def __repr__(self):
        return f'<AzureDevOpsScmProvider {getattr(self.connection, "key", "?")} {self.connection.auth_kind}>'

    __str__ = __repr__

    @property
    def entra(self):
        return auth.is_entra(self.connection)

    @property
    def api_version(self):
        return auth.api_version_of(self.connection)

    # -- clients and sending ----------------------------------------------------------------------------------------

    @contextmanager
    def _application_client(self):
        """The connection's own client when the caller gave one (left open: its owner closes it), or one made here
        and closed afterwards."""
        if self.http is not None:
            yield self.http
            return
        http = auth.application_http(self.connection, self._read_secret())
        try:
            yield http
        finally:
            http.close()

    def _redact(self, text):
        return auth.redact(text, self._read_secret())

    def _send(self, http, method, path, *, params=None, headers=None, stream=False, max_bytes=None,
              api_version=None):
        """One request through the connection's pacing, with `api-version`; the response, whatever its status. A
        connection in cool-down gets `_Stop(rate_limited)` without a request; a request that got no answer raises
        `IntegrationRequestError`. `api_version` replaces the connection's own for this one request."""
        left = self._pacer.cooldown_left()
        if left:
            raise _Stop(IntegrationFailure(
                f'Azure DevOps asked this connection to wait: no request is sent to it for {left} more seconds.',
                error_class=errors.RATE_LIMITED, retry_after=left))
        self._pacer.wait_turn()
        query = dict(params or {})
        query['api-version'] = api_version or self.api_version
        merged = dict(ACCEPT_JSON)
        merged.update(headers or {})
        response = http.request(method, path, params=query, headers=merged, stream=stream, max_bytes=max_bytes)
        self._cooldown = self._pacer.note(response)
        return response

    def _refusal(self, response, log_tag):
        """The `IntegrationFailure` for an answer that is not the one asked for: a fixed sentence with a reference.
        Azure DevOps' own answer goes to the log under that reference with every credential masked out, next to its
        `ActivityId` and `X-TFS-Session` (not secrets: what Microsoft support asks for)."""
        reference = uuid.uuid4().hex[:12]
        status = response.status_code
        headers = getattr(response, 'headers', None)
        body = body_text(response)      # sec-082b L5: at most ERROR_BODY_MAX_BYTES, a streamed answer's too
        logger.warning('[%s] [correlation_id=%s] HTTP %s (ActivityId %s, X-TFS-Session %s): %s', log_tag, reference,
                       status, header_value(headers, 'ActivityId') or '-',
                       header_value(headers, 'X-TFS-Session') or '-', self._redact(body)[:2000])
        retry_after = errors.parse_retry_after(header_value(headers, 'Retry-After'))
        challenge = str(header_value(headers, 'WWW-Authenticate') or '').lower()
        error_class = errors.classify_status(status)
        if status == 401 and ('negotiate' in challenge or 'ntlm' in challenge) \
                and 'basic' not in challenge and 'bearer' not in challenge:
            error_class = errors.UNSUPPORTED
            sentence = ('This server accepts Windows authentication only: a personal access token needs IIS Basic '
                        'authentication off and personal access tokens on')
        elif 300 <= status < 400 or (status < 300 and self._html(response, body)):
            error_class = errors.AUTH
            sentence = 'Azure DevOps answered with a sign-in page: the credential was not accepted'
        elif status == 400 and _API_VERSION_REFUSED.search(body or ''):
            error_class = errors.UNSUPPORTED
            sentence = (f'This Azure DevOps Server does not know API version {self.api_version}: choose its server '
                        f'version on the connection')
        elif status == 429 or (status >= 400 and _THROTTLED.search(body or '')):
            error_class = errors.RATE_LIMITED
            retry_after = retry_after if retry_after is not None else (self._cooldown or THROTTLE_COOLDOWN_SECONDS)
            sentence = 'Azure DevOps asked for a pause: the rate limit is spent'
        elif status == 401:
            sentence = ('Azure DevOps did not accept the token: the service principal may not have been added to the '
                        'organization (TF401444)' if self.entra else
                        'Azure DevOps rejected the personal access token: it may have expired or been revoked')
        elif status == 403:
            sentence = 'Azure DevOps denied access: check the access level (Basic) and the project permissions'
        elif status == 404:
            sentence = 'Azure DevOps found no such organization or collection: check the address'
        else:
            sentence = f'Azure DevOps returned HTTP {status}'
        return IntegrationFailure(f'{sentence} (reference {reference}).', status=status, error_class=error_class,
                                  retry_after=retry_after)

    @staticmethod
    def _html(response, body):
        media = str(header_value(getattr(response, 'headers', None), 'Content-Type') or '').split(';')[0].strip()
        return media.lower() == 'text/html' or bool(_HTML.match(body or ''))

    @staticmethod
    def _json(response):
        try:
            return response.json()
        except ValueError:
            return None

    @staticmethod
    def _not_the_api(status):
        return IntegrationFailure(f'Azure DevOps answered HTTP {status}, but not with its API: check the address.',
                                  status=status, error_class=errors.REJECTED)

    # -- the connection test ----------------------------------------------------------------------------------------

    def test_connection(self):
        """Step by step (`info['steps']`): for an Entra connection a new token from Microsoft Entra; then
        `GET _apis/projects?$top=1` (how many projects, whether there are more) and `GET _apis/git/repositories` (how
        many repositories, how many disabled), both with the connection's `api-version`. The first failing step ends
        the test, with its class and a sentence carrying a reference; Azure DevOps' own answer is only in the log.
        The TSTU headers of the last answer are in `info['tstu']`."""
        started = self._clock()
        steps = []
        info = {'steps': steps}
        clients = []
        self._cooldown = None
        try:
            message = self._test(steps, info, clients)
        except _Stop as stop:
            return self._test_result(started, info, clients, failure=stop.failure)
        except IntegrationRequestError as exc:
            return self._test_result(started, info, clients, failure=exc.failure)
        except ValueError as exc:
            # The address or the credential cannot be used by a client (the message names the rule, not the value).
            return self._test_result(started, info, clients, failure=IntegrationFailure(
                str(exc), error_class=errors.REJECTED))
        finally:
            for client in clients:
                client.close()
        return self._test_result(started, info, clients, message=message)

    def _test(self, steps, info, clients):
        secret = self._read_secret()
        if not secret:
            raise _Stop(errors.not_configured('No Azure DevOps credential is set.'))
        headers = {}
        if self.entra:
            tenant = str(getattr(self.connection, 'tenant_id', None) or '').strip()
            request = f'POST {auth.token_endpoint_label(tenant)}'
            try:
                token = auth.access_token(self.connection, secret, fresh=True)
            except auth.EntraTokenError as exc:
                steps.append({'key': STEP_ENTRA_TOKEN, 'ok': False, 'request': request, 'status': exc.failure.status})
                raise _Stop(exc.failure) from None
            steps.append({'key': STEP_ENTRA_TOKEN, 'ok': True, 'request': request, 'status': 200,
                          'expires_in_minutes': token.expires_in // 60})
            headers = {'Authorization': f'Bearer {token.token}'}
        http = self.http
        if http is None:
            http = auth.application_http(self.connection, secret)
            clients.append(http)

        base = auth.base_path(self.connection)
        request = f'GET {base}/projects?$top=1'
        response = self._send(http, 'GET', f'{base}/projects', params={'$top': 1}, headers=headers)
        try:
            body = self._checked(response, steps, STEP_PROJECTS, request)
            listed = body['value']
            self._step(steps, STEP_PROJECTS, request, response, count=len(listed),
                       more=bool(header_value(response.headers, 'x-ms-continuationtoken')))
            self._note_tstu(response, info)
        finally:
            response.close()

        request = f'GET {base}/git/repositories'
        response = self._send(http, 'GET', f'{base}/git/repositories', headers=headers)
        try:
            body = self._checked(response, steps, STEP_REPOSITORIES, request)
            repositories = [item for item in body['value'] if isinstance(item, dict)]
            disabled = sum(1 for item in repositories if item.get('isDisabled') is True)
            self._step(steps, STEP_REPOSITORIES, request, response, repositories=len(repositories) - disabled,
                       disabled=disabled)
            info['repositories'] = len(repositories) - disabled
            self._note_tstu(response, info)
        finally:
            response.close()
        info['detected'] = self.detect_token(http, headers)
        if self.entra:
            return 'Microsoft Entra issued a token and Azure DevOps accepted it.'
        return 'Azure DevOps accepted the personal access token.'

    def detect_token(self, http, headers):
        """What Azure DevOps says about the credential (INTG-14 part C3), as `scopes.py`'s `detected` dictionary.

        `GET _apis/connectionData` names who it signs in as (`authenticatedUser.providerDisplayName`: the person of a
        personal access token, the service principal of an Entra connection). With Issues on, `GET _apis/wit/fields`
        (status only, the body is never read) says whether the work item API answers: refused (401 or 403, the
        credential having just worked on the project list) means no work item read, which Issues and read-back need;
        an answer proves reading only, so Issues itself stays "not confirmed" (creating needs Work Items read & write,
        which no cheap request tests without writing). `scopes` is None: a personal access token's scopes cannot be read
        [A5] and an Entra service principal has none (its access level and group membership decide). The project and
        repository lists the test just read prove discovery. Nothing here raises; a failed request leaves its part unread."""
        detected = {'scopes': None, 'scope_source': None, 'expires_at': None,
                    'token_kind': 'entra' if self.entra else 'pat', 'login': None, 'token_name': None,
                    'probes': {'discovery': True}}
        try:
            detected['login'] = self._read_login(http, headers)
        except (_Stop, IntegrationRequestError, ValueError):
            logger.info('%s: %s could not be read', DETECTION_LOG_TAG, CONNECTION_DATA_PATH)
        if getattr(self.connection, 'issues_enabled', False):
            try:
                refused = self._work_items_refused(http, headers)
            except (_Stop, IntegrationRequestError, ValueError):
                refused = None
                logger.info('%s: %s could not be read', DETECTION_LOG_TAG, WIT_FIELDS_PATH)
            if refused is True:
                detected['probes']['issues'] = False
                detected['probes']['readback'] = False
            elif refused is False:
                detected['probes']['readback'] = True
        return detected

    def _read_login(self, http, headers):
        """The display name `connectionData` gives the authenticated user, or None for any other answer."""
        path = f'{auth.base_path(self.connection)}/{CONNECTION_DATA_PATH}'
        versions = (self.api_version, f'{self.api_version}-preview')
        for index, version in enumerate(versions):
            response = self._send(http, 'GET', path, headers=headers, api_version=version)
            try:
                if response.status_code == 400 and index == 0:
                    continue
                if response.status_code != 200 or self._html(response, ''):
                    logger.info('%s: %s answered HTTP %s', DETECTION_LOG_TAG, CONNECTION_DATA_PATH,
                                response.status_code)
                    return None
                body = self._json(response)
                user = body.get('authenticatedUser') if isinstance(body, dict) else None
                if not isinstance(user, dict):
                    return None
                for key in ('providerDisplayName', 'customDisplayName'):
                    name = user.get(key)
                    if isinstance(name, str) and name.strip():
                        return name.strip()[:LOGIN_MAX]
                return None
            finally:
                response.close()
        return None

    def _work_items_refused(self, http, headers):
        """True when the work item API refuses the credential (401 or 403), False when it answers 200, None when it
        says neither (404, a throttle, a sign-in page): only the status is read."""
        path = f'{auth.base_path(self.connection)}/{WIT_FIELDS_PATH}'
        response = self._send(http, 'GET', path, headers=headers, stream=True)
        try:
            status = response.status_code
            logger.info('%s: %s answered HTTP %s', DETECTION_LOG_TAG, WIT_FIELDS_PATH, status)
            if status in (401, 403):
                return True
            if status == 200 and not self._html(response, ''):
                return False
            return None
        finally:
            response.close()

    def _checked(self, response, steps, key, request):
        """The JSON body of a list answer (`{"count": n, "value": [...]}`), or `_Stop` with the step recorded."""
        if response.status_code != 200 or self._html(response, ''):
            self._step(steps, key, request, response, ok=False)
            raise _Stop(self._refusal(response, TEST_LOG_TAG))
        body = self._json(response)
        if not isinstance(body, dict) or not isinstance(body.get('value'), list):
            try:
                text = response.text
            except Exception:
                text = ''
            self._step(steps, key, request, response, ok=False)
            if self._html(response, text):
                raise _Stop(self._refusal(response, TEST_LOG_TAG))
            raise _Stop(self._not_the_api(response.status_code))
        return body

    @staticmethod
    def _step(steps, key, request, response, ok=None, **facts):
        step = {'key': key, 'ok': response.status_code < 300 if ok is None else ok, 'request': request,
                'status': response.status_code}
        step.update(facts)
        activity = header_value(getattr(response, 'headers', None), 'ActivityId')
        if activity:
            step['activity_id'] = str(activity)[:64]
        steps.append(step)
        return step

    @staticmethod
    def _note_tstu(response, info):
        headers = getattr(response, 'headers', None)

        def number(name):
            try:
                return int(str(header_value(headers, name)).strip())
            except (TypeError, ValueError):
                return None
        tstu = {'resource': header_value(headers, 'X-RateLimit-Resource'), 'limit': number('X-RateLimit-Limit'),
                'remaining': number('X-RateLimit-Remaining'), 'reset': number('X-RateLimit-Reset')}
        if any(value is not None for value in tstu.values()):
            info['tstu'] = tstu

    def _test_result(self, started, info, clients, *, failure=None, message=''):
        latency = int((self._clock() - started) * 1000)
        http_clients = list(clients) + ([self.http] if self.http is not None else [])
        rate = next((dict(c.rate_limit) for c in reversed(http_clients) if c.rate_limit), None)
        if rate:
            info['rate_limit'] = rate
        if failure is None:
            return IntegrationResult(ok=True, status=200, latency_ms=latency, info=info, message=message)
        if failure.retry_after is not None:
            info['retry_after'] = failure.retry_after
        return IntegrationResult(ok=False, error_class=failure.error_class, message=str(failure),
                                 status=failure.status, latency_ms=latency, info=info)

    # -- discovery (part B) ------------------------------------------------------------------------------------------

    def _get(self, path, log_tag, *, not_found=False, max_bytes=None):
        """`GET path` with the connection's credential (an Entra connection's bearer token is a header of this
        request), the answer's JSON, or None for a 404 when `not_found`. `AzureDevOpsCallError` for anything else that
        is not the API's own 200 answer (a sentence with a reference; Azure DevOps' text goes to the log only)."""
        try:
            headers = auth.headers_for(self.connection, self._read_secret())
            with self._application_client() as http:
                response = self._send(http, 'GET', path, headers=headers, max_bytes=max_bytes)
                try:
                    if not_found and response.status_code == 404:
                        return None
                    if response.status_code != 200 or self._html(response, ''):
                        raise AzureDevOpsCallError(self._refusal(response, log_tag))
                    body = self._json(response)
                    if not isinstance(body, dict):
                        try:
                            text = response.text
                        except Exception:
                            text = ''
                        if self._html(response, text):
                            raise AzureDevOpsCallError(self._refusal(response, log_tag))
                        raise AzureDevOpsCallError(self._not_the_api(response.status_code))
                    return body
                finally:
                    response.close()
        except auth.EntraTokenError as exc:
            raise AzureDevOpsCallError(exc.failure) from None
        except _Stop as stop:
            raise AzureDevOpsCallError(stop.failure) from None
        except IntegrationRequestError as exc:
            raise AzureDevOpsCallError(exc.failure) from None
        except ValueError as exc:
            # The address or the credential cannot be used by a client (the message names the rule, not the value).
            raise AzureDevOpsCallError(IntegrationFailure(str(exc), error_class=errors.REJECTED)) from None

    def list_repositories(self, max_pages=None):
        """Every repository the credential can see, as `RepositoryInfo`: `(repositories, truncated)`.

        One request, `GET _apis/git/repositories?api-version=...` on the organization or collection: every project's
        repositories, no paging [A1], each item with its project's visibility. A repository with `isDisabled` is left
        out and counted; one `isInMaintenance` is listed and counted. The list is in the order of project and
        repository name and is cut at `DISCOVERY_MAX_REPOSITORIES`, `truncated` then. A refused or unreadable answer
        raises `AzureDevOpsCallError` (DISC-01: no half list). `max_pages` is the interface's and has no meaning here.
        What the call saw is in `last_listing`: `source`, `total` (items in the answer), `listed`, `disabled`,
        `maintenance`, `skipped` (items that are not repositories) and `stopped`."""
        path = f'{auth.base_path(self.connection)}/git/repositories'
        listing = {'source': path, 'total': 0, 'listed': 0, 'disabled': 0, 'maintenance': 0, 'skipped': 0,
                   'stopped': None}
        self.last_listing = listing
        body = self._get(path, DISCOVERY_LOG_TAG, max_bytes=DISCOVERY_MAX_BYTES)
        items = body.get('value')
        if not isinstance(items, list):
            raise AzureDevOpsCallError(self._not_the_api(200))
        listing['total'] = len(items)
        found = []
        for item in items:
            if isinstance(item, dict) and item.get('isDisabled') is True:
                listing['disabled'] += 1
                continue
            info = repository_info(item, self.connection)
            if info is None:
                listing['skipped'] += 1
                continue
            if item.get('isInMaintenance') is True:
                listing['maintenance'] += 1
            found.append(info)
        found.sort(key=lambda r: (r.namespace.lower(), r.name.lower(), r.id))
        truncated = len(found) > DISCOVERY_MAX_REPOSITORIES
        if truncated:
            found = found[:DISCOVERY_MAX_REPOSITORIES]
            listing['stopped'] = STOPPED_REPOSITORY_CAP
        listing['listed'] = len(found)
        return found, truncated

    def get_repository(self, repo_id_or_path):
        """One repository as `RepositoryInfo`, by GUID (`GET _apis/git/repositories/{id}` on the organization) or by
        `<project>/_git/<repository>` or the connection's own repository address (`GET <project>/_apis/git/
        repositories/{name}`); None when Azure DevOps answers 404, when the repository is disabled (discovery does not
        list it), or when the value is neither a GUID nor a path of this connection (nothing is asked). Any other
        refusal raises `AzureDevOpsCallError`."""
        guid = repository_guid(repo_id_or_path)
        if guid is not None:
            path = f"{auth.base_path(self.connection)}/git/repositories/{guid}"
        else:
            found = self._repository(repo_id_or_path)
            if found is None:
                segments = _segments(repo_id_or_path)
                found = _project_and_repository(segments) if segments and len(segments) == 3 else None
            if found is None:
                return None
            project, name = found
            path = f"{auth.base_path(self.connection, project)}/git/repositories/{quote(name, safe='')}"
        body = self._get(path, DISCOVERY_LOG_TAG, not_found=True)
        if body is None or body.get('isDisabled') is True:
            return None
        info = repository_info(body, self.connection)
        if info is None:
            raise AzureDevOpsCallError(self._not_the_api(200))
        return info

    # -- part C: refs, trees and files (plan §3.5, D9-D11) ------------------------------------------------------------

    def _git_path(self, repo_ref):
        """`/<project>/_apis/git/repositories/<repository>` for a repository path of this connection (§3.3; names
        percent-encoded), or None: another organization or collection, or no `_git`, is never asked."""
        found = self._repository(repo_ref)
        if found is None:
            return None
        project, repository = found
        return f"{auth.base_path(self.connection, project)}/git/repositories/{quote(repository, safe='')}"

    def _read(self, log_tag, what, call):
        """Run `call(http, headers)` with the connection's client and credential headers; the answer of `call`, or
        `_NO_ANSWER` when no request could be made or none got an answer (logged under `log_tag`: a cool-down, no
        Entra token, no answer). Nothing here raises."""
        try:
            headers = auth.headers_for(self.connection, self._read_secret())
            with self._application_client() as http:
                return call(http, headers)
        except auth.EntraTokenError as exc:
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, exc.failure)
        except _Stop as stop:
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, stop.failure)
        except IntegrationRequestError as exc:
            logger.warning('[%s] %s: %s got no answer: %s', log_tag, self, what, exc.failure)
        except ValueError as exc:
            # The address or the credential cannot be used by a client (the message names the rule, not the value).
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, exc)
        return _NO_ANSWER

    def _refs(self, http, headers, base, kind, name):
        """The commit `refs/<kind>/<name>` points at (lower case), `None` when there is no such ref, or `_NO_ANSWER`
        for a refusal (logged under a reference). `filter` is "starts with" [A3], so the exact name is picked;
        `peelTags` gives an annotated tag's commit (`peeledObjectId`)."""
        response = self._send(http, 'GET', f'{base}/refs', headers=headers,
                              params={'filter': f'{kind}/{name}', 'peelTags': 'true', '$top': REFS_PAGE_SIZE})
        try:
            if response.status_code == 404:
                logger.info('[%s] %s: the repository of %s/%s is not there (HTTP 404).', REF_LOG_TAG, self, kind,
                            name)
                return _NO_ANSWER
            if response.status_code != 200 or self._html(response, ''):
                self._refusal(response, REF_LOG_TAG)
                return _NO_ANSWER
            body = self._json(response)
            entries = body.get('value') if isinstance(body, dict) else None
            if not isinstance(entries, list):
                logger.warning('[%s] %s: the refs answer is not a list.', REF_LOG_TAG, self)
                return _NO_ANSWER
            wanted = f'refs/{kind}/{name}'
            for entry in entries:
                if isinstance(entry, dict) and entry.get('name') == wanted:
                    sha = str(entry.get('peeledObjectId') or entry.get('objectId') or '').strip().lower()
                    return sha if _SHA.fullmatch(sha) else _NO_ANSWER
            return None
        finally:
            response.close()

    def resolve_ref(self, repo_ref, ref):
        """The lower-case SHA `ref` points at in `repo_ref`, or None (D9). At most two requests, each with the
        connection's `api-version`.

        A 40-hex SHA is asked at `GET .../commits/{sha}` [A4], so a SHA that is not in the repository is refused, as
        on GitLab and GitHub. A name is looked up at `GET .../refs?filter=heads/<ref>&peelTags=true` [A3] and must be
        the exact name (`main` is not `main-2`); without a branch of that name, `filter=tags/<ref>` (an annotated
        tag is peeled to its commit). `heads/x` and `tags/x` (also with `refs/` in front) ask that kind only. A
        missing ref or repository is None; any other refusal is None with Azure DevOps' answer in the log under a
        reference. A path that is not one of this connection's repositories, or a ref with an empty, `.` or `..`
        segment, is not asked. None is a refusal, never "use the ref as is"."""
        base = self._git_path(repo_ref)
        ref = str(ref or '').strip()
        if base is None or not ref or any(part in ('', '.', '..') for part in ref.split('/')):
            return None
        sha = ref.lower()
        if _SHA.fullmatch(sha):
            return self._commit(base, repo_ref, sha)
        name = ref[len('refs/'):] if ref.startswith('refs/') else ref
        if name.startswith('heads/') and name != 'heads/':
            kinds, name = ('heads',), name[len('heads/'):]
        elif name.startswith('tags/') and name != 'tags/':
            kinds, name = ('tags',), name[len('tags/'):]
        else:
            kinds = ('heads', 'tags')

        def call(http, headers):
            for kind in kinds:
                found = self._refs(http, headers, base, kind, name)
                if found is not None:
                    return found
            logger.info('[%s] %s: %s has no ref %r.', REF_LOG_TAG, self, repo_ref, ref)
            return None
        answer = self._read(REF_LOG_TAG, f'the ref of {repo_ref}', call)
        return None if answer is _NO_ANSWER else answer

    def _commit(self, base, repo_ref, sha):
        def call(http, headers):
            response = self._send(http, 'GET', f'{base}/commits/{sha}', headers=headers)
            try:
                if response.status_code == 404:
                    logger.info('[%s] %s: %s has no commit %s (HTTP 404).', REF_LOG_TAG, self, repo_ref, sha)
                    return None
                if response.status_code != 200 or self._html(response, ''):
                    self._refusal(response, REF_LOG_TAG)
                    return None
                body = self._json(response)
                found = str(body.get('commitId') or '').strip().lower() if isinstance(body, dict) else ''
                return found if found == sha else None
            finally:
                response.close()
        answer = self._read(REF_LOG_TAG, f'a commit of {repo_ref}', call)
        return None if answer is _NO_ANSWER else answer

    def list_tree(self, repo_ref, sha):
        """The blob paths at `sha`: `(paths, truncated)` (D10).

        One request, `GET .../items?scopePath=/&recursionLevel=full&versionDescriptor.version=<sha>&
        versionDescriptor.versionType=commit` [A7]: every item of the commit, folders included; the blobs are kept,
        without their leading `/`. Past `TREE_MAX_ENTRIES` paths the list is cut here and `truncated`; an answer
        larger than `TREE_MAX_BYTES` is not read past that and is `([], True)` (half a JSON body is no tree). A
        refusal or an answer that is not an item list is `([], True)`: an empty list never stands for a whole one.
        `sha` must be a full SHA (a manual scan pins one): anything else is not asked."""
        base = self._git_path(repo_ref)
        sha = str(sha or '').strip().lower()
        if base is None or not _SHA.fullmatch(sha):
            return [], True
        params = {'scopePath': '/', 'recursionLevel': 'full', 'versionDescriptor.version': sha,
                  'versionDescriptor.versionType': 'commit'}

        def call(http, headers):
            response = self._send(http, 'GET', f'{base}/items', params=params, headers=headers, stream=True)
            try:
                if response.status_code != 200 or self._html(response, ''):
                    self._refusal(response, TREE_LOG_TAG)
                    return [], True
                data = _common.read_capped(response, TREE_MAX_BYTES + 1)
                if len(data) > TREE_MAX_BYTES:
                    logger.warning('[%s] %s: the tree of %s is larger than %d bytes; it is not read.', TREE_LOG_TAG,
                                   self, repo_ref, TREE_MAX_BYTES)
                    return [], True
                try:
                    body = json.loads(data.decode('utf-8'))
                except (UnicodeDecodeError, ValueError):
                    body = None
                entries = body.get('value') if isinstance(body, dict) else None
                if not isinstance(entries, list):
                    logger.warning('[%s] %s: the answer for %s is not a tree.', TREE_LOG_TAG, self, repo_ref)
                    return [], True
                paths = []
                for entry in entries:
                    if not isinstance(entry, dict) or entry.get('isFolder') is True \
                            or entry.get('gitObjectType') != 'blob':
                        continue
                    path = str(entry.get('path') or '').lstrip('/')
                    if path:
                        paths.append(path)
                truncated = False
                if len(paths) > TREE_MAX_ENTRIES:
                    logger.info('[%s] %s: the tree of %s has %d files; the first %d are listed.', TREE_LOG_TAG,
                                self, repo_ref, len(paths), TREE_MAX_ENTRIES)
                    paths, truncated = paths[:TREE_MAX_ENTRIES], True
                return paths, truncated
            finally:
                response.close()
        answer = self._read(TREE_LOG_TAG, f'the tree of {repo_ref}', call)
        return ([], True) if answer is _NO_ANSWER else answer

    @staticmethod
    def _version_of(ref):
        """(version, versionType, whether a 404 may be tried once as a tag) for a file read at `ref`; (None, None,
        False) for the default branch (no ref, or `HEAD`)."""
        ref = str(ref or '').strip()
        if not ref or ref == 'HEAD':
            return None, None, False
        if _SHA.fullmatch(ref.lower()):
            return ref.lower(), 'commit', False
        name = ref[len('refs/'):] if ref.startswith('refs/') else ref
        if name.startswith('heads/') and name != 'heads/':
            return name[len('heads/'):], 'branch', False
        if name.startswith('tags/') and name != 'tags/':
            return name[len('tags/'):], 'tag', False
        return ref, 'branch', True

    def get_file(self, repo_ref, path, ref='HEAD'):
        """A file's text at `ref`, or None (D11).

        `GET .../items?path=/<path>&includeContent=true&versionDescriptor.version=<ref>&versionDescriptor.versionType=
        <type>` with `Accept: application/octet-stream` [A6]: Azure DevOps sends the file's bytes as they are. The
        type is `commit` for a 40-hex SHA and `branch` otherwise, and a branch that answers 404 is asked once more
        as a `tag`; no ref (or `HEAD`) reads the default branch. Only the first `FILE_READ_MAX_BYTES` are read (AI
        review reads a part of a file). Azure DevOps' JSON description of something that is not a file (a folder)
        is None, and so are 404, 403 and 5xx. `path` is a path inside the repository: the runner's checkout prefix
        is the caller's to take off (C1-2); a leading `/` comes off here, and a path with an empty, `.` or `..`
        segment is not asked."""
        from services.integrations.urls import repository_file_path
        base = self._git_path(repo_ref)
        file_path = repository_file_path(path)
        if base is None or file_path is None:
            return None
        version, version_type, tag_too = self._version_of(ref)
        params = {'path': f'/{file_path}', 'includeContent': 'true'}

        def ask(http, headers, kind):
            query = dict(params)
            if version is not None:
                query.update({'versionDescriptor.version': version, 'versionDescriptor.versionType': kind})
            response = self._send(http, 'GET', f'{base}/items', params=query, headers=dict(headers, **ACCEPT_RAW),
                                  stream=True)
            try:
                if response.status_code == 404:
                    return _NO_ANSWER
                if response.status_code != 200 or self._html(response, ''):
                    self._refusal(response, FILE_LOG_TAG)
                    return None
                data = _common.read_capped(response, FILE_READ_MAX_BYTES)
                if _item_description(response, data):
                    logger.info('[%s] %s: %s in %s is not a file.', FILE_LOG_TAG, self, file_path, repo_ref)
                    return None
                return data.decode('utf-8', errors='replace')
            finally:
                response.close()

        def call(http, headers):
            found = ask(http, headers, version_type)
            if found is _NO_ANSWER and tag_too:
                found = ask(http, headers, 'tag')
            if found is _NO_ANSWER:
                logger.info('[%s] %s: %s is not in %s at %r.', FILE_LOG_TAG, self, file_path, repo_ref, ref)
                return None
            return found
        answer = self._read(FILE_LOG_TAG, f'a file of {repo_ref}', call)
        return None if answer is _NO_ANSWER else answer

    # -- part D: dependency update pull requests (plan §3.7, §3.8) --------------------------------------------------

    def list_dependency_updates(self, repo_refs):
        """The open dependency update pull requests of `repo_refs` (repository paths of this connection, `canonical_path`
        form from the Dependency updates page), oldest first, as the dicts of the page
        (`GitLabScmProvider.list_dependency_updates`'s, with `provider='azure_devops'`).

        `GET {project}/_apis/git/repositories/{repository}/pullrequests?searchCriteria.status=active&$top=100&$skip=N`,
        at most `DEPENDENCY_PR_MAX_PAGES` pages; the next one is asked for only when a page came back full (the answer
        names none). **There is no conditional request here:** Azure DevOps documents no `ETag` on this endpoint, so
        every run reads every page again (`dependency_updates.keep_page` would keep nothing without one, and this code
        does not try); the budget is one request per repository and run (§3.7). The walk is serial and paced; a
        `Retry-After` on any answer, a 200 included, holds the next request (D15); it stops when Azure DevOps reports
        fewer than `TSTU_RESERVE` TSTUs left or the connection is in a cool-down, and the next run starts where it
        stopped, not before the reset Azure DevOps named. A repository it did not reach keeps its last list; one that
        refuses or does not answer is skipped. A pull request's address is built from the connection's web address,
        never taken from Azure DevOps' answer. `self.last_walk` counts requests and whether the walk was cut."""
        from services.integrations.scm import dependency_updates as deps
        connection_key = str(getattr(self.connection, 'key', None) or getattr(self.connection, 'id', None))
        repositories = {}
        for ref in repo_refs or ():
            found = self._repository(ref) if ref else None
            if found is not None:
                canonical = canonical_of(self.connection, *found)
                repositories.setdefault(canonical.lower(), (canonical, found[0], found[1]))
        order = [repositories[key] for key in repositories]
        # `not_modified` is GitHub's/GitLab's count of 304s; it is always 0 here and kept so callers read one shape.
        walk = {'repositories': len(order), 'requests': 0, 'not_modified': 0, 'cut': False}
        self.last_walk = walk
        if not order:
            return []
        names = [entry[0] for entry in order]
        by_name = {entry[0]: entry for entry in order}
        start = deps.rotate(names, deps.cursor(connection_key))
        lists = {}
        held = deps.hold_until(connection_key)
        if held is not None and self._wall_clock() < held:
            stopped_at = start[0]
        else:
            deps.set_hold(connection_key, None)
            answer = self._read(DEPENDENCY_LOG_TAG, 'dependency pull requests',
                                lambda http, headers: self._walk_dependency_prs(
                                    http, headers, [by_name[name] for name in start], connection_key, lists, walk))
            stopped_at = start[0] if answer is _NO_ANSWER else answer
        if stopped_at is None:
            deps.clear_cursor(connection_key)
        else:
            walk['cut'] = True
            deps.set_cursor(connection_key, stopped_at)
            for name in start[start.index(stopped_at):]:
                kept = deps.last_items(connection_key, name)
                if kept is not None and name not in lists:
                    lists[name] = kept
        return deps.with_ages([item for name in start if name in lists for item in lists[name]])

    def _walk_dependency_prs(self, http, headers, order, connection_key, lists, walk):
        """Read `order` ((canonical path, project, repository)) into `lists`; the canonical path the walk stopped at,
        or None when it went through."""
        from services.integrations.scm import dependency_updates as deps
        for canonical, project, repository in order:
            if self._should_pause(http, connection_key):
                return canonical
            found = self._repository_dependency_prs(http, headers, connection_key, canonical, project, repository,
                                                    walk)
            if found is _PAUSED:
                return canonical
            if found is not None:
                lists[canonical] = found
                deps.keep_items(connection_key, canonical, found)
        return None

    def _should_pause(self, http, connection_key):
        """Whether the walk stops before its next request: a cool-down, or the TSTUs Azure DevOps reported under
        `TSTU_RESERVE` (then no run asks anything before the reset it named). Server reports none: never paused by
        the reserve."""
        from services.integrations.scm import dependency_updates as deps
        if self._pacer.cooldown_left():
            return True
        if reserve_reached(http.rate_limit):
            reset = http.rate_limit.get('reset')
            if reset is not None:
                deps.set_hold(connection_key, min(reset, self._wall_clock() + errors.MAX_RETRY_AFTER_SECONDS))
            logger.info('[%s] %s: %s TSTUs left, under the reserve of %d; the walk resumes on a later run.',
                        DEPENDENCY_LOG_TAG, self, http.rate_limit.get('remaining'), TSTU_RESERVE)
            return True
        return False

    def _repository_dependency_prs(self, http, headers, connection_key, canonical, project, repository, walk):
        """One repository's dependency pull requests (without their age); None when it is skipped, `_PAUSED` when
        the walk has to stop before it is read through."""
        from services.integrations.scm import dependency_updates as deps
        path = f"{auth.base_path(self.connection, project)}/git/repositories/{quote(repository, safe='')}/pullrequests"
        found = []
        page = 1
        for _ in range(DEPENDENCY_PR_MAX_PAGES):
            if page > 1 and self._should_pause(http, connection_key):
                return _PAUSED
            params = {'searchCriteria.status': 'active', '$top': deps.PER_PAGE, '$skip': (page - 1) * deps.PER_PAGE}
            try:
                response = self._send(http, 'GET', path, params=params, headers=headers)
            except _Stop:
                return _PAUSED
            except IntegrationRequestError as exc:
                logger.warning('[%s] %s: %s got no answer: %s', DEPENDENCY_LOG_TAG, self, canonical, exc.failure)
                return None
            walk['requests'] += 1
            try:
                if response.status_code != 200 or self._html(response, ''):
                    failure = self._refusal(response, DEPENDENCY_LOG_TAG)
                    if failure.error_class == errors.RATE_LIMITED:
                        return _PAUSED
                    logger.warning('[%s] %s: %s skipped: %s', DEPENDENCY_LOG_TAG, self, canonical, failure)
                    deps.forget(connection_key, canonical)
                    return None
                body = self._json(response)
            finally:
                response.close()
            values = body.get('value') if isinstance(body, dict) else None
            if not isinstance(values, list):
                logger.warning('[%s] %s: %s: the answer is not a pull request list.', DEPENDENCY_LOG_TAG, self,
                               canonical)
                return None
            found += [entry for entry in (self._pull_request_entry(pr, canonical, project, repository)
                                          for pr in values) if entry]
            # No `Link` and no continuation token on this endpoint: a full page means there may be another.
            following = deps.next_page(response, page, len(values), guess=True)
            if following is None:
                return found
            page = following
        logger.info('[%s] %s: %s has more than %d pages of active pull requests; the first %d were read.',
                    DEPENDENCY_LOG_TAG, self, canonical, DEPENDENCY_PR_MAX_PAGES, DEPENDENCY_PR_MAX_PAGES)
        return found

    def _pull_request_entry(self, pr, canonical, project, repository):
        """The page's dict for one pull request (without `age_days`), or None when it is not a dependency update or
        cannot be read."""
        from services.integrations.scm import dependency_updates as deps
        if not isinstance(pr, dict):
            return None
        number = pr.get('pullRequestId')
        created_at = pr.get('creationDate')
        if isinstance(number, bool) or not isinstance(number, int) or number <= 0 or not isinstance(created_at, str):
            return None
        if str(pr.get('status') or 'active').lower() != 'active':
            return None
        try:
            deps.age_days(created_at)
        except (TypeError, ValueError):
            return None
        title = str(pr.get('title') or '')
        created_by = pr.get('createdBy') if isinstance(pr.get('createdBy'), dict) else {}
        labels = [str(label.get('name')) for label in (pr.get('labels') or [])
                  if isinstance(label, dict) and label.get('name') and label.get('active') is not False]
        is_update, bot = dependency_bot(pr.get('sourceRefName'), created_by, labels, title)
        if not is_update:
            return None
        return {
            'id': number, 'title': title, 'project_path': canonical, 'project_name': repository,
            'web_url': (f"{str(self.connection.web_url).rstrip('/')}/{quote(project, safe='')}/_git/"
                        f"{quote(repository, safe='')}/pullrequest/{number}"),
            'created_at': created_at, 'author': str(created_by.get('displayName') or '') or 'Unknown',
            'labels': labels, 'provider': self.provider,
            'connection_name': str(getattr(self.connection, 'name', '') or ''),
            'host': str(getattr(self.connection, 'host', '') or ''), 'bot': bot,
        }

    # -- clone ------------------------------------------------------------------------------------------------------

    def _repository(self, repo_ref):
        """(project, repository) of `repo_ref` on the connection's host or its legacy alias, or None."""
        return repository_of(self.connection, repo_ref)

    def clone_url(self, repo_ref):
        """`<organization or collection address>/<project>/_git/<repository>`, from the connection's own address
        (never from an answer), the names percent-encoded. ValueError for a path that is not one of the connection's
        repositories (§3.3)."""
        found = self._repository(repo_ref)
        if found is None:
            raise ValueError('the path is not a repository of this Azure DevOps connection')
        project, repository = found
        return (f"{str(self.connection.web_url).rstrip('/')}/{quote(project, safe='')}/_git/"
                f"{quote(repository, safe='')}")

    def clone_username(self):
        return providers.provider(self.provider).clone_username

    def clone_auth_scheme(self):
        """`basic` for a PAT (user name `pat`, the token through git's askpass), `bearer` for an Entra connection: an
        access token is no password, git sends it as an `Authorization: Bearer` header (D12)."""
        return CLONE_AUTH_BEARER if self.entra else CLONE_AUTH_BASIC

    def clone_credential(self, repo_ref, *, mint=True, min_lifetime=auth.RUNNER_TOKEN_MIN_LIFETIME_SECONDS):
        """The credential a scan runner clones with (D12), or None.

        A PAT connection gives its PAT (Basic, user name `pat`). An Entra connection gives an access token for Azure
        DevOps (`azure_devops_auth.access_token`): this process's while it has `min_lifetime` seconds left, else a new
        one from Microsoft Entra; Entra lets one live about an hour. It cannot be narrowed to one repository (the
        service principal's rights are its organization and project permissions), which is why it is never kept
        anywhere but this process and the Job's Secret. The client secret and the certificate's key never leave the
        application. `mint=False` sends nothing: the token this process holds, else None.

        None when there is no secret or no token; then `last_clone_failure` is the classified failure (a sentence
        with a reference; Entra's answer is in the log under it, its codes only)."""
        self.last_clone_failure = None
        secret = self._read_secret()
        if not self.entra:
            return secret or None
        if not secret:
            return None
        if not mint:
            token = auth.cached_token(auth.cache_key(self.connection, secret), margin=0)
            return token.token if token is not None else None
        try:
            return auth.access_token(self.connection, secret, margin=min_lifetime).token
        except auth.EntraTokenError as exc:
            self.last_clone_failure = exc.failure
            logger.warning('[%s] %s: no clone token for %s: %s', CLONE_LOG_TAG, self, repo_ref, exc.failure)
            return None
