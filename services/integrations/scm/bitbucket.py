"""services/integrations/scm/bitbucket.py -- Bitbucket as a `ScmProvider` (INTG-08 part A, plan §3.1-§3.3, §3.8).

One class for both editions, which speak different dialects (D1): **Bitbucket Cloud** (`https://bitbucket.org/<ws>`,
one workspace per connection, K26 a; its REST 2.0 API on its own host, `https://api.bitbucket.org/2.0`) and
**Bitbucket Data Center** (an installation address with its context path; REST 1.0 at `<address>/rest/api/latest`).
Every request goes through the connection's `IntegrationHttp` (its address, its CA bundle, https only, no redirect
followed, requests' own User-Agent), with `Accept: application/json`. The credential is one token, sent as
`Authorization: Bearer` whatever its kind (D3, K27 a): an Atlassian API token or an access token on Cloud, an HTTP
access token on Data Center. It never reaches a log line, an error sentence, a result or a repr; Bitbucket's own answer
is logged under a reference with every token shape masked (`_redact`).

The connection test (`test_connection`, steps in `info['steps']`):

- Cloud: `GET /2.0/user` (an API token only: an access token is not a user and cannot call it [B10]),
  `GET /2.0/workspaces/<ws>` (a project or repository access token gets 403 there: a warning, not a failure) and
  `GET /2.0/repositories/<ws>?pagelen=1`; the hourly rate-limit headers (`X-RateLimit-Limit`, `-Resource`, `-NearLimit`;
  Bitbucket sends no `Remaining`/`Reset` [B2]) go to `info['hourly']`. A 401 says that app passwords stopped working on
  2026-07-28 (D24: Bitbucket's answer does not tell an app password from an expired token, and the sentence is harmless).
- Data Center: `GET application-properties` without a credential [D1] for the version (K28 a: below 8.0 refused before
  the token goes anywhere, below 9.0 a warning; an installation that answers it only behind a login is asked again with
  the token), then `GET projects?limit=1` and `GET repos?limit=1` with the token. A redirect is a sign-in page (a wrong
  context path or a refused token), an HTML answer is not the API.

Rate limits (§3.8; code constants, not settings): requests of one connection are made one after another, at least
`CLOUD_MIN_INTERVAL_SECONDS` / `DC_MIN_INTERVAL_SECONDS` apart; a 429 puts the connection in a cool-down (`Retry-After`,
else `CLOUD_THROTTLE_COOLDOWN_SECONDS` / `DC_THROTTLE_COOLDOWN_SECONDS`) during which a call answers `rate_limited`
without a request; `X-RateLimit-NearLimit: true` holds the loops of parts B-D for `NEAR_LIMIT_HOLD_SECONDS`
(`near_limit_left`; read through `_common.Pacer.note`'s `on_headers` hook), never an interactive single request.

Part A implements the test, the address rule (`repository_path`: the connection's own workspace or context path only,
§3.3) and the clone address (`.git` on Cloud, `/scm/<key>/<slug>.git` on Data Center).

Part B is discovery (§3.4): `list_repositories` and `get_repository`.

- Cloud lists `GET /2.0/repositories/<workspace>?pagelen=100` and follows the answer's own `next`, never a page number
  built here: the address must be on the connection's API origin, name the same listing and not repeat a page, else the
  list is refused (a credential never goes to a second host). A repository is read by its `{uuid}` (Bitbucket takes it in
  place of the slug) or by `<workspace>/<slug>`. Its id is that uuid.
- Data Center lists `GET repos?limit=1000&start=n` and follows `nextPageStart` (it must advance). A repository whose
  `state` is not `AVAILABLE` is counted, not listed. Data Center has no read by id: a repository is read by
  `<KEY>/<slug>` (or the connection's own address), and a missing `defaultBranch` is filled by `default_branch`.
- Both stop at `DISCOVERY_MAX_PAGES` (`truncated`, `stopped='page_cap'`) and, after `X-RateLimit-NearLimit: true`, before
  the remaining pages (`stopped='rate_limit_reserve'`). Addresses are built from the connection; the answer's
  `links.*` is neither requested nor read. A refused or unreadable answer raises `BitbucketCallError` (DISC-01: no half
  list; a sentence with a reference, Bitbucket's own text only in the log).

Part C is refs, the tree, files and the clone (§3.5, D9-D12). A repository is named by the connection's own address
or by its kept form (`canonical_path`: Cloud `<workspace>/<repo>`, Data Center `<KEY>/<slug>`, a personal repository
`~<user>/<slug>`); anything else is not asked.

- `resolve_ref`: Cloud `refs/branches/{name}` (a `/` in the name stays in its encoded segment), then
  `refs/tags/{name}` (`target.hash`; Cloud's tag target is always a commit), and a 40-hex SHA at `commit/{sha}`. Data
  Center `branches?filterText=<ref>` and the exact `displayId` (`filterText` is "contains"; at most
  `DC_BRANCH_MAX_PAGES` pages), then `tags/{name}` and its `latestCommit` (an annotated tag's `hash` is the tag object,
  never used), and a SHA at `commits/{sha}` (Data Center takes no ref name there).
- `list_tree`: Cloud `src/{sha}/?max_depth=TREE_MAX_DEPTH&pagelen=100` and the answer's own `next` (the same listing
  on the API origin, not a page seen before); a directory at the depth limit has unlisted files, so the list is cut.
  With `scope_paths` (MS-SCOPE-01 follow-up) Cloud lists each scope directory on its own, `src/{sha}/{path}`, its pages
  and budget shared (a 404, a redirect or a file's bytes at a scope is an empty directory, not a failure).
  Data Center `files?at=<sha>&limit=1000&start=n` and `nextPageStart`. Cloud stops at `CLOUD_TREE_MAX_PAGES`, Data
  Center at `TREE_MAX_PAGES`; both at `TREE_MAX_ENTRIES` and `TREE_MAX_SECONDS`, and Cloud after
  `X-RateLimit-NearLimit: true`; a cut list says so.
- `get_file`: Cloud `src/{ref}/{path}` and Data Center `raw/{path}?at=<ref>`, raw and streamed, without
  `Accept: application/json`, cut at `FILE_READ_MAX_BYTES`. A redirect is never followed: Cloud's 301 for a Git LFS
  file (to Atlassian's media service, D10) and Data Center's sign-in redirect are None, and so are a Cloud directory
  listing, a sign-in page, 404, 403 and 5xx.
- `clone_url` is built from the connection's address (Cloud `https://bitbucket.org/<ws>/<repo>.git`, Data Center
  `<address>/scm/<key>/<slug>.git`), never from an answer's `links.clone`; the scan runner clones it instead of the
  Environment's address (D12), with the user name `x-token-auth` and the token as the password (D11).

Part D is the dependency update pull requests (§3.7, D14, D15) and the file address (`urls.file_url`'s Bitbucket
builder, D21).

- `list_dependency_updates`: Cloud `pullrequests?state=OPEN&pagelen=50&fields=...` and its own `next`, Data Center
  `pull-requests?state=OPEN&limit=100&...` and `nextPageStart`, at most `DEPENDENCY_PR_MAX_PAGES` per repository. A
  pull request counts by its source branch (`renovate/`, `dependabot/`), its author (`renovate`, the word `mend`) or
  its title (`dependency_bot`). A walk makes at most `CLOUD_DEPENDENCY_PR_MAX_REQUESTS` / `DC_DEPENDENCY_PR_MAX_REQUESTS`
  requests, stops on the near-limit hold and in a cool-down, and the next one starts where it stopped.
- `repository_web_url`: a repository's web address from the connection, which the pull request and file addresses
  build on (never an answer's `links.html`).

INTG-14 part C3: a working test also says what the credential is (`info['detected']`, the dictionary
`services/integrations/scopes.py` documents). Bitbucket lists no token's scopes, but a Cloud 403 says which it lacks
(`error.detail.granted` / `required`: community-sourced [B3], so a body without them is simply "not said"): a failed step
carries them (`scope_error`, `missing_scopes`, `granted_scopes`), and a Cloud test that passed asks once for the pull
requests of the first listed repository (`pullrequests?pagelen=1`), which proves Dependency updates when it answers and,
when it is refused, gives the token's `granted` list. Data Center has no scopes: its token is judged by the project and
repository steps. Information only (K41 a): the extra request never fails the test, nothing of it is stored, only the
path and the status are logged, and scope names are taken from an answer only when they have the shape of a scope.
"""
import json
import logging
import re
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import NamedTuple
from urllib.parse import quote, unquote, urlsplit

from services.integrations import errors, providers
from services.integrations.errors import IntegrationFailure, IntegrationResult
from services.integrations.http import IntegrationRequestError, body_text, header_value
from services.integrations.providers import (AUTH_BITBUCKET_ACCESS_TOKEN, AUTH_BITBUCKET_API_TOKEN, CLOUD)
from services.integrations.scm import _common
from services.integrations.scm.base import RepositoryInfo, ScmProvider, private_of
from services.integrations.urls import normalise_host

logger = logging.getLogger(__name__)

# -- §3.8, §3.13: code constants ---------------------------------------------------------------------------------------

#: Extra attempts per request (3 in all; `http.MAX_ATTEMPTS_READ`), for the clients this provider makes itself.
RETRIES = 2
#: The least time between two requests of one connection: Cloud's hourly budget is the limit, Data Center's token
#: bucket refills 5 a second [D3], so 4 a second stays under it.
CLOUD_MIN_INTERVAL_SECONDS = 0.1
DC_MIN_INTERVAL_SECONDS = 0.25
#: The cool-down after a 429 that names no `Retry-After`: Cloud's window is an hour, Data Center's bucket refills in
#: about 12 seconds.
CLOUD_THROTTLE_COOLDOWN_SECONDS = 300
DC_THROTTLE_COOLDOWN_SECONDS = 15
#: How long `X-RateLimit-NearLimit: true` holds the loops of parts B-D (interactive single requests go on).
NEAR_LIMIT_HOLD_SECONDS = 900
#: Data Center versions (K28 a): below `DC_MIN_VERSION` refused (no project or repository tokens, no `BBDC-` prefix
#: before 8.0 [D2]), below `DC_WARN_BELOW` a warning (out of Atlassian support [D4]).
DC_MIN_VERSION = (8, 0)
DC_WARN_BELOW = (9, 0)
CLONE_USERNAME = 'x-token-auth'
#: A Data Center project key, or `~<user>` for a user's personal project (INTG-08 part C: a user slug may carry `.`
#: and `-`, `~john.smith`; a name of dots only is no user), and a repository slug as addresses carry them.
DC_PROJECT_KEY = re.compile(r'^(?:~(?!\.+$)[A-Za-z0-9._-]{1,255}|[A-Za-z][A-Za-z0-9_]*)$')
REPOSITORY_SLUG = re.compile(r'^[a-z0-9._-]{1,128}$')
#: The page segments that may follow a repository in an address someone copied from the browser; anything after them
#: is dropped (§3.3). Anything else after the repository is not a repository address.
CLOUD_PAGE_SEGMENTS = frozenset({'src', 'branches', 'commits', 'pull-requests'})
DC_PAGE_SEGMENTS = frozenset({'browse', 'commits', 'branches', 'pull-requests'})
#: Atlassian's token prefixes (§3.13): an API token `ATATT`, an access token `ATCTT`, a Data Center token `BBDC-`, an
#: app password `ATBB`. Used to mask Bitbucket's answers before they are logged and to warn about an odd paste.
TOKEN_PREFIXES = ('BBDC-', 'ATATT', 'ATCTT', 'ATBB')
_TOKEN_TEXT = re.compile(r'(?:BBDC-|ATATT|ATCTT|ATBB)[A-Za-z0-9+/=_-]{6,}')

#: Discovery (part B, §3.4, §3.13). A Cloud repository's uuid (braces, lower case), a Data Center repository's id.
CLOUD_UUID = re.compile(r'^\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$')
DC_REPOSITORY_ID = re.compile(r'^[1-9][0-9]{0,17}$')
#: At most this many pages of one listing (Cloud 50 x 100, Data Center 50 x 1 000), then `truncated`.
DISCOVERY_MAX_PAGES = 50
CLOUD_PAGELEN = 100
DC_PAGE_LIMIT = 1000
#: Cloud's partial answers (`fields`): what a row needs and nothing of `links.*`.
CLOUD_REPOSITORY_FIELDS = ('uuid,slug,full_name,name,is_private,mainbranch.name,project.key,project.name,'
                           'project.is_private')
CLOUD_LIST_FIELDS = 'next,' + ','.join(f'values.{name}' for name in CLOUD_REPOSITORY_FIELDS.split(','))
#: `project.key` as Cloud writes it.
CLOUD_PROJECT_KEY = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
STOPPED_PAGE_CAP = 'page_cap'
STOPPED_NEAR_LIMIT = 'rate_limit_reserve'
DISCOVERY_LOG_TAG = 'BITBUCKET_DISCOVERY'
NAME_MAX = 255

#: Part C (§3.5, §3.8, §3.13).
TREE_MAX_DEPTH = 16
#: Data Center's walk: 50 pages of 1,000 files (the entry cap below is the same 50,000).
TREE_MAX_PAGES = 50
#: Cloud's walk (MS-SCOPE-01 follow-up): 120 pages of 100 entries, files and directories alike, so a repository of about
#: 10,000 entries is read whole with headroom (the old 50 pages cut one at about 5,000, before its root lock files).
#: One page is one repository request and Cloud allows 1,000 an hour per token, so a full walk spends 12% of the hour;
#: `X-RateLimit-NearLimit` still ends it. A code constant, not a setting.
CLOUD_TREE_MAX_PAGES = 120
#: The whole walk's time budget, checked before each request: the Check button runs it inside the web request (the
#: ingress waits 60 s), so a slow Bitbucket ends the walk, `truncated`, instead of the page.
TREE_MAX_SECONDS = 30
TREE_MAX_ENTRIES = 50_000
DC_TREE_PAGE_LIMIT = 1000
FILE_READ_MAX_BYTES = 1024 * 1024
#: Data Center's `branches?filterText=` is "contains": at most this many pages of 100 are read for the exact name.
DC_BRANCH_MAX_PAGES = 5
DC_BRANCH_PAGE_LIMIT = 100
REF_LOG_TAG = 'BITBUCKET_REF'
TREE_LOG_TAG = 'BITBUCKET_TREE'
FILE_LOG_TAG = 'BITBUCKET_FILE'
#: The entry types of Cloud's `src` directory listing.
CLOUD_SRC_TYPES = frozenset({'commit_file', 'commit_directory', 'commit_link'})

#: Part D (§3.7, §3.8, D15): requests one dependency walk of a connection may make before it stops and the next walk
#: goes on from there. Cloud's budget is 1 000 repository requests an hour per token [B2]; a refresh every 10 minutes
#: at 100 leaves 400 an hour for everything else. Data Center's bucket refills 5 a second [D3].
CLOUD_DEPENDENCY_PR_MAX_REQUESTS = 100
DC_DEPENDENCY_PR_MAX_REQUESTS = 300
#: Pages of open pull requests read per repository, and their size (Cloud's `pagelen` caps at 50 for pull requests).
DEPENDENCY_PR_MAX_PAGES = 3
CLOUD_PR_PAGELEN = 50
DC_PR_PAGE_LIMIT = 100
#: Cloud's partial answer (`fields`): only what the page shows; the answer's `links` are not even asked for.
CLOUD_PR_FIELDS = ('next,values.id,values.title,values.state,values.draft,values.created_on,'
                   'values.author.display_name,values.author.nickname,values.source.branch.name')
#: D14: a pull request is a dependency update when its source branch starts with one of these (the value is the bot),
#: or an author name has `renovate` in it or the word `mend` (the Mend app's user; a word, so "Mendes" is not one), or
#: its title starts as Renovate's do. Bitbucket pull requests carry no labels.
DEPENDENCY_BRANCH_PREFIXES = {'renovate/': 'renovate', 'dependabot/': 'dependabot'}
DEPENDENCY_BOT_NAMES = ('renovate', 'mend')
DEPENDENCY_LOG_TAG = 'BITBUCKET_DEPENDENCY_PRS'
#: Why a dependency walk stopped before its end (`last_walk['stopped']`).
STOPPED_BUDGET = 'budget'
STOPPED_HELD = 'near_limit'
STOPPED_RATE_LIMITED = 'rate_limited'
_WORDS = re.compile(r'[a-z0-9]+')
#: A dependency walk's answer for a repository it had to stop before.
_PAUSED = object()
#: Characters a path segment keeps as they are (RFC 3986 unreserved plus `@` and `+`), as `urls` encodes them.
_PATH_SAFE = "-._~@+"
_SHA = re.compile(r'[0-9a-f]{40}')

TEST_LOG_TAG = 'BITBUCKET_CONNECTION_TEST'
#: INTG-14 part C3: a scope as Bitbucket Cloud writes one (`read:repository:bitbucket`, `repository:write`, `pullrequest`):
#: only text of this shape is ever quoted from an answer.
SCOPE_NAME = re.compile(r'^[a-z][a-z0-9_.-]{0,63}(?::[a-z0-9_.-]{1,64}){0,3}$')
SCOPE_NAMES_MAX = 40
ACCEPT_JSON = {'Accept': 'application/json'}

#: The connection test's steps (`IntegrationResult.info['steps'][n]['key']`); the page names them.
STEP_USER = 'user'
STEP_WORKSPACE = 'workspace'
STEP_REPOSITORIES = 'repositories'
STEP_VERSION = 'version'
STEP_PROJECTS = 'projects'

_HTML = re.compile(r'^\s*(?:<!doctype html|<html)', re.IGNORECASE)
_VERSION = re.compile(r'^(\d{1,4})\.(\d{1,4})(?:\.\d{1,6})?(?:[-.][0-9A-Za-z.-]{0,24})?$')
_UNSET = object()
#: A read that got no usable answer (a refusal, a request that failed): distinct from None, "there is none".
_NO_ANSWER = object()


def reset_pacing(connection_key=None):
    """Forget the pacing, hold, cool-down and near-limit hold of one connection (every connection when None)."""
    _common.reset_pacing(connection_key)


def _is_cloud(connection):
    return getattr(connection, 'edition', None) == CLOUD


def _version_tuple(text):
    match = _VERSION.match(str(text or '').strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


class Pacer(_common.Pacer):
    """The edition's least interval between requests; a 429 starts a cool-down; `X-RateLimit-NearLimit: true` holds
    the loops for `NEAR_LIMIT_HOLD_SECONDS` (the hold is part of the connection's shared pacing state)."""

    def __init__(self, key, cloud, **kwargs):
        super().__init__(key, **kwargs)
        self.cloud = cloud

    def interval(self):
        return CLOUD_MIN_INTERVAL_SECONDS if self.cloud else DC_MIN_INTERVAL_SECONDS

    def note(self, response, on_headers=None):
        """The cool-down's seconds when `response` is a 429; otherwise None. Every answer's headers go through
        `on_headers` first (`read_near_limit` unless the caller gives another), so a near-limit 200 starts the hold."""
        super().note(response, on_headers=on_headers or self.read_near_limit)
        if response.status_code != 429:
            return None
        headers = getattr(response, 'headers', None)
        retry_after = errors.parse_retry_after(header_value(headers, 'Retry-After'))
        seconds = retry_after if retry_after else (
            CLOUD_THROTTLE_COOLDOWN_SECONDS if self.cloud else DC_THROTTLE_COOLDOWN_SECONDS)
        self.start_cooldown(seconds)
        return seconds

    def read_near_limit(self, headers):
        """`X-RateLimit-NearLimit: true` (Cloud [B2]; less than 20% of the hour left) holds the connection's loops for
        `NEAR_LIMIT_HOLD_SECONDS`."""
        if str(header_value(headers, 'X-RateLimit-NearLimit') or '').strip().lower() == 'true':
            self.hold_loops(NEAR_LIMIT_HOLD_SECONDS)

    def near_limit_left(self):
        """Seconds the loops still wait after a near-limit answer (rounded up), 0 when none."""
        return self.loops_held_left()


# -- addresses (§3.3) --------------------------------------------------------------------------------------------------

class RepositoryPath(NamedTuple):
    """A repository of a connection: Cloud's (workspace, slug), Data Center's (project key, slug); a personal Data
    Center project is `~<user>`."""

    namespace: str
    slug: str

    @property
    def path(self):
        return f'{self.namespace}/{self.slug}'


def _segments(path):
    """The decoded segments of a repository path, or None when one is empty, `.` or `..` (split before decoding, so a
    `%2F` stays in its segment)."""
    raw = str(path or '').strip().strip('/')
    if raw.endswith('.git'):
        raw = raw[:-4]
    segments = [unquote(segment) for segment in raw.split('/')] if raw else []
    if not segments or any(segment in ('', '.', '..') for segment in segments):
        return None
    return segments


def _slug(text):
    slug = str(text or '').lower()
    return slug if REPOSITORY_SLUG.match(slug) and slug not in ('.', '..') else None


def _project_key(text):
    key = str(text or '')
    if not DC_PROJECT_KEY.match(key):
        return None
    return key.lower() if key.startswith('~') else key.upper()


def _tail_allowed(rest, pages):
    return not rest or rest[0].lower() in pages


def repository_path(connection, path, host=None):
    """`RepositoryPath` for a repository path on `host` (the connection's own host when None), or None.

    Only the connection's own repositories are read (§3.9): on Cloud the path must start with the connection's
    workspace (`<ws>/<repo>`, a browser page such as `/src/main/...` after it is dropped); on Data Center with the
    connection's context path, then `projects/<KEY>/repos/<slug>` (the web shape discovery writes), `users/<name>/repos/
    <slug>` (a personal repository) or `scm/<key>/<slug>` (the clone shape; `.git` dropped). Project keys compare
    without case. Another workspace, another context path, another host, or a page Bitbucket does not have, is None:
    no request goes to it."""
    segments = _segments(path)
    if segments is None:
        return None
    connection_host = normalise_host(getattr(connection, 'host', None))
    if (normalise_host(host) or connection_host) != connection_host:
        return None
    if _is_cloud(connection):
        workspace = providers.bitbucket_workspace(getattr(connection, 'web_url', None))
        if not workspace or len(segments) < 2 or segments[0].lower() != workspace:
            return None
        slug = _slug(segments[1])
        if slug is None or not _tail_allowed(segments[2:], CLOUD_PAGE_SEGMENTS):
            return None
        return RepositoryPath(workspace, slug)
    prefix = [segment.lower() for segment in urlsplit(str(connection.web_url)).path.split('/') if segment]
    if [segment.lower() for segment in segments[:len(prefix)]] != prefix:
        return None
    rest = segments[len(prefix):]
    if len(rest) >= 4 and rest[0].lower() in ('projects', 'users') and rest[2].lower() == 'repos':
        key = _project_key(rest[1] if rest[0].lower() == 'projects' else f'~{rest[1]}')
        slug, tail = _slug(rest[3]), rest[4:]
    elif len(rest) == 3 and rest[0].lower() == 'scm':
        key, slug, tail = _project_key(rest[1]), _slug(rest[2]), []
    else:
        return None
    if key is None or slug is None or not _tail_allowed(tail, DC_PAGE_SEGMENTS):
        return None
    return RepositoryPath(key, slug)


def canonical_path(connection, path, host=None):
    """The one form a repository path of `connection` is kept in (a manual scan's `scm_project_path`, AI review's
    repository path), or None when `repository_path` refuses it: Cloud `<workspace>/<repo>`, Data Center `<KEY>/<slug>`
    (the key in upper case) and a personal repository `~<user>/<slug>` (lower case), whichever address shape the
    Environment names (web, clone or a page of the repository)."""
    found = repository_path(connection, path, host)
    return found.path if found is not None else None


def locate(connection, value):
    """The `RepositoryPath` an id-or-path value names on `connection`, or None (nothing is asked then). Cloud:
    `<workspace>/<slug>` or the connection's own address. Data Center: `KEY/slug` (a personal one `~user/slug`) or the
    connection's own address, with its context path."""
    text = value.strip() if isinstance(value, str) else ''
    if not text:
        return None
    if '://' in text:
        try:
            parts = urlsplit(text)
            host = parts.hostname
            userinfo = parts.username is not None
        except ValueError:
            return None
        if parts.scheme.lower() not in ('http', 'https') or userinfo or not host:
            return None
        return repository_path(connection, parts.path, host)
    found = repository_path(connection, text)
    if found is None and not _is_cloud(connection):
        segments = _segments(text)
        if segments and len(segments) == 2:
            key, slug = _project_key(segments[0]), _slug(segments[1])
            if key and slug:
                return RepositoryPath(key, slug)
    return found


def _epoch_ms_iso(value):
    """Data Center's epoch milliseconds as an ISO 8601 UTC time (`2026-09-20T10:11:12Z`), or None."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value / 1000, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (OverflowError, OSError, ValueError):
        return None


def repository_web_url(connection, found):
    """The web address of the repository `found` (a `RepositoryPath` of `connection`), from the connection alone:
    Cloud `https://bitbucket.org/<ws>/<repo>`, Data Center `<address>/projects/<KEY>/repos/<slug>` (a personal one
    `<address>/users/<user>/repos/<slug>`). The names are percent-encoded; nothing comes from an answer."""
    if _is_cloud(connection):
        return (f'https://{providers.BITBUCKET_CLOUD_HOST}/{quote(found.namespace, safe="")}/'
                f'{quote(found.slug, safe="")}')
    base = str(connection.web_url).rstrip('/')
    if found.namespace.startswith('~'):
        return f'{base}/users/{quote(found.namespace[1:], safe="")}/repos/{quote(found.slug, safe="")}'
    return f'{base}/projects/{quote(found.namespace, safe="")}/repos/{quote(found.slug, safe="")}'


def dependency_bot(source_branch, author_names, title):
    """(whether a pull request is a dependency update, the bot) by D14, in this order: the source branch's prefix
    (`renovate/`, `dependabot/`; a full `refs/heads/` name too), an author name (`renovate` in it, or the word `mend`:
    both are Renovate), the title's prefix (`chore(deps):`, `fix(deps):`). The bot comes from the branch, else the
    author, else it is `unknown` (a title names none)."""
    from services.integrations.scm import dependency_updates as deps
    branch = source_branch if isinstance(source_branch, str) else ''
    if branch.startswith('refs/heads/'):
        branch = branch[len('refs/heads/'):]
    for prefix, bot in DEPENDENCY_BRANCH_PREFIXES.items():
        if branch.startswith(prefix):
            return True, bot
    names = author_names if isinstance(author_names, (list, tuple)) else ()
    text = ' '.join(name for name in names if isinstance(name, str)).lower()
    renovate, mend = DEPENDENCY_BOT_NAMES
    if renovate in text or mend in _WORDS.findall(text):
        return True, deps.BOT_RENOVATE
    if isinstance(title, str) and title.startswith(deps.TITLE_PREFIXES):
        return True, deps.BOT_UNKNOWN
    return False, deps.BOT_UNKNOWN


class _Stop(Exception):
    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


class BitbucketCallError(Exception):
    """A Bitbucket call that failed: `failure` is the classified `IntegrationFailure` (a sentence with a reference,
    never Bitbucket's own text)."""

    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


# -- discovery (part B): ids and rows ------------------------------------------------------------------------------------

def cloud_uuid(value):
    """`value` as a Cloud repository uuid (`{...}`, lower case), or None."""
    text = value.strip().lower() if isinstance(value, str) else ''
    return text if CLOUD_UUID.match(text) else None


def dc_repository_id(value):
    """`value` as a Data Center repository id (digits as text), or None."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    text = value.strip() if isinstance(value, str) else ''
    return text if DC_REPOSITORY_ID.match(text) else None


def repository_id(connection, value):
    """`value` as an id of one of `connection`'s repositories (Cloud's uuid, Data Center's number), or None."""
    return cloud_uuid(value) if _is_cloud(connection) else dc_repository_id(value)


def _text(value, limit=NAME_MAX):
    """A name as text (trimmed, cut), or None when it is not a non-empty string."""
    return (value.strip()[:limit] or None) if isinstance(value, str) else None


def _cloud_info(body, connection):
    workspace = providers.bitbucket_workspace(getattr(connection, 'web_url', None))
    rid, slug = cloud_uuid(body.get('uuid')), _slug(body.get('slug'))
    if not workspace or rid is None or slug is None:
        return None
    full_name = body.get('full_name')
    if isinstance(full_name, str) and full_name.partition('/')[0].lower() != workspace:
        return None
    project = body.get('project') if isinstance(body.get('project'), dict) else {}
    key = project.get('key')
    key = key if isinstance(key, str) and CLOUD_PROJECT_KEY.match(key) else None
    branch = body.get('mainbranch')
    branch = _text(branch.get('name')) if isinstance(branch, dict) else None
    private = body.get('is_private') if isinstance(body.get('is_private'), bool) else None
    visibility = None if private is None else ('private' if private else 'public')
    return RepositoryInfo(
        id=rid, full_path=f'{workspace}/{slug}', namespace=_text(project.get('name')) or workspace, name=slug,
        web_url=f'https://{providers.BITBUCKET_CLOUD_HOST}/{quote(workspace, safe="")}/{quote(slug, safe="")}',
        default_branch=branch, private=private_of(visibility, private), visibility=visibility, archived=False,
        provider='bitbucket', project_key=key, personal=False)


def _dc_info(body, connection):
    rid, slug = dc_repository_id(body.get('id')), _slug(body.get('slug'))
    project = body.get('project') if isinstance(body.get('project'), dict) else None
    key = _project_key(project.get('key')) if project else None
    if rid is None or slug is None or key is None:
        return None
    personal = key.startswith('~') or str(project.get('type') or '').upper() == 'PERSONAL'
    base = str(connection.web_url).rstrip('/')
    if key.startswith('~'):
        web_url = f'{base}/users/{quote(key[1:], safe="")}/repos/{quote(slug, safe="")}'
    else:
        web_url = f'{base}/projects/{quote(key, safe="")}/repos/{quote(slug, safe="")}'
    public = body.get('public') if isinstance(body.get('public'), bool) else (
        project.get('public') if isinstance(project.get('public'), bool) else None)
    visibility = None if public is None else ('public' if public else 'private')
    branch = body.get('defaultBranch')
    branch = branch[len('refs/heads/'):] if isinstance(branch, str) and branch.startswith('refs/heads/') else None
    return RepositoryInfo(
        id=rid, full_path=f'{key}/{slug}', namespace=_text(project.get('name')) or key, name=slug, web_url=web_url,
        default_branch=branch or None, private=private_of(visibility), visibility=visibility,
        archived=body.get('archived') is True, provider='bitbucket', project_key=key, personal=personal)


def repository_info(body, connection):
    """One Bitbucket repository object as `RepositoryInfo`, or None when it is not one (no valid id, slug or project).
    The address is the connection's own plus the encoded names, never the answer's `links.*`. `namespace` is the
    project's name (Cloud falls back to the workspace when the repository has no project), `project_key` its key, and
    `full_path` is `<workspace>/<slug>` on Cloud and `<KEY>/<slug>` on Data Center."""
    if not isinstance(body, dict):
        return None
    return _cloud_info(body, connection) if _is_cloud(connection) else _dc_info(body, connection)


def _cloud_listing(body):
    """Whether a Cloud `src` answer is a directory listing (a page of `commit_file`/`commit_directory` entries)
    rather than a file's own bytes: a JSON file has none of this shape."""
    if not isinstance(body, dict) or 'pagelen' not in body or not isinstance(body.get('values'), list):
        return False
    return all(isinstance(item, dict) and item.get('type') in CLOUD_SRC_TYPES for item in body['values'])


def _json_object(data):
    """`data` (bytes) as a JSON object, or None when it is not one (or not whole: a file cut at the read cap)."""
    if not data.lstrip()[:1] == b'{':
        return None
    try:
        body = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return None
    return body if isinstance(body, dict) else None


def _unavailable(body):
    """Whether a Data Center repository object says it is not `AVAILABLE` (being created, failed, ...)."""
    return isinstance(body, dict) and str(body.get('state') or 'AVAILABLE').strip().upper() != 'AVAILABLE'


def _scope_names(value):
    """The scope names in a list an answer sent (`error.detail.granted`): only text shaped like a scope, each once; None
    when it is not a list at all (the field is not there)."""
    if not isinstance(value, list):
        return None
    names = [item.strip() for item in value if isinstance(item, str) and SCOPE_NAME.match(item.strip())]
    return list(dict.fromkeys(names))[:SCOPE_NAMES_MAX]


def scope_refusal(body):
    """`(is_scope_refusal, granted, required)` for a Cloud 403 body (`{"error": {"message": "Your credentials lack one or
    more required privilege scopes.", "detail": {"granted": [...], "required": [...]}}}`, [B3]). Tolerant: a body that is
    not that shape, or has no `detail`, gives `(False, None, None)` or the parts it has; `granted` / `required` are None
    when the field is absent, never an empty list that would read as "none"."""
    error = body.get('error') if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return False, None, None
    detail = error.get('detail') if isinstance(error.get('detail'), dict) else {}
    granted, required = _scope_names(detail.get('granted')), _scope_names(detail.get('required'))
    message = error.get('message') if isinstance(error.get('message'), str) else ''
    return bool(required) or 'privilege scope' in message.lower(), granted, required


class BitbucketScmProvider(ScmProvider):
    """Bitbucket over one connection. `http` is the connection's client (`connections.http_for`), made here when the
    caller gave none. `secret` is the stored token when the caller already read it (tests); otherwise it is read when
    needed."""

    provider = 'bitbucket'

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
        # A closure, so the token is no attribute of this object (`vars()` of a provider shows none).
        self._read_secret = read_secret
        self._settings = settings
        self._clock = clock or time.monotonic
        self._cloud = _is_cloud(connection)
        self._pacer = Pacer(getattr(connection, 'key', None) or getattr(connection, 'id', None), self._cloud,
                            clock=self._clock, wall_clock=wall_clock, sleep=sleep)
        self._cooldown = None
        #: What the last `list_repositories` saw (see there); {} until one ran.
        self.last_listing = {}

    def __repr__(self):
        return f'<BitbucketScmProvider {getattr(self.connection, "key", "?")} {self.connection.auth_kind}>'

    __str__ = __repr__

    @property
    def cloud(self):
        return self._cloud

    @property
    def product(self):
        """How the sentences name this edition."""
        return 'Bitbucket' if self._cloud else 'Bitbucket Data Center'

    @property
    def workspace(self):
        return providers.bitbucket_workspace(getattr(self.connection, 'web_url', None)) if self._cloud else None

    def near_limit_left(self):
        return self._pacer.near_limit_left()

    # -- clients and sending ----------------------------------------------------------------------------------------

    def _client(self, clients, *, secret=_UNSET):
        """A client of this connection: the caller's (with the token) when it gave one, else one made here (closed by
        the test). `secret=None` makes a client without any credential (Data Center's `application-properties`)."""
        from services.integrations.connections import http_for
        if secret is _UNSET and self.http is not None:
            return self.http
        retries = self.http.retries if self.http is not None else RETRIES
        token = self._read_secret() if secret is _UNSET else secret
        http = http_for(self.connection, settings=self._settings, secret=token, retries=retries)
        clients.append(http)
        return http

    def _redact(self, text):
        """`text` without the token, any Atlassian token shape and any JWT (Bitbucket's answers are logged masked)."""
        text = str(text)
        secret = self._read_secret()
        if secret and len(secret) >= 6:
            text = text.replace(secret, '***')
        text = _TOKEN_TEXT.sub('***', text)
        return _common.JWT_TEXT.sub('***', text)

    def _send(self, http, path, *, params=None, accept_json=True, stream=False):
        """One GET through the connection's pacing; the response, whatever its status. A connection in cool-down gets
        `_Stop(rate_limited)` without a request; a request that got no answer raises `IntegrationRequestError`.
        `accept_json=False` sends no `Accept: application/json` (a file's raw bytes, part C); `stream=True` leaves the
        body unread for a capped read."""
        left = self._pacer.cooldown_left()
        if left:
            raise _Stop(IntegrationFailure(
                f'{self.product} asked this connection to wait: no request is sent to it for {left} more seconds.',
                error_class=errors.RATE_LIMITED, retry_after=left))
        self._pacer.wait_turn()
        response = http.request('GET', path, params=params, headers=dict(ACCEPT_JSON) if accept_json else None,
                                stream=stream)
        self._cooldown = self._pacer.note(response)
        return response

    @staticmethod
    def _body_text(response):
        """At most `http.ERROR_BODY_MAX_BYTES` of the answer as text (sec-082b L5: a streamed file read's refusal is
        not read whole either)."""
        return body_text(response)

    @staticmethod
    def _html(response, body=''):
        media = str(header_value(getattr(response, 'headers', None), 'Content-Type') or '').split(';')[0].strip()
        return media.lower() == 'text/html' or bool(_HTML.match(body or ''))

    @staticmethod
    def _json(response):
        try:
            return response.json()
        except ValueError:
            return None

    def _refusal(self, response, log_tag=TEST_LOG_TAG):
        """The `IntegrationFailure` for an answer that is not the one asked for: a fixed sentence with a reference.
        Bitbucket's own answer goes to the log under that reference, masked."""
        reference = uuid.uuid4().hex[:12]
        status = response.status_code
        headers = getattr(response, 'headers', None)
        body = self._body_text(response)
        logger.warning('[%s] [correlation_id=%s] HTTP %s (request id %s): %s', log_tag, reference, status,
                       header_value(headers, 'X-Request-Id') or header_value(headers, 'X-AREQUESTID') or '-',
                       self._redact(body)[:2000])
        retry_after = errors.parse_retry_after(header_value(headers, 'Retry-After'))
        error_class = errors.classify_status(status)
        if 300 <= status < 400:
            if self._cloud:
                error_class = errors.REJECTED
                sentence = 'Bitbucket answered with a redirect, not with its API: check the address'
            else:
                error_class = errors.AUTH
                sentence = ('Bitbucket Data Center answered with a sign-in page: check the context path of the address '
                            'and the token')
        elif status < 300 or (status == 404 and self._html(response, body)):
            error_class = errors.REJECTED
            sentence = (f'{self.product} answered HTTP {status}, but not with its API: check the address'
                        + ('' if self._cloud else ' and its context path'))
        elif status == 429:
            error_class = errors.RATE_LIMITED
            retry_after = retry_after if retry_after is not None else self._cooldown
            sentence = f'{self.product} asked for a pause: the rate limit is spent'
        elif status == 401 and self._cloud:
            sentence = ('Bitbucket rejected the credential. App passwords stopped working on 2026-07-28: create an API '
                        'token or an access token')
        elif status == 401:
            sentence = ('Bitbucket Data Center rejected the token: it may have expired or been revoked, or it lacks '
                        'Read on the project')
        elif status == 403 and self._cloud:
            sentence = ("Bitbucket denied access: the token's scopes are not enough, or it cannot see this workspace")
        elif status == 403:
            sentence = ('Bitbucket Data Center denied access: the token needs Read on the project and on its '
                        'repositories')
        elif status == 404 and self._cloud:
            sentence = f'Bitbucket found no workspace {self.workspace}: check the address'
        elif status == 404:
            sentence = 'Bitbucket Data Center answered 404: check the address and its context path'
        else:
            sentence = f'{self.product} returned HTTP {status}'
        return IntegrationFailure(f'{sentence} (reference {reference}).', status=status, error_class=error_class,
                                  retry_after=retry_after)

    # -- the connection test ----------------------------------------------------------------------------------------

    def test_connection(self):
        """Step by step (`info['steps']`), see the module docstring. The first failing step ends the test, with its
        class and a sentence carrying a reference; Bitbucket's own answer is only in the log."""
        started = self._clock()
        steps = []
        info = {'steps': steps}
        clients = []
        self._cooldown = None
        try:
            if not self._read_secret():
                raise _Stop(errors.not_configured('No Bitbucket token is set.'))
            message = self._test_cloud(steps, info, clients) if self._cloud else self._test_dc(steps, info, clients)
        except _Stop as stop:
            return self._test_result(started, info, failure=stop.failure)
        except IntegrationRequestError as exc:
            return self._test_result(started, info, failure=exc.failure)
        except ValueError as exc:
            # The address or the token cannot be used by a client (the message names the rule, not the value).
            return self._test_result(started, info, failure=IntegrationFailure(str(exc), error_class=errors.REJECTED))
        finally:
            for client in clients:
                client.close()
        return self._test_result(started, info, message=message)

    def _test_cloud(self, steps, info, clients):
        workspace = self.workspace
        if not workspace:
            raise _Stop(IntegrationFailure('The address is not https://bitbucket.org/<workspace>.',
                                           error_class=errors.REJECTED))
        http = self._client(clients)
        api_token = self.connection.auth_kind == AUTH_BITBUCKET_API_TOKEN
        login = None
        if api_token:
            request = 'GET /2.0/user'
            body = self._get(http, 'user', steps, STEP_USER, request, info)
            login = str(body.get('display_name') or '')[:120] or None
            self._step(steps, STEP_USER, request, 200, login=login)

        request = f'GET /2.0/workspaces/{workspace}'
        response = self._send(http, f'workspaces/{quote(workspace, safe="")}')
        try:
            self._note_hourly(response, info)
            if (response.status_code == 403 and self.connection.auth_kind == AUTH_BITBUCKET_ACCESS_TOKEN
                    and not self._html(response, '')):
                # A project or repository access token cannot read its workspace (B9, B10): not a failure.
                self._step(steps, STEP_WORKSPACE, request, 403, ok=True, warning=True)
                workspace_read = False
            else:
                body = self._checked(response, steps, STEP_WORKSPACE, request)
                private = body.get('is_private')
                self._step(steps, STEP_WORKSPACE, request, response.status_code,
                           private=private if isinstance(private, bool) else None)
                workspace_read = True
        finally:
            response.close()

        request = f'GET /2.0/repositories/{workspace}?pagelen=1'
        body = self._get(http, f'repositories/{quote(workspace, safe="")}', steps, STEP_REPOSITORIES, request, info,
                         params={'pagelen': 1})
        values = body.get('values') if isinstance(body.get('values'), list) else []
        size = body.get('size') if isinstance(body.get('size'), int) and not isinstance(body.get('size'), bool) \
            else None
        facts = {'total_count': size} if size is not None else {'count': len(values), 'more': bool(body.get('next'))}
        self._step(steps, STEP_REPOSITORIES, request, 200, **facts)
        if not workspace_read and (size == 1 or (size is None and len(values) == 1 and not body.get('next'))):
            # A repository access token sees its one repository: discovery needs a workspace or project token.
            info['single_repository'] = True
        info['clone'] = {'address': f"https://{providers.BITBUCKET_CLOUD_HOST}/{workspace}/<repository>.git",
                         'username': CLONE_USERNAME}
        detected = self._detected('api_token' if api_token else 'access_token', login,
                                  {'discovery': True} if workspace_read else {})
        self._probe_pull_requests(http, values, detected)
        info['detected'] = detected
        if api_token:
            return 'Bitbucket accepted the API token.'
        return 'Bitbucket accepted the access token.'

    def _test_dc(self, steps, info, clients):
        request = 'GET /rest/api/latest/application-properties'
        anonymous = self._client(clients, secret=None)
        response = self._send(anonymous, 'application-properties')
        credential_sent = False
        if response.status_code in (401, 403) and not self._html(response, ''):
            # An installation that answers it only behind a login: ask again, with the token, on the same address.
            response.close()
            response = self._send(self._client(clients), 'application-properties')
            credential_sent = True
        try:
            body = self._checked(response, steps, STEP_VERSION, request, credential_sent=credential_sent)
        finally:
            response.close()
        version_text = str(body.get('version') or '').strip()
        version = _version_tuple(version_text)
        if version is None:
            self._step(steps, STEP_VERSION, request, 200, ok=False, credential_sent=credential_sent)
            raise _Stop(self._not_the_api(200))
        shown = version_text[:32]
        if version < DC_MIN_VERSION:
            self._step(steps, STEP_VERSION, request, 200, ok=False, version=shown, credential_sent=credential_sent)
            raise _Stop(errors.unsupported(
                f'Bitbucket Data Center {shown} is older than 8.0: this connection needs 8.0 or later (project and '
                f'repository HTTP access tokens). Upgrade it before connecting.'))
        warning = version < DC_WARN_BELOW
        self._step(steps, STEP_VERSION, request, 200, version=shown, credential_sent=credential_sent,
                   warning=warning)
        if warning:
            info['version_warning'] = True

        http = self._client(clients)
        for key, path in ((STEP_PROJECTS, 'projects'), (STEP_REPOSITORIES, 'repos')):
            request = f'GET /rest/api/latest/{path}?limit=1'
            body = self._get(http, path, steps, key, request, info, params={'limit': 1})
            values = body.get('values') if isinstance(body.get('values'), list) else []
            self._step(steps, key, request, 200, count=len(values), more=body.get('isLastPage') is False)
        info['clone'] = {'address': f"{str(self.connection.web_url).rstrip('/')}/scm/<key>/<slug>.git",
                         'username': CLONE_USERNAME}
        # No scopes on Data Center: the project and the repository steps passed, so the token reads both (INTG-14 C3).
        info['detected'] = self._detected('http_token', None, {'discovery': True})
        return 'Bitbucket Data Center accepted the HTTP access token.'

    @staticmethod
    def _detected(token_kind, login, probes):
        """`scopes.py`'s `detected` dictionary for Bitbucket: Bitbucket lists no scopes (None: "not reported")."""
        return {'scopes': None, 'scope_source': None, 'expires_at': None, 'token_kind': token_kind, 'login': login,
                'token_name': None, 'probes': dict(probes)}

    def _probe_pull_requests(self, http, values, detected):
        """INTG-14 part C3: `GET repositories/<ws>/<slug>/pullrequests?pagelen=1` on the first listed repository. An answer
        proves Dependency updates; a refusal (403) disproves it and, when Bitbucket says which scopes the token has
        (`error.detail.granted`), they become `detected['scopes']`. Nothing else is read; any failure leaves the part
        unread and never fails the test. No listed repository: not asked."""
        first = values[0] if values and isinstance(values[0], dict) else {}
        slug = first.get('slug')
        if not isinstance(slug, str) or not REPOSITORY_SLUG.match(slug):
            return
        path = f'repositories/{quote(self.workspace, safe="")}/{quote(slug, safe="")}/pullrequests'
        try:
            response = self._send(http, path, params={'pagelen': 1})
        except (_Stop, IntegrationRequestError):
            logger.info('%s: the pull request probe could not be read', TEST_LOG_TAG)
            return
        try:
            status = response.status_code
            logger.info('%s: the pull request probe answered HTTP %s', TEST_LOG_TAG, status)
            if self._html(response, ''):
                return
            if status == 200:
                detected['probes']['dependency_updates'] = True
            elif status == 403:
                detected['probes']['dependency_updates'] = False
                _refused, granted, _required = scope_refusal(self._json(response))
                if granted is not None:
                    detected['scopes'] = granted
                    detected['scope_source'] = '403-detail'
        finally:
            response.close()

    def _get(self, http, path, steps, key, request, info, *, params=None):
        """The JSON object `GET path` answers, or `_Stop` with the failed step recorded."""
        response = self._send(http, path, params=params)
        try:
            self._note_hourly(response, info)
            return self._checked(response, steps, key, request)
        finally:
            response.close()

    def _checked(self, response, steps, key, request, **facts):
        """The JSON object of a 200 answer, or `_Stop` with the step recorded as failed (a Cloud 403 that speaks of scopes
        says which: INTG-14 part C3)."""
        if response.status_code != 200 or self._html(response, ''):
            if response.status_code == 403 and self._cloud and not self._html(response, ''):
                facts.update(self._scope_facts(response))
            self._step(steps, key, request, response.status_code, ok=False, **facts)
            raise _Stop(self._refusal(response))
        body = self._json(response)
        if not isinstance(body, dict):
            self._step(steps, key, request, response.status_code, ok=False, **facts)
            if self._html(response, self._body_text(response)):
                raise _Stop(self._refusal(response))
            raise _Stop(self._not_the_api(response.status_code))
        return body

    def _scope_facts(self, response):
        """The step facts for a Cloud 403 that names scopes (`scope_error`, `missing_scopes` = required minus granted,
        `granted_scopes`); {} for one that does not, or a body that is not JSON."""
        refused, granted, required = scope_refusal(self._json(response))
        if not refused:
            return {}
        missing = [name for name in required if name not in granted] if required and granted is not None else None
        return {'scope_error': True, 'missing_scopes': missing or None, 'granted_scopes': granted or None}

    def _not_the_api(self, status):
        return IntegrationFailure(
            f'{self.product} answered HTTP {status}, but not with its API: check the address'
            + ('.' if self._cloud else ' and its context path.'), status=status, error_class=errors.REJECTED)

    @staticmethod
    def _step(steps, key, request, status, ok=None, **facts):
        step = {'key': key, 'ok': status < 300 if ok is None else ok, 'request': request, 'status': status}
        step.update({name: value for name, value in facts.items() if value is not None})
        steps.append(step)
        return step

    @staticmethod
    def _note_hourly(response, info):
        """Bitbucket Cloud's hourly limit headers [B2], when the answer has them (scaled resources only)."""
        headers = getattr(response, 'headers', None)
        limit = header_value(headers, 'X-RateLimit-Limit')
        resource = header_value(headers, 'X-RateLimit-Resource')
        near = header_value(headers, 'X-RateLimit-NearLimit')
        if limit is None and resource is None and near is None:
            return
        try:
            limit = int(str(limit).strip()) if limit is not None else None
        except ValueError:
            limit = None
        info['hourly'] = {'limit': limit, 'resource': str(resource)[:40] if resource else None,
                          'near_limit': None if near is None else str(near).strip().lower() == 'true'}

    def _test_result(self, started, info, *, failure=None, message=''):
        latency = int((self._clock() - started) * 1000)
        if failure is None:
            return IntegrationResult(ok=True, status=200, latency_ms=latency, info=info, message=message)
        if failure.retry_after is not None:
            info['retry_after'] = failure.retry_after
        return IntegrationResult(ok=False, error_class=failure.error_class, message=str(failure),
                                 status=failure.status, latency_ms=latency, info=info)

    # -- discovery (part B) ------------------------------------------------------------------------------------------

    @contextmanager
    def _discovery_http(self):
        """The client a discovery or part C read uses: the caller's, or one made here and closed after the call."""
        clients = []
        try:
            yield self._client(clients)
        finally:
            for client in clients:
                client.close()

    def _call(self, http, path, *, params=None, not_found=False):
        """`GET path`, the answer's JSON object, or None for a 404 when `not_found`. `BitbucketCallError` for anything
        else that is not the API's own 200 answer (a sentence with a reference; Bitbucket's text goes to the log)."""
        try:
            response = self._send(http, path, params=params)
            try:
                html = self._html(response, '')
                if not_found and response.status_code == 404 and not html:
                    return None
                if response.status_code != 200 or html:
                    raise BitbucketCallError(self._refusal(response, DISCOVERY_LOG_TAG))
                body = self._json(response)
                if not isinstance(body, dict):
                    if self._html(response, self._body_text(response)):
                        raise BitbucketCallError(self._refusal(response, DISCOVERY_LOG_TAG))
                    raise BitbucketCallError(self._not_the_api(response.status_code))
                return body
            finally:
                response.close()
        except _Stop as stop:
            raise BitbucketCallError(stop.failure) from None
        except IntegrationRequestError as exc:
            raise BitbucketCallError(exc.failure) from None
        except ValueError as exc:
            # The address or the token cannot be used by a client (the message names the rule, not the value).
            raise BitbucketCallError(IntegrationFailure(str(exc), error_class=errors.REJECTED)) from None

    def _refuse_next(self, address, log_tag=DISCOVERY_LOG_TAG):
        """A `next` that is not this listing's: refused, with a fixed sentence and a reference (the address, which is
        Bitbucket's data and may be hostile, only goes to the log, masked and cut)."""
        reference = uuid.uuid4().hex[:12]
        logger.warning('[%s] [correlation_id=%s] refused a next page address: %s', log_tag, reference,
                       self._redact(address)[:200])
        return BitbucketCallError(IntegrationFailure(
            f"{self.product} named a next page that is not on this connection's API: the list was not read further "
            f'(reference {reference}).', error_class=errors.REJECTED))

    def _cloud_api(self):
        return urlsplit(str(getattr(self.connection, 'api_url', None) or providers.api_url(
            'bitbucket', CLOUD, self.connection.web_url)))

    def _same_listing(self, address, path):
        """Whether `address` (a Cloud answer's `next`) is the listing at `path` under the API address: the API's own
        origin, that path (compared decoded and without case), no credential and no fragment in it."""
        api = self._cloud_api()
        try:
            parts = urlsplit(address)
            same = (parts.scheme.lower(), parts.netloc.lower()) == (api.scheme.lower(), api.netloc.lower())
            expected = unquote(f"{api.path.rstrip('/')}/{path.lstrip('/')}").rstrip('/')
            return (same and '@' not in parts.netloc and not parts.fragment
                    and unquote(parts.path).rstrip('/').lower() == expected.lower())
        except ValueError:
            return False

    def _own_next(self, address, workspace):
        """`address` (a Cloud answer's `next`) when it is this connection's own listing: same origin as the API address,
        the path of the workspace's repository list, no credential in it. Otherwise `BitbucketCallError`."""
        if not self._same_listing(address, f'repositories/{workspace}'):
            raise self._refuse_next(address)
        return address

    def list_repositories(self, max_pages=None):
        """Every repository the credential can see, as `RepositoryInfo`: `(repositories, truncated)`, in the order of
        `full_path`. See the module docstring. A page that fails or is not Bitbucket's raises `BitbucketCallError`
        (DISC-01: no half list). `max_pages` is `DISCOVERY_MAX_PAGES` unless the caller gives another number.

        What the call saw is in `last_listing`: `source`, `pages`, `total` (items in the answers), `listed`, `skipped`
        (items that are not repositories), `unavailable` and `personal` (Data Center), `stopped` (`page_cap`,
        `rate_limit_reserve` or None)."""
        limit = max_pages or DISCOVERY_MAX_PAGES
        listing = {'source': None, 'pages': 0, 'total': 0, 'listed': 0, 'skipped': 0, 'unavailable': 0, 'personal': 0,
                   'stopped': None}
        self.last_listing = listing
        found = {}
        with self._discovery_http() as http:
            if self._cloud:
                self._list_cloud(http, limit, listing, found)
            else:
                self._list_dc(http, limit, listing, found)
        repos = sorted(found.values(), key=lambda r: (r.full_path.lower(), r.id))
        listing['listed'] = len(repos)
        listing['personal'] = sum(1 for r in repos if r.personal)
        return repos, listing['stopped'] is not None

    def _take(self, items, listing, found):
        for item in items:
            listing['total'] += 1
            if not self._cloud and _unavailable(item):
                listing['unavailable'] += 1
                continue
            info = repository_info(item, self.connection)
            if info is None:
                listing['skipped'] += 1
            else:
                found.setdefault(info.id, info)

    def _stop_before_next(self, listing, limit):
        """Whether the remaining pages are not read: the page maximum, or a near-limit answer (sets `stopped`)."""
        if listing['pages'] >= limit:
            listing['stopped'] = STOPPED_PAGE_CAP
        elif self._pacer.near_limit_left():
            listing['stopped'] = STOPPED_NEAR_LIMIT
        return listing['stopped'] is not None

    def _list_cloud(self, http, limit, listing, found):
        workspace = self.workspace
        if not workspace:
            raise BitbucketCallError(IntegrationFailure('The address is not https://bitbucket.org/<workspace>.',
                                                        error_class=errors.REJECTED))
        listing['source'] = f'/repositories/{workspace}'
        target = f'repositories/{quote(workspace, safe="")}'
        params = {'pagelen': CLOUD_PAGELEN, 'sort': 'full_name', 'fields': CLOUD_LIST_FIELDS}
        visited = set()
        while True:
            body = self._call(http, target, params=params)
            listing['pages'] += 1
            values = body.get('values')
            if not isinstance(values, list):
                raise BitbucketCallError(self._not_the_api(200))
            self._take(values, listing, found)
            address = body.get('next')
            if not isinstance(address, str) or not address.strip():
                return
            target, params = self._own_next(address.strip(), workspace), None
            if target in visited:
                raise self._refuse_next(address)
            visited.add(target)
            if self._stop_before_next(listing, limit):
                return

    def _list_dc(self, http, limit, listing, found):
        listing['source'] = '/repos'
        start = 0
        while True:
            body = self._call(http, 'repos', params={'limit': DC_PAGE_LIMIT, 'start': start})
            listing['pages'] += 1
            values = body.get('values')
            if not isinstance(values, list):
                raise BitbucketCallError(self._not_the_api(200))
            self._take(values, listing, found)
            if body.get('isLastPage') is not False:
                return
            following = body.get('nextPageStart')
            if isinstance(following, bool) or not isinstance(following, int) or following <= start:
                raise BitbucketCallError(self._not_the_api(200))
            start = following
            if self._stop_before_next(listing, limit):
                return

    def _locate(self, value):
        """The `RepositoryPath` an id-or-path value names on this connection, or None (nothing is asked then); see
        `locate`."""
        return locate(self.connection, value)

    def get_repository(self, repo_id_or_path):
        """One repository as `RepositoryInfo`, or None when Bitbucket answers 404 (or, on Data Center, says it is not
        `AVAILABLE`), or when the value names nothing of this connection (nothing is asked then).

        Cloud reads by `{uuid}` (`GET repositories/<workspace>/<uuid>`) or by `<workspace>/<slug>`; Data Center by `KEY/
        slug` or the connection's own address (`GET projects/<KEY>/repos/<slug>`) -- a bare number is no read there.
        The answer's id is whatever Bitbucket says; the caller compares it with the id it asked for. Any other refusal
        raises `BitbucketCallError`."""
        params = None
        if self._cloud:
            workspace = self.workspace
            uid = cloud_uuid(repo_id_or_path)
            found = None if uid else self._locate(repo_id_or_path)
            if not workspace or (uid is None and found is None):
                return None
            path = f'repositories/{quote(workspace, safe="")}/{quote(uid or found.slug, safe="")}'
            params = {'fields': CLOUD_REPOSITORY_FIELDS}
        else:
            found = self._locate(repo_id_or_path)
            if found is None:
                return None
            path = f"projects/{quote(found.namespace, safe='~')}/repos/{quote(found.slug, safe='')}"
        with self._discovery_http() as http:
            body = self._call(http, path, params=params, not_found=True)
        if body is None or (not self._cloud and _unavailable(body)):
            return None
        info = repository_info(body, self.connection)
        if info is None:
            raise BitbucketCallError(self._not_the_api(200))
        return info

    def default_branch(self, repo):
        """Data Center's default branch of `repo` (a `RepositoryInfo` or `KEY/slug`), by `GET projects/<KEY>/repos/<slug>/
        default-branch`; None when it has none (204), is not found, cannot be read, or on Cloud (where the list and
        the read carry `mainbranch`). A failure is logged and is not an error: the branch is a hint on the review
        screen."""
        if self._cloud:
            return None
        found = self._locate(getattr(repo, 'full_path', repo))
        if found is None:
            return None
        path = f"projects/{quote(found.namespace, safe='~')}/repos/{quote(found.slug, safe='')}/default-branch"
        body = None
        try:
            with self._discovery_http() as http:
                response = self._send(http, path)
                try:
                    if response.status_code in (204, 404) and not self._html(response, ''):
                        return None
                    if response.status_code != 200 or self._html(response, ''):
                        self._refusal(response, DISCOVERY_LOG_TAG)
                        return None
                    body = self._json(response)
                finally:
                    response.close()
        except (_Stop, IntegrationRequestError, ValueError) as exc:
            logger.warning('[%s] the default branch could not be read (%s)', DISCOVERY_LOG_TAG, type(exc).__name__)
            return None
        return _text(body.get('displayId')) if isinstance(body, dict) else None

    # -- part C: refs, trees and files (plan §3.5, D9, D10) ----------------------------------------------------------

    def _repository(self, repo_ref):
        """`RepositoryPath` of `repo_ref` on this connection (its kept form, a path of its own address, or the address
        itself), or None: nothing is asked for anything else."""
        return self._locate(repo_ref) if isinstance(repo_ref, str) else None

    def _api_path(self, found):
        """The repository's API path: Cloud `repositories/<ws>/<slug>`, Data Center `projects/<KEY>/repos/<slug>`."""
        if self._cloud:
            return f'repositories/{quote(found.namespace, safe="")}/{quote(found.slug, safe="")}'
        return f"projects/{quote(found.namespace, safe='~')}/repos/{quote(found.slug, safe='')}"

    def _read(self, log_tag, what, call):
        """Run `call(http)` with the connection's client; the answer of `call`, or `_NO_ANSWER` when no request could
        be made or none got an answer (a cool-down, a client that refuses the address or the token, no answer;
        logged under `log_tag`). Nothing here raises."""
        try:
            with self._discovery_http() as http:
                return call(http)
        except _Stop as stop:
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, stop.failure)
        except IntegrationRequestError as exc:
            logger.warning('[%s] %s: %s got no answer: %s', log_tag, self, what, exc.failure)
        except ValueError as exc:
            # The address or the token cannot be used by a client (the message names the rule, not the value).
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, exc)
        return _NO_ANSWER

    def _answer(self, http, path, log_tag, *, params=None, not_found=True):
        """The JSON object of a 200 answer to `GET path`; None for a 404 when `not_found` (not a sign-in page);
        `_NO_ANSWER` for anything else, logged under a reference (Bitbucket's own text masked, in the log only)."""
        response = self._send(http, path, params=params)
        try:
            html = self._html(response, '')
            if not_found and response.status_code == 404 and not html:
                return None
            if response.status_code != 200 or html:
                self._refusal(response, log_tag)
                return _NO_ANSWER
            body = self._json(response)
            if not isinstance(body, dict):
                if self._html(response, self._body_text(response)):
                    self._refusal(response, log_tag)
                else:
                    logger.warning('[%s] %s: the answer is not a JSON object (HTTP 200).', log_tag, self)
                return _NO_ANSWER
            return body
        finally:
            response.close()

    def _sha_of(self, value, log_tag=REF_LOG_TAG):
        """`value` as a lower-case full SHA, or `_NO_ANSWER` (logged) when it is not one."""
        sha = value.strip().lower() if isinstance(value, str) else ''
        if _SHA.fullmatch(sha):
            return sha
        logger.warning('[%s] %s: the answer names no commit SHA.', log_tag, self)
        return _NO_ANSWER

    @staticmethod
    def _passed(body):
        """None and `_NO_ANSWER` go back to the caller as they are."""
        return body is None or body is _NO_ANSWER

    def resolve_ref(self, repo_ref, ref):
        """The lower-case SHA `ref` points at in `repo_ref`, or None (D9). See the module docstring for the requests:
        a 40-hex SHA is checked at the commit (a SHA that is not in the repository is refused, as on GitLab and
        GitHub); a name is a branch, then a tag; `refs/heads/x` / `heads/x` and `refs/tags/x` / `tags/x` ask that kind
        only. A missing ref or repository is None; a refusal or an answer without a SHA is None with Bitbucket's
        answer in the log under a reference, and stops the lookup. A path that is not one of this connection's
        repositories, or a ref with an empty, `.` or `..` segment, is not asked. None is a refusal, never "use the
        ref as is"."""
        found = self._repository(repo_ref)
        ref = ref.strip() if isinstance(ref, str) else ''
        if found is None or not ref or any(part in ('', '.', '..') for part in ref.split('/')):
            return None
        sha = ref.lower()
        if _SHA.fullmatch(sha):
            kinds, name = ('commit',), sha
        else:
            name = ref[len('refs/'):] if ref.startswith('refs/') else ref
            if name.startswith('heads/') and name != 'heads/':
                kinds, name = ('branch',), name[len('heads/'):]
            elif name.startswith('tags/') and name != 'tags/':
                kinds, name = ('tag',), name[len('tags/'):]
            else:
                kinds = ('branch', 'tag')
        base = self._api_path(found)
        dialect = 'cloud' if self._cloud else 'dc'

        def call(http):
            for kind in kinds:
                answer = getattr(self, f'_{dialect}_{kind}')(http, base, name)
                if answer is _NO_ANSWER:
                    return None
                if answer is not None:
                    return answer
            logger.info('[%s] %s: %s has no ref %r.', REF_LOG_TAG, self, found.path, ref)
            return None
        answer = self._read(REF_LOG_TAG, f'the ref of {found.path}', call)
        return None if answer is _NO_ANSWER else answer

    def _cloud_target(self, body):
        if self._passed(body):
            return body
        target = body.get('target')
        return self._sha_of(target.get('hash') if isinstance(target, dict) else None)

    def _cloud_branch(self, http, base, name):
        return self._cloud_target(self._answer(http, f'{base}/refs/branches/{quote(name, safe="")}', REF_LOG_TAG))

    def _cloud_tag(self, http, base, name):
        # Cloud's tag target is always the commit (an annotated tag object is not returned) [B1].
        return self._cloud_target(self._answer(http, f'{base}/refs/tags/{quote(name, safe="")}', REF_LOG_TAG))

    def _cloud_commit(self, http, base, sha):
        body = self._answer(http, f'{base}/commit/{sha}', REF_LOG_TAG)
        if self._passed(body):
            return body
        found = self._sha_of(body.get('hash'))
        return found if found == sha else _NO_ANSWER

    def _dc_branch(self, http, base, name):
        """Data Center's `filterText` is "contains" (`main` brings `main-2`): the exact `displayId` is picked, over at
        most `DC_BRANCH_MAX_PAGES` pages."""
        start = 0
        for _page in range(DC_BRANCH_MAX_PAGES):
            body = self._answer(http, f'{base}/branches', REF_LOG_TAG,
                                params={'filterText': name, 'limit': DC_BRANCH_PAGE_LIMIT, 'start': start})
            if self._passed(body):
                return body
            values = body.get('values')
            if not isinstance(values, list):
                logger.warning('[%s] %s: the branches answer is not a list.', REF_LOG_TAG, self)
                return _NO_ANSWER
            for item in values:
                if isinstance(item, dict) and (item.get('displayId') == name or item.get('id') == f'refs/heads/{name}'):
                    return self._sha_of(item.get('latestCommit'))
            following = body.get('nextPageStart')
            if (body.get('isLastPage') is not False or isinstance(following, bool) or not isinstance(following, int)
                    or following <= start):
                return None
            start = following
        logger.info('[%s] %s: more than %d pages of branches contain %r; no branch of that name was read.',
                    REF_LOG_TAG, self, DC_BRANCH_MAX_PAGES, name)
        return None

    def _dc_tag(self, http, base, name):
        # `latestCommit` is the commit; `hash` is an annotated tag's own object and is never used [D1].
        body = self._answer(http, f'{base}/tags/{quote(name, safe="/")}', REF_LOG_TAG)
        return body if self._passed(body) else self._sha_of(body.get('latestCommit'))

    def _dc_commit(self, http, base, sha):
        body = self._answer(http, f'{base}/commits/{sha}', REF_LOG_TAG)
        if self._passed(body):
            return body
        found = self._sha_of(body.get('id'))
        return found if found == sha else _NO_ANSWER

    #: `ProviderScmClient` hands `scope_paths` to `list_tree` only of a provider that lists a scope directory itself.
    lists_scope_directories = True

    def list_tree(self, repo_ref, sha, scope_paths=None):
        """The file paths at `sha`: `(paths, truncated)` (see the module docstring). A walk that stops before the
        listing does -- a cap, the time budget, a near-limit answer, a refused `next`, a refusal or a failed request on
        a later page -- keeps what it read and says `truncated`; a refusal of the first page is `([], True)`: an empty
        list never stands for a whole one. `sha` must be a full SHA (a manual scan pins one): anything else is not
        asked. `scope_paths` (Cloud only; Data Center lists the whole repository and the caller filters) lists each
        directory on its own instead of the whole repository."""
        found = self._repository(repo_ref)
        sha = sha.strip().lower() if isinstance(sha, str) else ''
        if found is None or not _SHA.fullmatch(sha):
            return [], True
        paths = []
        base = self._api_path(found)
        if self._cloud:
            def walk(http):
                return self._cloud_tree(http, base, sha, paths, scope_paths)
        else:
            def walk(http):
                return self._dc_tree(http, base, sha, paths)
        truncated = self._read(TREE_LOG_TAG, f'the tree of {found.path}', walk)
        return paths, truncated is not False

    def _take_path(self, paths, path):
        """Add a file path; False when the entry cap is reached (the list is cut there)."""
        if len(paths) >= TREE_MAX_ENTRIES:
            logger.info('[%s] %s: the tree has more than %d files; the first %d are listed.', TREE_LOG_TAG, self,
                        TREE_MAX_ENTRIES, TREE_MAX_ENTRIES)
            return False
        paths.append(path)
        return True

    def _scope_listing(self, http, address, params):
        """The first page of a scope directory's listing: the answer's JSON object, None when the scope holds nothing
        at this commit (404, a redirect -- a Git LFS file --, or a file's own bytes: it is no directory), `_NO_ANSWER`
        for anything else (logged). Read capped, because a scope that names a file answers with the file."""
        response = self._send(http, address, params=params, stream=True)
        try:
            status = response.status_code
            if (status == 404 and not self._html(response, '')) or 300 <= status < 400:
                return None
            if status != 200 or self._html(response, ''):
                self._refusal(response, TREE_LOG_TAG)
                return _NO_ANSWER
            body = _json_object(_common.read_capped(response, FILE_READ_MAX_BYTES))
            return body if _cloud_listing(body) else None
        finally:
            response.close()

    @staticmethod
    def _cloud_targets(sha, scope_paths):
        """`(address, depth)` of each listing to read: the repository root, or one per scope directory (`depth` is the
        number of path segments the listing starts under)."""
        root = f'src/{sha}/'
        targets, seen = [], set()
        for scope in scope_paths or []:
            parts = str(scope or '').strip().strip('/').split('/')
            if any(part in ('', '.', '..') for part in parts) or '/'.join(parts) in seen:
                continue
            seen.add('/'.join(parts))
            targets.append((root + '/'.join(quote(part, safe=_PATH_SAFE) for part in parts) + '/', len(parts)))
        return targets or [(root, 0)]

    def _cloud_tree(self, http, base, sha, paths, scope_paths=None):
        """Cloud's walk, True when the list is cut. Each target (the root, or each scope directory) is read page by
        page; the pages (`CLOUD_TREE_MAX_PAGES`), the time budget (`TREE_MAX_SECONDS`) and the near-limit hold end the
        whole walk. `max_depth` counts from the directory listed."""
        started = self._clock()
        pages, deep, seen_paths, visited = 0, False, set(), set()
        for relative, depth in self._cloud_targets(sha, scope_paths):
            listing = f'{base}/{relative}'
            target, params, first = listing, {'max_depth': TREE_MAX_DEPTH, 'pagelen': CLOUD_PAGELEN}, True
            while True:
                if pages and (pages >= CLOUD_TREE_MAX_PAGES or self._pacer.near_limit_left()
                              or self._clock() - started > TREE_MAX_SECONDS):
                    logger.info('[%s] %s: the tree walk stopped after %d pages (page cap, time budget or rate-limit '
                                'reserve).', TREE_LOG_TAG, self, pages)
                    return True
                if first and depth:
                    body = self._scope_listing(http, target, params)
                else:
                    body = self._answer(http, target, TREE_LOG_TAG, params=params, not_found=False)
                pages += 1
                if first and body is None:
                    break
                first = False
                if body is _NO_ANSWER:
                    return True
                values = body.get('values')
                if not isinstance(values, list):
                    logger.warning('[%s] %s: the answer is not a directory listing.', TREE_LOG_TAG, self)
                    return True
                for item in values:
                    path = item.get('path') if isinstance(item, dict) else None
                    path = path.strip('/') if isinstance(path, str) else ''
                    if not path:
                        continue
                    if item.get('type') == 'commit_file':
                        if path not in seen_paths:
                            seen_paths.add(path)
                            if not self._take_path(paths, path):
                                return True
                    elif item.get('type') == 'commit_directory' and len(path.split('/')) - depth >= TREE_MAX_DEPTH:
                        # Deeper than `max_depth`: its files are not in the listing.
                        deep = True
                address = body.get('next')
                if not isinstance(address, str) or not address.strip():
                    break
                address = address.strip()
                if address in visited or not self._same_listing(address, listing):
                    self._refuse_next(address, TREE_LOG_TAG)
                    return True
                visited.add(address)
                target, params = address, None
        if deep:
            logger.info('[%s] %s: directories deeper than %d levels are not listed.', TREE_LOG_TAG, self,
                        TREE_MAX_DEPTH)
        return deep

    def _dc_tree(self, http, base, sha, paths):
        start, pages = 0, 0
        started = self._clock()
        while True:
            body = self._answer(http, f'{base}/files', TREE_LOG_TAG,
                                params={'at': sha, 'limit': DC_TREE_PAGE_LIMIT, 'start': start}, not_found=False)
            pages += 1
            if body is _NO_ANSWER:
                return True
            values = body.get('values')
            if not isinstance(values, list):
                logger.warning('[%s] %s: the answer is not a file list.', TREE_LOG_TAG, self)
                return True
            for item in values:
                path = item.strip('/') if isinstance(item, str) else ''
                if path and not self._take_path(paths, path):
                    return True
            if body.get('isLastPage') is not False:
                return False
            following = body.get('nextPageStart')
            if isinstance(following, bool) or not isinstance(following, int) or following <= start:
                logger.warning('[%s] %s: the next page does not advance; the list is cut.', TREE_LOG_TAG, self)
                return True
            if pages >= TREE_MAX_PAGES or self._clock() - started > TREE_MAX_SECONDS:
                logger.info('[%s] %s: the tree walk stopped after %d pages (page cap or time budget).', TREE_LOG_TAG,
                            self, pages)
                return True
            start = following

    def get_file(self, repo_ref, path, ref='HEAD'):
        """A file's text at `ref`, or None (D9, D10; see the module docstring). No ref (or `HEAD`) reads the default
        branch: Cloud `src/HEAD/<path>`, Data Center `raw/<path>` without `at`. Only the first `FILE_READ_MAX_BYTES`
        are read (AI review reads a part of a file). `path` is a path inside the repository: the runner's checkout
        prefix is the caller's to take off (C1-2); a leading `/` comes off here, and a path or a ref with an empty, `.`
        or `..` segment is not asked."""
        from services.integrations.urls import repository_file_path
        found = self._repository(repo_ref)
        file_path = repository_file_path(path)
        ref = ref.strip() if isinstance(ref, str) and ref.strip() else 'HEAD'
        if found is None or file_path is None or any(part in ('', '.', '..') for part in ref.split('/')):
            return None
        if _SHA.fullmatch(ref.lower()):
            ref = ref.lower()
        encoded = '/'.join(quote(part, safe=_PATH_SAFE) for part in file_path.split('/'))
        base = self._api_path(found)
        if self._cloud:
            # The ref is one segment: a `/` in a branch name cannot be read as a part of the file's path.
            target, params = f'{base}/src/{quote(ref, safe="")}/{encoded}', None
        else:
            target, params = f'{base}/raw/{encoded}', (None if ref == 'HEAD' else {'at': ref})

        def call(http):
            response = self._send(http, target, params=params, accept_json=False, stream=True)
            try:
                status = response.status_code
                if status == 404 and not self._html(response, ''):
                    logger.info('[%s] %s: %s is not in %s at %r.', FILE_LOG_TAG, self, file_path, found.path, ref)
                    return None
                if 300 <= status < 400 and self._cloud:
                    # A Git LFS file answers 301 to Atlassian's media service (D10): never followed.
                    logger.info('[%s] %s: %s in %s answered a redirect (HTTP %s; a Git LFS file?); it is not '
                                'followed.', FILE_LOG_TAG, self, file_path, found.path, status)
                    return None
                if status != 200 or (not self._cloud and self._html(response, '')):
                    self._refusal(response, FILE_LOG_TAG)
                    return None
                data = _common.read_capped(response, FILE_READ_MAX_BYTES)
                if self._cloud and _cloud_listing(_json_object(data)):
                    logger.info('[%s] %s: %s in %s is a directory, not a file.', FILE_LOG_TAG, self, file_path,
                                found.path)
                    return None
                return data.decode('utf-8', errors='replace')
            finally:
                response.close()
        answer = self._read(FILE_LOG_TAG, f'a file of {found.path}', call)
        return None if answer is _NO_ANSWER else answer

    # -- part D: dependency update pull requests (plan §3.7, §3.8, D14, D15) ----------------------------------------

    def _dependency_budget(self):
        return CLOUD_DEPENDENCY_PR_MAX_REQUESTS if self._cloud else DC_DEPENDENCY_PR_MAX_REQUESTS

    def list_dependency_updates(self, repo_refs):
        """The open dependency update pull requests of `repo_refs` (repository paths of this connection, the
        `canonical_path` form from the Dependency updates page; anything else is not asked), oldest first, as the dicts
        of the page (`GitLabScmProvider.list_dependency_updates`'s, with `provider='bitbucket'` and no labels).

        Cloud `GET repositories/<ws>/<repo>/pullrequests?state=OPEN&pagelen=50&fields=...` and the answer's own `next`
        (the same listing on the API origin, not a page seen before); Data Center `GET projects/<KEY>/repos/<slug>/
        pull-requests?state=OPEN&limit=100&withAttributes=false&withProperties=false&start=N` and `nextPageStart`. At
        most `DEPENDENCY_PR_MAX_PAGES` pages per repository; no `ETag` is documented on either, so there is no
        conditional request. The walk is serial and paced, and stops before its next request when it has made
        `CLOUD_DEPENDENCY_PR_MAX_REQUESTS` / `DC_DEPENDENCY_PR_MAX_REQUESTS` requests (`stopped='budget'`), when an
        answer said `X-RateLimit-NearLimit: true` (`'near_limit'`: no walk of the connection asks anything for
        `NEAR_LIMIT_HOLD_SECONDS`), or in a cool-down after a 429 (`'rate_limited'`). The next walk starts where it
        stopped; a repository it did not reach keeps its last list, one that refuses or does not answer is skipped. A
        pull request's address is built from the connection, never taken from Bitbucket's answer. `self.last_walk`
        counts repositories and requests, and says whether and why the walk was cut."""
        from services.integrations.scm import dependency_updates as deps
        connection_key = str(getattr(self.connection, 'key', None) or getattr(self.connection, 'id', None))
        repositories = {}
        for ref in repo_refs or ():
            found = self._repository(ref) if ref else None
            if found is not None:
                repositories.setdefault(found.path.lower(), found)
        # `not_modified` is GitHub's/GitLab's count of 304s; it is always 0 here and kept so callers read one shape.
        walk = {'repositories': len(repositories), 'requests': 0, 'not_modified': 0, 'cut': False, 'stopped': None}
        self.last_walk = walk
        if not repositories:
            return []
        by_name = {found.path: found for found in repositories.values()}
        start = deps.rotate(list(by_name), deps.cursor(connection_key))
        lists = {}
        if self._dependency_pause(walk):
            stopped_at = start[0]
        else:
            answer = self._read(DEPENDENCY_LOG_TAG, 'dependency pull requests',
                                lambda http: self._walk_dependency_prs(http, [by_name[name] for name in start],
                                                                       connection_key, lists, walk))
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

    def _walk_dependency_prs(self, http, order, connection_key, lists, walk):
        """Read `order` (`RepositoryPath`s) into `lists`; the path the walk stopped at, or None when it went through."""
        from services.integrations.scm import dependency_updates as deps
        for found in order:
            if self._dependency_pause(walk):
                return found.path
            items = self._repository_dependency_prs(http, connection_key, found, walk)
            if items is _PAUSED:
                return found.path
            if items is not None:
                lists[found.path] = items
                deps.keep_items(connection_key, found.path, items)
        return None

    def _dependency_pause(self, walk):
        """Whether the walk stops before its next request (and why, in `walk['stopped']`): a cool-down, the near-limit
        hold, or the request budget spent. Logged once per walk."""
        if self._pacer.cooldown_left():
            reason = STOPPED_RATE_LIMITED
            message = f'{self.product} asked for a pause (429); the cool-down has {self._pacer.cooldown_left()} s left'
        elif self._pacer.near_limit_left():
            reason = STOPPED_HELD
            message = (f'{self.product} said the hourly limit is near (X-RateLimit-NearLimit); no walk asks anything '
                       f'for {self._pacer.near_limit_left()} more seconds')
        elif walk['requests'] >= self._dependency_budget():
            reason, message = STOPPED_BUDGET, f"the walk's budget of {self._dependency_budget()} requests is spent"
        else:
            return False
        if walk['stopped'] is None:
            logger.info('[%s] %s: %s; the walk resumes on a later run where it stopped.', DEPENDENCY_LOG_TAG, self,
                        message)
        walk['stopped'] = reason
        return True

    def _repository_dependency_prs(self, http, connection_key, found, walk):
        """One repository's dependency pull requests (without their age); None when it is skipped, `_PAUSED` when the
        walk has to stop before it is read through (nothing half read is kept)."""
        from services.integrations.scm import dependency_updates as deps
        listing = f'{self._api_path(found)}/{"pullrequests" if self._cloud else "pull-requests"}'
        if self._cloud:
            target, params = listing, {'state': 'OPEN', 'pagelen': CLOUD_PR_PAGELEN, 'fields': CLOUD_PR_FIELDS}
        else:
            target, params = listing, {'state': 'OPEN', 'limit': DC_PR_PAGE_LIMIT, 'withAttributes': 'false',
                                       'withProperties': 'false', 'start': 0}
        items, visited = [], set()
        for page in range(1, DEPENDENCY_PR_MAX_PAGES + 1):
            if page > 1 and self._dependency_pause(walk):
                return _PAUSED
            try:
                response = self._send(http, target, params=params)
            except _Stop:
                walk['stopped'] = walk['stopped'] or STOPPED_RATE_LIMITED
                return _PAUSED
            except IntegrationRequestError as exc:
                logger.warning('[%s] %s: %s got no answer: %s', DEPENDENCY_LOG_TAG, self, found.path, exc.failure)
                return None
            walk['requests'] += 1
            try:
                if response.status_code != 200 or self._html(response, ''):
                    failure = self._refusal(response, DEPENDENCY_LOG_TAG)
                    if failure.error_class == errors.RATE_LIMITED:
                        walk['stopped'] = walk['stopped'] or STOPPED_RATE_LIMITED
                        return _PAUSED
                    logger.warning('[%s] %s: %s skipped: %s', DEPENDENCY_LOG_TAG, self, found.path, failure)
                    deps.forget(connection_key, found.path)
                    return None
                body = self._json(response)
            finally:
                response.close()
            values = body.get('values') if isinstance(body, dict) else None
            if not isinstance(values, list):
                logger.warning('[%s] %s: %s: the answer is not a pull request list.', DEPENDENCY_LOG_TAG, self,
                               found.path)
                return None
            items += [entry for entry in (self._pull_request_entry(pr, found) for pr in values) if entry]
            following = self._next_pull_requests(body, listing, params, visited)
            if following is None:
                return items
            if page == DEPENDENCY_PR_MAX_PAGES:
                break
            target, params = following
        logger.info('[%s] %s: %s has more than %d pages of open pull requests; the first %d were read.',
                    DEPENDENCY_LOG_TAG, self, found.path, DEPENDENCY_PR_MAX_PAGES, DEPENDENCY_PR_MAX_PAGES)
        return items

    def _next_pull_requests(self, body, listing, params, visited):
        """(target, params) of the next page, or None when there is none or it cannot be followed (logged). Cloud: the
        answer's own `next`, only on the API origin, naming this listing, not seen before. Data Center:
        `nextPageStart`, which must advance."""
        if self._cloud:
            address = body.get('next')
            if not isinstance(address, str) or not address.strip():
                return None
            address = address.strip()
            if address in visited or not self._same_listing(address, listing):
                self._refuse_next(address, DEPENDENCY_LOG_TAG)
                return None
            visited.add(address)
            return address, None
        if body.get('isLastPage') is not False:
            return None
        following = body.get('nextPageStart')
        if isinstance(following, bool) or not isinstance(following, int) or following <= params['start']:
            logger.warning('[%s] %s: the next page does not advance; the pull request list is cut.',
                           DEPENDENCY_LOG_TAG, self)
            return None
        return listing, dict(params, start=following)

    def _pull_request_entry(self, pr, found):
        """The page's dict for one pull request (without `age_days`), or None when it is not an open dependency update
        or cannot be read. Cloud: `created_on`, `author.display_name`/`nickname`, `source.branch.name`; Data Center:
        `createdDate` (epoch milliseconds), `author.user.displayName`/`name`/`slug`, `fromRef.displayId`."""
        from services.integrations.scm import dependency_updates as deps
        if not isinstance(pr, dict):
            return None
        number = pr.get('id')
        if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
            return None
        if str(pr.get('state') or 'OPEN').upper() != 'OPEN':
            return None
        if self._cloud:
            created_at = pr.get('created_on') if isinstance(pr.get('created_on'), str) else None
            author = pr.get('author') if isinstance(pr.get('author'), dict) else {}
            names = (author.get('display_name'), author.get('nickname'))
            source = pr.get('source') if isinstance(pr.get('source'), dict) else {}
            branch = source.get('branch') if isinstance(source.get('branch'), dict) else {}
            branch = branch.get('name')
        else:
            created_at = _epoch_ms_iso(pr.get('createdDate'))
            author = pr.get('author') if isinstance(pr.get('author'), dict) else {}
            user = author.get('user') if isinstance(author.get('user'), dict) else {}
            names = (user.get('displayName'), user.get('name'), user.get('slug'))
            ref = pr.get('fromRef') if isinstance(pr.get('fromRef'), dict) else {}
            branch = ref.get('displayId') or ref.get('id')
        if created_at is None:
            return None
        try:
            deps.age_days(created_at)
        except (TypeError, ValueError):
            return None
        title = pr.get('title') if isinstance(pr.get('title'), str) else ''
        is_update, bot = dependency_bot(branch, names, title)
        if not is_update:
            return None
        return {
            'id': number, 'title': title, 'project_path': found.path, 'project_name': found.slug,
            'web_url': f'{repository_web_url(self.connection, found)}/pull-requests/{number}',
            'created_at': created_at, 'author': next((n for n in names if isinstance(n, str) and n.strip()), 'Unknown'),
            'labels': [], 'provider': self.provider,
            'connection_name': str(getattr(self.connection, 'name', '') or ''),
            'host': str(getattr(self.connection, 'host', '') or ''), 'bot': bot,
        }

    # -- clone ------------------------------------------------------------------------------------------------------

    def clone_url(self, repo_ref):
        """Cloud `https://bitbucket.org/<ws>/<slug>.git`; Data Center `<address>/scm/<key>/<slug>.git` (the key in
        lower case, as Bitbucket shows it [D8]), from the connection's own address, never from an answer. `repo_ref`
        is the kept form (`canonical_path`) or a path of the connection's own address. ValueError for anything that
        is not one of the connection's repositories (§3.3). The scan runner clones this address (D12): a Data Center
        web address (`.../projects/KEY/repos/slug`) is not a git endpoint."""
        found = self._repository(repo_ref)
        if found is None:
            raise ValueError('the path is not a repository of this Bitbucket connection')
        if self._cloud:
            return (f'https://{providers.BITBUCKET_CLOUD_HOST}/{quote(found.namespace, safe="")}/'
                    f'{quote(found.slug, safe="")}.git')
        return (f"{str(self.connection.web_url).rstrip('/')}/scm/{quote(found.namespace.lower(), safe='~')}/"
                f"{quote(found.slug, safe='')}.git")

    def clone_username(self):
        return providers.provider(self.provider).clone_username

    def clone_credential(self, repo_ref, *, mint=True):
        """The connection's token (D11: Basic in the clone, user name `x-token-auth`); nothing is minted."""
        self.last_clone_failure = None
        return self._read_secret() or None
