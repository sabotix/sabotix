"""services/integrations/scm/github.py -- GitHub as a `ScmProvider` (INTG-04 part A, plan §3.1, §3.2, §3.7).

One class for github.com, GHE.com and GitHub Enterprise Server: only the API address differs
(`providers._github_api_url`). Every request goes through an `IntegrationHttp` of the connection (its address, its CA
bundle, https only, no redirect followed, requests' own User-Agent), with GitHub's `Accept` and API version headers.

The credential (K3 a):
- **GitHub App** (`auth_kind='github_app'`): the stored secret is the App's private key. `GitHubApp.jwt()` signs a JWT
  with it, sent as a request header on `GET /app` and on the token request through a client that has no credential
  of its own (`auth_kind='none'`, D4). The installation token GitHub mints is the credential of every other request
  (`Authorization: Bearer`); it is narrowed to `APPLICATION_PROFILE` (D6) and kept in this process only (D5,
  `github_app`). The key never reaches `IntegrationHttp`, a log line, an error sentence or a scan runner.
- **Personal access token** (`auth_kind='pat'`): sent as `Authorization: Bearer`. A fine-grained token is
  recommended; a classic one (`ghp_`, or an answer carrying `X-OAuth-Scopes`) works and is flagged by the test.

Rate limits (§3.7; code constants, not settings): requests of one connection are made one after another, at least
`MIN_INTERVAL_SECONDS` apart; a 403 or 429 that says a limit was hit (`Retry-After`, `x-ratelimit-remaining: 0`, or
GitHub's "secondary rate limit" text) puts the connection in a cool-down in this process (`Retry-After`, else until
`x-ratelimit-reset`, else `SECONDARY_COOLDOWN_SECONDS`), during which a call answers `rate_limited` at once without a
request. `RATE_LIMIT_RESERVE` is the floor under which the loops of parts B–D stop and resume on their next run;
without rate limit headers (an Enterprise Server with limits off) it never stops them.

Part A implements the connection test, the clients and the clone address; part B discovery (`list_repositories`: an
App's `GET /installation/repositories`, a token's `GET /user/repos`, paginated, as `RepositoryInfo`; `get_repository`:
`GET /repos/{owner}/{repo}`); part C refs (`resolve_ref`: `commits/{ref}` as a bare SHA), the tree (`list_tree`: one
recursive `git/trees` request, cut at `TREE_MAX_ENTRIES`), files (`get_file`: `contents/{path}` raw, cut at
`FILE_READ_MAX_BYTES`) and the runner's clone credential (`clone_credential`: an App's token for one repository,
Contents read); part D the dependency update pull requests (`list_dependency_updates`). A repository is `owner/repo`:
any other path is not asked. A read that fails answers "no" -- `None`, or `([], True)` for the tree -- so nothing is
presented as a complete, empty answer.

INTG-14 part C2: a working test also says what the credential is (`info['detected']`, the dictionary
`services/integrations/scopes.py` documents), from answers the test already has and no further request: a classic token's
`X-OAuth-Scopes` and the expiry header of `GET /user`; a fine-grained token cannot report its permissions (scopes None);
an App's `permissions` and `repository_selection` from `GET /app` and the repository list. It is information only (K41
a): nothing in it fails the test, nothing of it is stored, and no credential, key or installation token is read into it.
"""
import json
import logging
import re
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace

from services.integrations import errors, github_app, providers, scopes
from services.integrations.errors import IntegrationFailure, IntegrationResult
from services.integrations.http import IntegrationHttp, IntegrationRequestError, body_text, header_value
from services.integrations.providers import AUTH_GITHUB_APP, AUTH_NONE, AUTH_PAT, SELF_HOSTED
from services.integrations.scm import _common
from services.integrations.scm._common import JWT_TEXT as _JWT_TEXT
from services.integrations.scm._common import PEM_BLOCK as _PEM_BLOCK
from services.integrations.scm._common import read_capped as _read_capped
from services.integrations.scm.base import RepositoryInfo, ScmProvider, private_of

logger = logging.getLogger(__name__)

# -- §3.7: code constants ---------------------------------------------------------------------------------------------

#: The REST API version every request names. Raising it is a deliberate change (GHES knows only the versions it ships).
GITHUB_API_VERSION = '2022-11-28'
GITHUB_HEADERS = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': GITHUB_API_VERSION}
#: Extra attempts per request (3 in all; `http.MAX_ATTEMPTS_READ`).
RETRIES = 2
#: Below this many requests left in the hour, the loops of parts B-D stop and resume on their next run.
RATE_LIMIT_RESERVE = 100
#: The cool-down after a rate limit answer that names no time of its own.
SECONDARY_COOLDOWN_SECONDS = 60
#: The least time between two requests of one connection.
MIN_INTERVAL_SECONDS = 0.1
DISCOVERY_MAX_PAGES = 50
DEPENDENCY_PR_MAX_PAGES = 3
TREE_MAX_ENTRIES = 50_000
FILE_READ_MAX_BYTES = 1024 * 1024

#: Discovery's page size (GitHub's largest) and what a token's `GET /user/repos` lists: its own repositories, those it
#: collaborates on and its organisations', of every visibility (part B, plan §3.3).
REPOSITORY_PAGE_SIZE = 100
USER_REPOS_AFFILIATION = 'owner,collaborator,organization_member'
USER_REPOS_VISIBILITY = 'all'
#: Why a discovery walk stopped before GitHub ran out of pages (`last_listing['stopped']`).
STOPPED_PAGE_CAP = 'page_cap'
STOPPED_RESERVE = 'rate_limit_reserve'

CLASSIC_PAT_PREFIX = 'ghp_'
#: INTG-14 part C2: the two response headers that say what a personal access token is. `X-OAuth-Scopes` lists a
#: classic token's scopes (a fine-grained token's answer has none); the expiry header is on both kinds [H2, H4].
SCOPES_HEADER = 'X-OAuth-Scopes'
EXPIRATION_HEADER = 'GitHub-Authentication-Token-Expiration'
TEST_LOG_TAG = 'GITHUB_CONNECTION_TEST'
TOKEN_LOG_TAG = 'GITHUB_APP_TOKEN'
DISCOVERY_LOG_TAG = 'GITHUB_DISCOVERY'
DEPENDENCY_LOG_TAG = 'GITHUB_DEPENDENCY_PRS'
REF_LOG_TAG = 'GITHUB_REF'
TREE_LOG_TAG = 'GITHUB_TREE'
FILE_LOG_TAG = 'GITHUB_FILE'
CLONE_LOG_TAG = 'GITHUB_CLONE_TOKEN'

#: Part C's media types [H11, H23]: a commit as its bare SHA, a file as its raw bytes.
SHA_MEDIA_TYPE = 'application/vnd.github.sha'
RAW_MEDIA_TYPE = 'application/vnd.github.raw+json'

#: Part D (plan §3.6): a pull request is a dependency update when its author is one of these bots, when it carries
#: `DEPENDENCY_LABEL` (Dependabot's default label), or when its title starts as Renovate's do. A self-hosted Renovate
#: or Dependabot runs under its own App, whose login still names it (`self-hosted-renovate[bot]`).
DEPENDENCY_BOT_LOGINS = {'dependabot[bot]': 'dependabot', 'renovate[bot]': 'renovate'}
DEPENDENCY_LABEL = 'dependencies'

#: The connection test's steps (`IntegrationResult.info['steps'][n]['key']`); the page names them.
STEP_APP = 'app'
STEP_TOKEN = 'token'
STEP_REPOSITORIES = 'repositories'
STEP_USER = 'user'
STEP_USER_REPOSITORIES = 'user_repositories'

_SECONDARY_LIMIT = re.compile(r'secondary rate limit', re.IGNORECASE)
#: What is masked out of a GitHub answer before it is logged, whatever the credential in use (the PEM block and the
#: JWT patterns are `scm/_common.py`'s since INTG-07 D21).
_TOKEN_TEXT = re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})')
#: A secret line shorter than this is not searched for in log text (it would mangle the line and hide nothing).
_MIN_REDACTABLE = 16

_UNSET = object()


def parse_oauth_scopes(value):
    """GitHub's `X-OAuth-Scopes` (`repo, workflow`) as a list: [] for an empty header (a classic token with no scope),
    None when the header is absent (a fine-grained token, or a proxy that dropped it)."""
    if value is None:
        return None
    return [part.strip() for part in str(value).split(',') if part.strip()]


def parse_token_expiration(value):
    """GitHub's `GitHub-Authentication-Token-Expiration` (`2026-12-01 10:00:00 UTC`, or with a numeric offset) as an
    aware UTC datetime; None for no header or a format that is not one of those."""
    text = str(value or '').strip()
    if not text:
        return None
    try:
        if text.endswith(' UTC'):
            return datetime.strptime(text[:-4], '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
        return datetime.strptime(text, '%Y-%m-%d %H:%M:%S %z').astimezone(timezone.utc)
    except ValueError:
        return None


def _detected(**values):
    """`scopes.py`'s `detected` dictionary for GitHub: every key present, "not read" as None."""
    detected = {'scopes': None, 'scope_source': None, 'expires_at': None, 'token_kind': None, 'login': None,
                'token_name': None, 'repository_selection': None, 'probes': {}}
    detected.update(values)
    return detected


# -- pacing and cool-down, per connection, in this process ------------------------------------------------------------
# The state and the turn-taking are `scm/_common.py`'s (INTG-07 D21); GitHub's interval and its reading of a rate-limit
# answer stay here.


def reset_pacing(connection_key=None):
    """Forget the pacing and cool-down of one connection (every connection when None)."""
    _common.reset_pacing(connection_key)


def reserve_reached(rate_limit):
    """Whether a loop should stop: GitHub reported fewer than `RATE_LIMIT_RESERVE` requests left. False without a
    report (an Enterprise Server with rate limits off sends none)."""
    remaining = (rate_limit or {}).get('remaining')
    return remaining is not None and remaining < RATE_LIMIT_RESERVE


class Pacer(_common.Pacer):
    """One connection's turn-taking: `MIN_INTERVAL_SECONDS` between requests, and the cool-down a rate limit answer
    starts. `clock` is monotonic, `wall_clock` epoch seconds (for `x-ratelimit-reset`), `sleep` waits (tests)."""

    def interval(self):
        return MIN_INTERVAL_SECONDS

    def note(self, response):
        """Start a cool-down when `response` says a rate limit was hit; the seconds, or None for any other answer (a
        plain 403 is a refused permission, not a limit)."""
        status = response.status_code
        if status not in (403, 429):
            return None
        headers = getattr(response, 'headers', None)
        retry_after = errors.parse_retry_after(header_value(headers, 'Retry-After'))
        exhausted = header_value(headers, 'X-RateLimit-Remaining') == '0'
        try:
            secondary = bool(_SECONDARY_LIMIT.search(response.text or ''))
        except Exception:
            secondary = False
        if status == 403 and retry_after is None and not exhausted and not secondary:
            return None
        seconds = retry_after
        if seconds is None and exhausted:
            reset = _int_or_none(header_value(headers, 'X-RateLimit-Reset'))
            if reset is not None:
                seconds = min(max(reset - int(self._wall_clock()), 0), errors.MAX_RETRY_AFTER_SECONDS)
        if seconds is None or seconds <= 0:
            seconds = SECONDARY_COOLDOWN_SECONDS
        self.start_cooldown(seconds)
        return seconds


def _int_or_none(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def repository_info(body, connection):
    """One GitHub repository object as `RepositoryInfo`, or None when it is not one (no id, or a `full_name` that is
    not `owner/repo`). The address is the connection's own web address plus `full_name`, never the answer's
    `html_url` (plan §3.8: an address from a body is not trusted to name the host)."""
    if not isinstance(body, dict) or body.get('id') in (None, ''):
        return None
    full_name = body.get('full_name')
    if not isinstance(full_name, str) or full_name.count('/') != 1 or not all(full_name.split('/')):
        return None
    owner, name = full_name.split('/')
    login = (body.get('owner') or {}).get('login') if isinstance(body.get('owner'), dict) else None
    private = body.get('private') if isinstance(body.get('private'), bool) else None
    visibility = str(body.get('visibility') or '').strip().lower() or None
    if visibility is None and private is not None:
        visibility = 'private' if private else 'public'
    branch = body.get('default_branch')
    return RepositoryInfo(
        id=str(body['id']), full_path=full_name, namespace=str(login or owner), name=str(body.get('name') or name),
        web_url=f"{str(connection.web_url).rstrip('/')}/{full_name}",
        default_branch=branch if isinstance(branch, str) and branch else None,
        private=private_of(visibility, private), visibility=visibility, archived=bool(body.get('archived')),
        provider='github')


def _repository_path(value):
    """`owner/repo` (two non-empty segments, no `.git`), or None."""
    path = str(value or '').strip().strip('/')
    if path.endswith('.git'):
        path = path[:-4]
    parts = path.split('/')
    return path if len(parts) == 2 and all(parts) else None

#: `_repository_dependency_prs`'s answer when the walk has to stop (cool-down, or the rate limit reserve).
_PAUSED = object()
#: `GitHubScmProvider._read`'s answer when no request could be made or none was answered.
_NO_ANSWER = object()
_SHA = re.compile(r'[0-9a-f]{40}')
#: The `type`s of GitHub's JSON description of a path (`GET .../contents/{path}` for what is not sent raw).
_CONTENT_TYPES = frozenset({'file', 'dir', 'symlink', 'submodule'})


def _contents_description(response, data):
    """Whether a contents answer is GitHub's JSON description of a path (a directory's listing, a symlink or a
    submodule) rather than a file's raw bytes. Decided by GitHub's media type (`application/json`, not its raw one)
    and by the shape -- a file that is itself JSON (`package.json`) comes raw and is a file."""
    media = str(header_value(getattr(response, 'headers', None), 'Content-Type') or '').split(';')[0].strip().lower()
    if media != 'application/json':
        return False
    try:
        body = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return False

    def described(entry):
        return isinstance(entry, dict) and entry.get('type') in _CONTENT_TYPES and isinstance(entry.get('path'), str)
    if isinstance(body, list):
        return all(described(entry) for entry in body)
    return described(body)
_OWNER_REPO = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$')


def _owner_repo(path):
    """Whether `path` is a GitHub `owner/repo` (anything else, a GitLab-style subgroup path included, is not asked)."""
    return bool(_OWNER_REPO.match(path)) and path.split('/')[1] not in ('.', '..')


def _segment(value):
    from urllib.parse import quote
    return quote(str(value), safe='')


def _bot_of(login):
    """`renovate`, `dependabot` or `unknown` for a pull request's author."""
    from services.integrations.scm import dependency_updates as deps
    login = str(login or '').lower()
    if login in DEPENDENCY_BOT_LOGINS:
        return DEPENDENCY_BOT_LOGINS[login]
    if login.endswith('[bot]'):
        if 'renovate' in login:
            return deps.BOT_RENOVATE
        if 'dependabot' in login:
            return deps.BOT_DEPENDABOT
    return deps.BOT_UNKNOWN


class GitHubCallError(Exception):
    """A GitHub call that failed: `failure` is the classified `IntegrationFailure` (sentence with a reference)."""

    def __init__(self, failure):
        super().__init__(str(failure))
        self.failure = failure


class _Stop(Exception):
    def __init__(self, failure, step=None):
        super().__init__(str(failure))
        self.failure = failure
        self.step = step


class GitHubScmProvider(ScmProvider):
    """GitHub over one connection. `http` is the connection's client for a token connection (`connections.http_for`);
    for an App connection it is None and the clients are made here from minted tokens. `secret` is the stored
    secret when the caller already read it (`connections.run_test`); otherwise it is read when needed."""

    provider = 'github'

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
        self._version_header = True
        #: What the last `list_repositories` walk saw (part B); None before one.
        self.last_listing = None

    def __repr__(self):
        return f'<GitHubScmProvider {getattr(self.connection, "key", "?")} {self.connection.auth_kind}>'

    __str__ = __repr__

    @property
    def auth_kind(self):
        return self.connection.auth_kind

    # -- clients --------------------------------------------------------------------------------------------------

    def _client(self, auth_kind, secret=None):
        connection = self.connection
        view = SimpleNamespace(provider='github', id=connection.id, api_url=connection.effective_api_url,
                               auth_kind=auth_kind, ca_bundle_pem=connection.ca_bundle_pem,
                               legacy=bool(getattr(connection, 'legacy', False)),
                               unsaved_key=getattr(connection, 'unsaved_key', None))
        return IntegrationHttp(view, secret=secret, retries=RETRIES)

    def application_http(self):
        """The client of the application's calls (parts B-D): the token connection's own, or one over an
        installation token narrowed to `APPLICATION_PROFILE` (minted once per process and hour). `GitHubCallError`
        when no token can be had."""
        if self.auth_kind != AUTH_GITHUB_APP:
            return self.http if self.http is not None else self._client(AUTH_PAT, self._read_secret())
        token = self.installation_token(github_app.APPLICATION_PROFILE)
        return self._client(AUTH_GITHUB_APP, token.token)

    def installation_token(self, profile=github_app.APPLICATION_PROFILE, *,
                           margin=github_app.TOKEN_REFRESH_MARGIN_SECONDS):
        """An installation token for `profile`: this process's while it has more than `margin` seconds left,
        otherwise a new one. `GitHubCallError` when the App cannot get one (its sentence carries a reference, never
        the key)."""
        pem = self._read_secret()
        key = github_app.cache_key(self.connection, pem, profile)
        token = github_app.cached_token(key, margin=margin)
        if token is not None:
            return token
        app = self._app(pem)
        try:
            with self._client(AUTH_NONE) as jwt_http:
                token = self._mint(jwt_http, app, profile)[0]
        except IntegrationRequestError as exc:
            raise GitHubCallError(exc.failure) from None
        except _Stop as stop:
            raise GitHubCallError(stop.failure) from None
        github_app.keep_token(key, token)
        return token

    def _app(self, pem):
        if not pem:
            raise GitHubCallError(errors.not_configured('No GitHub App private key is set.'))
        if not str(getattr(self.connection, 'app_id', None) or '').strip() or \
                getattr(self.connection, 'installation_id', None) in (None, ''):
            raise GitHubCallError(IntegrationFailure(
                'The App ID (or Client ID) and the Installation ID are needed.', error_class=errors.REJECTED))
        try:
            return github_app.GitHubApp(self.connection, pem, clock=self._wall_clock)
        except github_app.PrivateKeyError:
            raise GitHubCallError(IntegrationFailure(
                'The stored private key is not an unencrypted RSA private key in PEM form: paste it again.',
                error_class=errors.REJECTED)) from None

    # -- sending ----------------------------------------------------------------------------------------------------

    def _redact(self, text):
        text = _PEM_BLOCK.sub('***', str(text))
        text = _TOKEN_TEXT.sub('***', text)
        text = _JWT_TEXT.sub('***', text)
        secret = self._read_secret() or ''
        for line in {line.strip() for line in str(secret).splitlines()}:
            if len(line) >= _MIN_REDACTABLE and not line.startswith('-----'):
                text = text.replace(line, '***')
        return text

    def _send(self, http, method, path, *, headers=None, **kwargs):
        """One request through the connection's pacing; the response, whatever its status. A connection in
        cool-down gets `_Stop(rate_limited)` without a request; a request that got no answer raises
        `IntegrationRequestError`."""
        left = self._pacer.cooldown_left()
        if left:
            raise _Stop(IntegrationFailure(
                f'GitHub asked this connection to wait: no request is sent to it for {left} more seconds.',
                error_class=errors.RATE_LIMITED, retry_after=left))
        self._pacer.wait_turn()
        merged = dict(GITHUB_HEADERS)
        if not self._version_header:
            merged.pop('X-GitHub-Api-Version')
        merged.update(headers or {})
        response = http.request(method, path, headers=merged, **kwargs)
        if (response.status_code == 400 and self._version_header
                and getattr(self.connection, 'edition', None) == SELF_HOSTED):
            # An older Enterprise Server may refuse an API version it does not know: ask once more without it.
            response.close()
            self._version_header = False
            merged.pop('X-GitHub-Api-Version', None)
            response = http.request(method, path, headers=merged, **kwargs)
        return response

    def _refusal(self, response, log_tag, sentences, reclassify=None):
        """The `IntegrationFailure` for a refusal: a fixed sentence with a reference. GitHub's own answer goes to the
        log under that reference with every credential masked out, next to `X-GitHub-Request-Id` (not a secret: it
        is what GitHub support asks for)."""
        reference = uuid.uuid4().hex[:12]
        status = response.status_code
        body = body_text(response)      # sec-082b L5: at most ERROR_BODY_MAX_BYTES, a streamed answer's too
        headers = getattr(response, 'headers', None)
        logger.warning('[%s] [correlation_id=%s] HTTP %s (X-GitHub-Request-Id %s): %s', log_tag, reference, status,
                       header_value(headers, 'X-GitHub-Request-Id') or '-', self._redact(body)[:2000])
        cooldown = self._pacer.note(response)
        retry_after = errors.parse_retry_after(header_value(headers, 'Retry-After'))
        error_class = errors.classify_status(status)
        error_class = (reclassify or {}).get(error_class, error_class)
        if cooldown is not None:
            error_class = errors.RATE_LIMITED
            retry_after = retry_after if retry_after is not None else cooldown
        sentence = sentences.get(error_class) or sentences.get(status)
        if sentence is None:
            sentence = ('GitHub asked for a pause: the rate limit is spent' if error_class == errors.RATE_LIMITED
                        else f'GitHub returned HTTP {status}')
        return IntegrationFailure(f'{sentence} (reference {reference}).', status=status, error_class=error_class,
                                  retry_after=retry_after)

    @staticmethod
    def _json(response):
        try:
            return response.json()
        except ValueError:
            return None

    @staticmethod
    def _not_the_api(status):
        return IntegrationFailure(f'GitHub answered HTTP {status}, but not with its API: check the address.',
                                  status=status, error_class=errors.REJECTED)

    # -- the connection test ----------------------------------------------------------------------------------------

    def test_connection(self):
        """Step by step (`info['steps']`): for an App, `GET /app` with the JWT, the token request, and
        `GET /installation/repositories?per_page=1` with the token; for a token, `GET /user` and
        `GET /user/repos?per_page=1`. The first failing step ends the test, with its class and a sentence carrying a
        reference; GitHub's own answer is only in the log."""
        started = self._clock()
        steps = []
        info = {'steps': steps}
        clients = []
        try:
            if self.auth_kind == AUTH_GITHUB_APP:
                message = self._test_app(steps, info, clients)
            else:
                message = self._test_token(steps, info, clients)
        except (_Stop, GitHubCallError) as stop:
            return self._test_result(started, info, clients, failure=stop.failure)
        except IntegrationRequestError as exc:
            return self._test_result(started, info, clients, failure=exc.failure)
        finally:
            for client in clients:
                client.close()
        return self._test_result(started, info, clients, message=message)

    def _test_result(self, started, info, clients, *, failure=None, message=''):
        latency = int((self._clock() - started) * 1000)
        rate = next((dict(c.rate_limit) for c in reversed(clients) if c.rate_limit), None)
        if rate:
            info['rate_limit'] = rate
        if not self._version_header:
            info['api_version_header'] = False
        if failure is None:
            return IntegrationResult(ok=True, status=200, latency_ms=latency, info=info, message=message)
        if failure.retry_after is not None:
            info['retry_after'] = failure.retry_after
        return IntegrationResult(ok=False, error_class=failure.error_class, message=str(failure),
                                 status=failure.status, latency_ms=latency, info=info)

    def _step(self, steps, key, request, response=None, **facts):
        step = {'key': key, 'ok': response is not None and response.status_code < 300, 'request': request,
                'status': response.status_code if response is not None else None}
        step.update(facts)
        request_id = header_value(getattr(response, 'headers', None), 'X-GitHub-Request-Id')
        if request_id:
            step['request_id'] = request_id
        steps.append(step)
        return step

    def _test_app(self, steps, info, clients):
        pem = self._read_secret()
        app = self._app(pem)
        jwt_http = self._client(AUTH_NONE)
        clients.append(jwt_http)

        request = 'GET /app'
        response = self._send(jwt_http, 'GET', '/app', headers={'Authorization': f'Bearer {app.jwt()}'})
        try:
            body = self._json(response)
            if response.status_code != 200:
                step = self._step(steps, STEP_APP, request, response)
                raise _Stop(self._refusal(response, TEST_LOG_TAG, {
                    errors.AUTH: "GitHub rejected the App's JWT: check the App ID or Client ID, the private key and "
                                 "this server's clock",
                    errors.NOT_FOUND: 'GitHub found no such App: check the App ID or Client ID'}), step)
            if not isinstance(body, dict) or not body.get('id'):
                self._step(steps, STEP_APP, request, response)
                steps[-1]['ok'] = False
                raise _Stop(self._not_the_api(response.status_code))
            self._step(steps, STEP_APP, request, response, app_name=str(body.get('name') or ''),
                       app_slug=str(body.get('slug') or ''), github_app_id=body.get('id'))
            info['app'] = {'name': str(body.get('name') or ''), 'id': body.get('id'),
                           'slug': str(body.get('slug') or '')}
            # INTG-14 part C2: the most the App may ask for (what its settings page lists); None when GitHub sent no
            # permissions object (an older Enterprise Server), which is "not reported", never "none".
            app_permissions = ({str(k): str(v) for k, v in body['permissions'].items()}
                               if isinstance(body.get('permissions'), dict) else None)
        finally:
            response.close()

        try:
            token, step = self._mint(jwt_http, app, github_app.APPLICATION_PROFILE, steps=steps)
        except _Stop as stop:
            raise self._name_missing_permissions(stop, app_permissions) from None
        github_app.keep_token(github_app.cache_key(self.connection, pem, github_app.APPLICATION_PROFILE), token)

        token_http = self._client(AUTH_GITHUB_APP, token.token)
        clients.append(token_http)
        request = 'GET /installation/repositories?per_page=1'
        response = self._send(token_http, 'GET', '/installation/repositories', params={'per_page': 1})
        try:
            body = self._json(response)
            if response.status_code != 200:
                self._step(steps, STEP_REPOSITORIES, request, response)
                raise _Stop(self._refusal(response, TEST_LOG_TAG, {
                    errors.AUTH: 'GitHub rejected the installation token it had just minted',
                    errors.FORBIDDEN: 'GitHub refused the repository list: check the App\'s Metadata permission'}))
            if not isinstance(body, dict):
                self._step(steps, STEP_REPOSITORIES, request, response)
                steps[-1]['ok'] = False
                raise _Stop(self._not_the_api(response.status_code))
            total = _int_or_none(body.get('total_count'))
            self._step(steps, STEP_REPOSITORIES, request, response, total_count=total,
                       repository_selection=str(body.get('repository_selection') or '') or None)
            info['repositories'] = total
            selection = str(body.get('repository_selection') or '')
        finally:
            response.close()
        info['detected'] = self._detect_app(app_permissions, selection, info['app']['name'])
        return 'GitHub accepted the App and minted an installation token.'

    @staticmethod
    def _detect_app(app_permissions, selection, app_name):
        """INTG-14 part C2: what a working App test says of the credential, as `scopes.py`'s `detected`. The scopes are
        the App's own permissions (`GET /app`; the installation token is narrowed to what the test asks, so its own
        list could never show an excess or a missing Issues permission), through `github_permission_scopes`. The
        repository list answered with the installation token, which proves discovery. No expiry: an installation
        token lives an hour and is minted per use."""
        return _detected(
            scopes=scopes.github_permission_scopes(app_permissions) if app_permissions is not None else None,
            scope_source='app' if app_permissions is not None else None, token_kind='app',
            token_name=app_name or None, repository_selection=selection if selection in ('all', 'selected') else None,
            probes={scopes.DISCOVERY: True})

    @staticmethod
    def _name_missing_permissions(stop, app_permissions):
        """A token request GitHub refused with 422 means the App lacks a permission the token asks for; the App's own
        list (`GET /app`) says which. The names come from the scope table, never from GitHub's text. Any other stop, or
        an App list that is not reported, is returned as it was."""
        failure = stop.failure
        if getattr(failure, 'status', None) != 422 or app_permissions is None:
            return stop
        wanted = scopes.github_permission_scopes(dict(github_app.APPLICATION_PERMISSIONS))
        have = set(scopes.github_permission_scopes(app_permissions))
        missing = [name for name in wanted if name not in have]
        if not missing:
            return stop
        named = IntegrationFailure(f"{failure} The App's own permissions lack: {', '.join(missing)}.",
                                   status=failure.status, error_class=failure.error_class,
                                   retry_after=failure.retry_after)
        return _Stop(named, stop.step)

    def _mint(self, jwt_http, app, profile, *, steps=None):
        """`POST /app/installations/{id}/access_tokens` with the JWT and the profile's narrowing: (token, step)."""
        path = f'/app/installations/{app.installation_id}/access_tokens'
        request = f'POST {path}'
        response = self._send(jwt_http, 'POST', path, json=profile.body(),
                              headers={'Authorization': f'Bearer {app.jwt()}'})
        record = (lambda **facts: self._step(steps, STEP_TOKEN, request, response, **facts)) if steps is not None \
            else (lambda **facts: None)
        try:
            body = self._json(response)
            if response.status_code != 201:
                step = record()
                raise _Stop(self._refusal(response, TOKEN_LOG_TAG if steps is None else TEST_LOG_TAG, {
                    errors.AUTH: "GitHub rejected the App's JWT: check the App ID or Client ID, the private key and "
                                 "this server's clock",
                    errors.TARGET_MISSING: 'The Installation ID does not belong to this App',
                    errors.FORBIDDEN: 'GitHub refused an installation token: the installation may be suspended',
                    errors.REJECTED: 'The App lacks a permission the token asks for (Metadata, Contents and Pull '
                                     'requests, read)'}, reclassify={errors.NOT_FOUND: errors.TARGET_MISSING}), step)
            token = body.get('token') if isinstance(body, dict) else None
            expires_at = github_app.parse_expires_at(body.get('expires_at')) if isinstance(body, dict) else None
            if not isinstance(token, str) or not token or any(ch.isspace() for ch in token) or expires_at is None:
                step = record()
                if step is not None:
                    step['ok'] = False
                raise _Stop(self._not_the_api(response.status_code), step)
            permissions = body.get('permissions') if isinstance(body.get('permissions'), dict) else {}
            minted = github_app.InstallationToken(
                token=token, expires_at=expires_at, permissions={str(k): str(v) for k, v in permissions.items()},
                repository_selection=str(body.get('repository_selection') or '') or None)
            now = datetime.fromtimestamp(self._wall_clock(), timezone.utc)
            step = record(expires_in_minutes=max(int((expires_at - now).total_seconds() // 60), 0),
                          permissions=dict(minted.permissions))
            return minted, step
        finally:
            response.close()

    def _test_token(self, steps, info, clients):
        secret = self._read_secret()
        if not secret:
            raise _Stop(errors.not_configured('No GitHub token is set.'))
        http = self.http
        if http is None:
            http = self._client(AUTH_PAT, secret)
            clients.append(http)
        classic = str(secret).startswith(CLASSIC_PAT_PREFIX)

        request = 'GET /user'
        response = self._send(http, 'GET', '/user')
        try:
            body = self._json(response)
            if response.status_code != 200:
                self._step(steps, STEP_USER, request, response)
                raise _Stop(self._refusal(response, TEST_LOG_TAG, {
                    errors.AUTH: 'GitHub rejected the token: it may have expired or been revoked'}))
            if not isinstance(body, dict) or not body.get('login'):
                self._step(steps, STEP_USER, request, response)
                steps[-1]['ok'] = False
                raise _Stop(self._not_the_api(response.status_code))
            # GitHub names a classic token's scopes in X-OAuth-Scopes; a fine-grained token's answer has none.
            scope_header = header_value(response.headers, SCOPES_HEADER)
            classic = classic or scope_header is not None
            expires_at = parse_token_expiration(header_value(response.headers, EXPIRATION_HEADER))
            self._step(steps, STEP_USER, request, response, login=str(body['login']))
            login = str(body['login'])
        finally:
            response.close()
        info['classic_token'] = classic

        request = 'GET /user/repos?per_page=1'
        response = self._send(http, 'GET', '/user/repos', params={'per_page': 1})
        try:
            body = self._json(response)
            if response.status_code != 200:
                self._step(steps, STEP_USER_REPOSITORIES, request, response)
                raise _Stop(self._refusal(response, TEST_LOG_TAG, {
                    errors.FORBIDDEN: "GitHub refused the repository list: check the token's Metadata permission"}))
            if not isinstance(body, list):
                self._step(steps, STEP_USER_REPOSITORIES, request, response)
                steps[-1]['ok'] = False
                raise _Stop(self._not_the_api(response.status_code))
            self._step(steps, STEP_USER_REPOSITORIES, request, response, listed=len(body))
        finally:
            response.close()
        # INTG-14 part C2: a classic token lists its scopes; a fine-grained one cannot say what it may do (the missing
        # permission shows up as a 403 or 404 in the step that needs it), so its scopes are None, not empty. The
        # repository list answered, which proves discovery, except for a classic token whose scopes are known: there
        # `repo` against `public_repo` (public repositories only) is the scope table's to judge.
        listed_scopes = parse_oauth_scopes(scope_header) if classic else None
        info['detected'] = _detected(
            scopes=listed_scopes, scope_source='x-oauth-scopes' if listed_scopes is not None else None,
            expires_at=expires_at, token_kind='classic' if classic else 'fine_grained', login=login,
            probes={} if listed_scopes is not None else {scopes.DISCOVERY: True})
        return 'GitHub accepted the token.'

    # -- discovery (part B) -------------------------------------------------------------------------------------

    @contextmanager
    def _application_client(self):
        """The application's client for one call: the token connection's own (left open: its owner closes it), or
        one made here (an App's installation token, or a token connection built without one), closed afterwards."""
        if self.auth_kind != AUTH_GITHUB_APP and self.http is not None:
            yield self.http
            return
        http = self.application_http()
        try:
            yield http
        finally:
            http.close()

    def list_repositories(self, max_pages=DISCOVERY_MAX_PAGES):
        """Every repository the credential can see, as `RepositoryInfo`: `(repositories, truncated)`.

        An App lists its installation's (`GET /installation/repositories`); a token the ones it owns, collaborates
        on or sees through an organisation (`GET /user/repos`). Pages are followed while GitHub's `Link` header names
        a next one -- the next page is asked for by number on the connection's own address, never at the address
        the header gives -- up to `max_pages`, and stop early, as cut, when the rate limit left falls under
        `RATE_LIMIT_RESERVE` (§3.7). A page that fails raises `GitHubCallError` (DISC-01: no half list). What the walk
        saw is in `last_listing`: the endpoint, the App's `repository_selection` and `total_count`, the pages read
        and why it stopped early (`STOPPED_PAGE_CAP`, `STOPPED_RESERVE`), None when it did not."""
        app = self.auth_kind == AUTH_GITHUB_APP
        path = '/installation/repositories' if app else '/user/repos'
        params = {'per_page': REPOSITORY_PAGE_SIZE} if app else {
            'affiliation': USER_REPOS_AFFILIATION, 'visibility': USER_REPOS_VISIBILITY, 'sort': 'full_name',
            'per_page': REPOSITORY_PAGE_SIZE}
        listing = {'source': path, 'repository_selection': None, 'total_count': None, 'pages': 0, 'stopped': None}
        self.last_listing = listing
        repositories = []
        try:
            with self._application_client() as http:
                for page in range(1, max_pages + 1):
                    response = self._send(http, 'GET', path, params={**params, 'page': page})
                    try:
                        if response.status_code != 200:
                            raise GitHubCallError(self._refusal(response, DISCOVERY_LOG_TAG, {
                                errors.AUTH: 'GitHub rejected the credential while listing repositories',
                                errors.FORBIDDEN: "GitHub refused the repository list: check the Metadata "
                                                  "permission"}))
                        body = self._json(response)
                        items = body.get('repositories') if app and isinstance(body, dict) else body
                        if not isinstance(items, list):
                            raise GitHubCallError(self._not_the_api(response.status_code))
                        if app:
                            listing['repository_selection'] = str(body.get('repository_selection') or '') or None
                            listing['total_count'] = _int_or_none(body.get('total_count'))
                        repositories += [info for info in (repository_info(item, self.connection) for item in items)
                                         if info is not None]
                        more = 'next' in (response.links or {})
                    finally:
                        response.close()
                    listing['pages'] = page
                    if not more:
                        return repositories, False
                    if reserve_reached(http.rate_limit):
                        listing['stopped'] = STOPPED_RESERVE
                        return repositories, True
                listing['stopped'] = STOPPED_PAGE_CAP
                return repositories, True
        except _Stop as stop:
            raise GitHubCallError(stop.failure) from None
        except IntegrationRequestError as exc:
            raise GitHubCallError(exc.failure) from None

    def get_repository(self, repo_id_or_path):
        """One repository by `owner/repo` (`GET /repos/{owner}/{repo}`, D8: GitHub's by-id read is not on every
        Enterprise Server), as `RepositoryInfo`; None when GitHub answers 404 or a redirect (a renamed repository: no
        redirect is followed) or the value is not `owner/repo`. Any other refusal raises `GitHubCallError`."""
        path = _repository_path(repo_id_or_path)
        if path is None:
            return None
        owner, name = (urllib.parse.quote(part, safe='') for part in path.split('/'))
        try:
            with self._application_client() as http:
                response = self._send(http, 'GET', f'/repos/{owner}/{name}')
                try:
                    if response.status_code in (301, 302, 307, 308, 404):
                        return None
                    if response.status_code != 200:
                        raise GitHubCallError(self._refusal(response, DISCOVERY_LOG_TAG, {
                            errors.AUTH: 'GitHub rejected the credential while reading a repository',
                            errors.FORBIDDEN: 'GitHub refused to read the repository'}))
                    info = repository_info(self._json(response), self.connection)
                    if info is None:
                        raise GitHubCallError(self._not_the_api(response.status_code))
                    return info
                finally:
                    response.close()
        except _Stop as stop:
            raise GitHubCallError(stop.failure) from None
        except IntegrationRequestError as exc:
            raise GitHubCallError(exc.failure) from None

    # -- part C: refs, trees and files (plan §3.4) -------------------------------------------------------------------

    def _repository_url(self, repo_ref):
        """`/repos/{owner}/{repo}` for an `owner/repo` (each part percent-encoded), or None for anything else -- a
        GitLab-style subgroup path included: GitHub has none, and such a path is not asked."""
        path = _repository_path(repo_ref)
        if path is None or not _owner_repo(path):
            return None
        owner, name = path.split('/')
        return f'/repos/{_segment(owner)}/{_segment(name)}'

    def _read(self, log_tag, what, call):
        """Run `call(http)` with the application's client; the answer of `call`, or `_NO_ANSWER` when no request
        could be made or none got an answer (logged under `log_tag`: a cool-down, no token, no answer)."""
        try:
            with self._application_client() as http:
                return call(http)
        except _Stop as stop:
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, stop.failure)
        except GitHubCallError as exc:
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, exc.failure)
        except IntegrationRequestError as exc:
            logger.warning('[%s] %s: %s got no answer: %s', log_tag, self, what, exc.failure)
        except ValueError as exc:
            # The credential or the address cannot be used by a client (the message names the rule, not the value).
            logger.warning('[%s] %s: %s was not asked: %s', log_tag, self, what, exc)
        return _NO_ANSWER

    def resolve_ref(self, repo_ref, ref):
        """The lower-case SHA `ref` points at in `repo_ref` (`owner/repo`), or None.

        `GET /repos/{owner}/{repo}/commits/{ref}` with `Accept: application/vnd.github.sha` [H11]: GitHub answers the
        bare SHA. `ref` goes as it is -- a branch (its `/`s kept), a tag, `heads/x`, `tags/x` or a SHA; a full SHA is
        asked too, so a SHA that is not in the repository is refused, as on GitLab. 404 and 422 (no such ref or
        repository) are None; any other refusal is None with GitHub's answer in the log under a reference. None is a
        refusal, never "use the ref as is"."""
        base = self._repository_url(repo_ref)
        ref = str(ref or '').strip()
        if base is None or not ref or any(part in ('', '.', '..') for part in ref.split('/')):
            return None
        path = f"{base}/commits/{urllib.parse.quote(ref, safe='/')}"

        def call(http):
            response = self._send(http, 'GET', path, headers={'Accept': SHA_MEDIA_TYPE})
            try:
                if response.status_code in (404, 422):
                    logger.info('[%s] %s: %s has no ref %r (HTTP %s).', REF_LOG_TAG, self, repo_ref, ref,
                                response.status_code)
                    return None
                if response.status_code != 200:
                    self._refusal(response, REF_LOG_TAG, {})
                    return None
                sha = (response.text or '').strip().lower()
                return sha if _SHA.fullmatch(sha) else None
            finally:
                response.close()
        answer = self._read(REF_LOG_TAG, f'the ref of {repo_ref}', call)
        return None if answer is _NO_ANSWER else answer

    def list_tree(self, repo_ref, sha):
        """The blob paths at `sha`: `(paths, truncated)`.

        One request, `GET /repos/{owner}/{repo}/git/trees/{sha}?recursive=1` [H5]. `truncated` is GitHub's own (it
        stops at 100 000 entries or 7 MB) or ours: past `TREE_MAX_ENTRIES` paths the list is cut here. A refusal or an
        answer that is not a tree is `([], True)`: an empty list never stands for a whole one."""
        base = self._repository_url(repo_ref)
        sha = str(sha or '').strip()
        if base is None or not sha or '/' in sha:
            return [], True

        def call(http):
            response = self._send(http, 'GET', f'{base}/git/trees/{_segment(sha)}', params={'recursive': '1'})
            try:
                if response.status_code != 200:
                    self._refusal(response, TREE_LOG_TAG, {})
                    return [], True
                body = self._json(response)
                entries = body.get('tree') if isinstance(body, dict) else None
                if not isinstance(entries, list):
                    logger.warning('[%s] %s: the answer for %s is not a tree.', TREE_LOG_TAG, self, repo_ref)
                    return [], True
                truncated = body.get('truncated') is True
                paths = [entry['path'] for entry in entries if isinstance(entry, dict)
                         and entry.get('type') == 'blob' and isinstance(entry.get('path'), str) and entry['path']]
                if len(paths) > TREE_MAX_ENTRIES:
                    logger.info('[%s] %s: the tree of %s has %d files; the first %d are listed.', TREE_LOG_TAG,
                                self, repo_ref, len(paths), TREE_MAX_ENTRIES)
                    paths, truncated = paths[:TREE_MAX_ENTRIES], True
                return paths, truncated
            finally:
                response.close()
        answer = self._read(TREE_LOG_TAG, f'the tree of {repo_ref}', call)
        return ([], True) if answer is _NO_ANSWER else answer

    def get_file(self, repo_ref, path, ref='HEAD'):
        """A file's text at `ref`, or None.

        `GET /repos/{owner}/{repo}/contents/{path}?ref={ref}` with `Accept: application/vnd.github.raw+json` [H23]:
        GitHub sends a file's bytes as they are (above 1 MB too). Only the first `FILE_READ_MAX_BYTES` are read (AI
        review reads a part of a file). GitHub's JSON description of something that is not a file -- a directory's
        listing, a symlink or a submodule -- is None, and so are 404, 403 and 5xx. `path` is a path inside the
        repository: the runner's checkout prefix is the caller's to take off (C1-2); a leading `/` comes off here, and
        a path with an empty, `.` or `..` segment is not asked."""
        from services.integrations.urls import repository_file_path
        base = self._repository_url(repo_ref)
        file_path = repository_file_path(path)
        if base is None or file_path is None:
            return None
        encoded = '/'.join(_segment(part) for part in file_path.split('/'))
        params = {'ref': str(ref)} if ref not in (None, '') else None

        def call(http):
            response = self._send(http, 'GET', f'{base}/contents/{encoded}', params=params,
                                  headers={'Accept': RAW_MEDIA_TYPE}, stream=True)
            try:
                if response.status_code != 200:
                    self._refusal(response, FILE_LOG_TAG, {})
                    return None
                data = _read_capped(response, FILE_READ_MAX_BYTES)
                if _contents_description(response, data):
                    logger.info('[%s] %s: %s in %s is not a file.', FILE_LOG_TAG, self, file_path, repo_ref)
                    return None
                return data.decode('utf-8', errors='replace')
            finally:
                response.close()
        answer = self._read(FILE_LOG_TAG, f'a file of {repo_ref}', call)
        return None if answer is _NO_ANSWER else answer

    # -- part D: dependency update pull requests (plan §3.6, §3.7, D16) --------------------------------------------

    def list_dependency_updates(self, repo_refs):
        """The open dependency update pull requests of `repo_refs` (`owner/repo`), oldest first, as the dicts of the
        Dependency updates page (`GitLabScmProvider.list_dependency_updates`'s, with `provider='github'`).

        `GET /repos/{owner}/{repo}/pulls?state=open&sort=created&direction=asc&per_page=100`, at most
        `DEPENDENCY_PR_MAX_PAGES` pages by GitHub's `Link`, each with `If-None-Match` once its `ETag` is known (a 304
        costs no rate limit). The walk is serial and paced; it stops when GitHub reports fewer than
        `RATE_LIMIT_RESERVE` requests left or asks for a pause (cool-down), and the next run starts where it stopped,
        not before the rate limit's reset. A repository it did not reach keeps its last list; one that refuses or
        does not answer is skipped. The page's address of a pull request is built from the connection's web address,
        never taken from GitHub's answer. `self.last_walk` counts requests, 304s and whether the walk was cut."""
        from services.integrations.scm import dependency_updates as deps
        connection_key = str(getattr(self.connection, 'key', None) or getattr(self.connection, 'id', None))
        repositories = [repo for repo in dict.fromkeys(str(r).strip('/') for r in repo_refs if r) if _owner_repo(repo)]
        walk = {'repositories': len(repositories), 'requests': 0, 'not_modified': 0, 'cut': False}
        self.last_walk = walk
        if not repositories:
            return []
        order = deps.rotate(repositories, deps.cursor(connection_key))
        lists = {}
        stopped_at = None
        held = deps.hold_until(connection_key)
        if held is not None and self._wall_clock() < held:
            stopped_at = order[0]
        else:
            deps.set_hold(connection_key, None)
            stopped_at = self._walk_dependency_prs(order, connection_key, lists, walk)
        if stopped_at is None:
            deps.clear_cursor(connection_key)
        else:
            walk['cut'] = True
            deps.set_cursor(connection_key, stopped_at)
            for repo in order[order.index(stopped_at):]:
                kept = deps.last_items(connection_key, repo)
                if kept is not None and repo not in lists:
                    lists[repo] = kept
        return deps.with_ages([item for repo in order if repo in lists for item in lists[repo]])

    def _walk_dependency_prs(self, order, connection_key, lists, walk):
        """Read `order` into `lists`; the repository the walk stopped at, or None when it went through."""
        from services.integrations.scm import dependency_updates as deps
        try:
            http = self.application_http()
        except GitHubCallError as exc:
            logger.warning('[%s] %s: no request was made: %s', DEPENDENCY_LOG_TAG, self, exc)
            return order[0]
        except ValueError as exc:
            logger.warning('[%s] %s: the credential cannot be used: %s', DEPENDENCY_LOG_TAG, self, exc)
            return order[0]
        try:
            for repo in order:
                if self._should_pause(http, connection_key):
                    return repo
                found = self._repository_dependency_prs(http, connection_key, repo, walk)
                if found is _PAUSED:
                    return repo
                if found is not None:
                    lists[repo] = found
                    deps.keep_items(connection_key, repo, found)
            return None
        finally:
            if http is not self.http:
                http.close()

    def _should_pause(self, http, connection_key):
        """Whether the walk stops before its next request: a cool-down, or GitHub's report under the reserve (then
        no run asks anything before the reset GitHub named)."""
        from services.integrations.scm import dependency_updates as deps
        if self._pacer.cooldown_left():
            return True
        if reserve_reached(http.rate_limit):
            reset = http.rate_limit.get('reset')
            if reset is not None:
                deps.set_hold(connection_key, min(reset, self._wall_clock() + errors.MAX_RETRY_AFTER_SECONDS))
            logger.info('[%s] %s: %s requests left this hour, under the reserve of %d; the walk resumes on a later '
                        'run.', DEPENDENCY_LOG_TAG, self, http.rate_limit.get('remaining'), RATE_LIMIT_RESERVE)
            return True
        return False

    def _repository_dependency_prs(self, http, connection_key, repo, walk):
        """One repository's dependency pull requests (without their age); None when it is skipped, `_PAUSED` when
        the walk has to stop before it is read through."""
        from services.integrations.scm import dependency_updates as deps
        owner, name = repo.split('/')
        path = f'/repos/{_segment(owner)}/{_segment(name)}/pulls'
        found = []
        page = 1
        for _ in range(DEPENDENCY_PR_MAX_PAGES):
            if page > 1 and self._should_pause(http, connection_key):
                return _PAUSED
            params = {'state': 'open', 'sort': 'created', 'direction': 'asc', 'per_page': deps.PER_PAGE}
            if page > 1:
                params['page'] = page
            cached = deps.cached_page(connection_key, repo, page)
            try:
                response = self._send(http, 'GET', path, params=params,
                                      headers={'If-None-Match': cached.etag} if cached is not None else None)
            except _Stop:
                return _PAUSED
            except IntegrationRequestError as exc:
                logger.warning('[%s] %s: %s got no answer: %s', DEPENDENCY_LOG_TAG, self, repo, exc.failure)
                return None
            walk['requests'] += 1
            try:
                if response.status_code == 304 and cached is not None:
                    walk['not_modified'] += 1
                    items, following = list(cached.items), cached.next_page
                elif response.status_code == 200:
                    body = self._json(response)
                    if not isinstance(body, list):
                        logger.warning('[%s] %s: %s: the answer is not a pull request list.', DEPENDENCY_LOG_TAG,
                                       self, repo)
                        return None
                    items = [entry for entry in (self._pull_request_entry(pr, repo) for pr in body) if entry]
                    following = deps.next_page(response, page, len(body))
                    deps.keep_page(connection_key, repo, page, header_value(response.headers, 'ETag'), items,
                                   following)
                else:
                    failure = self._refusal(response, DEPENDENCY_LOG_TAG, {
                        errors.FORBIDDEN: "GitHub refused the pull request list: check the Pull requests permission",
                        errors.NOT_FOUND: 'GitHub found no such repository, or this connection cannot see it'})
                    if failure.error_class == errors.RATE_LIMITED:
                        return _PAUSED
                    logger.warning('[%s] %s: %s skipped: %s', DEPENDENCY_LOG_TAG, self, repo, failure)
                    deps.forget(connection_key, repo)
                    return None
            finally:
                response.close()
            found += items
            if following is None:
                return found
            page = following
        logger.info('[%s] %s: %s has more than %d pages of open pull requests; the first %d were read.',
                    DEPENDENCY_LOG_TAG, self, repo, DEPENDENCY_PR_MAX_PAGES, DEPENDENCY_PR_MAX_PAGES)
        return found

    def _pull_request_entry(self, pr, repo):
        """The page's dict for one pull request (without `age_days`), or None when it is not a dependency update or
        cannot be read."""
        from services.integrations.scm import dependency_updates as deps
        if not isinstance(pr, dict):
            return None
        number = pr.get('number')
        created_at = pr.get('created_at')
        if isinstance(number, bool) or not isinstance(number, int) or number <= 0 or not isinstance(created_at, str):
            return None
        try:
            deps.age_days(created_at)
        except (TypeError, ValueError):
            return None
        title = str(pr.get('title') or '')
        user = pr.get('user') if isinstance(pr.get('user'), dict) else {}
        login = str(user.get('login') or '')
        labels = [str(label.get('name')) for label in (pr.get('labels') or [])
                  if isinstance(label, dict) and label.get('name')]
        bot = _bot_of(login)
        if bot == deps.BOT_UNKNOWN and DEPENDENCY_LABEL not in {label.lower() for label in labels} \
                and not title.startswith(deps.TITLE_PREFIXES):
            return None
        return {
            'id': number, 'title': title, 'project_path': repo, 'project_name': repo.split('/')[-1],
            'web_url': f"{str(self.connection.web_url).rstrip('/')}/{repo}/pull/{number}",
            'created_at': created_at, 'author': login or 'Unknown', 'labels': labels,
            'provider': self.provider, 'connection_name': str(getattr(self.connection, 'name', '') or ''),
            'host': str(getattr(self.connection, 'host', '') or ''), 'bot': bot,
        }

    # -- clone ----------------------------------------------------------------------------------------------------

    def clone_credential(self, repo_ref, *, mint=True, min_lifetime=github_app.RUNNER_TOKEN_MIN_LIFETIME_SECONDS):
        """The credential a scan runner clones `repo_ref` with (part C, D14), or None.

        A token connection gives its token. A GitHub App gives an installation token narrowed to this one repository,
        Contents read (`github_app.runner_profile`: `POST /app/installations/{id}/access_tokens` with
        `{"repositories": ["<repo>"], "permissions": {"contents": "read"}}`), which GitHub lets live an hour at most;
        this process's token for the same repository is reused while it has `min_lifetime` seconds left. The private
        key never leaves the application. `mint=False` sends nothing: the token this process holds, else None.

        None when there is no secret, or when no token can be had; then `last_clone_failure` is the classified
        failure (its sentence carries a reference, GitHub's answer is in the log under it, masked)."""
        self.last_clone_failure = None
        secret = self._read_secret()
        if self.auth_kind != AUTH_GITHUB_APP:
            return secret or None
        if not secret:
            return None
        try:
            profile = github_app.runner_profile(repo_ref)
        except ValueError:
            if mint:
                self.last_clone_failure = IntegrationFailure(
                    'The job names no repository to mint a clone token for.', error_class=errors.REJECTED)
            return None
        if not mint:
            token = github_app.cached_token(github_app.cache_key(self.connection, secret, profile), margin=0)
            return token.token if token is not None else None
        try:
            return self.installation_token(profile, margin=min_lifetime).token
        except GitHubCallError as exc:
            self.last_clone_failure = exc.failure
            logger.warning('[%s] %s: no clone token for %s: %s', CLONE_LOG_TAG, self, repo_ref, exc.failure)
            return None

    def clone_url(self, repo_ref):
        """`https://<host>/<owner>/<repo>.git`, from the connection's own web address (never from an answer)."""
        path = str(repo_ref).strip('/')
        if path.endswith('.git'):
            path = path[:-4]
        return f"{str(self.connection.web_url).rstrip('/')}/{path}.git"

    def clone_username(self):
        return providers.provider(self.provider).clone_username
