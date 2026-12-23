"""services/integrations/scm/gitlab.py -- GitLab as a `ScmProvider`, over one connection's `IntegrationHttp` (INTG-03
part B, §3.1).

Every method makes the request today's `GitLabService` method makes (same path, same parameters, same answer
contract: `None` for "no", `(items, truncated)` for a capped walk, a raise where discovery raises), so part C2 can move
each call site onto it without changing what the caller does with the answer. The difference is where the address and
the credential come from: the connection, through `IntegrationHttp` (fixed timeouts, the connection's CA bundle, no
redirect, nothing secret in a log line), instead of `GITLAB_URL` and `GITLAB_API_TOKEN`.

Callers: `test_connection` from the Integrations page's Test button; since part C2 the reads (discovery, ref, tree, file, Renovate) from
`services.gitlab_service.GitLabService`, which keeps the "no credential, no request" checks around them. The
contract test (`tests/test_intg_03_gitlab_contract.py`) pins them against a GitLab-shaped server.

D8: the test asks for the projects the credential is a member of (`GET /projects?per_page=1&membership=true`).
Without `membership`, gitlab.com answers 200 to any token, a rejected one included, because public projects are
listed to everyone; with it, the answer says whether the credential itself works.

INTG-14 part C1: a test that passed also reads what the token is (`detect_token`: `GET /user`, `GET
/personal_access_tokens/self`) into `info['detected']`, the dictionary `services/integrations/scopes.py` documents. It is
information only: no answer to those two requests fails the test, and nothing it read is stored.
"""
import logging
import re
import time
import urllib.parse
from datetime import datetime, timezone

from services.integrations import errors, providers
from services.integrations.errors import IntegrationResult
from services.integrations.http import IntegrationRequestError, header_value
from services.integrations.scm.base import RepositoryInfo, ScmProvider, private_of

logger = logging.getLogger(__name__)

#: The connection test reads one project: it needs the status and GitLab's `X-Total`, not the list (§3.11).
TEST_PROJECTS_PER_PAGE = 1
TEST_LOG_TAG = 'GITLAB_CONNECTION_TEST'
#: Discovery's page cap (GitLabService.DISCOVERY_MAX_PAGES) and the tree walk's (manual scan).
DISCOVERY_MAX_PAGES = 50
#: The tree walk's cap (manual scan): 100 pages of 100 entries, files and directories alike, so a repository of about
#: 10,000 entries is read whole (MS-SCOPE-01: the old 10 pages cut a 7,000-entry repository at its first 1,000, before
#: the root lock files). A code constant, not a setting. Offset pagination, which every GitLab version answers; keyset
#: (`pagination=keyset`, GitLab 15.0 and later) is a follow-up that needs the deployed version checked.
TREE_MAX_PAGES = 100
#: The whole walk's time budget, checked before each request: the Check button runs it inside the web request (the
#: ingress waits 60 s), so a slow GitLab ends the walk, `truncated`, instead of the page.
TREE_MAX_SECONDS = 30
#: The runner's checkout prefix scanners put in front of a path (GitLabService.get_file_content).
_CHECKOUT_PREFIXES = ('/workspace/src/', 'workspace/src/', './workspace/src/')
_RENOVATE_TITLE_PREFIXES = ('chore(deps):', 'fix(deps):')
#: The largest file `get_file` reads (SEC-082b L4): the DAST routing parser's own limit (`SOURCE_MAX_BYTES`, 2 MiB).
#: The body is streamed and read at most one byte past it; a larger file is refused (None), never read whole.
FILE_READ_MAX_BYTES = 2 * 1024 * 1024


#: INTG-14 part C1: the two requests that say what a token is (both on the connection's own host, via its client).
USER_ENDPOINT = '/user'
SELF_ENDPOINT = '/personal_access_tokens/self'
#: GitLab names the bot user of a project or group access token `project_<id>_bot_<hash>` / `group_<id>_bot_<hash>`.
_BOT_LOGIN = re.compile(r'^(project|group)_\d+_bot', re.IGNORECASE)


def _token_kind(login, bot):
    """`project`, `group` or `personal` for what `GET /user` said; None when it is a bot of a kind this does not name
    (a service account): not guessed."""
    match = _BOT_LOGIN.match(login or '')
    if match:
        return match.group(1).lower()
    return None if bot else 'personal'


def _expiry_of(value):
    """GitLab's `expires_at` (a date, `2026-12-01`: the token stops at midnight UTC that day) as an aware datetime,
    or None for no expiry or an answer that is not a date."""
    if not isinstance(value, str):
        return None
    try:
        day = datetime.strptime(value.strip()[:10], '%Y-%m-%d')
    except ValueError:
        return None
    return day.replace(tzinfo=timezone.utc)


def _encode(value):
    return urllib.parse.quote(str(value), safe='')


def _int_or_none(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def repository_info(detail):
    """A GitLab detail dict (`GitLabService._project_detail`'s shape) as `RepositoryInfo`. The list GitLab returns
    with `simple=true` carries no visibility; the single project read (the review and import steps) does."""
    path = detail['path_with_namespace']
    visibility = str(detail.get('visibility') or '').strip().lower() or None
    return RepositoryInfo(
        id=str(detail['id']), full_path=path,
        namespace=detail.get('namespace_full_path') or path.rsplit('/', 1)[0],
        name=detail.get('name') or path.rsplit('/', 1)[-1], web_url=detail.get('web_url'),
        default_branch=detail.get('default_branch'), private=private_of(visibility), visibility=visibility,
        archived=bool(detail.get('archived')), provider='gitlab', access_level=detail.get('access_level'))


class GitLabScmProvider(ScmProvider):
    provider = 'gitlab'

    def __init__(self, connection, http=None, *, clock=None, settings=None):
        super().__init__(connection, http)
        self._clock = clock or time.monotonic
        #: Where the connection's secret is read from for `clone_credential` (`connections.secret_of`).
        self._settings = settings

    # -- the connection test ------------------------------------------------------------------------------------

    def test_connection(self):
        """`GET /projects?per_page=1&membership=true` (D8). OK when GitLab answers 200 with a list; `info` carries the
        projects the credential is a member of (GitLab's `X-Total`, None when GitLab leaves it out, as it does past
        10,000) and the rate limit the answer reported. Anything else is a classified failure whose sentence carries a
        reference; GitLab's own body goes to the log under it, with the credential masked out."""
        started = self._clock()
        try:
            response = self.http.get('/projects', params={'per_page': TEST_PROJECTS_PER_PAGE, 'membership': 'true'})
        except IntegrationRequestError as exc:
            return IntegrationResult(ok=False, error_class=exc.failure.error_class, message=str(exc.failure),
                                     latency_ms=self._elapsed(started))
        latency = self._elapsed(started)
        info = {'rate_limit': dict(self.http.rate_limit)} if self.http.rate_limit else {}
        try:
            if response.status_code != 200:
                failure = self.http.failure(response, TEST_LOG_TAG)
                if failure.retry_after is not None:
                    info['retry_after'] = failure.retry_after
                return IntegrationResult(ok=False, error_class=failure.error_class, message=str(failure),
                                         status=response.status_code, latency_ms=latency, info=info)
            try:
                body = response.json()
            except ValueError:
                body = None
            if not isinstance(body, list):
                # A 200 that is not GitLab's project list: a login page or a proxy's answer at the address given.
                return IntegrationResult(ok=False, error_class=errors.REJECTED, status=200, latency_ms=latency,
                                         message='GitLab answered HTTP 200, but not with its API: check the address.',
                                         info=info)
            info['projects'] = _int_or_none(header_value(response.headers, 'X-Total'))
            info['projects_listed'] = len(body)
            # INTG-14 part C1: what the token is. Information only: whatever these two requests answer, the test
            # stays OK (the credential just worked on the project list).
            info['detected'] = self.detect_token()
            return IntegrationResult(ok=True, status=200, latency_ms=latency, info=info,
                                     message='GitLab accepted the credential.')
        finally:
            response.close()

    def detect_token(self):
        """What GitLab says about the token (INTG-14 part C1), as `scopes.py`'s `detected` dictionary: `GET /user`
        (who the token signs in as; a bot user is a project or group access token) and `GET
        /personal_access_tokens/self` (scopes, expiry, name; GitLab 15.5 and later, for a token that is a personal
        access token record). Both go through the connection's client, to its own host.

        A request that fails, a 401, 403 or 404 (an older GitLab, an OAuth token) or an answer that is not the
        expected JSON leaves its part unread: `scopes` None means "GitLab did not say", never "no scopes". Nothing
        here raises, nothing of the token or of GitLab's body reaches a log line, and `discovery` is marked proven
        because the test's own project list just answered 200."""
        detected = {'scopes': None, 'scope_source': None, 'expires_at': None, 'token_kind': None, 'login': None,
                    'token_name': None, 'probes': {'discovery': True}}
        user = self._detection_read(USER_ENDPOINT)
        if user is not None:
            login = user.get('username')
            detected['login'] = login.strip() if isinstance(login, str) and login.strip() else None
            detected['token_kind'] = _token_kind(detected['login'], user.get('bot'))
        record = self._detection_read(SELF_ENDPOINT)
        if record is not None:
            scopes = record.get('scopes')
            if isinstance(scopes, list):
                detected['scopes'] = [str(scope) for scope in scopes if isinstance(scope, (str, int))]
                detected['scope_source'] = 'self'
            detected['expires_at'] = _expiry_of(record.get('expires_at'))
            name = record.get('name')
            detected['token_name'] = name.strip()[:100] if isinstance(name, str) and name.strip() else None
        return detected

    def account_is_admin(self):
        """Whether the token's account is an instance administrator: `GET /user` answers `is_admin` to an administrator
        only (INTG-14-F1). One request, to the connection's own host. Anything but a clear `true` (a failed read, an
        answer without the field, a non-administrator) is False, so the caller's chips stay what they were."""
        user = self._detection_read(USER_ENDPOINT)
        return user is not None and user.get('is_admin') is True

    def _detection_read(self, path):
        """One detection GET: the answer's JSON object, or None for anything else. Only the path and the status are
        logged."""
        try:
            response = self.http.get(path)
        except IntegrationRequestError:
            logger.info('%s: %s could not be read (no answer)', TEST_LOG_TAG, path)
            return None
        try:
            if response.status_code != 200:
                logger.info('%s: %s answered HTTP %s', TEST_LOG_TAG, path, response.status_code)
                return None
            try:
                body = response.json()
            except ValueError:
                return None
            return body if isinstance(body, dict) else None
        finally:
            response.close()

    def _elapsed(self, started):
        return int((self._clock() - started) * 1000)

    # -- discovery ------------------------------------------------------------------------------------------------

    def list_project_details(self, max_pages=DISCOVERY_MAX_PAGES, per_page=100):
        """`GitLabService.list_project_details`: every project the credential can see (its memberships plus the
        instance's internal and public projects; DISC-02 dropped `membership=true`), as GitLab detail dicts,
        `(projects, truncated)`; a page that fails raises."""
        from services.gitlab_service import GitLabService
        projects = []
        for page in range(1, max_pages + 1):
            response = self.http.get('/projects', params={
                'per_page': per_page, 'page': page, 'simple': 'true', 'order_by': 'path', 'sort': 'asc'})
            if response.status_code != 200:
                raise RuntimeError(f"GitLab project list failed: HTTP {response.status_code}")
            batch = response.json() or []
            projects += [d for d in map(GitLabService._project_detail, batch) if d]
            if len(batch) < per_page:
                return projects, False
        return projects, True

    def get_project_detail(self, repo_id_or_path):
        """`GitLabService.get_project_detail`, by numeric id or by path, as a detail dict; None on 404, a raise on any
        other refusal."""
        from services.gitlab_service import GitLabService
        response = self.http.get(f'/projects/{_encode(repo_id_or_path)}')
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise RuntimeError(f"GitLab project lookup failed: HTTP {response.status_code}")
        return GitLabService._project_detail(response.json() or {})

    def list_repositories(self, max_pages=DISCOVERY_MAX_PAGES, per_page=100):
        """`list_project_details` as `RepositoryInfo` (INTG-04 part B): the same requests."""
        projects, truncated = self.list_project_details(max_pages=max_pages, per_page=per_page)
        return [repository_info(detail) for detail in projects], truncated

    def get_repository(self, repo_id_or_path):
        """`get_project_detail` as `RepositoryInfo`, or None."""
        detail = self.get_project_detail(repo_id_or_path)
        return repository_info(detail) if detail else None

    # -- refs, trees and files ----------------------------------------------------------------------------------

    def resolve_ref(self, repo_ref, ref):
        """`GitLabService.resolve_ref`: the lower-case SHA, or None (a refusal, never "use the ref as is")."""
        if not repo_ref or not ref:
            return None
        try:
            response = self.http.get(f'/projects/{_encode(repo_ref)}/repository/commits',
                                     params={'ref_name': ref, 'per_page': 1})
        except IntegrationRequestError:
            logger.warning('GitLab ref resolution got no answer: %s', repo_ref)
            return None
        if response.status_code != 200:
            logger.warning('GitLab ref resolution failed (%s): %s', response.status_code, repo_ref)
            return None
        try:
            commits = response.json()
        except ValueError:
            return None
        if not isinstance(commits, list) or not commits:
            return None
        sha = (commits[0] or {}).get('id')
        return sha.lower() if sha else None

    def list_tree(self, repo_ref, sha, max_pages=TREE_MAX_PAGES, recursive=True, scope_paths=None):
        """`GitLabService.list_repository_tree`: the blob paths, `(paths, truncated)`; a failure returns what was read
        so far, truncated.

        With `scope_paths` each directory is listed on its own (`path=<dir>`) instead of the whole repository; the
        pages and the time budget (`TREE_MAX_PAGES`, `TREE_MAX_SECONDS`) are shared by all of them. A scope directory
        GitLab does not know (404) holds nothing at this commit and is not a failure. At the page cap or the time
        budget the walk stops with what it read, `truncated`."""
        if not repo_ref:
            return [], True
        targets = list(scope_paths or []) or [None]
        paths, seen = [], set()
        pages = 0
        started = self._clock()
        for target in targets:
            page = 1
            while True:
                if pages >= max_pages or self._clock() - started > TREE_MAX_SECONDS:
                    return paths, True
                pages += 1
                params = {'ref': sha, 'recursive': 'true' if recursive else 'false', 'per_page': 100, 'page': page}
                if target:
                    params['path'] = target
                try:
                    response = self.http.get(f'/projects/{_encode(repo_ref)}/repository/tree', params=params)
                except IntegrationRequestError:
                    logger.warning('GitLab tree listing got no answer: %s', repo_ref)
                    return paths, True
                if response.status_code == 404 and target and page == 1:
                    break
                if response.status_code != 200:
                    logger.warning('GitLab tree listing failed (%s): %s', response.status_code, repo_ref)
                    return paths, True
                try:
                    entries = response.json()
                except ValueError:
                    return paths, True
                if not isinstance(entries, list):
                    return paths, True
                for entry in entries:
                    path = (entry or {}).get('path')
                    if (entry or {}).get('type') == 'blob' and path and path not in seen:
                        seen.add(path)
                        paths.append(path)
                if len(entries) < 100:
                    break
                page += 1
        return paths, False

    def get_file(self, repo_ref, path, ref='HEAD'):
        """`GitLabService.get_file_content`: the file's text, or None. The runner's checkout prefix and a leading `/`
        are not part of the repository path, so they are taken off first. The body is streamed; a file over
        `FILE_READ_MAX_BYTES` is None (SEC-082b L4)."""
        from services.integrations.scm._common import read_capped
        file_path = str(path or '').strip()
        for prefix in _CHECKOUT_PREFIXES:
            if file_path.startswith(prefix):
                file_path = file_path[len(prefix):]
                break
        file_path = file_path.lstrip('/')
        try:
            response = self.http.get(f'/projects/{_encode(repo_ref)}/repository/files/{_encode(file_path)}/raw',
                                     params={'ref': ref}, stream=True)
        except IntegrationRequestError:
            logger.warning('GitLab file fetch got no answer: %s', repo_ref)
            return None
        try:
            if response.status_code != 200:
                logger.warning('GitLab file fetch failed (%s): %s', response.status_code, repo_ref)
                return None
            data = read_capped(response, FILE_READ_MAX_BYTES + 1)
        finally:
            response.close()
        if len(data) > FILE_READ_MAX_BYTES:
            logger.warning('GitLab file fetch refused: the file is over %s bytes: %s', FILE_READ_MAX_BYTES, repo_ref)
            return None
        return data.decode('utf-8', errors='replace')

    # -- dependency updates ---------------------------------------------------------------------------------------

    def list_dependency_updates(self, repo_refs):
        """`GitLabService.get_renovate_mrs`: the open merge requests whose title starts as Renovate's do, oldest
        first; a project that refuses or does not answer is skipped.

        INTG-04 part D (plan §3.6, D16): up to `dependency_updates.MAX_PAGES` pages per project (before, only the
        first 100 merge requests were read), each asked with `If-None-Match` when an earlier read kept its `ETag`; a
        304 reuses that page. The first request is the one it always was. Each merge request also says where it is
        (`provider`, `connection_name`, `host`) and which bot opened it (`bot`: `renovate` when the author's user
        name says so, else `unknown`). `self.last_walk` counts the requests and the 304s of this call."""
        from services.integrations.scm import dependency_updates as deps
        connection_key = self.http.key
        walk = {'repositories': 0, 'requests': 0, 'not_modified': 0, 'cut': False}
        self.last_walk = walk
        found = []
        for repo_ref in repo_refs:
            walk['repositories'] += 1
            items = self._dependency_merge_requests(repo_ref, connection_key, walk)
            if items is not None:
                found += items
        return deps.with_ages(found)

    def _dependency_merge_requests(self, repo_ref, connection_key, walk):
        """The project's Renovate merge requests without their age, or None when the project is skipped."""
        from services.integrations.scm import dependency_updates as deps
        path = f'/projects/{_encode(repo_ref)}/merge_requests'
        found = []
        page = 1
        for _ in range(deps.MAX_PAGES):
            params = {'state': 'opened', 'per_page': deps.PER_PAGE, 'order_by': 'created_at', 'sort': 'asc'}
            if page > 1:
                params['page'] = page
            cached = deps.cached_page(connection_key, repo_ref, page)
            headers = {'If-None-Match': cached.etag} if cached is not None else None
            try:
                response = self.http.get(path, params=params, headers=headers)
            except IntegrationRequestError:
                logger.warning('GitLab merge request list got no answer: %s', repo_ref)
                return None
            walk['requests'] += 1
            try:
                if response.status_code == 304 and cached is not None:
                    walk['not_modified'] += 1
                    items, following = list(cached.items), cached.next_page
                elif response.status_code == 200:
                    batch = response.json() or []
                    items = [entry for entry in (self._merge_request_entry(mr, repo_ref) for mr in batch) if entry]
                    following = deps.next_page(response, page, len(batch), guess=True)
                    deps.keep_page(connection_key, repo_ref, page, header_value(response.headers, 'ETag'), items,
                                   following)
                else:
                    if response.status_code != 404:
                        logger.warning('GitLab merge request list failed (%s): %s', response.status_code, repo_ref)
                    deps.forget(connection_key, repo_ref)
                    return None
            except (ValueError, KeyError, TypeError, AttributeError):
                logger.warning('GitLab merge request list could not be read: %s', repo_ref)
                return None
            finally:
                response.close()
            found += items
            if following is None:
                return found
            page = following
        logger.info('GitLab merge request list of %s has more than %d pages; the first %d were read.', repo_ref,
                    deps.MAX_PAGES, deps.MAX_PAGES)
        return found

    def _merge_request_entry(self, mr, repo_ref):
        """The page's dict for one merge request (without `age_days`), or None when its title is not Renovate's.
        KeyError/ValueError/TypeError on an answer that is not GitLab's merge request (the project is skipped)."""
        from services.integrations.scm import dependency_updates as deps
        title = mr.get('title', '')
        if not title.startswith(deps.TITLE_PREFIXES):
            return None
        deps.age_days(mr['created_at'])     # a created_at that cannot be read skips the project, as before
        author = mr.get('author') or {}
        username = str(author.get('username') or '').lower()
        return {
            'id': mr['iid'], 'title': title, 'project_path': repo_ref,
            'project_name': repo_ref.split('/')[-1] if '/' in repo_ref else repo_ref,
            'web_url': mr['web_url'], 'created_at': mr['created_at'],
            'author': author.get('name', 'Unknown'),
            'labels': mr.get('labels', []),
            'provider': self.provider,
            'connection_name': str(getattr(self.connection, 'name', '') or ''),
            'host': str(getattr(self.connection, 'host', '') or ''),
            'bot': deps.BOT_RENOVATE if 'renovate' in username else deps.BOT_UNKNOWN,
        }

    # -- clone ----------------------------------------------------------------------------------------------------

    def clone_url(self, repo_ref):
        return f"{str(self.connection.web_url).rstrip('/')}/{str(repo_ref).strip('/')}"

    def clone_username(self):
        return providers.provider(self.provider).clone_username

    def clone_credential(self, repo_ref, *, mint=True):
        """The connection's own secret (a saved row's setting, the legacy `GITLAB_API_TOKEN` for the virtual one), or
        None: what dispatch sent before INTG-04 part C, unchanged. Nothing is minted, so `mint` changes nothing."""
        from services.integrations import connections
        self.last_clone_failure = None
        return connections.secret_of(self.connection, self._settings)
