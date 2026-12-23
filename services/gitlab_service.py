"""services/gitlab_service.py -- GitLab's REST v4 calls, over one connection's `IntegrationHttp` (INTG-03 part C2).

`GitLabService` stays the GitLab engine every caller already uses (D4); since part C2 it makes no request of its own:

- **Where the calls go.** `GitLabService(connection=...)` serves that connection (a saved one, Settings >
  Integrations, or the bridge's virtual one). Without one it is the application's bridge
  (`app.config['GITLAB_SERVICE']`): the GitLab the legacy settings name (`GITLAB_URL`, else the address the process
  was started with), served by the saved connection that took that host when there is one, else by the virtual
  connection built from `GITLAB_URL` + `GITLAB_API_TOKEN` (O6). There is no built-in address: a GitLab without one
  is not configured, and nothing is sent (it used to fall back to `https://gitlab.com`).
- **How.** Every method opens one `IntegrationHttp` for its call (connection's API address, its CA bundle, the
  credential header its `auth_kind` asks for -- the legacy token's header still follows the token's form -- fixed
  timeouts, no redirect followed, the credential in no log line) and closes it after. Retries stay off (D6): the
  requests are the ones each path made before, one each, pinned by the C1 characterization tests.
- **The SCM reads** (file, ref, tree, discovery, Renovate) are `GitLabScmProvider`'s (`services/integrations/scm/
  gitlab.py`), reached through `connections.scm_provider`; this class keeps the credential checks around them ("no
  token, no request"). The issue calls are written here, as INTG-02 left them, over the same client.

`service_for(connection, bridge=...)` is the one way a caller turns a connection into a `GitLabService`: the bridge
when it serves that connection (so a test's stand-in, and the legacy path, are unchanged), a new one otherwise.
"""
import logging
import re
import time
import urllib.parse
import uuid
from contextlib import contextmanager

from services.integrations.scopes import gitlab_access_level
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

#: The sentence a caller gets when no GitLab address is configured (no saved connection, no `GITLAB_URL`).
NOT_CONFIGURED_SENTENCE = "GitLab is not configured: set its address in Integrations › Connections."
#: The sentence when several GitLab connections could serve and no legacy address says which (`connections.select`).
AMBIGUOUS_SENTENCE = ("GitLab has several connections and no default address: choose one in Integrations › "
                      "Connections.")


class _LookupRefused(Exception):
    """A GitLab answer other than 200 to an issue lookup; the message is the sentence a caller may show (SEC-10)."""


#: How long an answered e-mail lookup is remembered (seconds); a code constant, not a setting.
USER_LOOKUP_TTL = 300
_USER_CACHE_MAX = 2000
#: {(connection, address, e-mail): (expires at on the monotonic clock, {'id', 'username'} or None)}
_USER_CACHE = {}


def _exact_user(users, wanted):
    """{'id', 'username'} of the entry of the `/users` answer `users` whose `email` or `public_email` is `wanted`
    (lower-case), else None; with no entry carrying either field, the only entry; see `find_user_by_email`."""
    if not isinstance(users, list):
        return None
    users = [u for u in users if isinstance(u, dict) and u.get('id') is not None]
    carrying = False
    for user in users:
        for field in ('email', 'public_email'):
            value = user.get(field)
            if value:
                carrying = True
                if str(value).strip().lower() == wanted:
                    return {'id': user['id'], 'username': user.get('username')}
    if not carrying and len(users) == 1:
        return {'id': users[0]['id'], 'username': users[0].get('username')}
    return None


class GitLabNotConfigured(RuntimeError):
    """No GitLab call can be made: no address, a disabled connection, or a connection that cannot be used as it is.
    The text is a sentence without a credential or an address in it."""


def _path_segment(value):
    """`value` as one URL path segment, always percent-encoded (security review L3): a project path (`group/sub` is
    `group%2Fsub`), a numeric project id (`123`, unchanged) or an issue number. Encoding only a value with a `/` in it
    sent `123?x` as `/projects/123?x/issues`, which asks for the project itself with `/issues` in the query string."""
    return urllib.parse.quote(str(value), safe='')


def _refused(log_tag, resp, project_path_or_id=None):
    """A GitLab answer other than the expected one, as a `TrackerFailure` (INTG-02 part C, SEC-10): GitLab's body goes
    to the log under a reference, the sentence names the status (and, for 403/404, the target the person chose), and
    the status and its class travel with it. These methods used to return `Error <status>: <GitLab's body>`."""
    from services.issue_tracker.base import provider_error
    try:
        body = resp.text[:2000]
    except Exception:
        body = ''
    return provider_error('GitLab', log_tag, resp.status_code, body,
                          str(project_path_or_id) if project_path_or_id is not None else None,
                          headers=getattr(resp, 'headers', None))


def _unanswered(log_tag, exc):
    """A request to GitLab that got no answer (timeout, refused connection), or failed in a way nobody expected:
    transient, with a reference. `IntegrationHttp` already logged a transport failure under the reference its
    sentence carries (the exception's text, credential masked); that sentence is kept, so the reference a person
    sees is the one next to the cause in the log, and an ERROR line names it for the alerting that reads them."""
    from services.integrations.http import IntegrationRequestError
    if isinstance(exc, IntegrationRequestError):
        logger.error("[%s] %s", log_tag, exc.failure)
        return exc.failure
    from services.issue_tracker.base import request_failed
    return request_failed('GitLab', log_tag, exc)


def _no_token():
    from services.issue_tracker.errors import not_configured
    return not_configured("No GitLab token is configured.")


def _not_configured(exc):
    from services.issue_tracker.errors import not_configured
    return not_configured(str(exc))


def service_for(connection, *, bridge=None, settings_service=None):
    """The `GitLabService` that serves `connection`: `bridge` (the application's `GITLAB_SERVICE`) when it serves it
    -- the legacy GitLab, or the saved connection that took its host, or anything at all for a test's stand-in
    without `serves` -- else a new one for the connection. `connection` None is the bridge's own."""
    if bridge is not None:
        serves = getattr(bridge, 'serves', None)
        if connection is None or not isinstance(bridge, GitLabService) or (callable(serves) and serves(connection)):
            return bridge
    if connection is None:
        return GitLabService(settings_service=settings_service)
    return GitLabService(settings_service=settings_service, connection=connection)


class GitLabService:
    def __init__(self, settings_service=None, default_url=None, connection=None):
        self.settings_service = settings_service
        self._default_url = default_url.rstrip('/') if default_url else ''
        self._connection = connection

    # -- which GitLab ------------------------------------------------------------------------------------------------

    def _legacy_url(self):
        url = ''
        if self.settings_service is not None:
            value = self.settings_service.get('GITLAB_URL')
            url = value.strip() if isinstance(value, str) else ''
        return (url or self._default_url).rstrip('/')

    def connection(self):
        """The connection this service's calls go through, or None (no GitLab address, or several connections and no
        address to choose by). An explicit connection is used as it is; the bridge's is resolved on every call, so a
        connection saved for the legacy host takes over without a restart. With no legacy address at all (the setting
        cleared once its older issues moved to a saved connection) the bridge is served by the one usable GitLab
        connection, as `connections.select` decides for an older issue (INTG-SCM-TAB-RETIRE-01 part C)."""
        return self._resolve()[0]

    def _resolve(self):
        """(connection, reason): `reason` is `connections.SELECT_AMBIGUOUS` when several GitLab connections could serve
        and no address names one, else None."""
        if self._connection is not None:
            return self._connection, None
        from services.integrations import connections
        url = self._legacy_url()
        if not url:
            return self._without_address(connections)
        virtual = connections.legacy_gitlab_connection(url)
        if virtual is None:
            return None, None
        if self.settings_service is not None:
            from flask import has_app_context
            if has_app_context():
                try:
                    row = connections.saved_by_host(virtual.host)
                except Exception:
                    from models import db
                    db.session.rollback()
                    logger.warning("GitLab: the saved connections could not be read; using the legacy settings.",
                                   exc_info=True)
                    row = None
                if row is not None:
                    return row, None
        return virtual, None

    def _without_address(self, connections):
        from flask import has_app_context
        if not has_app_context():
            return None, None
        try:
            found, reason = connections.select('gitlab', None, self.settings_service)
        except Exception:
            from models import db
            db.session.rollback()
            logger.warning("GitLab: the saved connections could not be read.", exc_info=True)
            return None, None
        return found, (reason if found is None else None)

    def serves(self, connection):
        """Whether this service's calls go through `connection`."""
        from services.integrations import connections
        return connections.same_connection(self.connection(), connection)

    def _usable_connection(self, capability=None):
        """The connection, or GitLabNotConfigured saying why there is none to use: no address, a disabled
        connection, or one whose `capability` ('scm' for the repository reads, 'issues' for the issue calls) is off."""
        connection, reason = self._resolve()
        if connection is None:
            raise GitLabNotConfigured(AMBIGUOUS_SENTENCE if reason == 'ambiguous' else NOT_CONFIGURED_SENTENCE)
        if not connection.enabled:
            raise GitLabNotConfigured(f"The GitLab connection {connection.name!r} is disabled.")
        if capability == 'scm' and not connection.scm_enabled:
            raise GitLabNotConfigured(f"The GitLab connection {connection.name!r} does not read repositories.")
        if capability == 'issues' and not connection.issues_enabled:
            raise GitLabNotConfigured(f"The GitLab connection {connection.name!r} does not handle issues.")
        return connection

    def is_configured(self, capability=None):
        """Whether a GitLab address is set and its connection is enabled (for `capability`, when given); the
        credential is asked separately."""
        try:
            self._usable_connection(capability)
        except GitLabNotConfigured:
            return False
        return True

    @property
    def gitlab_url(self):
        connection = self.connection()
        return str(connection.web_url).rstrip('/') if connection is not None else ''

    @property
    def api_url(self):
        connection = self.connection()
        if connection is None:
            return ''
        return str(connection.effective_api_url or '').rstrip('/')

    def _get_auth_header(self, token):
        """The header the legacy token goes in, by its form (kept for callers that ask; the requests themselves get
        theirs from `IntegrationHttp`, which applies the same rule to the legacy connection)."""
        if not token:
            return {}
        from services.integrations.http import gitlab_auto_header
        name, value = gitlab_auto_header(token)
        return {name: value}

    def get_app_token(self):
        """The credential of this service's connection: a saved connection's own secret, the legacy
        `GITLAB_API_TOKEN` for the virtual one (and when there is no connection at all, so a caller can still tell
        "no token" from "no address"). Never logged."""
        from services.integrations import connections
        connection = self.connection()
        if connection is not None:
            return connections.secret_of(connection, self.settings_service)
        if self.settings_service is not None:
            return self.settings_service.get('GITLAB_API_TOKEN')
        import os
        return os.environ.get('GITLAB_API_TOKEN')

    @contextmanager
    def _client(self, token, capability=None):
        """One `IntegrationHttp` for the connection with `token`, closed afterwards. GitLabNotConfigured when there is
        no connection to use or it cannot be used as configured (a plain-http address, a malformed credential: the
        reason names the rule, never the value)."""
        from services.integrations import connections
        connection = self._usable_connection(capability)
        try:
            http = connections.http_for(connection, settings=self.settings_service, secret=token)
        except ValueError as exc:
            raise GitLabNotConfigured(f"GitLab cannot be used as configured: {exc}.") from None
        try:
            yield http
        finally:
            http.close()

    def _scm(self, http):
        from services.integrations import connections
        return connections.scm_provider(self._usable_connection('scm'), http)

    # -- reads (SCM) -------------------------------------------------------------------------------------------------

    def list_projects(self, token, per_page=100, max_pages=5):
        """
        Fetch all accessible GitLab projects.
        Returns a sorted list of 'group/project' path strings.
        """
        if not token:
            return []

        all_paths = []
        try:
            with self._client(token, 'scm') as http:
                for page in range(1, max_pages + 1):
                    try:
                        resp = http.get('/projects', params={
                            'per_page': per_page,
                            'page': page,
                            'simple': 'true',
                            'order_by': 'name',
                            'sort': 'asc',
                            'membership': 'true'
                        })
                        if resp.status_code != 200:
                            logger.error(f"GitLab list_projects failed: {resp.status_code}")
                            break

                        projects = resp.json()
                        if not projects:
                            break

                        for p in projects:
                            path = p.get('path_with_namespace')
                            if path:
                                all_paths.append(path)

                    except Exception as e:
                        logger.error(f"Error listing GitLab projects: {e}")
                        break
        except GitLabNotConfigured as exc:
            logger.warning("GitLab project list not read: %s", exc)

        return sorted(all_paths)

    DISCOVERY_MAX_PAGES = 50

    @staticmethod
    def _project_detail(p):
        """The fields discovery needs from one GitLab project object; None if it has no path or id."""
        path = p.get('path_with_namespace')
        if not path or p.get('id') is None:
            return None
        namespace = (p.get('namespace') or {}).get('full_path') or path.rsplit('/', 1)[0]
        return {'id': int(p['id']), 'path_with_namespace': path, 'namespace_full_path': namespace,
                'name': p.get('name') or path.rsplit('/', 1)[-1], 'web_url': p.get('web_url'),
                'default_branch': p.get('default_branch'),
                # INTG-04 D10: the single project read carries it (the `simple=true` list does not).
                'visibility': p.get('visibility'), 'archived': bool(p.get('archived')),
                # INTG-14 D: the account's role in the project, from the same read's `permissions` (None when the
                # object is absent, as in the `simple=true` list; 0 when the account has no role: not a member).
                'access_level': gitlab_access_level(p.get('permissions'))}

    def list_project_details(self, token, per_page=100, max_pages=DISCOVERY_MAX_PAGES):
        """Every project the token can see, as dicts (DISC-01; DISC-02 dropped `membership=true`, so the list is the
        account's memberships plus the instance's internal and public projects). Returns ``(projects, truncated)``.

        Unlike `list_projects` (the path list the mapping page uses), this keeps the API's own `web_url`, so a
        self-hosted instance's address is never rebuilt from a guess. `truncated` is True when the page cap stopped
        the walk before GitLab ran out of projects. A failed page raises: a partial list shown as the whole list
        would present real projects as missing. So does a GitLab that is not configured (GitLabNotConfigured).
        """
        if not token:
            return [], False
        with self._client(token, 'scm') as http:
            return self._scm(http).list_project_details(max_pages=max_pages, per_page=per_page)

    def get_project_detail(self, token, project_id):
        """One project by numeric id, or by path (`group/sub/project`, DISC-02), in `list_project_details` shape; None
        when GitLab answers 404. A path is validated by the caller (`scm_discovery_service.gitlab_lookup_path`) and
        percent-encoded by the provider; the request always goes to this connection's own GitLab."""
        ref = project_id if isinstance(project_id, int) else str(project_id).strip()
        if isinstance(ref, str) and ref.isdigit():
            from utils.helpers import ascii_int      # ISDIGIT-INT: '\u00b2' is a digit to isdigit() and not to int()
            ref = ascii_int(ref)
            if ref is None:
                return None
        with self._client(token, 'scm') as http:
            return self._scm(http).get_project_detail(ref)

    def token_is_admin(self, token):
        """Whether `token`'s account is an instance administrator (INTG-14-F1): one `GET /user` through the
        connection's own client. False for any failure (not configured, no answer, not an administrator): the role chip
        then stays what the project's `permissions` say."""
        if not token:
            return False
        try:
            with self._client(token, 'scm') as http:
                return self._scm(http).account_is_admin() is True
        except Exception as exc:
            logger.info("GitLab administrator check not made: %s", type(exc).__name__)
            return False

    def get_file_content(self, project_path, file_path, ref='HEAD'):
        """The raw file `file_path` of `project_path` at `ref` (`GET /projects/:id/repository/files/:path/raw`), or
        None when it cannot be read. The runner's checkout prefix and a leading `/` come off the path first
        (`GitLabScmProvider.get_file`)."""
        token = self.get_app_token()
        if not token:
            logger.warning("No API token available for file fetch")
            return None
        try:
            with self._client(token, 'scm') as http:
                return self._scm(http).get_file(project_path, file_path, ref)
        except GitLabNotConfigured as exc:
            logger.warning("GitLab file fetch not made: %s", exc)
            return None
        except Exception as e:
            logger.error(f"Error fetching file from GitLab: {type(e).__name__}")
            return None

    def resolve_ref(self, project_path, ref):
        """Resolve a branch/tag/ref to an immutable commit SHA.

        Used by manual scan enqueue: a job stores the SHA it resolved, so a
        branch moving afterwards cannot change what the job scans. Returns the
        full SHA, or None when the ref does not exist or the API is
        unreachable -- the caller must treat None as a refusal, never as
        "use the ref as-is".
        """
        token = self.get_app_token()
        if not token or not project_path or not ref:
            return None
        try:
            with self._client(token, 'scm') as http:
                return self._scm(http).resolve_ref(project_path, ref)
        except GitLabNotConfigured as exc:
            logger.warning("GitLab ref resolution not made: %s", exc)
            return None
        except Exception as e:
            logger.error(f"Error resolving GitLab ref {project_path}@{ref}: {type(e).__name__}")
            return None

    def list_repository_tree(self, project_path, ref, recursive=True, max_pages=None, scope_paths=None):
        """List repository blob paths at `ref` (the page cap is the provider's `TREE_MAX_PAGES` unless given); with
        `scope_paths`, only those directories are listed (MS-SCOPE-01).

        Returns ``(paths, truncated)``: `truncated` is True when pagination
        stopped before the listing did, so a caller can say "the manifest
        detection did not see the whole repository" instead of presenting a
        partial listing as the complete one.
        """
        token = self.get_app_token()
        if not token or not project_path:
            return [], True
        try:
            with self._client(token, 'scm') as http:
                extra = {} if max_pages is None else {'max_pages': max_pages}
                return self._scm(http).list_tree(project_path, ref, recursive=recursive, scope_paths=scope_paths,
                                                 **extra)
        except GitLabNotConfigured as exc:
            logger.warning("GitLab tree listing not made: %s", exc)
            return [], True

    def _user_cache_key(self, email):
        """The cache key of an e-mail lookup: the connection (its id, or `legacy`), its address and the e-mail."""
        connection = self.connection()
        who = 'legacy' if connection is None or connection.legacy else connection.id
        return (who, self.gitlab_url, email.strip().lower())

    def find_user_by_email(self, token, email):
        """The GitLab user whose e-mail is `email`: {'id': int, 'username': str}, or None (ISSUE-ASSIGN-01 part B).

        `/users?search=` is a fuzzy search, so the first hit can be someone else. The answer is the result whose
        `email` or `public_email` equals the address, ignoring case; when no result carries either field (the token
        is not an administrator's, so GitLab does not show them) a single result is accepted, several are not. An
        answered lookup, found or not, is remembered for `USER_LOOKUP_TTL` seconds per connection and address, so a
        run that opens many issues for one project asks once; a failed request is not remembered.
        """
        if not token or not email or not str(email).strip():
            return None
        wanted = str(email).strip().lower()
        # Everything that can fail is inside the guard, the connection's resolution (settings, database) included: a
        # lookup answers None, it never fails the issue it is for.
        try:
            key = self._user_cache_key(wanted)
            hit = _USER_CACHE.get(key)
            now = time.monotonic()
            if hit is not None and hit[0] > now:
                return dict(hit[1]) if hit[1] else None
            with self._client(token, 'issues') as http:
                resp = http.get('/users', params={'search': wanted})
            if resp.status_code != 200:
                return None
            found = _exact_user(resp.json(), wanted)
        except GitLabNotConfigured as exc:
            logger.warning("GitLab user search not made: %s", exc)
            return None
        except Exception as e:
            logger.error(f"Error finding GitLab user: {type(e).__name__}")
            return None
        if len(_USER_CACHE) >= _USER_CACHE_MAX:
            _USER_CACHE.clear()
        _USER_CACHE[key] = (now + USER_LOOKUP_TTL, found)
        return dict(found) if found else None

    def get_user_by_email(self, token, email):
        """The id of the GitLab user whose e-mail is `email` (exact match, `find_user_by_email`), or None."""
        user = self.find_user_by_email(token, email)
        return user['id'] if user else None

    # -- issues --------------------------------------------------------------------------------------------------------

    def create_issue(self, token, project_path_or_id, title, description, labels=None, assignee_ids=None, start_date=None, due_date=None,
                     confidential=False):
        """
        Creates an issue in GitLab.

        :param token: OAuth Access Token
        :param project_path_or_id: 'group/project' string or Project ID
        :param title: Issue Title
        :param description: Issue Description
        :param labels: Comma-separated string or list of labels
        :param assignee_ids: List of User IDs to assign
        :param start_date: Issue start date (YYYY-MM-DD)
        :param due_date: Issue due date / SLA expire date (YYYY-MM-DD)
        :param confidential: open the issue as confidential (K10: visible to project members with Reporter access
            and up, not to Guests or the public)
        :return: (Boolean Success, Response Data/Error Message)
        """
        if not token:
            from services.issue_tracker.errors import not_configured
            return False, not_configured("No GitLab token available. Please re-login.")

        from services.issue_tracker.base import fold_title
        payload = {
            'title': fold_title(title),
            'description': description,
            'labels': labels or "Vulnerability,Security"
        }

        if assignee_ids:
            payload['assignee_ids'] = assignee_ids
        if start_date:
            payload['start_date'] = str(start_date)
        if due_date:
            payload['due_date'] = str(due_date)
        if confidential:
            payload['confidential'] = True

        from services.issue_tracker.errors import TrackerFailure
        try:
            with self._client(token, 'issues') as http:
                resp = http.post(f"/projects/{_path_segment(project_path_or_id)}/issues", json=payload,
                                 headers={'Content-Type': 'application/json'})

            if resp.status_code == 201:
                return True, resp.json()
            elif resp.status_code == 401:
                return False, TrackerFailure("Unauthorized. Token may have expired.", status=401)
            elif resp.status_code == 403:
                return False, TrackerFailure(
                    "Permission denied. You do not have access to create issues in this project.", status=403)
            elif resp.status_code == 404:
                return False, TrackerFailure(f"Project not found: {project_path_or_id}", status=404)
            else:
                # SEC-10: the user sees the status and a reference; GitLab's body goes to the log.
                return False, _refused('GITLAB_ISSUE_CREATE', resp)

        except GitLabNotConfigured as exc:
            return False, _not_configured(exc)
        except Exception as e:
            return False, _unanswered('GITLAB_ISSUE_CREATE', e)

    #: `find_issues_by_marker`: one page of search results, then how many pages of the token user's own issues
    #: since the claim it reads when the search found nothing.
    MARKER_SEARCH_PER_PAGE = 50
    MARKER_LISTING_PER_PAGE = 100
    MARKER_LISTING_MAX_PAGES = 3

    def find_issues_by_marker(self, token, project_path_or_id, marker, created_after=None):
        """The project's issues whose description carries `marker`, oldest first (INTG-02, part A).

        Two reads, both verified here: an issue counts only when the marker is a substring of its description as
        GitLab returned it. First the issue search (`search`, `in=description`) -- one request, and enough when
        GitLab's search tokenises the marker the way this expects. When it finds nothing, the issues the token's
        user created since `created_after` (the claim's time), oldest first, up to MARKER_LISTING_MAX_PAGES pages:
        an issue created for a claim is the token user's and is not older than the claim, whatever the search
        engine made of the marker. A search that finds nothing on both paths is (True, []); a tracker that could
        not be asked is (False, sentence), the sentence as SEC-10 wants it.

        :param created_after: a datetime (naive UTC or aware); None reads the search only.
        :return: (True, [issue documents]) or (False, error sentence)
        """
        if not token:
            return False, "No GitLab token available."

        path = f"/projects/{_path_segment(project_path_or_id)}/issues"

        # The marker as a whole token: `secops-finding:12` is a prefix of `secops-finding:123`.
        marker_exact = re.compile(re.escape(marker) + r'(?!\d)')

        def carrying(issues):
            return [issue for issue in issues if marker_exact.search(issue.get('description') or '')]

        try:
            with self._client(token, 'issues') as http:
                def read(params):
                    resp = http.get(path, params=params)
                    if resp.status_code != 200:
                        reference = uuid.uuid4().hex[:12]
                        logger.warning("[GITLAB_ISSUE_LOOKUP] [correlation_id=%s] HTTP %s: %s",
                                       reference, resp.status_code, resp.text[:2000])
                        raise _LookupRefused(f"GitLab returned HTTP {resp.status_code} (reference {reference}).")
                    return resp.json() or []

                found = carrying(read({'search': marker, 'in': 'description', 'state': 'all',
                                       'order_by': 'created_at', 'sort': 'asc',
                                       'per_page': self.MARKER_SEARCH_PER_PAGE}))
                if not found and created_after is not None:
                    since = created_after.strftime('%Y-%m-%dT%H:%M:%SZ')
                    for page in range(1, self.MARKER_LISTING_MAX_PAGES + 1):
                        listed = read({'scope': 'created_by_me', 'state': 'all', 'created_after': since,
                                       'order_by': 'created_at', 'sort': 'asc',
                                       'per_page': self.MARKER_LISTING_PER_PAGE, 'page': page})
                        found.extend(carrying(listed))
                        if found or len(listed) < self.MARKER_LISTING_PER_PAGE:
                            break
            found.sort(key=lambda issue: (issue.get('created_at') or '', issue.get('iid') or 0))
            return True, found
        except _LookupRefused as refused:
            return False, str(refused)
        except GitLabNotConfigured as exc:
            return False, str(exc)
        except Exception as e:
            from services.integrations.http import IntegrationRequestError
            if isinstance(e, IntegrationRequestError):
                return False, str(_unanswered('GITLAB_ISSUE_LOOKUP', e))
            reference = log_internal_error('GITLAB_ISSUE_LOOKUP', e)
            return False, f"The request to GitLab failed (reference {reference})."

    def create_issue_note(self, token, project_path_or_id, issue_iid, body):
        """
        Adds a comment to a GitLab issue.

        :param token: OAuth Access Token
        :param project_path_or_id: 'group/project' string or Project ID
        :param issue_iid: Issue IID
        :param body: Comment text
        :return: (True, note) or (False, TrackerFailure) -- the failure's sentence carries the status and a
            reference, GitLab's body goes to the log (INTG-02 part C; it used to be returned as it was)
        """
        if not token:
            return False, _no_token()

        try:
            with self._client(token, 'issues') as http:
                resp = http.post(f"/projects/{_path_segment(project_path_or_id)}/issues/"
                                 f"{_path_segment(issue_iid)}/notes", json={'body': body})
            if resp.status_code == 201:
                return True, resp.json()
            return False, _refused('GITLAB_ISSUE_NOTE', resp, project_path_or_id)
        except GitLabNotConfigured as exc:
            return False, _not_configured(exc)
        except Exception as e:
            return False, _unanswered('GITLAB_ISSUE_NOTE', e)

    def update_issue(self, token, project_path_or_id, issue_iid, labels=None, state_event=None):
        """
        Updates an existing GitLab issue (e.g., change labels or state).

        :param token: OAuth Access Token
        :param project_path_or_id: 'group/project' string or Project ID
        :param issue_iid: Issue IID
        :param labels: Comma-separated labels or list
        :param state_event: 'close' or 'reopen'
        :return: (True, issue) or (False, TrackerFailure)
        """
        if not token:
            return False, _no_token()

        payload = {}
        if labels is not None:
            payload['labels'] = labels
        if state_event:
            payload['state_event'] = state_event

        try:
            with self._client(token, 'issues') as http:
                resp = http.put(f"/projects/{_path_segment(project_path_or_id)}/issues/{_path_segment(issue_iid)}",
                                json=payload, headers={'Content-Type': 'application/json'})
            if resp.status_code == 200:
                return True, resp.json()
            return False, _refused('GITLAB_ISSUE_UPDATE', resp, project_path_or_id)
        except GitLabNotConfigured as exc:
            return False, _not_configured(exc)
        except Exception as e:
            return False, _unanswered('GITLAB_ISSUE_UPDATE', e)

    def update_issue_assignees(self, token, project_path_or_id, issue_iid, assignee_ids):
        """Sets a GitLab issue's assignees to the user ids in `assignee_ids` (an empty list clears them); ISSUE-ASSIGN-01.

        :return: (True, issue) or (False, TrackerFailure)
        """
        if not token:
            return False, _no_token()
        payload = {'assignee_ids': [int(uid) for uid in assignee_ids or ()]}
        try:
            with self._client(token, 'issues') as http:
                resp = http.put(f"/projects/{_path_segment(project_path_or_id)}/issues/{_path_segment(issue_iid)}",
                                json=payload, headers={'Content-Type': 'application/json'})
            if resp.status_code == 200:
                return True, resp.json()
            return False, _refused('GITLAB_ISSUE_ASSIGN', resp, project_path_or_id)
        except GitLabNotConfigured as exc:
            return False, _not_configured(exc)
        except Exception as e:
            return False, _unanswered('GITLAB_ISSUE_ASSIGN', e)

    def _put_issue(self, token, project_path_or_id, issue_iid, params, log_tag):
        """PUT on the issue with `params`: (True, issue) or (False, TrackerFailure)."""
        if not token:
            return False, _no_token()
        try:
            with self._client(token, 'issues') as http:
                resp = http.put(f"/projects/{_path_segment(project_path_or_id)}/issues/{_path_segment(issue_iid)}",
                                params=params)
            if resp.status_code == 200:
                return True, resp.json()
            return False, _refused(log_tag, resp, project_path_or_id)
        except GitLabNotConfigured as exc:
            return False, _not_configured(exc)
        except Exception as e:
            return False, _unanswered(log_tag, e)

    def close_issue(self, token, project_path_or_id, issue_iid):
        """
        Closes a GitLab issue.

        :param token: OAuth Access Token
        :param project_path_or_id: 'group/project' string or Project ID
        :param issue_iid: Issue IID (Internal ID)
        :return: (True, issue) or (False, TrackerFailure)
        """
        return self._put_issue(token, project_path_or_id, issue_iid, {'state_event': 'close'}, 'GITLAB_ISSUE_CLOSE')

    def reopen_issue(self, token, project_path_or_id, issue_iid):
        """
        Reopens a previously-closed GitLab issue.

        :param token: OAuth Access Token
        :param project_path_or_id: 'group/project' string or Project ID
        :param issue_iid: Issue IID (Internal ID)
        :return: (True, issue) or (False, TrackerFailure)
        """
        return self._put_issue(token, project_path_or_id, issue_iid, {'state_event': 'reopen'},
                               'GITLAB_ISSUE_REOPEN')

    def update_issue_due_date(self, token, project_path_or_id, issue_iid, due_date):
        """
        Updates a GitLab issue's due date — used to keep an issue's due date
        in sync with a Risk Acceptance's expiration date (rather than the
        finding's original SLA date, which no longer applies while the risk
        is accepted).

        :param token: OAuth Access Token
        :param project_path_or_id: 'group/project' string or Project ID
        :param issue_iid: Issue IID (Internal ID)
        :param due_date: 'YYYY-MM-DD' string (or a date/datetime), or '' to clear
        :return: (True, issue) or (False, TrackerFailure)
        """
        return self._put_issue(token, project_path_or_id, issue_iid,
                               {'due_date': str(due_date) if due_date else ''}, 'GITLAB_ISSUE_DUE_DATE')

    def get_issue(self, token, project_path_or_id, issue_iid):
        """The issue as GitLab has it now (INTG-02 part C, the drift sweep's read; nothing is written).

        :return: (True, issue document) or (False, TrackerFailure)
        """
        if not token:
            return False, _no_token()
        try:
            with self._client(token, 'issues') as http:
                resp = http.get(f"/projects/{_path_segment(project_path_or_id)}/issues/{_path_segment(issue_iid)}")
            if resp.status_code == 200:
                return True, resp.json()
            return False, _refused('GITLAB_ISSUE_READ', resp, project_path_or_id)
        except GitLabNotConfigured as exc:
            return False, _not_configured(exc)
        except Exception as e:
            return False, _unanswered('GITLAB_ISSUE_READ', e)

    #: How many iids one `list_issues_by_iids` request asks for: GitLab's `per_page` maximum.
    ISSUES_BATCH = 100

    def list_issues_by_iids(self, token, project_path_or_id, iids):
        """The project's issues with the given iids, in one request (INTG-09 part A1, the tracker poll's batch lane;
        nothing is written): `GET /projects/:id/issues?iids[]=…&state=all&per_page=100`. At most `ISSUES_BATCH` iids;
        the caller chunks. An iid GitLab does not return is simply absent from the list.

        :return: (True, [issue documents]) or (False, TrackerFailure)
        """
        if not token:
            return False, _no_token()
        iids = [str(iid) for iid in list(iids)[:self.ISSUES_BATCH]]
        if not iids:
            return True, []
        try:
            with self._client(token, 'issues') as http:
                resp = http.get(f"/projects/{_path_segment(project_path_or_id)}/issues",
                                params={'iids[]': iids, 'state': 'all', 'per_page': self.ISSUES_BATCH})
            if resp.status_code == 200:
                body = resp.json()
                return True, body if isinstance(body, list) else []
            return False, _refused('GITLAB_ISSUE_READ', resp, project_path_or_id)
        except GitLabNotConfigured as exc:
            return False, _not_configured(exc)
        except Exception as e:
            return False, _unanswered('GITLAB_ISSUE_READ', e)

    def project_exists(self, token, project_path_or_id):
        """Whether the project is there for this token: True, False on a 404 (GitLab also answers 404 for a project
        the token cannot see), None when GitLab could not be asked or answered anything else. Read only."""
        if not token:
            return None
        try:
            with self._client(token, 'issues') as http:
                resp = http.get(f"/projects/{_path_segment(project_path_or_id)}")
        except GitLabNotConfigured as exc:
            logger.warning("GitLab project read not made: %s", exc)
            return None
        except Exception as e:
            log_internal_error('GITLAB_PROJECT_READ', e)
            return None
        if resp.status_code == 200:
            return True
        if resp.status_code == 404:
            return False
        return None

    # -- Renovate ------------------------------------------------------------------------------------------------------

    def get_renovate_mrs(self, token, project_paths):
        """
        Fetch all open MRs that look like Renovate updates (`GitLabScmProvider.list_dependency_updates`: one
        `GET .../merge_requests` per project; a project that refuses or does not answer is skipped).

        :param token: OAuth Access Token
        :param project_paths: List of project paths (e.g., ['group/project', ...])
        :return: List of MR dicts with age info, oldest first
        """
        if not token:
            return []
        try:
            with self._client(token, 'scm') as http:
                return self._scm(http).list_dependency_updates(list(project_paths))
        except GitLabNotConfigured as exc:
            logger.warning("GitLab merge requests not read: %s", exc)
            return []

    def get_renovate_stats(self, mrs):
        """
        Calculate aggregate stats from MR list.

        :param mrs: List of MR dicts from get_renovate_mrs()
        :return: Stats dict
        """
        from collections import defaultdict

        stats = {
            'total': len(mrs),
            'fresh': 0,      # 0-7 days
            'pending': 0,    # 7-14 days
            'stale': 0,      # 14-30 days
            'critical': 0,   # 30+ days
            'by_project': defaultdict(lambda: {'total': 0, 'stale': 0, 'critical': 0})
        }

        for mr in mrs:
            age = mr['age_days']
            # Use full project path for grouping to distinguish same-named projects in different groups
            proj = mr.get('project_path', mr['project_name'])

            stats['by_project'][proj]['total'] += 1

            if age < 7:
                stats['fresh'] += 1
            elif age < 14:
                stats['pending'] += 1
            elif age < 30:
                stats['stale'] += 1
                stats['by_project'][proj]['stale'] += 1
            else:
                stats['critical'] += 1
                stats['by_project'][proj]['critical'] += 1
                stats['by_project'][proj]['stale'] += 1  # Critical is also stale

        # Convert defaultdict to regular dict and sort by critical count
        stats['by_project'] = dict(sorted(
            stats['by_project'].items(),
            key=lambda x: (x[1]['critical'], x[1]['stale']),
            reverse=True
        ))

        return stats
