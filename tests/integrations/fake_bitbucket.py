"""INTG-08 test helper: a Bitbucket-shaped HTTP server on 127.0.0.1 that speaks both dialects (plan §3.14, D23).

Built on `FakeGitLabServer` (its thread, free port, optional TLS, `seen` log, scripted answers with `on`, clean
shutdown). A scripted rule wins over the built-in answer for its method and path.

- **Bitbucket Cloud** under `/2.0` (`api.bitbucket.org/2.0`'s shape; `cloud_api_url` is the API address a test gives
  its connection): `GET /2.0/user`, `GET /2.0/workspaces/{workspace}`, `GET /2.0/repositories/{workspace}`. A page's
  `next` is an absolute address on this server's own origin, as Bitbucket's is on `api.bitbucket.org`. The
  repositories answer carries `X-RateLimit-Limit`, `X-RateLimit-Resource` and `X-RateLimit-NearLimit` (Bitbucket sends
  no `Remaining`/`Reset`); `throttle=n` answers that many requests 429 with `Retry-After`.
- **Bitbucket Data Center** under `/{context_path}/rest/api/latest` (`dc_web_url` is the installation address with
  its context path): `GET application-properties` answers without a credential (its version is `version`), and
  `GET projects`, `GET repos` as page objects (`isLastPage`, `nextPageStart`). A wrong context path is a 404 HTML page,
  as a reverse proxy in front of an installation answers.
- **A repository list (INTG-08 part B).** `cloud_repositories` / `dc_repositories` (lists of repository objects in
  Bitbucket's shapes; None keeps the one-item connection-test answers) are served the way Bitbucket serves them: Cloud
  `GET /2.0/repositories/{workspace}` honours `pagelen` (cut at `page_size`) and gives an absolute `next` on this
  server's own origin with a `page` number the client must not build itself (`issued_next` records them); Data Center
  `GET repos` honours `start` and `limit` (cut at `page_size`) and gives `isLastPage` and `nextPageStart`. One
  repository is read by slug or by `{uuid}` (Cloud: `GET /2.0/repositories/{workspace}/{slug or %7Buuid%7D}`) and by
  project key and slug (Data Center: `GET projects/{KEY}/repos/{slug}`, keys without case; `.../default-branch` is a
  204 for a repository without one). A rule scripted with `on` wins, for a hostile `next` or a broken page.
- **Only `Authorization: Bearer <a token given to the server>`** is accepted (D23): a Basic header (an app password,
  `user:secret`) or another token gets 401 -- Cloud with Bitbucket's error body, Data Center with
  `WWW-Authenticate: Basic realm="Bitbucket"` and its `errors` body. `tokens` maps each token to what it is:
  `api` (an Atlassian account's API token: everything), `workspace`, `project` or `repository` (Cloud access tokens:
  none of them may call `/2.0/user`; a project or repository token gets 403 for the workspace; a repository token
  lists one repository), `http` (a Data Center HTTP access token).

Bodies are `tests/fixtures/integrations/bitbucket/*.json`: shapes from the published OpenAPI definitions, every value
made up. Nothing here reaches another host.
"""
import json
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from tests.integrations.fake_gitlab import FakeGitLabServer, Seen

FIXTURES = Path(__file__).resolve().parent.parent / 'fixtures' / 'integrations' / 'bitbucket'
CLOUD_PREFIX = '/2.0'
DC_API_PATH = '/rest/api/latest'


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text(encoding='utf-8'))


class FakeBitbucketServer(FakeGitLabServer):
    """A Bitbucket Cloud and Data Center REST stand-in on 127.0.0.1; see the module docstring."""

    def __init__(self, *, tls=None, tokens=None, workspace='octo-corp', context_path='bitbucket', version='9.6.3',
                 properties_need_auth=False, near_limit=False, repository_count=7, throttle=0, retry_after=120,
                 cloud_repositories=None, dc_repositories=None, page_size=None):
        super().__init__(tls=tls)
        self.cloud_repositories = cloud_repositories
        self.dc_repositories = dc_repositories
        self.page_size = page_size
        self.issued_next = []
        self.tokens = dict(tokens or {})
        self.workspace = workspace
        self.context_path = context_path.strip('/')
        self.version = version
        self.properties_need_auth = properties_need_auth
        self.near_limit = near_limit
        self.repository_count = repository_count
        self.throttle = throttle
        self.retry_after = retry_after

    @property
    def cloud_api_url(self):
        return f'{self.url}{CLOUD_PREFIX}'

    @property
    def dc_web_url(self):
        return f'{self.url}/{self.context_path}' if self.context_path else self.url

    @property
    def dc_api_url(self):
        return f'{self.dc_web_url}{DC_API_PATH}'

    def authorised_requests(self):
        """The requests that carried an `Authorization` header (of any kind)."""
        with self._lock:
            return [seen for seen in self.seen if 'authorization' in seen.headers]

    # -- answers ------------------------------------------------------------------------------------------------

    def _token_kind(self, headers):
        value = headers.get('authorization') or ''
        if not value.startswith('Bearer '):
            return None
        return self.tokens.get(value[len('Bearer '):])

    def _cloud(self, method, path, query, headers):
        if method != 'GET' or not path.startswith(CLOUD_PREFIX + '/'):
            return None
        rest = path[len(CLOUD_PREFIX):]
        json_headers = {'Content-Type': 'application/json; charset=utf-8', 'X-Request-Id': uuid.uuid4().hex}
        if self.throttle:
            with self._lock:
                self.throttle -= 1
            return 429, {'type': 'error', 'error': {'message': 'Rate limit for this resource has been exceeded'}}, \
                dict(json_headers, **{'Retry-After': str(self.retry_after)})
        kind = self._token_kind(headers)
        if kind is None or kind == 'http':
            return 401, fixture('cloud_error_401'), dict(json_headers, **{
                'WWW-Authenticate': 'Basic realm="Bitbucket.org HTTP"'})
        if rest == '/user':
            if kind != 'api':
                # An access token is not a user (B10): it cannot call /2.0/user.
                return 401, fixture('cloud_error_401'), json_headers
            return 200, fixture('cloud_user'), json_headers
        if rest == f'/workspaces/{self.workspace}':
            if kind in ('project', 'repository'):
                return 403, fixture('cloud_error_403'), json_headers
            return 200, fixture('cloud_workspace'), json_headers
        if self.cloud_repositories is not None and rest.startswith(f'/repositories/{self.workspace}'):
            tail = rest[len(f'/repositories/{self.workspace}'):]
            if tail == '':
                return 200, self._cloud_page(query), dict(json_headers, **self._cloud_limits())
            ident = unquote(tail.lstrip('/'))
            for item in self.cloud_repositories:
                if ident in (item.get('slug'), item.get('uuid')):
                    return 200, item, json_headers
            return 404, fixture('cloud_error_404'), json_headers
        if rest == f'/repositories/{self.workspace}':
            body = fixture('cloud_repositories')
            if kind == 'repository':
                body['size'] = 1
                body.pop('next', None)
            else:
                body['size'] = self.repository_count
                body['next'] = f'{self.url}{CLOUD_PREFIX}/repositories/{self.workspace}?pagelen=1&page=2'
            return 200, body, dict(json_headers, **self._cloud_limits())
        if rest.startswith(('/workspaces/', '/repositories/')):
            return 404, fixture('cloud_error_404'), json_headers
        return None

    def _cloud_limits(self):
        return {'X-RateLimit-Limit': '1000', 'X-RateLimit-Resource': 'repository',
                'X-RateLimit-NearLimit': 'true' if self.near_limit else 'false'}

    def _size(self, asked, cap):
        try:
            size = int(asked)
        except (TypeError, ValueError):
            size = cap
        return max(1, min(size, cap, self.page_size or cap))

    def _cloud_page(self, query):
        items = self.cloud_repositories
        size = self._size(query.get('pagelen'), 100)
        page = max(1, int(query.get('page') or 1))
        body = {'pagelen': size, 'page': page, 'size': len(items), 'values': items[(page - 1) * size:page * size]}
        if page * size < len(items):
            body['next'] = (f'{self.url}{CLOUD_PREFIX}/repositories/{self.workspace}?pagelen={size}&page={page + 1}')
            self.issued_next.append(body['next'])
        return body

    def _dc_page(self, query):
        items = self.dc_repositories
        size = self._size(query.get('limit'), 1000)
        start = max(0, int(query.get('start') or 0))
        values = items[start:start + size]
        last = start + size >= len(items)
        body = {'size': len(values), 'limit': size, 'isLastPage': last, 'start': start, 'values': values}
        if not last:
            body['nextPageStart'] = start + size
        return body

    def _dc_repository(self, rest, json_headers):
        """`projects/{KEY}/repos/{slug}[/default-branch]` of a served list; None when `rest` is no such path."""
        parts = rest.strip('/').split('/')
        if len(parts) not in (4, 5) or parts[0] != 'projects' or parts[2] != 'repos':
            return None
        key, slug = unquote(parts[1]).lower(), unquote(parts[3])
        for item in self.dc_repositories:
            if item['project']['key'].lower() == key and item['slug'] == slug:
                if len(parts) == 4:
                    return 200, item, json_headers
                if parts[4] == 'default-branch':
                    branch = item.get('defaultBranch') or item.get('_default_branch')
                    if not branch:
                        return 204, '', json_headers
                    return 200, {'id': branch, 'displayId': branch.rsplit('/', 1)[-1], 'type': 'BRANCH'}, \
                        json_headers
        return 404, {'errors': [{'message': 'Not found'}]}, json_headers

    def _dc(self, method, path, query, headers):
        prefix = f'/{self.context_path}' if self.context_path else ''
        api = f'{prefix}{DC_API_PATH}'
        if method != 'GET':
            return None
        if not path.startswith(api + '/'):
            if path.startswith('/rest/') or (prefix and path.startswith('/')):
                return 404, '<!DOCTYPE html><html><body>Page not found</body></html>', {'Content-Type': 'text/html'}
            return None
        rest = path[len(api):]
        json_headers = {'Content-Type': 'application/json;charset=UTF-8', 'X-AREQUESTID': uuid.uuid4().hex[:12]}
        if self.throttle:
            with self._lock:
                self.throttle -= 1
            return 429, {'errors': [{'message': 'Rate limit exceeded'}]}, json_headers
        refused = (401, fixture('dc_error_401'), dict(json_headers, **{'WWW-Authenticate': 'Basic realm="Bitbucket"'}))
        kind = self._token_kind(headers)
        if rest == '/application-properties':
            if self.properties_need_auth and kind != 'http':
                return refused
            body = fixture('dc_application_properties')
            body['version'] = self.version
            return 200, body, json_headers
        if kind != 'http':
            return refused
        if rest == '/projects':
            return 200, fixture('dc_projects'), json_headers
        if rest == '/repos':
            if self.dc_repositories is not None:
                return 200, self._dc_page(query), json_headers
            return 200, fixture('dc_repos'), json_headers
        if self.dc_repositories is not None:
            answer = self._dc_repository(rest, json_headers)
            if answer is not None:
                return answer
        return 404, {'errors': [{'message': 'Not found'}]}, json_headers

    def _serve(self, handler):
        method = handler.command
        target = handler.path
        if method == 'CONNECT':
            return super()._serve(handler)
        parts = urlsplit(target)
        with self._lock:
            scripted = any(rule.method == method and rule.path == parts.path and rule.times != 0
                           for rule in self._rules)
        if scripted:
            return super()._serve(handler)
        length = int(handler.headers.get('Content-Length') or 0)
        body = handler.rfile.read(length) if length else b''
        headers = {name.lower(): value for name, value in handler.headers.items()}
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        with self._lock:
            self.seen.append(Seen(method, target, parts.path, query, headers, body))
        answer = self._cloud(method, parts.path, query, headers) or self._dc(method, parts.path, query, headers)
        if answer is None:
            answer = (404, {'type': 'error', 'error': {'message': 'Resource not found'}}, {})
        status, payload, extra = answer
        content = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()
        extra = dict(extra)
        extra.setdefault('Content-Type', 'application/json')
        return self._send(handler, status, content, extra)
