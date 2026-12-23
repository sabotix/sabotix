"""INTG-04 test helper: a GitHub-shaped HTTP server on 127.0.0.1 (plan §3.12, D17).

Built on `FakeGitLabServer` (its thread, free port, optional TLS, `seen` log, scripted answers with `on`, proxy role,
clean shutdown), with GitHub's App and token endpoints answered by the server itself unless a test scripts them:

- `GET {prefix}/app` and `POST {prefix}/app/installations/{id}/access_tokens` require `Authorization: Bearer <JWT>`,
  and the JWT is really verified: split, base64url-decoded, its RS256 signature checked with the test's public key
  through `cryptography` (not through the library that signed it), `alg` RS256, `iss` the App's, `iat` not in the
  future, `exp` in the future and `exp - iat` at most 600 seconds. Anything else is GitHub's 401. A good JWT is kept in
  `jwt_claims`; a refused one's reason in `jwt_refusals`.
- The token request records its body (`token_requests`), answers 404 for another installation, and mints
  `ghs_<random>` with `expires_at` one hour ahead, its permissions the ones asked for (or the App's).
- `GET {prefix}/installation/repositories` takes only a token this server minted; `GET {prefix}/user` and
  `GET {prefix}/user/repos` only a personal access token given to the server (`pats`).
- Every answer carries `X-GitHub-Request-Id` and the `x-ratelimit-*` headers (`rate_remaining`).

INTG-05 part B adds GitHub Issues, answered from the server's own state (`repositories`, `issues`, `users`):

- `GET {prefix}/repos/{owner}/{repo}`: the repository document (`repository.json`'s shape) with its `visibility`,
  `private`, `has_issues`, `archived` and the caller's `permissions`; 404 for a repository the server does not have,
  or that an installation token was not minted for (a token narrowed to `repositories` sees those only).
- `POST .../issues`, `GET`/`PATCH .../issues/{number}`, `POST .../issues/{number}/comments`, `GET .../issues`
  (`since`, `state=all`): an issue store with `state` and `state_reason`. Without push access (`permissions.push`
  false) a created issue gets no labels and no assignees, as GitHub drops them silently.
- `GET {prefix}/search/issues?q="<phrase>" repo:<owner/repo> ...`: the issues whose body contains the phrase as a
  substring, so `secops-finding:41` also finds `secops-finding:412` (the caller's exact-token check is what is tested);
  `GET {prefix}/search/users?q=<email> in:email`: `users` by e-mail.
- Issue endpoints take a personal access token given to the server (`pats`) or a token it minted; the requests'
  bodies are in `seen`. Error answers (403 with `x-ratelimit-remaining: 0`, 429 with `retry-after`, 422) are scripted
  with `on(...)`, which wins over the built-in answer for its method and path.

`prefix` is '' for github.com's shape and `/api/v3` for an Enterprise Server's (`mode='self_hosted'`). GHE.com's
`api.<subdomain>.ghe.com` cannot be imitated on loopback by host name; its address rule is tested on its own.
The answers' bodies are `tests/fixtures/integrations/github/*.json`: shapes from GitHub's documentation, every value
made up. Nothing here reaches another host.
"""
import base64
import json
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from tests.integrations.fake_gitlab import FakeGitLabServer, Seen

FIXTURES = Path(__file__).resolve().parent.parent / 'fixtures' / 'integrations' / 'github'
JWT_MAX_LIFETIME = 600


def fixture(name):
    return json.loads((FIXTURES / f'{name}.json').read_text(encoding='utf-8'))


@lru_cache(maxsize=4)
def app_key(bits=2048, label='default'):
    """(private key PEM text, public key) of a fresh RSA key, made once per test process and label."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption()).decode('ascii')
    return pem, key.public_key()


def _b64url_decode(part):
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


def verify_jwt(token, public_key, issuer, now=None):
    """The JWT's claims when `token` is an RS256 JWT signed by `public_key`'s private key, issued by `issuer`, valid
    now and for at most `JWT_MAX_LIFETIME` seconds; otherwise ValueError naming the reason."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    parts = str(token).split('.')
    if len(parts) != 3:
        raise ValueError('not three parts')
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2])
    except ValueError:
        raise ValueError('not base64url JSON') from None
    if header.get('alg') != 'RS256':
        raise ValueError(f"alg {header.get('alg')!r}")
    try:
        public_key.verify(signature, f'{parts[0]}.{parts[1]}'.encode('ascii'), padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise ValueError('bad signature') from None
    now = int(now if now is not None else time.time())
    iat, exp = claims.get('iat'), claims.get('exp')
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise ValueError('iat/exp missing')
    if iat > now:
        raise ValueError('iat in the future')
    if exp <= now:
        raise ValueError('expired')
    if exp - iat > JWT_MAX_LIFETIME:
        raise ValueError('lifetime over 10 minutes')
    if claims.get('iss') != issuer:
        raise ValueError(f"iss {claims.get('iss')!r}")
    return claims


class FakeGitHubServer(FakeGitLabServer):
    """A GitHub REST stand-in on 127.0.0.1 for one test; see the module docstring."""

    def __init__(self, *, tls=None, mode='cloud', public_key=None, issuer=None, installation_id=None, pats=(),
                 rate_remaining=4997, repository_selection='selected', repositories=None, users=None):
        super().__init__(tls=tls)
        self.mode = mode
        self.prefix = '/api/v3' if mode == 'self_hosted' else ''
        self.public_key = public_key
        self.issuer = issuer
        self.installation_id = installation_id
        self.pats = set(pats)
        self.rate_remaining = rate_remaining
        self.repository_selection = repository_selection
        self.tokens = {}            # token -> expires_at
        self.token_requests = []    # the token requests' JSON bodies
        self.jwt_claims = []
        self.jwt_refusals = []
        #: INTG-05 part B: 'owner/repo' -> repository fields (`add_repository`); issues per repository; e-mail -> login.
        self.repositories = {}
        self.issues = {}
        self.comments = []
        self.users = dict(users or {})
        self.token_repositories = {}    # minted token -> the repository names it was narrowed to (() for all)
        for full_name, fields in (repositories or {}).items():
            self.add_repository(full_name, **fields)

    def add_repository(self, full_name, *, visibility='private', has_issues=True, archived=False, push=True,
                       admin=False, repository_id=None):
        """A repository the server knows. `visibility` 'public' also sets `private: false`; `push` is what
        `permissions.push` says (None leaves `permissions` out, as an installation token's answer may)."""
        owner, name = full_name.split('/')
        body = fixture('repository')
        body.update({'id': repository_id or 880000 + len(self.repositories) + 1, 'name': name, 'full_name': full_name,
                     'owner': {'login': owner, 'id': 1001, 'type': 'Organization'},
                     'private': visibility != 'public', 'visibility': visibility, 'has_issues': has_issues,
                     'archived': archived, 'html_url': f'https://github.com/{full_name}'})
        if push is not None:
            body['permissions'] = {'admin': admin, 'maintain': admin, 'push': push, 'triage': push, 'pull': True}
        with self._lock:
            self.repositories[full_name] = body
            self.issues.setdefault(full_name, {})
        return body

    def issue(self, full_name, number):
        with self._lock:
            return self.issues.get(full_name, {}).get(int(number))
    @property
    def api_url(self):
        return f'{self.url}{self.prefix}'

    # -- answers ------------------------------------------------------------------------------------------------

    def _headers(self, extra=None):
        headers = {'X-GitHub-Request-Id': f'F4KE:{secrets.token_hex(4).upper()}',
                   'x-ratelimit-limit': '5000', 'x-ratelimit-remaining': str(self.rate_remaining),
                   'x-ratelimit-reset': str(int(time.time()) + 3600), 'Content-Type': 'application/json'}
        headers.update(extra or {})
        return headers

    def _bearer(self, headers):
        value = headers.get('authorization') or ''
        return value[len('Bearer '):] if value.startswith('Bearer ') else None

    def _jwt_ok(self, headers):
        token = self._bearer(headers)
        if token is None:
            self.jwt_refusals.append('no bearer')
            return False
        try:
            claims = verify_jwt(token, self.public_key, self.issuer)
        except ValueError as exc:
            self.jwt_refusals.append(str(exc))
            return False
        with self._lock:
            self.jwt_claims.append(claims)
        return True

    def _builtin(self, method, path, headers, body):
        """(status, body, extra headers) for GitHub's own endpoints; None when the path is not one of them."""
        unauthorised = (401, {'message': 'Bad credentials', 'documentation_url': 'https://docs.github.com/rest'}, {})
        if not path.startswith(self.prefix):
            return None
        path = path[len(self.prefix):]
        if method == 'GET' and path == '/app':
            if not self._jwt_ok(headers):
                return (401, {'message': 'A JSON web token could not be decoded',
                              'documentation_url': 'https://docs.github.com/rest'}, {})
            return 200, fixture('app'), {}
        if method == 'POST' and path.startswith('/app/installations/') and path.endswith('/access_tokens'):
            if not self._jwt_ok(headers):
                return (401, {'message': 'A JSON web token could not be decoded',
                              'documentation_url': 'https://docs.github.com/rest'}, {})
            requested = json.loads(body) if body else {}
            with self._lock:
                self.token_requests.append(requested)
            installation = path[len('/app/installations/'):-len('/access_tokens')]
            if str(installation) != str(self.installation_id):
                return 404, {'message': 'Not Found', 'documentation_url': 'https://docs.github.com/rest'}, {}
            token = 'ghs_' + secrets.token_urlsafe(27).replace('-', 'A').replace('_', 'B')[:36]
            expires_at = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=1)
            with self._lock:
                self.tokens[token] = expires_at
                self.token_repositories[token] = tuple(requested.get('repositories') or ())
            answer = {'token': token, 'expires_at': expires_at.strftime('%Y-%m-%dT%H:%M:%SZ'),
                      'permissions': requested.get('permissions') or fixture('app')['permissions'],
                      'repository_selection': self.repository_selection}
            if requested.get('repositories'):
                answer['repositories'] = [{'name': name} for name in requested['repositories']]
            return 201, answer, {}
        if method == 'GET' and path == '/installation/repositories':
            if self._bearer(headers) not in self.tokens:
                return unauthorised
            page = fixture('installation_repositories')
            page['repository_selection'] = self.repository_selection
            return 200, page, {}
        if method == 'GET' and path == '/user':
            if self._bearer(headers) not in self.pats:
                return unauthorised
            extra = {'X-OAuth-Scopes': 'repo, read:org'} if self._bearer(headers).startswith('ghp_') else {}
            return 200, fixture('user'), extra
        if method == 'GET' and path == '/user/repos':
            if self._bearer(headers) not in self.pats:
                return unauthorised
            return 200, fixture('user_repos'), {}
        return self._issues_builtin(method, path, headers, body)

    # -- INTG-05 part B: issues -------------------------------------------------------------------------------------

    _ISSUE_PATH = re.compile(r'^/repos/([^/]+)/([^/]+)(?:/issues(?:/(\d+)(/comments)?)?)?$')

    def _caller_sees(self, headers, full_name):
        """Whether the request's token may see `full_name`: a PAT sees every repository; a minted token those it
        was narrowed to (all when it was not); anything else nothing."""
        token = self._bearer(headers)
        if token in self.pats:
            return True
        if token in self.tokens:
            allowed = self.token_repositories.get(token) or ()
            return not allowed or full_name.split('/')[1] in allowed
        return False

    def _issues_builtin(self, method, path, headers, body):
        not_found = (404, {'message': 'Not Found', 'documentation_url': 'https://docs.github.com/rest'}, {})
        unauthorised = (401, {'message': 'Bad credentials', 'documentation_url': 'https://docs.github.com/rest'}, {})
        token = self._bearer(headers)
        if token not in self.pats and token not in self.tokens:
            if path.startswith(('/repos/', '/search/')):
                return unauthorised
            return None
        if method == 'GET' and path == '/search/users':
            return None     # answered in `_serve`, which has the query
        if method == 'GET' and path == '/search/issues':
            return None
        match = self._ISSUE_PATH.match(path)
        if match is None:
            return None
        full_name = f'{unquote(match.group(1))}/{unquote(match.group(2))}'
        number, comments = match.group(3), match.group(4)
        with self._lock:
            repository = self.repositories.get(full_name)
        if repository is None or not self._caller_sees(headers, full_name):
            return not_found
        payload = json.loads(body) if body else {}
        if number is None and not path.endswith('/issues'):
            if method == 'GET':
                return 200, repository, {}
            return not_found
        store = self.issues[full_name]
        if number is None:
            if method == 'POST':
                with self._lock:
                    new = max(store, default=0) + 1
                    push = (repository.get('permissions') or {}).get('push', True)
                    issue = {'id': 7_000_000 + new, 'number': new, 'title': payload.get('title'),
                             'body': payload.get('body'), 'state': 'open', 'state_reason': None,
                             'labels': [{'name': name} for name in (payload.get('labels') or [])] if push else [],
                             'assignees': [{'login': name} for name in (payload.get('assignees') or [])] if push
                             else [],
                             'html_url': f'https://github.example.invalid/{full_name}/issues/{new}',
                             'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                             'updated_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                             'closed_at': None}
                    store[new] = issue
                return 201, issue, {}
            return None     # the listing is answered in `_serve`, which has the query
        issue = store.get(int(number))
        if issue is None:
            return not_found
        if comments:
            if method == 'POST':
                with self._lock:
                    self.comments.append((full_name, int(number), payload.get('body')))
                return 201, {'id': 9_000_000 + len(self.comments), 'body': payload.get('body')}, {}
            return not_found
        if method == 'GET':
            return 200, issue, {}
        if method == 'PATCH':
            with self._lock:
                for key in ('state', 'state_reason', 'title', 'body'):
                    if key in payload:
                        issue[key] = payload[key]
                stamp = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                issue['updated_at'] = stamp
                if 'state' in payload:
                    issue['closed_at'] = stamp if payload['state'] == 'closed' else None
            return 200, issue, {}
        return not_found

    def _search(self, path, query):
        """`/search/issues` and `/search/users`, and a repository's issue listing; None for any other path."""
        if path == '/search/users':
            email = str(query.get('q') or '').replace(' in:email', '').strip()
            login = self.users.get(email)
            items = [{'login': login, 'id': 5001}] if login else []
            return 200, {'total_count': len(items), 'incomplete_results': False, 'items': items}, {}
        if path == '/search/issues':
            q = str(query.get('q') or '')
            phrase = re.search(r'"([^"]+)"', q)
            repo = re.search(r'repo:(\S+)', q)
            items = []
            if phrase and repo:
                with self._lock:
                    for issue in self.issues.get(repo.group(1), {}).values():
                        if phrase.group(1) in str(issue.get('body') or ''):
                            items.append(dict(issue))
            return 200, {'total_count': len(items), 'incomplete_results': False, 'items': items}, {}
        match = self._ISSUE_PATH.match(path)
        if match and match.group(3) is None and path.endswith('/issues'):
            # INTG-09 part A1: the listing honours `since` (issues updated at or after it) and `state`, and returns
            # pull requests too (a row with `pull_request`), as GitHub's does; the caller skips those.
            full_name = f'{unquote(match.group(1))}/{unquote(match.group(2))}'
            since, state = query.get('since'), query.get('state') or 'open'
            with self._lock:
                issues = [dict(issue) for issue in self.issues.get(full_name, {}).values()
                          if (not since or str(issue.get('updated_at') or '') >= since)
                          and (state == 'all' or issue.get('state') == state)]
            return 200, issues, {}
        return None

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
        with self._lock:
            self.seen.append(Seen(method, target, parts.path, dict(parse_qsl(parts.query, keep_blank_values=True)),
                                  headers, body))
        answer = self._builtin(method, parts.path, headers, body)
        if answer is None and method == 'GET' and parts.path.startswith(self.prefix):
            token = self._bearer(headers)
            if token in self.pats or token in self.tokens:
                query = dict(parse_qsl(parts.query, keep_blank_values=True))
                answer = self._search(parts.path[len(self.prefix):], query)
        if answer is None:
            answer = (404, {'message': 'Not Found', 'documentation_url': 'https://docs.github.com/rest'}, {})
        status, payload, extra = answer
        return self._send(handler, status, json.dumps(payload).encode(), self._headers(extra))
