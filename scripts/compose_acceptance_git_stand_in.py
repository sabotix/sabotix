#!/usr/bin/env python3
"""Test equipment of scripts/compose_acceptance.py (`--with-run-scan`): a stand-in git host for one acceptance run.

Not part of the product: no image, no Compose file and no route of the product refers to it. The acceptance script
copies this file into a container it starts from the installation's own scan runner image (which has `git`, `python3`
and `openssl`), attaches that container to the installation's `runner` network under the name STAND_IN_HOST, and removes
it again before `down`. Standard library only; Python 3.11 (the runner image's) and newer.

What it answers is what Run scan asks of a self-managed GitLab, and nothing more:

- the GitLab API calls Run scan makes (`/api/v4/projects/<path>/repository/commits` to resolve the branch to a commit,
  `.../repository/tree` to list the files the scope check reads), plus the project, the user and the version;
- git's smart HTTP protocol for the runner's clone (`info/refs` and `git-upload-pack`, read only), through
  `git http-backend`.

Over HTTPS only: at start it makes a CA of its own and a certificate for STAND_IN_HOST signed by it (OpenSSL, valid for
7 days, keys never leave the container). The acceptance script pastes that CA into the connection's **CA bundle**
field, the way an administrator adds a private CA; no TLS check is turned off anywhere.

Every request needs the made-up token (`PRIVATE-TOKEN`, `Authorization: Bearer`, or the password of `Authorization:
Basic`, which is how git sends it). The container is given only the token's SHA-256 (STAND_IN_TOKEN_SHA256), so the
token itself is in no `docker inspect` and no log; the comparison is constant-time. A request without a credential is
answered 401 (git asks again with it), one with a wrong credential 401 too, and the log line says which.

The repository it serves (one commit on `main`) holds one planted finding for each scanner the Compose installation
switches on: an old `requests` and `urllib3` in `requirements.txt` (Trivy), a call to `gets()` in C (the bundled
Semgrep rule `raptor-insecure-api-gets`) and a value in the shape of a GitHub token (Gitleaks' `github-pat`). That value
is made at start from random characters, so it is not in this file, in the repository of the product or in any image;
it belongs to no account.

Log lines on standard output (read by the acceptance script with `docker logs`): one `STAND-IN-READY {json}` line when it
serves (the commit, the CA certificate, the file list), then one `REQUEST <method> <kind> <status> <auth>` line per
request (`kind` is `api:<what>` or `git:<service>`; no query string, no header, no credential).
"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import signal
import ssl
import string
import subprocess
import sys
import urllib.parse

STAND_IN_HOST = 'git.acceptance.test'
STAND_IN_PORT = 8443
REPOSITORY = 'acceptance/sample-service'
BRANCH = 'main'
GIT_PREFIX = '/' + REPOSITORY + '.git'
DEFAULT_WORK = '/tmp/git-stand-in'
READY_PREFIX = 'STAND-IN-READY '
REQUEST_PREFIX = 'REQUEST '
TOKEN_SHA256_ENV = 'STAND_IN_TOKEN_SHA256'
#: The git services this host serves: reading only.
GIT_SERVICES = ('git-upload-pack',)
#: A request body larger than this is refused (an upload-pack request of a one-commit clone is a few hundred bytes).
MAX_BODY_BYTES = 1024 * 1024
FAKE_TOKEN_ALPHABET = string.ascii_letters + string.digits

OPENSSL_CONFIG = f"""[req]
distinguished_name = dn
prompt = no
[dn]
CN = {STAND_IN_HOST}
[ca_ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[leaf_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:{STAND_IN_HOST}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


def fake_github_token(choice=secrets.choice):
    """A value in the shape of a GitHub personal access token (`ghp_` and 36 letters and digits), made from random
    characters: Gitleaks' `github-pat` rule reports it, and no account has it (a real token's last six characters are
    a checksum of the rest, which a random value almost never matches)."""
    return 'ghp_' + ''.join(choice(FAKE_TOKEN_ALPHABET) for _ in range(36))


def repository_files(fake_token):
    """{path: text} of the repository the stand-in serves: one planted finding per scanner the installation enables."""
    return {
        'README.md': (
            '# sample-service\n\n'
            'The repository a Docker Compose acceptance run scans. Every finding in it is planted on purpose:\n'
            'old dependencies in `requirements.txt`, a call to `gets()` in `src/read_line.c` and a made-up token in\n'
            '`deploy/settings.env`.\n'),
        'requirements.txt': (
            '# Old versions on purpose: each has published advisories, which Trivy reports.\n'
            'requests==2.19.1\n'
            'urllib3==1.24.1\n'),
        'src/read_line.c': (
            '/* Planted on purpose: gets() is what the bundled Semgrep rule raptor-insecure-api-gets reports. */\n'
            '#include <stdio.h>\n'
            '\n'
            'int main(void)\n'
            '{\n'
            '    char line[64];\n'
            '    gets(line);\n'
            '    puts(line);\n'
            '    return 0;\n'
            '}\n'),
        'deploy/settings.env': (
            '# Made up for one acceptance run from random characters, in the shape of a GitHub token. It belongs to no\n'
            '# account; Gitleaks reports it.\n'
            f'GITHUB_TOKEN={fake_token}\n'),
    }


# -- credentials -------------------------------------------------------------------------------------------------------

def presented_credential(headers):
    """The credential a request carries: `PRIVATE-TOKEN`, a bearer token, or the password of Basic auth. None if none."""
    token = (headers.get('PRIVATE-TOKEN') or '').strip()
    if token:
        return token
    scheme, _, value = (headers.get('Authorization') or '').strip().partition(' ')
    if scheme.lower() == 'bearer' and value.strip():
        return value.strip()
    if scheme.lower() == 'basic' and value.strip():
        try:
            decoded = base64.b64decode(value.strip(), validate=True).decode('utf-8')
        except (ValueError, UnicodeDecodeError):
            return ''
        _, sep, password = decoded.partition(':')
        return password if sep else ''
    return None


def check_credential(headers, expected_sha256):
    """'ok', 'none' (no credential: git's first try) or 'refused' (a credential that is not the token)."""
    credential = presented_credential(headers)
    if credential is None:
        return 'none'
    digest = hashlib.sha256(credential.encode('utf-8')).hexdigest()
    return 'ok' if credential and hmac.compare_digest(digest, expected_sha256) else 'refused'


# -- the GitLab API ----------------------------------------------------------------------------------------------------

def _project(base_url):
    return {'id': 1, 'name': REPOSITORY.rsplit('/', 1)[-1], 'path_with_namespace': REPOSITORY,
            'default_branch': BRANCH, 'web_url': f'{base_url}/{REPOSITORY}',
            'http_url_to_repo': f'{base_url}{GIT_PREFIX}', 'archived': False, 'visibility': 'private'}


def api_answer(raw_path, query, state):
    """(status, JSON-able body, kind) for an API request. `raw_path` is the path as sent (the project path stays
    percent-encoded in it, as GitLab's API expects), `query` the parsed query string, `state` what `prepare` made."""
    segments = raw_path.split('/')[3:]          # after '', 'api', 'v4'
    base_url = f'https://{STAND_IN_HOST}:{STAND_IN_PORT}'
    if segments == ['version']:
        return 200, {'version': '17.0.0', 'revision': 'stand-in'}, 'api:version'
    if segments == ['user']:
        return 200, {'id': 1, 'username': 'acceptance', 'name': 'Acceptance run'}, 'api:user'
    if len(segments) < 2 or segments[0] != 'projects':
        return 404, {'message': '404 Not Found'}, 'api:other'
    if urllib.parse.unquote(segments[1]) not in (REPOSITORY, '1'):
        return 404, {'message': '404 Project Not Found'}, 'api:other'
    rest = segments[2:]
    if not rest:
        return 200, _project(base_url), 'api:project'
    def first(name):
        return (query.get(name) or [''])[0]

    if rest == ['repository', 'commits']:
        ref = first('ref_name') or BRANCH
        if ref not in (BRANCH, state['commit']) or first('page') not in ('', '1'):
            return 200, [], 'api:commits'
        return 200, [{'id': state['commit'], 'short_id': state['commit'][:8], 'title': state['title']}], 'api:commits'
    if rest == ['repository', 'tree']:
        if first('ref') not in (BRANCH, state['commit']):
            return 404, {'message': '404 Tree Not Found'}, 'api:tree'
        if first('page') not in ('', '1'):
            return 200, [], 'api:tree'
        prefix = first('path').strip('/')
        entries = []
        for path in state['paths']:
            if prefix and not path.startswith(prefix + '/'):
                continue
            entries.append({'id': state['blobs'].get(path, ''), 'name': path.rsplit('/', 1)[-1], 'type': 'blob',
                            'path': path, 'mode': '100644'})
        if prefix and not entries:
            return 404, {'message': '404 Tree Not Found'}, 'api:tree'
        return 200, entries, 'api:tree'
    if rest[:1] == ['repository'] and rest[1:2] == ['branches']:
        if len(rest) == 2:
            return 200, [{'name': BRANCH, 'commit': {'id': state['commit']}, 'default': True}], 'api:branches'
        if urllib.parse.unquote(rest[2]) == BRANCH:
            return 200, {'name': BRANCH, 'commit': {'id': state['commit']}, 'default': True}, 'api:branches'
    return 404, {'message': '404 Not Found'}, 'api:other'


# -- git over smart HTTP -----------------------------------------------------------------------------------------------

def git_service_of(path, query_string):
    """The git service a request is for ('git-upload-pack'), or None for anything this host does not serve (a push, a
    path outside the one repository, the dumb protocol)."""
    if not path.startswith(GIT_PREFIX + '/'):
        return None
    tail = path[len(GIT_PREFIX):]
    if tail == '/info/refs':
        service = (urllib.parse.parse_qs(query_string).get('service') or [''])[0]
        return service if service in GIT_SERVICES else None
    if tail.lstrip('/') in GIT_SERVICES:
        return tail.lstrip('/')
    return None


def parse_cgi_output(raw):
    """(status, [(name, value)], body) of a CGI program's output (`git http-backend`)."""
    for separator in (b'\r\n\r\n', b'\n\n'):
        head, found, body = raw.partition(separator)
        if found:
            break
    else:
        return 502, [], b''
    status, headers = 200, []
    for line in head.decode('latin-1').splitlines():
        name, _, value = line.partition(':')
        name, value = name.strip(), value.strip()
        if not name:
            continue
        if name.lower() == 'status':
            match = re.match(r'(\d{3})', value)
            status = int(match.group(1)) if match else 502
        else:
            headers.append((name, value))
    return status, headers, body


def read_body(rfile, headers):
    """The request body, from Content-Length or chunked transfer encoding; None when it is larger than MAX_BODY_BYTES."""
    if (headers.get('Transfer-Encoding') or '').lower() == 'chunked':
        chunks, total = [], 0
        while True:
            size_line = rfile.readline(1024).split(b';', 1)[0].strip()
            size = int(size_line or b'0', 16)
            if size == 0:
                rfile.readline(1024)
                break
            total += size
            if total > MAX_BODY_BYTES:
                return None
            chunks.append(rfile.read(size))
            rfile.readline(1024)
        return b''.join(chunks)
    length = int(headers.get('Content-Length') or 0)
    if length > MAX_BODY_BYTES:
        return None
    return rfile.read(length) if length else b''


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'git-stand-in'
    sys_version = ''

    def log_message(self, *args):        # the one log line per request is `note`'s
        pass

    def note(self, kind, status, auth):
        print(f'{REQUEST_PREFIX}{self.command} {kind} {status} {auth}', flush=True)

    def send_json(self, status, body, extra=()):
        data = json.dumps(body).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def route(self):
        parts = urllib.parse.urlsplit(self.path)
        state = self.server.state
        if parts.path.startswith('/api/v4/'):
            auth = check_credential(self.headers, state['token_sha256'])
            if auth != 'ok':
                self.note('api', 401, auth)
                self.send_json(401, {'message': '401 Unauthorized'})
                return
            status, body, kind = api_answer(parts.path, urllib.parse.parse_qs(parts.query), state)
            self.note(kind, status, auth)
            self.send_json(status, body)
            return
        service = git_service_of(parts.path, parts.query)
        if service is None:
            self.note('other', 404, '-')
            self.send_json(404, {'message': '404 Not Found'})
            return
        auth = check_credential(self.headers, state['token_sha256'])
        if auth != 'ok':
            self.note(f'git:{service}', 401, auth)
            self.send_json(401, {'message': '401 Unauthorized'},
                           extra=[('WWW-Authenticate', 'Basic realm="git stand-in"')])
            return
        self.git(parts, service, state)

    def git(self, parts, service, state):
        body = read_body(self.rfile, self.headers) if self.command == 'POST' else b''
        if body is None:
            self.note(f'git:{service}', 413, 'ok')
            self.send_json(413, {'message': 'request too large'})
            return
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': state['work'],
               'GIT_PROJECT_ROOT': state['repos'], 'GIT_HTTP_EXPORT_ALL': '1',
               'PATH_INFO': urllib.parse.unquote(parts.path), 'QUERY_STRING': parts.query,
               'REQUEST_METHOD': self.command, 'CONTENT_TYPE': self.headers.get('Content-Type') or '',
               'CONTENT_LENGTH': str(len(body)), 'REMOTE_USER': 'acceptance',
               'REMOTE_ADDR': self.client_address[0]}
        if self.headers.get('Git-Protocol'):
            env['GIT_PROTOCOL'] = self.headers['Git-Protocol']
        if self.headers.get('Content-Encoding'):
            env['HTTP_CONTENT_ENCODING'] = self.headers['Content-Encoding']
        try:
            done = subprocess.run(['git', 'http-backend'], input=body, env=env, capture_output=True, timeout=120,
                                  check=False)
        except (OSError, subprocess.TimeoutExpired):
            self.note(f'git:{service}', 502, 'ok')
            self.send_json(502, {'message': 'git http-backend did not answer'})
            return
        status, headers, payload = parse_cgi_output(done.stdout)
        self.note(f'git:{service}', status, 'ok')
        self.send_response(status)
        for name, value in headers:
            if name.lower() not in ('content-length', 'connection'):
                self.send_header(name, value)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    state = None


# -- start -------------------------------------------------------------------------------------------------------------

def _run(argv, cwd=None, env=None):
    done = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f'stand-in: `{argv[0]} {argv[1] if len(argv) > 1 else ""}` exited {done.returncode}: '
                         f'{done.stderr.decode("utf-8", "replace")[-400:]}')
    return done.stdout.decode('utf-8', 'replace')


def make_certificates(work):
    """The CA and the server certificate, in `work`. Returns the paths (ca.pem, server.pem, server.key)."""
    config = os.path.join(work, 'openssl.cnf')
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(OPENSSL_CONFIG)
    ca_key, ca_pem = os.path.join(work, 'ca.key'), os.path.join(work, 'ca.pem')
    key, csr, pem = os.path.join(work, 'server.key'), os.path.join(work, 'server.csr'), os.path.join(work, 'server.pem')
    ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes']
    _run(['openssl', 'req', '-x509', '-config', config, '-extensions', 'ca_ext', *ec, '-keyout', ca_key,
          '-out', ca_pem, '-days', '7', '-subj', '/CN=Acceptance run stand-in CA (made up)'])
    _run(['openssl', 'req', '-new', '-config', config, *ec, '-keyout', key, '-out', csr, '-subj', f'/CN={STAND_IN_HOST}'])
    _run(['openssl', 'x509', '-req', '-in', csr, '-CA', ca_pem, '-CAkey', ca_key, '-set_serial',
          str(secrets.randbits(63)), '-days', '7', '-extfile', config, '-extensions', 'leaf_ext', '-out', pem])
    for path in (ca_key, key):
        os.chmod(path, 0o600)
    return ca_pem, pem, key


def make_repository(work, files):
    """A bare repository with one commit of `files` under `<work>/repos/<REPOSITORY>.git`. Returns the state dict."""
    source, repos = os.path.join(work, 'source'), os.path.join(work, 'repos')
    env = dict(os.environ, HOME=work, GIT_CONFIG_NOSYSTEM='1', GIT_AUTHOR_NAME='Acceptance run',
               GIT_AUTHOR_EMAIL='acceptance@example.invalid', GIT_COMMITTER_NAME='Acceptance run',
               GIT_COMMITTER_EMAIL='acceptance@example.invalid')
    _run(['git', 'init', '-q', '-b', BRANCH, source], env=env)
    for path, text in files.items():
        target = os.path.join(source, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, 'w', encoding='utf-8') as handle:
            handle.write(text)
    title = 'Sample repository for the acceptance run'
    _run(['git', 'add', '-A'], cwd=source, env=env)
    _run(['git', 'commit', '-q', '-m', title], cwd=source, env=env)
    bare = os.path.join(repos, REPOSITORY + '.git')
    os.makedirs(os.path.dirname(bare), exist_ok=True)
    _run(['git', 'clone', '-q', '--bare', source, bare], env=env)
    commit = _run(['git', '-C', bare, 'rev-parse', BRANCH], env=env).strip()
    blobs = {}
    for line in _run(['git', '-C', bare, 'ls-tree', '-r', BRANCH], env=env).splitlines():
        meta, _, path = line.partition('\t')
        blobs[path] = meta.split()[-1]
    return {'commit': commit, 'title': title, 'paths': sorted(blobs), 'blobs': blobs, 'repos': repos, 'work': work}


def main(environ=None):
    environ = os.environ if environ is None else environ
    expected = (environ.get(TOKEN_SHA256_ENV) or '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', expected):
        print(f'stand-in: {TOKEN_SHA256_ENV} must be the SHA-256 of the token, 64 hexadecimal characters',
              file=sys.stderr)
        return 2
    work = environ.get('STAND_IN_WORK') or DEFAULT_WORK
    os.makedirs(work, mode=0o700, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    ca_pem, pem, key = make_certificates(work)
    state = make_repository(work, repository_files(fake_github_token()))
    state['token_sha256'] = expected
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(pem, key)
    server = Server(('0.0.0.0', STAND_IN_PORT), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.state = state
    with open(ca_pem, encoding='utf-8') as handle:
        ca_text = handle.read()
    print(READY_PREFIX + json.dumps({'host': STAND_IN_HOST, 'port': STAND_IN_PORT, 'repository': REPOSITORY,
                                     'branch': BRANCH, 'commit': state['commit'], 'files': state['paths'],
                                     'ca_pem': ca_text}), flush=True)
    server.serve_forever()
    return 0


if __name__ == '__main__':
    sys.exit(main())
