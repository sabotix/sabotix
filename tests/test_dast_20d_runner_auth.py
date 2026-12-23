"""DAST-20-D: the scan runner's login (scan-runner/runner.py): token grant, check address, replacer rule, renewal.

Plan: internal plan DAST-20, section 3 (option A) and part D of section 9. A local token endpoint stands
in for Keycloak (plain HTTP on 127.0.0.1, reached by replacing the HTTPS connection: TLS verification itself is the
standard library's `ssl.create_default_context()`); a fake `zap-baseline.py` loads the hook the way ZAP 2.16.1 does and
hands it a ZAP client whose `replacer` records the rules.

- the login files: kind, token endpoint (https only), client id, secret, the user for the password grant; anything
  missing is `login_missing`;
- the grant: client credentials with the client secret, the password grant with the user and password; 400/401/403 is
  `grant_refused`, anything else without a usable token is `grant_failed`; the token is printable ASCII without space;
  a missing lifetime is five minutes; no redirect is followed;
- the check address: asked once with `Authorization: Bearer`, 2xx is `yes`, anything else `target_refused`, an address
  off the target's origin is never asked; without one, `not_checked`;
- run_zap: a refused login is exit 78 and ZAP is not started; a working one marks the Login stage, and the hook sets
  the replacer rule (`Authorization: Bearer <token>` for the target's origin only) through ZAP's API;
- renewal: a new rule before the old one is removed; a failed renewal is tried again after 30 s;
- the token and the secret never reach stdout, stderr, the hook file or the metadata.
Not run on a laptop: the VM runs it.
"""
import http.client
import importlib.util
import json
import os
import re
import stat
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
TARGET = 'https://app.example.com/shop'
TOKEN_URL = 'https://sso.example.com/realms/apps/protocol/openid-connect/token'
CHECK = 'https://app.example.com/api/me'
SECRET = 'cs-7d0e5a9f1b2c4e68-never-printed'
TOKEN = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJkYXN0In0.c2lnbmF0dXJlLW5ldmVyLXByaW50ZWQ'
TOKEN_2 = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJkYXN0LTIifQ.c2Vjb25kLXRva2VuLW5ldmVyLXByaW50ZWQ'


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_dast_20d', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()


def _login_dir(tmp_path, **files):
    directory = tmp_path / 'login'
    directory.mkdir(exist_ok=True)
    values = {'kind': 'client_credentials', 'token_url': TOKEN_URL, 'client_id': 'dast-scanner', 'secret': SECRET}
    values.update(files)
    for name, value in values.items():
        if value is not None:
            (directory / name).write_text(value)
    return str(directory)


def _answer(status=200, body=None):
    payload = json.dumps(body if body is not None else {'access_token': TOKEN, 'expires_in': 300}).encode()
    return lambda url, form: (status, payload)


# -- a local token endpoint ---------------------------------------------------------------------------------------------

class _TokenEndpoint(BaseHTTPRequestHandler):
    seen = []
    mode = 'ok'

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode()
        type(self).seen.append({'path': self.path, 'type': self.headers.get('Content-Type'),
                                'form': dict(urllib.parse.parse_qsl(body))})
        if type(self).mode == 'redirect':
            self.send_response(302)
            self.send_header('Location', 'https://elsewhere.example/token')
            self.end_headers()
            return
        payload = json.dumps({'access_token': TOKEN, 'expires_in': 120, 'token_type': 'Bearer'}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        ok = self.headers.get('Authorization') == f'Bearer {TOKEN}'
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(b'me' if ok else b'no')

    def log_message(self, *args):
        pass


@pytest.fixture
def endpoint():
    _TokenEndpoint.seen = []
    _TokenEndpoint.mode = 'ok'
    server = ThreadingHTTPServer(('127.0.0.1', 0), _TokenEndpoint)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()
    thread.join(5)


@pytest.fixture
def local_https(endpoint, monkeypatch):
    """Every HTTPS connection the runner opens goes to the local endpoint (plain HTTP)."""
    monkeypatch.setattr(runner, '_https_connection',
                        lambda parts: http.client.HTTPConnection('127.0.0.1', endpoint, timeout=5))
    return endpoint


# -- the login files and the grant -------------------------------------------------------------------------------------

def test_the_login_files_are_read_and_a_missing_one_is_login_missing(tmp_path):
    login = runner.zap_login_read(_login_dir(tmp_path, secret=SECRET + '\n'))
    assert login['secret'] == SECRET + '\n'               # byte for byte
    assert (login['kind'], login['client_id']) == ('client_credentials', 'dast-scanner')
    for files in ({'secret': None}, {'kind': 'implicit'}, {'kind': 'password'},
                  {'token_url': 'http://sso.example.com/token'}):
        directory = tmp_path / f'case-{len(os.listdir(tmp_path))}'
        directory.mkdir()
        values = {'kind': 'client_credentials', 'token_url': TOKEN_URL, 'client_id': 'c', 'secret': 's'}
        values.update(files)
        for name, value in values.items():
            if value is not None:
                (directory / name).write_text(value)
        with pytest.raises(runner.ZapLoginError) as caught:
            runner.zap_login_read(str(directory))
        assert caught.value.state == 'login_missing'
    with pytest.raises(runner.ZapLoginError):
        runner.zap_login_read(str(tmp_path / 'nowhere'))


def test_the_grant_bodies_of_both_kinds():
    url, body = runner.zap_token_request({'kind': 'client_credentials', 'token_url': TOKEN_URL, 'client_id': 'c',
                                          'secret': SECRET, 'scope': 'openid profile'})
    assert url == TOKEN_URL
    assert dict(urllib.parse.parse_qsl(body.decode())) == {'grant_type': 'client_credentials', 'client_id': 'c',
                                                           'client_secret': SECRET, 'scope': 'openid profile'}
    _url, body = runner.zap_token_request({'kind': 'password', 'token_url': TOKEN_URL, 'client_id': 'public',
                                           'username': 'dast-scan@corp.example', 'secret': SECRET})
    assert dict(urllib.parse.parse_qsl(body.decode())) == {'grant_type': 'password', 'client_id': 'public',
                                                           'username': 'dast-scan@corp.example', 'password': SECRET}


LOGIN = {'kind': 'client_credentials', 'token_url': TOKEN_URL, 'client_id': 'c', 'secret': SECRET}


@pytest.mark.parametrize('status, body, state', [
    (400, {'error': 'invalid_grant'}, 'grant_refused'),
    (401, {'error': 'invalid_client'}, 'grant_refused'),
    (403, {}, 'grant_refused'),
    (500, {}, 'grant_failed'),
    (200, {'token_type': 'Bearer'}, 'grant_failed'),
    (200, {'access_token': 'two words'}, 'grant_failed'),
    (200, {'access_token': 'line\nbreak'}, 'grant_failed'),
    (200, {'access_token': 7}, 'grant_failed'),
    (200, ['access_token'], 'grant_failed'),
])
def test_a_refused_or_unusable_grant(status, body, state):
    with pytest.raises(runner.ZapLoginError) as caught:
        runner.zap_token_grant(LOGIN, post=_answer(status, body))
    assert caught.value.state == state
    assert SECRET not in str(caught.value)


def test_a_grant_answers_the_token_and_its_lifetime():
    assert runner.zap_token_grant(LOGIN, post=_answer()) == (TOKEN, 300)
    assert runner.zap_token_grant(LOGIN, post=_answer(body={'access_token': TOKEN})) == (TOKEN, 300)
    assert runner.zap_token_grant(LOGIN, post=_answer(body={'access_token': TOKEN, 'expires_in': '60'})) == (TOKEN, 60)
    assert runner.zap_token_grant(LOGIN, post=_answer(body={'access_token': TOKEN, 'expires_in': -5}))[1] == 300
    with pytest.raises(runner.ZapLoginError):
        runner.zap_token_grant(LOGIN, post=lambda url, form: (200, b'not json'))
    assert [runner.zap_refresh_delay(n) for n in (300, 20, 1)] == [150, 15, 15]


def test_the_grant_is_posted_as_a_form_and_a_redirect_is_not_followed(local_https):
    assert runner.zap_token_grant(LOGIN) == (TOKEN, 120)
    seen = _TokenEndpoint.seen[-1]
    assert seen['path'] == '/realms/apps/protocol/openid-connect/token'
    assert seen['type'] == 'application/x-www-form-urlencoded'
    assert seen['form'] == {'grant_type': 'client_credentials', 'client_id': 'c', 'client_secret': SECRET}
    _TokenEndpoint.mode = 'redirect'
    with pytest.raises(runner.ZapLoginError) as caught:
        runner.zap_token_grant(LOGIN)
    assert caught.value.state == 'grant_failed'
    assert len(_TokenEndpoint.seen) == 2                    # the redirect was not followed
    with pytest.raises(runner.ZapLoginError):
        runner.zap_token_post('http://sso.example.com/token', b'')      # never over plain http


# -- the check address -------------------------------------------------------------------------------------------------

def test_the_check_address_with_the_token(tmp_path, endpoint):
    url = f'http://127.0.0.1:{endpoint}/api/me'
    assert runner.zap_auth_probe(url, TOKEN) == 200
    assert runner.zap_auth_probe(url, 'wrong-token') == 401
    login_dir = _login_dir(tmp_path)
    assert runner.zap_login_check(login_dir, TARGET, None, grant=_answer()) == ('not_checked', None)
    assert runner.zap_login_check(login_dir, TARGET, CHECK, grant=_answer(), probe=lambda u, t: 204) == ('yes', None)
    for status in (401, 403, 302, 404, None):
        state, refusal = runner.zap_login_check(login_dir, TARGET, CHECK, grant=_answer(),
                                                probe=lambda u, t, s=status: s)
        assert state == 'target_refused' and 'check address' in refusal
    asked = []
    state, _refusal = runner.zap_login_check(login_dir, TARGET, 'https://evil.example.com/me', grant=_answer(),
                                             probe=lambda u, t: asked.append(u) or 200)
    assert (state, asked) == ('target_refused', [])           # the token never goes off the target
    state, refusal = runner.zap_login_check(login_dir, TARGET, CHECK, grant=_answer(401, {}))
    assert (state, refusal) == ('grant_refused', runner.ZAP_AUTH_SENTENCES['grant_refused'])


def test_the_replacer_url_condition_is_the_targets_origin_only():
    pattern = re.compile(runner.zap_replacer_url_regex(runner.zap_origin(TARGET)))
    assert runner.zap_origin(TARGET) == 'https://app.example.com'
    for url in ('https://app.example.com/', 'https://app.example.com/shop?q=1', 'https://app.example.com:443/x',
                'https://app.example.com'):
        assert pattern.fullmatch(url), url
    for url in ('https://app.example.com.evil.example/', 'http://app.example.com/', 'https://app.example.com:8443/',
                'https://other.example.com/', 'https://xapp.example.com/', 'https://app.example.com@evil.example/'):
        assert not pattern.fullmatch(url), url
    ported = re.compile(runner.zap_replacer_url_regex('https://app.example.com:8443'))
    assert ported.fullmatch('https://app.example.com:8443/a') and not ported.fullmatch('https://app.example.com/a')


# -- the replacer rule and its renewal ---------------------------------------------------------------------------------

class _Replacer:
    def __init__(self, answers=None):
        self.added, self.removed = [], []
        self.answers = list(answers or [])

    def add_rule(self, **kwargs):
        self.added.append(kwargs)
        return self.answers.pop(0) if self.answers else 'OK'

    def remove_rule(self, **kwargs):
        self.removed.append(kwargs['description'])
        return 'OK'


def test_the_rule_sets_the_bearer_header_for_the_origin_only():
    zap = SimpleNamespace(replacer=_Replacer())
    runner.zap_set_token(zap, 'https://app.example.com', TOKEN, 1)
    assert zap.replacer.added == [{
        'description': 'secops-auth-1', 'enabled': 'true', 'matchtype': 'REQ_HEADER', 'matchregex': 'false',
        'matchstring': 'Authorization', 'replacement': f'Bearer {TOKEN}',
        'url': runner.zap_replacer_url_regex('https://app.example.com')}]
    refused = SimpleNamespace(replacer=_Replacer(answers=['Does Not Exist']))
    with pytest.raises(runner.ZapLoginError):
        runner.zap_set_token(refused, 'https://app.example.com', TOKEN, 1)


def test_auth_start_fails_closed_and_prints_no_value(tmp_path, capsys):
    zap = SimpleNamespace(replacer=_Replacer(answers=['ERROR']))
    with pytest.raises(runner.ZapLoginError):
        runner.zap_auth_start(zap, _login_dir(tmp_path), 'https://app.example.com', grant=_answer(),
                              start_thread=False)
    zap = SimpleNamespace(replacer=_Replacer())
    with pytest.raises(runner.ZapLoginError):
        runner.zap_auth_start(zap, _login_dir(tmp_path), 'https://app.example.com', grant=_answer(401, {}))
    assert zap.replacer.added == []
    assert runner.zap_auth_start(zap, _login_dir(tmp_path), 'https://app.example.com', grant=_answer(),
                                 start_thread=False) is None
    out, err = capsys.readouterr()
    assert 'the scan login is set in ZAP for app.example.com' in out
    for value in (SECRET, TOKEN):
        assert value not in out + err


def test_renewal_adds_the_new_rule_before_it_removes_the_old_and_retries_a_failure(capsys):
    answers = iter([(500, b'{}'), (200, json.dumps({'access_token': TOKEN_2, 'expires_in': 60}).encode()),
                    (401, b'{}')])
    slept, replacer = [], _Replacer()
    events = []
    replacer.add_rule = lambda **kw: events.append(('add', kw['description'])) or 'OK'
    replacer.remove_rule = lambda **kw: events.append(('remove', kw['description'])) or 'OK'
    thread = runner.ZapTokenRefresher(SimpleNamespace(replacer=replacer), LOGIN, 'https://app.example.com', 300,
                                      grant=lambda url, form: next(answers), sleep=slept.append, rounds=3)
    assert thread.daemon
    thread.run()                                              # in this thread: three rounds
    assert slept[:2] == [150, runner.ZAP_TOKEN_RETRY_SECONDS]
    assert slept[2] == 30                                     # half of the new 60 s lifetime
    assert events[:2] == [('add', 'secops-auth-2'), ('remove', 'secops-auth-1')]
    out, err = capsys.readouterr()
    assert 'was not renewed (grant_failed); trying again in 30 s' in out
    assert 'the scan login token was renewed' in out
    for value in (SECRET, TOKEN, TOKEN_2):
        assert value not in out + err


# -- run_zap with a login, through a fake zap-baseline.py ----------------------------------------------------------

FAKE_ZAP = '''#!{python}
"""A stand-in for zap-baseline.py: the hook (with its login part), then the reports."""
import http.client
import json
import os
import sys
from importlib.machinery import SourceFileLoader
from types import ModuleType

WORK = {work!r}
PORT = {port}
ANSWER = {answer!r}
_plain = http.client.HTTPConnection


def _local(host, port=None, timeout=None, context=None):
    return _plain('127.0.0.1', PORT, timeout=timeout)


http.client.HTTPSConnection = _local
loader = SourceFileLoader('zap_hooks', os.path.join(WORK, 'secops-zap-hook.py'))
hook = ModuleType(loader.name)
loader.exec_module(hook)


class Replacer:
    def add_rule(self, **kwargs):
        with open(os.path.join(WORK, 'rules.jsonl'), 'a') as handle:
            handle.write(json.dumps(kwargs) + chr(10))
        return ANSWER

    def remove_rule(self, **kwargs):
        return 'OK'


class Core:
    def urls(self):
        return ['https://app.example.com/']


class Zap:
    replacer = Replacer()
    core = Core()


try:
    hook.zap_started(Zap(), 'target')
except Exception as exc:
    print('zap-baseline: hook failed (' + exc.__class__.__name__ + ')', flush=True)
    sys.exit(3)
hook.zap_pre_shutdown(Zap())
with open(os.path.join(WORK, 'zap-report.xml'), 'w') as handle:
    handle.write('<?xml version="1.0"?><OWASPZAPReport version="2.16.1"><site name="https://app.example.com"/></OWASPZAPReport>')
sys.exit(0)
'''


def _install(tmp_path, port, answer='OK'):
    home, work, reports = tmp_path / 'zap', tmp_path / 'wrk', tmp_path / 'reports'
    for directory in (home, work, reports):
        directory.mkdir()
    script = home / 'zap-baseline.py'
    script.write_text(FAKE_ZAP.format(python=sys.executable, work=str(work), port=port, answer=answer))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return home, work, reports


def _argv():
    return ['zap-baseline.py', '-t', TARGET, '-m', '5', '-T', '15', '-I', '-x', 'zap-report.xml', '-r',
            'zap-report.html', '--hook=/zap/wrk/secops-zap-hook.py']


def _run(tmp_path, port, *, grant=None, probe=None, answer='OK', check=CHECK):
    home, work, reports = _install(tmp_path, port, answer)
    result = runner.run_zap(_argv(), str(reports / 'report.json'), None, str(reports / 'visited.json'),
                            work_dir=str(work), zap_home=str(home), reachable=lambda url: True,
                            environ={'HOME': str(tmp_path / 'home')}, limit_files=(),
                            login_dir=_login_dir(tmp_path), auth_check=check, grant=grant or _answer(),
                            auth_probe=probe or (lambda url, token: 200))
    return result, work


def test_a_working_login_sets_the_rule_through_zaps_api_and_prints_no_value(tmp_path, endpoint, capfd):
    (rc, _tail, facts), work = _run(tmp_path, endpoint)
    assert rc == 0
    assert facts['dast_auth'] == 'yes'
    rules = [json.loads(line) for line in (work / 'rules.jsonl').read_text().splitlines()]
    assert rules == [{'description': 'secops-auth-1', 'enabled': 'true', 'matchtype': 'REQ_HEADER',
                      'matchregex': 'false', 'matchstring': 'Authorization', 'replacement': f'Bearer {TOKEN}',
                      'url': runner.zap_replacer_url_regex('https://app.example.com')}]
    # The hook asked the token endpoint itself, inside "ZAP's" process.
    assert _TokenEndpoint.seen[-1]['form']['client_secret'] == SECRET
    hook = (work / runner.ZAP_HOOK_NAME).read_text()
    assert hook.startswith(runner.ZAP_HOOK_SOURCE)
    assert 'https://app.example.com' in hook and '/shop' not in hook
    out, err = capfd.readouterr()
    assert [line for line in out.splitlines() if line.startswith('SECOPS_STAGE')] == [
        'SECOPS_STAGE reachability', 'SECOPS_STAGE login', 'SECOPS_STAGE scan', 'SECOPS_STAGE report']
    assert 'the scan login is set in ZAP for app.example.com' in out
    assert 'the scan login works for app.example.com (yes)' in err
    for value in (SECRET, TOKEN):
        assert value not in out + err + hook


def test_a_refused_login_is_exit_78_and_zap_does_not_start(tmp_path, endpoint, capfd):
    for label, kwargs, state in (('grant', {'grant': _answer(401, {'error': 'invalid_client'})}, 'grant_refused'),
                                 ('check', {'probe': lambda url, token: 401}, 'target_refused')):
        case = tmp_path / label
        case.mkdir()
        (rc, tail, facts), work = _run(case, endpoint, **kwargs)
        assert rc == runner.ZAP_NOT_STARTED == 78, label
        assert facts == {'visited_urls_written': False, 'target_host': 'app.example.com', 'dast_auth': state}
        assert tail.decode() == runner.ZAP_AUTH_SENTENCES[state]
        assert not (work / runner.ZAP_HOOK_NAME).exists()
        assert not (work / 'rules.jsonl').exists()
    out, err = capfd.readouterr()
    for value in (SECRET, TOKEN):
        assert value not in out + err


def test_zap_refusing_the_rule_stops_the_scan(tmp_path, endpoint):
    (rc, _tail, facts), _work = _run(tmp_path, endpoint, answer='Missing Parameter')
    assert rc == runner.ZAP_FAILED == 3                       # the fake exits 3 like zap-baseline.py on an error
    assert facts['dast_auth'] == 'yes'


def test_run_scanner_records_the_state_in_the_metadata_and_never_a_value(tmp_path):
    reports = tmp_path / 'reports'
    reports.mkdir()
    # A token endpoint whose name never resolves (.invalid): the grant fails and ZAP is not started.
    args = SimpleNamespace(report=str(reports / 'r.json'), zap_html=None, zap_visited=None,
                           zap_api_spec=None, zap_api_writes=False,   # DAST-20-E: a web scan, no API document
                           exit_file=str(reports / 'exit'), meta_file=str(reports / 'meta.json'), scanner='ZAP',
                           report_kind='zap_report', attempt='1',
                           zap_login_dir=_login_dir(tmp_path, token_url='https://token.invalid/t'),
                           zap_auth_check=None)
    original = runner.zap_reachable
    runner.zap_reachable = lambda url, **kwargs: True
    try:
        assert runner._run_zap_task(args, _argv(), 0.0) == 0
    finally:
        runner.zap_reachable = original
    meta = json.loads((reports / 'meta.json').read_text())
    assert (meta['exit_code'], meta['dast_auth']) == (78, 'grant_failed')
    assert (reports / 'exit').read_text() == '78'
    assert SECRET not in json.dumps(meta)
