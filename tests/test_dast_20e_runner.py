"""DAST-20-E: the scan runner's API-scan branch (scan-runner/runner.py `run_zap` with `zap-api-scan.py`).

Plan: internal plan DAST-20, section 4 and part E of section 9. A fake `zap-api-scan.py` stands in for
ZAP: it records its arguments and the document file `-t` names, loads the hook the way zap_common does, and writes the
reports. The real image is the minikube acceptance (internal plan DAST-20).

- the target is the `-O` origin; reachability first, then (with a login) the login, then the document;
- an address on the target is fetched once with no redirect followed (a 302 is "did not answer with the document"),
  an address off the target is refused before any request, a ConfigMap file is read from its path;
- the document is checked before ZAP starts: servers off the target, an external `$ref`, a file over the limit and not
  OpenAPI are exit 79 with a fixed sentence, ZAP not started and nothing reported but the sentence;
- without `--zap-api-writes` ZAP gets a JSON copy with every operation beyond GET, HEAD and OPTIONS removed (a path
  left with none goes too, as do `webhooks` and the operations of `components.pathItems`), one log line says how many
  operations were kept and removed (no path), and the document the routing source gets is the original; a document
  whose operations are all writes is exit 79 with the "nothing to scan" sentence; with the flag (active mode, or
  `api_writes` with the confirmation) the document stays whole, byte for byte;
- the scan login's token is sent with the fetch of an address document, only when the scan has a login and only to an
  address on the target's origin (any other address is refused before a request); a ConfigMap file needs none;
- ZAP gets the document as a file in /zap/wrk (`-t` rewritten), keeps `-S`, `-O` and the hook; the scanned document is
  copied to the `zap_api_spec` report path; stale documents of an earlier attempt are removed first;
- run-scanner writes exit 79 and no scanner version into the metadata; the log names the host, never the address;
- parity: the runner's check and the application's `dast_api_spec.check_document` accept and refuse the same documents.
Not run on a laptop: the VM runs it.
"""
import importlib.util
import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault('SECOPS_SKIP_DOTENV', '1')


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_dast_20e', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()

ORIGIN = 'https://api.example.com'

FAKE_ZAP = '''#!{python}
"""A stand-in for zap-api-scan.py: argv and the document it was given, the hook, the reports, the exit code."""
import os
import shutil
import sys
from importlib.machinery import SourceFileLoader
from types import ModuleType

WORK = {work!r}
argv = sys.argv[1:]
with open(os.path.join(WORK, 'argv.txt'), 'w') as handle:
    handle.write(' '.join(argv))
document = argv[argv.index('-t') + 1]
shutil.copyfile(document, os.path.join(WORK, 'zap-got-document'))
loader = SourceFileLoader('zap_hooks', os.path.join(WORK, 'secops-zap-hook.py'))
hook = ModuleType(loader.name)
loader.exec_module(hook)
hook.zap_started(None, 'target')


class Core:
    def urls(self):
        return ['https://api.example.com/v1/pets', 'https://api.example.com/v1/pets/1']


class Zap:
    core = Core()


hook.zap_pre_shutdown(Zap())
with open(os.path.join(WORK, 'zap-report.xml'), 'w') as handle:
    handle.write('<?xml version="1.0"?><OWASPZAPReport version="2.16.1"><site name="https://api.example.com"/>'
                 '</OWASPZAPReport>')
with open(os.path.join(WORK, 'zap-report.html'), 'w') as handle:
    handle.write('<html>report</html>')
sys.exit(2)
'''


def _document(**changes):
    document = {'openapi': '3.0.3', 'info': {'title': 'Pets'}, 'servers': [{'url': 'https://api.example.com/v1'}],
                'paths': {'/pets': {'get': {'responses': {'200': {'description': 'ok'}}}},
                          '/pets/{id}': {'get': {'responses': {'200': {'description': 'ok'}}}}}}
    document.update(changes)
    return json.dumps(document).encode()


WRITES_DOCUMENT = _document(paths={'/pets': {'get': {}, 'post': {}}, '/pets/{id}': {'delete': {}}})
ONLY_WRITES_DOCUMENT = _document(paths={'/pets': {'post': {}}, '/pets/{id}': {'put': {}, 'delete': {}}})


def _install(tmp_path):
    home, work, reports = tmp_path / 'zap', tmp_path / 'wrk', tmp_path / 'reports'
    for directory in (home, work, reports):
        directory.mkdir()
    script = home / 'zap-api-scan.py'
    script.write_text(FAKE_ZAP.format(python=sys.executable, work=str(work)))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return home, work, reports


def _argv(document, *, passive=True):
    return (['zap-api-scan.py', '-t', document, '-f', 'openapi', '-O', ORIGIN] + (['-S'] if passive else [])
            + ['-T', '15', '-I', '-x', 'zap-report.xml', '-r', 'zap-report.html', '--hook=/zap/wrk/secops-zap-hook.py'])


def _run(tmp_path, document_ref, *, fetch=None, writes=False, reachable=True, passive=True, **login):
    home, work, reports = _install(tmp_path)
    fetched = []

    def fake_fetch(url, token=None):
        fetched.append(url)
        tokens.append(token)
        return fetch(url) if callable(fetch) else fetch
    probes, tokens = [], []
    result = runner.run_zap(_argv(document_ref, passive=passive), str(reports / 'report.json'),
                            str(reports / 'html.json'), str(reports / 'visited.json'), work_dir=str(work),
                            zap_home=str(home), reachable=lambda url: probes.append(url) or reachable,
                            environ={'HOME': str(tmp_path / 'home')}, limit_files=(),
                            api_spec_path=str(reports / 'spec.json'), api_writes=writes, api_fetch=fake_fetch,
                            **login)
    _run.tokens = tokens
    return result, work, reports, fetched, probes


# -- the document from an address --------------------------------------------------------------------------------------

def test_a_document_on_the_target_is_fetched_checked_and_handed_to_zap_as_a_file(tmp_path, capfd):
    url = 'https://api.example.com/openapi.json?v=1'
    (rc, _tail, facts), work, reports, fetched, probes = _run(tmp_path, url, fetch=_document())
    assert rc == 2
    assert fetched == [url]
    assert probes == [ORIGIN]                         # reachability asks the target's origin
    argv = (work / 'argv.txt').read_text().split()
    assert argv[argv.index('-t') + 1] == str(work / 'secops-openapi.json')
    assert argv[argv.index('-O') + 1] == ORIGIN and '-S' in argv and '-f' in argv
    assert (work / 'zap-got-document').read_bytes() == _document()
    assert (reports / 'spec.json').read_bytes() == _document()
    assert (reports / 'report.json').exists() and facts['visited_urls_written'] is True
    err = capfd.readouterr()
    assert 'SECOPS_STAGE document' in err.out
    assert 'ZAP API passive scan of api.example.com' in err.err
    assert 'openapi.json' not in err.err and '?v=1' not in err.err     # the host, never the address


def test_an_address_off_the_target_is_refused_before_any_request(tmp_path):
    for url in ('https://other.example.com/openapi.json', 'http://api.example.com/openapi.json',
                'https://api.example.com:8443/openapi.json'):
        (rc, tail, _facts), work, reports, fetched, _ = _run(_fresh(tmp_path), url, fetch=_document())
        assert rc == runner.ZAP_API_DOCUMENT_REFUSED == 79
        assert fetched == []
        assert tail.decode() == runner.ZAP_API_SENTENCES['off_target']
        assert not (work / 'argv.txt').exists()       # ZAP was not started


_COUNTER = [0]


def _fresh(tmp_path):
    _COUNTER[0] += 1
    path = tmp_path / f'run{_COUNTER[0]}'
    path.mkdir()
    return path


def test_no_answer_and_an_unreachable_target(tmp_path):
    (rc, tail, _), work, _, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json', fetch=None)
    assert (rc, tail.decode()) == (79, runner.ZAP_API_SENTENCES['not_fetched'])
    (rc, _tail, _), work, _, fetched, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json',
                                               fetch=_document(), reachable=False)
    assert rc == runner.ZAP_NOT_STARTED and fetched == []


class _Redirect(BaseHTTPRequestHandler):
    def do_GET(self):
        status = {'/denied': 401, '/forbidden': 403, '/down': 503}.get(self.path)
        if status:
            self.send_response(status)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if self.path.startswith('/moved'):
            self.send_response(302)
            self.send_header('Location', 'https://other.example.com/openapi.json')
            self.end_headers()
            return
        body = _document()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_a_401_403_or_redirect_is_refused_and_a_5xx_did_not_answer():
    # DAST-20-E-F2: the same request fails the same way, so it has its own sentence and is not retried; a 5xx is a
    # passing fault and stays "did not answer" (None), which keeps its one retry.
    server = ThreadingHTTPServer(('127.0.0.1', 0), _Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f'http://127.0.0.1:{server.server_address[1]}'
        for path in ('/denied', '/forbidden', '/moved'):
            with pytest.raises(runner.ZapApiDocumentError) as refused:
                runner.zap_api_fetch(f'{base}{path}')
            assert str(refused.value) == runner.ZAP_API_SENTENCES['refused']
        assert runner.zap_api_fetch(f'{base}/down') is None
        assert runner.zap_api_fetch('http://127.0.0.1:1/openapi.json') is None      # nothing listens: no answer
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def test_a_refused_address_is_exit_79_with_its_own_sentence_and_zap_is_not_started(tmp_path):
    def refuse(url):
        raise runner._zap_api_refuse('refused')
    (rc, tail, _), work, _, fetched, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json', fetch=refuse)
    assert (rc, tail.decode()) == (79, runner.ZAP_API_SENTENCES['refused'])
    assert fetched == ['https://api.example.com/openapi.json'] and not (work / 'argv.txt').exists()
    assert not runner.ZAP_API_SENTENCES['refused'].startswith('The API document address did not answer')


def test_the_fetch_takes_a_2xx_body_and_never_follows_a_redirect():
    server = ThreadingHTTPServer(('127.0.0.1', 0), _Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f'http://127.0.0.1:{server.server_address[1]}'
        assert runner.zap_api_fetch(f'{base}/openapi.json') == _document()
        with pytest.raises(runner.ZapApiDocumentError) as refused:
            runner.zap_api_fetch(f'{base}/moved')
        assert str(refused.value) == runner.ZAP_API_SENTENCES['refused']
        assert runner.zap_api_fetch(f'{base}/openapi.json', max_bytes=10) == _document()[:11]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


# -- the document from the ConfigMap ---------------------------------------------------------------------------------

def test_a_configmap_file_is_read_from_its_path_and_a_missing_one_is_refused(tmp_path):
    mount = tmp_path / 'spec'
    mount.mkdir()
    yaml_text = b'openapi: 3.1.0\ninfo: {title: Pets}\nservers:\n  - url: /v1\npaths:\n  /pets:\n    get: {}\n'
    (mount / 'openapi.yaml').write_bytes(yaml_text)
    (rc, _, _), work, reports, fetched, _ = _run(_fresh(tmp_path), str(mount / 'openapi.yaml'))
    assert rc == 2 and fetched == []
    argv = (work / 'argv.txt').read_text().split()
    assert argv[argv.index('-t') + 1] == str(work / 'secops-openapi.yaml')
    assert (reports / 'spec.json').read_bytes() == yaml_text
    (rc, tail, _), *_ = _run(_fresh(tmp_path), str(mount / 'nothing.yaml'))
    assert (rc, tail.decode()) == (79, runner.ZAP_API_SENTENCES['missing'])


def test_a_configmap_volume_symlink_is_read_and_one_leading_out_is_refused(tmp_path):
    # DAST-20-E-F1 (mscan run 4): Kubernetes presents a ConfigMap key as `openapi.yaml -> ..data/openapi.yaml` with
    # `..data -> ..<timestamp>/`; refusing every symlink refused every repository document in a real pod.
    mount = tmp_path / 'secops-dast-spec'
    (mount / '..2026_10_25_21_01_44.1').mkdir(parents=True)
    yaml_text = b'openapi: 3.0.3\ninfo: {title: Pets}\nservers:\n  - url: /v1\npaths:\n  /pets:\n    get: {}\n'
    (mount / '..2026_10_25_21_01_44.1' / 'openapi.yaml').write_bytes(yaml_text)
    os.symlink('..2026_10_25_21_01_44.1', mount / '..data')
    os.symlink('..data/openapi.yaml', mount / 'openapi.yaml')
    (rc, _, _), work, reports, fetched, _ = _run(_fresh(tmp_path), str(mount / 'openapi.yaml'))
    assert rc == 2 and fetched == []
    assert (reports / 'spec.json').read_bytes() == yaml_text
    outside = tmp_path / 'outside.yaml'
    outside.write_bytes(yaml_text)
    os.symlink(str(outside), mount / 'elsewhere.yaml')
    (rc, tail, _), *_ = _run(_fresh(tmp_path), str(mount / 'elsewhere.yaml'))
    assert (rc, tail.decode()) == (79, runner.ZAP_API_SENTENCES['missing'])


# -- the checks ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('document, code', [
    (_document(servers=[{'url': 'https://evil.example.com/v1'}]), 'servers'),
    (_document(servers=[{'url': 'https://api.example.com:8443/'}]), 'servers'),
    (_document(servers=[{'url': 'http://api.example.com/'}]), 'servers'),
    (_document(servers=[{'url': '{scheme}://{host}/', 'variables': {'host': {'default': 'evil.example.com'},
                                                                   'scheme': {'default': 'https'}}}]), 'servers'),
    (_document(servers=[{'url': 'https://{tenant}.example.com/'}]), 'servers'),
    (_document(paths={'/pets': {'servers': [{'url': 'https://evil.example.com'}], 'get': {}}}), 'servers'),
    (_document(paths={'/pets': {'get': {'servers': [{'url': '//evil.example.com/'}]}}}), 'servers'),
    (json.dumps({'swagger': '2.0', 'host': 'evil.example.com', 'paths': {'/a': {'get': {}}}}).encode(), 'servers'),
    (json.dumps({'swagger': '2.0', 'schemes': ['http'], 'paths': {'/a': {'get': {}}}}).encode(), 'servers'),
    (_document(paths={'/pets': {'$ref': 'https://evil.example.com/paths.yaml'}}), 'external_ref'),
    (_document(components={'schemas': {'Pet': {'$ref': 'pet.yaml'}}}), 'external_ref'),
    (json.dumps({'swagger': '1.2', 'paths': {}}).encode(), 'not_openapi'),
    (json.dumps({'openapi': '4.0', 'paths': {'/a': {'get': {}}}}).encode(), 'not_openapi'),
    (json.dumps([1, 2]).encode(), 'not_openapi'),
    (_document(paths={}), 'no_operations'),
    (ONLY_WRITES_DOCUMENT, 'nothing_to_scan'),
    (b'openapi: 3.0.0\npaths: &p {}\nother: *p\n', 'unreadable'),
    (b'openapi: 3.0.0\npaths: {/a: {get: {}}}\n---\nopenapi: 3.0.0\n', 'one_document'),
    (b'{"openapi": "3.0.0", ' + b' ' * (runner.ZAP_API_DOCUMENT_MAX_BYTES) + b'"paths": {}}', 'too_large'),
    (b'\xff\xfe not utf-8', 'unreadable'),
])
def test_a_refused_document_is_exit_79_and_zap_is_not_started(tmp_path, document, code):
    (rc, tail, facts), work, reports, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json',
                                                  fetch=document)
    assert rc == 79
    assert tail.decode() == runner.ZAP_API_SENTENCES[code]
    assert not (work / 'argv.txt').exists() and not (reports / 'spec.json').exists()


# -- a passive scan sends reads only (DAST-20-E follow-up) ------------------------------------------------------------

def _stripped(work):
    return json.loads((work / 'zap-got-document').read_text())


def test_a_passive_scan_strips_the_writes_keeps_the_gets_and_logs_the_counts(tmp_path, capfd):
    (rc, _, facts), work, reports, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json',
                                               fetch=WRITES_DOCUMENT)
    assert rc == 2 and facts['visited_urls_written'] is True
    document = _stripped(work)
    assert document['paths'] == {'/pets': {'get': {}}}          # POST gone; /pets/{id} had only a DELETE
    assert document['servers'] == [{'url': 'https://api.example.com/v1'}] and document['openapi'] == '3.0.3'
    argv = (work / 'argv.txt').read_text().split()
    assert argv[argv.index('-t') + 1] == str(work / 'secops-openapi.json') and '-S' in argv
    assert (reports / 'spec.json').read_bytes() == WRITES_DOCUMENT      # the routing source is the document as it was
    err = capfd.readouterr().err
    assert 'API document operations kept 1, removed 2' in err
    assert '/pets' not in err and 'openapi.json' not in err             # counts, no paths


def test_a_document_with_only_reads_reaches_zap_byte_for_byte_and_says_nothing_was_removed(tmp_path, capfd):
    (rc, *_), work, _, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json', fetch=_document())
    assert rc == 2
    assert (work / 'zap-got-document').read_bytes() == _document()
    assert 'operations kept 2, removed 0' in capfd.readouterr().err


def test_a_yaml_document_is_stripped_into_a_json_copy_and_keeps_its_parameters(tmp_path):
    text = (b'openapi: 3.1.0\ninfo: {title: Pets}\nservers: [{url: /v1}]\npaths:\n  /pets:\n    parameters: [{name: q}]\n'
            b'    get: {}\n    patch: {}\n  /other:\n    parameters: [{name: x}]\n    trace: {}\n    options: {}\n'
            b'webhooks:\n  hook: {post: {}}\ncomponents:\n  pathItems:\n    Shared: {get: {}, put: {}}\n')
    (rc, *_), work, reports, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.yaml', fetch=text)
    assert rc == 2
    argv = (work / 'argv.txt').read_text().split()
    assert argv[argv.index('-t') + 1] == str(work / 'secops-openapi.json')
    document = _stripped(work)
    assert document['paths'] == {'/pets': {'parameters': [{'name': 'q'}], 'get': {}},
                                 '/other': {'parameters': [{'name': 'x'}], 'options': {}}}
    assert 'webhooks' not in document
    assert document['components']['pathItems'] == {'Shared': {'get': {}}}
    assert (reports / 'spec.json').read_bytes() == text


def test_a_document_of_writes_only_scans_nothing_and_says_so(tmp_path, capfd):
    (rc, tail, facts), work, reports, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json',
                                                  fetch=ONLY_WRITES_DOCUMENT)
    assert rc == runner.ZAP_API_DOCUMENT_REFUSED == 79
    assert tail.decode() == runner.ZAP_API_SENTENCES['nothing_to_scan']
    assert not (work / 'argv.txt').exists() and not (reports / 'spec.json').exists()      # ZAP was not started
    assert 'operations kept 0, removed 3' in capfd.readouterr().err
    assert facts['visited_urls_written'] is False


def test_active_mode_keeps_the_document_whole(tmp_path, capfd):
    (rc, *_), work, reports, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json',
                                         fetch=WRITES_DOCUMENT, writes=True, passive=False)
    assert rc == 2
    assert '-S' not in (work / 'argv.txt').read_text().split()
    assert (work / 'zap-got-document').read_bytes() == WRITES_DOCUMENT
    assert (reports / 'spec.json').read_bytes() == WRITES_DOCUMENT
    assert 'operations kept 3, removed 0' in capfd.readouterr().err


def test_api_writes_in_passive_mode_keeps_the_document_whole_too(tmp_path):
    (rc, *_), work, _, _, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json',
                                   fetch=ONLY_WRITES_DOCUMENT, writes=True)
    assert rc == 2
    assert '-S' in (work / 'argv.txt').read_text().split()
    assert (work / 'zap-got-document').read_bytes() == ONLY_WRITES_DOCUMENT


# -- the scan login's token on the document fetch ---------------------------------------------------------------------

TOKEN = 'tok.abc-123'


def _login(tmp_path):
    directory = tmp_path / 'login'
    directory.mkdir()
    for name, value in {'kind': 'client_credentials', 'token_url': 'https://idp.example.com/token',
                        'client_id': 'scanner', 'secret': 's3cret'}.items():
        (directory / name).write_text(value)
    grants = []

    def grant(url, form):
        grants.append(url)
        return 200, json.dumps({'access_token': TOKEN, 'expires_in': 300}).encode()
    # A stand-in for the ZAP process: the hook (and its own grant) never runs, so the grants are the login step's.
    return {'login_dir': str(directory), 'grant': grant, 'process': lambda command: (0, b'')}, grants


def test_the_scan_token_goes_with_an_address_document_of_a_scan_with_a_login(tmp_path):
    login, grants = _login(_fresh(tmp_path))
    (rc, *_), work, _, fetched, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json', fetch=_document(),
                                         **login)
    assert rc == runner.ZAP_FAILED               # the stand-in ZAP wrote no report; the document was fetched and passed
    assert fetched == ['https://api.example.com/openapi.json'] and _run.tokens == [TOKEN]
    assert (work / 'secops-openapi.json').read_bytes() == _document()
    assert len(grants) == 1                      # the login step's grant is the token the fetch used


def test_without_a_login_the_document_is_fetched_without_a_token(tmp_path):
    (rc, *_), _, _, fetched, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json', fetch=_document())
    assert rc == 2 and fetched and _run.tokens == [None]


def test_the_token_never_goes_to_an_address_off_the_target(tmp_path):
    login, _ = _login(_fresh(tmp_path))
    for url in ('https://other.example.com/openapi.json', 'http://api.example.com/openapi.json',
                'https://api.example.com:8443/openapi.json'):
        (rc, tail, _), _, _, fetched, _ = _run(_fresh(tmp_path), url, fetch=_document(), **login)
        assert rc == 79 and tail.decode() == runner.ZAP_API_SENTENCES['off_target']
        assert fetched == [] and _run.tokens == []                   # no request, so no token anywhere


def test_a_repository_document_needs_no_fetch_and_no_token(tmp_path):
    login, _ = _login(_fresh(tmp_path))
    mount = tmp_path / 'spec'
    mount.mkdir()
    (mount / 'openapi.json').write_bytes(_document())
    (rc, *_), _, _, fetched, _ = _run(_fresh(tmp_path), str(mount / 'openapi.json'), **login)
    assert rc == runner.ZAP_FAILED and fetched == [] and _run.tokens == []


def test_a_refused_login_stops_before_the_document_is_fetched(tmp_path):
    login, _ = _login(_fresh(tmp_path))
    login['grant'] = lambda url, form: (401, b'{}')
    (rc, *_), _, _, fetched, _ = _run(_fresh(tmp_path), 'https://api.example.com/openapi.json', fetch=_document(),
                                      **login)
    assert rc == runner.ZAP_NOT_STARTED and fetched == []


def test_the_fetch_sends_the_bearer_header_only_with_a_token_and_a_redirect_still_is_not_followed():
    seen = []

    class Handler(_Redirect):
        def do_GET(self):
            seen.append((self.path, self.headers.get('Authorization')))
            super().do_GET()
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f'http://127.0.0.1:{server.server_address[1]}'
        assert runner.zap_api_fetch(f'{base}/openapi.json') == _document()
        assert runner.zap_api_fetch(f'{base}/openapi.json', token=TOKEN) == _document()
        with pytest.raises(runner.ZapApiDocumentError):
            runner.zap_api_fetch(f'{base}/moved', token=TOKEN)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    assert seen == [('/openapi.json', None), ('/openapi.json', 'Bearer ' + TOKEN), ('/moved', 'Bearer ' + TOKEN)]


def test_relative_and_matching_servers_and_swagger_2_on_the_target_are_accepted():
    for document in (_document(servers=[{'url': '/v1'}]), _document(servers=[{'url': 'https://API.example.com:443/'}]),
                     _document(servers=[{'url': 'https://{env}.example.com/', 'variables': {'env': {'default': 'api'}}}]),
                     json.dumps({'swagger': '2.0', 'host': 'api.example.com', 'schemes': ['https', 'http'],
                                 'basePath': '/v1', 'paths': {'/a': {'get': {}}}}).encode(),
                     _document(components={'schemas': {'Pet': {'type': 'object'}}},
                               paths={'/pets': {'get': {'responses': {'200': {'$ref': '#/components/x'}}}}})):
        assert runner.zap_api_document_check(document, ORIGIN) == 'json'


def test_stale_documents_of_an_earlier_attempt_are_removed(tmp_path):
    base = _fresh(tmp_path)
    home, work, reports = _install(base)
    (work / 'secops-openapi.yaml').write_text('stale')
    runner.run_zap(_argv('https://api.example.com/openapi.json'), str(reports / 'report.json'), work_dir=str(work),
                   zap_home=str(home), reachable=lambda url: True, environ={'HOME': str(base / 'home')},
                   limit_files=(), api_fetch=lambda url, token=None: _document())
    assert not (work / 'secops-openapi.yaml').exists()
    assert (work / 'secops-openapi.json').exists()


# -- run-scanner's metadata -------------------------------------------------------------------------------------------

def test_run_scanner_writes_exit_79_and_no_version(tmp_path, monkeypatch):
    reports = tmp_path / 'reports'
    reports.mkdir()
    monkeypatch.setattr(runner, 'run_zap', lambda *a, **k: (79, runner.ZAP_API_SENTENCES['servers'].encode(),
                                                            {'visited_urls_written': False, 'target_host': 'h'}))
    argv = ['--scanner', 'ZAP', '--report-kind', 'zap_report', '--report', str(reports / 'r.json'),
            '--exit-file', str(reports / 'r.exit'), '--meta-file', str(reports / 'meta.json'), '--attempt', '1',
            f'--zap-api-spec={reports / "spec.json"}', '--zap-api-writes', '--'] + _argv('https://api.example.com/x')
    assert runner.run_scanner(argv) == 0
    assert (reports / 'r.exit').read_text() == '79'
    meta = json.loads((reports / 'meta.json').read_text())
    assert meta['scanner_version'] == 'unknown'
    assert 'servers are not the target' in meta['error_tail']


# -- parity with the application -------------------------------------------------------------------------------------

PARITY = [
    _document(), _document(servers=[{'url': '/v1'}]), WRITES_DOCUMENT,
    _document(servers=[{'url': 'https://evil.example.com/v1'}]),
    _document(paths={'/pets': {'get': {'servers': [{'url': '//evil.example.com/'}]}}}),
    _document(paths={'/pets': {'$ref': 'https://evil.example.com/paths.yaml'}}),
    json.dumps({'swagger': '2.0', 'host': 'api.example.com', 'paths': {'/a': {'get': {}}}}).encode(),
    json.dumps({'swagger': '2.0', 'host': 'evil.example.com', 'paths': {'/a': {'get': {}}}}).encode(),
    json.dumps({'openapi': '4.0', 'paths': {'/a': {'get': {}}}}).encode(), _document(paths={}),
    b'openapi: 3.0.0\nservers: [{url: "https://api.example.com"}]\npaths: {/a: {get: {}}}\n',
    b'openapi: 3.0.0\npaths: &p {}\nother: *p\n',
]


@pytest.mark.parametrize('document', PARITY)
def test_the_runner_and_the_application_agree(document):
    """The same documents pass, and the same method rule counts the same operations as reads and as writes."""
    from services import dast_api_spec
    try:
        facts = dast_api_spec.check_document(document, ORIGIN + '/')
        app_says = (facts.format, facts.read_operations, facts.write_operations)
    except dast_api_spec.DastApiSpecError:
        app_says = None
    try:
        _document_object, fmt, reads, writes = runner.zap_api_inspect(document, ORIGIN)
        runner_says = (fmt, reads, writes)
    except runner.ZapApiDocumentError:
        runner_says = None
    assert app_says == runner_says


@pytest.mark.parametrize('document', [WRITES_DOCUMENT, ONLY_WRITES_DOCUMENT, _document()])
def test_what_the_runner_strips_is_what_the_application_counts_as_writes(document):
    from services import dast_api_spec
    facts = dast_api_spec.check_document(document, ORIGIN + '/')
    parsed = runner.zap_api_inspect(document, ORIGIN)[0]
    assert runner.zap_api_strip_writes(parsed) == (facts.read_operations, facts.write_operations)
    assert dast_api_spec.READ_METHODS == runner.ZAP_API_READ_METHODS
    assert dast_api_spec.OPERATION_METHODS == runner.ZAP_API_OPERATION_METHODS


def test_the_runner_sentences_are_the_applications_msgids():
    from services import dast_api_spec
    assert runner.ZAP_API_SENTENCES['servers'] == dast_api_spec.SERVERS_REFUSED
    assert runner.ZAP_API_SENTENCES['nothing_to_scan'] == dast_api_spec.NOTHING_TO_SCAN
    assert runner.ZAP_API_SENTENCES['external_ref'] == dast_api_spec.EXTERNAL_REF
    assert runner.ZAP_API_SENTENCES['not_openapi'] == dast_api_spec.NOT_OPENAPI
    assert runner.ZAP_API_SENTENCES['no_operations'] == dast_api_spec.NO_OPERATIONS
    assert runner.ZAP_API_SENTENCES['refused'] == dast_api_spec.ADDRESS_REFUSED
    assert runner.ZAP_API_SENTENCES['too_large'] == dast_api_spec.TOO_LARGE % {
        'kib': dast_api_spec.DOCUMENT_MAX_BYTES // 1024}
    assert runner.ZAP_API_DOCUMENT_MAX_BYTES == dast_api_spec.DOCUMENT_MAX_BYTES


@pytest.mark.parametrize('key', ['not_openapi', 'too_large', 'one_document', 'external_ref', 'too_big_tree', 'servers',
                                 'no_operations', 'nothing_to_scan', 'refused'])
def test_a_refusal_cut_to_the_runner_tail_is_shown_whole_and_translatable(key):
    # DAST-20-E-F1 (mscan run 2b): the runner's last output keeps 300 characters, and NOTHING_TO_SCAN has 320, so the
    # scan page showed "he API document changes data, ...". The application maps the tail back to its whole msgid.
    from services import dast_api_spec
    sentence = runner.ZAP_API_SENTENCES[key]
    found = dast_api_spec.runner_refusal(runner.error_tail(sentence.encode()))
    assert found is not None and str(found) == sentence
    assert dast_api_spec.runner_refusal('Read timed out.') is None
    assert dast_api_spec.runner_refusal(runner.ZAP_API_SENTENCES['not_fetched']) is None   # keeps its retry text
