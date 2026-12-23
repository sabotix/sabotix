"""MS-07-F1: a sibling stub must not shadow a real artifact coordinate in the build sandbox.

Plan: internal plan MANUAL-SCAN-07 (option 2). Maven prefers what is in the local repository to what
the registry has, so a repository that declares one of its own modules under a real library's coordinates
(`org.apache.logging.log4j:log4j-core:2.14.1`) kept the real jar out of the scan. Before it writes a stub the sandbox now
asks the profile's registry (and only that address) whether it serves the coordinate:
- served: no stub, `shadowed_by_registry` in resolve.json `stub_notes`, the real artifact resolves and is scanned;
- not served: the stub, as before;
- no answer (timeout, 5xx, ...): the stub, as before, and `stub_probe_failed`;
- more requests than MAX_STUB_PROBES would need: the rest get no stub and `stub_probe_limit`.
MS-07-F1-F (R4): a HEAD that answers 404 is confirmed with one GET before the stub is written (some proxies answer a HEAD with
404 for what they serve); the GET counts against MAX_STUB_PROBES and the same time, a GET 200 is "served", a GET 404 is the
stub as before, a GET that times out or answers 5xx is `stub_probe_failed`. (R6) lives in the page tests at the end.
The `stub_path()` check runs before any request. The credential goes to the registry only, in the one header Maven uses, and
into no log, file or page.

No Docker, no Kubernetes and no real registry: a fake registry on the loopback address answers the sandbox, and the application
side runs against the test database like the other manual scan page tests.
"""
import base64
import http.server
import json
import socket
import threading
import time

import pytest

from services.scan_diagnostics_service import build_resolution_summary
from tests.manual_scan_test_utils import FakeGitLabService, FakeK8sTransport, ManualScanTestBase
from tests.test_manual_scan_07_build_sandbox_manifest import BUILD_IMAGE
from tests.test_manual_scan_07_sandbox_entrypoint import POM, check_schema, run_sandbox, sandbox
from tests.test_review_ms07_app_side import CREDENTIAL

SECRET = 'tok-test-secret-1'
LOG4J = ('org.apache.logging.log4j', 'log4j-core', '2.14.1')
LOG4J_POM = '/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom'
COORDINATE_POM = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
                  '<groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version>{extra}'
                  '</project>')


# ---------------------------------------------------------------------------------------------------------------------
# A registry on the loopback address

class FakeRegistry:
    """Answers HEAD and GET for the pom paths in `served` with 200 and everything else with 404, unless `status` (every
    request), `head_status` (HEAD only) or `get_status` (GET only) says otherwise. `redirect` answers every request with a 301 to that address.
    Records each request: method, path, headers and body."""

    def __init__(self, served=(), status=None, head_status=None, redirect=None, get_status=None):
        self.served, self.status, self.head_status, self.redirect = set(served), status, head_status, redirect
        self.get_status = get_status
        self.requests = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self):
                length = int(self.headers.get('Content-Length') or 0)
                owner.requests.append({'method': self.command, 'path': self.path, 'headers': dict(self.headers.items()),
                                       'body': self.rfile.read(length) if length else b''})
                if owner.redirect:
                    self.send_response(301)
                    self.send_header('Location', owner.redirect)
                elif self.command == 'HEAD' and owner.head_status:
                    self.send_response(owner.head_status)
                elif self.command == 'GET' and owner.get_status:
                    self.send_response(owner.get_status)
                elif owner.status:
                    self.send_response(owner.status)
                else:
                    self.send_response(200 if self.path in owner.served else 404)
                self.send_header('Content-Length', '0')
                self.end_headers()

            do_HEAD = do_GET = answer

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def paths(self):
        return [r['path'] for r in self.requests]


@pytest.fixture
def registry_factory():
    made = []

    def make(**kwargs):
        made.append(FakeRegistry(**kwargs))
        return made[-1]
    yield make
    for registry in made:
        registry.close()


def closed_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def reactor(*children, root_extra=''):
    """A pom-packaged root listing `children` ((group, artifact, version) each), and one pom per child."""
    modules = ''.join(f'<module>{artifact}</module>' for _, artifact, _ in children)
    files = {'pom.xml': POM.format(name='root', extra=f'<packaging>pom</packaging><modules>{modules}</modules>{root_extra}')}
    for group, artifact, version in children:
        files[f'{artifact}/pom.xml'] = COORDINATE_POM.format(group=group, artifact=artifact, version=version, extra='')
    return files


def run_against(tmp_path, registry, files, **kwargs):
    return run_sandbox(tmp_path, files, mirror=registry.url, extra=['--allow-loopback-http', *kwargs.pop('extra', [])],
                       **kwargs)


def stub_dirs(result):
    m2 = result.build / 'm2'
    return sorted(p.relative_to(m2).as_posix() for p in m2.rglob('*.pom'))


# ---------------------------------------------------------------------------------------------------------------------
# registry_serves: one request, status line only

@pytest.mark.parametrize('kwargs, expected', [
    ({'served': {'/g/a/1/a-1.pom'}}, 'served'),
    ({}, 'head_absent'),                                  # a HEAD 404 is not final: the caller confirms it with a GET
    ({'status': 410}, 'absent'),
    ({'status': 503}, 'unknown'),
    ({'status': 500}, 'unknown'),
    ({'status': 401}, 'unknown'),
    ({'status': 403}, 'unknown'),
    ({'status': 302}, 'unknown'),
])
def test_the_registrys_status_line_is_the_whole_answer(registry_factory, kwargs, expected):
    registry = registry_factory(**kwargs)
    assert sandbox.registry_serves(registry.url, None, 'g', 'a', '1', 5) == expected
    assert [r['method'] for r in registry.requests] == ['HEAD']
    assert registry.paths() == ['/g/a/1/a-1.pom']


@pytest.mark.parametrize('kwargs, expected', [
    ({'served': {'/g/a/1/a-1.pom'}}, 'served'),
    ({}, 'absent'),
    ({'status': 410}, 'absent'),
    ({'status': 503}, 'unknown'),
    ({'status': 403}, 'unknown'),
    ({'status': 302}, 'unknown'),
])
def test_the_confirming_get_is_one_request_and_its_status_line_is_the_answer(registry_factory, kwargs, expected):
    registry = registry_factory(**kwargs)
    assert sandbox.registry_serves(registry.url, None, 'g', 'a', '1', 5, method='GET') == expected
    assert [r['method'] for r in registry.requests] == ['GET']
    assert registry.paths() == ['/g/a/1/a-1.pom']


def test_a_get_that_never_answers_is_bounded_by_its_timeout_and_does_not_answer():
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    began = time.monotonic()
    answer = sandbox.registry_serves(f'http://127.0.0.1:{listener.getsockname()[1]}', None, 'g', 'a', '1', 1, method='GET')
    elapsed = time.monotonic() - began
    listener.close()
    assert answer == 'unknown' and elapsed < 3


def test_a_get_is_closed_after_its_status_line_and_reads_no_body():
    """The registry announces a body far larger than what is read; the answer must not wait for it."""
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    released = threading.Event()

    def serve():
        connection, _ = listener.accept()
        try:
            connection.recv(65536)
            connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\nxxxx')
            released.wait(5)
        except OSError:
            pass
        finally:
            connection.close()
    threading.Thread(target=serve, daemon=True).start()
    began = time.monotonic()
    answer = sandbox.registry_serves(f'http://127.0.0.1:{listener.getsockname()[1]}', None, 'g', 'a', '1', 5, method='GET')
    elapsed = time.monotonic() - began
    released.set()
    listener.close()
    assert answer == 'served' and elapsed < 2


def test_a_head_that_is_not_done_and_whose_get_says_404_is_absent_not_head_absent(registry_factory):
    registry = registry_factory(head_status=405)
    assert sandbox.registry_serves(registry.url, None, 'g', 'a', '1', 5) == 'absent'
    assert [r['method'] for r in registry.requests] == ['HEAD', 'GET']


def test_the_confirming_get_carries_the_credential_header_to_the_registry_only(registry_factory):
    registry = registry_factory()
    credential = sandbox.Credential('bearer', 'Authorization', None, SECRET)
    sandbox.registry_serves(registry.url, credential, 'g', 'a', '1', 5, method='GET')
    assert registry.requests[0]['headers']['Authorization'] == f'Bearer {SECRET}'
    assert registry.requests[0]['body'] == b''


def test_a_registry_that_does_not_do_head_is_asked_with_get(registry_factory):
    registry = registry_factory(served={'/g/a/1/a-1.pom'}, head_status=405)
    assert sandbox.registry_serves(registry.url, None, 'g', 'a', '1', 5) == 'served'
    assert [r['method'] for r in registry.requests] == ['HEAD', 'GET']


def test_the_path_follows_the_mirrors_own_path_and_a_snapshot_asks_for_its_version_metadata(registry_factory):
    registry = registry_factory()
    sandbox.registry_serves(registry.url + '/repository/maven-public/', None, 'org.example.sub', 'lib', '2.0', 5)
    sandbox.registry_serves(registry.url, None, 'org.example', 'lib', '3.0-SNAPSHOT', 5)
    assert registry.paths() == ['/repository/maven-public/org/example/sub/lib/2.0/lib-2.0.pom',
                                '/org/example/lib/3.0-SNAPSHOT/maven-metadata.xml']


def test_a_registry_that_redirects_is_not_followed_and_does_not_answer(registry_factory):
    elsewhere = registry_factory(served={'/g/a/1/a-1.pom'})
    registry = registry_factory(redirect=elsewhere.url + '/g/a/1/a-1.pom')
    credential = sandbox.Credential('bearer', 'Authorization', None, SECRET)
    assert sandbox.registry_serves(registry.url, credential, 'g', 'a', '1', 5) == 'unknown'
    assert elsewhere.requests == []                # the credential never goes to a second address


def test_a_registry_that_is_not_there_does_not_answer():
    assert sandbox.registry_serves(f'http://127.0.0.1:{closed_port()}', None, 'g', 'a', '1', 2) == 'unknown'


@pytest.mark.parametrize('auth_type, header, expected', [
    ('bearer', None, ('Authorization', f'Bearer {SECRET}')),
    ('header', 'X-Registry-Key', ('X-Registry-Key', SECRET)),
    ('basic', None, ('Authorization', 'Basic ' + base64.b64encode(f'ci-reader:{SECRET}'.encode()).decode())),
])
def test_the_credential_travels_in_the_header_maven_uses_and_nowhere_else(registry_factory, auth_type, header, expected):
    registry = registry_factory()
    username = 'ci-reader' if auth_type == 'basic' else None
    credential = sandbox.Credential(auth_type, header or 'Authorization', username, SECRET)
    sandbox.registry_serves(registry.url, credential, 'g', 'a', '1', 5)
    request = registry.requests[0]
    assert request['headers'][expected[0]] == expected[1]
    assert request['body'] == b'' and SECRET not in request['path']


# ---------------------------------------------------------------------------------------------------------------------
# plan_sibling_stubs

def make_stubs(tmp_path, *coordinates):
    stubs = []
    for index, (group, artifact, version) in enumerate(coordinates):
        directory = tmp_path / 'src' / f'm{index}'
        directory.mkdir(parents=True, exist_ok=True)
        pom = directory / 'pom.xml'
        pom.write_text(COORDINATE_POM.format(group=group, artifact=artifact, version=version, extra=''))
        stubs.append((group, artifact, version, 'jar', str(pom)))
    return stubs


def test_a_served_coordinate_gets_no_stub_and_a_note_the_others_get_their_stub(tmp_path):
    stubs = make_stubs(tmp_path, LOG4J, ('g', 'own', '1'))
    asked = []

    def probe(group, artifact, version):
        asked.append((group, artifact, version))
        return 'served' if (group, artifact, version) == LOG4J else 'absent'
    write, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs, probe)
    assert [s[:3] for s in write] == [('g', 'own', '1')]
    assert notes == [{'path': 'm0', 'coordinate': 'org.apache.logging.log4j:log4j-core:2.14.1',
                      'code': 'shadowed_by_registry'}]
    assert asked == [LOG4J, ('g', 'own', '1')]            # one request per stub


def test_a_registry_that_does_not_answer_leaves_the_stub_as_before_and_says_so(tmp_path):
    stubs = make_stubs(tmp_path, ('g', 'a', '1'), ('g', 'b', '1'))
    write, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs,
                                              lambda *coordinate: 'unknown')
    assert write == stubs
    assert [n['code'] for n in notes] == ['stub_probe_failed', 'stub_probe_failed']


def test_an_answer_the_function_does_not_know_is_no_answer(tmp_path):
    stubs = make_stubs(tmp_path, ('g', 'a', '1'))
    write, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs, lambda *c: None)
    assert write == stubs and [n['code'] for n in notes] == ['stub_probe_failed']


def test_beyond_the_limit_nothing_is_asked_no_stub_is_written_and_the_note_says_so(tmp_path):
    stubs = make_stubs(tmp_path, *[('g', f'a{i}', '1') for i in range(5)])
    asked = []

    def probe(*coordinate):
        asked.append(coordinate)
        return 'absent'
    write, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs, probe, limit=3)
    assert len(asked) == 3 and [s[1] for s in write] == ['a0', 'a1', 'a2']
    assert [(n['coordinate'], n['code']) for n in notes] == [('g:a3:1', 'stub_probe_limit'), ('g:a4:1', 'stub_probe_limit')]


def plan_with_confirm(tmp_path, stubs, head, get, **kwargs):
    asked = []

    def probe(*coordinate):
        asked.append(('HEAD', coordinate[1]))
        return head(coordinate)

    def confirm(*coordinate):
        asked.append(('GET', coordinate[1]))
        return get(coordinate)
    write, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs, probe,
                                              confirm=confirm, **kwargs)
    return write, notes, asked


def test_a_head_404_is_confirmed_with_one_get_before_the_stub_is_written(tmp_path):
    stubs = make_stubs(tmp_path, ('g', 'own', '1'), ('g', 'served', '1'))
    write, notes, asked = plan_with_confirm(tmp_path, stubs, lambda c: sandbox.HEAD_ABSENT,
                                            lambda c: 'served' if c[1] == 'served' else 'absent')
    assert [s[1] for s in write] == ['own']                       # GET 404: the stub, as before, no note
    assert [(n['coordinate'], n['code']) for n in notes] == [('g:served:1', 'shadowed_by_registry')]
    assert asked == [('HEAD', 'own'), ('GET', 'own'), ('HEAD', 'served'), ('GET', 'served')]


def test_a_coordinate_the_head_serves_or_cannot_answer_gets_no_get(tmp_path):
    stubs = make_stubs(tmp_path, ('g', 'a', '1'), ('g', 'b', '1'), ('g', 'c', '1'))
    answers = {'a': 'served', 'b': 'unknown', 'c': 'absent'}
    write, notes, asked = plan_with_confirm(tmp_path, stubs, lambda c: answers[c[1]], lambda c: 'served')
    assert [a[0] for a in asked] == ['HEAD', 'HEAD', 'HEAD']
    assert [s[1] for s in write] == ['b', 'c']
    assert sorted((n['coordinate'], n['code']) for n in notes) == [('g:a:1', 'shadowed_by_registry'),
                                                                   ('g:b:1', 'stub_probe_failed')]


@pytest.mark.parametrize('get_answer, written, code', [
    ('served', False, 'shadowed_by_registry'),
    ('absent', True, None),
    ('unknown', True, 'stub_probe_failed'),                          # a GET that times out or answers 5xx
    (sandbox.PROBE_BUDGET_SPENT, False, 'stub_probe_limit'),         # the time ran out before the GET: unchecked, no stub
])
def test_the_confirming_gets_answer_is_read_like_the_heads(tmp_path, get_answer, written, code):
    stubs = make_stubs(tmp_path, ('g', 'a', '1'))
    write, notes, _ = plan_with_confirm(tmp_path, stubs, lambda c: sandbox.HEAD_ABSENT, lambda c: get_answer)
    assert bool(write) is written
    assert [n['code'] for n in notes] == ([code] if code else [])


def test_the_get_counts_against_the_limit_and_a_head_404_with_no_request_left_gets_no_stub(tmp_path):
    stubs = make_stubs(tmp_path, *[('g', f'a{i}', '1') for i in range(5)])
    write, notes, asked = plan_with_confirm(tmp_path, stubs, lambda c: sandbox.HEAD_ABSENT, lambda c: 'absent', limit=3)
    assert len(asked) == 3 and asked == [('HEAD', 'a0'), ('GET', 'a0'), ('HEAD', 'a1')]
    assert [s[1] for s in write] == ['a0']
    assert [(n['coordinate'], n['code']) for n in notes] == [(f'g:a{i}:1', 'stub_probe_limit') for i in range(1, 5)]


def test_a_head_404_without_a_confirm_is_read_as_absent(tmp_path):
    stubs = make_stubs(tmp_path, ('g', 'a', '1'))
    write, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs,
                                              lambda *c: sandbox.HEAD_ABSENT)
    assert write == stubs and notes == []


def test_the_limit_is_a_code_constant_not_a_setting():
    assert isinstance(sandbox.MAX_STUB_PROBES, int) and sandbox.MAX_STUB_PROBES == 200
    # Rush review: the time grew with the requests (two per absent sibling), 1.2 s a request as at 100 and 120 s.
    assert sandbox.STUB_PROBE_TOTAL_SECONDS == 240
    assert sandbox.STUB_PROBE_TOTAL_SECONDS / sandbox.MAX_STUB_PROBES >= 120 / 100
    assert sandbox.build_parser().parse_args(['--source', 's', '--out', 'o', '--meta', 'm', '--timeout', '9']) \
        and not any('probe' in action.dest for action in sandbox.build_parser()._actions)


def test_the_path_gate_runs_before_any_request(tmp_path):
    """MS07-03: a coordinate that would leave the local repository (here through a symbolic link the build left in it) is
    skipped before the registry is asked about it."""
    repository = tmp_path / 'm2'
    outside = tmp_path / 'outside'
    repository.mkdir()
    outside.mkdir()
    (repository / 'org').symlink_to(outside)
    stubs = make_stubs(tmp_path, ('org', 'lib', '1.0'), ('g', 'ok', '1'))
    asked = []

    def probe(*coordinate):
        asked.append(coordinate)
        return 'absent'
    write, notes = sandbox.plan_sibling_stubs(str(repository), str(tmp_path / 'src'), stubs, probe)
    assert asked == [('g', 'ok', '1')]
    assert [s[1] for s in write] == ['ok'] and notes == []


def test_notes_are_bounded_and_the_ones_that_matter_come_first(tmp_path):
    count = sandbox.MAX_STUB_NOTES + 5
    stubs = make_stubs(tmp_path, *[('g', f'a{i:04d}', '1') for i in range(count)])
    answers = iter(['unknown'] * (count - 1) + ['served'])
    _, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs, lambda *c: next(answers),
                                          limit=count)
    assert len(notes) == sandbox.MAX_STUB_NOTES
    assert notes[0]['code'] == 'shadowed_by_registry'


# ---------------------------------------------------------------------------------------------------------------------
# A whole run

def test_a_run_writes_no_stub_for_a_coordinate_the_registry_serves_and_records_it(tmp_path, registry_factory):
    registry = registry_factory(served={LOG4J_POM})
    files = reactor(LOG4J, ('g', 'own', '1'))
    result = run_against(tmp_path, registry, files)
    assert result.returncode == 0
    check_schema(result.meta)
    assert result.meta['stub_notes'] == [{'path': 'log4j-core', 'coordinate': 'org.apache.logging.log4j:log4j-core:2.14.1',
                                          'code': 'shadowed_by_registry'}]
    assert stub_dirs(result) == ['g/own/1/own-1.pom', 'g/root/1/root-1.pom']       # the shadowed coordinate has none
    assert not (result.build / 'm2' / 'org').exists()
    # the served coordinate costs one HEAD; the two the registry does not serve a HEAD and the confirming GET each (R4)
    assert sorted((r['method'], r['path']) for r in registry.requests) == sorted(
        [('HEAD', LOG4J_POM), ('HEAD', '/g/own/1/own-1.pom'), ('GET', '/g/own/1/own-1.pom'),
         ('HEAD', '/g/root/1/root-1.pom'), ('GET', '/g/root/1/root-1.pom')])
    assert result.modules()[('.', 'maven')]['status'] == 'resolved'
    assert 'shadowed_by_registry' in result.stderr


def test_a_proxy_that_answers_a_head_with_404_for_what_it_serves_is_asked_again_with_a_get(tmp_path, registry_factory):
    """R4: the HEAD says 404 for every coordinate, the GET serves log4j-core: no stub for it, the other two as before."""
    registry = registry_factory(served={LOG4J_POM}, head_status=404)
    result = run_against(tmp_path, registry, reactor(LOG4J, ('g', 'own', '1')))
    assert result.returncode == 0
    check_schema(result.meta)
    assert result.meta['stub_notes'] == [{'path': 'log4j-core', 'coordinate': 'org.apache.logging.log4j:log4j-core:2.14.1',
                                          'code': 'shadowed_by_registry'}]
    assert stub_dirs(result) == ['g/own/1/own-1.pom', 'g/root/1/root-1.pom']
    assert sorted(r['method'] for r in registry.requests) == ['GET'] * 3 + ['HEAD'] * 3


def test_a_get_that_answers_503_after_a_head_404_is_a_failed_probe_and_the_stub_is_written(tmp_path, registry_factory):
    registry = registry_factory(head_status=404, get_status=503)
    result = run_against(tmp_path, registry, reactor(('g', 'own', '1')))
    assert result.returncode == 0
    check_schema(result.meta)
    assert stub_dirs(result) == ['g/own/1/own-1.pom', 'g/root/1/root-1.pom']
    assert {n['code'] for n in result.meta['stub_notes']} == {'stub_probe_failed'}


def test_a_run_without_a_shadowed_coordinate_is_as_before_and_has_no_notes_key(tmp_path, registry_factory):
    registry = registry_factory()
    result = run_against(tmp_path, registry, reactor(('g', 'own', '1')))
    check_schema(result.meta)
    assert 'stub_notes' not in result.meta
    assert stub_dirs(result) == ['g/own/1/own-1.pom', 'g/root/1/root-1.pom']
    assert (result.build / 'm2' / 'g' / 'own' / '1' / 'own-1.jar').is_file()


def test_a_registry_that_answers_503_leaves_every_stub_and_records_it(tmp_path, registry_factory):
    registry = registry_factory(status=503)
    result = run_against(tmp_path, registry, reactor(LOG4J, ('g', 'own', '1')))
    assert result.returncode == 0
    check_schema(result.meta)
    assert stub_dirs(result) == ['g/own/1/own-1.pom', 'g/root/1/root-1.pom',
                                 'org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom']
    assert {n['code'] for n in result.meta['stub_notes']} == {'stub_probe_failed'}
    assert len(result.meta['stub_notes']) == 3
    assert result.modules()[('.', 'maven')]['status'] == 'resolved'                  # the outage broke nothing


def test_a_registry_that_is_not_listening_leaves_the_stubs_and_records_it(tmp_path):
    result = run_sandbox(tmp_path, reactor(('g', 'own', '1')), mirror=f'http://127.0.0.1:{closed_port()}',
                         extra=['--allow-loopback-http'])
    check_schema(result.meta)
    assert stub_dirs(result) == ['g/own/1/own-1.pom', 'g/root/1/root-1.pom']
    assert {n['code'] for n in result.meta['stub_notes']} == {'stub_probe_failed'}


def test_more_coordinates_than_the_limit_leave_the_rest_without_a_stub_and_recorded(tmp_path, registry_factory):
    registry = registry_factory()
    # an unpublished sibling costs two requests (HEAD and the confirming GET): the limit is one of requests
    children = [('g', f'm{i:03d}', '1') for i in range(sandbox.MAX_STUB_PROBES // 2 + 1)]
    result = run_against(tmp_path, registry, reactor(*children))
    check_schema(result.meta)
    assert len(registry.requests) == sandbox.MAX_STUB_PROBES
    limited = [n for n in result.meta['stub_notes'] if n['code'] == 'stub_probe_limit']
    assert sorted(n['coordinate'] for n in limited) == ['g:m100:1', 'g:root:1']       # sorted: the last two
    assert len(stub_dirs(result)) == sandbox.MAX_STUB_PROBES // 2
    assert not (result.build / 'm2' / 'g' / 'm100').exists() and not (result.build / 'm2' / 'g' / 'root').exists()


def test_the_credential_goes_to_the_registry_only_and_into_no_log_file_or_body(tmp_path, registry_factory):
    registry = registry_factory(served={LOG4J_POM})
    result = run_against(tmp_path, registry, reactor(LOG4J, ('g', 'own', '1')), credential={'secret': SECRET},
                         extra=['--auth-type', 'bearer'], secrets=[SECRET])
    assert result.returncode == 0
    assert {r['headers']['Authorization'] for r in registry.requests} == {f'Bearer {SECRET}'}
    assert all(r['body'] == b'' and SECRET not in r['path'] for r in registry.requests)
    assert SECRET not in result.text_of_outputs()
    assert SECRET not in json.dumps(result.meta)
    for path in result.build.rglob('*'):
        if path.is_file() and path.parent.name in ('log', 'm2', 'src') or path.name == 'resolve.json':
            assert SECRET not in path.read_text(errors='replace'), path


def test_without_a_profile_only_the_public_hosts_could_be_asked():
    sandbox_object = sandbox.Sandbox(sandbox.build_parser().parse_args(
        ['--source', 's', '--out', 'o', '--meta', 'm', '--timeout', '9']))
    sandbox_object.validate()
    assert sandbox_object.allowed_hosts() == {'repo.maven.apache.org', 'plugins.gradle.org'}
    assert sandbox_object.mirror_url == sandbox.MAVEN_CENTRAL
    sandbox_object.mirror_url = 'https://evil.example/maven2'                      # not an allowed address: no request
    assert sandbox_object.probe_stub('g', 'a', '1') == 'unknown'


def test_the_time_for_the_requests_is_bounded_and_spent_time_ends_them(registry_factory):
    registry = registry_factory()
    sandbox_object = sandbox.Sandbox(sandbox.build_parser().parse_args(
        ['--source', 's', '--out', 'o', '--meta', 'm', '--timeout', '900', '--mirror', registry.url,
         '--allow-loopback-http']))
    sandbox_object.validate()
    assert sandbox_object.probe_stub('g', 'a', '1') == sandbox.HEAD_ABSENT
    assert sandbox_object.confirm_stub('g', 'a', '1') == 'absent'          # the confirming GET draws on the same time
    assert [r['method'] for r in registry.requests] == ['HEAD', 'GET']
    sandbox_object.probe_spent = sandbox.STUB_PROBE_TOTAL_SECONDS
    # spent time is not a failed request: the coordinate gets no stub (review R2), see plan_sibling_stubs
    assert sandbox_object.probe_stub('g', 'b', '1') == sandbox.PROBE_BUDGET_SPENT
    assert sandbox_object.confirm_stub('g', 'b', '1') == sandbox.PROBE_BUDGET_SPENT
    assert len(registry.requests) == 2


def test_a_refused_whole_workspace_carries_no_notes(tmp_path):
    result = run_sandbox(tmp_path, reactor(('g', 'own', '1')), extra=['--verify-tls', 'false'])
    assert result.meta['status'] == 'refused' and 'stub_notes' not in result.meta


# ---------------------------------------------------------------------------------------------------------------------
# The application side: the summary and the page

def resolution_text(notes, **extra):
    return json.dumps({'schema': 1, 'tool_versions': {}, 'mirror_host': 'nexus.corp.example', 'registry_profile': 'Corp Maven',
                       'modules': [{'path': '.', 'tool': 'maven', 'status': 'resolved', 'artifacts': 3, 'duration_s': 1.5,
                                    'reason': None, 'foreign_hosts': []}],
                       'stub_notes': notes, **extra})


def test_the_summary_keeps_only_notes_it_knows_in_the_shape_the_sandbox_writes():
    summary = build_resolution_summary(resolution_text([
        {'path': 'a', 'coordinate': 'org.apache.logging.log4j:log4j-core:2.14.1', 'code': 'shadowed_by_registry'},
        {'path': 'b', 'coordinate': 'g:b:1', 'code': 'stub_probe_failed', 'detail': 'HTTP 503 from the mirror'},
        {'path': 'c', 'coordinate': 'g:c:1', 'code': 'something_new'},
        {'path': 'd', 'coordinate': '<script>alert(1)</script>', 'code': 'stub_probe_limit'},
        {'path': 'e', 'coordinate': 'g:e', 'code': 'stub_probe_limit'},
        'not an object', 7, None,
    ]))
    assert summary['stub_notes'] == [
        {'code': 'shadowed_by_registry', 'coordinate': 'org.apache.logging.log4j:log4j-core:2.14.1', 'path': 'a'},
        {'code': 'stub_probe_failed', 'coordinate': 'g:b:1', 'path': 'b'},
    ]
    # R6: a coordinate the registry served does not make the build incomplete; one that could not be checked does
    assert summary['unchecked'] == 1 and summary['complete'] is False


@pytest.mark.parametrize('codes, unchecked, complete', [
    ([], 0, True),
    (['shadowed_by_registry'], 0, True),                           # the real artifact was resolved: nothing is unchecked
    (['stub_probe_failed'], 1, False),
    (['stub_probe_limit'], 1, False),
    (['shadowed_by_registry', 'stub_probe_limit', 'stub_probe_failed', 'stub_probe_failed'], 3, False),
])
def test_a_module_that_could_not_be_checked_makes_the_build_not_complete(codes, unchecked, complete):
    """R6: `stub_probe_failed` and `stub_probe_limit` count as incomplete; the scan itself is not touched."""
    notes = [{'path': f'm{i}', 'coordinate': f'g:m{i}:1', 'code': code} for i, code in enumerate(codes)]
    summary = build_resolution_summary(resolution_text(notes))
    assert (summary['unchecked'], summary['complete']) == (unchecked, complete)
    assert summary['readable'] is True and summary['failed'] == 0 and summary['resolved'] == summary['total'] == 1


def test_an_unreadable_or_refused_file_has_nothing_unchecked():
    assert build_resolution_summary('not json')['unchecked'] == 0
    refused = {'schema': 1, 'status': 'refused', 'reason': 'scope_invalid', 'modules': [],
               'stub_notes': [{'path': 'a', 'coordinate': 'g:a:1', 'code': 'stub_probe_failed'}]}
    summary = build_resolution_summary(json.dumps(refused))
    assert summary['unchecked'] == 0 and summary['complete'] is False


@pytest.mark.parametrize('value', [None, 'shadowed_by_registry', {'code': 'shadowed_by_registry'}, 3])
def test_a_stub_notes_value_that_is_not_a_list_reads_as_none(value):
    assert build_resolution_summary(resolution_text(value))['stub_notes'] == []


def test_an_older_file_and_an_unreadable_file_have_no_notes():
    document = json.loads(resolution_text([]))
    del document['stub_notes']
    assert build_resolution_summary(json.dumps(document))['stub_notes'] == []
    assert build_resolution_summary('not json')['stub_notes'] == []


def test_a_refused_workspace_shows_no_notes():
    document = {'schema': 1, 'status': 'refused', 'reason': 'scope_invalid', 'modules': [],
                'stub_notes': [{'path': 'a', 'coordinate': 'g:a:1', 'code': 'shadowed_by_registry'}]}
    assert build_resolution_summary(json.dumps(document))['stub_notes'] == []


def test_the_notes_listed_are_bounded():
    notes = [{'path': 'a', 'coordinate': f'g:a{i}:1', 'code': 'stub_probe_failed'} for i in range(500)]
    assert len(build_resolution_summary(resolution_text(notes))['stub_notes']) == 200



class StubNotesPageTestCase(ManualScanTestBase):
    """The scan page against a stored build resolution that carries stub notes."""

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLabService(paths=['pom.xml', 'backend/pom.xml'])
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def page_with(self, document):
        from models import db
        from services import manual_scan_callback_service as callback
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Dependency-Check'])
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        task = job.tasks[0]
        token = self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']
        answer = callback.ingest_report(db.session, job_id=job.id, task_id=task.id, raw_token=token,
                                        attempt=task.attempt, report_kind='build_resolution',
                                        filename='dependency-check--build-resolution.json',
                                        payload=json.dumps(document).encode('utf-8'))
        self.assertEqual(answer['scan_status'], 'stored')
        self.login(self.maintainer.id)
        response = self.client.get(f'/manual-scans/{job.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def document(self, notes):
        return json.loads(resolution_text(notes))

    def test_a_shadowed_coordinate_shows_a_fixed_warning_and_the_coordinate(self):
        page = self.page_with(self.document([
            {'path': 'a', 'coordinate': 'org.apache.logging.log4j:log4j-core:2.14.1', 'code': 'shadowed_by_registry'}]))
        self.assertIn('data-build-stub-note="shadowed_by_registry"', page)
        self.assertIn('The registry already serves the coordinates of 1 module of this repository', page)
        self.assertIn('org.apache.logging.log4j:log4j-core:2.14.1', page)
        self.assertNotIn('data-build-stub-note="stub_probe_limit"', page)
        self.assertNotIn('data-build-stub-note="stub_probe_failed"', page)

    def test_the_three_codes_each_have_their_own_sentence(self):
        page = self.page_with(self.document([
            {'path': 'a', 'coordinate': 'g:a:1', 'code': 'shadowed_by_registry'},
            {'path': 'b', 'coordinate': 'g:b:1', 'code': 'stub_probe_limit'},
            {'path': 'c', 'coordinate': 'g:c:1', 'code': 'stub_probe_failed'},
            {'path': 'd', 'coordinate': 'g:d:1', 'code': 'stub_probe_failed'}]))
        self.assertIn('was not checked against the registry, because there are too many', page)
        self.assertIn('The registry did not answer the check for 2 modules of this repository', page)
        self.assertIn('data-build-stub-note="shadowed_by_registry"', page)

    def test_text_from_the_mirror_and_an_unknown_code_never_reach_the_page_nor_the_credential(self):
        page = self.page_with(self.document([
            {'path': 'a', 'coordinate': 'g:a:1', 'code': 'stub_probe_failed',
             'detail': f'HTTP 503 Service Unavailable from the mirror, Authorization: Bearer {CREDENTIAL}',
             'message': '<script>alert(1)</script>'},
            {'path': 'b', 'coordinate': 'g:b:1', 'code': 'mirror_said_hello'},
            {'path': 'c', 'coordinate': '<img src=x onerror=alert(1)>', 'code': 'shadowed_by_registry'}]))
        self.assertIn('data-build-stub-note="stub_probe_failed"', page)
        self.assertNotIn('Service Unavailable', page)
        self.assertNotIn('<script>alert(1)</script>', page)
        self.assertNotIn('mirror_said_hello', page)
        self.assertNotIn('onerror', page)
        self.assertNotIn(CREDENTIAL, page)
        self.assertNotIn('data-build-stub-note="shadowed_by_registry"', page)

    def test_a_resolution_without_notes_shows_no_notes_block(self):
        page = self.page_with(self.document([]))
        self.assertIn('data-build-resolution', page)
        self.assertNotIn('data-build-stub-notes', page)

    def test_a_module_that_could_not_be_checked_is_named_with_a_fixed_sentence_per_reason(self):
        """R6: a chip says how many modules could not be checked, and the sentences name which."""
        page = self.page_with(self.document([
            {'path': 'b', 'coordinate': 'g:b:1', 'code': 'stub_probe_limit'},
            {'path': 'c', 'coordinate': 'g:c:1', 'code': 'stub_probe_failed'},
            {'path': 'd', 'coordinate': 'g:d:1', 'code': 'stub_probe_failed',
             'detail': 'HTTP 503 Service Unavailable from the mirror'}]))
        self.assertIn('data-build-unchecked>', page)
        self.assertIn('3 modules could not be checked against the registry', page)
        self.assertIn('data-build-unchecked-note', page)
        self.assertIn('g:b:1', page)
        self.assertIn('g:c:1, g:d:1', page)
        self.assertNotIn('Service Unavailable', page)

    def test_a_shadowed_coordinate_alone_does_not_say_the_scan_is_incomplete(self):
        page = self.page_with(self.document([{'path': 'a', 'coordinate': 'g:a:1', 'code': 'shadowed_by_registry'}]))
        self.assertNotIn('data-build-unchecked', page)
