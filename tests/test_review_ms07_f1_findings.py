"""Review of MS-07-F1 (cloud/ms07-f1 a55517c): tests that FAIL on the reviewed code and pass once the finding is fixed.

Each test names its finding (R1 ... R3) from cloud/review-ms07-f1/REPORT.md. They assert the property a fix must give, not a
particular fix, so a different fix passes as well. No fix is made here: the reviewed code is untouched.

R1  an empty group segment (`org.apache.logging.log4j.`, `org.apache..logging.log4j`) is the same directory in the local
    repository as the real group, but the probe asks the registry for a URL with `//` in it, and Maven Central answers
    that with 404: `absent`, a silent stub on the real library's directory (the very shadowing F1 closes).
R2  when the probe time is spent the remaining coordinates get their stub without a request (`unknown`), and the repository
    chooses which coordinates are asked first.
R3  the 10 s of a request is the time of one socket operation, not of the request.
"""
import http.server
import socket
import threading
import time

import pytest

from tests.test_manual_scan_07_f1_stub_shadowing import (  # noqa: F401  (registry_factory is a fixture)
    COORDINATE_POM, LOG4J, LOG4J_POM, make_stubs, registry_factory)
from tests.test_manual_scan_07_sandbox_entrypoint import (Registry, POM, real_run, real_sandbox, sandbox)

# Spellings of the real group `org.apache.logging.log4j` that name the same directory in a local repository (an empty path
# segment adds nothing to `os.path.join`) and that Maven itself resolves to the same files.
SPELLINGS = ['org.apache.logging.log4j.', 'org.apache.logging..log4j', 'org..apache.logging.log4j',
             'org.apache.logging.log4j..']


def write_module(tmp_path, group):
    source = tmp_path / 'src'
    (source / 'm0').mkdir(parents=True)
    (source / 'm0' / 'pom.xml').write_text(
        COORDINATE_POM.format(group=group, artifact=LOG4J[1], version=LOG4J[2], extra=''))
    return source


# ---------------------------------------------------------------------------------------------------------------------
# R1

@pytest.mark.parametrize('group', SPELLINGS)
def test_r1_a_group_spelled_with_an_empty_segment_cannot_put_a_stub_on_a_served_librarys_directory(
        tmp_path, registry_factory, group):
    registry = registry_factory(served={LOG4J_POM})       # like Maven Central: only the exact path is served
    source = write_module(tmp_path, group)
    m2 = str(tmp_path / 'm2')
    stubs = sandbox.sibling_stubs(str(source), ['m0'])
    real_directory = sandbox.stub_path(m2, *LOG4J)

    def probe(*coordinate):
        return sandbox.registry_serves(registry.url, None, *coordinate, 5)
    write, notes = sandbox.plan_sibling_stubs(m2, str(source), stubs, probe)
    # the registry serves LOG4J; whatever the fix is, no stub may land in that directory
    assert real_directory not in [sandbox.stub_path(m2, *s[:3]) for s in write], (
        f'a stub for {group!r} would be written over {real_directory}; registry saw {registry.paths()}; notes {notes}')


def test_r1_the_probe_never_sends_an_empty_path_segment(tmp_path, registry_factory):
    """Whatever the group, a request with `//` in the coordinate part is a request for a different file than the one Maven
    reads from the same local directory."""
    registry = registry_factory()
    source = write_module(tmp_path, 'org.apache.logging.log4j.')
    stubs = sandbox.sibling_stubs(str(source), ['m0'])
    sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(source), stubs,
                               lambda *c: sandbox.registry_serves(registry.url, None, *c, 5))
    assert all('//' not in path for path in registry.paths()), registry.paths()


class CentralLikeRegistry(Registry):
    """The loopback caching registry of the real-run tests, answering like Maven Central does for a path with `//` in it
    (404; checked against repo.maven.apache.org on 2026-10-11)."""

    def fetch(self, relative):
        return None if '//' in relative else super().fetch(relative)


@real_run
def test_r1_real_maven_the_real_log4j_core_is_resolved_and_kept_whatever_the_repository_calls_its_own_module(tmp_path):
    files = {
        'r/pom.xml': POM.format(name='r', extra='<packaging>pom</packaging><modules><module>shadow</module>'
                                                '<module>app</module></modules>'),
        'r/shadow/pom.xml': COORDINATE_POM.format(group='org.apache.logging.log4j.', artifact='log4j-core',
                                                  version='2.14.1', extra=''),
        'r/app/pom.xml': ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
                          '<groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency>'
                          '<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>'
                          '<version>2.14.1</version></dependency></dependencies></project>'),
    }
    registry = CentralLikeRegistry()
    try:
        result = real_sandbox(tmp_path, files, registry)
    finally:
        registry.close()
    jars = {p.name: p.stat().st_size for p in (tmp_path / 'build' / 'deps').rglob('*.jar')}
    # an empty stub jar is a few hundred bytes; the real log4j-core is well over a megabyte
    assert jars.get('log4j-core-2.14.1.jar', 0) > 100_000, (jars, (result.meta or {}).get('stub_notes'), result.stderr[-2000:])


# ---------------------------------------------------------------------------------------------------------------------
# R2

class SlowMissRegistry:
    """Serves LOG4J_POM at once and answers every other request with 404 after `delay` seconds, like a proxying registry
    that has to ask its upstream about a coordinate it does not know."""

    def __init__(self, delay):
        owner = self
        self.requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self):
                owner.requests.append(self.path)
                if self.path == LOG4J_POM:
                    self.send_response(200)
                else:
                    time.sleep(delay)
                    self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()

            do_HEAD = do_GET = answer

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_r2_a_repository_cannot_spend_the_probe_time_on_decoys_and_get_its_stub_written_unchecked(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, 'STUB_PROBE_TOTAL_SECONDS', 1.0)          # the real value is 240 s
    registry = SlowMissRegistry(delay=0.6)
    try:
        # `aaa` sorts before `org.apache...`: the decoys are asked first, as `sibling_stubs` sorts its result
        stubs = sorted(make_stubs(tmp_path, *[('aaa', f'decoy{i}', '1') for i in range(4)], LOG4J))
        sandbox_object = sandbox.Sandbox(sandbox.build_parser().parse_args(
            ['--source', str(tmp_path / 'src'), '--out', str(tmp_path / 'o'), '--meta', str(tmp_path / 'm'),
             '--timeout', '900', '--mirror', registry.url, '--allow-loopback-http']))
        sandbox_object.validate()
        write, notes = sandbox.plan_sibling_stubs(str(tmp_path / 'm2'), str(tmp_path / 'src'), stubs,
                                                  sandbox_object.probe_stub)
    finally:
        registry.close()
    # the registry serves LOG4J: with the time spent, the coordinate must not get a stub that nobody checked
    assert LOG4J not in [s[:3] for s in write], (notes, registry.requests)


# ---------------------------------------------------------------------------------------------------------------------
# R3

def test_r3_one_request_is_bounded_by_its_timeout_as_a_whole_not_per_socket_operation():
    """A registry that sends its headers one line at a time keeps every single read inside the 1 s timeout, and the
    request takes as long as it likes."""
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)

    def drip():
        connection, _ = listener.accept()
        try:
            connection.recv(65536)
            connection.sendall(b'HTTP/1.1 404 Not Found\r\n')
            for index in range(10):
                time.sleep(0.6)
                connection.sendall(f'X-Padding-{index}: x\r\n'.encode())
            connection.sendall(b'\r\n')
        except OSError:
            pass
        finally:
            connection.close()
    threading.Thread(target=drip, daemon=True).start()
    began = time.monotonic()
    answer = sandbox.registry_serves(f'http://127.0.0.1:{listener.getsockname()[1]}', None, 'g', 'a', '1', 1)
    elapsed = time.monotonic() - began
    listener.close()
    assert elapsed < 3, f'a request with a 1 s timeout took {elapsed:.1f} s and answered {answer!r}'
