"""DAST-20-B: the scan runner's ZAP branch (scan-runner/runner.py `run_zap`, run-scanner's `_run_zap_task`).

Plan: internal plan DAST-20, sections 2.2 and 2.3. A fake `zap-baseline.py` stands in for ZAP: it loads
the hook run-scanner wrote, calls it the way zap-baseline.py does (`zap_started`, then `zap_pre_shutdown` with a ZAP
client whose `core.urls()` it controls) and writes the reports. The real image is the minikube acceptance
(internal plan DAST-20).

- the target is asked first (any HTTP answer counts, a closed port does not); no answer within the wait is exit 78 and
  ZAP is not started;
- the hook marks the stages and writes the visited-URL list only when ZAP answered; a failed call leaves no file;
- the reports and the list are copied to the paths the uploader sends; a run that exits 0, 1 or 2 without a report is
  recorded as 3; stale files of an earlier attempt are removed first;
- run-scanner writes the exit file and the metadata; the log names the host, never the path.
Not run on a laptop: the VM runs it.
"""
import importlib.util
import json
import os
import socket
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TARGET = 'https://app.example.com/secret-path'


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_dast_20b', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()

FAKE_ZAP = '''#!{python}
"""A stand-in for zap-baseline.py: the hook, then the reports, then the exit code the test asked for."""
import os
import sys
from importlib.machinery import SourceFileLoader
from types import ModuleType

WORK = {work!r}
MODE = {mode!r}
with open(os.path.join(WORK, 'argv.txt'), 'w') as handle:
    handle.write(' '.join(sys.argv[1:]))
# Loaded the way zap_common.load_custom_hooks (ZAP 2.16.1) loads it: a bare ModuleType, so the hook has no __file__.
loader = SourceFileLoader('zap_hooks', os.path.join(WORK, 'secops-zap-hook.py'))
hook = ModuleType(loader.name)
loader.exec_module(hook)
hook.zap_started(None, 'target')


class Core:
    def urls(self):
        if MODE == 'hook-fails':
            raise ConnectionError('ZAP went away at https://app.example.com/secret-path')
        return ['https://app.example.com/', 'https://app.example.com/login', 'https://cdn.other.com/app.js']


class Zap:
    core = Core()


hook.zap_pre_shutdown(Zap())
if MODE != 'no-report':
    with open(os.path.join(WORK, 'zap-report.xml'), 'w') as handle:
        handle.write('<?xml version="1.0"?><OWASPZAPReport><site name="https://app.example.com"/></OWASPZAPReport>')
    with open(os.path.join(WORK, 'zap-report.html'), 'w') as handle:
        handle.write('<html>report</html>')
sys.exit({code})
'''


def _install(tmp_path, *, mode='ok', code=2):
    """A ZAP home with the fake script, a work directory and the report paths; returns them."""
    home, work, reports = tmp_path / 'zap', tmp_path / 'wrk', tmp_path / 'reports'
    for directory in (home, work, reports):
        directory.mkdir()
    script = home / 'zap-baseline.py'
    script.write_text(FAKE_ZAP.format(python=sys.executable, work=str(work), mode=mode, code=code))
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return home, work, reports


def _argv(script='zap-baseline.py', target=TARGET):
    return [script, '-t', target, '-m', '5', '-T', '15', '-I', '-x', 'zap-report.xml', '-r', 'zap-report.html',
            '--hook=/zap/wrk/secops-zap-hook.py']


def _run(tmp_path, *, mode='ok', code=2, reachable=True, argv=None):
    home, work, reports = _install(tmp_path, mode=mode, code=code)
    result = runner.run_zap(argv or _argv(), str(reports / 'report.json'), str(reports / 'html.json'),
                            str(reports / 'visited.json'), work_dir=str(work), zap_home=str(home),
                            reachable=lambda url: reachable, environ={'HOME': str(tmp_path / 'home')}, limit_files=())
    return result, work, reports


# -- the reachability check -------------------------------------------------------------------------------------------

def test_reachable_retries_until_an_answer_or_the_wait_ends():
    answers = iter([False, False, True])
    slept = []
    clock = iter(range(0, 1000, 5))
    assert runner.zap_reachable('https://x', probe=lambda url: next(answers), wait_seconds=120,
                                sleep=slept.append, clock=lambda: next(clock)) is True
    assert slept == [runner.ZAP_RETRY_SECONDS] * 2
    probes = []
    times = iter(range(0, 1000, 5))
    assert runner.zap_reachable('https://x', probe=lambda url: probes.append(url) or False, wait_seconds=120,
                                sleep=lambda seconds: None, clock=lambda: next(times)) is False
    assert 1 < len(probes) <= 120 // runner.ZAP_RETRY_SECONDS + 1


class _Answer(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404)         # any answer counts: the runner reached the target
        self.end_headers()
        self.wfile.write(b'not here')

    def log_message(self, *args):
        pass


def test_probe_counts_any_http_answer_and_not_a_closed_port():
    server = ThreadingHTTPServer(('127.0.0.1', 0), _Answer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert runner.zap_probe(f'http://127.0.0.1:{server.server_address[1]}/missing') is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        closed = sock.getsockname()[1]
    assert runner.zap_probe(f'http://127.0.0.1:{closed}/') is False
    assert runner.zap_probe('ftp://app.example.com/') is False


def test_an_unreachable_target_is_exit_78_and_zap_does_not_start(tmp_path):
    (rc, tail, facts), work, reports = _run(tmp_path, reachable=False)
    assert rc == runner.ZAP_NOT_STARTED == 78
    assert b'app.example.com' in tail and b'secret-path' not in tail
    assert not (work / 'argv.txt').exists()
    assert list(reports.iterdir()) == []
    assert facts == {'visited_urls_written': False, 'target_host': 'app.example.com'}


# -- the scan -------------------------------------------------------------------------------------------------------

def test_a_completed_scan_copies_both_reports_and_the_visited_list(tmp_path, capfd):
    (rc, tail, facts), work, reports = _run(tmp_path, code=2)
    assert rc == 2
    assert facts['visited_urls_written'] is True
    assert (reports / 'report.json').read_text().startswith('<?xml')
    assert (reports / 'html.json').read_text() == '<html>report</html>'
    assert (reports / 'visited.json').read_text().splitlines() == [
        'https://app.example.com/', 'https://app.example.com/login', 'https://cdn.other.com/app.js']
    # The script got the application's argument list (less its own name), and the hook file was written for it.
    assert (work / 'argv.txt').read_text().startswith(f'-t {TARGET} -m 5 -T 15 -I -x zap-report.xml')
    assert (work / runner.ZAP_HOOK_NAME).read_text() == runner.ZAP_HOOK_SOURCE
    out, err = capfd.readouterr()
    assert [line for line in out.splitlines() if line.startswith('SECOPS_STAGE')] == [
        'SECOPS_STAGE reachability', 'SECOPS_STAGE scan', 'SECOPS_STAGE report']
    assert 'run-scanner: ZAP passive scan of app.example.com' in err
    assert 'secret-path' not in err


def test_a_failed_hook_leaves_no_list_and_names_no_url(tmp_path, capfd):
    (rc, _tail, facts), work, reports = _run(tmp_path, mode='hook-fails', code=0)
    assert rc == 0
    assert facts['visited_urls_written'] is False
    assert not (reports / 'visited.json').exists() and not (work / runner.ZAP_VISITS_NAME).exists()
    out, _err = capfd.readouterr()
    assert 'The visited-URL list was not written (ConnectionError).' in out
    assert 'secret-path' not in out


def test_a_completed_exit_code_without_a_report_is_a_failure(tmp_path):
    (rc, tail, _facts), _work, reports = _run(tmp_path, mode='no-report', code=0)
    assert rc == runner.ZAP_FAILED == 3
    assert b'without writing its report' in tail
    assert not (reports / 'report.json').exists()


def test_zaps_own_failure_code_is_kept(tmp_path):
    (rc, _tail, _facts), _work, _reports = _run(tmp_path, mode='no-report', code=3)
    assert rc == 3


def test_stale_files_of_an_earlier_attempt_are_removed_first(tmp_path):
    home, work, reports = _install(tmp_path, mode='hook-fails', code=0)
    (work / runner.ZAP_VISITS_NAME).write_text('https://old.example.com/\n')
    runner.run_zap(_argv(), str(reports / 'report.json'), None, str(reports / 'visited.json'), work_dir=str(work),
                   zap_home=str(home), reachable=lambda url: True, environ={}, limit_files=())
    assert not (reports / 'visited.json').exists()


def test_only_the_two_zap_scripts_run(tmp_path):
    (rc, tail, _facts), work, _reports = _run(tmp_path, argv=_argv(script='/bin/sh'))
    assert rc == 3 and b'no known script' in tail
    assert not (work / 'argv.txt').exists()
    assert runner._zap_script('zap-full-scan.py', '/nonexistent') == 'zap-full-scan.py'


def test_the_hook_source_is_valid_python_with_both_hooks():
    namespace = {}
    exec(compile(runner.ZAP_HOOK_SOURCE, 'hook', 'exec'), namespace)
    assert callable(namespace['zap_started']) and callable(namespace['zap_pre_shutdown'])
    assert namespace['zap_started']('zap', 'target') is None      # None: zap_common keeps its own arguments


def test_zap_version_reads_the_last_version_printed(tmp_path):
    home = tmp_path / 'zap'
    home.mkdir()
    script = home / 'zap.sh'
    script.write_text('#!/bin/sh\necho "Found Java version 17.0.12"\necho "2.16.1"\n')
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    assert runner.zap_version(os.environ, str(home)) == '2.16.1'
    assert runner.zap_version(os.environ, str(tmp_path / 'none')) == 'unknown'


def test_the_version_is_never_the_java_version(tmp_path):
    """DAST-20-B-F1 (mscan): right after a scan the daemon still holds ZAP's home, so `zap.sh -version` prints only
    its Java line and exits 1; that was recorded as ZAP 17.0.17. The report's root element names the real version."""
    home = tmp_path / 'zap'
    home.mkdir()
    script = home / 'zap.sh'
    script.write_text('#!/bin/sh\necho "Found Java version 17.0.17"\necho "Using JVM args: -Xmx1980m"\nexit 1\n')
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    assert runner.zap_version(os.environ, str(home)) == 'unknown'
    script.write_text('#!/bin/sh\necho "Found Java version 17.0.17"\n')
    assert runner.zap_version(os.environ, str(home)) == 'unknown'
    report = tmp_path / 'zap--zap-report.json'
    report.write_text('<?xml version="1.0"?>\n<OWASPZAPReport programName="ZAP" version="2.16.1" generated="x">\n')
    assert runner.zap_report_version(str(report)) == '2.16.1'
    report.write_text('<?xml version="1.0"?><OWASPZAPReport><site name="https://app.example.com"/></OWASPZAPReport>')
    assert runner.zap_report_version(str(report)) is None
    assert runner.zap_report_version(str(tmp_path / 'missing')) is None


# -- run-scanner ----------------------------------------------------------------------------------------------------

def test_run_scanner_writes_the_exit_file_and_the_metadata(tmp_path, monkeypatch):
    home, work, reports = _install(tmp_path, code=1)
    original = runner.run_zap
    monkeypatch.setattr(runner, 'run_zap', lambda argv, report, html, visited, **kw: original(
        argv, report, html, visited, work_dir=str(work), zap_home=str(home), reachable=lambda url: True, **kw))
    monkeypatch.setattr(runner, 'zap_version', lambda environ, zap_home=None: '2.16.1')
    exit_file, meta_file = reports / 'zap.exit-code', reports / 'zap--task.json'
    assert runner.run_scanner([
        '--scanner', 'ZAP', '--report-kind', 'zap_report', '--report', str(reports / 'zap--zap-report.json'),
        '--exit-file', str(exit_file), '--meta-file', str(meta_file), '--attempt', '1',
        f'--zap-html={reports / "zap--zap-html.json"}', f'--zap-visited={reports / "zap--zap-visited-urls.json"}',
        '--', *_argv()]) == 0
    assert exit_file.read_text() == '1'
    meta = json.loads(meta_file.read_text())
    assert meta['exit_code'] == 1 and meta['scanner'] == 'ZAP' and meta['scanner_version'] == '2.16.1'
    assert meta['visited_urls_written'] is True
    assert (reports / 'zap--zap-visited-urls.json').exists() and (reports / 'zap--zap-html.json').exists()


def test_run_scanner_records_78_without_asking_for_the_version(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, 'run_zap', lambda *args, **kwargs: (78, b'the target app.example.com did not answer',
                                                          {'visited_urls_written': False,
                                                           'target_host': 'app.example.com'}))
    monkeypatch.setattr(runner, 'zap_version', lambda *args, **kwargs: pytest.fail('no version for a scan never run'))
    meta_file = tmp_path / 'meta.json'
    runner.run_scanner(['--scanner', 'ZAP', '--report-kind', 'zap_report', '--report', str(tmp_path / 'r.json'),
                        '--exit-file', str(tmp_path / 'exit'), '--meta-file', str(meta_file), '--attempt', '1',
                        '--', *_argv()])
    meta = json.loads(meta_file.read_text())
    assert meta['exit_code'] == 78 and meta['scanner_version'] == 'unknown'
    assert 'did not answer' in meta['error_tail']


# -- the JVM heap (DAST-20-B-F1 follow-up 1) ------------------------------------------------------------------------------

def _limit_file(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    return str(path)


def test_the_heap_is_sixty_percent_of_the_limit_with_a_floor():
    gib = 1024 ** 3
    assert runner.zap_heap_mb(3 * gib) == 1843           # 3Gi container: 60% = 1843 MiB, below the 3Gi limit
    assert runner.zap_heap_mb(2 * gib) == 1228
    assert runner.zap_heap_mb(512 * 1024 ** 2) == 512     # 307 MiB would be below the floor
    assert runner.zap_heap_mb(64 * 1024 ** 2) == 512
    assert runner.zap_heap_mb(None) is None and runner.zap_heap_mb(0) is None


def test_the_limit_comes_from_cgroup_v2_then_v1(tmp_path):
    v2 = _limit_file(tmp_path, 'memory.max', '3221225472\n')
    v1 = _limit_file(tmp_path, 'limit_in_bytes', '2147483648\n')
    assert runner.zap_memory_limit_bytes((v2, v1)) == 3221225472
    assert runner.zap_memory_limit_bytes((str(tmp_path / 'absent'), v1)) == 2147483648
    # "max" (v2, no limit) is not a number: v1 is asked next.
    assert runner.zap_memory_limit_bytes((_limit_file(tmp_path, 'unlimited', 'max\n'), v1)) == 2147483648


def test_no_numeric_limit_means_no_file(tmp_path, capfd):
    home = tmp_path / 'home'
    unlimited_v1 = _limit_file(tmp_path, 'v1', '9223372036854771712\n')
    junk = _limit_file(tmp_path, 'junk', 'max\n')
    assert runner.zap_memory_limit_bytes((junk, unlimited_v1, str(tmp_path / 'absent'))) is None
    assert runner.zap_write_jvm_properties({'HOME': str(home)}, (junk, unlimited_v1)) is None
    assert not (home / '.ZAP').exists()
    assert 'heap' not in capfd.readouterr().err


def test_the_properties_file_holds_xmx_and_the_log_names_only_the_heap(tmp_path, capfd):
    home = tmp_path / 'home'
    limit = _limit_file(tmp_path, 'memory.max', str(3 * 1024 ** 3))
    assert runner.zap_write_jvm_properties({'HOME': str(home)}, (limit,)) == 1843
    assert (home / '.ZAP' / '.ZAP_JVM.properties').read_text() == '-Xmx1843m\n'
    err = capfd.readouterr().err
    assert err.strip() == 'run-scanner: ZAP heap -Xmx1843m'
    assert str(home) not in err


def test_a_scan_writes_the_properties_before_zap_starts(tmp_path):
    home, work, reports = _install(tmp_path)
    limit = _limit_file(tmp_path, 'memory.max', str(3 * 1024 ** 3))
    seen = []

    def process(argv):
        seen.append((tmp_path / 'h' / '.ZAP' / '.ZAP_JVM.properties').read_text())
        return 0, b''

    runner.run_zap(_argv(), str(reports / 'r.json'), None, None, work_dir=str(work), zap_home=str(home),
                   process=process, reachable=lambda url: True, environ={'HOME': str(tmp_path / 'h')},
                   limit_files=(limit,))
    assert seen == ['-Xmx1843m\n']
