"""INT-09-MVN-C: a Trivy scan that could not read Maven dependency versions is incomplete, not clean.

Trivy with `--offline-scan` cannot read a version from a parent POM or an imported BOM: it logs
`WARN [pom] Dependency version cannot be determined. Child dependencies will not be found.`, exits 0 and writes a valid
report without those dependencies (internal review evidence INT-09). Checked here:

- the runner counts the warning over the whole stderr (also across read boundaries and past the 8 KiB error tail), and
  matches on the `[pom]` tag and the fixed phrase, not on a timestamp or a level;
- it records the count for Trivy scanners only, and only when it is above zero, and `upload-report` sends it as
  `maven_versions_unresolved`, a number, never the log text;
- the callback imports the report and keeps the task delivered, with a fixed "Incomplete scan" note and the count
  (stored as a msgid with its parameter, so the page shows it in Turkish too); no field, a zero, a negative or a
  non-numeric value leave the task as it was; a failed scanner shows its failure, not this note;
- the scan page marks a delivered task that carries the note with the warning chip, not the clean one.
"""
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = Path(__file__).resolve().parent.parent
WARNING = ('2026-10-17T09:12:44Z\tWARN\t[pom] Dependency version cannot be determined. '
           'Child dependencies will not be found.')


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_mvn_incomplete', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fake_binary(tmp_path, name, script, monkeypatch):
    path = tmp_path / 'bin' / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(script, encoding='utf-8')
    path.chmod(0o755)
    monkeypatch.setenv('PATH', f"{path.parent}{os.pathsep}{os.environ.get('PATH', '')}")
    return path


def _run(runner, tmp_path, scanner, scanner_argv=('fs', '/src')):
    reports = tmp_path / 'reports'
    files = {'report': reports / 'report.json', 'exit': reports / 'report.exit-code', 'meta': reports / 'task.json'}
    rc = runner.run_scanner(['--scanner', scanner, '--report-kind', 'report', '--report', str(files['report']),
                             '--exit-file', str(files['exit']), '--meta-file', str(files['meta']),
                             '--attempt', '1', '--', *scanner_argv])
    return rc, json.loads(files['meta'].read_text(encoding='utf-8'))


# -- the counter ------------------------------------------------------------------------------------------------------

def _count(chunks):
    runner = _runner()
    counter = runner._LogLineCounter(runner.MAVEN_VERSION_WARNING)
    for chunk in chunks:
        counter.feed(chunk)
    return counter.finish()


def test_the_warning_is_counted_per_line():
    assert _count([f'{WARNING}\n{WARNING}\nINFO fine\n{WARNING}\n'.encode()]) == 3


def test_a_last_line_without_a_newline_counts():
    assert _count([b'INFO fine\n' + WARNING.encode()]) == 1


def test_a_warning_split_across_reads_counts_once():
    data = f'INFO a\n{WARNING}\nINFO b\n'.encode()
    for cut in range(1, len(data)):
        assert _count([data[:cut], data[cut:]]) == 1, cut


def test_it_matches_the_tag_and_the_phrase_not_the_prefix_or_the_case():
    assert _count([b'WARN [pom] Dependency version cannot be determined\n']) == 1
    assert _count([b'\x1b[33mWARN\x1b[0m [pom] DEPENDENCY VERSION CANNOT BE DETERMINED.\n']) == 1


@pytest.mark.parametrize('line', [
    b'WARN [pom] Unable to resolve parent POM\n',
    b'WARN [gradle] Dependency version cannot be determined\n',
    b'WARN [pom] something else\nDependency version cannot be determined\n',
    b'INFO Number of language-specific files num=2\n',
])
def test_other_warnings_do_not_count(line):
    assert _count([line]) == 0


def test_a_log_without_newlines_does_not_grow_the_buffer():
    runner = _runner()
    counter = runner._LogLineCounter(runner.MAVEN_VERSION_WARNING)
    for _ in range(50):
        counter.feed(b'x' * 4096)
    assert len(counter._partial) <= runner._LOG_LINE_MAX_BYTES
    assert counter.finish() == 0


# -- run-scanner ------------------------------------------------------------------------------------------------------

def test_run_scanner_process_counts_over_the_whole_log_not_only_the_kept_tail(tmp_path, monkeypatch):
    runner = _runner()
    # The warning comes first; 20 KB of other lines follow, so the 8 KiB tail no longer holds it.
    _fake_binary(tmp_path, 'trivy',
                 '#!/bin/sh\n'
                 f'echo "{WARNING}" >&2\n'
                 f'echo "{WARNING}" >&2\n'
                 'i=0; while [ $i -lt 400 ]; do echo "INFO scanning a file with a rather long line to fill the tail $i" >&2; '
                 'i=$((i+1)); done\n'
                 'exit 0\n', monkeypatch)
    rc, tail = runner.run_scanner_process(['trivy', 'fs', '/src'])
    assert rc == 0
    assert len(tail) <= runner.ERROR_TAIL_BYTES
    assert b'Dependency version cannot be determined' not in tail
    assert tail.maven_version_warnings == 2


def test_a_missing_binary_has_no_count(tmp_path):
    runner = _runner()
    rc, tail = runner.run_scanner_process([str(tmp_path / 'no-such-scanner')])
    assert rc == 127 and getattr(tail, 'maven_version_warnings', 0) == 0


def test_a_trivy_scan_records_the_count_and_still_exits_clean(tmp_path, monkeypatch):
    runner = _runner()
    _fake_binary(tmp_path, 'trivy', f'#!/bin/sh\necho "{WARNING}" >&2\necho "{WARNING}" >&2\nexit 0\n', monkeypatch)
    monkeypatch.setenv('HOME', str(tmp_path / 'no-home'))     # no Maven repository: only the count is written
    rc, meta = _run(runner, tmp_path, 'Trivy')
    assert rc == 0
    assert meta['maven_versions_unresolved'] == 2
    assert 'maven_missing_parents' not in meta and 'maven_missing_parents_total' not in meta
    assert 'error_tail' not in meta                      # exit code 0: no tail, and never the log text


def test_a_trivy_scan_without_the_warning_records_nothing(tmp_path, monkeypatch):
    runner = _runner()
    _fake_binary(tmp_path, 'trivy', '#!/bin/sh\necho "INFO fine" >&2\nexit 0\n', monkeypatch)
    _rc, meta = _run(runner, tmp_path, 'Trivy')
    assert 'maven_versions_unresolved' not in meta


def test_another_scanner_that_prints_the_line_records_nothing(tmp_path, monkeypatch):
    runner = _runner()
    _fake_binary(tmp_path, 'semgrep', f'#!/bin/sh\necho "{WARNING}" >&2\nexit 0\n', monkeypatch)
    _rc, meta = _run(runner, tmp_path, 'Semgrep', ['scan', '/src'])
    assert 'maven_versions_unresolved' not in meta


def test_a_test_double_that_returns_plain_bytes_still_works(tmp_path, monkeypatch):
    runner = _runner()
    monkeypatch.setattr(runner, 'run_scanner_process', lambda argv: (0, b''))
    _rc, meta = _run(runner, tmp_path, 'Trivy')
    assert 'maven_versions_unresolved' not in meta


# -- upload-report ----------------------------------------------------------------------------------------------------

def _upload(runner, tmp_path, monkeypatch, meta):
    reports = tmp_path / 'reports'
    reports.mkdir(exist_ok=True)
    (reports / 'trivy--report.json').write_bytes(b'{"SchemaVersion": 2, "Results": []}')
    (reports / 'trivy--report.exit-code').write_text('0', encoding='utf-8')
    (reports / 'trivy--task.json').write_text(json.dumps(meta), encoding='utf-8')
    token = tmp_path / 'token'
    token.write_text('secret-callback-token\n', encoding='utf-8')
    captured = []

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(runner.urllib.request, 'urlopen', lambda request, timeout=None: captured.append(request) or Response())
    rc = runner.upload_report([
        '--callback-base', 'http://secops.test/', '--token-file', str(token), '--job', '15', '--attempt', '1',
        '--retries', '0', '--report',
        f"7:1:trivy_report:{reports / 'trivy--report.json'}:{reports / 'trivy--report.exit-code'}:"
        f"{reports / 'trivy--task.json'}"])
    assert rc == 0
    return captured[0].data.decode('utf-8')


def test_upload_report_sends_the_count_as_a_number(tmp_path, monkeypatch):
    body = _upload(_runner(), tmp_path, monkeypatch,
                   {'exit_code': 0, 'scanner_version': '0.74.0', 'maven_versions_unresolved': 4})
    assert 'name="maven_versions_unresolved"\r\n\r\n4\r\n' in body


def test_upload_report_sends_no_field_without_a_count(tmp_path, monkeypatch):
    body = _upload(_runner(), tmp_path, monkeypatch, {'exit_code': 0, 'scanner_version': '0.74.0'})
    assert 'maven_versions_unresolved' not in body


# -- the callback and the page ----------------------------------------------------------------------------------------

from models import db  # noqa: E402
from models.manual_scan import ManualScanTask  # noqa: E402
from models.native import NativeFinding  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import scan_runner_service as scan_runner  # noqa: E402
from tests.manual_scan_test_utils import TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase  # noqa: E402


class MavenIncompleteDeliveryTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue(scope_paths='services/api')
        result = scan_runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.task = self.job.tasks[0]
        self.token = self.transport.secret_data(f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']

    def _post(self, payload=TRIVY_REPORT, **fields):
        fields.setdefault('attempt', self.task.attempt)
        fields.setdefault('report_kind', 'trivy_report')
        fields.setdefault('exit_code', 0)
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        return self.client.post(self.report_url(self.job.id, self.task.id),
                                data=self.multipart(payload, **fields),
                                headers={'Authorization': f'Bearer {self.token}'},
                                content_type='multipart/form-data')

    def _task(self):
        db.session.expire_all()
        return db.session.get(ManualScanTask, self.task.id)

    def test_the_report_is_imported_and_the_task_carries_the_incomplete_note(self):
        response = self._post(maven_versions_unresolved=3)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertIsNotNone(response.get_json()['import_id'])
        task = self._task()
        self.assertEqual(task.status, ManualScanTask.STATUS_SUCCEEDED)       # the findings are real: delivered
        self.assertEqual(task.job.status, ms.SUCCEEDED)
        self.assertIn('Incomplete scan: Trivy could not determine the version of some Maven dependencies '
                      '(reported 3 times)', task.error)
        self.assertEqual(task.error_i18n['params'], {'count': 3})
        self.assertEqual(db.session.query(NativeFinding).count(), 1)         # the report was imported as usual

    def test_the_note_is_fixed_text_and_a_count(self):
        self._post(maven_versions_unresolved=2, scanner_error=WARNING)
        task = self._task()
        self.assertNotIn('Child dependencies', task.error)
        self.assertNotIn('WARN', task.error)

    def test_no_field_leaves_the_task_as_it_was(self):
        self.assertEqual(self._post().status_code, 200)
        task = self._task()
        self.assertEqual((task.status, task.error, task.error_i18n), (ManualScanTask.STATUS_SUCCEEDED, None, None))

    def test_a_non_number_is_ignored_and_the_report_is_still_imported(self):
        response = self._post(maven_versions_unresolved='many')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        task = self._task()
        self.assertEqual((task.status, task.error), (ManualScanTask.STATUS_SUCCEEDED, None))

    def test_the_count_reads_a_zero_a_negative_and_a_scanner_that_is_not_trivy_as_none(self):
        from services.manual_scan_callback_service import _unresolved_count
        self.assertEqual([_unresolved_count('Trivy', value) for value in ('0', '-4', 'many', '', None, '2', 5)],
                         [0, 0, 0, 0, 0, 2, 5])
        self.assertEqual(_unresolved_count('Trivy Image', '3'), 3)
        self.assertEqual(_unresolved_count('Semgrep', '3'), 0)

    def test_an_absurd_count_is_bounded(self):
        self._post(maven_versions_unresolved=10 ** 12)
        self.assertIn('(reported 1000000 times)', self._task().error)

    def test_a_scanner_failure_shows_its_failure_not_the_note(self):
        response = self._post(exit_code=2, maven_versions_unresolved=3, scanner_error='boom')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        task = self._task()
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertNotIn('Incomplete scan', task.error)

    def test_the_note_is_shown_in_turkish_with_the_count(self):
        from flask_babel import force_locale
        from utils.stored_text import i18n_text
        self._post(maven_versions_unresolved=3)
        task = self._task()
        with self.app.test_request_context(), force_locale('tr'):
            shown = i18n_text(task.error, task.error_i18n)
        self.assertTrue(shown.startswith('Eksik tarama: Trivy'), shown)
        self.assertIn('(3 kez bildirildi)', shown)

    def test_the_scan_page_marks_the_task_with_the_warning_chip_and_the_note(self):
        self._post(maven_versions_unresolved=3)
        self.login(self.maintainer.id)
        html = self.client.get(f'/scans/{self.job.id}').get_data(as_text=True)
        self.assertIn('Incomplete scan: Trivy could not determine the version of some Maven dependencies', html)
        self.assertRegex(html, r'var\(--sev-medium\)[^<]*</span>\s*<span>Delivered</span>')

    def test_the_scan_page_keeps_the_clean_chip_for_a_complete_scan(self):
        self._post()
        self.login(self.maintainer.id)
        html = self.client.get(f'/scans/{self.job.id}').get_data(as_text=True)
        self.assertNotIn('Incomplete scan', html)
        self.assertRegex(html, r'var\(--ok\)[^<]*</span>\s*<span>Delivered</span>')
