"""The runner delivers a failed scanner's exit code and last output, and the callback records them.

Until now `run-scanner` exited with the scanner's own code, so a failed scanner ended the pod before the uploader
ran: the callback carried nothing, and the scan page showed only the Kubernetes Job condition. Checked here:

- `run-scanner` exits 0 whatever the scanner did: the outcome is in the exit and metadata files for the uploader; a
  binary the image lacks is recorded as 127 with the reason instead of a traceback;
- a failed scanner's stderr tail is kept, redacted and bounded (300 characters), and only when it failed;
- the redaction (security review L2): the runner and the dashboard mask with the same table; env-style names
  (`SEMGREP_APP_TOKEN=`, `AWS_SECRET_ACCESS_KEY=`, `:_authToken=`), `Basic <base64>`, a quoted password and the common
  token prefixes are masked, ordinary words are not, and every pattern is linear on 100 KB built to make it backtrack;
- `upload-report` sends it as `scanner_error`, with an empty file when there is no report;
- the callback fails the task with what the exit code means and the output, imports nothing, keeps an empty
  receipt, answers a retried empty delivery the same way, and never stores a token the scanner echoed.
"""
import hashlib
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = Path(__file__).resolve().parent.parent


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_failure', ROOT / 'scan-runner' / 'runner.py')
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


def _run(runner, tmp_path, scanner, scanner_argv):
    reports = tmp_path / 'reports'
    files = {'report': reports / 'report.json', 'exit': reports / 'report.exit-code', 'meta': reports / 'task.json'}
    rc = runner.run_scanner(['--scanner', scanner, '--report-kind', 'report', '--report', str(files['report']),
                             '--exit-file', str(files['exit']), '--meta-file', str(files['meta']),
                             '--attempt', '1', '--', *scanner_argv])
    meta = json.loads(files['meta'].read_text(encoding='utf-8'))
    return rc, files['exit'].read_text(encoding='utf-8'), meta


# -- run-scanner ------------------------------------------------------------------------------------------------------

def test_a_failed_scanner_leaves_its_code_and_redacted_tail_and_the_container_goes_on(tmp_path, monkeypatch):
    runner = _runner()
    _fake_binary(tmp_path, 'semgrep',
                 '#!/bin/sh\n'
                 'echo "config location \\`/opt/scan-runner/rules/bundled\\` is not a file or directory" >&2\n'
                 'echo "Authorization: Bearer abcdefghijklmnop glpat-abcdefghijklmnop" >&2\n'
                 'exit 7\n', monkeypatch)
    monkeypatch.setenv('SEMGREP_VERSION', '1.177.0')
    rc, exit_text, meta = _run(runner, tmp_path, 'Semgrep', ['scan', '--config', runner.BUNDLED_RULES_PATH, '/src'])
    assert rc == 0                                   # the pod goes on to the next scanner and the uploader
    assert exit_text == '7'
    assert meta['exit_code'] == 7
    assert 'is not a file or directory' in meta['error_tail']
    assert 'abcdefghijklmnop' not in meta['error_tail'] and '[REDACTED]' in meta['error_tail']
    assert len(meta['error_tail']) <= runner.ERROR_TAIL_CHARS
    assert meta['ruleset_version'].startswith('bundled@')


def test_a_scanner_that_succeeds_records_no_tail(tmp_path, monkeypatch):
    runner = _runner()
    _fake_binary(tmp_path, 'trivy', '#!/bin/sh\necho "2026-10-01 INFO scanning" >&2\nexit 0\n', monkeypatch)
    rc, exit_text, meta = _run(runner, tmp_path, 'Trivy', ['fs', '/src'])
    assert (rc, exit_text, meta['exit_code']) == (0, '0', 0)
    assert 'error_tail' not in meta


def test_the_tail_is_the_last_300_characters_of_a_long_error(tmp_path, monkeypatch):
    runner = _runner()
    _fake_binary(tmp_path, 'osv-scanner',
                 '#!/bin/sh\ni=0\nwhile [ $i -lt 400 ]; do echo "line $i of a long complaint" >&2; i=$((i+1)); done\n'
                 'echo "END" >&2\nexit 127\n', monkeypatch)
    rc, exit_text, meta = _run(runner, tmp_path, 'OSV-Scanner', ['--format', 'json', '-r', '/src'])
    assert (rc, exit_text) == (0, '127')
    assert len(meta['error_tail']) == runner.ERROR_TAIL_CHARS
    assert meta['error_tail'].endswith('END')


def test_a_binary_the_image_lacks_is_127_with_the_reason(tmp_path, monkeypatch):
    runner = _runner()
    (tmp_path / 'bin').mkdir()
    monkeypatch.setenv('PATH', str(tmp_path / 'bin'))          # nothing on it
    rc, exit_text, meta = _run(runner, tmp_path, 'OSV-Scanner', ['--format', 'json', '-r', '/src'])
    assert (rc, exit_text, meta['exit_code']) == (0, '127', 127)
    assert meta['error_tail'].startswith('osv-scanner:')


def test_the_runner_redacts_what_the_dashboard_redacts():
    """Same shapes as services/scan_log_service.redact_log: the two are kept in step here, not by import."""
    runner = _runner()
    from services import scan_log_service
    from services.scan_log_service import redact_log
    # The same table, entry for entry: a pattern widened in one copy only fails here.
    assert ([(pattern.pattern, pattern.flags, replacement) for pattern, replacement in runner._REDACTIONS]
            == [(pattern.pattern, pattern.flags, replacement) for pattern, replacement in scan_log_service._REDACTIONS])
    text = ('https://user:supersecret@example.com/repo password=hunter2 token: abcdefghijklmnop '
            'glpat-abcdefghijklmnop ghp_abcdefghijklmnop \x1b[31mred\x1b[0m done')
    assert runner.redact(text) == redact_log(text)
    for secret in ('supersecret', 'hunter2', 'abcdefghijklmnop', '\x1b'):
        assert secret not in runner.redact(text)
    assert 'red done' in runner.redact(text)
    for sample in [leak for leak, _masked in LEAKS] + KEPT + [HOSTILE['a log full of secrets']]:
        assert runner.redact(sample) == redact_log(sample)


# -- redaction (security review L2) ----------------------------------------------------------------------------------

#: What a scanner echoes, and what the runner and the dashboard make of it. The first five are the review's samples
#: that came through unmasked; the next five its samples that were masked before and still are.
LEAKS = [
    ('SEMGREP_APP_TOKEN=sgp_1234567890abcdef refused', 'SEMGREP_APP_TOKEN=[REDACTED] refused'),
    ('export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
     'export AWS_SECRET_ACCESS_KEY=[REDACTED]'),
    ('PASSWORD "s3cr3t" is wrong', 'PASSWORD [REDACTED] is wrong'),
    ('Basic dXNlcjpwYXNz header', 'Basic [REDACTED] header'),
    ('//registry.npmjs.org/:_authToken=npm_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789',
     '//registry.npmjs.org/:_authToken=[REDACTED]'),
    ('fatal: https://oauth2:glpat-aBcDeFgHiJkLmNoPqRsT@gitlab.example.com/g/p.git',
     'fatal: https://[REDACTED]@gitlab.example.com/g/p.git'),
    ('Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl', 'Authorization: [REDACTED] [REDACTED]'),
    ('token: abcdefghijklmnop', 'token: [REDACTED]'),
    ('password=hunter2 next', 'password=[REDACTED] next'),
    ('glpat-aBcDeFgHiJkLmNoPqRsT ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789 github_pat_11ABCDEFG0_aBcDeFgHiJ '
     'sec_live_aBcDeFgHiJkLmNoP', '[REDACTED] [REDACTED] [REDACTED] [REDACTED]'),
    # The same kinds in other spellings.
    ('//registry.npmjs.org/:_auth=dXNlcjpwYXNzd29yZA==', '//registry.npmjs.org/:_auth=[REDACTED]'),
    ('authorization: basic dXNlcjpwYXNz', 'authorization: [REDACTED] [REDACTED]'),
    ('{"password": "hunter2", "user": "bob"}', '{"password": [REDACTED], "user": "bob"}'),
    ('X-Api-Key: abc123 sent', 'X-Api-Key: [REDACTED] sent'),
    ('TRIVY_PASSWORD=pa55word trivy image x', 'TRIVY_PASSWORD=[REDACTED] trivy image x'),
    ('--registry-token=abc.def-ghi then', '--registry-token=[REDACTED] then'),
    ("db_passwd 'pa55'", 'db_passwd [REDACTED]'),
    ('key AKIAIOSFODNN7EXAMPLE used', 'key [REDACTED] used'),
    ('npm ERR! npm_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789 is invalid', 'npm ERR! [REDACTED] is invalid'),
    ('ghs_aBcDeFgHiJkLmNoPqRsTuVwXyZ012345 gldt-aBcDeFgHiJkLmNoPqRsT glcbt-64_aBcDeFgHiJkLmNoPqRsT '
     'dckr_pat_aBcDeFgHiJkLmNoPqRsT', '[REDACTED] [REDACTED] [REDACTED] [REDACTED]'),
    ('pulled with ya29.a0AfH6SMBx_aBcDeFgHiJkLmNoPqRsT', 'pulled with [REDACTED]'),
]

#: Text that must come through unchanged: a credential word inside another word or without `:`/`=` after it, the
#: names Kubernetes and parsers quote, a user name alone in a URL, and what Trivy and Semgrep print on a normal run.
KEPT = [
    'tokenizer failed on line 3',
    'the tokenizer, the secretary and the passwordless login',
    'secret scanning is enabled',
    'remote: HTTP Basic: Access denied. The provided password or token is incorrect',
    'use a personal access token instead of a password.',
    'author: Bob, oauth flow, authentication required',
    'unexpected token "}" in rule',
    'secrets "mscan-1-1" not found',
    'npm_config_registry=https://registry.npmjs.org/',
    'git clone https://user@gitlab.example.com/group/project.git',
    'INFO Detected OS family="debian" version="12.5" pkg_num=92',
    'Scanned /src/package-lock.json file and found 120 packages',
    'config location `/opt/scan-runner/rules/bundled` is not a file or directory',
]


def _hundred_kb(unit, head=''):
    """`head`, then `unit` over and over, whole, then spaces: 100 000 characters."""
    text = head + unit * ((100_000 - len(head)) // len(unit))
    return text + ' ' * (100_000 - len(text))


LOG_LINE = ('2026-10-01T10:00:00Z INFO scan DB_PASSWORD="pa55" Authorization: Basic dXNlcjpwYXNz '
            'https://u:p4ss@registry.example/x token abcdefghij SEMGREP_APP_TOKEN=sgp_1234567890abcdef\n')

#: 100 KB each, built to make a backtracking pattern re-read what it already read: a long run of name characters, a
#: credential word over and over with no separator, separators with no value, escapes and quotes never closed, a URL
#: login with no `@`. The patterns replaced here took seconds on the unclosed OSC and the URL; the review's suggested
#: name pattern took minutes on `tokentoken...`. Linear ones take milliseconds.
HOSTILE = {
    'one long word': _hundred_kb('a'),
    'credential words, no separator': _hundred_kb('token'),
    'credential names, no separator': _hundred_kb('SECRET_TOKEN_PASSWORD_'),
    'separators, no value': _hundred_kb('password=' + ' ' * 50 + ','),
    'unclosed OSC': _hundred_kb('\x1b]'),
    'unclosed CSI': _hundred_kb('0', head='\x1b['),
    'URL login, no @': _hundred_kb('a:', head='https://'),
    'quoted value, never closed': _hundred_kb('password "'),
    'scheme, then spaces': _hundred_kb('bearer' + ' ' * 100 + 'x'),
    'one long prefixed token': _hundred_kb('a', head='glpat-'),
    'a log full of secrets': _hundred_kb(LOG_LINE),
}


@pytest.fixture(scope='module')
def redactors():
    from services.scan_log_service import redact_log
    return {'runner': _runner().redact, 'dashboard': redact_log}


@pytest.mark.parametrize('text, masked', LEAKS, ids=[leak[:40] for leak, _masked in LEAKS])
def test_the_credential_shapes_scanners_echo_are_masked(redactors, text, masked):
    for where, redact in redactors.items():
        assert redact(text) == masked, where


@pytest.mark.parametrize('text', KEPT, ids=[kept[:40] for kept in KEPT])
def test_ordinary_text_is_not_masked(redactors, text):
    for where, redact in redactors.items():
        assert redact(text) == text, where


def test_the_tail_masks_an_env_style_token_before_it_is_cut():
    runner = _runner()
    tail = runner.error_tail(b'semgrep: error\nSEMGREP_APP_TOKEN=sgp_1234567890abcdef refused\n')
    assert tail == 'semgrep: error SEMGREP_APP_TOKEN=[REDACTED] refused'


@pytest.mark.parametrize('name', list(HOSTILE))
def test_redaction_is_linear_on_100_kb(redactors, name):
    text = HOSTILE[name]
    assert len(text) == 100_000
    for where, redact in redactors.items():
        started = time.perf_counter()
        masked = redact(text)
        elapsed = time.perf_counter() - started
        assert elapsed < 2.0, f'{where}: {name} took {elapsed:.2f}s on 100 KB'
        if name == 'a log full of secrets':
            for secret in ('pa55', 'dXNlcjpwYXNz', 'p4ss', 'abcdefghij', 'sgp_1234567890abcdef'):
                assert secret not in masked, (where, secret)
            assert masked.count('INFO scan') == text.count('INFO scan')


def _nested_repeats(source):
    """The repeats inside another repeat in a pattern (`(a+)+`), read from the parsed expression."""
    from re import _parser

    repeats = (_parser.MAX_REPEAT, _parser.MIN_REPEAT, _parser.POSSESSIVE_REPEAT)
    found = []

    def subpatterns(value):
        if isinstance(value, _parser.SubPattern):
            yield value
        elif isinstance(value, (list, tuple)):
            for item in value:
                yield from subpatterns(item)

    def walk(pattern, inside):
        for op, av in pattern:
            if op in repeats:
                if inside:
                    found.append(f'{op} {av[0]}..{av[1]}')
                for child in subpatterns(av[2]):
                    walk(child, True)
            else:
                for child in subpatterns(av):
                    walk(child, inside)

    walk(_parser.parse(source), False)
    return found


def test_no_redaction_pattern_nests_a_repeat():
    assert _nested_repeats(r'(a+)+') and _nested_repeats(r'(?:x\s*)*y') and _nested_repeats(r'(?=(?:ab+)?)')
    assert not _nested_repeats(r'(?i)(?<![\w.-])(?=[\w.-]*?(?:ab|c[_-]?d))([\w.-]+\s*[:=]\s*)\S+')
    from services import scan_log_service
    for table in (_runner()._REDACTIONS, scan_log_service._REDACTIONS):
        for pattern, _replacement in table:
            assert _nested_repeats(pattern.pattern) == [], pattern.pattern


# -- upload-report ----------------------------------------------------------------------------------------------------

def test_upload_report_sends_the_scanner_error_and_an_empty_file_when_there_is_no_report(tmp_path, monkeypatch):
    runner = _runner()
    reports = tmp_path / 'reports'
    reports.mkdir()
    (reports / 'semgrep--report.exit-code').write_text('7', encoding='utf-8')
    (reports / 'semgrep--task.json').write_text(json.dumps(
        {'exit_code': 7, 'scanner_version': '1.177.0', 'ruleset_version': 'bundled@83dfb473e366',
         'error_tail': 'config location `/opt/scan-runner/rules/bundled` is not a file or directory'}),
        encoding='utf-8')
    token = tmp_path / 'token'
    token.write_text('secret-callback-token\n', encoding='utf-8')
    captured = []

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(request, timeout=None):
        captured.append(request)
        return Response()

    monkeypatch.setattr(runner.urllib.request, 'urlopen', urlopen)
    rc = runner.upload_report([
        '--callback-base', 'http://secops.test/', '--token-file', str(token), '--job', '15', '--attempt', '1',
        '--retries', '0', '--report',
        f"7:1:semgrep_report:{reports / 'semgrep--report.json'}:{reports / 'semgrep--report.exit-code'}:"
        f"{reports / 'semgrep--task.json'}"])
    assert rc == 0
    request = captured[0]
    assert request.full_url == 'http://secops.test/api/manual-scans/15/tasks/7/reports'
    body = request.data.decode('utf-8')
    assert 'name="exit_code"\r\n\r\n7\r\n' in body
    assert 'name="scanner_error"\r\n\r\nconfig location `/opt/scan-runner/rules/bundled` is not a file' in body
    assert 'name="checksum_sha256"\r\n\r\n' + hashlib.sha256(b'').hexdigest() in body
    # No report: the file part is empty.
    assert 'Content-Type: application/octet-stream\r\n\r\n\r\n--' in body


# -- the callback ------------------------------------------------------------------------------------------------------

from models import db  # noqa: E402
from models.manual_scan import ManualScanReport, ManualScanTask  # noqa: E402
from models.native import NativeTestImport  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import scan_runner_service as scan_runner  # noqa: E402
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase  # noqa: E402

MISSING_CONFIG = 'config location `/opt/scan-runner/rules/bundled` is not a file or directory'


class NoReportDeliveryTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue(scanners=['Semgrep'], semgrep_rulesets=[ms.SEMGREP_BUNDLED_RULES_PATH])
        result = scan_runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.task = self.job.tasks[0]
        self.token = self.transport.secret_data(f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']

    def _post(self, payload, **fields):
        fields.setdefault('attempt', self.task.attempt)
        fields.setdefault('report_kind', self.task.expected_report_kinds[0])
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        return self.client.post(self.report_url(self.job.id, self.task.id),
                                data=self.multipart(payload, **fields),
                                headers={'Authorization': f'Bearer {self.token}'},
                                content_type='multipart/form-data')

    def test_an_empty_delivery_with_a_failure_code_fails_the_task_with_the_reason(self):
        response = self._post(b'', exit_code=7, scanner_error=MISSING_CONFIG)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        body = response.get_json()
        self.assertEqual((body['scan_status'], body['task_status'], body['import_id']), ('failed', 'failed', None))
        self.assertIn('0.8.0', body['detail'])
        db.session.expire_all()
        task = db.session.get(ManualScanTask, self.task.id)
        self.assertEqual((task.status, task.exit_code), (ManualScanTask.STATUS_FAILED, 7))
        for expected in ('Semgrep exited with exit code 7 and produced no report', ms.SEMGREP_BUNDLED_RULES_PATH,
                         'release 0.8.0 or later', "The scanner's last output: " + MISSING_CONFIG):
            self.assertIn(expected, task.error)
        self.assertEqual([item['msgid'] for item in task.error_i18n][0],
                         '%(scanner)s exited with exit code %(exit_code)s and produced no report.')
        # the exit code, its meaning, PROD-02-F2-4's rule source, and the scanner's last output
        self.assertEqual(len(task.error_i18n), 4)
        self.assertIn('Rule source: the bundled open rules (MIT) carried by the runner image.', task.error)
        receipt = db.session.query(ManualScanReport).one()
        self.assertEqual((receipt.status, receipt.scan_status, receipt.size_bytes),
                         (ManualScanReport.STATUS_FAILED, 'failed', 0))
        self.assertEqual(receipt.error, task.error)
        self.assertEqual(task.job.status, ms.FAILED)
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)

    def test_a_retried_empty_delivery_records_the_same_outcome_once(self):
        first = self._post(b'', exit_code=7, scanner_error=MISSING_CONFIG).get_json()
        second = self._post(b'', exit_code=7, scanner_error=MISSING_CONFIG)
        self.assertEqual(second.status_code, 200, second.get_data(as_text=True))
        self.assertEqual(second.get_json()['receipt_id'], first['receipt_id'])
        self.assertEqual(db.session.query(ManualScanReport).count(), 1)
        self.assertEqual(db.session.get(ManualScanTask, self.task.id).status, ManualScanTask.STATUS_FAILED)

    def test_a_token_the_scanner_echoed_never_reaches_the_database(self):
        self._post(b'', exit_code=2, scanner_error='fatal: https://oauth2:glpat-secretsecretsecret@gitlab.example.com/x.git')
        db.session.expire_all()
        task = db.session.get(ManualScanTask, self.task.id)
        receipt = db.session.query(ManualScanReport).one()
        self.assertNotIn('glpat-secretsecretsecret', task.error)
        self.assertNotIn('glpat-secretsecretsecret', receipt.error)
        self.assertNotIn('glpat-secretsecretsecret', json.dumps(task.error_i18n))
        self.assertIn('[REDACTED]', task.error)
        self.assertIn('Semgrep failed (exit code 2)', task.error)

    def test_the_output_is_bounded_on_our_side_too(self):
        self._post(b'', exit_code=2, scanner_error='x' * 5000)
        db.session.expire_all()
        task = db.session.get(ManualScanTask, self.task.id)
        self.assertLess(len(task.error), 1000)
        self.assertIn('x' * 300, task.error)
        self.assertNotIn('x' * 301, task.error)

    def test_an_empty_delivery_with_exit_0_is_still_refused_as_a_report(self):
        """A scanner that says it succeeded and delivers nothing is not a failed scanner: the import refuses it."""
        response = self._post(b'', exit_code=0)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertNotEqual(response.get_json()['scan_status'], 'failed')
        self.assertEqual(db.session.get(ManualScanTask, self.task.id).status, ManualScanTask.STATUS_FAILED)


@pytest.mark.parametrize('exit_code', [7, 137, -9])
def test_the_dashboard_and_the_runner_agree_on_the_bound(exit_code):
    from services import scan_diagnostics_service as diagnostics
    assert _runner().ERROR_TAIL_CHARS == diagnostics.SCANNER_OUTPUT_CHARS
    assert diagnostics.explain_exit_code('Semgrep', exit_code) is not None
