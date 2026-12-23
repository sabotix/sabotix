"""RUNNER-01 part 1.5b: `scripts/runner_protocol_probe.py`, the fake runner for acceptance runs.

Run with `vm_pytest.sh --guard-lite <wt> runner01-p15c tests/test_runner_01_probe.py -q -n 2`.

- the probe's own table of wire names (paths, headers, fields, states) equals `services/runner_protocol.py` name by name,
  every other module-level constant of the probe is declared probe-only, and its report upload path is a real route;
- run against the real application through the Flask test client (the contract test's `FlaskOpener`), in `runner` mode
  with a queued Trivy job: exit 0, the job ends as the contract test's Trivy case ends (job and task succeeded, the
  runner's state `success`, every step in the stage timeline), the trace is stored in the offsets the probe sent
  (a repeated piece is taken as a repeat), and neither the runner token nor the job token is in the output;
- exit 3 with no job, exit 1 with a wrong token (status and error word printed, the token not), `--dry-run` takes no
  job, a usage error is exit 2, there is no `--insecure`, and a plain `http` address is refused but for localhost.
"""
import importlib.util
import io
import os
import re
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from models import db  # noqa: E402
from models.manual_scan import ManualScanJob, ManualScanLogArchive, ManualScanTask  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import runner_protocol as protocol  # noqa: E402
from services import scan_runner_registry as registry  # noqa: E402
from services import scan_runner_service as runner_service  # noqa: E402
from tests.manual_scan_test_utils import TRIVY_REPORT, ManualScanTestBase  # noqa: E402
from tests.test_runner_01_contract import FlaskOpener  # noqa: E402
from utils.audit import system_actor  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PROBE_PATH = ROOT / 'scripts' / 'runner_protocol_probe.py'
URL = 'http://localhost'
LONG_AGO = datetime(2000, 1, 1, tzinfo=timezone.utc)
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': '', 'MANUAL_SCAN_SCANNERS': 'Trivy,Semgrep,Gitleaks,Grype'}
WORDS = re.compile(r'\b(?:srt|mscan)_[0-9A-Za-z_-]{8,}')


def load_probe():
    """The probe as a single file, the way someone who copied it elsewhere runs it (no package, no dashboard imports)."""
    spec = importlib.util.spec_from_file_location('runner_protocol_probe_under_test', PROBE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProbeTableTest(ManualScanTestBase):
    """The table of wire names. It needs the application only for the route check."""

    def setUp(self):
        super().setUp()
        self.probe = load_probe()

    def test_every_wire_name_equals_the_dashboards_protocol_module(self):
        self.assertTrue(self.probe.WIRE)
        self.assertEqual(len(set(self.probe.WIRE)), len(self.probe.WIRE), 'a name is listed twice')
        for name in self.probe.WIRE:
            with self.subTest(name=name):
                self.assertTrue(hasattr(protocol, name), f'{name} is not in services/runner_protocol.py')
                self.assertEqual(getattr(self.probe, name), getattr(protocol, name))

    def test_every_other_constant_of_the_probe_is_declared_probe_only(self):
        constants = {name for name in vars(self.probe) if re.fullmatch(r'[A-Z][A-Z0-9_]*', name)}
        undeclared = constants - set(self.probe.WIRE) - set(self.probe.PROBE_ONLY)
        self.assertEqual(undeclared, set(), 'a constant is neither in WIRE nor in PROBE_ONLY')
        for name in self.probe.PROBE_ONLY:
            self.assertIn(name, constants)
        # A probe-only name that the dashboard module also has would be a copy that can drift: it belongs in WIRE.
        shared = {name for name in self.probe.PROBE_ONLY if hasattr(protocol, name)}
        self.assertEqual(shared, set())

    def test_the_probe_imports_nothing_from_the_dashboard(self):
        source = PROBE_PATH.read_text(encoding='utf-8')
        modules = set(re.findall(r'^(?:from|import)\s+([A-Za-z_][\w.]*)', source, re.M))
        stdlib = set(sys.stdlib_module_names)
        self.assertEqual({m.split('.')[0] for m in modules} - stdlib, set())

    def test_the_report_upload_path_is_a_route_of_the_application(self):
        path = self.probe.UPLOAD_PATH.format(job_id=7, task_id=11)
        endpoint, values = self.app.url_map.bind('localhost').match(path, method='POST')
        self.assertEqual((values['job_id'], values['task_id']), (7, 11))
        self.assertEqual(endpoint, 'manual_scans.submit_report')

    def test_the_report_kinds_are_the_first_kind_of_each_scanner(self):
        for scanner, kind in self.probe.SCANNER_REPORT_KINDS.items():
            with self.subTest(scanner=scanner):
                self.assertEqual(ms.REPORT_KINDS_BY_SCANNER[scanner][0], kind)

    def test_there_is_no_switch_to_turn_tls_verification_off(self):
        out = io.StringIO()
        self.assertEqual(self.probe.main(['--url', URL, '--token-file', 'x', '--insecure'], out=out), 2)
        source = PROBE_PATH.read_text(encoding='utf-8')
        self.assertNotIn('--insecure', source)
        self.assertNotIn('CERT_NONE', source)
        self.assertNotIn('check_hostname', source)


class ProbeRunTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS=RUNNER_MODE['MANUAL_SCAN_SCANNERS'])
        started = patch.object(runner_service, 'PROCESS_STARTED_AT', LONG_AGO)
        started.start()
        self.addCleanup(started.stop)
        no_client = patch.object(runner_service.k8s, 'default_client',
                                 side_effect=AssertionError('no cluster client for a runner job'))
        no_client.start()
        self.addCleanup(no_client.stop)
        self.dir = Path(tempfile.mkdtemp(prefix='runner-probe-')).resolve()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.probe = load_probe()
        self.report = self.dir / 'trivy-report.json'
        self.report.write_bytes(TRIVY_REPORT)

    def queued(self):
        job = self.enqueue(scanners=['Trivy'])
        self.enable_manual_scans(**RUNNER_MODE)
        return job.id

    def runner_token(self):
        runner, raw = registry.create_runner(name='probe-runner', actor=system_actor('test'))
        return runner, raw

    def token_file(self, raw):
        path = self.dir / 'runner.token'
        path.write_text(raw + '\n', encoding='utf-8')
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        return str(path)

    def run_probe(self, raw_token, *extra, scanner='Trivy', report=True):
        argv = ['--url', URL, '--token-file', self.token_file(raw_token), '--timeout', '20', *extra]
        if scanner:
            argv += ['--scanner', scanner]
        if report:
            argv += ['--report', str(self.report)]
        opener = FlaskOpener(self.app, self.dir)
        out = io.StringIO()
        code = self.probe.main(argv, opener=opener, out=out)
        return code, out.getvalue(), opener

    def fresh(self, job_id):
        db.session.expire_all()
        return db.session.get(ManualScanJob, job_id)

    def test_a_trivy_job_runs_end_to_end_with_exit_0(self):
        job_id = self.queued()
        runner, raw = self.runner_token()
        code, output, opener = self.run_probe(raw)
        self.assertEqual(code, 0, output)
        lines = output.splitlines()
        self.assertTrue(lines[0].startswith('verify ok'), lines)
        self.assertRegex(lines[1], rf'^job {job_id} attempt 1$')
        for expected in ('ack ok', 'trace 0-63 ok', 'trace 64-127 ok', 'trace 128-191 ok', 'trace 64-127 repeat ok',
                         'stages ok'):
            self.assertIn(expected, lines)
        self.assertTrue(any(line.startswith('upload ok') for line in lines), lines)
        self.assertTrue(lines[-1].startswith('done'), lines)
        # The order of the steps is the protocol's: verify, job, ack, trace (three pieces and a repeat), stages,
        # upload, final state.
        def at(prefix):
            return next(i for i, line in enumerate(lines) if line.startswith(prefix))
        order = [at(prefix) for prefix in ('verify ok', f'job {job_id} ', 'ack ok', 'trace 0-63 ok',
                                           'trace 64-127 repeat ok', 'stages ok', 'upload ok', 'done')]
        self.assertEqual(order, sorted(order))

        job = self.fresh(job_id)
        self.assertEqual(job.runner_state, protocol.STATE_SUCCESS)
        self.assertEqual(job.status, ms.SUCCEEDED)
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_SUCCEEDED})
        self.assertEqual(runner_service.reconcile_job(db.session, job), 'terminal')
        steps = [step[protocol.STEP_NAME] for step in opener.answers[-1][protocol.JOB_STEPS]]
        self.assertEqual(set(job.stage_timeline), set(steps))
        self.assertTrue(all(job.stage_timeline[name]['exit_code'] == 0 for name in steps), job.stage_timeline)
        self.assertEqual(opener.seen(protocol.STATUS_FORBIDDEN), [])
        self.assertEqual(opener.seen(protocol.STATUS_BAD_REQUEST), [])

        # The trace is stored once, in the offsets the probe sent: three 64-byte pieces, the repeat added nothing.
        stored = {row.container_name: row for row in
                  db.session.query(ManualScanLogArchive).filter_by(job_id=job_id, attempt=job.attempt)}
        first = stored[steps[0]]
        self.assertEqual(first.received_bytes, 192)
        self.assertEqual(first.text.count('probe trace line 00'), 1)
        self.assertEqual(first.text.count('probe trace line 01'), 1)
        self.assertEqual(first.text.count('probe trace line 02'), 1)

    def test_neither_token_is_in_the_output(self):
        self.queued()
        runner, raw = self.runner_token()
        code, output, opener = self.run_probe(raw)
        self.assertEqual(code, 0, output)
        job_token = opener.answers[-1][protocol.JOB_TOKEN]
        self.assertNotIn(raw, output)
        self.assertNotIn(job_token, output)
        self.assertNotIn(raw[len(registry.TOKEN_PREFIX):], output)
        self.assertEqual(WORDS.findall(output), [])

    def test_the_probe_scrubs_a_token_that_a_line_would_carry(self):
        probe = self.probe.Probe(URL, 'srt_' + 'a' * 40, timeout=5, opener=None, out=io.StringIO(),
                                 system_id='probe-x', scanner='Trivy')
        probe.job_token = 'mscan_' + 'b' * 30
        probe.say(f'oops {probe.runner_token} and {probe.job_token}')
        self.assertEqual(probe.out.getvalue().strip(), 'oops *** and ***')

    def test_exit_3_when_no_job_is_waiting(self):
        self.enable_manual_scans(**RUNNER_MODE)
        runner, raw = self.runner_token()
        code, output, _opener = self.run_probe(raw)
        self.assertEqual(code, 3, output)
        self.assertIn('verify ok', output)
        self.assertIn('no job available', output)
        self.assertNotIn(raw, output)

    def test_exit_1_with_a_wrong_token_prints_the_status_and_the_error_word_only(self):
        self.queued()
        wrong = 'srt_' + '0' * 40
        code, output, _opener = self.run_probe(wrong)
        self.assertEqual(code, 1, output)
        self.assertIn('status 403', output)
        self.assertIn('forbidden', output)
        self.assertNotIn(wrong, output)

    def test_dry_run_verifies_and_takes_no_job(self):
        job_id = self.queued()
        runner, raw = self.runner_token()
        code, output, _opener = self.run_probe(raw, '--dry-run', scanner=None, report=False)
        self.assertEqual(code, 0, output)
        self.assertEqual(len(output.splitlines()), 1)
        self.assertTrue(output.startswith('verify ok'))
        job = self.fresh(job_id)
        self.assertEqual(job.status, ms.QUEUED)
        self.assertIsNone(job.runner_id)

    def test_usage_errors_are_exit_2(self):
        runner, raw = self.runner_token()
        path = self.token_file(raw)
        out = io.StringIO()
        main = self.probe.main
        self.assertEqual(main(['--url', URL, '--token-file', path], out=out), 2)                      # no scanner
        self.assertEqual(main(['--url', URL, '--token-file', path, '--scanner', 'Trivy'], out=out), 2)  # no report
        self.assertEqual(main(['--url', URL, '--token-file', path, '--scanner', 'Nope',
                               '--report', str(self.report)], out=out), 2)
        self.assertEqual(main(['--url', 'http://dashboard.example.com', '--token-file', path, '--dry-run'],
                              out=out), 2)                                                           # plain http
        self.assertEqual(main(['--url', URL, '--token-file', str(self.dir / 'missing'), '--dry-run'], out=out), 2)
        (self.dir / 'empty').write_text('')
        self.assertEqual(main(['--url', URL, '--token-file', str(self.dir / 'empty'), '--dry-run'], out=out), 2)
        self.assertEqual(main(['--token-file', path], out=out), 2)                                   # no url
        self.assertNotIn(raw, out.getvalue())

    def test_the_token_is_never_taken_from_an_argument_or_the_environment(self):
        runner, raw = self.runner_token()
        out = io.StringIO()
        with patch.dict(os.environ, {'RUNNER_TOKEN': raw, 'RUNNER_CLONE_TOKEN': raw}):
            self.assertEqual(self.probe.main(['--url', URL, '--token', raw, '--dry-run'], out=out), 2)
            self.assertEqual(self.probe.main(['--url', URL, '--dry-run'], out=out), 2)
        self.assertNotIn(raw, out.getvalue())

    def test_a_plain_http_address_is_accepted_for_localhost_only(self):
        runner, raw = self.runner_token()
        path = self.token_file(raw)
        for url, expected in (('http://localhost', 0), ('http://127.0.0.1:8080', 0), ('https://dashboard.example.com', 0)):
            with self.subTest(url=url):
                opener = FlaskOpener(self.app, self.dir)
                code = self.probe.main(['--url', url, '--token-file', path, '--dry-run'], opener=opener,
                                       out=io.StringIO())
                self.assertEqual(code, expected)


if __name__ == '__main__':
    import unittest
    unittest.main()
