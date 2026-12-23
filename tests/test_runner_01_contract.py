"""RUNNER-01 contract: the dashboard's runner endpoints and the runner agent, written apart, meet here.

One process, no network. The real `RunnerClient` talks to the real Flask app: its opener is replaced by an adapter that
hands each request to the app's test client (`FlaskOpener`). A registered runner verifies, asks for jobs that the real
lease built with the real `scan_job_plan.build_plan` (Trivy, Semgrep, Gitleaks; Grype as far as routing allows), the
real in-process executor admits and runs each one with fake step commands (as tests/test_runner_01_in_process.py does),
and the state reports and trace chunks reach the real endpoints. The Trivy job's report goes through the real callback
(`runner.upload_report`, its `urlopen` handed to the test client too).

What the adapter changes, and why: the job answer names the runner's fixed directories (`/workspace`, `/tmp`, the
credential directories under `/var/run/secrets` and `/etc/image-registry`). The executor empties its work directories,
so a test cannot give it the real ones; the adapter moves those four prefixes into the test's temporary directory in the
answer's text, and nothing else. Each change of the answer is checked on the raw answer first.

Static part: the two protocol modules compared name by name, the names only one side has listed with the reason, and
every path and header name of both found in docs/runner-protocol.md.

Not covered here: TLS and redirects (tests/test_runner_01_agent_client.py), the uid switch (the Compose acceptance run),
a real scanner, a real clone, the `cache` and `volume` scanner data modes (part 2.4).
"""
import importlib
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import threading
import time
import types
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db  # noqa: E402
from models.manual_scan import ManualScanJob, ManualScanLogArchive, ManualScanTask  # noqa: E402
from models.native import NativeEnvironment  # noqa: E402
import services.k8s_scan_job_service as k8s  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import runner_lease_service as lease  # noqa: E402
from services import runner_protocol as dashboard_protocol  # noqa: E402
from services import scan_job_plan as plan  # noqa: E402
from services import scan_runner_registry as registry  # noqa: E402
from services import scan_runner_service as runner_service  # noqa: E402
from tests.manual_scan_test_utils import ENABLED_SETTINGS, TRIVY_REPORT, ManualScanTestBase  # noqa: E402
from tests.runner_01_agent_support import AGENT, SCAN_RUNNER, fill_cache  # noqa: E402
from utils.audit import system_actor  # noqa: E402

protocol = AGENT['protocol']
loop = AGENT['loop']
config = AGENT['config']
client_module = AGENT['client']
in_process = importlib.import_module('runner_agent.executors.in_process')

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / 'docs' / 'runner-protocol.md'
RUNNER_URL = 'https://dashboard.contract.example'
LONG_AGO = datetime(2000, 1, 1, tzinfo=timezone.utc)
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': '', 'MANUAL_SCAN_SCANNERS': 'Trivy,Semgrep,Gitleaks,Grype'}
#: A ceiling for one job (real steps, a 3-second trace interval, a back-off); not what a test asserts.
WAIT_SECONDS = 90

#: The fake step command: records what it was given in `<root>/probe` (found from its own path, as the job's
#: environment is the plan's), prints two lines, and for `run-scanner` holds while `probe/hold` exists and
#: `probe/release` does not. `upload-report` writes its request and waits for the test to answer it.
FAKE_STEP = r'''#!@PYTHON@
import json, os, sys, time

command = os.path.basename(sys.argv[0])
probe = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[0]))), 'probe')


def note(suffix, data):
    path = os.path.join(probe, command + suffix)
    with open(path + '.part', 'w') as handle:
        json.dump(data, handle)
    os.replace(path + '.part', path)


print(command + ' working', flush=True)
note('.json', {'args': sys.argv[1:], 'cwd': os.getcwd(), 'pid': os.getpid()})
if command == 'run-scanner' and os.path.exists(os.path.join(probe, 'hold')):
    note('.ready', os.getpid())
    deadline = time.time() + 120
    while not os.path.exists(os.path.join(probe, 'release')) and time.time() < deadline:
        print(command + ' still working', flush=True)
        time.sleep(0.2)
if command == 'upload-report':
    note('.request', {'args': sys.argv[1:], 'token': os.environ.get('@CALLBACK_ENV@', '')})
    done = os.path.join(probe, 'upload-report.done')
    deadline = time.time() + 120
    while not os.path.exists(done) and time.time() < deadline:
        time.sleep(0.05)
    code = open(done).read().strip() if os.path.exists(done) else '1'
    print(command + ' finished', flush=True)
    sys.exit(int(code or 1))
print(command + ' finished', flush=True)
'''

#: The four prefixes of the runner's fixed directories in a job answer (see the module docstring).
_FIXED = re.compile(r'(?<=["=:\s])(/workspace|/tmp|/var/run/secrets|/etc/image-registry)(?=[/"\':,\s]|$)')


def _runner_module():
    spec = importlib.util.spec_from_file_location('scan_runner_runner_01_contract', os.path.join(SCAN_RUNNER,
                                                                                               'runner.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Answer:
    """What `urlopen` returns, made from a test client response."""

    def __init__(self, response):
        self.status = response.status_code
        self.headers = response.headers
        self._data = response.get_data()

    def getcode(self):
        return self.status

    def read(self, size=-1):
        return self._data if size is None or size < 0 else self._data[:size]

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FlaskOpener:
    """The transport of the real `RunnerClient`: each request goes to the app's test client (one per opener, so the
    agent's thread has its own). Records every call; keeps each job answer as the dashboard sent it (`answers`) and
    hands the runner the answer with its fixed directories moved under `root`."""

    def __init__(self, app, root):
        self.client = app.test_client()
        self.root = str(root)
        self.calls = []
        self.answers = []
        self.lock = threading.Lock()

    def _move(self, match):
        return {'/workspace': f'{self.root}/workspace', '/tmp': f'{self.root}/tmp',
                '/var/run/secrets': f'{self.root}/secrets',
                '/etc/image-registry': f'{self.root}/secrets/image-registry'}[match.group(1)]

    def open(self, request, timeout=None):
        parts = urlsplit(request.full_url)
        target = parts.path + (f'?{parts.query}' if parts.query else '')
        response = self.client.open(target, method=request.get_method(), data=request.data or b'',
                                    headers=list(request.header_items()))
        answer = _Answer(response)
        try:
            error = json.loads(answer._data or b'null')
        except ValueError:
            error = None
        with self.lock:
            self.calls.append(SimpleNamespace(method=request.get_method(), path=parts.path, status=answer.status,
                                              headers=dict(response.headers),
                                              error=error.get('error') if isinstance(error, dict) else None))
        if parts.path.endswith(protocol.PATH_REQUEST_JOB) and answer.status == protocol.STATUS_JOB:
            raw = answer._data.decode('utf-8')
            with self.lock:
                self.answers.append(json.loads(raw))
            answer._data = _FIXED.sub(self._move, raw).encode('utf-8')
        return answer

    def seen(self, status, error=None):
        with self.lock:
            return [c for c in self.calls if c.status == status and (error is None or c.error == error)]


class ContractTestCase(ManualScanTestBase):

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
        self.root = Path(tempfile.mkdtemp(prefix='runner-contract-')).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        for folder in ('workspace', 'tmp', 'commands', 'probe', 'data', 'bin', 'secrets'):
            (self.root / folder).mkdir()
        script = FAKE_STEP.replace('@PYTHON@', sys.executable).replace('@CALLBACK_ENV@', in_process.CALLBACK_TOKEN_ENV)
        for command in in_process.SUPPORTED_COMMANDS:
            path = self.root / 'commands' / command
            path.write_text(script)
            path.chmod(0o755)
        self.executors = []
        self.threads = []
        self.uploads = []
        self.runner_module = _runner_module()
        self.addCleanup(self._end_everything)

    def _end_everything(self):
        (self.root / 'probe' / 'release').touch()
        (self.root / 'probe' / 'upload-report.done').write_text('1')
        for thread in self.threads:
            thread.join(60)
        for executor in self.executors:
            executor.reap_orphans()
        ready = self.root / 'probe' / 'run-scanner.ready'
        if ready.exists():
            pid = json.loads(ready.read_text())
            try:
                with open(f'/proc/{pid}/cmdline', 'rb') as handle:
                    ours = str(self.root / 'commands').encode() in handle.read()
            except OSError:
                ours = False
            if ours:
                os.kill(pid, signal.SIGKILL)            # only a process this test's fake command started

    # -- the runner ----------------------------------------------------------------------------------------------------

    def scanners(self, *binaries):
        for binary in binaries:
            path = self.root / 'bin' / binary
            path.write_text('#!/bin/sh\nexit 0\n')
            path.chmod(0o755)

    def executor(self, **extra):
        options = {'workspace_dir': str(self.root / 'workspace'), 'tmp_dir': str(self.root / 'tmp'),
                   'commands_dir': str(self.root / 'commands'), 'data_dir': str(self.root / 'data'),
                   'credential_roots': [str(self.root / 'secrets')], 'wipe_unmounted_work_dirs': True,
                   'harden_process': False, 'kill_grace_seconds': 0.5, 'kill_verify_seconds': 10}
        options.update(extra)
        runner = SimpleNamespace(url=RUNNER_URL + '/', tls_ca_file=None,
                                 output_limit_bytes=protocol.TRACE_STAGE_MAX_BYTES)
        executor = in_process.InProcessExecutor(
            options, runner, identity=in_process.OwnUser(),
            base_environ={'PATH': str(self.root / 'bin'), 'LANG': 'C.UTF-8'},
            on_unverified=lambda: self.fail('the executor could not verify that a job ended'))
        self.executors.append(executor)
        return executor

    def agent(self, raw_token, executor=None):
        executor = executor or self.executor()
        cfg = config.RunnerConfig(url=RUNNER_URL, token=raw_token, executor='in-process', name='contract-runner',
                                  check_interval=3)
        client = client_module.RunnerClient(RUNNER_URL, timeout=5, version='contract', use_env_proxy=False)
        opener = FlaskOpener(self.app, self.root)
        client._opener = opener
        agent = loop.Agent(cfg, client, executor, system_id='s_contract', version='contract',
                           clock=time.monotonic, sleep=lambda seconds: time.sleep(min(seconds, 0.05)),
                           random=lambda: 0.0)
        agent.opener = opener
        return agent

    def registered(self, **kwargs):
        runner, raw = registry.create_runner(name=kwargs.pop('name', 'contract-runner'),
                                             actor=system_actor('test'), **kwargs)
        return runner, raw

    def queued(self, scanner, environment=None):
        job = self.enqueue(environment=environment, scanners=[scanner])
        self.enable_manual_scans(**RUNNER_MODE)
        return job.id

    def reset_probe(self):
        """Each job starts with an empty probe directory, but for `hold` (set by the test before the job)."""
        for entry in (self.root / 'probe').iterdir():
            if entry.name != 'hold':
                entry.unlink()

    def fresh(self, job_id):
        db.session.expire_all()
        return db.session.get(ManualScanJob, job_id)

    # -- driving one job -----------------------------------------------------------------------------------------------

    def serve_upload(self, reports):
        """Answer the fake uploader's request: write the reports it names (`reports`: scanner kind -> bytes, others
        get none and no upload), run the real `upload_report` against the app, and let the step end."""
        request_path = self.root / 'probe' / 'upload-report.request'
        if not request_path.exists():
            return
        request = json.loads(request_path.read_text())
        request_path.unlink()
        args = request['args']
        self.assertEqual(args[:2], [protocol.UPLOAD_CALLBACK_FLAG, RUNNER_URL])     # the runner's own address
        specs = [args[i + 1] for i, arg in enumerate(args) if arg == '--report']
        payloads = {}
        for spec in specs:
            _task, _attempt, kind, path, exit_path, meta_path = spec.split(':', 5)
            if kind not in reports:
                continue
            for target in (path, exit_path, meta_path):
                os.makedirs(os.path.dirname(target), exist_ok=True)
            Path(path).write_bytes(reports[kind])
            Path(exit_path).write_text('0')
            Path(meta_path).write_text(json.dumps({'scanner_version': '0.77.0'}))
            payloads[kind] = path
        code = 0
        if payloads:
            upload_client = self.app.test_client()

            def urlopen(req, timeout=None):
                response = upload_client.open(urlsplit(req.full_url).path, method=req.get_method(), data=req.data,
                                              headers=list(req.header_items()))
                self.uploads.append(response.status_code)
                if response.status_code >= 300:
                    raise urllib.error.HTTPError(req.full_url, response.status_code, 'refused', response.headers,
                                                 io.BytesIO(response.get_data()))
                return _Answer(response)

            quiet_time = types.SimpleNamespace(sleep=lambda seconds: None, time=time.time)
            with patch.dict(os.environ, {self.runner_module.CALLBACK_TOKEN_ENV: request['token']}), \
                    patch('urllib.request.urlopen', urlopen), \
                    patch.object(self.runner_module, 'time', quiet_time):
                code = self.runner_module.upload_report(args)
        (self.root / 'probe' / 'upload-report.done').write_text(str(code))

    def drive(self, agent, *, reports=None, hook=None):
        """`agent.run_once()` in a thread of its own while this thread answers the uploader and calls `hook`."""
        result = {}
        self.reset_probe()

        def work():
            try:
                result['outcome'] = agent.run_once()
            except BaseException as exc:      # noqa: BLE001 - handed to the test's thread
                result['error'] = exc

        thread = threading.Thread(target=work, name='runner-01-contract-agent', daemon=True)
        self.threads.append(thread)
        thread.start()
        deadline = time.monotonic() + WAIT_SECONDS
        try:
            while thread.is_alive():
                self.assertLess(time.monotonic(), deadline, 'the job did not end')
                if hook is not None:
                    hook()
                self.serve_upload(reports or {})
                thread.join(0.05)
        finally:
            if thread.is_alive():
                agent.stop_requested = agent.abort_requested = True
                (self.root / 'probe' / 'release').touch()
                (self.root / 'probe' / 'upload-report.done').write_text('1')
                thread.join(60)
        if 'error' in result:
            raise result['error']
        return result['outcome']

    def wait_for(self, path):
        deadline = time.monotonic() + WAIT_SECONDS
        while not path.exists():
            self.assertLess(time.monotonic(), deadline, f'{path.name} did not appear')
            time.sleep(0.02)

    # -- the job answer ------------------------------------------------------------------------------------------------

    def assert_answer_shape(self, answer):
        """Field by field: every key the dashboard sends is one the runner's protocol names, and back."""
        self.assertEqual(set(answer), {protocol.JOB_ID, protocol.JOB_TOKEN, protocol.JOB_ATTEMPT, protocol.JOB_CONTRACT,
                                       protocol.JOB_INFO, protocol.JOB_RUNNER_INFO, protocol.JOB_STEPS,
                                       protocol.JOB_CREDENTIALS, protocol.JOB_VOLUMES, protocol.JOB_FILES,
                                       protocol.JOB_IMAGES})
        self.assertEqual(answer[protocol.JOB_CONTRACT], protocol.CONTRACT)
        self.assertEqual(set(answer[protocol.JOB_INFO]), {protocol.JOB_INFO_KIND, protocol.JOB_INFO_PROJECT_ID,
                                                          protocol.JOB_INFO_ENVIRONMENT_ID})
        self.assertEqual(answer[protocol.JOB_INFO][protocol.JOB_INFO_KIND], protocol.JOB_KIND_REPOSITORY)
        self.assertEqual(set(answer[protocol.JOB_RUNNER_INFO]), {protocol.RUNNER_INFO_TIMEOUT,
                                                                 protocol.RUNNER_INFO_TRACE_INTERVAL,
                                                                 protocol.RUNNER_INFO_KEEPALIVE})
        self.assertEqual(answer[protocol.JOB_IMAGES], {protocol.IMAGE_ZAP: None, protocol.IMAGE_BUILD: None})
        self.assertEqual(answer[protocol.JOB_FILES], [])
        step_keys = {protocol.STEP_NAME, protocol.STEP_COMMAND, protocol.STEP_IMAGE, protocol.STEP_ARGS,
                     protocol.STEP_ENV, protocol.STEP_WORKING_DIR, protocol.STEP_USER, protocol.STEP_CREDENTIALS,
                     protocol.STEP_MOUNTS}
        for step in answer[protocol.JOB_STEPS]:
            self.assertLessEqual(set(step), step_keys, step[protocol.STEP_NAME])
            self.assertIn(step[protocol.STEP_COMMAND], protocol.STEP_COMMANDS)
            self.assertEqual(step[protocol.STEP_IMAGE], protocol.STEP_IMAGE_RUNNER)
            self.assertNotIn(protocol.UPLOAD_CALLBACK_FLAG, ' '.join(step[protocol.STEP_ARGS]))
        credential_keys = {protocol.CREDENTIAL_NAME, protocol.CREDENTIAL_FILES, protocol.CREDENTIAL_PATH,
                           protocol.CREDENTIAL_MODE}
        for credential in answer[protocol.JOB_CREDENTIALS]:
            self.assertEqual(set(credential), credential_keys)
            self.assertTrue(any(credential[protocol.CREDENTIAL_PATH].startswith(root + '/')
                                or credential[protocol.CREDENTIAL_PATH] == root
                                for root in in_process.DEFAULT_CREDENTIAL_ROOTS),
                            credential[protocol.CREDENTIAL_PATH])
        volume_keys = {protocol.VOLUME_NAME, protocol.VOLUME_TYPE, protocol.VOLUME_SIZE_LIMIT,
                       protocol.VOLUME_READ_ONLY, protocol.VOLUME_SOURCE}
        for volume in answer[protocol.JOB_VOLUMES]:
            self.assertLessEqual(set(volume), volume_keys)

    def assert_ran_to_success(self, job_id, agent):
        job = self.fresh(job_id)
        self.assertEqual(job.runner_state, protocol.STATE_SUCCESS)
        steps = [step[protocol.STEP_NAME] for step in agent.opener.answers[-1][protocol.JOB_STEPS]]
        self.assertEqual(set(job.stage_timeline), set(steps))
        self.assertTrue(all(job.stage_timeline[name]['exit_code'] == 0 for name in steps), job.stage_timeline)
        stored = {row.container_name: row.text
                  for row in db.session.query(ManualScanLogArchive).filter_by(job_id=job_id, attempt=job.attempt)}
        for step in agent.opener.answers[-1][protocol.JOB_STEPS]:
            self.assertIn(f'{step[protocol.STEP_COMMAND]} working', stored.get(step[protocol.STEP_NAME], ''))
        self.assertEqual(agent.opener.seen(protocol.STATUS_FORBIDDEN), [])
        self.assertEqual(agent.opener.seen(protocol.STATUS_BAD_REQUEST), [])
        return job

    # -- tests ---------------------------------------------------------------------------------------------------------

    def test_a_trivy_job_runs_end_to_end_and_its_report_is_imported(self):
        self.scanners('trivy')
        job_id = self.queued('Trivy')
        runner, raw = self.registered()
        agent = self.agent(raw)
        verified = agent.verify()
        self.assertEqual(verified.runner_id, runner.id)
        self.assertTrue(verified.accepts_contract())

        outcome = self.drive(agent, reports={kind: TRIVY_REPORT for kind in ms.REPORT_KINDS_BY_SCANNER['Trivy']})
        self.assertEqual(outcome, loop.Outcome('job', 0))
        self.assert_answer_shape(agent.opener.answers[-1])
        self.assertEqual(self.uploads, [200])
        # A runner with no scanner data of its own gets today's arguments: it downloads at scan time.
        scanner = self.scanner_step(agent.opener.answers[-1], 'Trivy')
        self.assertNotIn('--skip-db-update', scanner[protocol.STEP_ARGS])
        self.assertNotIn('--offline-scan', scanner[protocol.STEP_ARGS])
        job = self.assert_ran_to_success(job_id, agent)
        self.assertEqual(job.status, ms.SUCCEEDED)
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_SUCCEEDED})
        self.assertEqual(runner_service.reconcile_job(db.session, job), 'terminal')
        # The clone token reached the checkout in its environment variable, never in an argument.
        checkout = json.loads((self.root / 'probe' / 'checkout.json').read_text())
        self.assertNotIn(ENABLED_SETTINGS['MANUAL_SCAN_CLONE_TOKEN'], ' '.join(checkout['args']))

    @staticmethod
    def scanner_step(answer, scanner):
        [step] = [step for step in answer[protocol.JOB_STEPS] if step[protocol.STEP_COMMAND] == 'run-scanner'
                  and step[protocol.STEP_ARGS][step[protocol.STEP_ARGS].index('--scanner') + 1] == scanner]
        return step

    @staticmethod
    def data_mounts(step):
        return {mount[protocol.MOUNT_SUB_PATH]: mount for mount in step[protocol.STEP_MOUNTS]
                if isinstance(mount, dict) and mount.get(protocol.MOUNT_VOLUME) == protocol.VOLUME_SCANNER_DB}

    def test_a_cache_runner_with_its_data_runs_a_trivy_job_with_the_skip_flags_and_no_offline_scan(self):
        """RUNNER-01 part 2.4 end to end: the real `build_plan` for a runner that announced `cache`, the real agent and
        executor, the data in the runner's own directory (made as the refresher makes it)."""
        self.scanners('trivy')
        fill_cache(self.root / 'data')
        job_id = self.queued('Trivy')
        _runner, raw = self.registered()
        agent = self.agent(raw, self.executor(scanner_data='cache'))
        features = agent.info()[protocol.INFO_FEATURES]
        self.assertEqual(features[protocol.FEATURE_SCANNER_DATA], 'cache')
        self.assertIn('Trivy', features[protocol.FEATURE_SCANNERS])
        outcome = self.drive(agent, reports={kind: TRIVY_REPORT for kind in ms.REPORT_KINDS_BY_SCANNER['Trivy']})
        self.assertEqual(outcome, loop.Outcome('job', 0))
        answer = agent.opener.answers[-1]
        self.assert_answer_shape(answer)
        args = self.scanner_step(answer, 'Trivy')[protocol.STEP_ARGS]
        at = args.index('--cache-dir') + 2
        self.assertEqual(args[at:at + 2], ['--skip-db-update', '--skip-java-db-update'])
        self.assertNotIn('--offline-scan', args)
        mounts = self.data_mounts(self.scanner_step(answer, 'Trivy'))
        self.assertEqual(set(mounts), {'trivy/db', 'trivy/java-db'})
        self.assertTrue(all(mount[protocol.MOUNT_READ_ONLY] for mount in mounts.values()))
        [volume] = [v for v in answer[protocol.JOB_VOLUMES] if v[protocol.VOLUME_NAME] == protocol.VOLUME_SCANNER_DB]
        self.assertEqual(volume[protocol.VOLUME_TYPE], protocol.VOLUME_TYPE_PROVIDED)
        self.assertEqual(self.uploads, [200])
        job = self.assert_ran_to_success(job_id, agent)
        self.assertEqual(job.status, ms.SUCCEEDED)

    def test_a_grype_job_runs_on_a_cache_runner_from_the_data_it_keeps(self):
        self.scanners('grype')
        fill_cache(self.root / 'data')
        job_id = self.queued('Grype')
        _runner, raw = self.registered()
        agent = self.agent(raw, self.executor(scanner_data='cache'))
        self.assertIn('Grype', agent.info()[protocol.INFO_FEATURES][protocol.FEATURE_SCANNERS])
        self.assertEqual(self.drive(agent), loop.Outcome('job', 0))
        step = self.scanner_step(agent.opener.answers[-1], 'Grype')
        env = step[protocol.STEP_ENV]
        self.assertEqual(env['GRYPE_DB_AUTO_UPDATE'], 'false')
        self.assertEqual(env['GRYPE_DB_CACHE_DIR'], '/tmp/grype-db')                          # inside the work directory
        self.assertEqual(set(self.data_mounts(step)), {'grype'})
        volumes = [v[protocol.VOLUME_NAME] for v in agent.opener.answers[-1][protocol.JOB_VOLUMES]]
        self.assertNotIn('grype-db', volumes)                                                  # no 6 GiB scratch volume
        job = self.assert_ran_to_success(job_id, agent)
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_IMPORTING})

    def test_a_cache_runner_without_the_data_of_a_scanner_is_not_given_a_job_for_it(self):
        self.scanners('trivy', 'grype')
        fill_cache(self.root / 'data', ['trivy-db', 'trivy-java-db'])              # Grype's database is still missing
        other = NativeEnvironment(name='Contract second', product_id=self.project.id,   # one active scan per Environment
                                  source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(other)
        db.session.commit()
        trivy_job, grype_job = self.queued('Trivy'), self.queued('Grype', environment=other)
        _runner, raw = self.registered()
        executor = self.executor(scanner_data='cache')
        executor.maintenance_due = lambda feed_mode: False                         # no refresh thread in this test
        agent = self.agent(raw, executor)
        scanners = agent.info()[protocol.INFO_FEATURES][protocol.FEATURE_SCANNERS]
        self.assertIn('Trivy', scanners)
        self.assertNotIn('Grype', scanners)
        self.assertEqual(self.drive(agent, reports={kind: TRIVY_REPORT
                                                    for kind in ms.REPORT_KINDS_BY_SCANNER['Trivy']}),
                         loop.Outcome('job', 0))
        self.assertEqual(self.fresh(trivy_job).runner_state, protocol.STATE_SUCCESS)
        self.assertEqual(agent.run_once().kind, 'idle')                            # and the Grype job waits
        self.assertEqual(self.fresh(grype_job).status, ms.QUEUED)

    def test_a_job_for_a_volume_runner_is_not_given_to_a_cache_runner(self):
        self.scanners('trivy')
        fill_cache(self.root / 'data')
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
        job_id = self.queued('Trivy')
        _runner, raw = self.registered()
        agent = self.agent(raw, self.executor(scanner_data='cache'))
        self.assertEqual(agent.run_once().kind, 'idle')
        self.assertEqual(self.fresh(job_id).status, ms.QUEUED)

    def run_without_report(self, scanner, binary):
        self.scanners(binary)
        job_id = self.queued(scanner)
        _runner, raw = self.registered()
        agent = self.agent(raw)
        self.assertEqual(self.drive(agent), loop.Outcome('job', 0))
        self.assert_answer_shape(agent.opener.answers[-1])
        job = self.assert_ran_to_success(job_id, agent)
        # No report was delivered: the job waits for it within the grace, as after a completed pod.
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_IMPORTING})
        self.assertFalse(job.is_terminal)
        self.assertEqual(runner_service.reconcile_job(db.session, job), 'complete')

    def test_a_semgrep_job_runs_and_waits_for_its_report(self):
        self.run_without_report('Semgrep', 'semgrep')

    def test_a_gitleaks_job_runs_and_waits_for_its_report(self):
        self.run_without_report('Gitleaks', 'gitleaks')

    def test_a_grype_job_is_not_leased_to_a_runner_that_cannot_give_its_database_a_place(self):
        self.scanners('trivy', 'grype')
        job_id = self.queued('Grype')
        _runner, raw = self.registered()
        agent = self.agent(raw)
        self.assertNotIn('Grype', agent.info()[protocol.INFO_FEATURES][protocol.FEATURE_SCANNERS])
        self.assertEqual(agent.run_once().kind, 'idle')
        self.assertEqual(self.fresh(job_id).status, ms.QUEUED)
        self.assertEqual(agent.opener.answers, [])

        # Routing is what keeps it away: announced anyway, the answer binds /grype-db and the executor refuses it.
        with patch.dict(in_process.UNRUNNABLE_SCANNERS[protocol.SCANNER_DATA_NONE], clear=True):
            announcing = self.agent(raw)
            self.assertEqual(announcing.run_once(), loop.Outcome('job', 0))
        bound = {mount.get(protocol.MOUNT_PATH) for step in announcing.opener.answers[-1][protocol.JOB_STEPS]
                 for mount in step[protocol.STEP_MOUNTS] if isinstance(mount, dict)}
        self.assertIn('/grype-db', bound)
        job = self.fresh(job_id)
        self.assertEqual((job.runner_state, job.runner_failure_reason),
                         (protocol.STATE_FAILED, protocol.REASON_RUNNER_REFUSED))
        self.assertFalse((self.root / 'probe' / 'checkout.json').exists())     # nothing ran

    def test_a_cancel_reaches_the_runner_as_canceling_and_ends_cancelled(self):
        self.scanners('trivy')
        job_id = self.queued('Trivy')
        _runner, raw = self.registered()
        agent = self.agent(raw)
        (self.root / 'probe' / 'hold').touch()
        ready = self.root / 'probe' / 'run-scanner.ready'
        cancelled = []

        def cancel_when_running():
            if not cancelled and ready.exists():
                cancelled.append(ms.cancel_manual_scan(db.session, self.fresh(job_id), reason='stop'))

        self.assertEqual(self.drive(agent, hook=cancel_when_running), loop.Outcome('job', 0))
        self.assertEqual(cancelled, [True])
        self.assertTrue([c for c in agent.opener.calls
                         if c.headers.get(protocol.HEADER_JOB_STATUS) == protocol.JOB_STATUS_CANCELING])
        job = self.fresh(job_id)
        self.assertEqual((job.status, job.runner_state), (ms.CANCELLED, protocol.STATE_CANCELLED))
        self.assertFalse((self.root / 'probe' / 'upload-report.json').exists())
        self.assertEqual(os.listdir(self.root / 'workspace'), [])

    def test_a_paused_runner_and_a_runner_without_the_scanner_get_no_job(self):
        self.scanners('trivy')
        job_id = self.queued('Semgrep')
        runner, raw = self.registered()
        agent = self.agent(raw)
        self.assertEqual(agent.run_once().kind, 'idle')          # Semgrep is not among its scanners
        self.assertEqual(self.fresh(job_id).status, ms.QUEUED)

        self.scanners('semgrep')
        registry.update_runner(runner, actor=system_actor('test'), paused=True)
        self.assertEqual(agent.run_once().kind, 'idle')          # paused
        self.assertEqual(self.fresh(job_id).status, ms.QUEUED)
        self.assertEqual(agent.opener.answers, [])

    def test_a_locked_licence_hands_out_no_job_and_the_token_is_kept(self):
        self.scanners('trivy')
        job_id = self.queued('Trivy')
        _runner, raw = self.registered()
        agent = self.agent(raw)
        state = {'status': 'expired', 'required': True}
        with patch('services.licence_gate.locked', return_value=state), \
                patch('services.licence_service.licence_required', return_value=True):
            self.assertEqual(agent.run_once(), loop.Outcome('licence', protocol.BACKOFF_MAX_SECONDS))
        self.assertEqual(len(agent.opener.seen(protocol.STATUS_FORBIDDEN, protocol.ERROR_LICENCE_NOT_VALID)), 1)
        self.assertEqual(self.fresh(job_id).status, ms.QUEUED)
        self.assertEqual(agent.cfg.token, raw)
        self.assertIsNotNone(agent.verify())                     # the same token, accepted again

    def test_a_locked_licence_in_the_middle_of_a_job_does_not_drop_it(self):
        self.scanners('trivy')
        job_id = self.queued('Trivy')
        _runner, raw = self.registered()
        agent = self.agent(raw)
        (self.root / 'probe' / 'hold').touch()
        ready = self.root / 'probe' / 'run-scanner.ready'
        patches = [patch('services.licence_gate.locked', return_value={'status': 'expired', 'required': True}),
                   patch('services.licence_service.licence_required', return_value=True)]
        phase = []

        def lock_then_unlock():
            if not phase and ready.exists():
                for item in patches:
                    item.start()
                phase.append('locked')
            elif phase == ['locked'] and agent.opener.seen(protocol.STATUS_FORBIDDEN,
                                                           protocol.ERROR_LICENCE_NOT_VALID):
                for item in patches:
                    item.stop()
                phase.append('unlocked')
                (self.root / 'probe' / 'release').touch()

        try:
            outcome = self.drive(agent, reports={kind: TRIVY_REPORT
                                                 for kind in ms.REPORT_KINDS_BY_SCANNER['Trivy']},
                                 hook=lock_then_unlock)
        finally:
            if phase == ['locked']:
                for item in patches:
                    item.stop()
        self.assertEqual(phase, ['locked', 'unlocked'])
        self.assertEqual(outcome, loop.Outcome('job', 0))
        job = self.fresh(job_id)
        self.assertEqual((job.status, job.runner_state), (ms.SUCCEEDED, protocol.STATE_SUCCESS))
        # Every 403 was the licence's; the job was neither dropped nor stopped.
        refused = agent.opener.seen(protocol.STATUS_FORBIDDEN)
        self.assertTrue(refused)
        self.assertEqual({call.error for call in refused}, {protocol.ERROR_LICENCE_NOT_VALID})
        self.assertEqual(self.uploads, [200])

    def test_the_contract_range_feed_mode_and_job_paths_agree(self):
        _runner, raw = self.registered()
        self.enable_manual_scans(**RUNNER_MODE)
        response = self.client.post(f'{protocol.API_PREFIX}{protocol.PATH_REQUEST_JOB}',
                                    json={'token': raw, 'system_id': 's_contract',
                                          'info': {'name': 'x', 'version': '1', 'executor': 'in-process',
                                                   'contract': protocol.CONTRACT + 5, 'features': {}}})
        self.assertEqual(response.status_code, protocol.STATUS_NO_JOB)
        self.assertEqual(protocol.parse_contract_range(response.headers[protocol.HEADER_CONTRACT_RANGE]),
                         lease.contract_range())
        self.assertIn(protocol.parse_feed_mode(response.headers[protocol.HEADER_FEED_MODE]), (True, False))
        adapter = self.app.url_map.bind('runner.test')
        for method, path in ((protocol.METHOD_UPDATE_JOB, protocol.job_path(7)),
                             (protocol.METHOD_TRACE, protocol.trace_path(7))):
            _endpoint, values = adapter.match(protocol.API_PREFIX + path, method=method)
            self.assertEqual(values, {'job_id': 7})
        for method, path in ((protocol.METHOD_VERIFY, protocol.PATH_VERIFY),
                             (protocol.METHOD_RESET_TOKEN, protocol.PATH_RESET_TOKEN),
                             (protocol.METHOD_REQUEST_JOB, protocol.PATH_REQUEST_JOB)):
            adapter.match(protocol.API_PREFIX + path, method=method)


# -- static: the two protocol modules ----------------------------------------------------------------------------------

#: Names only the dashboard's module has, and why the runner needs none of them.
DASHBOARD_ONLY = {
    # The refusal words: the runner acts on the status code; of the `error` word it reads only the licence one.
    'ERROR_FORBIDDEN': 'the runner reads the 403 itself', 'ERROR_INVALID_INFO': 'a 400 the runner logs',
    'ERROR_INVALID_RANGE': 'a 400 the runner logs', 'ERROR_INVALID_REQUEST': 'a 400 the runner logs',
    'ERROR_INVALID_STAGE': 'a 400 the runner logs', 'ERROR_INVALID_STATE': 'a 400 the runner logs',
    'ERROR_INVALID_SYSTEM_ID': 'a 400 the runner logs', 'ERROR_LEASE_RACE': 'the runner reads the 409 itself',
    'ERROR_RANGE_MISMATCH': 'the runner reads the 416 and its Range header', 'ERROR_TOO_LARGE': 'the runner reads 413',
    'ERROR_TOO_MANY_FAILURES': 'the runner reads 429',
    # Database words and the dashboard's own limits.
    'FINAL_STATES': 'the repeat rule of the state report', 'STATE_LEASED': 'a runner_state value, never on the wire',
    'REQUEST_BODY_MAX_BYTES': 'the verify and request body limit; the runner keeps info under INFO_MAX_BYTES',
    'REQUEST_JOB_LIMIT': 'the rate limit text made from REQUEST_RATE_PER_MINUTE',
    # Helpers: each side formats or parses its half of the same value; compared below.
    'content_range_value': 'Content-Range, compared with content_range', 'flask_rule': 'the blueprint rule of a path',
    'parse_content_range': 'Content-Range, compared with content_range',
    'range_value': 'Range, compared with parse_range',
}
#: Names only the runner's module has, and why the dashboard needs none of them.
RUNNER_ONLY = {
    'BACKOFF_MAX_SECONDS': 'the runner\'s own back-off ceiling',
    'FOLLOWED_REDIRECTS': 'which redirects the runner follows',
    # Plain HTTP the runner sends; the dashboard parses the body whatever the type says.
    'CONTENT_TYPE_JSON': 'sent, not checked', 'CONTENT_TYPE_TRACE': 'sent, not checked',
    'HEADER_ACCEPT': 'sent, not checked', 'HEADER_CONTENT_TYPE': 'sent, not checked',
    'HEADER_USER_AGENT': 'sent, not checked',
    # The dashboard's name for it is k8s.SCANNER_DB_SUBPATHS (compared below).
    'SCANNER_DB_SUB_PATHS': 'compared with k8s.SCANNER_DB_SUBPATHS',
    # Helpers: compared below with the dashboard's half.
    'content_range': 'compared with parse_content_range', 'job_path': 'compared with the blueprint rule',
    'trace_path': 'compared with the blueprint rule', 'parse_range': 'compared with range_value',
    'parse_contract_range': 'compared with the 204 contract header', 'parse_feed_mode': 'compared with the feed header',
}


def _public(module):
    return {name: value for name, value in vars(module).items()
            if not name.startswith('_') and not isinstance(value, types.ModuleType)}


def test_the_two_protocol_modules_agree_name_by_name():
    dashboard, runner = _public(dashboard_protocol), _public(protocol)
    for name in sorted(set(dashboard) & set(runner)):
        assert not callable(dashboard[name]), name
        assert dashboard[name] == runner[name], name
    assert set(dashboard) - set(runner) == set(DASHBOARD_ONLY)
    assert set(runner) - set(dashboard) == set(RUNNER_ONLY)


def test_the_helpers_of_the_two_sides_read_each_other():
    assert dashboard_protocol.parse_content_range(protocol.content_range(10, 5)) == (10, 14)
    assert dashboard_protocol.content_range_value(10, 14) == protocol.content_range(10, 5)
    assert protocol.parse_range(dashboard_protocol.range_value(42)) == 42
    assert protocol.job_path(7) == dashboard_protocol.PATH_JOB.format(job_id=7)
    assert protocol.trace_path(7) == dashboard_protocol.PATH_TRACE.format(job_id=7)


def test_the_dashboard_names_match_the_rest_of_the_dashboard():
    assert int(ms.RUNNER_CONTRACT_VERSION) == protocol.CONTRACT == dashboard_protocol.CONTRACT
    assert protocol.SCANNER_DB_SUB_PATHS == tuple(k8s.SCANNER_DB_SUBPATHS)
    assert protocol.VOLUME_SCANNER_DB == k8s.SCANNER_DB_VOLUME_NAME
    assert tuple(plan.STEP_COMMANDS) == protocol.STEP_COMMANDS
    assert set(plan.CREDENTIAL_VOLUMES.values()) <= {
        protocol.CREDENTIAL_CLONE, protocol.CREDENTIAL_CALLBACK, protocol.CREDENTIAL_IMAGE_REGISTRY,
        protocol.CREDENTIAL_REGISTRY_CA, protocol.CREDENTIAL_BUILD_REGISTRY, protocol.CREDENTIAL_DAST_LOGIN}
    assert set(in_process.SUPPORTED_COMMANDS) <= set(protocol.STEP_COMMANDS)
    assert lease.RUNNER_ACK_SECONDS == protocol.RUNNER_ACK_SECONDS
    assert lease.RUNNER_LEASE_SECONDS == protocol.RUNNER_LEASE_SECONDS


def test_every_path_and_header_is_in_the_protocol_document():
    code = '\n'.join(re.findall(r'`([^`]+)`', DOC.read_text(encoding='utf-8')))     # the document's code spans
    for module in (dashboard_protocol, protocol):
        for name, value in vars(module).items():
            if name.startswith(('PATH_', 'HEADER_')) or name in ('API_PREFIX', 'TRACE_STAGE_PARAM'):
                found = re.search(r'(?<![A-Za-z0-9_-])' + re.escape(value) + r'(?![A-Za-z0-9_-])', code)
                assert found, f'{module.__name__}.{name} = {value!r} is not in {DOC.name}'
