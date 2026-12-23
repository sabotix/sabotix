"""RUNNER-01 part 3.1 (design 7.2, 9.6): DAST scans in the `in-process` executor of a runner that runs in the ZAP image.

Run with `vm_pytest.sh --guard-lite <wt> runner01-p31 tests/test_runner_01_dast_in_process.py -q -n 2`.

The job answers here are the dashboard's own: the DAST Job manifest rendered for a runner that keeps its ZAP image
(`scan_job_plan.render_manifest(..., own_zap_image=True)`, no ZAP image setting at all), turned into steps by
`plan_from_manifest`, with the pod's paths moved into a temporary directory (`_moved`: one pass over the answer, so the
arguments stay the Job's arguments with only the place of each directory changed). The step commands are small Python
scripts that record what they see into a probe directory; the ZAP image is a directory with an executable `zap.sh` and
a jar; the seed copy of ZAP's home is a directory with `.ZAP` and `.ZAP_D`. Names resolve through an injected resolver.

What this file pins:

* the runner announces ZAP (its version from the jar) and the tag `dast` only when it finds ZAP; without it a DAST job
  is refused;
* web, API (address and repository document) and login scans run: `runner-tools` is recorded as done without a
  process, `zap-home-seed` copies the seed into ZAP's home, the ZAP step gets the Job's arguments byte for byte, its
  `SECOPS_STAGE` lines reach the trace under `scanner-zap`, and the uploader runs;
* the exit codes 0, 1, 2, 78 and 79 run-scanner writes reach the uploader unchanged; a run-scanner that fails fails the
  job;
* the scan login's files exist only while the ZAP step runs (the uploader does not see them, nothing is left after the
  job); the API document likewise;
* a target, document, login check or token endpoint address that is private is refused with `destination_refused`, at
  admission and again right before the ZAP step; `allowed_target_cidrs` and `allow_private_targets` open it;
* the refusals of a DAST answer this executor does not run as written;
* on the dashboard: an `in-process` runner is leased a DAST job without the ZAP image setting (`images.zap` null) and
  the answer is admitted by the executor; any other runner still needs the setting and fails with today's sentence;
  `dast_runner_gate` and `scan_job_plan` agree; the `SECOPS_STAGE` markers of a runner trace reach the scan page.

The off-origin rule of the login token (the token goes only to the target's origin) is run-scanner's own and stays
pinned in tests/test_dast_20d_runner_auth.py; this executor runs run-scanner unchanged.
"""
import importlib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from models import db
from models.manual_scan import ManualScanJob, ScanRunner
from services import scan_job_plan as plan
from tests.runner_01_agent_support import AGENT, JOB_TOKEN, RUNNER_TOKEN
from tests.test_dast_20b_job_manifest import _job as web_job
from tests.test_dast_20b_job_manifest import _settings as dast_settings
from tests.test_dast_20b_job_manifest import _task as web_task
from tests.test_dast_20d_manifest import CHECK, _login_job
from tests.test_dast_20c_api_trigger import HOST, ZAP_IMAGE
from tests.test_dast_20e_manifest import CONFIG_MAP, DOC_URL, _repo_job, _url_job
from tests.test_runner_01_dast_gate import IN_PROCESS, KUBERNETES, UNPINNED
from tests.test_runner_01_dast_gate import _Base as GateBase
from tests.test_runner_01_dast_gate import runner_info as gate_runner_info

protocol = AGENT['protocol']
base = AGENT['executors.base']
in_process = importlib.import_module('runner_agent.executors.in_process')

RUNNER_URL = 'https://runner-view.example'
WAIT_SECONDS = 30
PUBLIC = '93.184.215.14'
LOGIN_SECRET = 'login-secret-' + 'L' * 20
TOKEN_URL = 'https://app.example.com/oauth/token'
SPEC_TEXT = 'openapi: 3.0.0\ninfo: {title: shop, version: "1"}\npaths: {}\n'

FAKE_COMMAND = r'''#!@PYTHON@
import json, os, sys

name = os.path.basename(sys.argv[0])
args = sys.argv[1:]
probe = os.environ['PROBE_DIR']


def flag(prefix):
    for arg in args:
        if arg.startswith(prefix):
            return arg[len(prefix):]
    return None


def value(option):
    return args[args.index(option) + 1] if option in args else None


def listing(path):
    return sorted(os.listdir(path)) if path and os.path.isdir(path) else None


record = {'argv': sys.argv, 'cwd': os.getcwd(), 'home': os.environ.get('HOME'),
          'containerized': os.environ.get('IS_CONTAINERIZED'),
          'login_files': listing(os.environ.get('PROBE_LOGIN_DIR')),
          'spec_files': listing(os.environ.get('PROBE_SPEC_DIR'))}
code = 0
if name == 'run-scanner':
    login = flag('--zap-login-dir=')
    secret = os.path.join(login, 'secret') if login else None
    record['login_secret'] = open(secret).read() if secret and os.path.exists(secret) else None
    spec = os.environ.get('PROBE_SPEC_DIR')
    record['spec_text'] = (open(os.path.join(spec, 'openapi.yaml')).read()
                           if spec and os.path.exists(os.path.join(spec, 'openapi.yaml')) else None)
    record['home_entries'] = listing(os.environ.get('HOME'))
    exit_file = value('--exit-file')
    os.makedirs(os.path.dirname(exit_file), exist_ok=True)
    for stage in os.environ.get('PROBE_STAGES', 'reachability scan report').split():
        print('SECOPS_STAGE ' + stage, flush=True)
    with open(exit_file, 'w') as handle:
        handle.write(os.environ.get('PROBE_ZAP_CODE', '0'))
    code = int(os.environ.get('PROBE_EXIT', '0'))
elif name == 'upload-report':
    record['exit_codes'] = {}
    for index, arg in enumerate(args):
        if arg == '--report':
            parts = args[index + 1].split(':')
            path = parts[4]
            record['exit_codes'][parts[2]] = open(path).read() if os.path.exists(path) else None
with open(os.path.join(probe, name + '.json'), 'w') as handle:
    json.dump(record, handle)
print(name + ' finished')
sys.exit(code)
'''


class Sink:
    def __init__(self):
        self.stages = {}
        self.logs = {}

    def stage(self, name, record):
        self.stages[name] = {**self.stages.get(name, {}), **record}

    def log(self, name, lines):
        self.logs.setdefault(name, []).extend([lines] if isinstance(lines, str) else lines)

    def image(self, name, ref):
        pass


def make_layout(root):
    """A runner's directories under `root`: the work directories, ZAP's two, the commands, the credential and file
    roots, the ZAP image (`zap/`) and the seed copy of its home."""
    root = Path(os.path.realpath(str(root)))
    work = SimpleNamespace(
        root=root, workspace=root / 'workspace', tmp=root / 'tmp', commands=root / 'commands', probe=root / 'probe',
        data=root / 'data', bin=root / 'bin', secrets=root / 'secrets', spec=root / 'spec', zap=root / 'zap',
        no_zap=root / 'no-zap', zap_wrk=root / 'zap-wrk', zap_home=root / 'zap-home', seed=root / 'zap-home-seed',
        executors=[], handles=[])
    for folder in (work.workspace, work.tmp, work.commands, work.probe, work.data, work.bin, work.secrets, work.spec,
                   work.zap, work.no_zap, work.zap_wrk, work.zap_home, work.seed / '.ZAP' / 'policies',
                   work.seed / '.ZAP_D' / 'scripts'):
        folder.mkdir(parents=True)
    launcher = work.zap / 'zap.sh'
    launcher.write_text('#!/bin/sh\nexit 0\n')
    launcher.chmod(0o755)
    (work.zap / 'zap-2.16.1.jar').write_text('')
    (work.seed / '.ZAP' / 'policies' / 'API-Minimal.policy').write_text('<policy/>\n')
    (work.seed / '.ZAP_D' / 'scripts' / 'loader.js').write_text('// a script\n')
    for command in ('run-scanner', 'upload-report', 'checkout'):
        path = work.commands / command
        path.write_text(FAKE_COMMAND.replace('@PYTHON@', sys.executable))
        path.chmod(0o755)
    (work.commands / 'runner.py').write_text('# the agent\n')
    # The pod's directories and where this runner keeps them (`_moved`).
    work.places = {'/zap/wrk': work.zap_wrk, '/home/zap': work.zap_home, '/opt/scan-runner': work.commands,
                   '/workspace': work.workspace, '/tmp': work.tmp, '/var/run/secrets': work.secrets,
                   '/var/run/secops-dast-spec': work.spec}
    return work


@pytest.fixture
def layout(tmp_path):
    work = make_layout(tmp_path)
    yield work
    for executor in work.executors:
        for handle in work.handles:
            executor.cleanup(handle)


def _resolver(table):
    def resolve(host, port):
        if host not in table:
            raise OSError('no such host')
        return list(table[host])
    return resolve


def make_executor(layout, table=None, *, zap=True, **options):
    settings = {'workspace_dir': str(layout.workspace), 'tmp_dir': str(layout.tmp),
                'commands_dir': str(layout.commands), 'data_dir': str(layout.data),
                'credential_roots': [str(layout.secrets)], 'file_roots': [str(layout.spec)],
                'zap_dir': str(layout.zap if zap else layout.no_zap), 'zap_work_dir': str(layout.zap_wrk),
                'zap_home_dir': str(layout.zap_home), 'zap_home_seed_dir': str(layout.seed),
                'wipe_unmounted_work_dirs': True, 'harden_process': False, 'kill_grace_seconds': 0.2,
                'kill_verify_seconds': 10}
    settings.update(options)
    runner = SimpleNamespace(url=RUNNER_URL + '/', tls_ca_file=None, output_limit_bytes=protocol.TRACE_STAGE_MAX_BYTES)
    executor = in_process.InProcessExecutor(
        settings, runner, identity=in_process.OwnUser(),
        base_environ={'PATH': str(layout.bin), 'LANG': 'C.UTF-8'}, on_unverified=lambda: None,
        resolver=_resolver({'app.example.com': [PUBLIC]} if table is None else table), local_networks=())
    layout.executors.append(executor)
    return executor


def _moved(layout, value):
    """`value` with every pod directory of `layout.places` replaced by the layout's, in one pass (a replaced path is never
    replaced again)."""
    pattern = re.compile(r'(?<![\w/.-])(' + '|'.join(re.escape(place) for place in
                                                     sorted(layout.places, key=len, reverse=True)) + r')(?![\w.-])')
    return json.loads(pattern.sub(lambda match: str(layout.places[match.group(1)]), json.dumps(value)))


def _api_task(source):
    return SimpleNamespace(id=7, scanner='ZAP', scope_paths=[],
                           expected_report_kinds=list(ms.job_report_kinds('ZAP', {'zap_api_source': source})))


def _manifest(job, tasks):
    """The Job manifest the dashboard renders for a runner that keeps its own ZAP image: no ZAP image setting."""
    return plan.render_manifest(job, tasks, settings=dast_settings(MANUAL_SCAN_IMAGE__ZAP=None), own_zap_image=True)


def _answer(layout, job=None, tasks=None, *, spec=False):
    """The job answer for `job` as `build_plan` writes it for an `in-process` runner, moved into the layout, with the
    probe variables added to the two steps that run a command."""
    job = job or web_job()
    tasks = tasks or [web_task()]
    manifest = _manifest(job, tasks)
    secret_data = {k8s.callback_secret_name(job.id, job.attempt): {'token': JOB_TOKEN},
                   k8s.dast_login_secret_name(job.id, job.attempt): {
                       'kind': 'client_credentials', 'token_url': TOKEN_URL, 'client_id': 'shop-scan-client',
                       'secret': LOGIN_SECRET, 'username': '', 'scope': ''}}
    config_map_data = {CONFIG_MAP: {'openapi.yaml': SPEC_TEXT}} if spec else {}
    parts = plan.plan_from_manifest(manifest, secret_data=secret_data, config_map_data=config_map_data,
                                    zap_image=plan.PLACEHOLDER_ZAP_IMAGE)
    answer = _moved(layout, {
        'id': job.id, 'token': JOB_TOKEN, 'attempt': job.attempt, 'contract': protocol.CONTRACT,
        'job_info': {'kind': 'dast', 'project_id': 31, 'environment_id': 3},
        'runner_info': {'timeout': parts['timeout'], 'trace_update_interval': 3, 'keepalive': 30},
        'steps': parts['steps'], 'credentials': parts['credentials'], 'volumes': parts['volumes'],
        'files': parts['files'], 'images': {'zap': None, 'build': None}})
    _probe_env(layout, answer)
    return answer, manifest


def _probe_env(layout, answer, **extra):
    for step in answer['steps']:
        if step['command'] in ('run-scanner', 'upload-report'):
            step['env'].update({'PROBE_DIR': str(layout.probe),
                                'PROBE_LOGIN_DIR': str(layout.secrets / 'secops-dast-login'),
                                'PROBE_SPEC_DIR': str(layout.spec), **extra})


def _step(answer, name):
    return next(step for step in answer['steps'] if step['name'] == name)


def _run(layout, executor, job):
    sink = Sink()
    handle = executor.start(job, sink)
    layout.handles.append(handle)
    deadline = time.monotonic() + WAIT_SECONDS
    while executor.poll(handle).state == base.Status.RUNNING:
        assert time.monotonic() < deadline, 'the job did not end'
        time.sleep(0.02)
    return handle, executor.poll(handle), sink


def _probe(layout, name):
    path = layout.probe / f'{name}.json'
    return json.loads(path.read_text()) if path.exists() else None


def _entries(path):
    return sorted(os.listdir(path)) if os.path.isdir(path) else []


# -- what the runner announces ------------------------------------------------------------------------------------------

def test_a_runner_in_the_zap_image_announces_zap_and_the_dast_tag(layout):
    features = make_executor(layout).features()
    assert features[protocol.FEATURE_SCANNERS] == {'ZAP': '2.16.1'}
    assert features[protocol.FEATURE_TAGS_SUPPORTED] == ['dast']
    assert features[protocol.FEATURE_VOLUMES] == []


def test_a_runner_without_zap_announces_neither_and_refuses_a_dast_job(layout):
    executor = make_executor(layout, zap=False)
    features = executor.features()
    assert 'ZAP' not in features[protocol.FEATURE_SCANNERS]
    assert features[protocol.FEATURE_TAGS_SUPPORTED] == []
    answer, _ = _answer(layout)
    with pytest.raises(base.Refusal) as refused:
        executor.admit(answer)
    assert refused.value.reason == protocol.REASON_RUNNER_REFUSED


def test_the_answer_for_this_runner_names_no_zap_image(layout):
    answer, manifest = _answer(layout)
    assert answer['images'] == {'zap': None, 'build': None}
    assert [step['name'] for step in answer['steps']] == ['runner-tools', 'scanner-zap', 'uploader']
    assert _step(answer, 'scanner-zap')['image'] == 'zap'
    assert plan.PLACEHOLDER_ZAP_IMAGE not in json.dumps(answer)
    assert not k8s.admission_violations(manifest, zap_image_ref=plan.PLACEHOLDER_ZAP_IMAGE)


# -- running a scan -----------------------------------------------------------------------------------------------------

def test_a_web_scan_runs_with_the_jobs_arguments_and_its_stage_lines(layout):
    executor = make_executor(layout)
    answer, manifest = _answer(layout)
    executor.admit(answer)
    _handle, status, sink = _run(layout, executor, answer)
    assert status.state == base.Status.SUCCESS, sink.stages

    # runner-tools: recorded as done, one line, no process
    assert sink.stages['runner-tools']['exit_code'] == 0
    assert sink.stages['runner-tools']['reason'] == in_process.STAGE_COMPLETED
    assert sink.logs['runner-tools'] == [
        "runner-tools: the runner's commands are in place in this runner (runner.py, run-scanner)."]
    # the ZAP step: the Job's arguments, byte for byte (only the directories moved), in ZAP's work directory
    zap = _probe(layout, 'run-scanner')
    container = next(c for c in manifest['spec']['template']['spec']['initContainers'] if c['name'] == 'scanner-zap')
    assert zap['argv'][1:] == _step(answer, 'scanner-zap')['args'] == _moved(layout, container['args'])
    assert zap['argv'][0] == str(layout.commands / 'run-scanner')
    assert zap['cwd'] == str(layout.zap_wrk)
    assert (zap['home'], zap['containerized']) == (str(layout.zap_home), 'true')
    assert zap['home_entries'] == []                       # a web scan has no seed step
    # its SECOPS_STAGE lines reach the trace under the step's name, which the scan page reads
    assert sink.logs['scanner-zap'][:3] == ['SECOPS_STAGE reachability', 'SECOPS_STAGE scan', 'SECOPS_STAGE report']
    assert sink.stages['scanner-zap']['exit_code'] == 0
    # the uploader ran and read run-scanner's exit file
    assert _probe(layout, 'upload-report')['exit_codes']['zap_report'] == '0'
    assert set(sink.stages) == {'runner-tools', 'scanner-zap', 'uploader'}


@pytest.mark.parametrize('code', ['0', '1', '2', '78', '79'])
def test_the_exit_code_run_scanner_writes_reaches_the_uploader_unchanged(layout, code):
    executor = make_executor(layout)
    answer, _ = _answer(layout)
    _probe_env(layout, answer, PROBE_ZAP_CODE=code)
    _handle, status, sink = _run(layout, executor, answer)
    assert status.state == base.Status.SUCCESS, sink.stages
    assert _probe(layout, 'upload-report')['exit_codes']['zap_report'] == code


def test_a_run_scanner_that_fails_fails_the_job_and_the_uploader_does_not_run(layout):
    executor = make_executor(layout)
    answer, _ = _answer(layout)
    _probe_env(layout, answer, PROBE_EXIT='3')
    _handle, status, sink = _run(layout, executor, answer)
    assert (status.state, status.reason) == (base.Status.FAILED, protocol.REASON_STEP_FAILED)
    assert sink.stages['scanner-zap']['exit_code'] == 3
    assert 'uploader' not in sink.stages
    assert _probe(layout, 'upload-report') is None


def test_an_api_scan_seeds_zaps_home_and_has_the_document_only_during_the_zap_step(layout):
    executor = make_executor(layout)
    answer, _ = _answer(layout, _repo_job(), [_api_task('repository')], spec=True)
    assert [step['name'] for step in answer['steps']] == ['runner-tools', 'zap-home-seed', 'scanner-zap', 'uploader']
    assert answer['files'][0]['path'] == str(layout.spec)
    executor.admit(answer)
    handle, status, sink = _run(layout, executor, answer)
    assert status.state == base.Status.SUCCESS, sink.stages
    assert sink.stages['zap-home-seed']['exit_code'] == 0
    zap = _probe(layout, 'run-scanner')
    assert zap['home_entries'] == ['.ZAP', '.ZAP_D']        # the seed copy, in ZAP's home before the ZAP step
    assert (zap['spec_files'], zap['spec_text']) == (['openapi.yaml'], SPEC_TEXT)
    assert _moved(layout, '/var/run/secops-dast-spec/openapi.yaml') in zap['argv']
    assert _probe(layout, 'upload-report')['spec_files'] in (None, [])
    assert _entries(layout.spec) == []
    executor.cleanup(handle)
    assert _entries(layout.zap_home) == [] and _entries(layout.zap_wrk) == []


def test_an_api_scan_of_a_document_address_runs(layout):
    executor = make_executor(layout)
    answer, _ = _answer(layout, _url_job(), [_api_task('url')])
    assert DOC_URL in _step(answer, 'scanner-zap')['args']
    executor.admit(answer)
    _handle, status, sink = _run(layout, executor, answer)
    assert status.state == base.Status.SUCCESS, sink.stages
    assert _probe(layout, 'run-scanner')['home_entries'] == ['.ZAP', '.ZAP_D']


def test_the_login_secret_exists_only_while_the_zap_step_runs(layout):
    executor = make_executor(layout)
    answer, _ = _answer(layout, _login_job(), [web_task()])
    assert _step(answer, 'scanner-zap')['credentials'] == ['dast-login']
    assert _step(answer, 'uploader')['credentials'] == ['callback']
    executor.admit(answer)
    handle, status, sink = _run(layout, executor, answer)
    assert status.state == base.Status.SUCCESS, sink.stages
    zap = _probe(layout, 'run-scanner')
    assert zap['login_secret'] == LOGIN_SECRET
    assert zap['login_files'] == ['client_id', 'kind', 'scope', 'secret', 'token_url', 'username']
    assert f'--zap-auth-check={CHECK}' in zap['argv']
    assert _probe(layout, 'upload-report')['login_files'] in (None, [])    # gone before the uploader starts
    assert _entries(layout.secrets / 'secops-dast-login') == []
    executor.cleanup(handle)
    assert not [path for path in layout.secrets.rglob('*') if path.is_file()]
    for lines in sink.logs.values():
        assert not [line for line in lines if LOGIN_SECRET in line]


# -- the destination guard (design 9.6) ---------------------------------------------------------------------------------

def test_a_private_target_is_refused_at_admission(layout):
    executor = make_executor(layout, {'app.example.com': ['10.0.0.5']})
    answer, _ = _answer(layout)
    with pytest.raises(base.Refusal) as refused:
        executor.admit(answer)
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


@pytest.mark.parametrize('options', [{'allowed_target_cidrs': ['10.0.0.0/24']}, {'allowed_target_cidrs': '10.0.0.0/8'},
                                     {'allow_private_targets': True}])
def test_the_runners_configuration_opens_a_private_target(layout, options):
    executor = make_executor(layout, {'app.example.com': ['10.0.0.5']}, **options)
    answer, _ = _answer(layout)
    executor.admit(answer)
    _handle, status, sink = _run(layout, executor, answer)
    assert status.state == base.Status.SUCCESS, sink.stages


def test_a_private_token_endpoint_of_the_login_is_refused(layout):
    executor = make_executor(layout, {'app.example.com': [PUBLIC], 'idp.internal.example': ['192.168.1.4']})
    answer, _ = _answer(layout, _login_job(), [web_task()])
    login = next(item for item in answer['credentials'] if item['name'] == 'dast-login')
    login['files']['token_url'] = 'https://idp.internal.example/token'
    with pytest.raises(base.Refusal) as refused:
        executor.admit(answer)
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


def test_a_private_login_check_address_is_refused(layout):
    executor = make_executor(layout, {'app.example.com': [PUBLIC], 'check.example': ['127.0.0.1']})
    answer, _ = _answer(layout, _login_job(), [web_task()])
    args = _step(answer, 'scanner-zap')['args']
    args[args.index(f'--zap-auth-check={CHECK}')] = '--zap-auth-check=https://check.example/me'
    with pytest.raises(base.Refusal) as refused:
        executor.admit(answer)
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


def test_an_address_that_turns_private_after_admission_is_refused_before_the_zap_step(layout):
    table = {'app.example.com': [PUBLIC]}
    executor = make_executor(layout, table)
    answer, _ = _answer(layout)
    executor.admit(answer)
    table['app.example.com'] = ['169.254.169.254']        # the name answers otherwise by the time the step runs
    _handle, status, sink = _run(layout, executor, answer)
    assert (status.state, status.reason) == (base.Status.FAILED, protocol.REASON_DESTINATION_REFUSED)
    assert sink.stages['scanner-zap']['reason'] == in_process.STAGE_ERROR
    assert sink.stages['scanner-zap']['exit_code'] is None
    assert _probe(layout, 'run-scanner') is None
    assert 'uploader' not in sink.stages


def test_a_host_that_does_not_resolve_is_left_to_run_scanner(layout):
    executor = make_executor(layout, {})
    answer, _ = _answer(layout)
    executor.admit(answer)                                  # run-scanner's reachability check says it, not the guard


# -- refusals -----------------------------------------------------------------------------------------------------------

def _mount(step, volume):
    return next(m for m in step['mounts'] if isinstance(m, dict) and m['volume'] == volume)


REFUSALS = {
    'images names a ZAP image': lambda a, l: a['images'].update(zap='ghcr.io/zaproxy/zaproxy@sha256:' + 'e' * 64),
    'a repository job with a ZAP step': lambda a, l: a['job_info'].update(kind='repository'),
    'a checkout in a DAST job': lambda a, l: a['steps'].insert(0, {
        'name': 'checkout', 'command': 'checkout', 'args': ['--destination', str(l.workspace / 'src')],
        'env': {}, 'credentials': [], 'mounts': ['workspace', 'tmp']}),
    'the ZAP step as root': lambda a, l: _step(a, 'scanner-zap').update(user=0),
    'the uploader in the ZAP image': lambda a, l: _step(a, 'uploader').update(image='zap'),
    'the seed in the runner image': lambda a, l: _step(a, 'zap-home-seed').update(image='runner'),
    'the login on the uploader': lambda a, l: _step(a, 'uploader')['credentials'].append('dast-login'),
    'the commands bound writable': lambda a, l: _mount(_step(a, 'scanner-zap'), 'runner-tools').update(
        read_only=False),
    'the commands volume is not what runner-tools fills': lambda a, l: _mount(
        _step(a, 'runner-tools'), 'runner-tools').update(volume='zap-wrk'),
    'the seed copies from outside the home': lambda a, l: _step(a, 'zap-home-seed')['args'].__setitem__(
        1, str(l.commands / '.ZAP')),
    'the seed copies what the seed copy lacks': lambda a, l: _step(a, 'zap-home-seed')['args'].__setitem__(
        1, str(l.zap_home / '.ZAP_X')),
    'the seed volume is not bound at the home': lambda a, l: (
        _mount(_step(a, 'scanner-zap'), 'zap-home').update(path=str(l.zap_wrk)),
        _mount(_step(a, 'scanner-zap'), 'zap-wrk').update(path=str(l.zap_home))),
    'ZAP\'s work directory bound read-only': lambda a, l: _mount(_step(a, 'scanner-zap'), 'zap-wrk').update(
        read_only=True),
    'the document bound writable': lambda a, l: _mount(_step(a, 'scanner-zap'), 'dast-spec').update(read_only=False),
    'the document outside the file roots': lambda a, l: (
        a['files'][0].update(path=str(l.secrets / 'spec')),
        _mount(_step(a, 'scanner-zap'), 'dast-spec').update(path=str(l.secrets / 'spec'))),
    'the document bound in the uploader': lambda a, l: _step(a, 'uploader')['mounts'].append(
        {'volume': 'dast-spec', 'path': str(l.spec), 'read_only': True}),
}


@pytest.mark.parametrize('name', sorted(REFUSALS))
def test_a_dast_answer_this_executor_does_not_run_as_written_is_refused(layout, name):
    executor = make_executor(layout)
    answer, _ = _answer(layout, _repo_job(), [_api_task('repository')], spec=True)
    executor.admit(answer)                                  # as the dashboard writes it, it is admitted
    REFUSALS[name](answer, layout)
    with pytest.raises(base.Refusal) as refused:
        executor.admit(answer)
    assert refused.value.reason == protocol.REASON_RUNNER_REFUSED


def test_a_job_file_outside_a_dast_job_is_refused(layout):
    executor = make_executor(layout)
    answer, _ = _answer(layout, _repo_job(), [_api_task('repository')], spec=True)
    answer['job_info']['kind'] = 'repository'
    answer['steps'] = [_step(answer, 'uploader')]
    files, answer['files'] = answer['files'], []
    executor.admit(answer)                                  # the uploader alone runs in a repository job
    answer['files'] = files
    with pytest.raises(base.Refusal) as refused:
        executor.admit(answer)
    assert refused.value.reason == protocol.REASON_RUNNER_REFUSED


# -- the Compose variables of the guard ---------------------------------------------------------------------------------

@pytest.mark.parametrize('environ, expected', [
    ({}, {}),
    ({'SCAN_RUNNER_ALLOW_PRIVATE_TARGETS': 'true'}, {'allow_private_targets': True}),
    ({'SCAN_RUNNER_ALLOW_PRIVATE_TARGETS': 'false', 'SCAN_RUNNER_ALLOWED_TARGET_CIDRS': ''},
     {'allow_private_targets': False}),
    ({'SCAN_RUNNER_ALLOWED_TARGET_CIDRS': ' 10.20.0.0/16,192.168.5.0/24 '},
     {'allowed_target_cidrs': '10.20.0.0/16,192.168.5.0/24'}),
])
def test_the_guard_settings_come_from_the_compose_variables(tmp_path, environ, expected):
    config = AGENT['config']
    token = tmp_path / 'token'
    token.write_text(RUNNER_TOKEN + '\n')
    loaded = config.load_environment(dict({'SCAN_RUNNER_URL': 'https://dash.example',
                                           'SCAN_RUNNER_TOKEN_FILE': str(token),
                                           'SCAN_RUNNER_EXECUTOR': 'in-process'}, **environ))
    guard_keys = ('allow_private_targets', 'allowed_target_cidrs')
    assert {k: v for k, v in loaded.executor_options.items() if k in guard_keys} == expected


def test_a_guard_variable_that_is_not_true_or_false_stops_the_runner(tmp_path):
    config = AGENT['config']
    token = tmp_path / 'token'
    token.write_text(RUNNER_TOKEN + '\n')
    with pytest.raises(config.ConfigError):
        config.load_environment({'SCAN_RUNNER_URL': 'https://dash.example', 'SCAN_RUNNER_TOKEN_FILE': str(token),
                                 'SCAN_RUNNER_EXECUTOR': 'in-process', 'SCAN_RUNNER_ALLOW_PRIVATE_TARGETS': 'maybe'})


@pytest.mark.parametrize('options', [{'allowed_target_cidrs': '10.0.0.0/33'}, {'allow_private_targets': 'yes'}])
def test_a_wrong_guard_setting_stops_the_executor(layout, options):
    with pytest.raises(AGENT['config'].ConfigError):
        make_executor(layout, **options)


# -- on the dashboard: the plan, the gate and the scan page -------------------------------------------------------------

@pytest.mark.parametrize('executor, info, keeps', [
    ('in-process', None, True),
    (None, {'executor': 'in-process'}, True),
    ('kubernetes', None, False),
    (None, None, False),                                   # a runner that never said: the strict side
    (None, {}, False),
])
def test_the_gate_and_the_plan_agree_on_the_zap_image_setting(executor, info, keeps):
    from services import dast_runner_gate as pool
    runner = SimpleNamespace(executor=executor, info=info)
    assert plan.runner_keeps_zap_image(pool.executor_of(runner)) is keeps
    assert pool.needs_zap_image_setting(runner) is (not keeps)


class LeaseTest(GateBase):
    """`build_plan` through the lease (`runner` mode, the ZAP definition `dast-dev` of `DastBase`)."""

    def lease(self, runner, executor):
        from services import runner_lease_service as lease
        from services import scan_runner_registry as registry
        return lease.request_job(db.session.get(ScanRunner, runner.id),
                                 registry.sanitize_info(gate_runner_info(executor=executor)),
                                 system_id='h', remote_addr='10.0.0.4')

    def test_an_in_process_runner_is_leased_a_dast_job_without_the_zap_image_setting(self):
        self.configure('runner', pinned=False)
        runner = self.make_runner()
        self.enqueue(self.definition)
        answer = self.lease(runner, IN_PROCESS)
        self.assertEqual(answer.status, 201, answer.reason)
        body = answer.body
        self.assertEqual(body['images'], {'zap': None, 'build': None})
        self.assertEqual([step['name'] for step in body['steps']], ['runner-tools', 'scanner-zap', 'uploader'])
        self.assertEqual(body['job_info']['kind'], 'dast')
        text = json.dumps(body)
        self.assertNotIn(plan.PLACEHOLDER_ZAP_IMAGE, text)
        self.assertNotIn(UNPINNED, text)
        # The answer the dashboard wrote is one the executor in the ZAP image runs (only the directories moved).
        with tempfile.TemporaryDirectory() as root:
            layout = make_layout(root)
            make_executor(layout, {HOST: [PUBLIC]}).admit(_moved(layout, body))
            with self.assertRaises(base.Refusal) as refused:
                make_executor(layout, {HOST: ['10.9.8.7']}).admit(_moved(layout, body))
            self.assertEqual(refused.exception.reason, protocol.REASON_DESTINATION_REFUSED)

    def test_any_other_runner_still_needs_the_zap_image_setting(self):
        self.configure('runner', pinned=False)
        self.make_runner('in-process-dast')
        job = self.enqueue(self.definition)
        other = self.make_runner('cluster-dast', executor=KUBERNETES)
        answer = self.lease(other, KUBERNETES)
        self.assertEqual(answer.status, 204)
        db.session.expire_all()
        failed = db.session.get(ManualScanJob, job.id)
        self.assertEqual(failed.status, ms.FAILED)                 # today's result: the sentence of `k8s.zap_image`
        self.assertIn('ZAP image', failed.error)
        self.assertIsNone(failed.runner_id)

    def test_with_the_setting_pinned_any_other_runner_gets_the_image_in_its_answer(self):
        self.configure('runner', pinned=True)
        runner = self.make_runner('cluster-dast', executor=KUBERNETES)
        self.enqueue(self.definition)
        answer = self.lease(runner, KUBERNETES)
        self.assertEqual(answer.status, 201, answer.reason)
        self.assertEqual(answer.body['images']['zap'], ZAP_IMAGE)

    def test_the_stage_lines_of_a_runner_trace_reach_the_scan_page(self):
        from services import scan_live_service, scan_log_service
        self.configure('runner', pinned=False)
        runner = self.make_runner()
        job = self.enqueue(self.definition)
        self.assertEqual(self.lease(runner, IN_PROCESS).status, 201)
        job = db.session.get(ManualScanJob, job.id)
        outcome, received = scan_log_service.append_runner_trace(
            db.session, job, attempt=job.attempt, stage=scan_live_service.ZAP_CONTAINER, first=0,
            data=b'SECOPS_STAGE reachability\nSECOPS_STAGE scan\nZAP is scanning\n', settings=ms.get_settings())
        db.session.commit()
        self.assertEqual(outcome, 'appended')
        self.assertEqual(scan_live_service.ZAP_CONTAINER, 'scanner-zap')    # the step name of the answer
        self.assertEqual(scan_live_service._zap_markers(db.session, job), {'reachability', 'scan'})
