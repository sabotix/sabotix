"""RUNNER-01 part 2.2: the `in-process` executor (design 6.3), driven with fake step commands.

The step commands (`checkout`, `run-scanner`, `upload-report`) are small Python scripts in a temporary directory that
record their argv, their environment (read from /proc/self/environ where it exists, so Python's own locale coercion
does not show) and what they see, into a probe directory outside the work directories. Everything runs as the test's
own user: the privilege-switching branch is exercised through an injected identity (`SwitchSeam`) that counts the
switches and signals instead of switching users. The real proof of the uid separation is the Compose acceptance run of
part 2.5.

No database is used. Every executor and every job a test starts is cleaned up in the fixture's teardown, and any process
a fake command recorded is ended there by its PID, so no thread or process outlives its test.
"""
import importlib
import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from tests.runner_01_agent_support import AGENT, CLONE_SECRET, JOB_TOKEN, SCAN_RUNNER

protocol = AGENT['protocol']
base = AGENT['executors.base']
in_process = importlib.import_module('runner_agent.executors.in_process')

RUNNER_URL = 'https://runner-view.example'
REGISTRY_SECRET = '{"auths": {"registry.example": {"auth": "cmVnaXN0cnktc2VjcmV0LXZhbHVl"}}}'
#: A ceiling for things that happen at once on an idle machine (a step's start, a job's end). It is not what a test
#: asserts; a full run on 16 workers can make a short wait long, so it is generous.
WAIT_SECONDS = 30
#: The credentials a job of these tests can carry; each one's directory is `<secrets>/<name>` (the job's `path`).
CREDENTIAL_NAMES = ('clone', 'callback', 'image-registry', 'registry-ca')

FAKE_COMMAND = r'''#!{python}
import json, os, signal, subprocess, sys, time

name = os.path.basename(sys.argv[0])
probe = os.environ.get('PROBE_DIR')
label = os.environ.get('PROBE_LABEL', name)
mode = os.environ.get('PROBE_MODE', '')


def environ():
    try:
        with open('/proc/self/environ', 'rb') as handle:
            raw = handle.read().decode('utf-8')
        return dict(item.split('=', 1) for item in raw.split('\0') if '=' in item)
    except OSError:
        return dict(os.environ)


def write(suffix, data):
    with open(os.path.join(probe, label + suffix), 'w') as handle:
        json.dump(data, handle)


def alive(pid):
    try:
        with open('/proc/%d/stat' % pid) as handle:
            return handle.read().rsplit(')', 1)[1].split()[0] not in ('Z', 'X')
    except OSError:
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return not os.path.exists('/proc/self/stat')


record = {{'argv': sys.argv, 'env': environ(), 'cwd': os.getcwd(), 'pid': os.getpid()}}
credential_dir = os.environ.get('PROBE_CREDENTIAL_DIR')
if credential_dir:
    record['credential_files'] = sorted(os.listdir(credential_dir))
leftover = os.environ.get('PROBE_LEFTOVER')
if leftover and os.path.exists(leftover):
    with open(leftover) as handle:
        record['leftover_alive'] = alive(int(handle.read()))
if probe:
    write('.json', record)
if name == 'checkout':
    destination = sys.argv[sys.argv.index('--destination') + 1]
    os.makedirs(destination, exist_ok=True)
    with open(os.path.join(destination, 'app.py'), 'w') as handle:
        handle.write('print(1)\n')
if mode == 'fail':
    sys.exit(3)
if mode == 'spam':
    for _ in range(int(os.environ.get('PROBE_LINES', '300'))):
        print('x' * 999)
    sys.exit(0)
if mode == 'leave-child':
    child = subprocess.Popen([sys.executable, '-c',
                              'import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(60)'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    write('.child', child.pid)
    sys.exit(0)
if mode in ('wait', 'ignore-term'):
    if mode == 'ignore-term':
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        child = subprocess.Popen([sys.executable, '-c',
                                  'import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(60)'],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        write('.child', child.pid)
    open(os.path.join(probe, label + '.ready'), 'w').close()
    go = os.path.join(probe, label + '.go')
    deadline = time.time() + 20
    while not os.path.exists(go) and time.time() < deadline:
        time.sleep(0.02)
    if mode == 'ignore-term':
        time.sleep(60)
print(name + ' finished')
'''


class Sink:
    """What the loop's sink takes: stage records (merged), log lines, images."""

    def __init__(self):
        self.stages = {}
        self.logs = {}

    def stage(self, name, record):
        self.stages[name] = {**self.stages.get(name, {}), **record}

    def log(self, name, lines):
        self.logs.setdefault(name, []).extend([lines] if isinstance(lines, str) else lines)

    def image(self, name, ref):
        pass


class SwitchSeam(in_process.OwnUser):
    """The privileged branch's identity without a real switch: it says `isolation: uid` and records what the executor
    asks of it (one switch per step started, the signals sent to "every process of the scanner user", the chowns)."""

    isolation = protocol.ISOLATION_UID

    def __init__(self):
        super().__init__()
        self.switches = 0
        self.signals = []
        self.chowned = []

    def popen_kwargs(self):
        self.switches += 1
        return {}

    def kill_all(self, signum):
        self.signals.append(signum)

    def chown(self, path):
        self.chowned.append(path)


def _ended(pid):
    try:
        with open(f'/proc/{pid}/stat') as handle:
            return handle.read().rsplit(')', 1)[1].split()[0] in ('Z', 'X')
    except FileNotFoundError:
        return True
    except OSError:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        return False


def _gone(pid, seconds=3.0):
    """True once `pid` no longer runs (gone, or a zombie waiting for its new parent); checked at least once."""
    deadline = time.monotonic() + seconds
    while not _ended(pid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)
    return True


def _wait_for(path):
    deadline = time.monotonic() + WAIT_SECONDS
    while not os.path.exists(path):
        assert time.monotonic() < deadline, f'{os.path.basename(path)} did not appear'
        time.sleep(0.02)


def _files_under(*roots):
    for root in roots:
        for folder, _dirs, files in os.walk(root):
            for name in files:
                path = os.path.join(folder, name)
                if not os.path.islink(path):
                    yield path


def _command_lines():
    """The command line of every process this user can list."""
    if os.path.isdir('/proc/self'):
        lines = []
        for entry in os.listdir('/proc'):
            if entry.isdigit():
                try:
                    with open(f'/proc/{entry}/cmdline', 'rb') as handle:
                        lines.append(handle.read().replace(b'\0', b' ').decode('utf-8', errors='replace'))
                except OSError:
                    continue
        return lines
    return subprocess.run(['ps', '-A', '-o', 'args='], stdout=subprocess.PIPE, check=True).stdout.decode().splitlines()


@pytest.fixture
def layout(tmp_path):
    root = tmp_path.resolve()
    work = SimpleNamespace(
        workspace=root / 'workspace', tmp=root / 'tmp', commands=root / 'commands', probe=root / 'probe',
        data=root / 'data', bin=root / 'bin', secrets=root / 'secrets', executors=[], handles=[])
    for folder in (work.workspace, work.tmp, work.commands, work.probe, work.data / 'osv', work.bin, work.secrets):
        folder.mkdir(parents=True)
    work.credential_dirs = {name: str(work.secrets / name) for name in CREDENTIAL_NAMES}
    for command in in_process.SUPPORTED_COMMANDS:
        path = work.commands / command
        path.write_text(FAKE_COMMAND.format(python=sys.executable))
        path.chmod(0o755)
    yield work
    for executor in work.executors:
        for handle in work.handles:
            executor.cleanup(handle)
    for child in work.probe.glob('*.child'):
        pid = json.loads(child.read_text())
        if not _gone(pid, 0):
            try:
                os.kill(pid, signal.SIGKILL)       # only a process this test's fake command started
            except ProcessLookupError:
                pass


def _executor(layout, identity=None, output_limit=protocol.TRACE_STAGE_MAX_BYTES, **options):
    settings = {'workspace_dir': str(layout.workspace), 'tmp_dir': str(layout.tmp),
                'commands_dir': str(layout.commands), 'data_dir': str(layout.data),
                'credential_roots': [str(layout.secrets)], 'wipe_unmounted_work_dirs': True,
                # The grace is short so a test waits little; the verify window is a ceiling (a SIGKILLed process is
                # listed as ended as soon as the kernel has it), long enough that load never makes it run out.
                'harden_process': False, 'kill_grace_seconds': 0.2, 'kill_verify_seconds': 10}
    settings.update(options)
    runner = SimpleNamespace(url=RUNNER_URL + '/', tls_ca_file=None, output_limit_bytes=output_limit)
    unverified = []
    executor = in_process.InProcessExecutor(
        settings, runner, identity=identity if identity is not None else in_process.OwnUser(),
        base_environ={'PATH': str(layout.bin), 'LANG': 'C.UTF-8',
                      'TRIVY_VERSION': '0.77.0', 'SEMGREP_VERSION': '1.177.0',
                      'SCAN_RUNNER_TOKEN_FILE': '/run/secrets/runner-token', 'UNRELATED_SETTING': 'runner-only',
                      in_process.CLONE_TOKEN_ENV: 'from-the-runner', in_process.CALLBACK_TOKEN_ENV: 'from-the-runner'},
        on_unverified=lambda: unverified.append(True))
    executor.unverified = unverified
    layout.executors.append(executor)
    return executor


def _steps(layout, scanner_mode='', checkout_mode='', scanner_extra=None):
    ws, tmp, probe = str(layout.workspace), str(layout.tmp), str(layout.probe)
    scanner = {'name': 'scanner-trivy', 'command': 'run-scanner', 'task_id': 9001,
               'args': ['--scanner', 'Trivy', '--report-kind', 'trivy_json', '--report',
                        f'{ws}/.reports/trivy--trivy-json.json', '--attempt', '1', '--', 'fs', f'{ws}/src'],
               'env': {'HOME': tmp, 'PROBE_DIR': probe, 'PROBE_MODE': scanner_mode,
                       'PROBE_LEFTOVER': str(layout.probe / 'checkout.child')},
               'working_dir': f'{ws}/src', 'credentials': [], 'mounts': ['workspace', 'tmp']}
    for key, value in (scanner_extra or {}).items():
        scanner[key] = {**scanner[key], **value} if isinstance(value, dict) else value
    return [
        {'name': 'checkout', 'command': 'checkout',
         'args': ['--uri', 'https://scm.example/group/app.git', '--ref', 'main', '--commit', 'a' * 40,
                  '--destination', f'{ws}/src', '--credential-file', '/var/run/secrets/clone/token', '--depth', '1'],
         'env': {'HOME': tmp, 'PROBE_DIR': probe, 'PROBE_MODE': checkout_mode}, 'working_dir': ws,
         'credentials': ['clone'], 'mounts': ['workspace', 'tmp']},
        scanner,
        {'name': 'uploader', 'command': 'upload-report',
         'args': ['--token-file', '/var/run/secrets/callback/token',
                  '--job', '4812', '--attempt', '1', '--report',
                  f'9001:1:trivy_json:{ws}/.reports/trivy--trivy-json.json:{ws}/.reports/trivy.exit-code:'
                  f'{ws}/.reports/trivy.meta.json'],
         'env': {'HOME': tmp, 'PROBE_DIR': probe}, 'credentials': ['callback'], 'mounts': ['workspace', 'tmp']},
    ]


def _credential(layout, name, files):
    """A credential as the dashboard's job answer carries it: its files, its directory and its mode."""
    return {'name': name, 'files': files, 'path': layout.credential_dirs[name], 'mode': '0400'}


#: The `volumes` the dashboard declares for a repository job (the two work directories) and, for a scanner database
#: binding, the volume itself.
VOLUMES = [{'name': 'workspace', 'type': 'scratch', 'size_limit': '2Gi'},
           {'name': 'tmp', 'type': 'scratch', 'size_limit': '2Gi'},
           {'name': 'scanner-db', 'type': 'provided', 'read_only': True,
            'source': {'kind': 'pvc', 'name': 'scanner-db'}}]


def _job(layout, steps=None, credentials=None, **extra):
    job = {'id': 4812, 'token': JOB_TOKEN, 'attempt': 1, 'contract': protocol.CONTRACT,
           'job_info': {'kind': 'repository', 'project_id': 31, 'environment_id': 77},
           'runner_info': {'timeout': 3540, 'trace_update_interval': 3, 'keepalive': 30},
           'steps': steps if steps is not None else _steps(layout),
           'credentials': credentials if credentials is not None else [
               _credential(layout, 'clone', {'token': CLONE_SECRET}),
               _credential(layout, 'callback', {'token': JOB_TOKEN})],
           'volumes': [dict(volume) for volume in VOLUMES],
           'files': [], 'images': {'zap': None, 'build': None}}
    job.update(extra)
    return job


def _start(layout, executor, job, sink):
    handle = executor.start(job, sink)
    layout.handles.append(handle)
    return handle


def _run_to_end(layout, executor, job, sink=None):
    sink = sink or Sink()
    handle = _start(layout, executor, job, sink)
    deadline = time.monotonic() + WAIT_SECONDS
    while executor.poll(handle).state == base.Status.RUNNING:
        assert time.monotonic() < deadline, 'the job did not end'
        time.sleep(0.02)
    return handle, executor.poll(handle), sink


def _probe(layout, label):
    return json.loads((layout.probe / f'{label}.json').read_text())


def test_steps_run_with_the_exact_argv_and_only_the_allowed_environment(layout):
    executor = _executor(layout)
    job = _job(layout)
    _handle, status, sink = _run_to_end(layout, executor, job)

    assert status.state == base.Status.SUCCESS
    assert [sink.stages[name]['exit_code'] for name in ('checkout', 'scanner-trivy', 'uploader')] == [0, 0, 0]
    assert all(sink.stages[name]['reason'] == 'Completed' and sink.stages[name]['started_at']
               and sink.stages[name]['finished_at'] for name in sink.stages)
    assert sink.logs['scanner-trivy'] == ['run-scanner finished']

    scanner = _probe(layout, 'run-scanner')
    assert scanner['argv'] == [str(layout.commands / 'run-scanner')] + job['steps'][1]['args']
    assert scanner['cwd'] == str(layout.workspace / 'src')
    passed = {'PATH': str(layout.bin), 'LANG': 'C.UTF-8',
              'TRIVY_VERSION': '0.77.0', 'SEMGREP_VERSION': '1.177.0', 'PYTHONNOUSERSITE': '1'}
    assert scanner['env'] == {**passed, **job['steps'][1]['env']}

    checkout = _probe(layout, 'checkout')
    assert checkout['argv'][1:] == job['steps'][0]['args']
    assert checkout['env'] == {**passed, **job['steps'][0]['env'], in_process.CLONE_TOKEN_ENV: CLONE_SECRET}

    uploader = _probe(layout, 'upload-report')
    # 9.6: the dashboard address is the runner's own, put in front; the answer names none.
    assert uploader['argv'][1:] == ['--callback-base', RUNNER_URL] + job['steps'][2]['args']
    assert uploader['env'] == {**passed, **job['steps'][2]['env'], in_process.CALLBACK_TOKEN_ENV: JOB_TOKEN}


def test_argument_paths_are_not_rewritten(layout):
    executor = _executor(layout)
    job = _job(layout)
    _run_to_end(layout, executor, job)
    checkout = _probe(layout, 'checkout')['argv']
    assert checkout[checkout.index('--destination') + 1] == f'{layout.workspace}/src'
    assert checkout[checkout.index('--credential-file') + 1] == '/var/run/secrets/clone/token'
    uploader = _probe(layout, 'upload-report')['argv']
    assert uploader[uploader.index('--report') + 1] == job['steps'][2]['args'][-1]
    assert uploader[uploader.index('--token-file') + 1] == '/var/run/secrets/callback/token'


def test_no_credential_is_within_reach_of_a_running_scanner(layout):
    seam = SwitchSeam()
    executor = _executor(layout, identity=seam)
    steps = _steps(layout, scanner_mode='wait', scanner_extra={
        'credentials': ['image-registry'],
        'env': {'DOCKER_CONFIG': layout.credential_dirs['image-registry'],
                'PROBE_CREDENTIAL_DIR': layout.credential_dirs['image-registry']}})
    credentials = [_credential(layout, 'clone', {'token': CLONE_SECRET, 'ca.pem': 'not secret'}),
                   _credential(layout, 'callback', {'token': JOB_TOKEN}),
                   _credential(layout, 'image-registry', {'config.json': REGISTRY_SECRET})]
    handle = _start(layout, executor, _job(layout, steps=steps, credentials=credentials), Sink())
    _wait_for(str(layout.probe / 'run-scanner.ready'))

    scanner = _probe(layout, 'run-scanner')
    for value in scanner['env'].values():
        assert CLONE_SECRET not in value and JOB_TOKEN not in value
    assert _gone(_probe(layout, 'checkout')['pid'], 0)
    readable = list(_files_under(str(layout.workspace), str(layout.tmp), str(layout.secrets)))
    assert readable, 'the checkout left the source'
    for path in readable:
        with open(path, 'rb') as handle_file:
            content = handle_file.read()
        assert CLONE_SECRET.encode() not in content and JOB_TOKEN.encode() not in content, path
    for line in _command_lines():
        assert CLONE_SECRET not in line and JOB_TOKEN not in line
    # The step's own credential is there for this step only, 0400; the clone's CA file left with the checkout.
    registry_file = os.path.join(layout.credential_dirs['image-registry'], 'config.json')
    assert scanner['credential_files'] == ['config.json']
    assert stat.S_IMODE(os.stat(registry_file).st_mode) == 0o400
    assert os.listdir(layout.credential_dirs['clone']) == []

    (layout.probe / 'run-scanner.go').touch()
    deadline = time.monotonic() + WAIT_SECONDS
    while executor.poll(handle).state == base.Status.RUNNING:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    assert executor.poll(handle).state == base.Status.SUCCESS
    assert seam.switches == 3
    assert not os.path.exists(registry_file)
    executor.cleanup(handle)
    assert os.listdir(layout.workspace) == [] and os.listdir(layout.tmp) == []
    assert str(layout.workspace) in seam.chowned and str(layout.tmp) in seam.chowned


@pytest.mark.parametrize('change', [
    'unknown-command', 'unsupported-command', 'binding-outside', 'working-dir-outside', 'unknown-volume',
    'scanner-db-sub-path', 'scanner-db-writable', 'loader-variable', 'token-variable', 'clone-on-scanner',
    'callback-on-checkout', 'zap-image', 'job-files', 'dast-kind', 'callback-flag-in-answer',
    'callback-flag-joined', 'other-user', 'zap-step-image', 'credential-outside-roots', 'credential-in-workspace',
    'credential-write-mode', 'undeclared-volume', 'scratch-sub-path', 'feed-registry-volume',
])
def test_a_job_outside_the_executor_rules_is_refused_before_anything_runs(layout, change):
    executor = _executor(layout, scanner_data='volume')
    steps = _steps(layout)
    scanner, extra = steps[1], {}
    if change == 'unknown-command':
        scanner['command'] = 'shell'
    elif change == 'unsupported-command':
        scanner['command'] = 'build-sandbox'
    elif change == 'binding-outside':
        scanner['mounts'].append({'volume': 'scanner-db', 'sub_path': 'osv', 'path': '/etc/osv', 'read_only': True})
    elif change == 'working-dir-outside':
        scanner['working_dir'] = '/etc'
    elif change == 'unknown-volume':
        scanner['mounts'].append({'volume': 'semgrep-rules', 'path': f'{layout.tmp}/rules', 'read_only': True})
    elif change == 'scanner-db-sub-path':
        scanner['mounts'].append({'volume': 'scanner-db', 'sub_path': 'trivy/../..', 'path': f'{layout.tmp}/db',
                                  'read_only': True})
    elif change == 'scanner-db-writable':
        scanner['mounts'].append({'volume': 'scanner-db', 'sub_path': 'osv', 'path': f'{layout.tmp}/osv',
                                  'read_only': False})
    elif change == 'loader-variable':
        scanner['env']['LD_PRELOAD'] = f'{layout.tmp}/evil.so'
    elif change == 'token-variable':
        scanner['env'][in_process.CLONE_TOKEN_ENV] = 'x'
    elif change == 'clone-on-scanner':
        scanner['credentials'] = ['clone']
    elif change == 'callback-on-checkout':
        steps[0]['credentials'] = ['clone', 'callback']
    elif change == 'zap-image':
        extra['images'] = {'zap': 'zap@sha256:' + '0' * 64, 'build': None}
    elif change == 'job-files':
        extra['files'] = [{'name': 'openapi.json', 'content': '{}'}]
    elif change == 'dast-kind':
        extra['job_info'] = {'kind': 'dast'}
    elif change == 'callback-flag-in-answer':
        steps[2]['args'] = ['--callback-base', 'https://elsewhere.example'] + steps[2]['args']
    elif change == 'callback-flag-joined':
        steps[2]['args'] = steps[2]['args'] + ['--callback-base=https://elsewhere.example']
    elif change == 'other-user':
        scanner['user'] = 1000
    elif change == 'zap-step-image':
        scanner['image'] = 'zap'
    elif change == 'credential-outside-roots':
        extra['credentials'] = [dict(_credential(layout, 'clone', {'token': CLONE_SECRET}), path='/etc/clone'),
                                _credential(layout, 'callback', {'token': JOB_TOKEN})]
    elif change == 'credential-in-workspace':
        extra['credentials'] = [dict(_credential(layout, 'clone', {'token': CLONE_SECRET}),
                                     path=str(layout.workspace / 'clone')),
                                _credential(layout, 'callback', {'token': JOB_TOKEN})]
    elif change == 'credential-write-mode':
        extra['credentials'] = [dict(_credential(layout, 'clone', {'token': CLONE_SECRET}), mode='0600'),
                                _credential(layout, 'callback', {'token': JOB_TOKEN})]
    elif change == 'undeclared-volume':
        scanner['mounts'].append({'volume': 'grype-db', 'path': f'{layout.tmp}/grype-db', 'read_only': False})
    elif change == 'scratch-sub-path':
        scanner['mounts'].append({'volume': 'tmp', 'sub_path': 'x', 'path': f'{layout.tmp}/x', 'read_only': False})
    elif change == 'feed-registry-volume':
        extra['volumes'] = VOLUMES + [{'name': 'feed-registry', 'type': 'provided', 'read_only': True,
                                       'source': {'kind': 'secret', 'name': 'feed-login'}}]
        scanner['mounts'].append({'volume': 'feed-registry', 'path': f'{layout.tmp}/feed', 'read_only': True})
    job = _job(layout, steps=steps, **extra)
    (layout.workspace / 'left-by-the-last-job').write_text('x')

    with pytest.raises(base.Refusal) as refused:
        executor.admit(job)
    assert refused.value.reason == protocol.REASON_RUNNER_REFUSED
    sink = Sink()
    with pytest.raises(base.Refusal) as refused_at_start:
        executor.start(job, sink)
    assert refused_at_start.value.reason == protocol.REASON_RUNNER_REFUSED
    assert os.listdir(layout.probe) == [] and sink.stages == {} and sink.logs == {}
    assert os.listdir(layout.workspace) == ['left-by-the-last-job']


def test_a_scanner_database_binding_is_a_link_into_the_data_directory(layout):
    executor = _executor(layout, scanner_data='volume')
    steps = _steps(layout, scanner_extra={'env': {'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': f'{layout.tmp}/db/osv'}})
    steps[1]['mounts'].append({'volume': 'scanner-db', 'sub_path': 'osv', 'path': f'{layout.tmp}/db/osv',
                               'read_only': True})
    executor.admit(_job(layout, steps=steps))
    _handle, status, _sink = _run_to_end(layout, executor, _job(layout, steps=steps))
    assert status.state == base.Status.SUCCESS
    link = layout.tmp / 'db' / 'osv'
    assert link.is_symlink() and os.readlink(link) == str(layout.data / 'osv')

    without_data = _executor(layout)        # scanner_data = none: there is no database to bind
    with pytest.raises(base.Refusal):
        without_data.admit(_job(layout, steps=steps))


def test_a_process_left_by_a_step_is_ended_before_the_next_step(layout):
    executor = _executor(layout)
    steps = _steps(layout, checkout_mode='leave-child')
    _handle, status, _sink = _run_to_end(layout, executor, _job(layout, steps=steps))
    assert status.state == base.Status.SUCCESS
    child = json.loads((layout.probe / 'checkout.child').read_text())
    assert _probe(layout, 'run-scanner')['leftover_alive'] is False
    assert _gone(child, 0)
    assert executor.unverified == []


def test_a_step_that_ignores_sigterm_is_killed_and_nothing_of_the_job_remains(layout):
    seam = SwitchSeam()
    executor = _executor(layout, identity=seam)
    handle = _start(layout, executor, _job(layout, steps=_steps(layout, scanner_mode='ignore-term')), Sink())
    _wait_for(str(layout.probe / 'run-scanner.ready'))
    leader = _probe(layout, 'run-scanner')['pid']
    child = json.loads((layout.probe / 'run-scanner.child').read_text())

    # Signals recorded before the cancel belong to the checkout's end: its leader can still be listed (exiting, not
    # yet a zombie) when its pipe has closed, and the step's stop signals whatever of the job is listed. That signal
    # reaches a process that has already exited its program, so it changes nothing; how many there are depends on load.
    before = len(seam.signals)
    started = time.monotonic()
    executor.cancel(handle)
    elapsed = time.monotonic() - started
    # The job's thread ended the step itself: cancel() did not run out its join and stop the processes a second time.
    assert elapsed < executor.kill_grace + executor.kill_verify + in_process.DRAIN_AFTER_EXIT_SECONDS + 5
    assert not handle.thread.is_alive()
    assert _gone(leader, 0) and _gone(child, 0)
    # One stop: a SIGTERM first, then SIGKILL (as often as the verify loop needs), and nothing else.
    after = seam.signals[before:]
    assert after[0] == signal.SIGTERM
    assert len(after) >= 2 and set(after[1:]) == {signal.SIGKILL}
    record = handle.sink.stages['scanner-trivy']
    assert record['exit_code'] == 128 + signal.SIGKILL and record['reason'] == 'Cancelled'
    assert 'uploader' not in handle.sink.stages
    assert executor.unverified == []


def test_cancel_in_the_middle_of_a_step(layout):
    executor = _executor(layout)
    handle = _start(layout, executor, _job(layout, steps=_steps(layout, scanner_mode='wait')), Sink())
    _wait_for(str(layout.probe / 'run-scanner.ready'))
    leader = _probe(layout, 'run-scanner')['pid']
    executor.cancel(handle)
    assert _gone(leader, 0)
    assert executor.poll(handle).state == base.Status.FAILED
    assert handle.sink.stages['scanner-trivy']['reason'] == 'Cancelled'
    assert not (layout.probe / 'upload-report.json').exists()
    executor.cleanup(handle)
    assert os.listdir(layout.workspace) == []


def test_output_past_the_limit_is_read_but_not_passed_on(layout):
    limit = protocol.TRACE_PATCH_MAX_BYTES
    executor = _executor(layout, output_limit=limit)
    steps = _steps(layout, scanner_extra={'env': {'PROBE_MODE': 'spam', 'PROBE_LINES': '300'}})
    _handle, status, sink = _run_to_end(layout, executor, _job(layout, steps=steps))
    assert status.state == base.Status.SUCCESS       # the step was never blocked on its pipe
    passed = sum(len(line.encode()) + 1 for line in sink.logs['scanner-trivy'])
    assert limit < passed <= limit + 1000
    assert sink.stages['scanner-trivy']['exit_code'] == 0


def test_a_failed_step_ends_the_job_and_cleanup_is_safe_twice(layout):
    executor = _executor(layout)
    steps = _steps(layout, scanner_extra={'env': {'PROBE_MODE': 'fail'}})
    handle, status, sink = _run_to_end(layout, executor, _job(layout, steps=steps))
    assert (status.state, status.reason) == (base.Status.FAILED, protocol.REASON_STEP_FAILED)
    assert (sink.stages['scanner-trivy']['exit_code'], sink.stages['scanner-trivy']['reason']) == (3, 'Error')
    assert 'uploader' not in sink.stages
    executor.cleanup(handle)
    executor.cleanup(handle)
    assert os.listdir(layout.workspace) == [] and os.listdir(layout.tmp) == []


def test_reap_orphans_removes_what_a_killed_runner_left(layout):
    executor = _executor(layout)
    (layout.workspace / 'src' / 'locked').mkdir(parents=True)
    (layout.workspace / 'src' / 'locked' / 'file').write_text('x')
    (layout.workspace / 'src' / 'locked').chmod(0o500)
    (layout.tmp / 'trivy-cache').mkdir()
    os.symlink(str(layout.data), str(layout.tmp / 'trivy-cache' / 'db'))
    clone_dir = layout.secrets / 'clone'
    clone_dir.mkdir()
    (clone_dir / 'ca.pem').write_text('x')
    executor.reap_orphans()
    assert os.listdir(layout.workspace) == [] and os.listdir(layout.tmp) == []
    assert os.listdir(layout.secrets) == []          # the credential root is emptied whole; the root itself stays
    assert os.listdir(layout.data) == ['osv']        # a link is removed, never followed


def test_features_name_the_scanners_and_without_the_privilege_isolation_none(layout, monkeypatch):
    for binary in ('trivy', 'gitleaks'):
        path = layout.bin / binary
        path.write_text('#!/bin/sh\nexit 0\n')
        path.chmod(0o755)
    monkeypatch.setitem(in_process.SCANNER_VERSION_ENV, 'Dependency-Check',
                        (str(layout.bin / 'dependency-check.sh'), 'DEPENDENCY_CHECK_VERSION'))
    monkeypatch.setattr(in_process.os, 'geteuid', lambda: 1000)
    plain = _executor(layout, identity=in_process.detect_identity())
    assert plain.features() == {'scanners': {'Trivy': '0.77.0', 'Trivy Image': '0.77.0', 'Gitleaks': 'unknown'},
                                'tags_supported': [], 'scanner_data': 'none', 'volumes': [], 'isolation': 'none'}
    switching = _executor(layout, identity=SwitchSeam(), scanner_data='volume')
    assert switching.features()['isolation'] == 'uid' and switching.features()['scanner_data'] == 'volume'


@pytest.mark.parametrize('scanner_data', ['none', 'volume'])
def test_a_scanner_without_a_place_for_its_database_is_not_announced(layout, monkeypatch, scanner_data):
    for scanner in ('Grype', 'OSV-Scanner', 'Dependency-Check', 'Trivy'):
        path = layout.bin / scanner.lower()
        path.write_text('#!/bin/sh\nexit 0\n')
        path.chmod(0o755)
        monkeypatch.setitem(in_process.SCANNER_VERSION_ENV, scanner, (str(path), 'NO_SUCH_VERSION_VARIABLE'))
    announced = set(_executor(layout, scanner_data=scanner_data).features()['scanners'])
    assert 'Trivy' in announced
    assert announced.isdisjoint(in_process.UNRUNNABLE_SCANNERS[scanner_data])
    assert ('OSV-Scanner' in announced) is (scanner_data != 'volume')


def test_a_cache_runner_without_its_data_announces_no_scanner_that_needs_it(layout, monkeypatch):
    """Part 2.4: a `cache` runner has a place for Grype's and OSV-Scanner's data (so only Dependency-Check is
    unrunnable), and announces a scanner that keeps a database only once that data is complete
    (tests/test_runner_01_datacache.py)."""
    for scanner in ('Grype', 'OSV-Scanner', 'Dependency-Check', 'Trivy'):
        path = layout.bin / scanner.lower()
        path.write_text('#!/bin/sh\nexit 0\n')
        path.chmod(0o755)
        monkeypatch.setitem(in_process.SCANNER_VERSION_ENV, scanner, (str(path), 'NO_SUCH_VERSION_VARIABLE'))
    assert set(in_process.UNRUNNABLE_SCANNERS['cache']) == {'Dependency-Check'}
    announced = set(_executor(layout, scanner_data='cache').features()['scanners'])
    assert announced.isdisjoint({'Trivy', 'Trivy Image', 'OSV-Scanner', 'Grype', 'Dependency-Check'})


def test_the_executor_is_registered_and_its_settings_are_checked(layout):
    executors = AGENT['executors']
    assert executors.AVAILABLE['in-process'] == ('in_process', 'InProcessExecutor')
    config = AGENT['config']
    with pytest.raises(config.ConfigError):
        _executor(layout, scanner_data='sometimes')
    with pytest.raises(config.ConfigError):
        _executor(layout, unknown_setting=True)
    with pytest.raises(config.ConfigError):
        _executor(layout, wipe_unmounted_work_dirs=False)     # a temporary directory is not a mount of its own
    for roots in ('/var/run/secrets', ['/'], ['relative/secrets'], [str(layout.tmp / 'secrets')],
                  [str(layout.data)]):
        with pytest.raises(config.ConfigError):
            _executor(layout, credential_roots=roots)


def _runner_module():
    spec = importlib.util.spec_from_file_location('scan_runner_runner_01_p22', os.path.join(SCAN_RUNNER, 'runner.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_checkout_and_upload_take_their_token_from_the_environment(tmp_path, monkeypatch):
    runner = _runner_module()
    assert (runner.CLONE_TOKEN_ENV, runner.CALLBACK_TOKEN_ENV) == (in_process.CLONE_TOKEN_ENV,
                                                                   in_process.CALLBACK_TOKEN_ENV)
    missing = str(tmp_path / 'no-such-token-file')
    upload = ['--callback-base', 'https://dashboard.example', '--token-file', missing, '--job', '1', '--attempt', '1']
    monkeypatch.delenv(runner.CALLBACK_TOKEN_ENV, raising=False)
    with pytest.raises(FileNotFoundError):
        runner.upload_report(upload)        # unchanged: without the variable the file is read
    monkeypatch.setenv(runner.CALLBACK_TOKEN_ENV, JOB_TOKEN)
    assert runner.upload_report(upload) == 0

    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    out = tmp_path / 'git-env.json'
    git = fake_bin / 'git'
    git.write_text(f'#!{sys.executable}\nimport json, os\n'
                   f'with open({str(out)!r}, "a") as h:\n    h.write(json.dumps(dict(os.environ)) + "\\n")\n')
    git.chmod(0o755)
    monkeypatch.setenv('PATH', f'{fake_bin}{os.pathsep}{os.environ.get("PATH", os.defpath)}')
    monkeypatch.setenv(runner.CLONE_TOKEN_ENV, CLONE_SECRET)
    rc = runner.checkout(['--uri', 'https://scm.example/group/app.git', '--ref', 'main', '--commit', 'a' * 40,
                          '--destination', str(tmp_path / 'src'), '--credential-file', missing,
                          '--auth-scheme', 'bearer'])
    assert rc == 0
    calls = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(calls) == 2
    for env in calls:
        assert env['GIT_CONFIG_VALUE_0'] == f'Authorization: Bearer {CLONE_SECRET}'
        assert runner.CLONE_TOKEN_ENV not in env
