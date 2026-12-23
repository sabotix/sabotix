"""COMPOSE-01 acceptance script (scripts/compose_acceptance.py): what can be checked without Docker.

The script is imported as a module and driven with a fake runner object in place of `subprocess` and a fake HTTP client:
no Docker, no network, no database. The fake answers the way the real commands are assumed to answer (their output
formats were never seen by this test: that is what the acceptance run itself measures), so what is checked here is the
script's own logic: every command is an argument list, the project-name guard, a project that is not empty is refused,
nothing the script did not create is removed, a secret value never reaches the evidence file or the screen, a failing
command does not stop the run, and the parsing helpers.
"""
import ast
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import re
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / 'scripts' / 'compose_acceptance.py'
FIXTURE = ROOT / 'tests' / 'fixtures' / 'compose_01_trivy_report.json'

P1, P2 = 'accept-one', 'accept-two'


def load_script():
    spec = importlib.util.spec_from_file_location('compose_acceptance_under_test', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # dataclasses look the module up by name
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


ca = load_script()


def raw_secret(name):
    return hashlib.sha256(name.encode()).hexdigest()


RAW_NAMES = ('postgres-superuser-password', 'dashboard-db-password', 'keycloak-db-password', 'flask-secret-key',
             'keycloak-client-secret', 'valkey-password', 'first-admin-password', 'keycloak-admin-password')
SECRETS = {name: raw_secret(name) for name in RAW_NAMES}


def secrets_tar():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        directory = tarfile.TarInfo('raw')
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o700
        archive.addfile(directory)
        for name, value in SECRETS.items():
            info = tarfile.TarInfo(f'raw/{name}')
            data = value.encode()
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def result(args, code=0, out='', err='', binary=False, secret=False):
    return ca.CommandResult(list(args), code, out.encode() if binary and isinstance(out, str) else out, err, 0.5,
                            False, secret)


class FakeDocker:
    """Stands in for `subprocess`: answers the commands of the acceptance run the way Docker is assumed to."""

    def __init__(self, head='f' * 40, port=8080, existing=None, keycloak_port=8081):
        self.head, self.port, self.keycloak_port = head, port, keycloak_port
        self.dump = b'CREATE ROLE dashboard;\nCREATE DATABASE dashboard OWNER dashboard;\nCREATE DATABASE keycloak;\n'
        self.calls = []                     # every argument list the script ran
        self.kwargs = []
        self.up = set()                     # projects with containers
        self.volumes = {}                   # project -> [volume names]
        self.existing = existing or {}      # project -> ids that exist before the run
        self.marker = None
        self.overrides = []                 # (predicate(args) -> bool, response factory(args) -> CommandResult)
        self.foreign_volume_labels = {}     # volume name -> label to report

    # -- the runner interface ------------------------------------------------------------------------------------
    def run(self, args, **kw):
        self.calls.append(list(args))
        self.kwargs.append(kw)
        for predicate, factory in self.overrides:
            if predicate(args):
                return factory(args)
        return self.answer(list(args), kw)

    def start(self, args, **kw):
        outcome = self.run(args, **kw)

        class Done:
            def poll(self_inner):
                return outcome.returncode

            def result(self_inner, timeout=None):
                return outcome
        return Done()

    # -- compose helpers -----------------------------------------------------------------------------------------
    @staticmethod
    def split(args):
        project, profiles, i = None, False, 2
        while i < len(args) and args[i] in ('-p', '-f', '--profile'):
            if args[i] == '-p':
                project = args[i + 1]
            if args[i] == '--profile':
                profiles = True
            i += 2
        return project, profiles, args[i], args[i + 1:]

    def ids(self, project):
        if project in self.up:
            return [f'c__{project}__{s}' for s in ('init', 'postgres', 'valkey', 'keycloak', 'web', 'scheduler')]
        return list(self.existing.get(project, []))

    def start_project(self, project):
        self.up.add(project)
        self.volumes[project] = [f'{project}_{v}' for v in ('secrets', 'pgdata', 'pg-init')]

    # -- the answers ---------------------------------------------------------------------------------------------
    def answer(self, args, kw):
        binary = kw.get('binary', False)
        if args[:2] == ['git', 'rev-parse']:
            return result(args, out=self.head + '\n')
        if args[:2] == ['git', 'status']:
            return result(args)
        if args[0] == 'docker' and args[1] == 'version':
            return result(args, out='29.1.3\n')
        if args[:3] == ['docker', 'compose', 'version']:
            return result(args, out='2.40.3\n')
        if args[:2] == ['docker', 'info']:
            return result(args, out='aarch64|Ubuntu 24.04|16|66000000000\n')
        if args[:2] == ['docker', 'ps']:
            project = args[-1].split('=')[-1]
            return result(args, out='\n'.join(self.ids(project)) + '\n')
        if args[:3] == ['docker', 'volume', 'ls'] and '-q' in args:
            project = args[-1].split('=')[-1]
            return result(args, out='\n'.join(self.volumes.get(project, [])) + '\n')
        if args[:3] == ['docker', 'volume', 'ls']:
            return result(args, out='\n'.join(v for vs in self.volumes.values() for v in vs) + '\n')
        if args[:3] == ['docker', 'network', 'ls']:
            return result(args, out='')
        if args[:3] == ['docker', 'volume', 'inspect']:
            name = args[-1]
            label = self.foreign_volume_labels.get(name, name.split('_')[0])
            return result(args, out=label + '\n')
        if args[:3] == ['docker', 'volume', 'rm']:
            return result(args)
        if args[:3] == ['docker', 'image', 'inspect']:
            return result(args, out='123456789|arm64\n')
        if args[:2] == ['docker', 'inspect']:
            return result(args, out=json.dumps([self.inspect_one(i) for i in args[2:]]), secret=True)
        if args[:3] == ['docker', 'stats', '--no-stream']:
            rows = [{'Name': i, 'CPUPerc': '0.5%', 'MemUsage': '100MiB / 62GiB', 'MemPerc': '0.15%', 'PIDs': '9'}
                    for i in args[5:]]
            return result(args, out='\n'.join(json.dumps(r) for r in rows))
        if args[:3] == ['docker', 'system', 'df']:
            return result(args, out='TYPE TOTAL ACTIVE SIZE RECLAIMABLE\nImages 5 5 2GB 0B\n')
        if args[:2] == ['docker', 'compose']:
            return self.compose(args, kw, binary)
        return result(args, 1, err='fake: unknown command')

    def inspect_one(self, cid):
        _, project, service = cid.split('__')
        ports = {'5432/tcp': None}
        if service == 'web':
            ports = {'5000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(self.port)}]}
        if service == 'keycloak':
            # Keycloak listens inside on the port it is published on (its one address, plan 4.1).
            ports = {f'{self.keycloak_port}/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(self.keycloak_port)}]}
        return {'Id': cid, 'Config': {'Labels': {ca.COMPOSE_SERVICE_LABEL: service, ca.COMPOSE_PROJECT_LABEL: project},
                                      'Env': ['PATH=/usr/bin']},
                'State': {'Status': 'exited' if service == 'init' else 'running', 'ExitCode': 0,
                          'StartedAt': '2026-12-20T10:00:00.000000000Z',
                          **({} if service == 'init' else {'Health': {'Status': 'healthy'}})},
                'NetworkSettings': {'Ports': ports}}

    def compose(self, args, kw, binary):
        project, profiles, sub, rest = self.split(args)
        if sub == 'config':
            if '-q' in rest:
                return result(args)
            if '--format' in rest:
                return result(args, out=json.dumps({'services': {'web': {'image': 'localhost/dashboard:0.0.0'}}}))
            return result(args, out='services:\n  web:\n    image: localhost/dashboard:0.0.0\n')
        if sub == 'build':
            return result(args)
        if sub == 'up':
            self.start_project(project)
            return result(args)
        if sub == 'stop':
            return result(args)
        if sub == 'down':
            if '-v' in rest:
                self.up.discard(project)
                self.volumes.pop(project, None)
            else:
                self.up.discard(project)
            return result(args)
        if sub == 'logs':
            service = rest[-1]
            if service == 'web':
                text = ('2026-12-20T10:00:05.100000000Z 2026-12-20 10:00:05 - services.migration_service - INFO - '
                        'Checking for pending database migrations...\n'
                        '2026-12-20T10:01:25.100000000Z 2026-12-20 10:01:25 - services.migration_service - INFO - '
                        '[MIGRATE] 273: done\n')
            else:
                text = '2026-12-20T10:00:05.100000000Z scheduler started\n'
            return result(args, out=text)
        if sub == 'run':
            if rest[-1] == 'export-secrets':
                return result(args, out=secrets_tar(), binary=True, secret=True)
            if rest[-1] == 'show':
                return result(args, out=f"First administrator (user name: admin), temporary password: "
                                        f"{SECRETS['first-admin-password']}\n", secret=True)
            return result(args)
        if sub == 'exec':
            return self.exec(args, rest, binary)
        return result(args, 1, err=f'fake: unknown compose command {sub}')

    def exec(self, args, rest, binary):
        if 'scheduler' in rest:
            return result(args, out='200 {"status": "healthy"}')
        if 'pg_dumpall' in rest:
            return result(args, out=self.dump, binary=True, secret=True)
        if '-f' in rest:
            return result(args, 0, err='psql:dump.sql:3: ERROR:  role "postgres" already exists\n')
        sql = rest[rest.index('-c') + 1] if '-c' in rest else ''
        if 'pg_stat_activity' in sql:
            return result(args, out='dashboard|4\n')
        if 'FROM pg_roles WHERE rolname' in sql:
            return result(args, out='f|f|f|f|f\n')
        if 'rolsuper AND' in sql:
            return result(args, out='postgres\n')
        if sql.startswith('CREATE TABLE IF NOT EXISTS acceptance_marker'):
            self.marker = re.search(r"VALUES \(1, '([0-9a-f]+)'\)", sql).group(1)
            return result(args)
        if 'FROM acceptance_marker' in sql:
            return result(args, out=f'{self.marker}\n')
        if 'migration_history' in sql:
            return result(args, out='280\n')
        if 'n_finding' in sql:
            return result(args, out='0\n')
        return result(args)


class FakeHttp:
    def __init__(self, status=200):
        self.status = status
        self.requests = []

    def request(self, method, url, **kw):
        self.requests.append((method, url))
        return self.status, {}, b'{"status": "ready"}'


def run_script(tmp_path, fake, *extra, http=None):
    evidence = tmp_path / 'evidence.md'
    argv = ['--head', fake.head, '--evidence', str(evidence), '--project', P1, '--restore-project', P2,
            '--idle-seconds', '0', *extra]
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = ca.main(argv, runner=fake, http=http or FakeHttp(), sleep=lambda s: None)
    text = evidence.read_text(encoding='utf-8') if evidence.exists() else ''
    return code, text, out.getvalue()


def compose_calls(fake, sub):
    return [c for c in fake.calls if c[:2] == ['docker', 'compose'] and fake.split(c)[2] == sub]


# --------------------------------------------------------------------------------------------------------------------
# The script's source
# --------------------------------------------------------------------------------------------------------------------

def test_subprocess_is_used_only_by_the_runner_and_never_through_a_shell():
    tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))
    inside_runner, outside = set(), []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name in ('SubprocessRunner', '_Background'):
            inside_runner.update(id(n) for n in ast.walk(node))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func)
            if name.startswith('subprocess.') and name != 'subprocess.TimeoutExpired' and id(node) not in inside_runner:
                outside.append(name)
            if name in ('os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput'):
                outside.append(name)
            for keyword in node.keywords:
                assert not (keyword.arg == 'shell' and ast.unparse(keyword.value) != 'False'), 'shell=True'
    assert outside == []


def test_commands_are_given_as_lists_never_strings():
    tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) in ('self.runner.run', 'self.runner.start',
                                                                      'self._run'):
            first = node.args[0]
            assert not (isinstance(first, ast.Constant) and isinstance(first.value, str)), ast.unparse(node)
            assert not isinstance(first, ast.JoinedStr), ast.unparse(node)


def test_no_brand_in_the_scripts_own_identifiers():
    text = SCRIPT.read_text(encoding='utf-8')
    assert re.search(r'secops|defectdojo', text, re.IGNORECASE) is None


# --------------------------------------------------------------------------------------------------------------------
# Project-name guard and the argument lists
# --------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('name', ['', 'Upper', 'has space', 'semi;colon', '-leading', 'a' * 64, 'dot.name', '$(x)'])
def test_a_bad_project_name_is_refused(name):
    with pytest.raises(ValueError):
        ca.validate_project_name(name)
    with pytest.raises(ValueError):
        ca.Compose(name, ['f.yml'])


def test_a_good_project_name_passes():
    assert ca.validate_project_name('appsec-dashboard_2') == 'appsec-dashboard_2'


def test_compose_arguments_always_name_the_project_and_the_files():
    compose = ca.Compose('proj-a', ['/x/compose.yml', '/x/build.yml'])
    assert compose.args('up', '-d') == ['docker', 'compose', '-p', 'proj-a', '-f', '/x/compose.yml', '-f',
                                        '/x/build.yml', 'up', '-d']
    assert compose.args('down', '-v', profiles=True)[6:10] == ['-f', '/x/build.yml', '--profile', '*']


def test_the_two_projects_must_differ(tmp_path):
    fake = FakeDocker()
    evidence = tmp_path / 'e.md'
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = ca.main(['--head', 'x', '--evidence', str(evidence), '--project', P1, '--restore-project', P1],
                       runner=fake, http=FakeHttp(), sleep=lambda s: None)
    assert code == 1
    assert compose_calls(fake, 'up') == [] and compose_calls(fake, 'down') == []


# --------------------------------------------------------------------------------------------------------------------
# A whole run against the fake
# --------------------------------------------------------------------------------------------------------------------

def test_a_green_run_is_green_and_leaves_nothing(tmp_path):
    fake = FakeDocker()
    code, evidence, screen = run_script(tmp_path, fake)
    assert code == 0, evidence
    assert '## Result: PASS' in evidence
    # every command is an argument list of strings
    assert fake.calls and all(isinstance(c, list) and all(isinstance(a, str) for a in c) for c in fake.calls)
    # every compose command names one of the two projects
    for call in fake.calls:
        if call[:2] == ['docker', 'compose'] and call[2] != 'version':
            assert call[2] == '-p' and call[3] in (P1, P2), call
    # both projects were removed with down -v, and nothing else was removed by hand
    removed = {fake.split(c)[0] for c in compose_calls(fake, 'down') if '-v' in c}
    assert removed == {P1, P2}
    assert not [c for c in fake.calls if c[:3] == ['docker', 'volume', 'rm']]
    assert fake.up == set() and fake.volumes == {}
    # sign-in steps are listed as not run
    assert evidence.count('| skip |') == 6 and 'needs --with-sign-in' in evidence
    # the restore project's name is stated as the test's own
    assert "this test\\'s own" in evidence or "this test's own" in evidence


def test_the_evidence_names_the_run(tmp_path):
    fake = FakeDocker(head='a' * 40)
    _, evidence, _ = run_script(tmp_path, fake)
    for needle in ('# COMPOSE-01 acceptance run', 'a' * 40, 'Docker: client 29.1.3, server 29.1.3', 'Compose 2.40.3',
                   'aarch64', '## Measurements', 'docker stats --no-stream', '## Not run', '## Commands run',
                   'Date (UTC)', 'Compose project names'):
        assert needle in evidence, needle


def test_no_secret_value_reaches_the_evidence_or_the_screen(tmp_path):
    fake = FakeDocker()
    code, evidence, screen = run_script(tmp_path, fake)
    for value in SECRETS.values():
        assert value not in evidence and value not in screen
    assert not re.search(r'\b[0-9a-f]{64}\b', evidence)


def test_a_secret_in_the_output_of_a_failing_command_is_scrubbed(tmp_path):
    fake = FakeDocker()
    leak = SECRETS['flask-secret-key']

    def is_second_up(args):
        return args[:2] == ['docker', 'compose'] and fake.split(args)[2] == 'up' and len(compose_calls(fake, 'up')) == 2

    fake.overrides.append((is_second_up, lambda args: result(args, 1, out=f'x {leak} y', err=f'boom {leak}')))
    code, evidence, screen = run_script(tmp_path, fake)
    assert code == 1
    assert 'second `up -d --wait` exited 0' not in evidence
    assert leak not in evidence and leak not in screen
    assert '[redacted]' in evidence


def test_a_secret_in_docker_inspect_fails_the_step_and_only_a_count_is_written(tmp_path):
    fake = FakeDocker()
    leak = SECRETS['valkey-password']

    def is_inspect(args):
        return args[:2] == ['docker', 'inspect'] and bool(fake.calls) and any(
            c[-1] == 'export-secrets' for c in fake.calls)

    fake.overrides.append((is_inspect, lambda args: result(args, out=json.dumps([{'Config': {'Env': [leak]}}]),
                                                            secret=True)))
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1
    assert 'secret values found in `docker inspect`: 1' in evidence
    assert leak not in evidence


def test_a_leak_in_compose_config_fails_the_step(tmp_path):
    fake = FakeDocker()
    leak = SECRETS['dashboard-db-password']

    def is_text_config(args):
        return (args[:2] == ['docker', 'compose'] and fake.split(args)[2] == 'config'
                and '-q' not in args and '--format' not in args)

    fake.overrides.append((is_text_config, lambda args: result(args, out=f'DATABASE_URL: {leak}')))
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'secret values found in `docker compose config`: 1' in evidence
    assert leak not in evidence


def test_a_failed_command_does_not_stop_the_run_and_the_clean_up_still_runs(tmp_path):
    fake = FakeDocker()

    def is_build_or_up(args):
        return args[:2] == ['docker', 'compose'] and fake.split(args)[2] in ('build', 'up')

    fake.overrides.append((is_build_or_up, lambda args: result(args, 1, err='no space left on device')))
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1
    assert 'no space left on device' in evidence
    assert '(skip' in evidence or '| skip |' in evidence      # steps that need the installation are skipped
    assert any(fake.split(c)[0] == P1 for c in compose_calls(fake, 'down') if '-v' in c)


def test_a_command_that_cannot_start_is_recorded_not_raised(tmp_path):
    fake = FakeDocker()
    fake.overrides.append((lambda args: args[:1] == ['docker'], lambda args: result(args, 127, err='could not start: FileNotFoundError')))
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and '## Result: FAIL' in evidence
    assert compose_calls(fake, 'up') == []


def test_an_unexpected_exception_in_a_step_is_recorded_and_the_run_goes_on(tmp_path):
    fake = FakeDocker()

    def explode(args):
        return args[:3] == ['docker', 'image', 'inspect']

    def raiser(args):
        raise RuntimeError('boom')

    fake.overrides.append((explode, raiser))
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'unexpected RuntimeError' in evidence
    assert '| removal' not in evidence or 'Result: FAIL' in evidence
    assert {fake.split(c)[0] for c in compose_calls(fake, 'down') if '-v' in c} == {P1, P2}


def test_a_changed_secret_after_the_second_up_fails_the_step(tmp_path):
    fake = FakeDocker()
    calls = {'n': 0}
    original = fake.compose

    def changing(args, kw, binary):
        project, profiles, sub, rest = fake.split(args)
        if sub == 'run' and rest[-1] == 'export-secrets':
            calls['n'] += 1
            if calls['n'] == 2:
                tampered = dict(SECRETS)
                tampered['flask-secret-key'] = 'e' * 64
                buffer = io.BytesIO()
                with tarfile.open(fileobj=buffer, mode='w') as archive:
                    for name, value in tampered.items():
                        info = tarfile.TarInfo(f'raw/{name}')
                        info.size = len(value)
                        archive.addfile(info, io.BytesIO(value.encode()))
                return result(args, out=buffer.getvalue(), binary=True, secret=True)
        return original(args, kw, binary)

    fake.compose = changing
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'raw secret digests changed' in evidence
    assert 'flask-secret-key' in evidence      # the file's name is shown, never its value
    assert 'e' * 64 not in evidence


def test_the_data_check_fails_when_the_restore_loses_the_marker(tmp_path):
    fake = FakeDocker()
    restored = {'on': False}
    original = fake.exec

    def exec_after_restore(args, rest, binary):
        if '-f' in rest:
            restored['on'] = True
        sql = rest[rest.index('-c') + 1] if '-c' in rest else ''
        if restored['on'] and 'FROM acceptance_marker' in sql:
            return result(args, out='0000\n')
        return original(args, rest, binary)

    fake.exec = exec_after_restore
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'restored data differs' in evidence


def test_an_unexpected_restore_error_fails_the_step(tmp_path):
    fake = FakeDocker()
    original = fake.exec

    def exec_bad_restore(args, rest, binary):
        if '-f' in rest:
            return result(args, 0, err='ERROR:  database "dashboard" already exists\n')
        return original(args, rest, binary)

    fake.exec = exec_bad_restore
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'unexpected ERROR line' in evidence


def test_the_restore_drops_the_empty_roles_before_it_loads_the_dump(tmp_path):
    fake = FakeDocker()
    run_script(tmp_path, fake)
    statements = [c[c.index('-c') + 1] for c in fake.calls if '-c' in c and 'psql' in c and c[c.index('-c') + 1].startswith('DROP')]
    assert statements == ['DROP DATABASE dashboard', 'DROP DATABASE keycloak', 'DROP ROLE dashboard', 'DROP ROLE keycloak']
    loads = [i for i, c in enumerate(fake.calls) if c[-2:] == ['-f', '-'] and 'psql' in c]
    drops = [i for i, c in enumerate(fake.calls) if '-c' in c and 'psql' in c and c[c.index('-c') + 1].startswith('DROP')]
    assert loads and max(drops) < min(loads)


def test_a_log_with_a_worker_kill_fails_the_step(tmp_path):
    fake = FakeDocker()
    original = fake.compose

    def with_kill(args, kw, binary):
        project, profiles, sub, rest = fake.split(args)
        if sub == 'logs' and rest[-1] == 'web':
            return result(args, out='2026-12-20T10:00:05.1Z [CRITICAL] WORKER TIMEOUT (pid:12)\n')
        return original(args, kw, binary)

    fake.compose = with_kill
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'worker killed' in evidence


def test_a_second_published_port_fails_the_step(tmp_path):
    fake = FakeDocker()
    original = fake.inspect_one

    def leaky(cid):
        data = original(cid)
        if cid.endswith('__postgres'):
            data['NetworkSettings']['Ports'] = {'5432/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '5432'}]}
        return data

    fake.inspect_one = leaky
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'published ports' in evidence and "'0.0.0.0'" in evidence


# --------------------------------------------------------------------------------------------------------------------
# The guards: a non-empty project is refused, what the script did not create is not removed
# --------------------------------------------------------------------------------------------------------------------

def test_a_project_that_has_containers_is_refused_and_nothing_is_started_or_removed(tmp_path):
    fake = FakeDocker(existing={P1: ['abc123']})
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1
    assert 'refusing to start' in evidence
    assert compose_calls(fake, 'up') == [] and compose_calls(fake, 'down') == [] and compose_calls(fake, 'build') == []
    assert not [c for c in fake.calls if c[:3] == ['docker', 'volume', 'rm']]


def test_reuse_accepts_the_project_but_never_removes_it(tmp_path):
    fake = FakeDocker(existing={P1: ['abc123']})
    code, evidence, _ = run_script(tmp_path, fake, '--reuse')
    assert 'nothing of it is removed by this run' in evidence
    assert P1 not in {fake.split(c)[0] for c in compose_calls(fake, 'down') if '-v' in c}
    assert not [c for c in fake.calls if c[:3] == ['docker', 'volume', 'rm']]


def test_keep_removes_nothing(tmp_path):
    fake = FakeDocker()
    code, evidence, _ = run_script(tmp_path, fake, '--keep')
    assert code == 0
    assert not [c for c in compose_calls(fake, 'down') if '-v' in c]
    assert fake.up == {P1, P2}
    assert '--keep given' in evidence


def test_clean_up_removes_only_volumes_that_carry_the_projects_label(tmp_path):
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--project', P1,
                          '--restore-project', P2])
    fake = FakeDocker()
    ctx = ca.Context(args, runner=fake, http=FakeHttp(), sleep=lambda s: None)
    ctx.owned = {P1: True, P2: False}
    ctx.touched = {P1, P2}
    # `down -v` leaves one volume of ours and one that claims another project
    fake.volumes[P1] = [f'{P1}_stuck', 'other-project_data']
    fake.foreign_volume_labels = {'other-project_data': 'other-project'}
    fake.overrides.append((lambda a: a[:2] == ['docker', 'compose'] and fake.split(a)[2] == 'down',
                           lambda a: result(a)))
    ctx.cleanup()
    removed = [c[-1] for c in fake.calls if c[:3] == ['docker', 'volume', 'rm']]
    assert removed == [f'{P1}_stuck']
    assert all(fake.split(c)[0] != P2 for c in compose_calls(fake, 'down'))     # not owned: not touched


def test_removing_a_project_the_script_did_not_create_is_refused(tmp_path):
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--project', P1,
                          '--restore-project', P2])
    fake = FakeDocker()
    ctx = ca.Context(args, runner=fake, http=FakeHttp(), sleep=lambda s: None)
    ctx.owned = {P1: False}
    with pytest.raises(ValueError):
        ctx.remove_project(P1)
    assert compose_calls(fake, 'down') == []


# --------------------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------------------

def test_secret_store_scrubs_values_and_hex_and_counts_without_showing():
    store = ca.SecretStore()
    store.add('p' * 8 + 'Q' * 8)
    store.add('short')
    assert len(store) == 1
    text = 'a ppppppppQQQQQQQQ b ' + 'ab' * 32 + ' c'
    clean = store.scrub(text)
    assert 'ppppppppQQQQQQQQ' not in clean and 'ab' * 32 not in clean
    assert store.count_in(text) == 1 and store.count_in('nothing') == 0


def test_secret_tar_reading_and_digests():
    raw = ca.read_secret_tar(secrets_tar())
    assert set(raw) == set(RAW_NAMES)
    assert ca.digests_of(raw)['flask-secret-key'] == hashlib.sha256(SECRETS['flask-secret-key'].encode()).hexdigest()


def test_secret_tar_ignores_paths_outside_raw():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        for name in ('raw/ok', 'raw/../evil', 'app/env', 'raw/sub/nested'):
            info = tarfile.TarInfo(name)
            info.size = 1
            archive.addfile(info, io.BytesIO(b'x'))
    assert set(ca.read_secret_tar(buffer.getvalue())) == {'ok'}


def test_parse_rfc3339_and_the_migration_window():
    assert ca.parse_rfc3339('2026-12-20T10:00:05.123456789Z x').microsecond == 123456
    assert ca.parse_rfc3339('not a time') is None
    log = ('2026-12-20T10:00:05.000000000Z Checking for pending database migrations...\n'
           '2026-12-20T10:00:09.500000000Z [MIGRATE] 001: x\n'
           '2026-12-20T10:01:35.000000000Z [MIGRATE] 273: y\n')
    assert ca.migration_window_seconds(log) == 90.0
    assert ca.migration_window_seconds('no stamps here') is None


def test_log_findings_counts_each_pattern():
    text = ('x WORKER TIMEOUT (pid:3)\ny Worker (pid:4) was sent SIGKILL! Perhaps out of memory?\n'
            'OSError: [Errno 30] Read-only file system: /app/x\nFailed to run database migrations: boom\nfine\n')
    counts = ca.log_findings(text)
    assert counts == {'worker killed': 2, 'read-only file system': 1, 'migrations failed': 1}


def test_published_ports_reads_inspect_output():
    inspected = [{'Config': {'Labels': {ca.COMPOSE_SERVICE_LABEL: 'web'}},
                  'NetworkSettings': {'Ports': {'5000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '8080'}],
                                                '9/tcp': None}}}]
    assert ca.published_ports(inspected) == [('web', '127.0.0.1', '8080', '5000/tcp')]


def test_form_parsing_and_token_helpers():
    page = ('<title> Sign in </title><form id="kc-form-login" action="/a?x=1&amp;y=2" method="post">'
            '<input type="hidden" name="csrf_token" value="tok1"><input name="username"><input type="password" '
            'name="password"><input type="checkbox" name="rememberMe" value="on"><input type="submit" name="login">'
            '</form>')
    assert ca.find_csrf_token(page) == 'tok1'
    form = ca.form_with_field(page, 'password')
    assert form['action'] == '/a?x=1&y=2' and ('rememberMe', 'on') not in form['fields']
    assert ca.parse_forms(page).title.strip() == 'Sign in'
    created = '<div data-token-issued><code class="user-select-all">abc-DEF_123</code></div>'
    assert ca.issued_token_from(created) == 'abc-DEF_123' and ca.issued_token_from('nothing') is None
    options = '<option value="7" >acceptance-1</option><option value="8">other</option>'
    assert ca.product_id_in(options, 'acceptance-1') == '7' and ca.product_id_in(options, 'missing') is None


def test_multipart_body_holds_fields_and_file():
    kind, body = ca.multipart_body([('product_name', 'p')], [('file', 'r.json', b'{"a": 1}', 'application/json')])
    boundary = kind.split('boundary=')[1]
    assert body.count(boundary.encode()) == 3
    assert b'name="product_name"\r\n\r\np' in body and b'filename="r.json"' in body and b'{"a": 1}' in body


def test_parse_rows_and_json_lines():
    assert ca.parse_rows('dashboard|4\n\n') == [['dashboard', '4']]
    assert ca.parse_json_lines('{"a": 1}\nnoise\n{"b": 2}') == [{'a': 1}, {'b': 2}]


def test_sign_in_steps_are_marked_untested_when_the_switch_is_off(tmp_path):
    fake = FakeDocker()
    _, evidence, _ = run_script(tmp_path, fake)
    skipped = [line for line in evidence.splitlines() if line.startswith('| ') and '| skip |' in line]
    assert len(skipped) == 6
    assert 'not run: needs --with-sign-in' in evidence


# --------------------------------------------------------------------------------------------------------------------
# The fixture report
# --------------------------------------------------------------------------------------------------------------------

def test_the_fixture_holds_the_number_of_findings_the_script_expects():
    assert ca.fixture_finding_count(FIXTURE) == ca.EXPECTED_FINDINGS


def test_the_fixture_is_a_small_trivy_report_with_real_old_identifiers():
    report = json.loads(FIXTURE.read_text(encoding='utf-8'))
    assert report['SchemaVersion'] == 2 and report['ArtifactName'] and report['ArtifactType']
    vulnerabilities = [v for r in report['Results'] for v in r['Vulnerabilities']]
    ids = [v['VulnerabilityID'] for v in vulnerabilities]
    assert len(set(ids)) == len(ids)
    assert all(re.fullmatch(r'CVE-(20\d\d)-\d{4,}', i) and int(i.split('-')[1]) <= 2019 for i in ids)
    keys = {(r['Target'], v['VulnerabilityID'], v['PkgName']) for r in report['Results'] for v in r['Vulnerabilities']}
    assert len(keys) == len(vulnerabilities)      # the parser's identity is target|id|package: no two the same
    assert all(v['Severity'] in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') for v in vulnerabilities)


# --------------------------------------------------------------------------------------------------------------------
# K3 second half: Keycloak's port, the sign-in cookies, what a backup may hold
# --------------------------------------------------------------------------------------------------------------------

def test_the_ports_step_expects_web_and_keycloak_on_the_configured_ports(tmp_path):
    fake = FakeDocker(port=8280, keycloak_port=8281)
    code, evidence, _ = run_script(tmp_path, fake, '--port', '8280', '--keycloak-port', '8281')
    assert code == 0, evidence
    assert "('keycloak', '127.0.0.1', '8281', '8281/tcp')" in evidence
    assert "('web', '127.0.0.1', '8280', '5000/tcp')" in evidence
    assert 'port 127.0.0.1:8281 is free' in evidence


def test_keycloak_published_on_another_port_fails_the_ports_step(tmp_path):
    fake = FakeDocker(keycloak_port=9999)
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1 and 'published ports differ' in evidence


def test_the_keycloak_port_and_the_build_tag_reach_the_compose_environment(tmp_path):
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--keycloak-port', '8281',
                          '--build-tag', 'localhost/dashboard:acceptance'])
    ctx = ca.Context(args, runner=FakeDocker(), http=FakeHttp())
    assert ctx.env['INSTALL_KEYCLOAK_PORT'] == '8281'
    assert ctx.env['INSTALL_DASHBOARD_IMAGE'] == 'localhost/dashboard:acceptance'
    assert ctx.keycloak_url == 'http://keycloak.localhost:8281'
    # the build file stays in use: the tag only names the image the build makes
    assert str(ca.BUILD_FILE) in ctx.c1.files
    plain = ca.Context(ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'f.md')]), runner=FakeDocker(),
                       http=FakeHttp())
    assert plain.env['INSTALL_KEYCLOAK_PORT'] == '8081' and 'INSTALL_DASHBOARD_IMAGE' not in plain.env
    assert plain.keycloak_url == 'http://keycloak.localhost:8081'


def _cookie(name, domain, secure):
    import http.cookiejar
    return http.cookiejar.Cookie(0, name, 'v', None, False, domain, False, False, '/realms/dashboard/', True, secure,
                                 None, False, None, None, {})


@pytest.mark.parametrize('url, sent', [
    ('http://keycloak.localhost:8081/realms/dashboard/login-actions/authenticate', True),
    ('http://localhost:8080/realms/dashboard/x', True),
    ('http://127.0.0.1:8081/realms/dashboard/x', True),
    ('http://keycloak.example.com/realms/dashboard/x', False),
])
def test_a_secure_cookie_goes_over_http_only_to_a_loopback_name(url, sent):
    """Keycloak sets its sign-in cookies `Secure` even over http; browsers send them to localhost names, so must we."""
    import http.cookiejar
    import urllib.parse
    import urllib.request
    jar = http.cookiejar.CookieJar(policy=ca.LoopbackSecureCookiePolicy())
    host = urllib.parse.urlsplit(url).hostname
    jar.set_cookie(_cookie('AUTH_SESSION_ID', host if '.' in host else host + '.local', True))
    request = urllib.request.Request(url)
    jar.add_cookie_header(request)
    assert ('AUTH_SESSION_ID=v' in (request.get_header('Cookie') or '')) is sent


def test_the_browser_uses_the_loopback_cookie_policy():
    browser = ca.Browser()
    jars = [h.cookiejar for h in browser._opener.handlers if hasattr(h, 'cookiejar')]
    assert len(jars) == 1 and isinstance(jars[0]._policy, ca.LoopbackSecureCookiePolicy)


def test_the_dump_may_hold_the_keycloak_client_secret_and_the_evidence_says_why(tmp_path):
    fake = FakeDocker()
    secret = SECRETS['keycloak-client-secret'].encode()
    fake.dump += b'COPY public.client (id, secret) FROM stdin;\n1\t' + secret + b'\n'
    code, evidence, screen = run_script(tmp_path, fake)
    assert code == 0, evidence
    assert 'the dump holds the raw value `keycloak-client-secret`, as expected' in evidence
    assert 'keep it like the secrets themselves' in evidence
    assert SECRETS['keycloak-client-secret'] not in evidence and SECRETS['keycloak-client-secret'] not in screen
    assert set(ca.DUMP_MAY_HOLD) == {'keycloak-client-secret'}


def test_any_other_raw_secret_in_the_dump_fails_the_step_and_is_named(tmp_path):
    fake = FakeDocker()
    fake.dump += b"ALTER ROLE dashboard PASSWORD '" + SECRETS['dashboard-db-password'].encode() + b"';\n"
    code, evidence, _ = run_script(tmp_path, fake)
    assert code == 1
    assert "the dump holds raw secret value(s) it must not: ['dashboard-db-password']" in evidence
    assert SECRETS['dashboard-db-password'] not in evidence



class FakeBrowser:
    """Keycloak's pages as the real run saw them (2026-12-21, Keycloak 26.5.7): the sign-in form, then, for a temporary
    password, the update-password form (password-new, password-confirm and a `logout-sessions` checkbox)."""

    KC = 'http://keycloak.localhost:8081/realms/dashboard'

    def __init__(self, temporary=True):
        self.temporary = temporary
        self.posted = []

    def get(self, url):
        if url.endswith('/auth/login'):
            return ca.Page(200, url, {}, '<form method="post"><input type="hidden" name="csrf_token" value="t"></form>')
        return ca.Page(200, url, {}, '<title>Projects</title>')

    def post(self, url, fields):
        self.posted.append((url, dict(fields)))
        if url.endswith('/auth/login'):
            return ca.Page(302, url, {'Location': self.KC + '/protocol/openid-connect/auth?client_id=dashboard'}, '')
        if '/login-actions/authenticate?' in url:          # the form's action carries a query string
            if self.temporary:
                return ca.Page(200, url, {}, (
                    f'<form id="kc-passwd-update-form" action="{self.KC}/login-actions/required-action?execution='
                    'UPDATE_PASSWORD&amp;client_id=dashboard" method="post"><input type="password" name="password-new">'
                    '<input type="password" name="password-confirm"><input type="checkbox" name="logout-sessions" '
                    'checked></form>'))
            return ca.Page(302, url, {'Location': 'http://localhost:8080/'}, '')
        if '/login-actions/required-action' in url:
            return ca.Page(302, url, {'Location': 'http://localhost:8080/'}, '')
        return ca.Page(404, url, {}, '')

    def follow(self, page, limit=15):
        if page.status == 302 and 'openid-connect/auth' in page.location:
            return ca.Page(200, page.location, {}, (
                f'<title>Sign in | Dashboard</title><form id="kc-form-login" action="{self.KC}/login-actions/'
                'authenticate?session_code=s&amp;execution=e" method="post"><input name="username">'
                '<input type="password" name="password"><input type="hidden" name="credentialId" value=""></form>'))
        if page.status == 302:
            return ca.Page(200, page.location, {}, '<title>Projects</title>')
        return page


def _sign_in_with(browser, tmp_path, new_password):
    ctx = ca.Context(ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md')]), runner=FakeDocker(),
                     http=FakeHttp())
    rec = ca.StepResult('sign_in_first_admin', 'title')
    ctx._sign_in(rec, browser, 'admin', 'temporary-value', new_password)
    return rec


def test_the_walk_posts_each_keycloak_form_to_its_own_action_and_changes_the_temporary_password(tmp_path):
    browser = FakeBrowser(temporary=True)
    rec = _sign_in_with(browser, tmp_path, 'Aa1!new-password-value')
    assert rec.status != 'fail', rec.notes
    urls = [url for url, _ in browser.posted]
    assert urls[1].startswith(FakeBrowser.KC + '/login-actions/authenticate?session_code=s&execution=e')
    assert urls[2].startswith(FakeBrowser.KC + '/login-actions/required-action?execution=UPDATE_PASSWORD&client_id=')
    assert browser.posted[1][1]['username'] == 'admin' and 'credentialId' in browser.posted[1][1]
    assert browser.posted[2][1]['password-new'] == browser.posted[2][1]['password-confirm'] == 'Aa1!new-password-value'
    assert 'logout-sessions' not in browser.posted[2][1], 'the checkbox is left unticked (it is optional)'
    assert any('the new one was set' in note for note in rec.notes)


def test_a_first_password_that_is_not_temporary_fails_the_first_sign_in(tmp_path):
    rec = _sign_in_with(FakeBrowser(temporary=False), tmp_path, 'Aa1!new-password-value')
    assert rec.status == 'fail' and any('did not ask for a new password' in note for note in rec.notes)


def test_a_later_sign_in_needs_no_new_password(tmp_path):
    rec = _sign_in_with(FakeBrowser(temporary=False), tmp_path, None)
    assert rec.status != 'fail', rec.notes


# --------------------------------------------------------------------------------------------------------------------
# --with-run-scan (COMPOSE-01 / RUNNER-01 2.5): a scan per enabled scanner against the stand-in git host
# --------------------------------------------------------------------------------------------------------------------

STAND_IN = ROOT / 'scripts' / 'compose_acceptance_git_stand_in.py'


def load_stand_in():
    spec = importlib.util.spec_from_file_location('compose_acceptance_git_stand_in_under_test', STAND_IN)
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


gs = load_stand_in()

FAKE_CA = '-----BEGIN CERTIFICATE-----\nMIIBfakefakefake\n-----END CERTIFICATE-----\n'
COMMIT = 'c' * 40
REPO_URL = 'https://git.acceptance.test:8443/acceptance/sample-service.git'
BUNDLED = '/opt/scan-runner/rules/bundled'


class FakeClock:
    """A clock that moves only when the script sleeps: a wait loop that never ends in time ends at once here."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += max(seconds, 1)


class RunScanDocker(FakeDocker):
    """FakeDocker, plus what the Run scan steps ask: the runner's row, the stand-in container, the scans, the runner's
    data and log."""

    def __init__(self, *, job_status='succeeded', announced=('Semgrep', 'Gitleaks', 'Trivy'), runner_log=None,
                 stand_in_requests=None, leak_in_logs=None, **kw):
        super().__init__(**kw)
        self.job_status, self.announced = job_status, set(announced)
        self.runner_log = runner_log if runner_log is not None else (
            '2026-12-21T10:00:01Z INFO runner_agent.loop: registered\n'
            '2026-12-21T10:00:37Z INFO runner_agent.datacache: osv: refreshed in 36 seconds (generation g1).\n'
            '2026-12-21T10:00:56Z INFO runner_agent.datacache: trivy-db: refreshed in 19 seconds (generation g2).\n'
            '2026-12-21T10:01:26Z INFO runner_agent.datacache: trivy-java-db: refreshed in 30 seconds (generation g3).\n'
            '2026-12-21T10:03:56Z INFO runner_agent.datacache: grype: refreshed in 150 seconds (generation g4).\n')
        self.stand_in_extra = stand_in_requests
        self.leak_in_logs = leak_in_logs
        self.stand_in = None                # name while the container exists
        self.created_args = None
        self.copied = None
        self.jobs = {}                      # job id -> scanner
        self.finished = []                  # scanners whose scan ended

    def ids(self, project):
        found = super().ids(project)
        return found + [f'c__{project}__runner'] if project in self.up else found

    def stand_in_log(self):
        ready = {'host': gs.STAND_IN_HOST, 'port': gs.STAND_IN_PORT, 'repository': gs.REPOSITORY, 'branch': gs.BRANCH,
                 'commit': COMMIT, 'files': ['README.md', 'deploy/settings.env', 'requirements.txt', 'src/read_line.c'],
                 'ca_pem': FAKE_CA}
        lines = [gs.READY_PREFIX + json.dumps(ready)]
        for _ in self.finished:
            lines += ['REQUEST GET api:commits 200 ok', 'REQUEST GET api:tree 200 ok',
                      'REQUEST GET git:git-upload-pack 401 none', 'REQUEST GET git:git-upload-pack 200 ok',
                      'REQUEST POST git:git-upload-pack 200 ok']
        lines += list(self.stand_in_extra or [])
        return '\n'.join(lines) + '\n'

    def answer(self, args, kw):
        if args[:2] == ['docker', 'create']:
            self.created_args = list(args)
            self.stand_in = args[args.index('--name') + 1]
            return result(args, out='0123abcd\n')
        if args[:2] == ['docker', 'cp']:
            self.copied = kw.get('input_bytes')
            return result(args)
        if args[:2] == ['docker', 'start']:
            return result(args)
        if args[:2] == ['docker', 'logs']:
            return result(args, out=self.stand_in_log())
        if args[:2] == ['docker', 'rm']:
            self.stand_in = None
            return result(args)
        if args[:2] == ['docker', 'ps'] and any(a.startswith(f'label={ca.STAND_IN_LABEL}=') for a in args):
            return result(args, out='0123abcd\n' if self.stand_in else '')
        if args[:3] == ['docker', 'network', 'ls'] and '--format' in args:
            project = next(a.split('=')[-1] for a in args if a.startswith(f'label={ca.COMPOSE_PROJECT_LABEL}='))
            return result(args, out=f'{project}_runner\n')
        if args[:3] == ['docker', 'stats', '--no-stream'] and '{{.MemUsage}}' in args:
            return result(args, out='812.5MiB / 4GiB\n')
        if args[:2] == ['docker', 'inspect'] and self.stand_in and args[2:] == [self.stand_in]:
            return result(args, out=json.dumps([{'Config': {'Env': [f'{ca.STAND_IN_TOKEN_ENV}=' + 'a' * 64]}}]),
                          secret=True)
        return super().answer(args, kw)

    def compose(self, args, kw, binary):
        project, profiles, sub, rest = self.split(args)
        if sub == 'config' and '--format' in rest:
            return result(args, out=json.dumps({'services': {'web': {'image': 'localhost/dashboard:0.0.0'},
                                                             'runner': {'image': 'localhost/scan-runner:0.0.0'}}}))
        if sub == 'logs' and rest[-1] == 'runner':
            return result(args, out=self.runner_log)
        if sub == 'logs' and rest[-1] == '--no-color' and self.leak_in_logs:
            return result(args, out=f'web | {self.leak_in_logs}\n')
        if sub == 'exec' and 'du' in rest:
            sizes = {'osv': 312037376, 'trivy-db': 2018004992, 'trivy-java-db': 1610752000, 'grype': 4331573248}
            return result(args, out=''.join(f'{size}\t{ca.RUNNER_DATA_DIR}/gen/{name}\n' for name, size in sizes.items()))
        return super().compose(args, kw, binary)

    def findings(self):
        counts = {ca.SCAN_TOOL_NAMES[s]: 3 for s in self.finished if self.job_status == 'succeeded'}
        return counts

    def exec(self, args, rest, binary):
        sql = rest[rest.index('-c') + 1] if '-c' in rest else ''
        if 'FROM scan_runner' in sql:
            scanners = json.dumps({name: '1' for name in sorted(self.announced)})
            return result(args, out=f'{ca.RUNNER_NAME}|in-process|cache|online|{scanners}\n')
        if 'FROM system_setting' in sql:
            return result(args, out='MANUAL_SCAN_ENABLED|true\nMANUAL_SCAN_SCANNERS|Trivy,Semgrep,Gitleaks\n')
        if 'FROM n_integration_connection' in sql:
            return result(args, out=f'gitlab|{ca.STAND_IN_HOST}|t|t|f|t\n')
        if 'FROM n_product WHERE name' in sql:
            return result(args, out='7\n')
        if 'FROM n_environment WHERE product_id' in sql:
            return result(args, out=f'11|{REPO_URL}\n')
        if 'FROM manual_scan_job WHERE id' in sql:
            job = int(re.search(r'id = (\d+)', sql).group(1))
            if self.jobs.get(job) and self.jobs[job] not in self.finished:
                self.finished.append(self.jobs[job])
            return result(args, out=f'{self.job_status}|success||{COMMIT}|42\n')
        if 'FROM manual_scan_task' in sql:
            job = int(re.search(r'job_id = (\d+)', sql).group(1))
            task = 'succeeded' if self.job_status == 'succeeded' else 'failed'
            return result(args, out=f'{self.jobs.get(job, "?")}|{task}|0|\n')
        if 'FROM n_finding f JOIN n_test' in sql:
            return result(args, out=''.join(f'{name}|{count}\n' for name, count in sorted(self.findings().items())))
        if sql.strip() == 'SELECT count(*) FROM n_finding':
            return result(args, out=f'{ca.EXPECTED_FINDINGS + sum(self.findings().values())}\n')
        return super().exec(args, rest, binary)


class RunScanBrowser(FakeBrowser):
    """FakeBrowser (Keycloak's pages), plus the dashboard pages the Run scan steps and the Product steps use."""

    BASE = 'http://localhost:8080'

    def __init__(self, docker, refuse_scan=False, temporary=True):
        super().__init__(temporary=temporary)
        self.docker, self.refuse_scan = docker, refuse_scan
        self.product_name = None
        self.next_job = 40

    def get(self, url):
        path = url.split('localhost:8080', 1)[-1]
        csrf = '<input type="hidden" name="csrf_token" value="t">'
        if path == '/config/products':
            option = f'<option value="3">{self.product_name}</option>' if self.product_name else ''
            return ca.Page(200, url, {}, f'<form method="post">{csrf}</form><select>{option}</select>')
        if path in ('/config/api-tokens', '/config/integrations/new') or path.endswith('/environments'):
            return ca.Page(200, url, {}, f'<form method="post">{csrf}</form>')
        if path.startswith('/scans/run?'):
            return ca.Page(200, url, {}, (
                f'<form id="scanSubmit" method="POST" action="/scans/run">{csrf}'
                '<input type="text" name="ref" value=""><input type="text" name="scope" value="">'
                '<input type="hidden" name="semgrep_rulesets" value="">'
                f'<input class="form-check-input" type="checkbox" name="semgrep_rulesets" value="{BUNDLED}" checked>'
                '<input type="radio" name="scanner" value="Trivy" checked></form>'))
        return super().get(url)

    def post(self, url, fields):
        path = url.split('localhost:8080', 1)[-1]
        if isinstance(fields, dict):
            fields = list(fields.items())
        if path == '/config/products/new':
            self.posted.append((url, list(fields)))
            self.product_name = dict(fields)['name']
            return ca.Page(302, url, {'Location': '/config/products'}, '')
        if path in ('/config/products', ) or path.endswith('/environments'):
            self.posted.append((url, list(fields)))
            return ca.Page(302, url, {'Location': path}, '')
        if path == '/config/api-tokens/create':
            self.posted.append((url, list(fields)))
            return ca.Page(200, url, {}, '<div data-token-issued><code>import-token-value-1234</code></div>')
        if path == '/config/integrations/new':
            self.posted.append((url, list(fields)))
            return ca.Page(302, url, {'Location': '/config/integrations/3/edit'}, '')
        if path == '/scans/run':
            self.posted.append((url, list(fields)))
            if self.refuse_scan:
                return ca.Page(302, url, {'Location': '/scans/run?environment_id=11'}, '')
            self.next_job += 1
            self.docker.jobs[self.next_job] = dict(fields)['scanner']
            return ca.Page(302, url, {'Location': f'/scans/{self.next_job}'}, '')
        return super().post(url, fields)

    def follow(self, page, limit=15):
        if page.status == 302 and page.location.startswith('/scans/run'):
            return ca.Page(200, self.BASE + page.location, {},
                           '<div class="alert alert-danger">There is no connection for x</div>')
        return super().follow(page, limit)

    def posts_to(self, path):
        return [fields for url, fields in self.posted if url.split('localhost:8080', 1)[-1] == path]


def run_scan_context(tmp_path, docker, browser=None, clock=None, extra=()):
    clock = clock or FakeClock()
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--project', P1, '--restore-project', P2,
                          '--with-run-scan', *extra])
    ctx = ca.Context(args, runner=docker, http=FakeHttp(), sleep=clock.sleep, clock=clock)
    docker.start_project(P1)
    ctx.facts['up_ok'] = True
    ctx.state.update(browser=browser or RunScanBrowser(docker), admin_password='Aa1!x',
                     project_name='acceptance-1-sample-service')
    return ctx


def walk(ctx, names=None):
    """Run the Run scan steps (or `names`) in order; {name: StepResult}."""
    return {name: ctx.run_step(name, getattr(ctx, f'step_{name}'), True)
            for name in (names or [n for n, _ in ctx.RUN_SCAN_PLAN])}


def test_the_run_scan_steps_are_added_after_the_upload_only_with_the_switch(tmp_path):
    plain = ca.Context(ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md')]), runner=FakeDocker(),
                       http=FakeHttp())
    assert plain.plan() == plain.PLAN and len(plain.PLAN) + 2 == 23
    assert not plain.args.with_run_scan and not plain.args.with_sign_in
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--with-run-scan'])
    assert args.with_sign_in, '--with-run-scan implies --with-sign-in'
    names = [name for name, _ in ca.Context(args, runner=FakeDocker(), http=FakeHttp()).plan()]
    at = names.index('import_fixture') + 1
    assert names[at:at + len(ca.Context.RUN_SCAN_PLAN)] == [n for n, _ in ca.Context.RUN_SCAN_PLAN]
    assert names.index('git_stand_in_removed') < names.index('down_up'), 'the stand-in goes before `down`'
    assert all(needs for _, needs in ca.Context.RUN_SCAN_PLAN)
    assert all(name in ca.STEP_TITLES for name, _ in ca.Context.RUN_SCAN_PLAN)


def test_a_run_without_the_switch_has_no_run_scan_step(tmp_path):
    code, evidence, _ = run_script(tmp_path, FakeDocker())
    assert code == 0, evidence
    assert '## Result: PASS (17 passed, 0 failed, 6 skipped)' in evidence
    for name, _ in ca.Context.RUN_SCAN_PLAN:
        assert f'(`{name}`)' not in evidence


def test_the_runner_image_reaches_the_compose_environment(tmp_path):
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--runner-image',
                          'localhost/scan-runner:acceptance'])
    assert ca.Context(args, runner=FakeDocker(), http=FakeHttp()).env['INSTALL_RUNNER_IMAGE'] == \
        'localhost/scan-runner:acceptance'
    plain = ca.Context(ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'f.md')]), runner=FakeDocker(),
                       http=FakeHttp())
    assert 'INSTALL_RUNNER_IMAGE' not in plain.env


def test_a_green_run_scan_walk(tmp_path):
    docker = RunScanDocker()
    ctx = run_scan_context(tmp_path, docker)
    steps = walk(ctx)
    for name, rec in steps.items():
        assert rec.status == 'pass', (name, rec.notes)
    browser = ctx.state['browser']
    token = ctx.state['scm_token']
    assert token.startswith('acceptance-made-up-')
    # The stand-in: from the runner image, on the runner network under its alias, no privilege, no port, no bind mount.
    created = docker.created_args
    assert created[created.index('--network') + 1] == f'{P1}_runner'
    assert created[created.index('--network-alias') + 1] == ca.STAND_IN_HOST
    assert created[created.index('--user') + 1] == ca.STAND_IN_USER
    assert created[created.index('--cap-drop') + 1] == 'ALL'
    assert 'no-new-privileges:true' in created and 'localhost/scan-runner:0.0.0' in created
    assert not {'-p', '--publish', '-v', '--volume', '--mount', '--privileged'} & set(created)
    assert f'{ca.STAND_IN_TOKEN_ENV}={hashlib.sha256(token.encode()).hexdigest()}' in created
    # The token is never an argument of any command; only its digest is.
    assert not any(token in ' '.join(call) for call in docker.calls)
    with tarfile.open(fileobj=io.BytesIO(docker.copied)) as archive:
        assert archive.extractfile(ca.STAND_IN_PATH).read() == STAND_IN.read_bytes()
    # The connection: the administrator's form, https with the stand-in's CA, nothing turned off.
    connection = dict(browser.posts_to('/config/integrations/new')[0])
    assert connection['provider'] == 'gitlab' and connection['edition'] == 'self_hosted'
    assert connection['web_url'] == 'https://git.acceptance.test:8443' and connection['auth_kind'] == 'private_token'
    assert connection['secret'] == token and connection['ca_bundle_pem'] == FAKE_CA.strip()
    assert set(connection) == {'csrf_token', 'provider', 'edition', 'name', 'web_url', 'api_url', 'auth_kind',
                               'secret', 'ca_bundle_pem', 'scm_enabled', 'enabled'}
    environment = dict(browser.posts_to('/config/products/7/environments')[0])
    assert environment['action'] == 'create' and environment['source_code_management_uri'] == REPO_URL
    # One scan per scanner, from the form, in the order: the two without data first.
    scans = browser.posts_to('/scans/run')
    assert [dict(s)['scanner'] for s in scans] == ['Semgrep', 'Gitleaks', 'Trivy']
    assert all(dict(s)['ref'] == 'main' and dict(s)['environment_id'] == '11' for s in scans)
    assert ('semgrep_rulesets', BUNDLED) in scans[0] and ('semgrep_rulesets', BUNDLED) not in scans[1]
    # The later checks compare against every finding, the fixture's and the scans'.
    assert ctx.state['findings_expected'] == ca.EXPECTED_FINDINGS + 9
    assert docker.stand_in is None and ctx.stand_in is None
    assert ctx.facts['runner_peak_memory'] == int(812.5 * 1024 ** 2)
    assert any('downloaded although no scanner that is on reads it: osv (read by OSV-Scanner), grype (read by '
               'Grype)' in note for note in steps['runner_log_clean'].notes)


def test_a_scan_that_fails_fails_its_step_and_the_next_scan_still_runs(tmp_path):
    docker = RunScanDocker(job_status='failed')
    steps = walk(run_scan_context(tmp_path, docker))
    for name in ('scan_semgrep', 'scan_gitleaks', 'scan_trivy', 'scan_findings'):
        assert steps[name].status == 'fail', name
    assert any('ended `failed`' in note for note in steps['scan_semgrep'].notes)
    assert len(docker.jobs) == 3
    assert steps['git_stand_in_removed'].status == 'pass'


def test_trivy_waits_for_the_data_and_is_skipped_when_it_never_arrives(tmp_path):
    docker = RunScanDocker(announced=('Semgrep', 'Gitleaks'))
    clock = FakeClock()
    steps = walk(run_scan_context(tmp_path, docker, clock=clock, extra=('--scanner-data-timeout', '600')))
    assert steps['scan_semgrep'].status == 'pass' and steps['scan_gitleaks'].status == 'pass'
    assert steps['scanner_data_ready'].status == 'fail'
    assert any('does not announce Trivy after' in note for note in steps['scanner_data_ready'].notes)
    assert steps['scan_trivy'].status == 'skip'
    assert [s for s in docker.jobs.values()] == ['Semgrep', 'Gitleaks']
    assert clock.now >= 600


def test_a_scan_that_never_ends_fails_after_the_timeout(tmp_path):
    docker = RunScanDocker(job_status='running')
    steps = walk(run_scan_context(tmp_path, docker, extra=('--scan-timeout', '60')),
                 ['runner_online', 'git_stand_in', 'connection_and_environment', 'scan_semgrep'])
    assert steps['scan_semgrep'].status == 'fail'
    assert any('did not end within 60 s' in note for note in steps['scan_semgrep'].notes)


def test_a_refused_run_scan_shows_the_page_message(tmp_path):
    docker = RunScanDocker()
    ctx = run_scan_context(tmp_path, docker, browser=RunScanBrowser(docker, refuse_scan=True))
    steps = walk(ctx, ['runner_online', 'git_stand_in', 'connection_and_environment', 'scan_semgrep'])
    assert steps['scan_semgrep'].status == 'fail'
    assert any('did not queue a scan' in n and 'There is no connection for x' in n for n in steps['scan_semgrep'].notes)


def test_an_error_line_in_the_runner_log_fails_the_step(tmp_path):
    docker = RunScanDocker(runner_log='2026-12-21T10:00:01Z ERROR runner_agent.loop: the job failed\n')
    steps = walk(run_scan_context(tmp_path, docker))
    assert steps['runner_log_clean'].status == 'fail'
    assert any('1 error line(s)' in note for note in steps['runner_log_clean'].notes)


def test_a_request_with_a_wrong_credential_fails_the_runner_log_step(tmp_path):
    docker = RunScanDocker(stand_in_requests=['REQUEST GET api 401 refused'])
    steps = walk(run_scan_context(tmp_path, docker))
    assert steps['runner_log_clean'].status == 'fail'
    assert any('1 request(s) came with a credential that is not the token' in n
               for n in steps['runner_log_clean'].notes)


def test_the_made_up_token_in_a_log_fails_the_secret_step_and_only_a_count_is_written(tmp_path):
    docker = RunScanDocker()
    ctx = run_scan_context(tmp_path, docker)
    walk(ctx, ['runner_online', 'git_stand_in'])
    docker.leak_in_logs = f'clone with {ctx.state["scm_token"]}'
    rec = ctx.run_step('run_scan_no_secret', ctx.step_run_scan_no_secret, True)
    assert rec.status == 'fail'
    assert any('secret values in the logs of every service: 1 (the made-up token among them)' in n for n in rec.notes)
    assert not any(ctx.state['scm_token'] in n for n in rec.notes)


def test_the_stand_in_is_removed_by_the_clean_up_before_the_project(tmp_path):
    docker = RunScanDocker()
    ctx = run_scan_context(tmp_path, docker)
    walk(ctx, ['runner_online', 'git_stand_in'])
    assert docker.stand_in
    ctx.owned[P1] = True
    ctx.touched.add(P1)
    ctx.cleanup()
    rm = next(i for i, c in enumerate(docker.calls) if c[:2] == ['docker', 'rm'])
    down = next(i for i, c in enumerate(docker.calls) if c[:2] == ['docker', 'compose'] and 'down' in c)
    assert rm < down and docker.stand_in is None
    assert any('removed the stand-in git host' in note for note in ctx.cleanup_notes)


def test_a_full_run_with_run_scan_is_green_and_the_dump_may_hold_the_connection_credential(tmp_path, monkeypatch):
    docker = RunScanDocker()
    browsers = []

    def new_browser():
        # The first sign-in changes the temporary password; every later one signs in with the changed one.
        browsers.append(RunScanBrowser(docker, temporary=not browsers))
        return browsers[-1]

    class Discovery:
        def request(self, method, url, **kw):
            return 200, {}, json.dumps({'issuer': 'http://keycloak.localhost:8081/realms/dashboard'}).encode()

    class ImportHttp(FakeHttp):
        def request(self, method, url, **kw):
            if '/api/v3/import-scan/' in url:
                stats = {'new': ca.EXPECTED_FINDINGS, 'after': {'total': ca.EXPECTED_FINDINGS}}
                return 201, {}, json.dumps({'statistics': stats}).encode()
            return super().request(method, url, **kw)

    original_exec = docker.exec

    def exec_with_token_in_dump(args, rest, binary):
        if 'pg_dumpall' in rest:
            # Integrations › Connections keeps the credential in the settings table in clear: the dump holds it.
            secret = dict(browsers[0].posts_to('/config/integrations/new')[0])['secret']
            return result(args, out=docker.dump + f'INSERT secret {secret}\n'.encode(), binary=True, secret=True)
        return original_exec(args, rest, binary)

    docker.exec = exec_with_token_in_dump
    monkeypatch.setattr(ca, 'Browser', new_browser)
    monkeypatch.setattr(ca, 'HttpClient', Discovery)
    evidence_path = tmp_path / 'evidence.md'
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = ca.main(['--head', docker.head, '--evidence', str(evidence_path), '--project', P1, '--restore-project',
                        P2, '--idle-seconds', '0', '--with-run-scan'], runner=docker, http=ImportHttp(),
                       sleep=lambda s: None)
    evidence = evidence_path.read_text(encoding='utf-8')
    assert code == 0, evidence
    assert '## Result: PASS (34 passed, 0 failed, 0 skipped)' in evidence
    assert 'the dump holds `connection-credential`, as expected' in evidence
    assert '--with-run-scan True' in evidence and 'Runner scanner data when Trivy was announced' in evidence
    token = dict(browsers[0].posts_to('/config/integrations/new')[0])['secret']
    assert token not in evidence and token not in out.getvalue()


# The helpers -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('value', ["a'b", 'x; DROP TABLE t', '', 'a\nb', 'x' * 201, None])
def test_sql_literal_refuses_what_it_did_not_choose(value):
    with pytest.raises(ValueError):
        ca.sql_literal(value)


def test_sql_literal_quotes_a_safe_name():
    assert ca.sql_literal('acceptance-1a2b-sample-service') == "'acceptance-1a2b-sample-service'"


def test_the_stand_in_log_is_read():
    text = 'noise\n' + gs.READY_PREFIX + json.dumps({'commit': COMMIT, 'ca_pem': FAKE_CA}) + '\nREQUEST GET api:tree 200 ok\n' \
        'REQUEST GET api:tree 200 ok\nREQUEST POST git:git-upload-pack 200 ok\nREQUEST bad line\n'
    assert ca.parse_stand_in_ready(text)['commit'] == COMMIT
    assert ca.parse_stand_in_ready('REQUEST GET x 200 ok\n') is None
    assert ca.parse_stand_in_ready(gs.READY_PREFIX + '{"commit": ""}') is None
    assert ca.stand_in_requests(text) == {('GET', 'api:tree', '200', 'ok'): 2,
                                          ('POST', 'git:git-upload-pack', '200', 'ok'): 1}


def test_checked_values_and_page_messages():
    page = ('<input type="hidden" name="semgrep_rulesets" value="">'
            '<input type="checkbox" name="semgrep_rulesets" value="a" checked>'
            '<input type="checkbox" name="semgrep_rulesets" value="b">'
            '<input type="radio" name="scanner" value="Trivy" checked>'
            '<div class="alert alert-danger" role="alert">Scan <b>refused</b> &amp; why</div>')
    assert ca.checked_values(page, 'semgrep_rulesets') == ['a']
    assert ca.checked_values(page, 'scanner') == ['Trivy']
    assert ca.page_messages(page) == ['Scan refused & why']


@pytest.mark.parametrize('location, job', [('/scans/41', 41), ('http://localhost:8080/scans/7', 7),
                                           ('/manual-scans/3', 3), ('/scans/run?environment_id=1', None), ('', None)])
def test_job_id_from_location(location, job):
    assert ca.job_id_from_location(location) == job


def test_memory_du_and_runner_log_parsing():
    assert ca.parse_mem_bytes('812.5MiB / 4GiB') == int(812.5 * 1024 ** 2)
    assert ca.parse_mem_bytes('1.2GiB') == int(1.2 * 1024 ** 3)
    assert ca.parse_mem_bytes('--') is None
    assert ca.parse_du('10\t/a/gen/osv\nnot a line\n20\t/a/.stage\n') == {'/a/gen/osv': 10, '/a/.stage': 20}
    summary = ca.runner_log_summary(
        '2026-12-21T10:00:00Z INFO runner_agent.datacache: osv: refreshed in 36 seconds (generation g).\n'
        '2026-12-21T10:00:01Z WARNING runner_agent.datacache: grype: the refresh failed (x); the live generation '
        'stays.\n'
        '2026-12-21T10:00:02Z ERROR runner_agent.loop: boom\n'
        'Traceback (most recent call last):\n')
    assert summary['refreshed'] == {'osv': [36]} and summary['failed'] == {'grype': 1}
    assert len(summary['errors']) == 2 and len(summary['warnings']) == 1


def test_the_stand_in_archive_holds_only_the_program_readable_by_everyone():
    with tarfile.open(fileobj=io.BytesIO(ca.stand_in_archive())) as archive:
        members = {m.name: m for m in archive.getmembers()}
    assert set(members) == {'opt', 'opt/git-stand-in', ca.STAND_IN_PATH}
    assert members[ca.STAND_IN_PATH].mode == 0o644 and members[ca.STAND_IN_PATH].isfile()


# The names the script shares with the stand-in, the box and the product ------------------------------------------

def test_the_script_and_the_stand_in_name_the_same_host_repository_and_markers():
    assert (ca.STAND_IN_HOST, ca.STAND_IN_PORT, ca.STAND_IN_REPOSITORY, ca.STAND_IN_BRANCH) == \
        (gs.STAND_IN_HOST, gs.STAND_IN_PORT, gs.REPOSITORY, gs.BRANCH)
    assert (ca.STAND_IN_READY, ca.STAND_IN_REQUEST, ca.STAND_IN_TOKEN_ENV) == \
        (gs.READY_PREFIX, gs.REQUEST_PREFIX, gs.TOKEN_SHA256_ENV)
    assert ca.STAND_IN_HOST.endswith('.test'), 'a name reserved for testing (RFC 2606), never a real host'


def test_the_scanners_and_the_runner_name_are_the_boxes():
    box = (ROOT / 'deploy' / 'compose' / 'runner.box.yml').read_text(encoding='utf-8')
    # The value may carry a YAML anchor (`&box_scanners`): the runner's data scope is an alias of the same list.
    enabled = re.search(r'- --enable-scans\n\s+- (?:&\w+ )?(\S+)', box).group(1).split(',')
    assert sorted(enabled) == sorted(ca.RUN_SCAN_SCANNERS)
    assert '${RUNNER_NAME:-' + ca.RUNNER_NAME + '}' in box


def test_the_scan_tool_names_and_the_end_states_are_the_products():
    """A scan sends its import type (`IMPORT_SCAN_TYPE_BY_SCANNER`); the catalog files it under its own name, an alias
    resolved (the acceptance run of 2026-12-21 found Semgrep's findings under `Semgrep`, not `Semgrep SARIF`)."""
    from models.manual_scan import ManualScanJob
    from services import manual_scan_service as ms
    from services.scanner_catalog_service import DEFAULT_SCANNERS
    row_of = {}
    for name, _parser, _category, aliases, _drivers in DEFAULT_SCANNERS:
        row_of[name] = name
        row_of.update({alias: name for alias in aliases})
    for scanner, row in ca.SCAN_TOOL_NAMES.items():
        assert row_of[ms.IMPORT_SCAN_TYPE_BY_SCANNER[scanner]] == row, scanner
    # `failed` is an attempt the product tries again; the acceptance run stops there too and fails the step.
    assert set(ca.JOB_TERMINAL) == set(ManualScanJob.TERMINAL_STATUSES) | {ManualScanJob.STATUS_FAILED}


def test_the_data_components_are_the_runners():
    from tests.runner_01_agent_support import AGENT
    datacache = AGENT['datacache']
    assert ca.DATA_COMPONENTS == datacache.COMPONENTS
    assert ca.SCANNER_COMPONENTS == datacache.SCANNER_COMPONENTS
    assert set(ca.DATA_SCANNERS) == {s for s in ca.RUN_SCAN_SCANNERS if s in datacache.SCANNER_COMPONENTS}
    in_process = (ROOT / 'scan-runner' / 'runner_agent' / 'executors' / 'in_process.py').read_text(encoding='utf-8')
    assert f"DEFAULT_DATA_DIR = '{ca.RUNNER_DATA_DIR}'" in in_process


# The stand-in itself -------------------------------------------------------------------------------------------------

TOKEN = 'acceptance-made-up-' + '0' * 32
TOKEN_SHA = hashlib.sha256(TOKEN.encode()).hexdigest()


def _basic(user, password):
    import base64
    return 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()


@pytest.mark.parametrize('headers, verdict', [
    ({'PRIVATE-TOKEN': TOKEN}, 'ok'),
    ({'Authorization': 'Bearer ' + TOKEN}, 'ok'),
    ({'Authorization': _basic('oauth2', TOKEN)}, 'ok'),
    ({}, 'none'),
    ({'PRIVATE-TOKEN': 'wrong'}, 'refused'),
    ({'Authorization': _basic('oauth2', 'wrong')}, 'refused'),
    ({'Authorization': 'Basic !!!'}, 'refused'),
    ({'Authorization': _basic('oauth2', '')}, 'refused'),
])
def test_the_stand_in_takes_only_the_token(headers, verdict):
    assert gs.check_credential(headers, TOKEN_SHA) == verdict


def _state():
    return {'commit': COMMIT, 'title': 't', 'paths': ['README.md', 'requirements.txt', 'src/read_line.c'],
            'blobs': {'README.md': 'b1', 'requirements.txt': 'b2', 'src/read_line.c': 'b3'}}


def test_the_stand_in_answers_the_gitlab_calls_run_scan_makes():
    state = _state()
    project = '/api/v4/projects/acceptance%2Fsample-service'
    assert gs.api_answer(project + '/repository/commits', {'ref_name': ['main'], 'per_page': ['1']}, state)[:2] == \
        (200, [{'id': COMMIT, 'short_id': COMMIT[:8], 'title': 't'}])
    assert gs.api_answer(project + '/repository/commits', {'ref_name': ['other']}, state)[:2] == (200, [])
    status, entries, kind = gs.api_answer(project + '/repository/tree', {'ref': [COMMIT], 'recursive': ['true']}, state)
    assert status == 200 and kind == 'api:tree' and [e['path'] for e in entries] == state['paths']
    assert all(e['type'] == 'blob' for e in entries)
    assert [e['path'] for e in gs.api_answer(project + '/repository/tree', {'ref': ['main'], 'path': ['src']},
                                             state)[1]] == ['src/read_line.c']
    assert gs.api_answer(project + '/repository/tree', {'ref': ['main'], 'path': ['nothing']}, state)[0] == 404
    assert gs.api_answer(project + '/repository/tree', {'ref': ['main'], 'page': ['2']}, state)[:2] == (200, [])
    assert gs.api_answer('/api/v4/projects/other%2Frepo/repository/tree', {'ref': ['main']}, state)[0] == 404
    assert gs.api_answer(project, {}, state)[1]['path_with_namespace'] == gs.REPOSITORY
    assert gs.api_answer('/api/v4/version', {}, state)[0] == 200


@pytest.mark.parametrize('path, query, service', [
    ('/acceptance/sample-service.git/info/refs', 'service=git-upload-pack', 'git-upload-pack'),
    ('/acceptance/sample-service.git/git-upload-pack', '', 'git-upload-pack'),
    ('/acceptance/sample-service.git/info/refs', 'service=git-receive-pack', None),
    ('/acceptance/sample-service.git/git-receive-pack', '', None),
    ('/acceptance/sample-service.git/HEAD', '', None),
    ('/other/repo.git/info/refs', 'service=git-upload-pack', None),
])
def test_the_stand_in_serves_only_reads_of_its_one_repository(path, query, service):
    assert gs.git_service_of(path, query) == service


def test_the_stand_in_reads_cgi_output_and_chunked_bodies():
    assert gs.parse_cgi_output(b'Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\nnope') == \
        (404, [('Content-Type', 'text/plain')], b'nope')
    assert gs.parse_cgi_output(b'Content-Type: x\n\nbody') == (200, [('Content-Type', 'x')], b'body')
    assert gs.parse_cgi_output(b'no separator')[0] == 502
    assert gs.read_body(io.BytesIO(b'4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n'), {'Transfer-Encoding': 'chunked'}) == b'abcdefg'
    assert gs.read_body(io.BytesIO(b'hello'), {'Content-Length': '5'}) == b'hello'
    assert gs.read_body(io.BytesIO(b''), {'Content-Length': str(gs.MAX_BODY_BYTES + 1)}) is None


def test_the_repository_plants_one_finding_per_enabled_scanner():
    token = gs.fake_github_token()
    assert re.fullmatch(r'ghp_[0-9a-zA-Z]{36}', token), "Gitleaks' github-pat shape"
    assert gs.fake_github_token() != token, 'made at random on every start'
    files = gs.repository_files(token)
    assert set(files) == {'README.md', 'requirements.txt', 'src/read_line.c', 'deploy/settings.env'}
    assert re.search(r'^requests==2\.19\.1$', files['requirements.txt'], re.M)
    assert 'gets(line);' in files['src/read_line.c']
    assert f'GITHUB_TOKEN={token}' in files['deploy/settings.env']
    # Nothing in the shape of a real credential is written in the source of the stand-in or of the script.
    for path in (STAND_IN, SCRIPT):
        assert not re.search(r'ghp_[0-9A-Za-z]{36}', path.read_text(encoding='utf-8'))


def test_the_stand_in_refuses_to_start_without_the_digest_of_the_token():
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert gs.main({}) == 2
        assert gs.main({gs.TOKEN_SHA256_ENV: 'plain-token'}) == 2
    assert gs.TOKEN_SHA256_ENV in err.getvalue()


def test_the_stand_in_is_test_equipment_outside_the_product():
    """No Compose file, image build or product module refers to it; it lives next to the acceptance script."""
    for path in list((ROOT / 'deploy' / 'compose').glob('*.yml')) + [ROOT / '.docker' / 'Dockerfile',
                                                                   ROOT / 'scan-runner' / 'Dockerfile']:
        assert 'git_stand_in' not in path.read_text(encoding='utf-8') and 'acceptance.test' not in \
            path.read_text(encoding='utf-8'), path
    source = STAND_IN.read_text(encoding='utf-8')
    assert re.search(r'secops|defectdojo', source, re.IGNORECASE) is None
    assert 'verify=False' not in source and 'CERT_NONE' not in source and 'sslVerify' not in source


# --------------------------------------------------------------------------------------------------------------------
# --with-dast (COMPOSE-01 K6): the `dast` profile and a passive ZAP scan of a small target the script starts
# --------------------------------------------------------------------------------------------------------------------

TARGET = ROOT / 'scripts' / 'compose_acceptance_dast_target.py'


def load_target():
    spec = importlib.util.spec_from_file_location('compose_acceptance_dast_target_under_test', TARGET)
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


dt = load_target()

TARGET_ADDRESS = '172.30.0.9'
ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy:2.16.1@sha256:' + '7' * 64
DAST_TOKEN = 'srt_' + '5' * 40


class DastDocker(RunScanDocker):
    """RunScanDocker, plus what the DAST steps ask: the target container, the profile, the DAST runner's row, the ZAP
    scan and its findings."""

    def __init__(self, *, profile_up=0, dast_job_status='succeeded', dast_runner_name='compose-dast-runner',
                 dast_log=None, repo_runner_name='compose-runner', **kw):
        super().__init__(**kw)
        self.profile_up, self.dast_job_status = profile_up, dast_job_status
        self.dast_runner_name, self.repo_runner_name = dast_runner_name, repo_runner_name
        self.dast_log = dast_log if dast_log is not None else (
            '2026-12-21T10:00:01Z INFO runner_agent.loop: Runner 2 (compose-dast-runner) verified with the dashboard.\n'
            'This ZAP installation is over a year old - its probably very out of date\n')
        self.target = None                  # the target container's name while it exists
        self.target_args = None
        self.target_copied = None
        self.profile_running = False
        self.dast_jobs = set()

    def target_log(self):
        lines = [dt.READY_PREFIX + json.dumps({'host': dt.TARGET_HOST, 'port': dt.TARGET_PORT,
                                               'paths': sorted(dt.PAGES)})]
        if self.dast_jobs:
            lines += ['REQUEST GET / 200', 'REQUEST GET /robots.txt 200', 'REQUEST GET other 404']
        return '\n'.join(lines) + '\n'

    def answer(self, args, kw):
        if args[:2] == ['docker', 'create'] and args[args.index('--name') + 1].endswith('-dast-target'):
            self.target_args = list(args)
            self.target = args[args.index('--name') + 1]
            return result(args, out='feedbeef\n')
        if args[:2] == ['docker', 'cp'] and self.target and args[-1].startswith(self.target):
            self.target_copied = kw.get('input_bytes')
            return result(args)
        if args[:2] in (['docker', 'start'], ['docker', 'logs']) and self.target and args[-1] == self.target:
            return result(args, out=self.target_log() if args[1] == 'logs' else '')
        if args[:2] == ['docker', 'inspect'] and '{{json .NetworkSettings.Networks}}' in args:
            return result(args, out=json.dumps({f'{P1}_runner': {'IPAddress': TARGET_ADDRESS}}))
        if args[:2] == ['docker', 'inspect'] and self.target and args[2:] == [self.target]:
            return result(args, out=json.dumps([{'Config': {'Env': ['PATH=/usr/bin']}}]), secret=True)
        if args[:2] == ['docker', 'rm'] and self.target and args[-1] == self.target:
            self.target = None
            return result(args)
        if args[:2] == ['docker', 'ps'] and any(a.startswith(f'label={ca.DAST_TARGET_LABEL}=') for a in args):
            return result(args, out='feedbeef\n' if self.target else '')
        if args[:3] == ['docker', 'image', 'inspect'] and args[-1] == ZAP_IMAGE:
            return result(args, out='3584000000\n')
        return super().answer(args, kw)

    def ids(self, project):
        found = super().ids(project)
        if project in self.up and self.profile_running:
            found += [f'c__{project}__{s}' for s in ca.DAST_PROFILE_SERVICES]
        return found

    def inspect_one(self, cid):
        one = super().inspect_one(cid)
        service = cid.split('__')[2]
        if service in ca.DAST_PROFILE_SERVICES and service != ca.DAST_RUNNER_SERVICE:
            one['State'] = {'Status': 'exited', 'ExitCode': 0}
        if service == ca.DAST_RUNNER_SERVICE:
            one['State'] = {'Status': 'running', 'ExitCode': 0}
            one['Config']['Env'] = ['SCAN_RUNNER_ALLOWED_TARGET_CIDRS=' + TARGET_ADDRESS + '/32',
                                    'SCAN_RUNNER_ALLOW_PRIVATE_TARGETS=false']
            one['NetworkSettings']['Networks'] = {f'{P1}_runner': {}}
        return one

    def compose(self, args, kw, binary):
        project, profiles, sub, rest = self.split(args)
        if sub == 'config' and '--services' in rest:
            names = ['init', 'postgres', 'valkey', 'keycloak', 'web', 'scheduler', 'runner', 'runner-init']
            if profiles:
                names += list(ca.DAST_PROFILE_SERVICES)
            return result(args, out='\n'.join(names) + '\n')
        if sub == 'config' and '--format' in rest and profiles:
            return result(args, out=json.dumps({'services': {'runner': {'image': 'localhost/scan-runner:0.0.0'},
                                                             'runner-dast': {'image': ZAP_IMAGE}}}))
        if sub == 'up' and profiles:
            self.profile_running = self.profile_up == 0
            return result(args, self.profile_up, err='' if self.profile_up == 0 else
                          'container k6d-runner-dast-1 is unhealthy')
        if sub == 'rm' and profiles:
            self.profile_running = False
            return result(args)
        if sub == 'logs' and rest[-1] == ca.DAST_RUNNER_SERVICE:
            return result(args, out=self.dast_log)
        if sub == 'exec' and ca.DAST_RUNNER_SERVICE in rest and 'cat' in rest:
            return result(args, out=DAST_TOKEN + '\n', secret=True)
        return super().compose(args, kw, binary)

    def exec(self, args, rest, binary):
        sql = rest[rest.index('-c') + 1] if '-c' in rest else ''
        if 'FROM scan_runner WHERE deleted_at' in sql and 'tag_list' in sql:
            return result(args, out=('compose-runner|in-process|[]|true|online|{"Trivy": "1"}\n'
                                     'compose-dast-runner|in-process|["dast"]|false|online|{"ZAP": "2.16.1"}\n'))
        if 'FROM system_setting' in sql and self.profile_running:
            return result(args, out='MANUAL_SCAN_ENABLED|true\nMANUAL_SCAN_SCANNERS|Trivy,Semgrep,Gitleaks,ZAP\n')
        if 'FROM audit_log' in sql:
            return result(args, out='1\n')
        if 'SELECT p.id, p.prod_type_id FROM n_product p' in sql:
            return result(args, out='7|3\n')
        if 'FROM n_environment WHERE product_id' in sql and "'dast'" in sql:
            return result(args, out='12\n')
        if 'FROM scan_definition' in sql:
            return result(args, out=f'21|ZAP|true|passive|http://{ca.DAST_TARGET_HOST}:{ca.DAST_TARGET_PORT}/\n')
        if 'FROM manual_scan_job j LEFT JOIN scan_runner r' in sql and 'j.status' in sql:
            job = int(re.search(r'j\.id = (\d+)', sql).group(1))
            self.dast_jobs.add(job)
            return result(args, out=f'{self.dast_job_status}|success||{self.dast_runner_name}|57\n')
        if 'FROM manual_scan_job j LEFT JOIN scan_runner r' in sql:
            return result(args, out=f'{self.repo_runner_name}\n')
        if 'FROM manual_scan_task' in sql and int(re.search(r'job_id = (\d+)', sql).group(1)) in self.dast_jobs:
            return result(args, out=f"ZAP|{'succeeded' if self.dast_job_status == 'succeeded' else 'failed'}|0|\n")
        if 'FROM manual_scan_report' in sql:
            return result(args, out='zap_visited_urls|received\nzap_html|received\nzap_report|imported\n')
        if 'FROM n_finding f JOIN n_test' in sql and 'environment_id = 12' in sql and 'st.name' in sql:
            return result(args, out='ZAP Scan|9\n' if self.dast_job_status == 'succeeded' else '')
        if 'FROM n_finding f' in sql and 'environment_id = 12' in sql:
            return result(args, out='Missing Anti-clickjacking Header|1\nCookie No HttpOnly Flag|2\n')
        return super().exec(args, rest, binary)


class DastBrowser(RunScanBrowser):
    def get(self, url):
        path = url.split('localhost:8080', 1)[-1]
        csrf = '<input type="hidden" name="csrf_token" value="t">'
        if path.startswith('/product/3/dast-routing') or '/scan-definitions/new' in path:
            return ca.Page(200, url, {}, f'<form method="post">{csrf}</form>')
        if path.startswith('/scans/dast/run?definition_id='):
            return ca.Page(200, url, {}, (
                f'<form method="POST" action="/scans/dast/preview">{csrf}<input type="hidden" name="definition_id" '
                'value="21"><input name="override" type="url" value=""></form>'
                f'<form method="POST" action="/scans/dast/run" data-dast-run>{csrf}'
                '<input type="hidden" name="definition_id" value="21"></form>'))
        return super().get(url)

    def post(self, url, fields):
        path = url.split('localhost:8080', 1)[-1]
        fields = list(fields.items()) if isinstance(fields, dict) else list(fields)
        if path == '/product/3/dast-routing/hosts' or '/scan-definitions/new' in path:
            self.posted.append((url, fields))
            return ca.Page(302, url, {'Location': '/back'}, '')
        if path == '/scans/dast/run':
            self.posted.append((url, fields))
            self.next_job += 1
            return ca.Page(302, url, {'Location': f'/scans/{self.next_job}'}, '')
        return super().post(url, fields)


def dast_context(tmp_path, docker, *extra, browser=None):
    clock = FakeClock()
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--project', P1, '--restore-project', P2,
                          '--with-dast', *extra])
    ctx = ca.Context(args, runner=docker, http=FakeHttp(), sleep=clock.sleep, clock=clock)
    docker.start_project(P1)
    ctx.facts['up_ok'] = True
    ctx.state.update(browser=browser or DastBrowser(docker), admin_password='Aa1!x',
                     project_name='acceptance-1-sample-service')
    return ctx


def dast_walk(ctx, names=None):
    return {name: ctx.run_step(name, getattr(ctx, f'step_{name}'), True)
            for name in (names or [n for n, _ in ctx.DAST_PLAN + ctx.DAST_END])}


def test_the_dast_steps_are_added_only_with_the_switch_which_implies_sign_in(tmp_path):
    plain = ca.Context(ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md')]), runner=FakeDocker(),
                       http=FakeHttp())
    assert plain.plan() == plain.PLAN and not plain.args.with_dast
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--with-dast'])
    assert args.with_sign_in and not args.with_run_scan, '--with-dast implies --with-sign-in only'
    names = [name for name, _ in ca.Context(args, runner=FakeDocker(), http=FakeHttp()).plan()]
    dast = [n for n, _ in ca.Context.DAST_PLAN + ca.Context.DAST_END]
    at = names.index('import_fixture') + 1
    assert names[at:at + len(dast)] == dast
    assert names.index('dast_equipment_removed') < names.index('down_up'), 'the profile goes before `down`'
    assert all(needs for _, needs in ca.Context.DAST_PLAN + ca.Context.DAST_END)
    assert all(name in ca.STEP_TITLES for name in dast)


def test_with_run_scan_the_repository_scans_run_while_the_dast_runner_is_online(tmp_path):
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--with-run-scan', '--with-dast'])
    names = [name for name, _ in ca.Context(args, runner=FakeDocker(), http=FakeHttp()).plan()]
    assert names.index('runner_online') + 1 == names.index('dast_target')
    assert names.index('dast_runner_log_clean') < names.index('scan_semgrep')
    assert names.index('run_scan_no_secret') < names.index('dast_no_secret') < names.index('dast_equipment_removed') \
        < names.index('git_stand_in_removed') < names.index('down_up')
    assert len(names) == len(set(names)) == len(ca.Context.PLAN) + len(ca.Context.RUN_SCAN_PLAN) + \
        len(ca.Context.DAST_PLAN) + len(ca.Context.DAST_END)


def test_a_green_dast_walk(tmp_path):
    docker = DastDocker()
    ctx = dast_context(tmp_path, docker)
    steps = dast_walk(ctx)
    for name, rec in steps.items():
        assert rec.status == 'pass', (name, rec.notes)
    # The target: from the runner image, on the runner network under its alias, no privilege, no port, no bind mount.
    created = docker.target_args
    assert created[created.index('--network') + 1] == f'{P1}_runner'
    assert created[created.index('--network-alias') + 1] == ca.DAST_TARGET_HOST
    assert created[created.index('--user') + 1] == ca.STAND_IN_USER
    assert created[created.index('--cap-drop') + 1] == 'ALL' and 'no-new-privileges:true' in created
    assert not {'-p', '--publish', '-v', '--volume', '--mount', '--privileged', '--env', '-e'} & set(created)
    with tarfile.open(fileobj=io.BytesIO(docker.target_copied)) as archive:
        assert archive.extractfile(ca.DAST_TARGET_PATH).read() == TARGET.read_bytes()
    # The profile: one `up` with `--profile dast`, and the target's one address allowed in that command only.
    ups = [(call, kw) for call, kw in zip(docker.calls, docker.kwargs) if call[:2] == ['docker', 'compose']
           and docker.split(call)[2] == 'up']
    assert len(ups) == 1
    call, kw = ups[0]
    assert call[call.index('--profile') + 1] == 'dast'
    assert kw['env'][ca.DAST_CIDRS_VARIABLE] == TARGET_ADDRESS + '/32'
    assert 'RUNNER_DAST_ALLOW_PRIVATE_TARGETS' not in kw['env']
    assert sum(ca.DAST_CIDRS_VARIABLE in (k.get('env') or {}) for k in docker.kwargs) == 1, 'that one command only'
    # The interface: the host listed for the Product (http, passive), the definition (passive), the scan from its page.
    browser = ctx.state['browser']
    host = dict(browser.posts_to('/product/3/dast-routing/hosts')[0])
    assert (host['host'], host['port'], host['http']) == (ca.DAST_TARGET_HOST, '8080', 'on')
    assert 'active_allowed' not in host and 'scope' not in host
    definition = dict(browser.posts_to('/project/7/scan-definitions/new?scanner=ZAP')[0])
    assert definition['opt_target_url'] == f'http://{ca.DAST_TARGET_HOST}:{ca.DAST_TARGET_PORT}/'
    assert definition['opt_mode'] == 'passive' and definition['environment_id'] == '12'
    assert 'confirm_active' not in definition
    assert dict(browser.posts_to('/scans/dast/run')[0]) == {'csrf_token': 't', 'definition_id': '21'}
    # The findings, the DAST runner's memory and ZAP's old-release line reach the facts; the profile is gone again.
    assert ctx.facts['dast_findings'] == 9 and ctx.facts['zap_old_release_lines'] == 1
    assert ctx.facts['dast_runner_peak_memory'] == int(812.5 * 1024 ** 2)
    assert docker.target is None and ctx.dast_target is None and not docker.profile_running
    rm = [call for call in docker.calls if call[:2] == ['docker', 'compose'] and docker.split(call)[2] == 'rm']
    assert rm and all(service in rm[0] for service in ca.DAST_PROFILE_SERVICES) and '--profile' in rm[0]
    assert DAST_TOKEN in [v for v in ctx.store._values], 'the DAST runner token is tracked'


def test_a_dast_scan_that_ran_on_another_runner_or_failed_fails_its_steps(tmp_path):
    steps = dast_walk(dast_context(tmp_path, DastDocker(dast_runner_name='compose-runner')))
    assert steps['scan_zap'].status == 'fail'
    assert any('it ran on `compose-runner`, expected `compose-dast-runner`' in n for n in steps['scan_zap'].notes)
    steps = dast_walk(dast_context(tmp_path, DastDocker(dast_job_status='failed')))
    assert steps['scan_zap'].status == 'fail' and steps['dast_findings'].status == 'fail'
    assert steps['dast_equipment_removed'].status == 'pass'


def test_a_profile_that_does_not_come_up_is_still_removed(tmp_path):
    docker = DastDocker(profile_up=1)
    steps = dast_walk(dast_context(tmp_path, docker))
    assert steps['dast_profile_up'].status == 'fail'
    assert any('unhealthy' in note for note in steps['dast_profile_up'].notes)
    for name in ('dast_runner_online', 'dast_host_and_definition', 'scan_zap', 'dast_findings',
                 'dast_runner_log_clean', 'dast_no_secret'):
        assert steps[name].status == 'skip', name
    assert steps['dast_equipment_removed'].status == 'pass'
    assert any(c[:2] == ['docker', 'compose'] and docker.split(c)[2] == 'rm' for c in docker.calls)
    assert docker.target is None


def test_an_error_in_the_dast_runner_log_fails_the_step(tmp_path):
    docker = DastDocker(dast_log='2026-12-21T10:00:02Z ERROR runner_agent.loop: boom\n')
    steps = dast_walk(dast_context(tmp_path, docker))
    assert steps['dast_runner_log_clean'].status == 'fail'
    assert ctx_note(steps['dast_runner_log_clean'], '"over a year old" line: 0 time(s)')


def ctx_note(rec, text):
    return any(text in note for note in rec.notes)


def test_the_dast_runner_token_in_a_log_fails_the_secret_step_and_only_a_count_is_written(tmp_path):
    docker = DastDocker(leak_in_logs=f'token {DAST_TOKEN}')
    ctx = dast_context(tmp_path, docker)
    steps = dast_walk(ctx)
    assert steps['dast_no_secret'].status == 'fail'
    assert ctx_note(steps['dast_no_secret'], 'secret values in the logs of every service: 1')
    assert not any(DAST_TOKEN in note for rec in steps.values() for note in rec.notes)


def test_a_repository_scan_on_the_dast_runner_fails_once_the_dast_runner_is_online(tmp_path):
    docker = DastDocker(repo_runner_name='compose-dast-runner')
    ctx = run_scan_context(tmp_path, docker, browser=DastBrowser(docker), extra=('--with-dast',))
    steps = walk(ctx, ['runner_online', 'dast_target', 'dast_profile_up', 'dast_runner_online', 'git_stand_in',
                       'connection_and_environment', 'scan_semgrep'])
    assert steps['dast_runner_online'].status == 'pass'
    assert steps['scan_semgrep'].status == 'fail'
    assert ctx_note(steps['scan_semgrep'], 'it ran on `compose-dast-runner`, expected `compose-runner`')


def test_an_inherited_dast_guard_variable_never_reaches_a_command(tmp_path, monkeypatch):
    monkeypatch.setenv('RUNNER_DAST_ALLOW_PRIVATE_TARGETS', 'true')
    monkeypatch.setenv('RUNNER_DAST_ALLOWED_TARGET_CIDRS', '0.0.0.0/0')
    ctx = ca.Context(ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--with-dast']),
                     runner=FakeDocker(), http=FakeHttp())
    assert not any(name.startswith('RUNNER_DAST_') for name in ctx.env)


def test_the_dast_target_is_removed_by_the_clean_up_before_the_project(tmp_path):
    docker = DastDocker()
    ctx = dast_context(tmp_path, docker)
    dast_walk(ctx, ['dast_target'])
    assert docker.target
    ctx.owned[P1] = True
    ctx.touched.add(P1)
    ctx.cleanup()
    rm = next(i for i, c in enumerate(docker.calls) if c[:2] == ['docker', 'rm'])
    down = next(i for i, c in enumerate(docker.calls) if c[:2] == ['docker', 'compose'] and 'down' in c)
    assert rm < down and docker.target is None
    assert ctx_note_text(ctx.cleanup_notes, 'removed the DAST target')


def ctx_note_text(notes, text):
    return any(text in note for note in notes)


def test_the_dast_helpers():
    text = 'x\n' + dt.READY_PREFIX + json.dumps({'host': dt.TARGET_HOST, 'paths': ['/']}) + \
        '\nREQUEST GET / 200\nREQUEST GET / 200\nREQUEST POST /contact 200\nREQUEST bad\n'
    assert ca.parse_target_ready(text)['host'] == dt.TARGET_HOST
    assert ca.parse_target_ready('REQUEST GET / 200\n') is None
    assert ca.target_requests(text) == {('GET', '/', '200'): 2, ('POST', '/contact', '200'): 1}
    networks = json.dumps({'p_runner': {'IPAddress': '172.18.0.4'}, 'other': {'IPAddress': ''}})
    assert ca.container_address(networks, 'p_runner') == '172.18.0.4'
    assert ca.container_address(networks, 'other') is None and ca.container_address('not json', 'p') is None
    compose = ca.Compose('p', ['a.yml'])
    assert compose.args('up', profiles='dast')[-3:] == ['--profile', 'dast', 'up']
    assert compose.args('down', profiles=True)[-3:] == ['--profile', '*', 'down']
    with tarfile.open(fileobj=io.BytesIO(ca.stand_in_archive(TARGET, ca.DAST_TARGET_PATH))) as archive:
        members = {m.name: m for m in archive.getmembers()}
    assert set(members) == {'opt', 'opt/dast-target', ca.DAST_TARGET_PATH}
    assert members[ca.DAST_TARGET_PATH].mode == 0o644


def test_the_script_the_target_and_the_box_name_the_same_things():
    assert (ca.DAST_TARGET_HOST, ca.DAST_TARGET_PORT, ca.DAST_TARGET_READY, ca.DAST_TARGET_REQUEST) == \
        (dt.TARGET_HOST, dt.TARGET_PORT, dt.READY_PREFIX, dt.REQUEST_PREFIX)
    assert ca.DAST_TARGET_HOST.endswith('.test'), 'a name reserved for testing (RFC 2606), never a real host'
    runner = (ROOT / 'deploy' / 'compose' / 'runner.compose.yml').read_text(encoding='utf-8')
    box = (ROOT / 'deploy' / 'compose' / 'runner.box.yml').read_text(encoding='utf-8')
    assert '${RUNNER_DAST_NAME:-' + ca.DAST_RUNNER_NAME + '}' in box
    assert '${' + ca.DAST_CIDRS_VARIABLE + ':-}' in runner
    assert f'  {ca.DAST_RUNNER_SERVICE}:\n' in runner
    import yaml
    services = yaml.safe_load(runner)['services']
    for name, over in yaml.safe_load(box)['services'].items():
        services[name] = {**services.get(name, {}), **over}
    assert {name for name, s in services.items() if 'dast' in (s.get('profiles') or ())} == set(ca.DAST_PROFILE_SERVICES)
    enabled = re.search(r'- --enable-scans\n\s+- (?:&\w+ )?(\S+)', box).group(1).split(',')
    assert tuple(enabled) == ca.BOX_SCANNER_LIST
    from services import manual_scan_service as ms
    from services.scanner_catalog_service import DEFAULT_SCANNERS
    assert ms.IMPORT_SCAN_TYPE_BY_SCANNER['ZAP'] == ca.DAST_TOOL_NAME
    assert ca.DAST_TOOL_NAME in {name for name, *_ in DEFAULT_SCANNERS}


def test_the_target_serves_only_its_own_pages_and_links_nowhere_else():
    for path, (content_type, body) in dt.PAGES.items():
        assert path.startswith('/')
        assert not re.search(r'(?:href|src|action)="(?:https?:)?//', body), path
        for link in re.findall(r'(?:href|src|action)="([^"]+)"', body):
            assert link in dt.PAGES, (path, link)
    assert dt.request_path('/products/1?x=1') == '/products/1'
    assert dt.request_path('/../etc/passwd') == 'other' and dt.request_path('') == '/'
    source = TARGET.read_text(encoding='utf-8')
    assert re.search(r'secops|defectdojo', source, re.IGNORECASE) is None
    assert 'subprocess' not in source and 'open(' not in source, 'it runs nothing and reads no file'


def test_the_targets_api_is_opt_in_and_reads_only_its_own_origin():
    # RUNNER-01 cluster acceptance (TARGET_API=1): off by default, so the Compose acceptance's target is unchanged.
    assert dt.SERVED == dt.PAGES and dt.request_path(dt.API_DOCUMENT_PATH) == 'other'
    assert not set(dt.API_PAGES) & set(dt.PAGES)
    document = json.loads(dt.API_PAGES[dt.API_DOCUMENT_PATH][1])
    assert document['openapi'].startswith('3.') and 'servers' not in document
    methods = sorted((path, method) for path, item in document['paths'].items() for method in item)
    assert methods == [('/api/items', 'get'), ('/api/items', 'post'), ('/api/items/{id}', 'get')]
    for path, (content_type, body) in dt.API_PAGES.items():
        assert content_type == 'application/json' and '://' not in body, path
    saved = dict(dt.SERVED)
    try:
        dt.SERVED.update(dt.API_PAGES)
        assert dt.request_path('/api/items/1?x=1') == '/api/items/1' and dt.request_path('/api/items/9') == 'other'
    finally:
        dt.SERVED.clear()
        dt.SERVED.update(saved)


def test_the_target_is_test_equipment_outside_the_product():
    for path in list((ROOT / 'deploy' / 'compose').glob('*.yml')) + [ROOT / '.docker' / 'Dockerfile',
                                                                   ROOT / 'scan-runner' / 'Dockerfile']:
        text = path.read_text(encoding='utf-8')
        assert 'dast_target' not in text and ca.DAST_TARGET_HOST not in text, path


# --------------------------------------------------------------------------------------------------------------------
# Threat intelligence (--with-threat-intel, INTEL-ON-01)
# --------------------------------------------------------------------------------------------------------------------

def load_watch():
    spec = importlib.util.spec_from_file_location('egress_watch_under_test',
                                                  ROOT / 'scripts' / 'compose_acceptance_egress_watch.py')
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


WEB_IP, SCHEDULER_IP, RUNNER_IP = '172.20.0.5', '172.20.0.6', '172.21.0.3'
ADDRESSES = {'web': WEB_IP, 'scheduler': SCHEDULER_IP}
CARD_ASK = ('<div data-intel-question="ask">'
            + ''.join(f'<td lang="en" data-intel-host>{host}</td>' for host in ca.THREAT_HOSTS)
            + '<form method="post" action="/config/setup/threat-intel"><input type="hidden" name="csrf_token" value="t">'
              '<button type="submit" name="choice" value="on">on</button>'
              '<button type="submit" name="choice" value="off">off</button></form></div>')
CARD_STATUS = ('<div data-intel-question="status"><li class="x"\n data-intel-source="epss" '
               'data-intel-source-status="downloading"></li></div>')


def event(kind, src, t=1.0, **more):
    return dict({'kind': kind, 'src': src, 'dst': '203.0.113.9', 'port': 443, 't': t}, **more)


class IntelBrowser(FakeBrowser):
    def __init__(self, docker, finding_page='<span class="m">EPSS 12.3%</span>'):
        super().__init__()
        self.docker, self.finding_page = docker, finding_page

    def get(self, url):
        if url.endswith('/finding/7'):
            return ca.Page(200, url, {}, self.finding_page)
        if url.endswith('/'):
            if not self.docker.answered:
                return ca.Page(200, url, {}, CARD_ASK)
            return ca.Page(200, url, {}, '' if self.docker.finished() else CARD_STATUS)
        return super().get(url)

    def post(self, url, fields):
        if url.endswith('/config/setup/threat-intel'):
            self.posted.append((url, dict(fields)))
            self.docker.answer_question()
            return ca.Page(302, url, {'Location': '/config/setup'}, '')
        return super().post(url, fields)

    def follow(self, page, limit=15):
        return ca.Page(200, 'http://localhost:8080/config/setup', {}, CARD_STATUS)


class IntelDocker(FakeDocker):
    """The watcher, the sampler, the workers and the database rows of the threat intelligence steps."""

    def __init__(self, before=(), after=None, advisory_status='success', finish_after=2, **more):
        super().__init__(**more)
        self.events = list(before)
        self.after = [event('tls', WEB_IP, name=host) for host in ca.THREAT_HOSTS] if after is None else list(after)
        self.advisory_status, self.finish_after = advisory_status, finish_after
        self.answered, self.polls = False, 0
        self.worker_pid = 11

    def answer_question(self):
        self.answered = True
        self.events += self.after

    def finished(self):
        return self.polls >= self.finish_after

    def watch_text(self):
        lines = ['WATCH-READY {"interfaces": ["br-a"], "t": 0}']
        lines += ['WATCH ' + json.dumps(e) for e in self.events]
        return '\n'.join(lines + ['WATCH-STATS {"packets": 9, "dropped": 0}'])

    def answer(self, args, kw):
        if args[:2] == ['docker', 'network'] and args[2] == 'ls' and '-q' in args:
            return result(args, out='aaaaaaaaaaaa1111\nbbbbbbbbbbbb2222\n')
        if args[:3] == ['docker', 'network', 'inspect']:
            return result(args, out='aaaaaaaaaaaa1111|172.20.0.0/16\nbbbbbbbbbbbb2222|172.21.0.0/16\n')
        if args[:2] in (['docker', 'create'], ['docker', 'cp'], ['docker', 'start'], ['docker', 'rm']):
            return result(args)
        if args[:2] == ['docker', 'logs']:
            return result(args, out=self.watch_text())
        return super().answer(args, kw)

    def compose(self, args, kw, binary):
        _, _, sub, rest = self.split(args)
        if sub == 'create':
            return result(args)
        if sub == 'exec' and 'sampler' in rest:
            return result(args, out='SAMPLE 10 100 50 0 40 0\nSAMPLE 11 900 700 5 100 4096\nSAMPLE 12 500 300 0 9 0\n'
                                    'PEAK 1000\n')
        if sub == 'exec' and 'du' in rest:
            return result(args, out=f"{(2 if self.answered else 1) * 1024 ** 2}\t/var/lib/postgresql\n")
        if sub == 'exec' and ca.INTEL_WORKERS_PROBE in rest:
            processes = [{'pid': 1, 'ppid': 0, 'hwm': 10, 'rss': 5},
                         {'pid': self.worker_pid, 'ppid': 1, 'hwm': 20, 'rss': 5}]
            return result(args, out=json.dumps({'processes': processes, 'peak': 500, 'oom_kill': 0}))
        return super().compose(args, kw, binary)

    def inspect_one(self, cid):
        container = super().inspect_one(cid)
        service = cid.split('__')[2]
        container['RestartCount'] = 0
        if service in ADDRESSES:
            container['NetworkSettings']['Networks'] = {'backend': {'IPAddress': ADDRESSES[service]}}
        return container

    def exec(self, args, rest, binary):
        sql = rest[rest.index('-c') + 1] if '-c' in rest and 'psql' in rest else ''
        if 'FROM n_vuln_intel_ingest_log' in sql:
            if not self.answered:
                return result(args)
            return result(args, out='epss|300000|auto|1\nkev|1400|auto|2\nadvisory|5000|auto|3\n')
        if 'FROM scheduled_job_run' in sql:
            if not self.answered:
                return result(args)
            self.polls += 1
            advisory = self.advisory_status if self.finished() else 'running'
            return result(args, out=f'vuln_intel_fetch|success|1|2|\n'
                                    f'advisory_intel_fetch|{advisory}|2|3|a note\n')
        if 'FROM system_setting' in sql:
            if not self.answered:
                return result(args)
            rows = [f'{ca.INTEL_DECISION_KEY}|on'] + [f'{key}|true' for key in ca.INTEL_SWITCHES]
            return result(args, out='\n'.join(rows) + '\n')
        if 'pg_database_size' in sql:
            return result(args, out=f"{(2 if self.answered else 1) * 1024 ** 2}\n")
        if 'pg_stat_user_tables' in sql:
            return result(args, out='n_vuln_intel|1048576\n')
        if 'FROM n_vuln_intel WHERE' in sql:
            return result(args, out='300000|1400|5000|5|5|5\n')
        if sql.startswith('SELECT f.id FROM n_finding f'):
            return result(args, out='7\n')
        return super().exec(args, rest, binary)


def intel_context(tmp_path, docker, *extra):
    clock = FakeClock()
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--project', P1, '--restore-project', P2,
                          '--with-threat-intel', *extra])
    ctx = ca.Context(args, runner=docker, http=FakeHttp(), sleep=clock.sleep, clock=clock)
    ctx.facts.update(up_ok=True, image='localhost/dashboard:0.0.0')
    ctx.state.update(browser=IntelBrowser(docker), admin_password='Aa1!x')
    return ctx


def intel_walk(ctx):
    """The threat intelligence steps in order, the project started where `up` would start it."""
    results = {}
    for name in [ctx.INTEL_WATCH[0]] + [n for n, _ in ctx.INTEL_PLAN]:
        results[name] = ctx.run_step(name, getattr(ctx, f'step_{name}'), True)
        if name == 'intel_watch':
            ctx.runner.start_project(P1)
    return results


def failed(results):
    return {name: rec.notes for name, rec in results.items() if rec.status != 'pass'}


def test_the_intel_steps_are_added_only_with_the_switch_which_implies_sign_in(tmp_path):
    plain = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md')])
    assert not plain.with_threat_intel and not plain.with_sign_in
    assert ca.Context(plain, runner=FakeDocker(), http=FakeHttp()).plan() == ca.Context.PLAN
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--with-threat-intel'])
    assert args.with_sign_in, '--with-threat-intel implies --with-sign-in'
    names = [name for name, _ in ca.Context(args, runner=FakeDocker(), http=FakeHttp()).plan()]
    assert names.index('intel_watch') == names.index('up') - 1, 'the watcher listens before the first start'
    at = names.index('import_fixture') + 1
    assert names[at:at + len(ca.Context.INTEL_PLAN)] == [n for n, _ in ca.Context.INTEL_PLAN]
    assert names.index('intel_watch_removed') < names.index('down_up'), 'the watcher goes before `down`'
    assert len(names) == len(ca.Context.PLAN) + len(ca.Context.INTEL_PLAN) + 1, 'no DAST or Run scan step'
    assert all(name in ca.STEP_TITLES for name in names)


def test_with_run_scan_and_dast_the_intel_steps_come_first_and_nothing_else_moves(tmp_path):
    def names(*extra):
        args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), *extra])
        return [name for name, _ in ca.Context(args, runner=FakeDocker(), http=FakeHttp()).plan()]

    intel = {ca.Context.INTEL_WATCH[0]} | {n for n, _ in ca.Context.INTEL_PLAN}
    for extra in (('--with-run-scan',), ('--with-dast',), ('--with-run-scan', '--with-dast')):
        both = names(*extra, '--with-threat-intel')
        assert [n for n in both if n not in intel] == names(*extra)
        assert both.index('intel_watch_removed') < both.index(names(*extra)[names(*extra).index('import_fixture') + 1])


def test_the_keycloak_image_reaches_the_compose_environment(tmp_path, monkeypatch):
    monkeypatch.setenv('INSTALL_KEYCLOAK_IMAGE', 'inherited:1')
    plain = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md')])
    assert 'INSTALL_KEYCLOAK_IMAGE' not in ca.Context(plain, runner=FakeDocker(), http=FakeHttp()).env
    args = ca.parse_args(['--head', 'x', '--evidence', str(tmp_path / 'e.md'), '--keycloak-image', 'kc:1'])
    assert ca.Context(args, runner=FakeDocker(), http=FakeHttp()).env['INSTALL_KEYCLOAK_IMAGE'] == 'kc:1'


def test_a_green_intel_walk(tmp_path):
    docker = IntelDocker(before=[event('tls', RUNNER_IP, name='mirror.gcr.io')])
    ctx = intel_context(tmp_path, docker)
    results = intel_walk(ctx)
    assert not failed(results), failed(results)
    create = next(c for c in docker.calls if c[:2] == ['docker', 'create'])
    assert create[create.index('--network') + 1] == 'host' and create[create.index('--cap-add') + 1] == 'NET_RAW'
    assert create[-2:] == ['br-aaaaaaaaaaaa=172.20.0.0/16', 'br-bbbbbbbbbbbb=172.21.0.0/16'], 'its own bridges only'
    assert ctx.state['browser'].posted == [('http://localhost:8080/config/setup/threat-intel',
                                            {'csrf_token': 't', 'choice': 'on'})]
    assert ctx.watcher is None and ctx.sampler is None
    assert ctx.facts['intel_tmp_max'] == 4096 and ctx.facts['intel_memory']['anon_max'] == 700
    assert ctx.facts['intel_memory']['anon_end'] == 300 and ca.parse_samples('SAMPLE 11 9 7 0 0 0')['anon_at'] == 11
    assert any('mirror.gcr.io' in note for note in results['intel_no_request_before'].notes)
    lines = '\n'.join(ca.intel_measurements(ctx.facts))
    assert 'not measured' not in lines and '`/` during the download' in lines, lines


def test_a_connection_of_web_before_the_answer_fails_that_step(tmp_path):
    results = intel_walk(intel_context(tmp_path, IntelDocker(before=[event('tcp', WEB_IP)])))
    assert results['intel_no_request_before'].status == 'fail'
    assert any('web: tcp 203.0.113.9:443' in note for note in results['intel_no_request_before'].notes)


def test_a_fourth_host_after_the_answer_fails(tmp_path):
    after = [event('tls', WEB_IP, name=host) for host in ca.THREAT_HOSTS] + [event('dns', SCHEDULER_IP, name='x.test')]
    results = intel_walk(intel_context(tmp_path, IntelDocker(after=after)))
    assert results['intel_after'].status == 'fail'
    assert any('scheduler: dns x.test' in note for note in results['intel_after'].notes)


def test_a_finding_page_without_a_score_after_the_download_fails(tmp_path):
    ctx = intel_context(tmp_path, IntelDocker())
    ctx.state['browser'] = IntelBrowser(ctx.runner, finding_page='<h1>no score</h1>')
    results = intel_walk(ctx)
    assert results['intel_after'].status == 'fail'
    assert any('shows no EPSS score' in note for note in results['intel_after'].notes)


def test_a_failed_advisory_download_fails_its_step_and_the_run_goes_on(tmp_path):
    results = intel_walk(intel_context(tmp_path, IntelDocker(advisory_status='failed')))
    assert results['intel_advisories'].status == 'fail' and results['intel_footprint'].status == 'pass'


def test_a_download_that_never_ends_fails_after_the_timeout(tmp_path):
    ctx = intel_context(tmp_path, IntelDocker(finish_after=10 ** 9), '--intel-timeout', '20')
    results = intel_walk(ctx)
    assert results['intel_advisories'].status == 'fail'
    assert any('within 20 s' in note for note in results['intel_advisories'].notes)


def test_a_web_worker_replaced_during_the_download_fails_the_footprint(tmp_path):
    docker = IntelDocker()
    original = docker.answer_question

    def answer_and_kill():
        original()
        docker.worker_pid = 99

    docker.answer_question = answer_and_kill
    results = intel_walk(intel_context(tmp_path, docker))
    assert results['intel_footprint'].status == 'fail'
    assert any('web processes changed' in note for note in results['intel_footprint'].notes)


def test_the_watcher_is_removed_by_the_clean_up_before_the_project(tmp_path):
    docker = IntelDocker()
    ctx = intel_context(tmp_path, docker)
    ctx.run_step('intel_watch', ctx.step_intel_watch, True)
    ctx.owned[P1] = True
    ctx.cleanup()
    removal = next(i for i, c in enumerate(docker.calls) if c[:3] == ['docker', 'rm', '-f'])
    down = next(i for i, c in enumerate(docker.calls) if c[:2] == ['docker', 'compose'] and 'down' in c)
    assert removal < down and ctx.watcher is None


def _frame(source, target, protocol, body):
    ip = bytes([0x45, 0]) + (20 + len(body)).to_bytes(2, 'big') + bytes(5) + bytes([protocol, 0, 0])
    ip += bytes(int(p) for p in source.split('.')) + bytes(int(p) for p in target.split('.'))
    return bytes(12) + b'\x08\x00' + ip + body


def _tcp(port, flags, data=b''):
    return (40000).to_bytes(2, 'big') + port.to_bytes(2, 'big') + bytes(8) + bytes([0x50, flags]) + bytes(6) + data


def _client_hello(name):
    sni = (len(name) + 3).to_bytes(2, 'big') + b'\x00' + len(name).to_bytes(2, 'big') + name.encode()
    extensions = b'\x00\x17\x00\x00' + b'\x00\x00' + len(sni).to_bytes(2, 'big') + sni
    hello = b'\x03\x03' + bytes(32) + b'\x00' + b'\x00\x02\x13\x01' + b'\x01\x00' \
        + len(extensions).to_bytes(2, 'big') + extensions
    # The length fields may claim more than the first segment holds (a large post-quantum ClientHello).
    return b'\x16\x03\x01\x08\x00' + b'\x01\x00\x07\xfc' + hello


def test_the_watcher_reads_connections_names_and_queries_of_the_containers_only():
    watch = load_watch()
    nets = [__import__('ipaddress').ip_network('172.20.0.0/16')]
    syn = watch.read_frame(_frame(WEB_IP, '203.0.113.9', 6, _tcp(443, 0x02)), nets)
    assert syn == [{'src': WEB_IP, 'dst': '203.0.113.9', 'kind': 'tcp', 'port': 443}]
    hello = watch.read_frame(_frame(WEB_IP, '203.0.113.9', 6, _tcp(443, 0x18, _client_hello('www.cisa.gov'))), nets)
    assert [(e['kind'], e['name']) for e in hello] == [('tls', 'www.cisa.gov')]
    query = bytes(2) + b'\x01\x00\x00\x01' + bytes(6) + b'\x07example\x04test\x00\x00\x01\x00\x01'
    udp = (5000).to_bytes(2, 'big') + (53).to_bytes(2, 'big') + (8 + len(query)).to_bytes(2, 'big') + bytes(2)
    asked = watch.read_frame(_frame(WEB_IP, '198.51.100.2', 17, udp + query), nets)
    assert [(e['kind'], e['name']) for e in asked] == [('dns', 'example.test')]
    assert watch.read_frame(_frame(WEB_IP, '172.20.0.2', 6, _tcp(5432, 0x02)), nets) == [], 'inside the installation'
    assert watch.read_frame(_frame('203.0.113.9', WEB_IP, 6, _tcp(443, 0x12)), nets) == [], 'towards a container'
    assert watch.read_frame(_frame(WEB_IP, '203.0.113.9', 6, _tcp(443, 0x10)), nets) == [], 'a bare acknowledgement'
    ready, events, stats = ca.parse_watch_log('WATCH-READY {"t": 1}\nnoise\nWATCH {"kind": "tcp"}\nWATCH broken\n'
                                              'WATCH-STATS {"dropped": 0}\n')
    assert ready == {'t': 1} and events == [{'kind': 'tcp'}] and stats == {'dropped': 0}


def test_the_script_and_the_watcher_name_the_same_markers():
    watch = load_watch()
    assert (ca.WATCH_READY, ca.WATCH_EVENT, ca.WATCH_STATS) == (watch.READY, watch.EVENT, watch.STATS)


def test_the_hosts_steps_and_switches_are_the_products():
    from urllib.parse import urlsplit

    from services import intel_onboarding_service as product
    from services.setting_registry import default_of
    urls = ('VULN_INTEL_EPSS_URL', 'VULN_INTEL_KEV_URL', 'VULN_INTEL_OSV_BASE_URL')
    assert ca.THREAT_HOSTS == tuple(urlsplit(default_of(key)).hostname for key in urls)
    assert (ca.INTEL_EPSS_KEV_STEP, ca.INTEL_ADVISORY_STEP) == (product.EPSS_KEV_STEP, product.ADVISORY_STEP)
    assert ca.INTEL_DECISION_KEY == product.DECISION_KEY and ca.INTEL_SWITCHES == product.SWITCHES
    template = (ROOT / 'templates' / 'setup' / '_intel_question.html').read_text(encoding='utf-8')
    for marker in ('data-intel-question="{{ card.mode }}"', 'data-intel-host>', 'data-intel-source-status="'):
        assert marker in template, marker
