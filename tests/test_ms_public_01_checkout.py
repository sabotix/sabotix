"""MS-PUBLIC-01 part B: the runner's clone of a repository without a token, and the Compose default.

Run with `vm_pytest.sh --guard-lite <wt> ms-public-01-b tests/test_ms_public_01_checkout.py -q -n 2`.

Pinned here (no database, no network: git is a fake program, names resolve through an injected resolver):

* `runner.py checkout --anonymous` with no token: git may speak https only (`GIT_ALLOW_PROTOCOL`), follows no redirect
  (`http.followRedirects=false` in `GIT_CONFIG_*`), reads no system or user configuration, is asked nothing (no
  askpass, prompts off), and nothing git prints reaches the scan log; one fixed line says what happened;
* the branches with a token (askpass) and with a bearer token build the very command and environment they built
  before: they are asserted exactly, and they still print nothing of their own;
* the `in-process` executor checks the host of a checkout step that is handed no clone token with a guard no operator
  setting opens, at admission and again before the step, and refuses a private, loopback or link-local answer with
  `destination_refused`; a checkout with a clone token is not asked; the Kubernetes executor is not touched;
* the review of 2026-12-22. Finding 1: the guard asks for the token, not for the credential's name (the dashboard's
  answer names the `clone` credential for a tokenless job too, with no `token` file). Finding 2: a clone without a
  credential needs `--anonymous`; no token without it, and it together with a token, clone nothing. Finding 4: no
  abbreviated option, the address after `--`, and arguments git would read as options are refused before git runs;
* the Compose installation sets `MANUAL_SCAN_PUBLIC_CLONE_ENABLED` for the dashboard's web and scheduler containers.
"""
import importlib.util
import os
import re
import stat
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import yaml

from tests.runner_01_agent_support import AGENT, JOB_TOKEN
from tests.test_runner_01_in_process import (RUNNER_URL, _credential, _job, _probe, _run_to_end,  # noqa: F401
                                             _steps, in_process, layout)

ROOT = Path(__file__).resolve().parents[1]
protocol = AGENT['protocol']
base = AGENT['executors.base']

COMMIT = 'a' * 40
PUBLIC_URI = 'https://github.com/OWASP/NodeGoat'
FIXED_OK = 'checkout: the repository was cloned without a credential'
FIXED_FAILED = 'checkout: the repository could not be cloned without a credential (git exit 128)'
HOSTILE = 'remote: HOSTILE-TEXT-FROM-THE-OTHER-SERVER'
PUBLIC_ADDRESS = '140.82.121.3'


def _runner_module():
    spec = importlib.util.spec_from_file_location('scan_runner_ms_public_01', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _clone(module, workdir, *extra, uri=PUBLIC_URI, token_text=None, anonymous=False):
    """Calls `checkout`; `token_text=None`: the credential file does not exist; `anonymous`: with `--anonymous`, as
    the dashboard passes it for a job cloned without a token."""
    token_file = Path(workdir) / 'token'
    if token_text is not None:
        token_file.write_text(token_text, encoding='utf-8')
    flag = ['--anonymous'] if anonymous else []
    return module.checkout(['--uri', uri, '--ref', 'master', '--commit', COMMIT, '--destination',
                            str(Path(workdir) / 'out' / 'src'), '--credential-file', str(token_file), *extra, *flag])


# -- the clone without a token -----------------------------------------------------------------------------------------

def test_a_tokenless_clone_is_https_only_follows_no_redirect_and_asks_nothing():
    module = _runner_module()
    runs = []

    def fake_run(argv, **kwargs):
        runs.append((list(argv), kwargs))
        return SimpleNamespace(returncode=0)
    ambient = {'PATH': '/bin', 'GIT_ASKPASS': '/ambient/askpass', 'SSH_ASKPASS': '/ambient/ssh-askpass',
               'GIT_CONFIG_COUNT': '2', 'GIT_CONFIG_KEY_0': 'http.https://x/.extraheader',
               'GIT_CONFIG_VALUE_0': 'Authorization: Bearer ambient', 'GIT_CONFIG_KEY_1': 'core.sshCommand',
               'GIT_CONFIG_VALUE_1': 'evil', module.CLONE_TOKEN_ENV: '',
               # Review finding 4: nothing of an ambient configuration file, template or object store either.
               'GIT_CONFIG': '/ambient/config', 'GIT_CONFIG_GLOBAL': '/ambient/global',
               'GIT_CONFIG_SYSTEM': '/ambient/system', 'GIT_TEMPLATE_DIR': '/ambient/templates',
               'GIT_ALTERNATE_OBJECT_DIRECTORIES': '/ambient/objects'}
    with tempfile.TemporaryDirectory() as workdir, patch.dict(os.environ, ambient, clear=True), \
            patch.object(module.subprocess, 'run', fake_run):
        rc = _clone(module, workdir, anonymous=True)
        destination = str(Path(workdir) / 'out' / 'src')
    assert rc == 0
    assert [argv for argv, _kwargs in runs] == [
        ['git', 'clone', '--depth', '1', '--no-single-branch', '--branch', 'master', '--', PUBLIC_URI, destination],
        ['git', '-C', destination, 'checkout', '--detach', COMMIT]]
    expected_env = {'PATH': '/bin', 'GIT_TERMINAL_PROMPT': '0', 'GIT_ALLOW_PROTOCOL': 'https',
                    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                    'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'http.followRedirects',
                    'GIT_CONFIG_VALUE_0': 'false'}
    for _argv, kwargs in runs:
        assert kwargs['env'] == expected_env          # no askpass, no token, nothing of the ambient git configuration
        assert kwargs['stdout'] is module.subprocess.DEVNULL
        assert kwargs['stderr'] is module.subprocess.DEVNULL


def _fake_git(directory, exit_code):
    """A `git` that prints what a hostile server's would on both streams, records the git variables it was started
    with, and ends with `exit_code`."""
    program = Path(directory) / 'bin' / 'git'
    program.parent.mkdir()
    program.write_text(
        '#!/bin/sh\n'
        f'echo "{HOSTILE} stdout $*"\n'
        f'echo "{HOSTILE} stderr" >&2\n'
        'env | grep "^GIT_" | sort >> "$GIT_RECORD"\n'
        f'exit {exit_code}\n')
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    return str(program.parent)


@pytest.mark.parametrize('exit_code, line', [(0, FIXED_OK), (128, FIXED_FAILED)])
def test_nothing_git_prints_reaches_the_log_and_one_fixed_line_does(capfd, exit_code, line):
    module = _runner_module()
    with tempfile.TemporaryDirectory() as workdir:
        record = Path(workdir) / 'record'
        env = {'PATH': _fake_git(workdir, exit_code) + os.pathsep + '/usr/bin:/bin', 'GIT_RECORD': str(record)}
        with patch.dict(os.environ, env, clear=True):
            rc = _clone(module, workdir, anonymous=True)
        seen = record.read_text(encoding='utf-8')
    assert rc == exit_code
    captured = capfd.readouterr()
    assert captured.out.splitlines() == [line]
    assert captured.err == ''
    assert 'HOSTILE' not in captured.out + captured.err
    # What the real child saw (a process, not a mock): https only and no redirect.
    assert 'GIT_ALLOW_PROTOCOL=https' in seen
    assert 'GIT_CONFIG_KEY_0=http.followRedirects' in seen and 'GIT_CONFIG_VALUE_0=false' in seen
    assert 'GIT_TERMINAL_PROMPT=0' in seen
    assert 'GIT_CONFIG_NOSYSTEM=1' in seen and 'GIT_CONFIG_GLOBAL=/dev/null' in seen


def test_a_failed_clone_does_not_run_the_checkout_and_gives_the_git_exit_code_back():
    module = _runner_module()
    runs = []

    def fake_run(argv, **kwargs):
        runs.append(argv)
        return SimpleNamespace(returncode=128)
    with tempfile.TemporaryDirectory() as workdir, patch.dict(os.environ, {'PATH': '/bin'}, clear=True), \
            patch.object(module.subprocess, 'run', fake_run):
        rc = _clone(module, workdir, anonymous=True)
    assert rc == 128
    assert [argv[:2] for argv in runs] == [['git', 'clone']]


# -- review findings 2 and 4: only by name, and nothing git could read as an option --------------------------------------

def _no_git(module, workdir, argv, env=None):
    """`checkout(argv)` with a `subprocess.run` that must not be reached; its return code."""
    def never(*args, **kwargs):
        raise AssertionError('git must not run')
    with patch.dict(os.environ, {'PATH': '/bin', **(env or {})}, clear=True), \
            patch.object(module.subprocess, 'run', never):
        return module.checkout(argv)


def _argv(workdir, **changed):
    values = {'uri': PUBLIC_URI, 'ref': 'master', 'commit': COMMIT, 'depth': '1'}
    values.update(changed)
    return [f'--uri={values["uri"]}', f'--ref={values["ref"]}', f'--commit={values["commit"]}',
            f'--depth={values["depth"]}', '--destination', str(Path(workdir) / 'out' / 'src'),
            '--credential-file', str(Path(workdir) / 'token')]


def test_no_token_without_the_flag_clones_nothing(capfd):
    """A missing or empty token is a broken credential mount unless the dashboard asked for a tokenless clone."""
    module = _runner_module()
    for token_text in (None, '', '\n'):
        with tempfile.TemporaryDirectory() as workdir:
            if token_text is not None:
                (Path(workdir) / 'token').write_text(token_text, encoding='utf-8')
            assert _no_git(module, workdir, _argv(workdir)) == 2
    lines = capfd.readouterr().out.splitlines()
    assert lines == ['checkout: no clone credential was found and the job did not ask for a clone without one; '
                     'nothing was cloned'] * 3


def test_the_flag_together_with_a_credential_clones_nothing(capfd):
    module = _runner_module()
    with tempfile.TemporaryDirectory() as workdir:
        (Path(workdir) / 'token').write_text('ghs_TOKEN\n', encoding='utf-8')
        assert _no_git(module, workdir, _argv(workdir) + ['--anonymous']) == 2
    with tempfile.TemporaryDirectory() as workdir:
        assert _no_git(module, workdir, _argv(workdir) + ['--anonymous'], {module.CLONE_TOKEN_ENV: 'ghs_ENV'}) == 2
    with tempfile.TemporaryDirectory() as workdir:
        assert _no_git(module, workdir, _argv(workdir) + ['--anonymous', '--auth-scheme', 'bearer']) == 2
    out = capfd.readouterr().out
    assert out.splitlines() == ['checkout: --anonymous was given together with a credential; nothing was cloned'] * 3
    assert 'ghs_' not in out


@pytest.mark.parametrize('abbreviated', [['--ur', 'https://10.0.0.5/x'], ['--ur=https://10.0.0.5/x'],
                                         ['--anon'], ['--com', 'b' * 40], ['--dest', '/elsewhere']])
def test_an_abbreviated_option_is_an_error(abbreviated):
    """The in-process executor reads `--uri` for its guard; `checkout` must not read another spelling as the address."""
    module = _runner_module()
    with tempfile.TemporaryDirectory() as workdir, pytest.raises(SystemExit) as stopped:
        _no_git(module, workdir, _argv(workdir) + ['--anonymous'] + abbreviated)
    assert stopped.value.code == 2


@pytest.mark.parametrize('changed', [
    {'uri': 'http://github.com/OWASP/NodeGoat'}, {'uri': 'ssh://git@github.com/OWASP/NodeGoat'},
    {'uri': '--upload-pack=/bin/true'}, {'uri': 'https://user@github.com/OWASP/NodeGoat'},
    {'uri': 'https://github.com/OWASP/Node Goat'}, {'uri': 'https:///OWASP/NodeGoat'},
    {'ref': '--upload-pack=/bin/true'}, {'ref': '-b'}, {'ref': 'main\nx'},
    {'depth': 'x'}, {'depth': '0'}, {'depth': '--no-checkout'},
    {'commit': 'HEAD'}, {'commit': '--orphan'}, {'commit': 'a' * 39}, {'commit': 'g' * 40}])
def test_arguments_git_could_read_as_something_else_are_refused_before_git(capfd, changed):
    module = _runner_module()
    with tempfile.TemporaryDirectory() as workdir:
        assert _no_git(module, workdir, _argv(workdir, **changed) + ['--anonymous']) == 2
    out = capfd.readouterr().out.splitlines()
    assert len(out) == 1 and out[0].startswith('checkout: nothing was cloned without a credential: ')
    assert not any(value in out[0] for value in changed.values() if len(value) > 3)   # the value is not echoed


def test_a_sha256_commit_is_a_full_sha_too():
    module = _runner_module()
    runs = []
    with tempfile.TemporaryDirectory() as workdir, patch.dict(os.environ, {'PATH': '/bin'}, clear=True), \
            patch.object(module.subprocess, 'run', _recording_run(runs)):
        assert module.checkout(_argv(workdir, commit='b' * 64) + ['--anonymous']) == 0
    assert runs[1][0][-1] == 'b' * 64


# -- the branches with a token are as they were ------------------------------------------------------------------------

def _recording_run(runs):
    def fake_run(argv, **kwargs):
        runs.append((list(argv), kwargs))
        return SimpleNamespace(returncode=0)
    return fake_run


def test_the_askpass_branch_builds_the_command_and_environment_it_always_did(capfd):
    module = _runner_module()
    runs = []
    with tempfile.TemporaryDirectory() as workdir, patch.dict(os.environ, {'PATH': '/x', 'HOME': '/h'}, clear=True), \
            patch.object(module.subprocess, 'run', _recording_run(runs)):
        _clone(module, workdir, '--username', 'x-access-token', token_text='ghs_TOKEN\n')
        destination = str(Path(workdir) / 'out' / 'src')
    expected = {'PATH': '/x', 'HOME': '/h', 'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': '/tmp/scan-runner-askpass',
                'SCAN_RUNNER_TOKEN': 'ghs_TOKEN', 'SCAN_RUNNER_USERNAME': 'x-access-token'}
    assert runs == [
        (['git', 'clone', '--depth', '1', '--no-single-branch', '--branch', 'master', PUBLIC_URI, destination],
         {'env': expected}),
        (['git', '-C', destination, 'checkout', '--detach', COMMIT], {'env': expected})]
    assert capfd.readouterr().out == ''


def test_the_token_from_the_environment_takes_the_same_branch():
    module = _runner_module()
    runs = []
    with tempfile.TemporaryDirectory() as workdir, patch.dict(
            os.environ, {'PATH': '/x', module.CLONE_TOKEN_ENV: 'ghs_FROMENV'}, clear=True), \
            patch.object(module.subprocess, 'run', _recording_run(runs)):
        _clone(module, workdir)
    for _argv, kwargs in runs:
        assert kwargs == {'env': {'PATH': '/x', 'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': '/tmp/scan-runner-askpass',
                                  'SCAN_RUNNER_TOKEN': 'ghs_FROMENV', 'SCAN_RUNNER_USERNAME': 'oauth2'}}


def test_the_bearer_branch_builds_the_command_and_environment_it_always_did(capfd):
    module = _runner_module()
    runs = []
    uri = 'https://dev.azure.com/fabrikam/Payments/_git/payments-api'
    with tempfile.TemporaryDirectory() as workdir, patch.dict(
            os.environ, {'PATH': '/x', 'GIT_ASKPASS': '/ambient', 'GIT_CONFIG_COUNT': '5'}, clear=True), \
            patch.object(module.subprocess, 'run', _recording_run(runs)):
        _clone(module, workdir, '--auth-scheme', 'bearer', uri=uri, token_text='entra-token\n')
        destination = str(Path(workdir) / 'out' / 'src')
    expected = {'PATH': '/x', 'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_COUNT': '1',
                'GIT_CONFIG_KEY_0': 'http.https://dev.azure.com/.extraheader',
                'GIT_CONFIG_VALUE_0': 'Authorization: Bearer entra-token'}
    assert runs == [
        (['git', 'clone', '--depth', '1', '--no-single-branch', '--branch', 'master', uri, destination],
         {'env': expected}),
        (['git', '-C', destination, 'checkout', '--detach', COMMIT], {'env': expected})]
    assert capfd.readouterr().out == ''


# -- the in-process executor's address guard ---------------------------------------------------------------------------

def _resolver(table):
    def resolve(host, port):
        if host not in table:
            raise OSError('no such host')
        return list(table[host])
    return resolve


def _executor(layout, table, **options):
    settings = {'workspace_dir': str(layout.workspace), 'tmp_dir': str(layout.tmp),
                'commands_dir': str(layout.commands), 'data_dir': str(layout.data),
                'credential_roots': [str(layout.secrets)], 'wipe_unmounted_work_dirs': True,
                'harden_process': False, 'kill_grace_seconds': 0.2, 'kill_verify_seconds': 10}
    settings.update(options)
    runner = SimpleNamespace(url=RUNNER_URL + '/', tls_ca_file=None,
                             output_limit_bytes=protocol.TRACE_STAGE_MAX_BYTES)
    executor = in_process.InProcessExecutor(
        settings, runner, identity=in_process.OwnUser(),
        base_environ={'PATH': str(layout.bin), 'LANG': 'C.UTF-8'}, on_unverified=lambda: None,
        resolver=_resolver(table), local_networks=())
    layout.executors.append(executor)
    return executor


def _tokenless_job(layout, uri='https://github.com/OWASP/NodeGoat'):
    """The job answer of a tokenless checkout: the checkout names no clone credential and none is carried."""
    steps = _steps(layout)
    steps[0]['credentials'] = []
    steps[0]['args'][steps[0]['args'].index('--uri') + 1] = uri
    return _job(layout, steps=steps, credentials=[_credential(layout, 'callback', {'token': JOB_TOKEN})])


def _dashboard_tokenless_job(layout, uri='https://github.com/OWASP/NodeGoat', clone_files=None):
    """The job answer the dashboard really builds for a tokenless job (`scan_job_plan.plan_from_manifest`; pinned on
    that side by `test_ms_public_01_dispatch.py`): the checkout still mounts the clone volume, so it names the `clone`
    credential, and that credential is carried with no `token` file (review finding 1)."""
    steps = _steps(layout)
    assert steps[0]['credentials'] == ['clone']
    steps[0]['args'][steps[0]['args'].index('--uri') + 1] = uri
    steps[0]['args'].append('--anonymous')
    return _job(layout, steps=steps, credentials=[_credential(layout, 'clone', dict(clone_files or {})),
                                                  _credential(layout, 'callback', {'token': JOB_TOKEN})])


@pytest.mark.parametrize('address', ['10.0.0.5', '127.0.0.1', '169.254.169.254', '::1'])
def test_the_dashboards_own_tokenless_answer_is_guarded(layout, address):
    """Finding 1: naming the `clone` credential does not switch the guard off; only a token does."""
    executor = _executor(layout, {'github.com': [address]})
    with pytest.raises(base.Refusal) as refused:
        executor.admit(_dashboard_tokenless_job(layout))
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


@pytest.mark.parametrize('clone_files', [{}, {'token': ''}, {'token': ' \n'}, {'ca.pem': 'x'}])
def test_a_clone_credential_without_a_token_is_a_tokenless_checkout(layout, clone_files):
    executor = _executor(layout, {'github.com': ['10.0.0.5']})
    with pytest.raises(base.Refusal) as refused:
        executor.admit(_dashboard_tokenless_job(layout, clone_files=clone_files))
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


def test_the_dashboards_own_tokenless_answer_to_a_public_address_is_admitted_and_runs(layout):
    executor = _executor(layout, {'github.com': [PUBLIC_ADDRESS]})
    job = _dashboard_tokenless_job(layout)
    executor.admit(job)
    _handle, _status, sink = _run_to_end(layout, executor, job)
    assert sink.stages['checkout']['exit_code'] == 0
    checkout = _probe(layout, 'checkout')
    assert checkout['argv'][-1] == '--anonymous'
    assert in_process.CLONE_TOKEN_ENV not in checkout['env']           # no token: the checkout is the tokenless one


def test_the_dashboards_own_tokenless_answer_is_checked_again_before_the_step(layout):
    table = {'github.com': [PUBLIC_ADDRESS]}
    executor = _executor(layout, table)
    job = _dashboard_tokenless_job(layout)
    executor.admit(job)
    table['github.com'] = ['192.168.1.9']
    _handle, status, _sink = _run_to_end(layout, executor, job)
    assert status.state == base.Status.FAILED
    assert status.reason == protocol.REASON_DESTINATION_REFUSED
    assert not (layout.probe / 'checkout.json').exists(), 'the checkout step must not have started'


@pytest.mark.parametrize('address', ['10.0.0.5', '172.16.4.4', '192.168.1.9', '127.0.0.1', '169.254.169.254',
                                     '::1', 'fe80::1', '::ffff:10.0.0.5'])
def test_a_tokenless_checkout_to_a_host_that_resolves_to_a_private_address_is_refused(layout, address):
    executor = _executor(layout, {'github.com': [address]})
    with pytest.raises(base.Refusal) as refused:
        executor.admit(_tokenless_job(layout))
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED == 'destination_refused'


def test_one_private_answer_among_public_ones_is_enough_to_refuse(layout):
    executor = _executor(layout, {'github.com': [PUBLIC_ADDRESS, '10.9.9.9']})
    with pytest.raises(base.Refusal) as refused:
        executor.admit(_tokenless_job(layout))
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


def test_a_tokenless_checkout_to_a_public_address_is_admitted(layout):
    _executor(layout, {'github.com': [PUBLIC_ADDRESS]}).admit(_tokenless_job(layout))


def test_an_address_literal_that_is_private_is_refused_without_a_lookup(layout):
    executor = _executor(layout, {})
    with pytest.raises(base.Refusal) as refused:
        executor.admit(_tokenless_job(layout, uri='https://10.1.2.3/group/app.git'))
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


def test_no_operator_setting_opens_the_guard_of_a_tokenless_checkout(layout):
    """`allow_private_targets` and `allowed_target_cidrs` are for a DAST target an operator chose; the address of a
    tokenless clone is a person's, so they do not apply to it."""
    executor = _executor(layout, {'github.com': ['10.0.0.5']}, allow_private_targets=True)
    with pytest.raises(base.Refusal) as refused:
        executor.admit(_tokenless_job(layout))
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED
    executor = _executor(layout, {'github.com': ['10.0.0.5']}, allowed_target_cidrs=['10.0.0.0/8'])
    with pytest.raises(base.Refusal) as refused:
        executor.admit(_tokenless_job(layout))
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


@pytest.mark.parametrize('args', [['--ref', 'main'], ['--uri', 'ssh://git@github.com/a/b.git'],
                                  ['--uri', 'file:///etc'], ['--uri', '/srv/repo'], ['--uri', 'https:///no-host']])
def test_an_address_the_guard_cannot_read_is_refused_not_skipped(layout, args):
    job = _tokenless_job(layout)
    job['steps'][0]['args'] = [*args, '--commit', COMMIT, '--destination', str(layout.workspace / 'src'),
                               '--credential-file', '/var/run/secrets/clone/token']
    with pytest.raises(base.Refusal) as refused:
        _executor(layout, {'github.com': [PUBLIC_ADDRESS]}).admit(job)
    assert refused.value.reason == protocol.REASON_DESTINATION_REFUSED


def test_a_checkout_with_a_clone_token_is_not_asked(layout):
    """The token branches are the ones they were: no new check for a job that carries a clone token (the
    dashboard decided its host, and the guard of a DAST target is not this one)."""
    executor = _executor(layout, {'scm.example': ['10.0.0.5']})
    executor.admit(_job(layout))                       # `_steps` clones https://scm.example/... with the credential


def test_the_address_is_checked_again_right_before_the_step(layout):
    table = {'github.com': [PUBLIC_ADDRESS]}
    executor = _executor(layout, table)
    job = _tokenless_job(layout)
    executor.admit(job)
    table['github.com'] = ['10.0.0.5']                 # the name now answers with a private address
    _handle, status, sink = _run_to_end(layout, executor, job)
    assert status.state == base.Status.FAILED
    assert status.reason == protocol.REASON_DESTINATION_REFUSED
    assert not (layout.probe / 'checkout.json').exists(), 'the checkout step must not have started'
    assert sink.stages['checkout']['exit_code'] is None


def test_the_kubernetes_executor_does_not_know_the_tokenless_guard():
    """On the cluster the network policy is the guard (plan 3.2); nothing of this part is in that executor."""
    folder = ROOT / 'scan-runner' / 'runner_agent' / 'executors' / 'kubernetes'
    for path in sorted(folder.glob('*.py')):
        text = path.read_text(encoding='utf-8')
        for word in ('public_guard', 'public_urls', '_clone_address', 'netguard'):
            assert word not in text, f'{path.name} mentions {word}'


def test_this_part_adds_one_flag_and_no_protocol_field():
    """`CONTRACT` and the protocol module name nothing about a public clone; `checkout` reads one new option,
    `--anonymous` (review finding 2), and takes no abbreviation of any (finding 4)."""
    source = (ROOT / 'scan-runner' / 'runner_agent' / 'protocol.py').read_text(encoding='utf-8')
    assert not re.search(r'public|anonymous|tokenless', source, re.I)
    checkout = (ROOT / 'scan-runner' / 'runner.py').read_text(encoding='utf-8')
    start = checkout.index('def checkout(argv):')
    body = checkout[start:checkout.index('#: INT-09-MVN-SEEDS', start)]
    assert re.findall(r"add_argument\('(--[a-z-]+)'", body) == [
        '--uri', '--ref', '--commit', '--destination', '--credential-file', '--depth', '--username', '--auth-scheme',
        '--anonymous']
    assert 'argparse.ArgumentParser(allow_abbrev=False)' in body


# -- the Compose default -----------------------------------------------------------------------------------------------

def test_the_compose_installation_turns_the_switch_on_for_web_and_scheduler():
    compose = yaml.safe_load((ROOT / 'deploy' / 'compose' / 'compose.yml').read_text(encoding='utf-8'))
    shared = compose['x-app-env']
    assert shared['MANUAL_SCAN_PUBLIC_CLONE_ENABLED'] == 'true'
    assert shared['MANUAL_SCAN_DISPATCH_MODE'] == 'runner'
    for name in ('web', 'scheduler'):
        env = compose['services'][name]['environment']
        assert env['MANUAL_SCAN_PUBLIC_CLONE_ENABLED'] == 'true', name
