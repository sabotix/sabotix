"""MS-07N, part 07N-1: the build sandbox's `dotnet` tool (`scan-build-sandbox/sandbox.py`).

Plan: internal plan MS-07N, sections 2 (security review), 3 (feed credential), 5 (completeness).
No database and no Docker: the entry point runs as a subprocess in a temporary directory, with a small fake `dotnet` where
the real one would be. The fake records how it was started (argv, working directory, environment, the NuGet.Config it was
given and its mode) and behaves as the test says: writes lock files, fails with a NuGet error code, prints the credential,
names a foreign host, sleeps, or refuses a global.json pin. The tests check:
- the dotnet tool runs only when the arguments ask for it (`--tool dotnet`, or `--tool auto --with-dotnet`: the 07N-2
  contract), and resolve.json is written to --meta-copy too;
- solutions first, then the projects outside them; the lock file copies under /build/deps (`_root`, shared directories);
- the restore's command line: no build, -noAutoResponse, the generated --configfile, the MSBuild properties, no
  --interactive and no --ignore-failed-sources; the environment built from nothing;
- the generated NuGet.Config per auth type, 0600 while dotnet runs and gone after; the credential in no argument,
  environment variable, log line, stderr or resolve.json, even when the tool prints it;
- the repository's NuGet.Config files read as data and removed, packageSourceMapping carried over by source address,
  unknown feeds refused (root and subdirectory), nuget.org only with --nuget-public, feed mode's single mirror;
- global.json: honoured, rewritten without `sdk` (msbuild-sdks kept), `sdk.paths` always removed;
- Directory.Build.rsp and MSBuild.rsp removed; the restore-hook listing; NuGet error codes to reasons; a foreign host;
  the timeout; the project cap; a lock file the repository had is not copied; resolve.json written twice, and readable
  by the runner's reader for Trivy.
The real-tool tests run only where a real `dotnet` and network are present (the image, at acceptance 07N-5).
Not run by the implementer (organizer brief, 2026-10-22: tests are written, the train run runs them).
"""
import base64
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from unittest import mock
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parent.parent
SANDBOX_PY = ROOT / 'scan-build-sandbox' / 'sandbox.py'

_spec = importlib.util.spec_from_file_location('scan_build_sandbox_07n', SANDBOX_PY)
sandbox = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sandbox)


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_07n_sandbox', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SECRET = 'pat-test-secret-xyz'
AWKWARD_SECRET = "p'a\"s&s<w>o\\r$d"
FEED = 'https://pkgs.dev.azure.com/acme/_packaging/internal/nuget/v3/index.json'
FEED_HOST = 'pkgs.dev.azure.com'

FAKE_DOTNET = r'''#!@@PYTHON@@
import json, os, re, sys, time

CONFIG = json.load(open(@@CONFIG@@))
args = sys.argv[1:]
record = {'argv': args, 'cwd': os.getcwd(), 'env': dict(os.environ)}


def log_and_exit(code):
    with open(CONFIG['log'], 'a') as handle:
        handle.write(json.dumps(record) + '\n')
    sys.stdout.flush()
    sys.exit(code)


def pinned_version(directory):
    while True:
        path = os.path.join(directory, 'global.json')
        if os.path.isfile(path):
            try:
                return (json.load(open(path)).get('sdk') or {}).get('version')
            except ValueError:
                return 'unparsable'
        parent = os.path.dirname(directory)
        if parent == directory:
            return None
        directory = parent


if args[:1] == ['--list-sdks']:
    print('8.0.426 [/opt/dotnet/sdk]\n9.0.319 [/opt/dotnet/sdk]\n10.0.402 [/opt/dotnet/sdk]')
    log_and_exit(0)
if args[:1] == ['--version']:
    pin = pinned_version(os.getcwd())
    record['probe'] = pin
    if pin and pin in CONFIG.get('unsatisfiable', []):
        print('A compatible .NET SDK was not found.', file=sys.stderr)
        log_and_exit(145)
    print(pin if pin and pin not in CONFIG.get('unsatisfiable', []) else '10.0.402')
    log_and_exit(0)

assert args[0] == 'restore', args
target = args[1]
config = args[args.index('--configfile') + 1]
record['config'] = open(config).read()
record['config_mode'] = oct(os.stat(config).st_mode & 0o777)
user_config = os.path.join(os.environ['HOME'], '.nuget', 'NuGet', 'NuGet.Config')
record['user_config_same'] = os.path.isfile(user_config) and open(user_config).read() == record['config']
if target.endswith(('.sln', '.slnx')):
    text = open(target).read()
    projects = [os.path.normpath(os.path.join(os.path.dirname(target), p.replace('\\', '/')))
                for p in re.findall(r'"([^"]+\.csproj)"', text)]
else:
    projects = [target]
record['projects'] = projects
mode = CONFIG['mode']
failing = CONFIG.get('fail', {})
code = 0
for project in projects:
    name = os.path.splitext(os.path.basename(project))[0]
    if name in failing:
        print('%s : error %s: %s [%s]' % (project, failing[name], 'it went wrong', target))
        code = 1
        continue
    if mode in ('no_lock', 'unreachable'):
        continue
    directory = os.path.dirname(project)
    named = os.path.join(directory, 'packages.%s.lock.json' % name)
    path = named if os.path.exists(named) else os.path.join(directory, 'packages.lock.json')
    if os.path.exists(path) and CONFIG.get('keep_existing'):
        continue
    with open(path, 'w') as handle:
        json.dump({'version': 1, 'dependencies': {'net8.0': {
            'Newtonsoft.Json': {'type': 'Direct', 'resolved': '13.0.1', 'contentHash': 'x'},
            'System.Text.Json': {'type': 'Transitive', 'resolved': '8.0.0', 'contentHash': 'y'},
            'Sibling': {'type': 'Project'}}, 'net8.0/linux-x64': {
            'Newtonsoft.Json': {'type': 'Direct', 'resolved': '13.0.1'}}}}, handle)
if mode == 'unreachable':
    print('/somewhere : error NU1301: Unable to load the service index for source %s.' % CONFIG.get('feed', ''))
    code = 1
if mode == 'leak':
    for secret in CONFIG['secrets']:
        print('debug: the feed said no to', secret)
if mode == 'foreign':
    print('  GET https://evil.example/v3/index.json')
if mode == 'docs':
    print('warning NETSDK1138: out of support, see https://aka.ms/dotnet-core-support')
if mode == 'sleep':
    with open(CONFIG['log'], 'a') as handle:
        handle.write(json.dumps(record) + '\n')
    sys.stdout.flush()
    time.sleep(120)
log_and_exit(code)
'''

POISON = {'HTTPS_PROXY': 'http://poison.invalid:3128', 'NUGET_PACKAGES': '/poison', 'DOTNET_ROOT': '/opt/dotnet',
          'MSBUILDNOINPROCNODE': '1', 'NUGET_PLUGIN_PATHS': '/poison/plugin.dll', 'SECOPS_POISON_TOKEN': 'poison-value'}

CSPROJ = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>{extra}</Project>'
SLN_LINE = 'Project("{{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}}") = "{name}", "{path}", "{{00000000-0000-0000-0000-00000000000{n}}}"\nEndProject\n'


def sln(*paths):
    return 'Microsoft Visual Studio Solution File, Format Version 12.00\n' + ''.join(
        SLN_LINE.format(name=os.path.basename(p).split('.')[0], path=p.replace('/', '\\'), n=i) for i, p in enumerate(paths))


def nuget_config(*sources, clear=True, mapping=None, disabled=()):
    adds = ''.join(f'<add key="{k}" value="{v}" />' for k, v in sources)
    mapped = ''
    if mapping:
        mapped = '<packageSourceMapping>' + ''.join(
            f'<packageSource key="{k}">' + ''.join(f'<package pattern="{p}" />' for p in patterns) + '</packageSource>'
            for k, patterns in mapping.items()) + '</packageSourceMapping>'
    off = ''.join(f'<add key="{k}" value="true" />' for k in disabled)
    return (f'<?xml version="1.0" encoding="utf-8"?><configuration><packageSources>{"<clear />" if clear else ""}{adds}'
            f'</packageSources><disabledPackageSources>{off}</disabledPackageSources>{mapped}'
            '<packageSourceCredentials><internal><add key="ClearTextPassword" value="repo-checked-in-pat" />'
            '</internal></packageSourceCredentials></configuration>')


class Result:
    def __init__(self, process, tmp, config):
        self.process, self.tmp, self.config = process, tmp, config
        self.build = tmp / 'build'
        self.meta_path = self.build / 'resolve.json'
        self.meta = json.loads(self.meta_path.read_text()) if self.meta_path.exists() else None
        log = Path(config['log'])
        self.records = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def restores(self):
        return [r for r in self.records if r['argv'][:1] == ['restore']]

    def modules(self):
        return {m['path']: m for m in self.meta['modules'] if m['tool'] == 'dotnet'}

    def outputs(self):
        parts = [self.process.stderr, self.process.stdout, self.meta_path.read_text()]
        log_dir = self.build / 'log'
        if log_dir.is_dir():
            parts += [p.read_text() for p in sorted(log_dir.iterdir())]
        deps_meta = self.build / 'deps' / 'resolve.json'
        if deps_meta.exists():
            parts.append(deps_meta.read_text())
        return '\n'.join(parts)


def write_tree(root, files):
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


def run_sandbox(tmp, files, *, mode='ok', fail=None, nuget=('--nuget-public',), credential=None, tool='dotnet',
                unsatisfiable=(), secrets=(), timeout=120, scope=None, extra=(), keep_existing=False, wait=90,
                meta_copy=True):
    workspace = tmp / 'workspace'
    write_tree(workspace, files)
    bin_dir = tmp / 'bin'
    bin_dir.mkdir(parents=True, exist_ok=True)
    config = {'mode': mode, 'fail': fail or {}, 'log': str(tmp / 'invocations.jsonl'), 'secrets': list(secrets),
              'unsatisfiable': list(unsatisfiable), 'feed': FEED, 'keep_existing': keep_existing}
    config_path = tmp / 'fake-config.json'
    config_path.write_text(json.dumps(config))
    (bin_dir / 'dotnet').write_text(FAKE_DOTNET.replace('@@PYTHON@@', sys.executable)
                                    .replace('@@CONFIG@@', repr(str(config_path))))
    (bin_dir / 'dotnet').chmod(0o755)
    argv = [sys.executable, str(SANDBOX_PY), '--tool', tool, '--source', str(tmp / 'build' / 'src'),
            '--copy-from', str(workspace), '--out', str(tmp / 'build' / 'deps'),
            '--meta', str(tmp / 'build' / 'resolve.json'), '--timeout', str(timeout),
            '--dotnet-bin', str(bin_dir / 'dotnet'), '--maven-bin', '/nonexistent/mvn',
            '--gradle-bin', '/nonexistent/gradle', *nuget]
    if meta_copy:
        argv += ['--meta-copy', str(tmp / 'build' / 'deps' / 'resolve.json')]
    if credential is not None:
        directory = tmp / 'credential'
        directory.mkdir(exist_ok=True)
        for name, content in credential.items():
            (directory / name).write_text(content)
        argv += ['--credential-dir', str(directory)]
    if scope is not None:
        argv += ['--scope', *scope]
    argv += list(extra)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(tmp / 'home'), **POISON}
    process = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=wait)
    return Result(process, tmp, config)


def dotnet_tree(**extra):
    files = {'App.sln': sln('src/A/A.csproj', 'src/B/B.csproj'),
             'src/A/A.csproj': CSPROJ.format(extra=''), 'src/B/B.csproj': CSPROJ.format(extra=''),
             'tools/Build/Build.csproj': CSPROJ.format(extra='')}
    files.update(extra)
    return files


def check_dotnet_schema(meta):
    """The keys a dotnet run adds (plan section 5), and the module record of a dotnet module."""
    for key in ('sdk', 'nuget_sources', 'restore_roots', 'removed_response_files', 'removed_nuget_configs'):
        assert key in meta, key
    assert set(meta['sdk']) == {'used', 'pinned', 'pin_honoured', 'pins'}
    assert 'dotnet' in meta['tool_versions']
    for source in meta['nuget_sources']:
        assert {'host', 'profile_id', 'status'} <= set(source) and source['status'] in ('mapped', 'unknown', 'disabled')
    for module in meta['modules']:
        if module['tool'] != 'dotnet':
            continue
        assert set(module) == {'path', 'tool', 'status', 'artifacts', 'duration_s', 'reason', 'foreign_hosts',
                               'restore_hooks', 'target_frameworks'}
        assert module['path'].endswith(sandbox.DOTNET_PROJECT_SUFFIXES)
        assert (module['reason'] is None) == (module['status'] == 'resolved')
        if module['reason']:
            assert module['reason'].split(':')[0] in sandbox.REASONS
        for hook in module['restore_hooks']:
            assert set(hook) == {'file', 'target', 'kind'}


# -- when the tool runs ---------------------------------------------------------------------------------------------------

def test_auto_without_with_dotnet_does_not_run_dotnet_even_with_nuget_arguments(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree(), tool='auto', meta_copy=False)
    assert result.process.returncode == 0 and result.restores() == []
    assert 'sdk' not in result.meta and 'dotnet' not in result.meta['tool_versions']
    assert not (tmp_path / 'build' / 'deps' / 'resolve.json').exists()
    assert not any(m['tool'] == 'dotnet' for m in result.meta['modules'])


def test_tool_dotnet_runs_without_maven_or_gradle(tmp_path):
    files = dotnet_tree(**{'pom.xml': '<project/>'})
    result = run_sandbox(tmp_path, files, tool='dotnet')
    assert result.restores() and all(m['tool'] == 'dotnet' for m in result.meta['modules'])


# -- passes, modules, lock files ----------------------------------------------------------------------------------------

def test_the_solution_first_then_the_projects_outside_it(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree())
    assert result.process.returncode == 0
    targets = [r['argv'][1] for r in result.restores()]
    src = tmp_path / 'build' / 'src'
    assert targets == [str(src / 'App.sln'), str(src / 'tools/Build/Build.csproj')]
    modules = result.modules()
    assert set(modules) == {'src/A/A.csproj', 'src/B/B.csproj', 'tools/Build/Build.csproj'}
    assert all(m['status'] == 'resolved' for m in modules.values())
    assert modules['src/A/A.csproj']['artifacts'] == 2              # Project entries do not count; RIDs deduplicated
    assert modules['src/A/A.csproj']['target_frameworks'] == ['net8.0', 'net8.0/linux-x64']
    assert result.meta['restore_roots'] == [{'path': 'App.sln', 'projects': 2, 'exit_code': 0},
                                            {'path': 'tools/Build/Build.csproj', 'projects': 1, 'exit_code': 0}]
    deps = tmp_path / 'build' / 'deps'
    for directory in ('src/A', 'src/B', 'tools/Build'):
        assert (deps / directory / 'packages.lock.json').is_file()
    assert sorted(p.name for p in deps.rglob('*') if p.is_file()) == ['packages.lock.json'] * 3 + ['resolve.json']
    check_dotnet_schema(result.meta)


def test_resolve_json_is_also_next_to_the_lock_files_and_the_runner_reads_it_for_trivy(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree(), fail={'B': 'NU1101'})
    deps_meta = tmp_path / 'build' / 'deps' / 'resolve.json'
    assert deps_meta.read_bytes() == result.meta_path.read_bytes()
    runner = _runner()
    trivy = runner.build_resolution(str(deps_meta), scanner='Trivy')
    assert trivy['refusal'] is None and trivy['summary'] == {'resolved': 2, 'failed': 1}
    dc = runner.build_resolution(str(result.meta_path))
    assert dc['summary'] == {'resolved': 0, 'failed': 0} and 'Dependency-Check was not started' in dc['refusal']


def test_a_project_in_the_source_root_goes_to_root_and_shared_directories_get_their_own(tmp_path):
    files = {'Root.csproj': CSPROJ.format(extra=''), 'two/One.csproj': CSPROJ.format(extra=''),
             'two/Two.csproj': CSPROJ.format(extra='')}
    result = run_sandbox(tmp_path, files)
    deps = tmp_path / 'build' / 'deps'
    assert (deps / '_root' / 'packages.lock.json').is_file()
    assert (deps / 'two' / 'One.csproj' / 'packages.lock.json').is_file()
    assert (deps / 'two' / 'Two.csproj' / 'packages.lock.json').is_file()
    assert all(m['status'] == 'resolved' for m in result.modules().values())


def test_an_untouched_placeholder_lock_file_is_not_a_clean_project(tmp_path):
    files = {'two/One.csproj': CSPROJ.format(extra=''), 'two/Two.csproj': CSPROJ.format(extra='')}
    result = run_sandbox(tmp_path, files, keep_existing=True)
    for module in result.modules().values():
        assert module['status'] == 'failed' and module['reason'].startswith('lock_file_missing')


def test_a_lock_file_the_repository_had_is_not_copied(tmp_path):
    files = dotnet_tree(**{'src/A/packages.lock.json': json.dumps({'version': 1, 'dependencies': {'net8.0': {}}})})
    result = run_sandbox(tmp_path, files, keep_existing=True)
    assert result.modules()['src/A/A.csproj']['status'] == 'resolved'
    assert not (tmp_path / 'build' / 'deps' / 'src' / 'A' / 'packages.lock.json').exists()
    assert (tmp_path / 'build' / 'deps' / 'src' / 'B' / 'packages.lock.json').exists()


def test_the_project_cap_refuses_the_rest_one_by_one(tmp_path, monkeypatch):
    files = {f'p{i}/P{i}.csproj': CSPROJ.format(extra='') for i in range(4)}
    write_tree(tmp_path / 'workspace', files)
    monkeypatch.setattr(sandbox, 'MAX_DOTNET_PROJECTS', 2)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    config = {'mode': 'ok', 'log': str(tmp_path / 'log.jsonl')}
    (tmp_path / 'c.json').write_text(json.dumps(config))
    (bin_dir / 'dotnet').write_text(FAKE_DOTNET.replace('@@PYTHON@@', sys.executable)
                                    .replace('@@CONFIG@@', repr(str(tmp_path / 'c.json'))))
    (bin_dir / 'dotnet').chmod(0o755)
    with mock.patch.dict(os.environ, {'PATH': '/usr/bin:/bin'}):
        assert sandbox.main(['--tool', 'dotnet', '--nuget-public', '--source', str(tmp_path / 'build' / 'src'),
                             '--copy-from', str(tmp_path / 'workspace'), '--out', str(tmp_path / 'build' / 'deps'),
                             '--meta', str(tmp_path / 'build' / 'resolve.json'), '--timeout', '60',
                             '--dotnet-bin', str(bin_dir / 'dotnet')]) == 0
    modules = {m['path']: m for m in json.loads((tmp_path / 'build' / 'resolve.json').read_text())['modules']}
    assert [modules[p]['status'] for p in sorted(modules)] == ['resolved', 'resolved', 'refused', 'refused']
    assert modules['p3/P3.csproj']['reason'].startswith('too_many_modules')


# -- the command line and the environment --------------------------------------------------------------------------------

def test_the_restore_command_line_is_restore_only(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree())
    argv = result.restores()[0]['argv']
    assert argv[0] == 'restore' and 'build' not in argv and 'run' not in argv and 'publish' not in argv
    for flag in ('-noAutoResponse', '--disable-build-servers', '-nodeReuse:false', '-nologo', '--configfile'):
        assert flag in argv, flag
    assert any(a.startswith('-maxCpuCount:') for a in argv)
    for prop in sandbox.DOTNET_RESTORE_PROPERTIES:
        assert f'-p:{prop}' in argv
    assert f"-p:RestorePackagesPath={tmp_path / 'build' / 'nuget'}" in argv
    assert '-p:RestorePackagesWithLockFile=true' in argv and '-p:RestoreIgnoreFailedSources=false' in argv
    assert not any(a.startswith(('--interactive', '--ignore-failed-sources', '--no-restore', '-t:', '-target'))
                   for a in argv)
    assert not any(a.startswith('@') for a in argv)
    assert argv[argv.index('--configfile') + 1] == str(tmp_path / 'build' / '.sandbox' / 'nuget' / 'NuGet.Config')


def test_the_environment_is_built_from_nothing(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree())
    env = result.restores()[0]['env']
    sandbox_dir = str(tmp_path / 'build' / '.sandbox')
    assert env['HOME'] == sandbox_dir and env['DOTNET_CLI_HOME'] == sandbox_dir
    assert env['NUGET_PACKAGES'] == str(tmp_path / 'build' / 'nuget')
    assert env['NUGET_HTTP_CACHE_PATH'] == str(tmp_path / 'build' / 'nuget-http')
    for name in ('NUGET_PLUGIN_PATHS', 'NUGET_NETCORE_PLUGIN_PATHS', 'NUGET_CREDENTIALPROVIDERS_PATH'):
        assert env[name] == os.path.join(sandbox_dir, 'no-plugins')
    assert os.listdir(os.path.join(sandbox_dir, 'no-plugins')) == []
    expected = {'DOTNET_CLI_TELEMETRY_OPTOUT': '1', 'DOTNET_NOLOGO': '1', 'DOTNET_SKIP_FIRST_TIME_EXPERIENCE': '1',
                'DOTNET_GENERATE_ASPNET_CERTIFICATE': '0', 'DOTNET_ADD_GLOBAL_TOOLS_TO_PATH': '0',
                'DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE': '1', 'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT': '1',
                'MSBUILDDISABLENODEREUSE': '1', 'DOTNET_CLI_USE_MSBUILD_SERVER': '0', 'MSBUILDTERMINALLOGGER': 'off',
                'MSBuildEnableWorkloadResolver': 'false', 'DOTNET_GCHeapHardLimitPercent': '0x46',
                'NUGET_CERT_REVOCATION_MODE': 'offline', 'DOTNET_CLI_UI_LANGUAGE': 'en'}
    assert {k: env.get(k) for k in expected} == expected
    for name in ('HTTPS_PROXY', 'MSBUILDNOINPROCNODE', 'SECOPS_POISON_TOKEN'):
        assert name not in env
    assert 'DOTNET_NUGET_SIGNATURE_VERIFICATION' not in env      # the SDK's own default (on, on Linux) stays


# -- the generated NuGet.Config and the credential -----------------------------------------------------------------------

@pytest.mark.parametrize('secret', [SECRET, AWKWARD_SECRET])
def test_a_basic_profile_is_in_the_generated_config_and_nowhere_else(tmp_path, secret):
    files = dotnet_tree(**{'NuGet.Config': nuget_config(('nuget.org', 'https://api.nuget.org/v3/index.json'),
                                                        ('internal', FEED))})
    variants = [secret, quote(secret, safe=''), base64.b64encode(secret.encode()).decode(),
                base64.b64encode(f'pat:{secret}'.encode()).decode()]
    result = run_sandbox(tmp_path, files, nuget=('--nuget-public', f'--nuget-source=12={FEED}'), mode='leak',
                         credential={'nuget-12-username': 'pat', 'nuget-12-secret': secret}, secrets=variants)
    record = result.restores()[0]
    config = record['config']
    assert record['config_mode'] == '0o600' and record['user_config_same']
    assert '<clear />' in config and 'key="secops-nuget-12"' in config and 'key="secops-nuget-org"' in config
    assert f'value="{FEED}"' in config and 'value="https://api.nuget.org/v3/index.json"' in config
    assert '<secops-nuget-12>' in config and 'key="Username" value="pat"' in config
    assert sandbox.xml_attribute(secret) in config
    assert 'repo-checked-in-pat' not in config                  # the repository's own credential section is not used
    everything = result.outputs() + json.dumps([r['argv'] for r in result.records]) + json.dumps(
        [r['env'] for r in result.records])
    for variant in variants:
        assert variant not in everything
    assert not (tmp_path / 'build' / '.sandbox' / 'nuget' / 'NuGet.Config').exists()
    assert not (tmp_path / 'build' / '.sandbox' / '.nuget' / 'NuGet' / 'NuGet.Config').exists()
    sources = {(s['host'], s['profile_id'], s['status']) for s in result.meta['nuget_sources']}
    assert sources == {('api.nuget.org', 'public', 'mapped'), (FEED_HOST, 12, 'mapped')}


def test_a_profile_without_a_credential_has_no_credential_section(tmp_path):
    files = dotnet_tree(**{'NuGet.Config': nuget_config(('internal', FEED))})
    result = run_sandbox(tmp_path, files, nuget=(f'--nuget-source=12={FEED}',))
    config = result.restores()[0]['config']
    assert 'packageSourceCredentials' not in config and 'secops-nuget-org' not in config


def test_a_username_without_a_secret_is_a_profile_without_a_credential(tmp_path):
    files = dotnet_tree(**{'NuGet.Config': nuget_config(('internal', FEED))})
    result = run_sandbox(tmp_path, files, nuget=(f'--nuget-source=12={FEED}',), credential={'nuget-12-username': 'u'})
    assert 'packageSourceCredentials' not in result.restores()[0]['config']


@pytest.mark.parametrize('credential, reason', [
    ({'nuget-12-secret': SECRET}, 'credential_missing'),
    ({'nuget-12-username': 'a:b', 'nuget-12-secret': SECRET}, 'credential_invalid'),
])
def test_a_credential_the_sandbox_cannot_use_refuses_the_workspace(tmp_path, credential, reason):
    result = run_sandbox(tmp_path, dotnet_tree(), nuget=(f'--nuget-source=12={FEED}',), credential=credential)
    assert result.meta['status'] == 'refused' and result.meta['reason'].startswith(reason)
    assert result.restores() == []


@pytest.mark.parametrize('nuget, reason', [
    (('--nuget-source=12=http://feed.example/v3/index.json',), 'insecure_mirror'),
    (('--nuget-source=abc=https://feed.example/v3/index.json',), 'invalid_arguments'),
    (('--nuget-source=12=https://u:p@feed.example/v3/index.json',), 'invalid_mirror'),
    ((f'--nuget-source=12={FEED}', f'--nuget-source=12={FEED}'), 'invalid_arguments'),
    ((f'--nuget-mirror=3={FEED}', '--nuget-public'), 'invalid_arguments'),
])
def test_arguments_the_sandbox_does_not_accept(tmp_path, nuget, reason):
    result = run_sandbox(tmp_path, dotnet_tree(), nuget=nuget)
    assert result.meta['status'] == 'refused' and result.meta['reason'].startswith(reason)
    assert result.restores() == []


# -- the repository's NuGet.Config files ---------------------------------------------------------------------------------

def test_repository_configs_are_read_removed_and_their_mapping_carried_over(tmp_path):
    config = nuget_config(('nuget.org', 'https://api.nuget.org/v3/index.json'), ('internal', FEED),
                          mapping={'internal': ['Acme.*'], 'nuget.org': ['*'], 'ghost': ['Ghost.*']})
    files = dotnet_tree(**{'NuGet.Config': config, 'src/A/nuget.config': nuget_config(clear=False)})
    result = run_sandbox(tmp_path, files, nuget=('--nuget-public', f'--nuget-source=12={FEED}'))
    generated = result.restores()[0]['config']
    assert '<packageSource key="secops-nuget-12"><package pattern="Acme.*" />' in generated.replace('\n', '').replace(
        '      ', '').replace('    ', '')
    assert 'pattern="*"' in generated and 'Ghost' not in generated
    assert sorted(result.meta['removed_nuget_configs']) == ['NuGet.Config', 'src/A/nuget.config']
    assert not (tmp_path / 'build' / 'src' / 'NuGet.Config').exists()
    assert (tmp_path / 'workspace' / 'NuGet.Config').exists()             # the checkout itself is never changed


def test_an_unknown_feed_in_the_root_config_refuses_every_project(tmp_path):
    files = dotnet_tree(**{'NuGet.Config': nuget_config(('internal', 'https://feed.unknown.example/v3/index.json'))})
    result = run_sandbox(tmp_path, files)
    assert result.restores() == []
    for module in result.modules().values():
        assert module['status'] == 'refused' and module['reason'] == 'unknown_feed: feed.unknown.example'
    assert {'host': 'feed.unknown.example', 'profile_id': None, 'status': 'unknown'} in result.meta['nuget_sources']


def test_an_unknown_feed_in_a_subdirectory_refuses_only_its_projects(tmp_path):
    files = dotnet_tree(**{'src/B/NuGet.Config': nuget_config(('x', 'https://other.example/index.json'), clear=False)})
    result = run_sandbox(tmp_path, files)
    modules = result.modules()
    assert modules['src/B/B.csproj']['status'] == 'refused'
    assert modules['src/A/A.csproj']['status'] == 'resolved'
    assert modules['tools/Build/Build.csproj']['status'] == 'resolved'


def test_nuget_org_without_public_is_an_unknown_feed(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree(), nuget=(f'--nuget-source=12={FEED}',))
    assert all(m['reason'] == 'unknown_feed: api.nuget.org' for m in result.modules().values())


def test_a_disabled_source_is_recorded_and_not_used(tmp_path):
    files = dotnet_tree(**{'NuGet.Config': nuget_config(('nuget.org', 'https://api.nuget.org/v3/index.json'),
                                                        ('old', 'https://old.example/v3/index.json'), disabled=('old',))})
    result = run_sandbox(tmp_path, files)
    assert all(m['status'] == 'resolved' for m in result.modules().values())
    assert {'host': 'old.example', 'profile_id': None, 'status': 'disabled'} in result.meta['nuget_sources']
    assert 'old.example' not in result.restores()[0]['config']


def test_feed_mode_maps_every_source_to_the_one_mirror(tmp_path):
    mirror = 'https://nexus.example.internal/repository/nuget-group/index.json'
    files = dotnet_tree(**{'NuGet.Config': nuget_config(('nuget.org', 'https://api.nuget.org/v3/index.json'),
                                                        ('internal', FEED), mapping={'internal': ['Acme.*']})})
    result = run_sandbox(tmp_path, files, nuget=(f'--nuget-mirror=3={mirror}',),
                         credential={'nuget-3-username': 'svc', 'nuget-3-secret': SECRET})
    config = result.restores()[0]['config']
    assert re.findall(r'<add key="(secops-[^"]+)" value="', config) == ['secops-nuget-3']
    assert 'pattern="Acme.*"' in config
    assert all(m['status'] == 'resolved' for m in result.modules().values())


def test_a_config_with_a_doctype_is_not_read_and_refuses_its_projects(tmp_path):
    bad = '<?xml version="1.0"?><!DOCTYPE c [<!ENTITY x SYSTEM "file:///etc/passwd">]><configuration/>'
    result = run_sandbox(tmp_path, dotnet_tree(**{'NuGet.Config': bad}))
    assert result.restores() == []
    assert all(m['reason'].startswith('unknown_feed: the NuGet.Config in . could not be read')
               for m in result.modules().values())


# -- global.json --------------------------------------------------------------------------------------------------------

def test_no_global_json_honours_nothing_and_uses_the_newest(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree())
    assert result.meta['sdk'] == {'used': '10.0.402', 'pinned': None, 'pin_honoured': True, 'pins': []}
    assert result.meta['tool_versions']['dotnet'] == '8.0.426, 9.0.319, 10.0.402'


def test_a_satisfiable_pin_is_honoured_and_left_alone(tmp_path):
    text = '{\n  // a comment the .NET host accepts\n  "sdk": {"version": "8.0.426", "rollForward": "latestFeature"}\n}\n'
    result = run_sandbox(tmp_path, dotnet_tree(**{'global.json': text}))
    assert (tmp_path / 'build' / 'src' / 'global.json').read_text() == text
    assert result.meta['sdk']['pin_honoured'] is True and result.meta['sdk']['pinned'] == '8.0.426'


def test_an_unsatisfiable_pin_loses_its_sdk_section_and_keeps_msbuild_sdks(tmp_path):
    text = json.dumps({'sdk': {'version': '7.0.100'}, 'msbuild-sdks': {'Aspire.AppHost.Sdk': '13.4.6'}})
    result = run_sandbox(tmp_path, dotnet_tree(**{'global.json': text}), unsatisfiable=['7.0.100'])
    rewritten = json.loads((tmp_path / 'build' / 'src' / 'global.json').read_text())
    assert rewritten == {'msbuild-sdks': {'Aspire.AppHost.Sdk': '13.4.6'}}
    sdk = result.meta['sdk']
    assert sdk['pin_honoured'] is False and sdk['pinned'] == '7.0.100'
    assert sdk['pins'] == [{'path': '.', 'version': '7.0.100', 'roll_forward': None, 'honoured': False,
                            'rewritten': True}]
    assert all(m['status'] == 'resolved' for m in result.modules().values())


def test_sdk_paths_are_always_removed(tmp_path):
    text = json.dumps({'sdk': {'version': '10.0.402', 'paths': ['.dotnet', '$host$']}})
    result = run_sandbox(tmp_path, dotnet_tree(**{'global.json': text}))
    assert json.loads((tmp_path / 'build' / 'src' / 'global.json').read_text()) == {'sdk': {'version': '10.0.402'}}
    assert result.meta['sdk']['pins'][0]['rewritten'] is True and result.meta['sdk']['pin_honoured'] is True


# -- response files and restore hooks --------------------------------------------------------------------------------------

def test_response_files_are_removed(tmp_path):
    files = dotnet_tree(**{'Directory.Build.rsp': '-p:RestoreIgnoreFailedSources=true', 'src/A/MSBuild.rsp': '-t:Build',
                           'src/B/msbuild.RSP': '-p:X=1'})
    result = run_sandbox(tmp_path, files)
    assert sorted(result.meta['removed_response_files']) == ['Directory.Build.rsp', 'src/A/MSBuild.rsp',
                                                             'src/B/msbuild.RSP']
    assert not list((tmp_path / 'build' / 'src').rglob('*.rsp')) and not list((tmp_path / 'build' / 'src').rglob('*.RSP'))


def test_restore_hooks_are_listed_per_project(tmp_path):
    hooked = CSPROJ.format(extra='<Target Name="Mark" BeforeTargets="Restore"><Exec Command="touch /build/m" /></Target>'
                                 '<Target Name="Later" AfterTargets="$(SomeTarget)" />'
                                 '<Target Name="Ok" AfterTargets="Build"><Exec Command="x" /></Target>'
                                 '<UsingTask TaskName="Inline" TaskFactory="RoslynCodeTaskFactory" />'
                                 '<PropertyGroup><CollectPackageReferencesDependsOn>X</CollectPackageReferencesDependsOn>'
                                 '<RestoreAdditionalProjectSources>https://other.example/</RestoreAdditionalProjectSources>'
                                 '</PropertyGroup><Import Project="/etc/evil.targets" />')
    props = '<Project><Target Name="_GenerateRestoreGraph" /></Project>'
    result = run_sandbox(tmp_path, dotnet_tree(**{'src/A/A.csproj': hooked, 'Directory.Build.props': props}))
    hooks = {(h['file'], h['target'], h['kind']) for h in result.modules()['src/A/A.csproj']['restore_hooks']}
    # the application's five kinds (07N-2 contract): target, unknown, exec, using_task, import
    assert {kind for _, _, kind in hooks} <= {'target', 'unknown', 'exec', 'using_task', 'import'}
    assert ('src/A/A.csproj', 'Mark', 'target') in hooks
    assert ('src/A/A.csproj', 'Mark', 'exec') in hooks
    assert ('src/A/A.csproj', 'Later', 'unknown') in hooks
    assert ('src/A/A.csproj', 'Inline', 'using_task') in hooks
    assert ('src/A/A.csproj', 'CollectPackageReferencesDependsOn', 'target') in hooks
    assert ('src/A/A.csproj', '/etc/evil.targets', 'import') in hooks
    assert ('Directory.Build.props', '_GenerateRestoreGraph', 'target') in hooks
    assert not any(target in ('Ok', 'RestoreAdditionalProjectSources') for _, target, _ in hooks)
    assert 'src/A/A.csproj sets RestoreAdditionalProjectSources' in result.process.stderr      # a log line, not a hook
    assert ('Directory.Build.props', '_GenerateRestoreGraph', 'target') in {
        (h['file'], h['target'], h['kind']) for h in result.modules()['src/B/B.csproj']['restore_hooks']}
    assert result.modules()['src/A/A.csproj']['status'] == 'resolved'          # decision K1 (a): listed, not refused


def test_a_project_file_with_a_doctype_lists_no_hook_and_does_not_break_the_run(tmp_path):
    bad = '<!DOCTYPE p [<!ENTITY e "x">]><Project><Target Name="T" BeforeTargets="Restore" /></Project>'
    result = run_sandbox(tmp_path, dotnet_tree(**{'src/A/A.csproj': bad}))
    assert result.modules()['src/A/A.csproj']['restore_hooks'] == []


# -- failures -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('code, reason', [
    ('NU1301', 'source_unreachable'), ('NU1101', 'package_not_found'), ('NU1102', 'package_not_found'),
    ('NETSDK1045', 'sdk_incompatible'), ('MSB4236', 'msbuild_sdk_unresolved'), ('NETSDK1147', 'workload_missing'),
    ('NU1605', 'exit_code'),
])
def test_an_error_code_gives_its_reason(tmp_path, code, reason):
    result = run_sandbox(tmp_path, dotnet_tree(), fail={'A': code})
    modules = result.modules()
    assert modules['src/A/A.csproj']['status'] == 'failed'
    assert modules['src/A/A.csproj']['reason'].startswith(f'{reason}: ')
    assert modules['src/B/B.csproj']['status'] == 'resolved'                   # the solution's other project
    assert not (tmp_path / 'build' / 'deps' / 'src' / 'A').exists()


def test_exit_zero_without_a_lock_file_is_lock_file_missing(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree(), mode='no_lock')
    assert all(m['reason'].startswith('lock_file_missing') for m in result.modules().values())


def test_an_unattributed_failure_tries_the_project_alone_then_fails_it(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree(), mode='unreachable')
    targets = [os.path.basename(r['argv'][1]) for r in result.restores()]
    assert targets[0] == 'App.sln' and set(targets[1:]) == {'A.csproj', 'B.csproj', 'Build.csproj'}
    assert all(m['status'] == 'failed' for m in result.modules().values())


def test_a_foreign_host_fails_the_projects_and_documentation_links_do_not(tmp_path):
    foreign = run_sandbox(tmp_path / 'f', dotnet_tree(), mode='foreign')
    assert all(m['reason'].startswith('foreign_host') and 'evil.example' in m['foreign_hosts']
               for m in foreign.modules().values())
    docs = run_sandbox(tmp_path / 'd', dotnet_tree(), mode='docs')
    assert all(m['status'] == 'resolved' for m in docs.modules().values())


def test_the_timeout_ends_the_restore_and_the_rest(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree(), mode='sleep', timeout=5)
    assert all(m['status'] == 'timed_out' for m in result.modules().values())
    assert not (tmp_path / 'build' / '.sandbox' / 'nuget' / 'NuGet.Config').exists()


def test_a_build_file_above_the_source_copy_refuses_the_workspace(tmp_path):
    (tmp_path / 'build').mkdir()
    (tmp_path / 'build' / 'Directory.Build.props').write_text('<Project />')
    result = run_sandbox(tmp_path, dotnet_tree())
    assert result.meta['status'] == 'refused' and result.meta['reason'].startswith('internal_error')
    assert result.restores() == []


def test_a_mixed_run_keeps_the_maven_document_shape_for_maven_modules(tmp_path):
    result = run_sandbox(tmp_path, dotnet_tree(**{'backend/pom.xml': '<project/>'}), tool='auto', extra=('--with-dotnet',))
    maven = [m for m in result.meta['modules'] if m['tool'] == 'maven']
    assert maven and set(maven[0]) == {'path', 'tool', 'status', 'artifacts', 'duration_s', 'reason', 'foreign_hosts'}


# -- pure functions -----------------------------------------------------------------------------------------------------

def test_source_matching_by_host_and_path_prefix():
    class Args:
        allow_loopback_http = False
        credential_dir = None
    narrow = sandbox.parse_nuget_profile(f'1={FEED}', Args)
    wide = sandbox.parse_nuget_profile('2=https://pkgs.dev.azure.com/acme/', Args)
    assert narrow.prefix == '/acme/_packaging/internal/nuget/v3' and wide.prefix == '/acme'

    class Fake:
        nuget_profiles = [narrow, wide]
        nuget_mirror = None
        nuget_public = False
        source = '/nonexistent'
    run = sandbox.DotnetRun.__new__(sandbox.DotnetRun)
    run.sandbox, run.source = Fake, '/nonexistent'
    assert run.match_source(FEED, '.').profile is narrow
    assert run.match_source('https://pkgs.dev.azure.com/acme/_packaging/other/nuget/v3/index.json', '.').profile is wide
    assert run.match_source('https://pkgs.dev.azure.com/other/x/index.json', '.').kind == 'unknown'
    assert run.match_source('https://api.nuget.org/v3/index.json', '.').kind == 'unknown'
    assert run.match_source('%FEED_URL%', '.').kind == 'unknown'
    assert run.match_source('C:\\feed', '.').kind == 'unknown'


def test_json_comments_are_stripped_outside_strings():
    assert json.loads(sandbox.strip_json_comments('{"a": "x//y", /* c */ "b": 1 // d\n}')) == {'a': 'x//y', 'b': 1}


def test_the_redaction_table_still_matches_the_runners():
    runner = _runner()
    assert [(p.pattern, r) for p, r in sandbox._REDACTIONS] == [(p.pattern, r) for p, r in runner._REDACTIONS]


# -- the real tool (the image, acceptance 07N-5) ----------------------------------------------------------------------------

REAL = shutil.which('dotnet') and os.environ.get('SECOPS_REAL_DOTNET') == '1'


@pytest.mark.skipif(not REAL, reason='needs a real dotnet and nuget.org (SECOPS_REAL_DOTNET=1, in the sandbox image)')
def test_real_dotnet_restores_a_solution_runs_a_restore_hook_and_writes_lock_files(tmp_path):
    reference = '<ItemGroup><ProjectReference Include="../B/B.csproj" /></ItemGroup>'
    package = '<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup>'
    hook = (f'<Target Name="SecopsMarker" BeforeTargets="Restore"><Touch Files="{tmp_path}/marker" '
            'AlwaysCreate="true" /></Target>')
    files = {'App.sln': sln('A/A.csproj', 'B/B.csproj'), 'A/A.csproj': CSPROJ.format(extra=reference + package + hook),
             'B/B.csproj': CSPROJ.format(extra=package)}
    write_tree(tmp_path / 'workspace', files)
    argv = [sys.executable, str(SANDBOX_PY), '--tool', 'dotnet', '--nuget-public', '--source',
            str(tmp_path / 'build' / 'src'), '--copy-from', str(tmp_path / 'workspace'), '--out',
            str(tmp_path / 'build' / 'deps'), '--meta', str(tmp_path / 'build' / 'resolve.json'), '--timeout', '900']
    subprocess.run(argv, env={'PATH': os.environ['PATH'], 'HOME': str(tmp_path / 'home'),
                              'DOTNET_ROOT': os.environ.get('DOTNET_ROOT', '')}, check=True, timeout=1000)
    meta = json.loads((tmp_path / 'build' / 'resolve.json').read_text())
    modules = {m['path']: m for m in meta['modules']}
    assert modules['A/A.csproj']['status'] == 'resolved' and modules['B/B.csproj']['status'] == 'resolved'
    assert ('SecopsMarker', 'before_restore') in {(h['target'], h['kind']) for h in modules['A/A.csproj']['restore_hooks']}
    assert (tmp_path / 'marker').exists()                                  # decision K1 (a): it ran, inside the sandbox
    lock = json.loads((tmp_path / 'build' / 'deps' / 'A' / 'packages.lock.json').read_text())
    assert lock['dependencies']['net8.0']['Newtonsoft.Json']['resolved'] == '12.0.1'
    assert lock['dependencies']['net8.0']['b']['type'] == 'Project'
    assert not (tmp_path / 'build' / '.sandbox' / 'nuget' / 'NuGet.Config').exists()


@pytest.mark.skipif(not REAL, reason='needs a real dotnet and nuget.org (SECOPS_REAL_DOTNET=1, in the sandbox image)')
def test_real_dotnet_resolves_an_msbuild_sdk_package_from_the_feed(tmp_path):
    files = {'Host/Host.csproj': '<Project Sdk="Microsoft.NET.Sdk"><Sdk Name="Aspire.AppHost.Sdk" Version="9.5.2" />'
                                 '<PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net9.0</TargetFramework>'
                                 '<IsAspireHost>true</IsAspireHost></PropertyGroup></Project>'}
    write_tree(tmp_path / 'workspace', files)
    argv = [sys.executable, str(SANDBOX_PY), '--tool', 'dotnet', '--nuget-public', '--source',
            str(tmp_path / 'build' / 'src'), '--copy-from', str(tmp_path / 'workspace'), '--out',
            str(tmp_path / 'build' / 'deps'), '--meta', str(tmp_path / 'build' / 'resolve.json'), '--timeout', '900']
    subprocess.run(argv, env={'PATH': os.environ['PATH'], 'HOME': str(tmp_path / 'home'),
                              'DOTNET_ROOT': os.environ.get('DOTNET_ROOT', '')}, check=True, timeout=1000)
    meta = json.loads((tmp_path / 'build' / 'resolve.json').read_text())
    assert meta['modules'][0]['status'] == 'resolved', meta['modules'][0]


@pytest.mark.skipif(not REAL, reason='needs a real dotnet (SECOPS_REAL_DOTNET=1, in the sandbox image)')
def test_real_dotnet_accepts_every_flag_and_property_the_sandbox_passes(tmp_path):
    """07N-1 brief: -noAutoResponse reaches MSBuild, RestoreNoHttpCache and the empty RestoreSources are accepted by
    the CLI; checked with a project that has no package (no network)."""
    write_tree(tmp_path / 'workspace', {'P/P.csproj': CSPROJ.format(extra='')})
    argv = [sys.executable, str(SANDBOX_PY), '--tool', 'dotnet', '--nuget-public', '--source',
            str(tmp_path / 'build' / 'src'), '--copy-from', str(tmp_path / 'workspace'), '--out',
            str(tmp_path / 'build' / 'deps'), '--meta', str(tmp_path / 'build' / 'resolve.json'), '--timeout', '600']
    subprocess.run(argv, env={'PATH': os.environ['PATH'], 'HOME': str(tmp_path / 'home'),
                              'DOTNET_ROOT': os.environ.get('DOTNET_ROOT', '')}, check=True, timeout=700)
    module = json.loads((tmp_path / 'build' / 'resolve.json').read_text())['modules'][0]
    assert module['status'] == 'resolved', module
    assert 'MSB1001' not in ''.join(p.read_text() for p in (tmp_path / 'build' / 'log').iterdir())
