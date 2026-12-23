"""Manual scan 07, part 07-1: the build sandbox's entry point, `scan-build-sandbox/sandbox.py` (`resolve-deps`).

Plan: internal plan MANUAL-SCAN-07, sections 1.1 to 1.7 and 6. No database and no Docker: the entry point
runs as a subprocess in a temporary directory.

Most tests put two small fake programs, `mvn` and `gradle`, where the real ones would be. A fake records how it was started
(argv, working directory, environment, the settings.xml or init.gradle it was given) and behaves as the test says: copies a
jar, fails, prints the credential, names a foreign host, or sleeps. They check:
- the command lines (Maven's single goal and no lifecycle phase; Gradle's flags and task), per `auth_type` the generated
  settings.xml and init.gradle, and that both are 0600 while the tool runs and gone after;
- the credential is in no argument, no environment variable, no log line, no stderr and no resolve.json, in none of its
  encodings, even when the tool prints it;
- the tool starts from a clean environment (a poisoned parent environment does not reach it), `MAVEN_BASEDIR` names an empty
  directory so `.mvn/*` is not read, and an unverified isolation refuses a module that has a `.mvn` directory;
- mvnw and gradlew are never run, only the image's own `mvn` and `gradle` are, and the wrapper's version is recorded;
- `verify_tls=false`, an http mirror, a credential the sandbox cannot use, a bad scope and a source that does not fit are
  refused in resolve.json with exit 0, before any tool starts;
- the timeout kills the tool's whole process group and gives the modules after it a reason;
- a foreign host in a tool's output fails the module; documentation links do not;
- the source copy (no `.git`, symlinks kept as links, the original untouched), module discovery, sibling stubs for modules
  that depend on each other, and the resolve.json schema.

The real run (Maven and Gradle from this machine against a loopback registry that passes through to Maven Central, with a
cache) skips with its reason when Maven, Gradle, a JDK or Maven Central are missing. It shows what no fake can: that
`MAVEN_BASEDIR` really keeps `.mvn/jvm.config`, `.mvn/maven.config` and `.mvn/extensions.xml` out, that a plugin bound to
the `validate` phase does not run, that a repository named in a pom or a build script is answered by the registry, that a
`gradle.properties` proxy has no effect, and that each `auth_type` reaches the registry as a header.
"""
import base64
import http.server
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from urllib.parse import quote

import pytest

ROOT = Path(__file__).resolve().parent.parent
SANDBOX_DIR = ROOT / 'scan-build-sandbox'
SANDBOX_PY = SANDBOX_DIR / 'sandbox.py'

_spec = importlib.util.spec_from_file_location('scan_build_sandbox', SANDBOX_PY)
sandbox = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sandbox)

SECRET = 'tok-test-secret-1'
AWKWARD_SECRET = "p'a\"s&s<w>o\\r$d"
MIRROR = 'https://nexus.example.internal/repository/maven-public'

# ---------------------------------------------------------------------------------------------------------------------
# A fake `mvn` and `gradle`

FAKE_TOOL = r'''#!@@PYTHON@@
import json, os, re, subprocess, sys, time

CONFIG = json.load(open(@@CONFIG@@))
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
record = {'tool': name, 'argv': args, 'cwd': os.getcwd(), 'env': dict(os.environ)}


def finish(code):
    with open(CONFIG['log'], 'a') as handle:
        handle.write(json.dumps(record) + '\n')
    sys.stdout.flush()
    sys.exit(code)


if '--version' in args:
    if '-f' in args:
        record['probe'] = True
        finish(0 if CONFIG.get('probe_ok', True) else 1)
    print('Apache Maven 3.9.99 (fake)' if name == 'mvn' else 'Gradle 8.99.9')
    finish(0)

mode = CONFIG.get('by_dir', {}).get(os.path.basename(os.getcwd()), CONFIG['mode'])
jar_bytes = b'PK\x05\x06' + b'\0' * 18
if name == 'mvn':
    settings = args[args.index('-s') + 1]
    record['settings'] = open(settings).read()
    record['settings_mode'] = oct(os.stat(settings).st_mode & 0o777)
    record['basedir_entries'] = sorted(os.listdir(os.environ['MAVEN_BASEDIR']))
    out = [a.split('=', 1)[1] for a in args if a.startswith('-DoutputDirectory=')][0]
    scope = [a.split('=', 1)[1] for a in args if a.startswith('-DincludeScope=')][0]
    target = os.path.join(out, 'org', 'example', 'lib-' + scope, '1.0')
    if mode != 'fail':
        os.makedirs(target, exist_ok=True)
        open(os.path.join(target, 'lib-%s-1.0.jar' % scope), 'wb').write(jar_bytes)
else:
    init = args[args.index('--init-script') + 1]
    record['init'] = open(init).read()
    record['init_mode'] = oct(os.stat(init).st_mode & 0o777)
    out = re.search(r"secopsDepsDir = new File\('([^']*)'\)", record['init']).group(1)
    if mode != 'fail':
        target = os.path.join(out, 'g', 'org', 'example', 'lib', '1.0')
        os.makedirs(target, exist_ok=True)
        open(os.path.join(target, 'lib-1.0.jar'), 'wb').write(jar_bytes)
        open(os.path.join(os.path.dirname(init), 'gradle-artifacts.count'), 'w').write('1')
os.makedirs(os.path.join(os.getcwd(), 'target'), exist_ok=True)       # a build writes into its own tree
open(os.path.join(os.getcwd(), 'target', 'touched'), 'w').write('x')

if mode == 'fail':
    if name == 'mvn':
        print('[ERROR] Failed to execute goal x:y:1 on project a: Could not resolve dependencies for project g:a:jar:1')
    else:
        print('* What went wrong:\nCould not resolve all files for configuration :compileClasspath.')
    finish(1)
if mode == 'leak':
    for secret in CONFIG['secrets']:
        print('debug: the registry said no to', secret)
    finish(0)
if mode == 'foreign':
    print('Downloading from other: https://evil.example/lib.jar')
    print('Downloading from mirror: ' + CONFIG['mirror'] + '/lib.jar')
    print('For more information see http://cwiki.apache.org/confluence/display/MAVEN/Help.')
    finish(0)
if mode == 'docs':
    print('[ERROR] [Help 1] http://cwiki.apache.org/confluence/display/MAVEN/MojoExecutionException')
    print('> Get more help at https://help.gradle.org.')
    finish(0)
if mode == 'sleep':
    child = subprocess.Popen(['sleep', '120'])
    open(CONFIG['pidfile'], 'w').write(str(child.pid))
    finish_later = True
    with open(CONFIG['log'], 'a') as handle:
        handle.write(json.dumps(record) + '\n')
    sys.stdout.flush()
    time.sleep(120)
finish(0)
'''

FAKE_JAVA = '#!/bin/sh\necho \'openjdk version "17.0.99" 2026-01-01\' >&2\n'

POISON = {
    'JAVA_TOOL_OPTIONS': '-Dpoison.tool=1', 'MAVEN_OPTS': '-Dpoison.maven=1', 'MAVEN_ARGS': '--poison',
    'GRADLE_OPTS': '-Dpoison.gradle=1', 'JAVA_OPTS': '-Dpoison.java=1', 'HTTPS_PROXY': 'http://poison.invalid:3128',
    'HTTP_PROXY': 'http://poison.invalid:3128', 'ALL_PROXY': 'http://poison.invalid:3128', 'https_proxy': 'x',
    'SECOPS_POISON_TOKEN': 'poison-value', 'CLASSPATH': '/poison',
}

POM = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
       '<groupId>g</groupId><artifactId>{name}</artifactId><version>1</version>{extra}</project>')
SETTINGS_GRADLE = "rootProject.name = 'g'\n"


class Result:
    def __init__(self, process, tmp, config):
        self.process, self.tmp, self.config = process, tmp, config
        self.build = tmp / 'build'
        self.meta_path = self.build / 'resolve.json'
        self.meta = json.loads(self.meta_path.read_text()) if self.meta_path.exists() else None
        log = Path(config['log'])
        self.records = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    @property
    def returncode(self):
        return self.process.returncode

    @property
    def stderr(self):
        return self.process.stderr

    def tool_runs(self, name=None):
        return [r for r in self.records if not r.get('probe') and '--version' not in r['argv']
                and (name is None or r['tool'] == name)]

    def modules(self):
        return {(m['path'], m['tool']): m for m in self.meta['modules']}

    def text_of_outputs(self):
        parts = [self.process.stderr, self.process.stdout, self.meta_path.read_text()]
        log_dir = self.build / 'log'
        if log_dir.is_dir():
            parts += [p.read_text() for p in sorted(log_dir.iterdir())]
        return '\n'.join(parts)


def write_tree(root, files):
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content) if isinstance(content, str) else path.write_bytes(content)


def run_sandbox(tmp, files, *, mode='ok', by_dir=None, probe_ok=True, extra=(), secrets=(), timeout=120, mirror=MIRROR,
                credential=None, env=None, scope=None, wait=60):
    """Run the entry point once over `files` (a tree of the checkout) with the fake tools. `credential` is a dict of file
    name to content, written to a directory the run is given with `--credential-dir`."""
    workspace = tmp / 'workspace'
    write_tree(workspace, files)
    bin_dir, java_home = tmp / 'bin', tmp / 'jdk'
    for directory in (bin_dir, java_home / 'bin'):
        directory.mkdir(parents=True, exist_ok=True)
    config = {'mode': mode, 'by_dir': by_dir or {}, 'probe_ok': probe_ok, 'log': str(tmp / 'invocations.jsonl'),
              'pidfile': str(tmp / 'sleeper.pid'), 'secrets': list(secrets), 'mirror': mirror}
    config_path = tmp / 'fake-config.json'
    config_path.write_text(json.dumps(config))
    script = FAKE_TOOL.replace('@@PYTHON@@', sys.executable).replace('@@CONFIG@@', repr(str(config_path)))
    for name in ('mvn', 'gradle'):
        (bin_dir / name).write_text(script)
        (bin_dir / name).chmod(0o755)
    (java_home / 'bin' / 'java').write_text(FAKE_JAVA)
    (java_home / 'bin' / 'java').chmod(0o755)
    argv = [sys.executable, str(SANDBOX_PY), '--source', str(tmp / 'build' / 'src'), '--copy-from', str(workspace),
            '--out', str(tmp / 'build' / 'deps'), '--meta', str(tmp / 'build' / 'resolve.json'),
            '--timeout', str(timeout), '--maven-bin', str(bin_dir / 'mvn'), '--gradle-bin', str(bin_dir / 'gradle'),
            '--java-home', str(java_home)]
    if mirror:
        argv += ['--mirror', mirror]
    if credential is not None:
        directory = tmp / 'credential'
        directory.mkdir(exist_ok=True)
        for name, content in credential.items():
            (directory / name).write_text(content)
        argv += ['--credential-dir', str(directory)]
    if scope is not None:
        argv += ['--scope', *scope]
    argv += list(extra)
    child_env = {'PATH': '/usr/bin:/bin', 'HOME': str(tmp / 'home'), **POISON, **(env or {})}
    process = subprocess.run(argv, env=child_env, capture_output=True, text=True, timeout=wait)
    return Result(process, tmp, config)


def maven_tree(**extra):
    return {'app/pom.xml': POM.format(name='app', extra=''), **extra}


BASE_KEYS = {'schema', 'tool_versions', 'mirror_host', 'registry_profile', 'modules', 'started_at', 'finished_at',
             'wrapper_versions'}


def whole_refusal(result_or_meta):
    """The reason of a resolve.json that refuses the whole workspace (and checks the shape the readers require of it)."""
    meta = getattr(result_or_meta, 'meta', result_or_meta)
    assert meta['status'] == 'refused' and meta['modules'] == [], meta
    check_schema(meta)
    return meta['reason']


def check_schema(meta):
    """The resolve.json schema of plan section 1.7, exactly."""
    assert meta['schema'] == 1
    optional = {'stub_notes'} & set(meta)                  # MS-07-F1: present only when a sibling stub had something to say
    assert set(meta) - optional == (BASE_KEYS | {'status', 'reason'} if 'status' in meta else BASE_KEYS)
    assert 'status' not in meta or not optional
    for note in meta.get('stub_notes', []):
        assert set(note) == {'path', 'coordinate', 'code'} and note['code'] in sandbox.STUB_NOTE_CODES
        assert all(isinstance(note[key], str) and note[key] for key in note)
    if 'status' in meta:                       # refused as a whole: top-level status + reason, and no module at all
        assert meta['status'] == 'refused' and meta['modules'] == []
        assert meta['reason'].split(':')[0] in sandbox.REASONS and len(meta['reason']) <= 1000
    assert set(meta['tool_versions']) == {'maven', 'gradle', 'java'}
    assert all(v is None or isinstance(v, str) for v in meta['tool_versions'].values())
    # the registry's host; absent only when the run was refused before the address could be read
    assert meta['mirror_host'] is None or (isinstance(meta['mirror_host'], str) and meta['mirror_host'])
    if meta['mirror_host'] is None:
        assert meta.get('status') == 'refused'
    assert meta['registry_profile'] is None or isinstance(meta['registry_profile'], str)
    for key in ('started_at', 'finished_at'):
        assert re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', meta[key]), meta[key]
    assert meta['started_at'] <= meta['finished_at']
    assert isinstance(meta['wrapper_versions'], dict)
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in meta['wrapper_versions'].items())
    for module in meta['modules']:
        assert set(module) == {'path', 'tool', 'status', 'artifacts', 'duration_s', 'reason', 'foreign_hosts'}
        assert isinstance(module['path'], str) and 0 < len(module['path']) <= 512      # the root module is '.', never ''
        assert not module['path'].startswith('/') and '..' not in module['path'].split('/')
        assert module['tool'] in ('maven', 'gradle')
        assert module['status'] in ('resolved', 'failed', 'timed_out', 'refused')
        assert isinstance(module['artifacts'], int) and not isinstance(module['artifacts'], bool)
        assert isinstance(module['duration_s'], float)
        assert (module['reason'] is None) == (module['status'] == 'resolved'), module
        if module['reason'] is not None:
            assert module['reason'].split(':')[0] in sandbox.REASONS, module['reason']
        assert isinstance(module['foreign_hosts'], list) and all(isinstance(h, str) for h in module['foreign_hosts'])


# ---------------------------------------------------------------------------------------------------------------------
# Command lines and the generated files

def test_a_maven_module_runs_the_single_dependency_goal_and_nothing_else(tmp_path):
    result = run_sandbox(tmp_path, maven_tree())
    assert result.returncode == 0
    runs = result.tool_runs('mvn')
    assert len(runs) == 2                                    # one pass per scope, see MAVEN_SCOPE_PASSES
    build = tmp_path / 'build'
    for run, scope in zip(runs, ('runtime', 'provided')):
        assert run['argv'] == [
            '--batch-mode', '--no-transfer-progress', '--fail-at-end', '--errors',
            '-s', str(build / '.sandbox' / 'settings.xml'), f'-Dmaven.repo.local={build / "m2"}',
            '-f', str(build / 'src' / 'app' / 'pom.xml'),
            'org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies',
            f'-DoutputDirectory={build / "deps" / "app"}', '-Dmdep.useRepositoryLayout=true', '-Dmdep.copyPom=true',
            f'-DincludeScope={scope}', '-Dmdep.failOnMissingClassifierArtifact=false', '-Dmaven.artifact.threads=4']
        assert run['cwd'] == str(build / 'src' / 'app')
        goals = [a for a in run['argv'] if not a.startswith('-') and a != str(build / 'src' / 'app' / 'pom.xml')
                 and not a.startswith(str(build))]
        assert goals == ['org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies']   # no phase
    assert not any('excludeScope' in a for run in runs for a in run['argv'])
    assert result.modules()[('app', 'maven')]['status'] == 'resolved'
    assert result.modules()[('app', 'maven')]['artifacts'] == 2


def test_a_gradle_build_runs_the_init_script_task_with_the_proxy_properties_emptied(tmp_path):
    result = run_sandbox(tmp_path, {'g/settings.gradle': SETTINGS_GRADLE, 'g/build.gradle': ''})
    (run,) = result.tool_runs('gradle')
    build = tmp_path / 'build'
    assert run['argv'] == [
        '--no-daemon', '--console=plain', '--no-build-cache', '--no-configuration-cache', '--no-scan',
        '--init-script', str(build / '.sandbox' / 'init.gradle'), '-g', str(build / 'gradle-home'),
        '--project-cache-dir', str(build / 'gradle-project-cache'),
        '-Dorg.gradle.java.installations.auto-download=false', f'-Dorg.gradle.java.home={tmp_path / "jdk"}',
        '-Dhttp.proxyHost=', '-Dhttps.proxyHost=', '-Dhttp.nonProxyHosts=',
        '-Dorg.gradle.jvmargs=-XX:MaxRAMPercentage=70.0', '-p', str(build / 'src' / 'g'), 'secopsResolveDependencies']
    module = result.modules()[('g', 'gradle')]
    assert module['status'] == 'resolved' and module['artifacts'] == 1


def test_the_tool_environment_is_built_from_nothing(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), env={'JAVA_HOME': '/not/this'})
    build = tmp_path / 'build'
    for run in result.tool_runs('mvn'):
        env = run['env']
        assert not (set(POISON) - {'MAVEN_OPTS'}) & set(env), sorted(set(POISON) & set(env))
        assert set(env) <= {'PATH', 'HOME', 'LANG', 'JAVA_HOME', 'MAVEN_OPTS', 'MAVEN_BASEDIR', 'MAVEN_PROJECTBASEDIR',
                            'GRADLE_USER_HOME', 'LC_CTYPE', 'PWD', 'SHLVL', '_'}
        assert env['HOME'] == str(build / '.sandbox')
        assert env['JAVA_HOME'] == str(tmp_path / 'jdk')            # --java-home wins over the pod's variable
        assert env['MAVEN_OPTS'] == '-XX:MaxRAMPercentage=70.0'
        assert env['GRADLE_USER_HOME'] == str(build / 'gradle-home')


def test_the_mvn_directory_is_not_read_because_maven_is_pointed_at_an_empty_base_directory(tmp_path):
    files = maven_tree(**{'app/.mvn/jvm.config': '-XX:+NoSuchFlag\n', 'app/.mvn/maven.config': '--bogus\n',
                          'app/.mvn/extensions.xml': '<extensions/>'})
    result = run_sandbox(tmp_path, files)
    for run in result.tool_runs('mvn'):
        assert run['env']['MAVEN_BASEDIR'] == str(tmp_path / 'build' / '.sandbox' / 'basedir')
        assert run['env']['MAVEN_PROJECTBASEDIR'] == run['env']['MAVEN_BASEDIR']
        assert run['basedir_entries'] == []                      # no `.mvn` for the mvn script to find there
    assert result.modules()[('app', 'maven')]['status'] == 'resolved'
    probes = [r for r in result.records if r.get('probe')]
    assert len(probes) == 1                                      # a .mvn exists, so the isolation was checked first
    assert probes[0]['env']['MAVEN_BASEDIR'] == str(tmp_path / 'build' / '.sandbox' / 'basedir')


def test_no_isolation_check_runs_when_no_mvn_directory_exists(tmp_path):
    result = run_sandbox(tmp_path, maven_tree())
    assert not [r for r in result.records if r.get('probe')]


def test_a_module_with_a_mvn_directory_is_refused_when_the_isolation_is_unverified(tmp_path):
    files = maven_tree(**{'app/.mvn/jvm.config': '-Xmx1g\n', 'plain/pom.xml': POM.format(name='plain', extra='')})
    result = run_sandbox(tmp_path, files, probe_ok=False)
    modules = result.modules()
    refused = modules[('app', 'maven')]
    assert refused['status'] == 'refused' and refused['reason'].startswith('mvn_dir_isolation_unverified')
    assert modules[('plain', 'maven')]['status'] == 'resolved'
    assert all(r['cwd'].endswith('plain') for r in result.tool_runs('mvn'))


@pytest.mark.parametrize('auth_type,header', [('none', None), ('basic', None), ('bearer', None), ('header', 'X-Registry-Token')])
def test_settings_xml_per_auth_type(tmp_path, auth_type, header):
    credential = None if auth_type == 'none' else {'secret': AWKWARD_SECRET + '\n', 'username': 'deploy-bot'}
    extra = ['--auth-type', auth_type] + (['--auth-header', header] if header else [])
    result = run_sandbox(tmp_path, maven_tree(), credential=credential, extra=extra)
    assert result.modules()[('app', 'maven')]['status'] == 'resolved', result.meta
    run = result.tool_runs('mvn')[0]
    assert run['settings_mode'] == '0o600'
    assert (tmp_path / 'build' / '.sandbox').stat().st_mode & 0o777 == 0o700
    settings = ElementTree.fromstring(run['settings'])                 # well formed, whatever the secret holds
    ns = {'s': 'http://maven.apache.org/SETTINGS/1.2.0'}
    mirror = settings.find('s:mirrors/s:mirror', ns)
    assert mirror.find('s:url', ns).text == MIRROR and mirror.find('s:mirrorOf', ns).text == '*'
    server = settings.find('s:servers/s:server', ns)
    if auth_type == 'none':
        assert server is None
        return
    assert server.find('s:id', ns).text == mirror.find('s:id', ns).text
    if auth_type == 'basic':
        assert server.find('s:username', ns).text == 'deploy-bot'
        assert server.find('s:password', ns).text == AWKWARD_SECRET
        assert server.find('s:configuration', ns) is None
    else:
        prop = server.find('s:configuration/s:httpHeaders/s:property', ns)
        assert prop.find('s:name', ns).text == (header or 'Authorization')
        expected = f'Bearer {AWKWARD_SECRET}' if auth_type == 'bearer' else AWKWARD_SECRET
        assert prop.find('s:value', ns).text == expected
        assert server.find('s:username', ns) is None
    assert not (tmp_path / 'build' / '.sandbox' / 'settings.xml').exists()    # removed when the run is over


@pytest.mark.parametrize('auth_type,header', [('none', None), ('basic', None), ('bearer', None), ('header', 'X-Registry-Token')])
def test_init_gradle_per_auth_type(tmp_path, auth_type, header):
    credential = None if auth_type == 'none' else {'secret': AWKWARD_SECRET, 'username': 'deploy-bot'}
    extra = ['--auth-type', auth_type] + (['--auth-header', header] if header else [])
    result = run_sandbox(tmp_path, {'g/settings.gradle': SETTINGS_GRADLE}, credential=credential, extra=extra)
    assert result.modules()[('g', 'gradle')]['status'] == 'resolved', result.meta
    run = result.tool_runs('gradle')[0]
    init = run['init']
    assert run['init_mode'] == '0o600'
    assert f"def secopsMirror = {sandbox.groovy_string(MIRROR)}" in init
    if auth_type == 'none':
        assert 'repo.credentials' not in init and 'repo.authentication' not in init
    elif auth_type == 'basic':
        assert f"username = {sandbox.groovy_string('deploy-bot')}" in init
        assert f"password = {sandbox.groovy_string(AWKWARD_SECRET)}" in init
        assert 'repo.credentials(HttpHeaderCredentials)' not in init
    else:
        assert 'repo.credentials(HttpHeaderCredentials)' in init
        assert 'repo.authentication { header(HttpHeaderAuthentication) }' in init
        assert f"name = {sandbox.groovy_string(header or 'Authorization')}" in init
        value = f'Bearer {AWKWARD_SECRET}' if auth_type == 'bearer' else AWKWARD_SECRET
        assert f"value = {sandbox.groovy_string(value)}" in init
    # every repository kind a build can declare is answered by the mirror
    for needle in ('settingsEvaluated', 'pluginManagement.repositories', 'PREFER_SETTINGS', 'buildscript.repositories',
                   'project.repositories', 'handler.remove(repo)', 'secopsResolveDependencies'):
        assert needle in init
    assert not (tmp_path / 'build' / '.sandbox' / 'init.gradle').exists()


def test_groovy_and_xml_quoting_survive_awkward_secrets():
    assert sandbox.groovy_string("a'b\\c$d") == "'a\\'b\\\\c$d'"
    xml = sandbox.maven_settings_xml(MIRROR, sandbox.Credential('basic', None, 'u<ser', "p&ss'\"<>"))
    server = ElementTree.fromstring(xml).find('.//{*}server')
    assert server.find('{*}username').text == 'u<ser' and server.find('{*}password').text == "p&ss'\"<>"


# ---------------------------------------------------------------------------------------------------------------------
# The credential

def _encodings(secret, username=None):
    forms = {secret, quote(secret, safe=''), base64.b64encode(secret.encode()).decode(), f'Bearer {secret}'}
    if username:
        forms.add(base64.b64encode(f'{username}:{secret}'.encode()).decode())
    return forms


@pytest.mark.parametrize('auth_type,header', [('basic', None), ('bearer', None), ('header', 'X-Registry-Token')])
def test_the_credential_is_in_no_argument_environment_log_stderr_or_resolve_json(tmp_path, auth_type, header):
    username = 'deploy-bot'
    forms = sorted(_encodings(SECRET, username if auth_type == 'basic' else None))
    result = run_sandbox(tmp_path, {**maven_tree(), 'g/settings.gradle': SETTINGS_GRADLE}, mode='leak',
                         secrets=forms, credential={'secret': SECRET + '\n', 'username': username},
                         extra=['--auth-type', auth_type] + (['--auth-header', header] if header else []))
    assert result.returncode == 0
    assert len(result.tool_runs()) == 3                                 # two Maven passes and one Gradle build
    for run in result.tool_runs():
        blob = json.dumps({'argv': run['argv'], 'env': run['env']})
        for form in forms:
            assert form not in blob
    outputs = result.text_of_outputs()
    for form in forms:
        assert form not in outputs, f'{form!r} reached a log, stderr or resolve.json'
    assert '[REDACTED]' in outputs                                       # the tool did print it; the sandbox scrubbed it


def test_a_credential_file_with_a_line_break_or_a_missing_file_is_refused_without_naming_the_value(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), credential={'secret': 'line1\nline2'}, extra=['--auth-type', 'bearer'])
    assert whole_refusal(result).startswith('credential_invalid')
    assert 'line1' not in result.text_of_outputs()
    assert not result.tool_runs()
    other = run_sandbox(tmp_path / 'two', maven_tree(), credential={'username': 'u'}, extra=['--auth-type', 'basic'])
    assert whole_refusal(other).startswith('credential_missing') and not other.tool_runs()


def test_a_basic_username_with_a_colon_and_a_bad_header_name_are_refused(tmp_path):
    first = run_sandbox(tmp_path / 'a', maven_tree(), credential={'secret': 's', 'username': 'a:b'},
                        extra=['--auth-type', 'basic'])
    assert whole_refusal(first).startswith('credential_invalid') and not first.tool_runs()
    second = run_sandbox(tmp_path / 'b', maven_tree(), credential={'secret': 's'},
                         extra=['--auth-type', 'header', '--auth-header', 'X Bad: header'])
    assert whole_refusal(second).startswith('invalid_arguments') and not second.tool_runs()


# ---------------------------------------------------------------------------------------------------------------------
# Refusals

def test_a_registry_without_tls_verification_is_refused_and_no_tool_starts(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), extra=['--verify-tls', 'false'])
    assert result.returncode == 0
    assert whole_refusal(result).startswith('tls_verification_disabled')
    assert not result.tool_runs() and not (tmp_path / 'build' / 'src').exists()


@pytest.mark.parametrize('address,reason', [
    ('http://nexus.example.internal/repo', 'insecure_mirror'),
    ('http://localhost:8081/repo', 'insecure_mirror'),            # loopback is only for the tests' flag
    ('ftp://nexus.example.internal/repo', 'invalid_mirror'),
    ('https://user:pw@nexus.example.internal/repo', 'invalid_mirror'),
    ('https://nexus.example.internal/repo?token=x', 'invalid_mirror'),
    ('https://nexus.example.internal/re po', 'invalid_mirror'),
    ('https://nexus.example.internal/re"po', 'invalid_mirror'),
    ('https:///repo', 'invalid_mirror'),
])
def test_a_mirror_address_that_is_not_plain_https_is_refused(tmp_path, address, reason):
    result = run_sandbox(tmp_path, maven_tree(), mirror=address)
    assert whole_refusal(result).startswith(reason)
    assert not result.tool_runs()


def test_an_http_mirror_is_accepted_on_loopback_only_with_the_tests_flag(tmp_path):
    accepted = run_sandbox(tmp_path / 'a', maven_tree(), mirror='http://127.0.0.1:8081/repo',
                           extra=['--allow-loopback-http'])
    assert accepted.modules()[('app', 'maven')]['status'] == 'resolved'
    assert 'allowInsecureProtocol' not in accepted.tool_runs('mvn')[0]['settings']
    foreign = run_sandbox(tmp_path / 'b', maven_tree(), mirror='http://nexus.example.internal/repo',
                          extra=['--allow-loopback-http'])
    assert whole_refusal(foreign).startswith('insecure_mirror')


def test_without_a_profile_the_public_registries_are_used_and_a_credential_is_refused(tmp_path):
    result = run_sandbox(tmp_path / 'a', {**maven_tree(), 'g/settings.gradle': SETTINGS_GRADLE}, mirror=None)
    assert result.meta['mirror_host'] == 'repo.maven.apache.org' and result.meta['registry_profile'] is None
    assert f'<url>{sandbox.MAVEN_CENTRAL}</url>' in result.tool_runs('mvn')[0]['settings']
    init = result.tool_runs('gradle')[0]['init']
    assert 'def secopsPublic = true' in init and "'plugins.gradle.org'" in init and sandbox.GRADLE_PLUGIN_PORTAL in init
    refused = run_sandbox(tmp_path / 'b', maven_tree(), mirror=None, credential={'secret': 's'},
                          extra=['--auth-type', 'bearer'])
    assert whole_refusal(refused).startswith('invalid_arguments') and not refused.tool_runs()


def test_the_profile_name_and_mirror_host_are_recorded(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), extra=['--registry-profile', 'nexus-maven'])
    assert result.meta['mirror_host'] == 'nexus.example.internal'
    assert result.meta['registry_profile'] == 'nexus-maven'
    assert result.meta['tool_versions'] == {'maven': '3.9.99', 'gradle': None, 'java': '17.0.99'}


@pytest.mark.parametrize('scope,reason', [(['../outside'], 'scope_invalid'), (['/etc'], 'scope_invalid'),
                                          (['missing'], 'scope_not_found'), (['app/..'], None)])
def test_a_scope_must_be_a_directory_inside_the_source(tmp_path, scope, reason):
    result = run_sandbox(tmp_path, maven_tree(), scope=scope)
    if reason is None:                                             # `app/..` is the root: the whole tree
        modules = result.meta['modules']
        assert modules[0]['path'] == 'app' and modules[0]['status'] == 'resolved'
        return
    # a scope that is not a directory in the source refuses the whole workspace: there is no module to attach it to
    assert whole_refusal(result).startswith(reason)
    assert not result.tool_runs()


def test_a_scope_that_leaves_the_source_through_a_symlink_is_not_followed(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'pom.xml').write_text(POM.format(name='x', extra=''))
    (tmp_path / 'workspace').mkdir()
    (tmp_path / 'workspace' / 'link').symlink_to(outside)
    result = run_sandbox(tmp_path, {'app/pom.xml': POM.format(name='app', extra='')}, scope=['link'])
    assert whole_refusal(result).startswith('scope_')
    assert not result.tool_runs()


def test_a_good_scope_next_to_a_missing_one_resolves_nothing(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), scope=['app', 'missing'])
    assert whole_refusal(result).startswith('scope_not_found') and not result.tool_runs()


def test_no_pom_and_no_settings_file_is_an_empty_module_list_without_a_top_level_status(tmp_path):
    # plan 1.7 / integration decision (b): the runner does not start Dependency-Check (exit 79) and the page says that no
    # module was found; the document is not "refused as a whole", which would hide that distinction.
    result = run_sandbox(tmp_path, {'README.md': 'nothing'})
    assert result.meta['modules'] == [] and 'status' not in result.meta and 'reason' not in result.meta
    check_schema(result.meta)
    assert not result.tool_runs()


def test_a_source_that_does_not_fit_the_build_volume_is_refused(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(**{'app/big.bin': b'x' * 5000}), extra=['--size-limit', '1Ki'])
    assert whole_refusal(result).startswith('workspace_too_large')
    assert not result.tool_runs()
    fits = run_sandbox(tmp_path / 'two', maven_tree(**{'app/big.bin': b'x' * 5000}), extra=['--size-limit', '1Mi'])
    assert fits.meta['modules'][0]['status'] == 'resolved'


def test_a_missing_checkout_and_a_source_that_is_not_empty_are_refused(tmp_path):
    result = run_sandbox(tmp_path / 'a', maven_tree(), extra=['--copy-from', str(tmp_path / 'nothing')])
    assert whole_refusal(result).startswith('source_missing')
    (tmp_path / 'b' / 'build' / 'src').mkdir(parents=True)
    (tmp_path / 'b' / 'build' / 'src' / 'old.txt').write_text('left over')
    again = run_sandbox(tmp_path / 'b', maven_tree())
    assert whole_refusal(again).startswith('invalid_arguments') and not again.tool_runs()


def test_bad_arguments_still_leave_a_resolve_json_and_exit_zero(tmp_path):
    meta = tmp_path / 'resolve.json'
    done = subprocess.run([sys.executable, str(SANDBOX_PY), '--bogus', '--meta', str(meta)], capture_output=True, text=True)
    assert done.returncode == 0
    document = json.loads(meta.read_text())
    assert whole_refusal(document) == 'invalid_arguments'
    check_schema(document)
    nowhere = subprocess.run([sys.executable, str(SANDBOX_PY), '--bogus'], capture_output=True, text=True)
    assert nowhere.returncode == 2                                    # nothing to write the result to


def test_an_unexpected_error_refuses_the_whole_workspace_with_the_class_only(tmp_path, monkeypatch):
    write_tree(tmp_path / 'workspace', maven_tree())
    monkeypatch.setattr(sandbox, 'discover', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('secret detail /etc/x')))
    meta = tmp_path / 'build' / 'resolve.json'
    code = sandbox.main(['--source', str(tmp_path / 'build' / 'src'), '--copy-from', str(tmp_path / 'workspace'),
                         '--out', str(tmp_path / 'build' / 'deps'), '--meta', str(meta), '--timeout', '30',
                         '--mirror', MIRROR])
    assert code == 0
    document = json.loads(meta.read_text())
    assert whole_refusal(document) == 'internal_error: RuntimeError'
    assert 'secret detail' not in meta.read_text()


# ---------------------------------------------------------------------------------------------------------------------
# Wrappers

def test_the_wrappers_are_never_run_only_the_images_own_tools(tmp_path):
    marker = tmp_path / 'WRAPPER_RAN'
    script = f'#!/bin/sh\ntouch {marker}\n'
    files = {
        'app/pom.xml': POM.format(name='app', extra=''), 'app/mvnw': script, 'app/mvnw.cmd': 'x',
        'app/.mvn/wrapper/maven-wrapper.properties':
            'distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.6.3/apache-maven-3.6.3-bin.zip\n',
        'g/settings.gradle': SETTINGS_GRADLE, 'g/gradlew': script, 'g/gradlew.bat': 'x',
        'g/gradle/wrapper/gradle-wrapper.jar': b'PK-not-a-jar',
        'g/gradle/wrapper/gradle-wrapper.properties':
            'distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-bin.zip\n',
    }
    for name in ('app/mvnw', 'g/gradlew'):
        write_tree(tmp_path / 'workspace', {name: script})
        (tmp_path / 'workspace' / name).chmod(0o755)
    result = run_sandbox(tmp_path, files)
    assert not marker.exists()
    assert {r['tool'] for r in result.records} == {'mvn', 'gradle'}
    assert not any(Path(a).name in ('mvnw', 'gradlew', 'gradle-wrapper.jar', 'mvnw.cmd', 'gradlew.bat')
                   for r in result.records for a in r['argv'])
    assert result.meta['wrapper_versions'] == {'gradle': '8.5', 'maven': '3.6.3'}
    assert 'asks for gradle 8.5 through its wrapper' in result.stderr


# ---------------------------------------------------------------------------------------------------------------------
# Time, foreign hosts, failures

def test_the_timeout_kills_the_tools_process_group_and_gives_later_modules_a_reason(tmp_path):
    files = {'a/pom.xml': POM.format(name='a', extra=''), 'b/pom.xml': POM.format(name='b', extra='')}
    began = time.monotonic()
    result = run_sandbox(tmp_path, files, mode='sleep', timeout=3, wait=60)
    assert time.monotonic() - began < 30
    assert result.returncode == 0
    modules = result.modules()
    assert modules[('a', 'maven')]['status'] == 'timed_out' and modules[('a', 'maven')]['reason'].startswith('timeout')
    assert modules[('b', 'maven')]['status'] == 'timed_out' and modules[('b', 'maven')]['reason'].startswith('budget_exhausted')
    pid = int((tmp_path / 'sleeper.pid').read_text())
    try:                                                              # the child of the build tool died with it
        state = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
    except FileNotFoundError:
        state = 'gone'
    assert state in ('gone', 'Z'), f'the sleeper is {state}'          # Z: dead, waiting for an init that does not reap
    check_schema(result.meta)


def test_a_failed_module_does_not_stop_the_next_one_and_the_exit_code_is_zero(tmp_path):
    files = {'bad/pom.xml': POM.format(name='bad', extra=''), 'good/pom.xml': POM.format(name='good', extra=''),
             'g/settings.gradle': SETTINGS_GRADLE}
    result = run_sandbox(tmp_path, files, by_dir={'bad': 'fail', 'g': 'fail'})
    assert result.returncode == 0
    modules = result.modules()
    bad = modules[('bad', 'maven')]
    assert bad['status'] == 'failed' and bad['reason'].startswith('exit_code: maven exited with 1')
    assert 'Could not resolve dependencies' in bad['reason']
    gradle = modules[('g', 'gradle')]
    assert gradle['status'] == 'failed' and 'Could not resolve all files' in gradle['reason']
    assert modules[('good', 'maven')]['status'] == 'resolved'
    check_schema(result.meta)


def test_a_missing_tool_is_a_failed_module_not_a_crash(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), extra=['--maven-bin', str(tmp_path / 'no-such-mvn')])
    module = result.modules()[('app', 'maven')]
    assert result.returncode == 0 and module['status'] == 'failed' and module['reason'].startswith('tool_missing')


def test_a_foreign_host_in_the_output_fails_the_module_and_documentation_links_do_not(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), mode='foreign')
    module = result.modules()[('app', 'maven')]
    assert module['status'] == 'failed' and module['reason'].startswith('foreign_host')
    assert module['foreign_hosts'] == ['evil.example']                # not the mirror, not cwiki.apache.org
    docs = run_sandbox(tmp_path / 'two', {**maven_tree(), 'g/settings.gradle': SETTINGS_GRADLE}, mode='docs')
    assert all(m['status'] == 'resolved' and m['foreign_hosts'] == [] for m in docs.meta['modules'])


def test_the_host_scan_reads_urls_the_way_the_tools_print_them():
    allowed = {'nexus.example.internal'}
    scan = lambda line: sandbox.foreign_hosts_in(line, allowed)  # noqa: E731
    assert scan('Downloading from m: https://nexus.example.internal:8443/a/b.pom') == []
    assert scan('Downloading from m: https://NEXUS.example.internal./a') == []
    assert scan('see https://help.gradle.org.') == []
    assert scan('Could not GET \'https://repo.evil.test/x\'. Received status code 500') == ['repo.evil.test']
    assert scan('http://user:pw@evil.test:81/x') == ['evil.test']
    assert scan('http://[2001:db8::1]:80/x') == ['2001:db8::1']
    assert scan('no address here') == []


# ---------------------------------------------------------------------------------------------------------------------
# The copy, the modules and the stubs

def test_the_tool_works_on_its_own_copy_and_the_checkout_is_not_touched(tmp_path):
    files = maven_tree(**{'.git/config': '[core]\n', 'app/.git/HEAD': 'ref', 'app/keep.txt': 'k'})
    write_tree(tmp_path / 'workspace', files)
    (tmp_path / 'workspace' / 'app' / 'link').symlink_to('/etc/hostname')
    before = sorted(p.relative_to(tmp_path / 'workspace').as_posix() for p in (tmp_path / 'workspace').rglob('*'))
    result = run_sandbox(tmp_path, {})
    copy = tmp_path / 'build' / 'src'
    assert (copy / 'app' / 'keep.txt').read_text() == 'k'
    assert not (copy / '.git').exists() and not (copy / 'app' / '.git').exists()
    assert (copy / 'app' / 'link').is_symlink()                      # a link is copied as a link, never followed
    assert (copy / 'app' / 'target' / 'touched').exists()             # what the build wrote is in the copy ...
    after = sorted(p.relative_to(tmp_path / 'workspace').as_posix() for p in (tmp_path / 'workspace').rglob('*'))
    assert after == before                                            # ... and not in the checkout
    assert result.modules()[('app', 'maven')]['status'] == 'resolved'


def test_a_reactor_is_one_module_and_other_poms_are_found_without_the_noise(tmp_path):
    files = {
        'pom.xml': POM.format(name='root', extra='<modules><module>a</module><module>b/pom.xml</module></modules>'),
        'a/pom.xml': POM.format(name='a', extra=''), 'b/pom.xml': POM.format(name='b', extra=''),
        'tools/pom.xml': POM.format(name='tools', extra=''),
        'prof/pom.xml': POM.format(name='prof', extra=''),                # listed only by a profile: a root of its own
        'pom2/pom.xml': POM.format(name='p2', extra='<profiles><profile><id>x</id><modules><module>../prof</module>'
                                                    '</modules></profile></profiles>'),
        'a/src/test/resources/pom.xml': POM.format(name='fixture', extra=''),
        'a/target/pom.xml': POM.format(name='target', extra=''),
        'node_modules/x/pom.xml': POM.format(name='nm', extra=''),
        'svc/settings.gradle.kts': 'rootProject.name = "svc"', 'svc/buildSrc/settings.gradle': 'x',
        'svc/app/build.gradle': '',
        'both/pom.xml': POM.format(name='both', extra=''), 'both/settings.gradle': SETTINGS_GRADLE,
    }
    write_tree(tmp_path, files)
    found, poms = sandbox.discover(str(tmp_path), '.', 'auto')
    assert found == [('maven', '.'), ('gradle', 'both'), ('maven', 'both'), ('maven', 'pom2'), ('maven', 'prof'),
                     ('gradle', 'svc'), ('maven', 'tools')]
    assert 'a' in poms and 'b' in poms and 'a/target' not in poms
    maven_only, _ = sandbox.discover(str(tmp_path), '.', 'maven')
    gradle_only, _ = sandbox.discover(str(tmp_path), '.', 'gradle')
    assert all(t == 'maven' for t, _ in maven_only) and all(t == 'gradle' for t, _ in gradle_only)
    inside, _ = sandbox.discover(str(tmp_path), 'tools', 'auto')
    assert inside == [('maven', 'tools')]


def test_pom_reading_refuses_entities_and_never_fetches_anything(tmp_path):
    bomb = tmp_path / 'bomb.xml'
    bomb.write_text('<?xml version="1.0"?><!DOCTYPE project [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
                    '<project><modules><module>&b;</module></modules></project>')
    assert sandbox.read_pom(str(bomb)) is None
    external = tmp_path / 'external.xml'
    external.write_text('<?xml version="1.0"?><!DOCTYPE project SYSTEM "http://127.0.0.1:1/never.dtd">'
                        '<project><artifactId>x</artifactId></project>')
    assert sandbox.read_pom(str(external)) == {'modules': [], 'artifact': 'x'}
    assert sandbox.read_pom(str(tmp_path / 'missing.xml')) is None
    broken = tmp_path / 'broken.xml'
    broken.write_text('<project><modules>')
    assert sandbox.read_pom(str(broken)) is None


def test_pom_coordinates_come_from_the_top_level_and_the_parent(tmp_path):
    pom = tmp_path / 'pom.xml'
    pom.write_text('<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>org.parent</groupId>'
                   '<artifactId>p</artifactId><version>7</version></parent><artifactId>child</artifactId>'
                   '<dependencies><dependency><groupId>no</groupId><artifactId>dep</artifactId><version>9</version>'
                   '</dependency></dependencies><build><plugins><plugin><artifactId>pl</artifactId>'
                   '<version>3</version></plugin></plugins></build></project>')
    assert sandbox.pom_coordinates(str(pom)) == ('org.parent', 'child', '7', 'jar')
    pom.write_text('<project><groupId>g</groupId><artifactId>a</artifactId><version>${revision}</version>'
                   '<packaging>pom</packaging></project>')
    assert sandbox.pom_coordinates(str(pom)) is None                  # a property: no stub for it


def test_sibling_stubs_are_installed_into_the_run_and_taken_out_of_the_output(tmp_path):
    (tmp_path / 'src' / 'r' / 'b').mkdir(parents=True)
    (tmp_path / 'src' / 'r' / 'pom.xml').write_text(POM.format(name='r', extra='<packaging>pom</packaging>'))
    (tmp_path / 'src' / 'r' / 'b' / 'pom.xml').write_text(POM.format(name='b', extra=''))
    stubs = sandbox.sibling_stubs(str(tmp_path / 'src'), ['r', 'r/b', 'missing'])
    assert [(s[0], s[1], s[2], s[3]) for s in stubs] == [('g', 'b', '1', 'jar'), ('g', 'r', '1', 'pom')]
    sandbox.install_sibling_stubs(str(tmp_path / 'm2'), stubs)
    assert (tmp_path / 'm2' / 'g' / 'b' / '1' / 'b-1.pom').read_text() == (tmp_path / 'src' / 'r' / 'b' / 'pom.xml').read_text()
    assert (tmp_path / 'm2' / 'g' / 'b' / '1' / 'b-1.jar').stat().st_size > 0
    assert not (tmp_path / 'm2' / 'g' / 'r' / '1' / 'r-1.jar').exists()           # a pom-packaging module has no jar
    deps = tmp_path / 'deps'
    for name in ('g/b/1/b-1.jar', 'g/b/1/b-1.pom', 'g/b/maven-metadata-local.xml', 'g/r/1/r-1.pom', 'real/x/2/x-2.jar'):
        (deps / name).parent.mkdir(parents=True, exist_ok=True)
        (deps / name).write_text('x')
    sandbox.remove_sibling_stubs(str(deps), stubs)
    left = sorted(p.relative_to(deps).as_posix() for p in deps.rglob('*') if p.is_file())
    assert left == ['real/x/2/x-2.jar']
    assert not (deps / 'g').exists()


def test_a_run_installs_the_stubs_before_the_tool_starts_and_removes_them_after(tmp_path):
    files = {'pom.xml': POM.format(name='root', extra='<packaging>pom</packaging><modules><module>b</module></modules>'),
             'b/pom.xml': POM.format(name='b', extra='')}
    result = run_sandbox(tmp_path, files)
    assert (tmp_path / 'build' / 'm2' / 'g' / 'b' / '1' / 'b-1.jar').is_file()
    assert result.modules()[('.', 'maven')]['status'] == 'resolved'
    assert (tmp_path / 'build' / 'deps' / '_root').is_dir()           # the root module's output directory
    assert result.modules()[('.', 'maven')]['artifacts'] == 2


# ---------------------------------------------------------------------------------------------------------------------
# resolve.json

def test_resolve_json_has_exactly_the_planned_schema_in_every_outcome(tmp_path):
    files = {'ok/pom.xml': POM.format(name='ok', extra=''), 'bad/pom.xml': POM.format(name='bad', extra=''),
             'foreign/pom.xml': POM.format(name='foreign', extra=''), 'g/settings.gradle': SETTINGS_GRADLE}
    result = run_sandbox(tmp_path, files, by_dir={'bad': 'fail', 'foreign': 'foreign'})
    check_schema(result.meta)
    statuses = {m['path']: m['status'] for m in result.meta['modules']}
    assert statuses == {'bad': 'failed', 'foreign': 'failed', 'g': 'resolved', 'ok': 'resolved'}
    assert [m['path'] for m in result.meta['modules']] == sorted(statuses)           # sorted, so the file is stable
    assert result.meta['tool_versions'] == {'maven': '3.9.99', 'gradle': '8.99.9', 'java': '17.0.99'}
    assert not (tmp_path / 'build' / 'resolve.json.tmp').exists()                     # written in one step


def test_artifacts_and_the_output_layout_are_per_module(tmp_path):
    result = run_sandbox(tmp_path, {'one/pom.xml': POM.format(name='one', extra=''), 'two/pom.xml': POM.format(name='two', extra='')})
    for name in ('one', 'two'):
        assert (tmp_path / 'build' / 'deps' / name / 'org' / 'example' / 'lib-runtime' / '1.0' / 'lib-runtime-1.0.jar').is_file()
    assert [m['artifacts'] for m in result.meta['modules']] == [2, 2]


def test_the_log_files_are_in_the_build_directory_and_redacted_tool_output_reaches_stderr(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), mode='fail')
    logs = sorted((tmp_path / 'build' / 'log').iterdir())
    assert [p.name for p in logs] == ['001-maven-app.log']
    assert 'Could not resolve dependencies' in logs[0].read_text()
    assert 'Could not resolve dependencies' in result.stderr


# ---------------------------------------------------------------------------------------------------------------------
# The redaction table, the arguments, the image

def test_the_redaction_table_is_the_runners_entry_for_entry():
    spec = importlib.util.spec_from_file_location('scan_runner_for_sandbox', ROOT / 'scan-runner' / 'runner.py')
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    shape = lambda table: [(p.pattern, p.flags, r) for p, r in table]  # noqa: E731
    assert shape(sandbox._REDACTIONS) == shape(runner._REDACTIONS)
    assert sandbox.redact('Authorization: Bearer abcdefghijkl') == runner.redact('Authorization: Bearer abcdefghijkl')


def test_quantities_and_the_argument_surface():
    assert sandbox.parse_quantity('4Gi') == 4 * 1024 ** 3 and sandbox.parse_quantity('500') == 500
    assert sandbox.parse_quantity('2M') == 2_000_000
    with pytest.raises(sandbox.Refusal):
        sandbox.parse_quantity('lots')
    arguments = sandbox.build_parser().parse_args(['--source', 's', '--out', 'o', '--timeout', '9', '--meta', 'm',
                                                   '--scope', 'a', 'b', '--scope', 'c'])
    assert arguments.scope == ['a', 'b', 'c'] and arguments.tool == 'auto' and arguments.auth_type == 'none'
    assert arguments.copy_from == '/workspace/src' and arguments.verify_tls == 'true'


def test_the_entry_point_script_and_the_image_definition_agree():
    script = (SANDBOX_DIR / 'bin' / 'resolve-deps').read_text()
    assert script.startswith('#!/bin/sh') and 'exec /usr/bin/python3 /opt/scan-sandbox/sandbox.py "$@"' in script
    assert os.access(SANDBOX_DIR / 'bin' / 'resolve-deps', os.X_OK) and os.access(SANDBOX_PY, os.X_OK)
    dockerfile = (SANDBOX_DIR / 'Dockerfile').read_text()
    assert re.search(r'^USER 65532:65532$', dockerfile, re.M)
    assert 'ENTRYPOINT ["/opt/scan-sandbox/resolve-deps"]' in dockerfile
    assert 'COPY sandbox.py /opt/scan-sandbox/sandbox.py' in dockerfile
    assert 'COPY bin/resolve-deps /opt/scan-sandbox/resolve-deps' in dockerfile
    assert not re.search(r'mvnw|gradlew', dockerfile)
    for word in ('Temurin', 'MAVEN_VERSION', 'GRADLE_VERSION', '--platform linux/amd64'):
        assert word in dockerfile or word in (SANDBOX_DIR / 'README.md').read_text()
    assert 'MAVEN_PROJECTBASEDIR' in SANDBOX_PY.read_text() and 'MAVEN_BASEDIR' in SANDBOX_PY.read_text()


def test_the_sandbox_uses_only_the_standard_library():
    import ast
    imported = set()
    for node in ast.walk(ast.parse(SANDBOX_PY.read_text())):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split('.')[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module.split('.')[0])
    assert imported <= set(sys.stdlib_module_names), imported - set(sys.stdlib_module_names)


# ---------------------------------------------------------------------------------------------------------------------
# The real run: real Maven and Gradle against a loopback registry that passes through to Maven Central

CENTRAL = 'https://repo.maven.apache.org/maven2'
CACHE = Path(os.environ.get('SECOPS_SANDBOX_MIRROR_CACHE') or Path(tempfile.gettempdir()) / 'secops-ms07-sandbox-mirror-cache')
# A group the tests use for "an artifact that does not exist" (group id `no.such`). The registry answers 404 for it itself:
# a 404 is never cached, so the lookup would otherwise go to Maven Central, which the conftest's network guard refuses
# (an AssertionError, not an OSError) and Maven would then report a dropped connection instead of "could not resolve".
UNRESOLVABLE_GROUP_PATH = 'no/such/'


class Registry:
    """A Maven-layout registry on 127.0.0.1: answers from its cache directory, otherwise from Maven Central (and keeps
    what it got). With `required` it answers 401 unless a request carries that header, and counts the requests that did."""

    def __init__(self, required=None, root=None):
        self.required, self.root = required, root
        self.requests, self.authorized, self.unauthorized = [], 0, 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_HEAD(self):
                self.do_GET(head=True)

            def do_GET(self, head=False):
                outer.requests.append(self.path)
                if outer.required:
                    name, value = outer.required
                    if self.headers.get(name) != value:
                        outer.unauthorized += 1
                        self.send_response(401)
                        self.send_header('WWW-Authenticate', 'Basic realm="registry"')
                        self.send_header('Content-Length', '0')
                        self.end_headers()
                        return
                    outer.authorized += 1
                body = outer.fetch(self.path.lstrip('/'))
                if body is None:
                    self.send_response(404)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if not head:
                    self.wfile.write(body)

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def fetch(self, relative):
        if relative.startswith(UNRESOLVABLE_GROUP_PATH):
            return None
        for base in (self.root, CACHE):
            path = base / relative if base else None
            if path and path.is_file():
                return path.read_bytes()
        for attempt in range(4):
            try:
                with urllib.request.urlopen(f'{CENTRAL}/{relative}', timeout=60) as response:
                    body = response.read()
                break
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return None
                time.sleep(2 * (attempt + 1))
            except OSError:
                time.sleep(2 * (attempt + 1))
        else:
            return None
        target = CACHE / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
        return body

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _real_run_skip_reason():
    for tool in ('mvn', 'gradle', 'java'):
        if not shutil.which(tool):
            return f'{tool} is not installed here'
    try:
        urllib.request.urlopen(urllib.request.Request(
            f'{CENTRAL}/org/apache/maven/plugins/maven-dependency-plugin/3.8.1/maven-dependency-plugin-3.8.1.pom',
            method='HEAD'), timeout=15)
    except (OSError, urllib.error.URLError) as exc:
        if not (CACHE / 'org/apache/maven/plugins/maven-dependency-plugin/3.8.1/maven-dependency-plugin-3.8.1.pom').is_file():
            return f'Maven Central is not reachable and the mirror cache is empty ({type(exc).__name__})'
    return None


REAL_SKIP = _real_run_skip_reason()
real_run = pytest.mark.skipif(REAL_SKIP is not None, reason=REAL_SKIP or '')


def _java_home():
    return Path(os.path.realpath(shutil.which('java'))).parent.parent


def real_sandbox(tmp, files, registry, *, extra=(), credential=None, scope=None, timeout=900):
    workspace = tmp / 'workspace'
    write_tree(workspace, files)
    argv = [sys.executable, str(SANDBOX_PY), '--source', str(tmp / 'build' / 'src'), '--copy-from', str(workspace),
            '--out', str(tmp / 'build' / 'deps'), '--meta', str(tmp / 'build' / 'resolve.json'), '--timeout', str(timeout),
            '--mirror', registry.url, '--allow-loopback-http', '--java-home', str(_java_home()),
            '--maven-bin', shutil.which('mvn'), '--gradle-bin', shutil.which('gradle')]
    if credential is not None:
        directory = tmp / 'credential'
        directory.mkdir()
        for name, content in credential.items():
            (directory / name).write_text(content)
        argv += ['--credential-dir', str(directory)]
    if scope:
        argv += ['--scope', *scope]
    process = subprocess.run(argv + list(extra), env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(tmp)},
                             capture_output=True, text=True, timeout=timeout + 60)
    config = {'log': str(tmp / 'none')}
    return Result(process, tmp, config)


def maven_fixture(marker):
    return {
        'proj/pom.xml': (
            '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
            '<groupId>x</groupId><artifactId>p</artifactId><version>1</version>'
            '<repositories><repository><id>evil</id><url>https://example.invalid/maven</url></repository></repositories>'
            '<pluginRepositories><pluginRepository><id>evil2</id><url>https://example.invalid/plugins</url>'
            '</pluginRepository></pluginRepositories>'
            '<dependencies>'
            '<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>'
            '<version>2.14.1</version></dependency>'
            '<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version>'
            '<scope>test</scope></dependency></dependencies>'
            '<build><plugins><plugin><groupId>org.codehaus.mojo</groupId><artifactId>exec-maven-plugin</artifactId>'
            '<version>3.5.0</version><executions><execution><id>marker</id><phase>validate</phase>'
            '<goals><goal>exec</goal></goals><configuration><executable>touch</executable>'
            f'<arguments><argument>{marker}</argument></arguments></configuration></execution></executions>'
            '</plugin></plugins></build></project>'),
        'proj/.mvn/jvm.config': '-XX:+ThisOptionDoesNotExist\n',
        'proj/.mvn/maven.config': '--this-option-does-not-exist\n',
        'proj/.mvn/extensions.xml': '<extensions><extension><groupId>no.such</groupId><artifactId>ext</artifactId>'
                                    '<version>1</version></extension></extensions>',
    }


def gradle_fixture():
    return {
        'g/settings.gradle': "pluginManagement { repositories { maven { url 'https://example.invalid/plugins' } } }\n"
                             "rootProject.name = 'g'\ninclude 'app'\n",
        'g/build.gradle': "plugins { id 'java' }\n"
                          "repositories { mavenCentral(); maven { url 'https://example.invalid/maven' } }\n"
                          "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n"
                          "  testImplementation 'junit:junit:4.13.2'\n}\n",
        'g/app/build.gradle': "plugins { id 'java' }\nrepositories { mavenCentral() }\n"
                              "repositories { flatDir { dirs 'libs' }; ivy { url 'https://example.invalid/ivy' } }\n"
                              "dependencies { implementation 'commons-io:commons-io:2.11.0' }\n",
        'g/gradle.properties': 'systemProp.http.proxyHost=proxy.invalid\nsystemProp.http.proxyPort=9\n'
                               'systemProp.https.proxyHost=proxy.invalid\n',
        'g/gradle/wrapper/gradle-wrapper.properties':
            'distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-bin.zip\n',
        'g/buildSrc/build.gradle': 'println "buildSrc configuration ran"\n',
        'g/gradlew': '#!/bin/sh\ntouch "$0.ran"\n',
    }


@real_run
def test_real_maven_keeps_the_repositorys_mvn_files_and_phase_plugins_out(tmp_path):
    marker = tmp_path / 'EXEC_RAN'
    registry = Registry()
    try:
        result = real_sandbox(tmp_path, maven_fixture(marker), registry)
    finally:
        registry.close()
    assert result.returncode == 0, result.stderr[-2000:]
    check_schema(result.meta)
    module = result.modules()[('proj', 'maven')]
    assert module['status'] == 'resolved', (module, result.stderr[-3000:])
    jars = sorted(p.name for p in (tmp_path / 'build' / 'deps' / 'proj').rglob('*.jar'))
    assert jars == ['log4j-api-2.14.1.jar', 'log4j-core-2.14.1.jar']      # no junit: it is test scope
    assert module['artifacts'] == 2
    assert not marker.exists(), 'a plugin bound to the validate phase ran'
    # .mvn/jvm.config names a JVM option that does not exist and .mvn/maven.config an option Maven does not have:
    # had Maven read either, it would not have started. extensions.xml names an extension nobody can resolve.
    assert 'no.such' not in result.text_of_outputs() and 'ThisOptionDoesNotExist' not in result.text_of_outputs()
    assert all(path.startswith('/') and 'example.invalid' not in path for path in registry.requests)
    assert result.meta['mirror_host'] == '127.0.0.1' and module['foreign_hosts'] == []


@real_run
def test_real_maven_modules_that_depend_on_each_other_resolve_without_being_built(tmp_path):
    files = {
        'r/pom.xml': POM.format(name='r', extra='<packaging>pom</packaging><modules><module>a</module><module>b</module></modules>'),
        'r/b/pom.xml': ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
                        '<parent><groupId>g</groupId><artifactId>r</artifactId><version>1</version></parent>'
                        '<artifactId>b</artifactId><dependencies><dependency><groupId>commons-io</groupId>'
                        '<artifactId>commons-io</artifactId><version>2.11.0</version></dependency></dependencies></project>'),
        'r/a/pom.xml': ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
                        '<parent><groupId>g</groupId><artifactId>r</artifactId><version>1</version></parent>'
                        '<artifactId>a</artifactId><dependencies><dependency><groupId>g</groupId><artifactId>b</artifactId>'
                        '<version>1</version></dependency><dependency><groupId>org.apache.logging.log4j</groupId>'
                        '<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>'),
    }
    registry = Registry()
    try:
        result = real_sandbox(tmp_path, files, registry)
    finally:
        registry.close()
    module = result.modules()[('r', 'maven')]
    assert module['status'] == 'resolved', (module, result.stderr[-3000:])
    jars = sorted(p.name for p in (tmp_path / 'build' / 'deps').rglob('*.jar'))
    assert jars == ['commons-io-2.11.0.jar', 'log4j-api-2.14.1.jar', 'log4j-core-2.14.1.jar']   # b itself is not a jar
    assert not list((tmp_path / 'build' / 'deps').rglob('b-1.*'))


@real_run
def test_real_maven_partial_result_one_module_resolved_and_one_not(tmp_path):
    files = {'good/pom.xml': POM.format(name='good', extra=''),
             'bad/pom.xml': POM.format(name='bad', extra='<dependencies><dependency><groupId>no.such</groupId>'
                                                          '<artifactId>thing</artifactId><version>9.9</version>'
                                                          '</dependency></dependencies>')}
    registry = Registry()
    try:
        result = real_sandbox(tmp_path, files, registry)
    finally:
        registry.close()
    modules = result.modules()
    assert modules[('good', 'maven')]['status'] == 'resolved'
    bad = modules[('bad', 'maven')]
    assert bad['status'] == 'failed' and bad['reason'].startswith('exit_code')
    assert 'no.such' in bad['reason'] or 'Could not resolve' in bad['reason']


@real_run
def test_real_gradle_replaces_every_repository_and_ignores_the_wrapper_and_the_proxy_properties(tmp_path):
    registry = Registry()
    try:
        result = real_sandbox(tmp_path, gradle_fixture(), registry)
    finally:
        registry.close()
    assert result.returncode == 0, result.stderr[-2000:]
    check_schema(result.meta)
    module = result.modules()[('g', 'gradle')]
    assert module['status'] == 'resolved', (module, result.stderr[-3000:])
    jars = sorted(p.relative_to(tmp_path / 'build' / 'deps').as_posix() for p in (tmp_path / 'build' / 'deps').rglob('*.jar'))
    assert [j for j in jars if j.endswith('log4j-core-2.14.1.jar')] and [j for j in jars if 'commons-io' in j]
    assert not [j for j in jars if 'junit' in j]                          # test configurations are left out
    assert module['artifacts'] == len(jars)
    assert any(j.startswith('g/app/') for j in jars)                      # a subproject's jars are under its own path
    output = result.text_of_outputs()
    assert 'buildSrc configuration ran' in output                         # buildSrc runs: it is code (README)
    assert 'services.gradle.org' not in output.replace('docs.gradle.org', '')    # the wrapper was not used
    assert not (tmp_path / 'build' / 'src' / 'g' / 'gradlew.ran').exists()
    assert result.meta['wrapper_versions'] == {'gradle': '8.5'}
    assert module['foreign_hosts'] == [] and 'example.invalid' not in ''.join(registry.requests)


def _expected_header(auth_type, header):
    secret = 'registry-secret-123'
    if auth_type == 'basic':
        return ('Authorization', 'Basic ' + base64.b64encode(f'deploy-bot:{secret}'.encode()).decode()), secret
    if auth_type == 'bearer':
        return ('Authorization', f'Bearer {secret}'), secret
    return (header, secret), secret


@real_run
@pytest.mark.parametrize('auth_type,header', [('basic', None), ('bearer', None), ('header', 'X-Registry-Token')])
def test_real_tools_send_the_credential_as_the_profiles_auth_type_says(tmp_path, auth_type, header):
    required, secret = _expected_header(auth_type, header)
    registry = Registry(required=required)
    files = {**maven_fixture(tmp_path / 'EXEC_RAN'), **gradle_fixture()}
    try:
        result = real_sandbox(tmp_path, files, registry, credential={'secret': secret, 'username': 'deploy-bot'},
                              extra=['--auth-type', auth_type] + (['--auth-header', header] if header else []))
    finally:
        registry.close()
    modules = result.modules()
    assert modules[('proj', 'maven')]['status'] == 'resolved', (modules, result.stderr[-2000:])
    assert modules[('g', 'gradle')]['status'] == 'resolved', (modules, result.stderr[-2000:])
    assert registry.authorized > 0
    outputs = result.text_of_outputs()
    for form in _encodings(secret, 'deploy-bot'):
        assert form not in outputs
    assert not (tmp_path / 'build' / '.sandbox' / 'settings.xml').exists()
    assert not (tmp_path / 'build' / '.sandbox' / 'init.gradle').exists()
