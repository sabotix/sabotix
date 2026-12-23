"""REG-CA-01 part 3: the build sandbox trusts the registry CA it is given (`scan-build-sandbox/sandbox.py --ca-file`).

Plan: internal plan REG-CA-01, "Is tarafi" and Part 3. No database and no Docker. The entry
point runs in this process (`sandbox.main`, so that the system's CA bundle path can be pointed at a test file) with small
fake programs where the real ones would be: `mvn`, `gradle` and `dotnet` record how they were started (argv, environment, and
what the file their options name held at that moment); a fake `keytool` records its argument list and appends the alias it
was given to the keystore it was given, so a test sees that the truststore is a copy of the JDK's `cacerts` and not the
file itself. The tests check:
- without `--ca-file` every command line, environment and resolve.json is what it was (no truststore, no bundle, no
  `SSL_CERT_FILE`, MAVEN_OPTS and Gradle's jvmargs are the memory option alone);
- with it: one `keytool -importcert` per certificate with a unique alias, the JDK's own `cacerts` untouched, Maven's
  MAVEN_OPTS and Gradle's jvmargs name the copy and its password, `dotnet` gets `SSL_CERT_FILE` with the system's CAs and the
  given ones (a .NET only run builds no truststore and never starts keytool), the sandbox's own HTTPS probe is given the same
  bundle, both files are gone when the run ends, resolve.json says `ca_file: true`;
- a file that is missing, unreadable, holds no certificate, holds a private key or is not PEM, a keytool that fails or is
  absent, and a JDK or system without the files it needs, refuse the workspace (exit 0, no tool started) with a fixed reason;
- the PEM is in no stderr line, log, reason or resolve.json, whatever happened.
Not run by the implementer on the laptop (no pytest there): run on the test VM.
"""
import base64
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

from tests.intel_feed_http_support import make_certificates

ROOT = Path(__file__).resolve().parent.parent
SANDBOX_PY = ROOT / 'scan-build-sandbox' / 'sandbox.py'

_spec = importlib.util.spec_from_file_location('scan_build_sandbox_reg_ca', SANDBOX_PY)
sandbox = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sandbox)

MIRROR = 'https://nexus.corp.internal/repository/maven-public'
SYSTEM_BUNDLE = '# the system CA file\n-----BEGIN CERTIFICATE-----\nU1lTVEVNLUNB\n-----END CERTIFICATE-----\n'
CACERTS = 'CACERTS-OF-THE-JDK\n'
POISON = {'JAVA_TOOL_OPTIONS': '-Dpoison.tool=1', 'MAVEN_OPTS': '-Dpoison.maven=1', 'GRADLE_OPTS': '-Dpoison.gradle=1',
          'JAVA_OPTS': '-Dpoison.java=1', 'SSL_CERT_FILE': '/poison/ca.pem', 'SSL_CERT_DIR': '/poison'}

FAKE_TOOL = r'''#!@@PYTHON@@
import json, os, re, sys

CONFIG = json.load(open(@@CONFIG@@))
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
record = {'tool': name, 'argv': args, 'env': dict(os.environ)}
options = os.environ.get('MAVEN_OPTS', '')
for argument in args:
    if argument.startswith('-Dorg.gradle.jvmargs='):
        options = argument.split('=', 1)[1]
found = re.search(r'-Djavax.net.ssl.trustStore=(\S+)', options)
if found:
    record['truststore'] = open(found.group(1)).read() if os.path.isfile(found.group(1)) else None
ssl_file = os.environ.get('SSL_CERT_FILE')
if ssl_file:
    record['ssl_cert_file'] = open(ssl_file).read() if os.path.isfile(ssl_file) else None
with open(CONFIG['log'], 'a') as handle:
    handle.write(json.dumps(record) + '\n')
if '--list-sdks' in args:
    print('8.0.426 [/opt/dotnet/sdk]')
elif '--version' in args:
    print('10.0.402' if name == 'dotnet' else 'Apache Maven 3.9.99 (fake)' if name == 'mvn' else 'Gradle 8.99.9')
sys.exit(0)
'''

FAKE_KEYTOOL = r'''#!@@PYTHON@@
import json, os, sys

CONFIG = json.load(open(@@CONFIG@@))
args = sys.argv[1:]
record = {'argv': args, 'env': dict(os.environ), 'cert': open(args[args.index('-file') + 1]).read()}
with open(CONFIG['keytool_log'], 'a') as handle:
    handle.write(json.dumps(record) + '\n')
if CONFIG['keytool_exit']:
    print('keytool error: java.lang.Exception: Input not an X.509 certificate', file=sys.stderr)
    sys.exit(CONFIG['keytool_exit'])
with open(args[args.index('-keystore') + 1], 'a') as handle:
    handle.write('alias:' + args[args.index('-alias') + 1] + '\n')
sys.exit(0)
'''

POM = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
       '<groupId>g</groupId><artifactId>app</artifactId><version>1</version></project>')
CSPROJ = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>'


@pytest.fixture(scope='module')
def certificates(tmp_path_factory):
    """(PEM text of two different certificates, the text of the first alone)."""
    directory = tmp_path_factory.mktemp('reg_ca_03_certificates')
    ca_file, cert_file, _key = make_certificates(directory)
    first, second = Path(ca_file).read_text(), Path(cert_file).read_text()
    assert first != second and first.count('BEGIN CERTIFICATE') == 1 and second.count('BEGIN CERTIFICATE') == 1
    return first + second, first


def body_lines(pem):
    """Lines of the base64 bodies: what must never show up anywhere."""
    return [line for line in pem.splitlines() if line and not line.startswith('-----')]


class Run:
    def __init__(self, tmp, exit_code, stderr, config):
        self.tmp, self.exit_code, self.stderr, self.config = tmp, exit_code, stderr, config
        self.build = tmp / 'build'
        meta = self.build / 'resolve.json'
        self.meta = json.loads(meta.read_text()) if meta.exists() else None
        self.meta_text = meta.read_text() if meta.exists() else ''

    def records(self, name=None):
        log = Path(self.config['log'])
        found = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return [r for r in found if name is None or r['tool'] == name]

    def keytool_runs(self):
        log = Path(self.config['keytool_log'])
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def tool_runs(self, name):
        return [r for r in self.records(name) if '--version' not in r['argv'] and '--list-sdks' not in r['argv']]

    def outputs(self):
        parts = [self.stderr, self.meta_text]
        log_dir = self.build / 'log'
        if log_dir.is_dir():
            parts += [p.read_text() for p in sorted(log_dir.iterdir())]
        return '\n'.join(parts)

    def sandbox_dir(self):
        return self.build / '.sandbox'


def run_main(tmp, monkeypatch, capsys, files, *, ca=None, tool='auto', extra=(), keytool='ok',
             cacerts=True, system_bundle=True):
    """Run `sandbox.main` over `files`. `ca` is the text of the --ca-file (None: no --ca-file)."""
    tmp.mkdir(parents=True, exist_ok=True)
    workspace = tmp / 'workspace'
    for relative, content in files.items():
        path = workspace / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    bin_dir, java_home = tmp / 'bin', tmp / 'jdk'
    for directory in (bin_dir, java_home / 'bin', java_home / 'lib' / 'security'):
        directory.mkdir(parents=True, exist_ok=True)
    config = {'log': str(tmp / 'invocations.jsonl'), 'keytool_log': str(tmp / 'keytool.jsonl'),
              'keytool_exit': 7 if keytool == 'fail' else 0}
    config_path = tmp / 'fake-config.json'
    config_path.write_text(json.dumps(config))
    script = FAKE_TOOL.replace('@@PYTHON@@', sys.executable).replace('@@CONFIG@@', repr(str(config_path)))
    for name in ('mvn', 'gradle', 'dotnet'):
        (bin_dir / name).write_text(script)
        (bin_dir / name).chmod(0o755)
    (java_home / 'bin' / 'java').write_text('#!/bin/sh\necho \'openjdk version "17.0.99" 2026-01-01\' >&2\n')
    (java_home / 'bin' / 'java').chmod(0o755)
    if keytool != 'absent':
        (java_home / 'bin' / 'keytool').write_text(FAKE_KEYTOOL.replace('@@PYTHON@@', sys.executable)
                                                   .replace('@@CONFIG@@', repr(str(config_path))))
        (java_home / 'bin' / 'keytool').chmod(0o755)
    if cacerts:
        (java_home / 'lib' / 'security' / 'cacerts').write_text(CACERTS)
    system = tmp / 'system-ca.crt'
    if system_bundle:
        system.write_text(SYSTEM_BUNDLE)
    monkeypatch.setattr(sandbox, 'SYSTEM_CA_BUNDLE', str(system))
    for key, value in {**POISON, 'PATH': '/usr/bin:/bin'}.items():
        monkeypatch.setenv(key, value)
    argv = ['--tool', tool, '--source', str(tmp / 'build' / 'src'), '--copy-from', str(workspace),
            '--out', str(tmp / 'build' / 'deps'), '--meta', str(tmp / 'build' / 'resolve.json'), '--timeout', '120',
            '--maven-bin', str(bin_dir / 'mvn'), '--gradle-bin', str(bin_dir / 'gradle'),
            '--dotnet-bin', str(bin_dir / 'dotnet'), '--java-home', str(java_home), '--mirror', MIRROR,
            '--nuget-public']
    if ca is not None:
        ca_path = tmp / 'ca.pem'
        ca_path.write_text(ca)
        argv += ['--ca-file', str(ca_path)]
    argv += list(extra)
    capsys.readouterr()
    code = sandbox.main(argv)
    return Run(tmp, code, capsys.readouterr().err, config)


def java_tree():
    return {'app/pom.xml': POM, 'g/settings.gradle': "rootProject.name = 'g'\n", 'g/build.gradle': ''}


# ---------------------------------------------------------------------------------------------------------------------
# Without --ca-file nothing changes

def test_without_a_ca_file_the_java_tools_start_as_they_always_did(tmp_path, monkeypatch, capsys):
    run = run_main(tmp_path, monkeypatch, capsys, java_tree())
    assert run.exit_code == 0 and run.keytool_runs() == []
    (mvn, *_), (gradle,) = run.tool_runs('mvn'), run.tool_runs('gradle')
    assert mvn['env']['MAVEN_OPTS'] == '-XX:MaxRAMPercentage=70.0'
    assert '-Dorg.gradle.jvmargs=-XX:MaxRAMPercentage=70.0' in gradle['argv']
    assert not any('trustStore' in a or 'javax.net.ssl' in a for a in gradle['argv'])
    assert 'SSL_CERT_FILE' not in mvn['env'] and 'SSL_CERT_DIR' not in mvn['env']
    assert 'ca_file' not in run.meta
    assert not (run.sandbox_dir() / 'truststore').exists() and not (run.sandbox_dir() / 'ca-bundle.pem').exists()


def test_without_a_ca_file_dotnet_gets_no_ssl_cert_file(tmp_path, monkeypatch, capsys):
    run = run_main(tmp_path, monkeypatch, capsys, {'A/A.csproj': CSPROJ}, tool='dotnet')
    assert run.exit_code == 0 and run.tool_runs('dotnet')
    assert all('SSL_CERT_FILE' not in r['env'] and 'SSL_CERT_DIR' not in r['env'] for r in run.records('dotnet'))
    assert 'ca_file' not in run.meta


def test_clean_environment_and_gradle_arguments_are_the_old_ones_without_a_truststore(tmp_path):
    args = sandbox.build_parser().parse_args(['--source', str(tmp_path / 's'), '--out', str(tmp_path / 'o'),
                                              '--meta', str(tmp_path / 'm'), '--timeout', '9'])
    box = sandbox.Sandbox(args)
    assert box.environment()['MAVEN_OPTS'] == sandbox.JVM_MEMORY_OPTION
    assert sandbox.clean_environment(args, '/b', '/b/.sandbox', '/jdk')['MAVEN_OPTS'] == sandbox.JVM_MEMORY_OPTION
    assert f'-Dorg.gradle.jvmargs={sandbox.JVM_MEMORY_OPTION}' in box.gradle_argv('g')


# ---------------------------------------------------------------------------------------------------------------------
# Java: a copy of the JDK's cacerts, one keytool call per certificate

def test_each_certificate_is_imported_into_a_copy_of_cacerts_and_both_java_tools_use_it(tmp_path, monkeypatch, capsys,
                                                                                      certificates):
    pem, _first = certificates
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), ca=pem)
    assert run.exit_code == 0 and 'status' not in run.meta
    store = str(tmp_path / 'build' / '.sandbox' / 'truststore')
    runs = run.keytool_runs()
    assert len(runs) == 2
    aliases = [r['argv'][r['argv'].index('-alias') + 1] for r in runs]
    assert len(set(aliases)) == 2 and all(a.startswith('secops-registry-ca-0') for a in aliases)
    for number, (call, alias) in enumerate(zip(runs, aliases), start=1):
        cert_path = str(tmp_path / 'build' / '.sandbox' / 'ca-certificates' / f'{alias}.pem')
        assert call['argv'] == ['-importcert', '-noprompt', '-trustcacerts', '-alias', alias, '-file', cert_path,
                                '-keystore', store, '-storepass', 'changeit']
        assert alias.startswith(f'secops-registry-ca-{number:02d}-')
        assert call['cert'].startswith('-----BEGIN CERTIFICATE-----\n') and call['cert'].endswith('-----END CERTIFICATE-----\n')
        # keytool starts from nothing too: no option, proxy or trust variable of the pod
        assert not set(call['env']) & set(POISON)
    assert runs[0]['cert'] + runs[1]['cert'] == ''.join(sandbox.read_ca_certificates(str(tmp_path / 'ca.pem')))
    # what the tools saw while they ran: a copy of cacerts plus the two aliases
    options = f'-XX:MaxRAMPercentage=70.0 -Djavax.net.ssl.trustStore={store} -Djavax.net.ssl.trustStorePassword=changeit'
    mvn_runs, (gradle,) = run.tool_runs('mvn'), run.tool_runs('gradle')
    assert mvn_runs and all(r['env']['MAVEN_OPTS'] == options for r in mvn_runs)
    assert f'-Dorg.gradle.jvmargs={options}' in gradle['argv']
    expected_store = CACERTS + ''.join(f'alias:{a}\n' for a in aliases)
    assert mvn_runs[0]['truststore'] == expected_store and gradle['truststore'] == expected_store
    assert (tmp_path / 'jdk' / 'lib' / 'security' / 'cacerts').read_text() == CACERTS      # the JDK's own file untouched
    # the file keytool read the certificate from is gone, the truststore and the bundle too
    assert not (run.sandbox_dir() / 'ca-certificates').exists()
    assert not (run.sandbox_dir() / 'truststore').exists() and not (run.sandbox_dir() / 'ca-bundle.pem').exists()
    assert run.meta['ca_file'] is True


def test_the_keytool_call_is_built_from_the_arguments_alone(tmp_path, monkeypatch, certificates):
    """subprocess.run mocked: the exact argument list, the environment built from nothing, the order of the imports."""
    pem, _first = certificates
    ca_path = tmp_path / 'ca.pem'
    ca_path.write_text(pem)
    jdk = tmp_path / 'jdk'
    (jdk / 'lib' / 'security').mkdir(parents=True)
    (jdk / 'lib' / 'security' / 'cacerts').write_text(CACERTS)
    system = tmp_path / 'system.crt'
    system.write_text(SYSTEM_BUNDLE)
    monkeypatch.setattr(sandbox, 'SYSTEM_CA_BUNDLE', str(system))
    for key, value in POISON.items():
        monkeypatch.setenv(key, value)
    args = sandbox.build_parser().parse_args(['--source', str(tmp_path / 'build' / 'src'), '--out', str(tmp_path / 'build' / 'deps'),
                                              '--meta', str(tmp_path / 'm'), '--timeout', '9', '--java-home', str(jdk),
                                              '--ca-file', str(ca_path)])
    box = sandbox.Sandbox(args)
    box.ca_certificates = sandbox.read_ca_certificates(args.ca_file)
    box.prepare_directories()
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, b'', b'')

    with mock.patch.object(sandbox.subprocess, 'run', fake_run):
        box.install_ca()
    assert [argv[0] for argv, _ in calls] == [str(jdk / 'bin' / 'keytool')] * 2
    store = str(tmp_path / 'build' / '.sandbox' / 'truststore')
    for argv, kwargs in calls:
        assert argv[1:5] == ['-importcert', '-noprompt', '-trustcacerts', '-alias']
        assert argv[6] == '-file' and argv[7].endswith('.pem')
        assert argv[8:] == ['-keystore', store, '-storepass', 'changeit']
        assert set(kwargs['env']) == {'PATH', 'HOME', 'LANG', 'JAVA_HOME'}
        assert kwargs['stdin'] == subprocess.DEVNULL and kwargs['timeout'] == sandbox.VERSION_PROBE_SECONDS
    assert len({argv[5] for argv, _ in calls}) == 2
    assert box.truststore == store and os.path.isfile(store) and open(store).read() == CACERTS
    assert os.stat(store).st_mode & 0o777 == 0o600
    bundle = open(box.ca_bundle).read()
    assert bundle == SYSTEM_BUNDLE + ''.join(box.ca_certificates)
    assert box.environment()['MAVEN_OPTS'].endswith(f'-Djavax.net.ssl.trustStore={store} -Djavax.net.ssl.trustStorePassword=changeit')
    assert f'-Dorg.gradle.jvmargs={box.jvm_args()}' in box.gradle_argv('g')


# ---------------------------------------------------------------------------------------------------------------------
# .NET and the sandbox's own probe: one bundle for OpenSSL

def test_dotnet_gets_a_bundle_of_the_system_cas_and_the_given_ones_and_no_truststore(tmp_path, monkeypatch, capsys,
                                                                                    certificates):
    pem, _first = certificates
    run = run_main(tmp_path, monkeypatch, capsys, {'A/A.csproj': CSPROJ}, ca=pem, tool='dotnet')
    assert run.exit_code == 0 and run.keytool_runs() == []             # a .NET only run builds no Java truststore
    bundle_path = str(tmp_path / 'build' / '.sandbox' / 'ca-bundle.pem')
    runs = run.records('dotnet')
    assert runs and all(r['env']['SSL_CERT_FILE'] == bundle_path for r in runs)
    assert 'SSL_CERT_DIR' not in runs[0]['env']                       # the pod's own variable is not passed on
    assert runs[0]['ssl_cert_file'] == SYSTEM_BUNDLE + ''.join(sandbox.read_ca_certificates(str(tmp_path / 'ca.pem')))
    assert run.meta['ca_file'] is True and 'sdk' in run.meta         # the dotnet keys are still there
    assert not (run.sandbox_dir() / 'ca-bundle.pem').exists() and not (run.sandbox_dir() / 'truststore').exists()


def test_the_https_probe_trusts_the_same_bundle(tmp_path, monkeypatch):
    seen = []

    def fake_context(*args, **kwargs):
        seen.append(kwargs.get('cafile'))
        raise OSError('stop here: the context is all this test looks at')

    monkeypatch.setattr(sandbox.ssl, 'create_default_context', fake_context)
    assert sandbox.registry_serves('https://127.0.0.1:9/repo', None, 'g', 'a', '1', 2) == 'unknown'
    assert sandbox.registry_serves('https://127.0.0.1:9/repo', None, 'g', 'a', '1', 2, cafile='/x/ca-bundle.pem') == 'unknown'
    assert seen == [None, '/x/ca-bundle.pem']
    args = sandbox.build_parser().parse_args(['--source', str(tmp_path), '--out', str(tmp_path), '--meta', str(tmp_path / 'm'),
                                              '--timeout', '9', '--mirror', MIRROR])
    box = sandbox.Sandbox(args)
    box.validate()
    calls = []
    monkeypatch.setattr(sandbox, 'registry_serves', lambda *a, **kw: calls.append((a, kw)) or 'absent')
    box.probe_stub('g', 'a', '1')
    box.ca_bundle = '/b/.sandbox/ca-bundle.pem'
    box.probe_stub('g', 'a', '1')
    assert calls[0][1] == {} and calls[1][1] == {'cafile': '/b/.sandbox/ca-bundle.pem'}      # no new argument without a CA


# ---------------------------------------------------------------------------------------------------------------------
# What --ca-file may be, and what refuses the workspace

def refused_with(run, code):
    assert run.exit_code == 0 and run.meta['status'] == 'refused' and run.meta['modules'] == []
    assert run.meta['reason'].split(':')[0] == code, run.meta['reason']
    assert run.meta['reason'].split(':')[0] in sandbox.REASONS
    assert not run.tool_runs('mvn') and not run.tool_runs('gradle') and not run.tool_runs('dotnet')


def test_a_missing_file_refuses_the_workspace(tmp_path, monkeypatch, capsys):
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), extra=['--ca-file', str(tmp_path / 'nowhere.pem')])
    refused_with(run, 'ca_file_missing')
    assert run.keytool_runs() == []


def test_a_directory_is_not_a_readable_file(tmp_path, monkeypatch, capsys):
    (tmp_path / 'dir.pem').mkdir()
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), extra=['--ca-file', str(tmp_path / 'dir.pem')])
    refused_with(run, 'ca_file_missing')


def test_a_file_the_sandbox_may_not_read_is_refused_without_a_word_of_it(tmp_path, monkeypatch, capsys, certificates):
    """Permission denied on the file (opening it is made to fail, so the test holds for root too)."""
    pem, _first = certificates
    locked = tmp_path / 'locked.pem'
    locked.write_text(pem)
    real_open = open

    def refusing_open(file, *args, **kwargs):
        if os.fspath(file) == str(locked):
            raise PermissionError(13, 'Permission denied', str(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr('builtins.open', refusing_open)
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), extra=['--ca-file', str(locked)])
    refused_with(run, 'ca_file_missing')
    assert not any(line in run.outputs() for line in body_lines(pem))


@pytest.mark.parametrize('text', [
    '',
    'not a certificate at all\n',
    '-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n',
    '-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n',
    '-----BEGIN CERTIFICATE-----\nQUJD\n',
    '-----BEGIN PUBLIC KEY-----\nQUJDRA==\n-----END PUBLIC KEY-----\n',
])
def test_a_file_without_a_certificate_refuses_the_workspace(tmp_path, monkeypatch, capsys, text):
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), ca=text)
    refused_with(run, 'ca_file_invalid')
    assert run.keytool_runs() == []


def test_a_private_key_in_the_file_refuses_it_and_is_never_echoed(tmp_path, monkeypatch, capsys, certificates):
    pem, _first = certificates
    key = '-----BEGIN PRIVATE KEY-----\nUFJJVkFURS1LRVktQk9EWS1USEFULU5FVkVSLVNIT1dT\n-----END PRIVATE KEY-----\n'
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), ca=pem + key)
    refused_with(run, 'ca_file_invalid')
    assert 'UFJJVkFURS1LRVktQk9EWS1USEFULU5FVkVSLVNIT1dT' not in run.outputs()
    assert not any(line in run.outputs() for line in body_lines(pem))


def test_a_file_that_is_not_ascii_text_is_refused(tmp_path, monkeypatch, capsys):
    path = tmp_path / 'binary.pem'
    path.write_bytes(b'\x30\x82\x01\x0a\xff\xfe')
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), extra=['--ca-file', str(path)])
    refused_with(run, 'ca_file_invalid')


def test_a_file_over_the_limit_is_refused(tmp_path, monkeypatch, capsys):
    path = tmp_path / 'big.pem'
    path.write_text('x' * (sandbox.MAX_CA_FILE_BYTES + 1))
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), extra=['--ca-file', str(path)])
    refused_with(run, 'ca_file_invalid')


def test_tls_verification_off_is_still_refused_first(tmp_path, monkeypatch, capsys, certificates):
    pem, _first = certificates
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), ca=pem, extra=['--verify-tls', 'false'])
    refused_with(run, 'tls_verification_disabled')
    assert run.keytool_runs() == []


def test_a_keytool_that_refuses_a_certificate_refuses_the_workspace_without_its_output(tmp_path, monkeypatch, capsys,
                                                                                      certificates):
    pem, _first = certificates
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), ca=pem, keytool='fail')
    refused_with(run, 'ca_file_invalid')
    assert 'certificate 1' in run.meta['reason'] and 'Input not an X.509' not in run.outputs()
    assert len(run.keytool_runs()) == 1                                 # it stopped at the first
    assert not any(line in run.outputs() for line in body_lines(pem))
    assert not (run.sandbox_dir() / 'ca-certificates').exists() and not (run.sandbox_dir() / 'truststore').exists()


def test_a_jdk_without_keytool_or_cacerts_refuses_the_workspace(tmp_path, monkeypatch, capsys, certificates):
    pem, _first = certificates
    run = run_main(tmp_path / 'a', monkeypatch, capsys, java_tree(), ca=pem, keytool='absent')
    refused_with(run, 'tool_missing')
    assert 'keytool' in run.meta['reason']
    run = run_main(tmp_path / 'b', monkeypatch, capsys, java_tree(), ca=pem, cacerts=False)
    refused_with(run, 'tool_missing')
    assert 'cacerts' in run.meta['reason'] and run.keytool_runs() == []


def test_a_dotnet_only_run_needs_no_jdk_files(tmp_path, monkeypatch, capsys, certificates):
    pem, _first = certificates
    run = run_main(tmp_path, monkeypatch, capsys, {'A/A.csproj': CSPROJ}, ca=pem, tool='dotnet', keytool='absent',
                   cacerts=False)
    assert run.exit_code == 0 and 'status' not in run.meta and run.tool_runs('dotnet')


def test_a_system_without_its_ca_file_refuses_the_workspace(tmp_path, monkeypatch, capsys, certificates):
    pem, _first = certificates
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), ca=pem, system_bundle=False)
    refused_with(run, 'tool_missing')
    assert 'system CA bundle' in run.meta['reason']


def test_the_pem_is_in_no_output_of_a_run_that_works(tmp_path, monkeypatch, capsys, certificates):
    pem, _first = certificates
    run = run_main(tmp_path, monkeypatch, capsys, java_tree(), ca=pem)
    assert run.exit_code == 0 and run.meta['ca_file'] is True
    text = run.outputs()
    assert not any(line in text for line in body_lines(pem)) and 'BEGIN CERTIFICATE' not in text


# ---------------------------------------------------------------------------------------------------------------------
# read_ca_certificates

def test_the_certificates_are_normalised_deduplicated_and_in_file_order(tmp_path, certificates):
    pem, _first = certificates
    first, second = [block + '-----END CERTIFICATE-----\n' for block in pem.split('-----END CERTIFICATE-----\n')[:2]]
    path = tmp_path / 'ca.pem'
    messy = ('# a comment\r\n' + first.replace('\n', '\r\n') + '\n\n  some text between  \n' + second + first
             + '\ntrailing text')
    path.write_text(messy, newline='')
    found = sandbox.read_ca_certificates(str(path))
    assert [c.count('BEGIN CERTIFICATE') for c in found] == [1, 1] and found[0] != found[1]
    assert all(c.endswith('-----END CERTIFICATE-----\n') and '\r' not in c for c in found)
    assert all(len(line) <= 64 for c in found for line in c.splitlines()[1:-1])
    assert 'comment' not in ''.join(found) and 'trailing' not in ''.join(found)
    assert sandbox.read_ca_certificates(str(path)) == found


def test_too_many_certificates_are_refused(tmp_path):
    path = tmp_path / 'many.pem'
    path.write_text(''.join('-----BEGIN CERTIFICATE-----\n' + base64.b64encode(f'c{i}'.encode()).decode()
                            + '\n-----END CERTIFICATE-----\n' for i in range(sandbox.MAX_CA_CERTIFICATES + 1)))
    with pytest.raises(sandbox.Refusal) as caught:
        sandbox.read_ca_certificates(str(path))
    assert caught.value.reason == 'ca_file_invalid'


def test_a_refusal_detail_never_carries_the_file(tmp_path):
    path = tmp_path / 'bad.pem'
    path.write_text('-----BEGIN CERTIFICATE-----\nVEhJUy1JUy1ULUJBRA==!\n-----END CERTIFICATE-----\n')
    with pytest.raises(sandbox.Refusal) as caught:
        sandbox.read_ca_certificates(str(path))
    assert 'VEhJUy1JUy1ULUJBRA' not in caught.value.detail and 'VEhJUy1JUy1ULUJBRA' not in str(caught.value)
