"""Review of manual scan 07 (branch review/ms07, commit 215eb8d): findings in the sandbox entry point,
`scan-build-sandbox/sandbox.py`, run against a hostile repository.

Each test fails on the reviewed commit and passes once its finding is fixed. REPORT.md (cloud/review-ms07) says what each
one pins. No database and no Docker: the entry point runs as a subprocess with the same fake `mvn` the entry point's own
tests use (tests/test_manual_scan_07_sandbox_entrypoint.py), or with a small fake of its own where the finding needs a
behaviour the shared fake does not have.

- MS07-02 the scrubber strips control characters and escape sequences AFTER it looked for the credential, so a build that
     prints the credential with one in the middle puts it into the log in plain text
- MS07-03 a pom can name coordinates that make a sibling stub leave the local repository, and the clean-up delete the output
     directory of every module
- MS07-04 the timeout does not end a run whose build left a process in a session of its own holding the output pipe
- MS07-11 a module deeper than the discovery limit is left out without a record
"""
import json
import os
import signal
import time

import pytest

from tests import test_manual_scan_07_sandbox_entrypoint as entry
from tests.test_manual_scan_07_sandbox_entrypoint import POM, SECRET, maven_tree, run_sandbox, sandbox

CUSTOM_TOOL = r'''#!@@PYTHON@@
import json, os, subprocess, sys, time

CONFIG = json.load(open(@@CONFIG@@))
args = sys.argv[1:]
if '--version' in args:
    print('Apache Maven 3.9.99 (fake)' if os.path.basename(sys.argv[0]) == 'mvn' else 'Gradle 8.99.9')
    sys.exit(0)
out = [a.split('=', 1)[1] for a in args if a.startswith('-DoutputDirectory=')]
if out:
    target = os.path.join(out[0], 'org', 'example', 'lib', '1.0')
    os.makedirs(target, exist_ok=True)
    open(os.path.join(target, 'lib-1.0.jar'), 'wb').write(b'PK\x05\x06' + b'\0' * 18)
@@BODY@@
'''


def custom_tool(monkeypatch, body):
    monkeypatch.setattr(entry, 'FAKE_TOOL', CUSTOM_TOOL.replace('@@BODY@@', body))


# ---------------------------------------------------------------------------------------------------------------------
# MS07-02: the scrubber

@pytest.mark.parametrize('auth_type', ['bearer', 'basic'])
def test_a_credential_printed_with_a_control_character_inside_it_is_still_masked(tmp_path, monkeypatch, auth_type):
    """`scrubber` replaces the credential's known forms first and only then calls `redact`, whose first three patterns
    delete escape sequences and control characters. `tok-AB<ESC>[0mCDEFGH12345` does not contain the credential when the
    first step looks, and contains it once the second step has run. Repository build code can print what it likes."""
    custom_tool(monkeypatch, '''
for s in CONFIG['secrets']:
    print('debug: ' + s[:6] + '\\x1b[0m' + s[6:])
    print('debug: ' + s[:6] + '\\x00' + s[6:])
    print('debug: ' + s[:6] + '\\x07' + s[6:])
sys.exit(0)
''')
    result = run_sandbox(tmp_path, maven_tree(), secrets=[SECRET], credential={'secret': SECRET, 'username': 'ci'},
                         extra=['--auth-type', auth_type])
    assert result.returncode == 0
    assert 'debug:' in result.stderr, 'the fake tool did not run or its output was dropped'
    assert SECRET not in result.text_of_outputs(), 'the credential reached a log, stderr or resolve.json in plain text'


# ---------------------------------------------------------------------------------------------------------------------
# MS07-03: sibling stubs

HOSTILE_POM = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
               '<groupId>{group}</groupId><artifactId>{artifact}</artifactId><version>{version}</version></project>')


def test_a_pom_cannot_name_a_stub_outside_the_local_repository(tmp_path):
    """`pom_coordinates` accepts `[A-Za-z0-9_.+-]+` for each coordinate, and `..` matches. `stub_path` joins the
    coordinates unchecked, so group `org`, artifact `..`, version `..` is two levels above the directory it should be in.
    `install_sibling_stubs` writes a pom and a jar there; `remove_sibling_stubs` deletes that directory tree."""
    build = tmp_path / 'build'
    source = tmp_path / 'src'
    (source / 'evil').mkdir(parents=True)
    (source / 'evil' / 'pom.xml').write_text(HOSTILE_POM.format(group='org', artifact='..', version='..'))
    repository, deps = build / 'm2', build / 'deps'
    (repository / 'org').mkdir(parents=True)
    (deps / 'evil' / 'org' / 'example').mkdir(parents=True)
    (deps / 'other' / 'org' / 'example').mkdir(parents=True)
    (deps / 'other' / 'org' / 'example' / 'lib-1.0.jar').write_bytes(b'PK')

    stubs = sandbox.sibling_stubs(str(source), ['evil'])
    sandbox.install_sibling_stubs(str(repository), stubs)
    sandbox.remove_sibling_stubs(str(deps / 'evil'), stubs)

    written_outside = sorted(p.name for p in build.iterdir() if p.name not in ('m2', 'deps'))
    assert written_outside == [], f'a stub was written outside the local repository: {written_outside}'
    assert (deps / 'other' / 'org' / 'example' / 'lib-1.0.jar').exists(), (
        'removing the stubs of one module deleted the output of another')


def test_a_hostile_module_does_not_empty_the_output_of_the_others(tmp_path):
    """The same, through the whole run: module `a` is hostile, module `b` is plain. Both pass through
    `remove_sibling_stubs` with every stub; `b` ends with nothing in /build/deps and the run still says `resolved`, which is
    what lets Dependency-Check start on an empty tree and report nothing."""
    files = {'a/pom.xml': HOSTILE_POM.format(group='org', artifact='..', version='..'),
             'b/pom.xml': POM.format(name='b', extra='')}
    result = run_sandbox(tmp_path, files)
    assert result.returncode == 0
    jars = sorted(str(p.relative_to(tmp_path / 'build' / 'deps')) for p in (tmp_path / 'build' / 'deps').rglob('*.jar'))
    assert any(j.startswith('b/') for j in jars), f'the output of module b is gone: {jars}'
    assert result.modules()[('b', 'maven')]['artifacts'] > 0


# ---------------------------------------------------------------------------------------------------------------------
# MS07-04: the timeout

def test_the_timeout_ends_a_run_whose_build_left_a_process_in_a_session_of_its_own(tmp_path, monkeypatch):
    """`run_tool` kills the tool's process group at the deadline, but reads the output with `for raw in process.stdout`.
    A descendant that called setsid is in no such group and keeps the pipe open, so the loop does not end until it does:
    the run ignores its own `--timeout` and `resolve.json` is not written before the Job's own deadline kills the pod."""
    custom_tool(monkeypatch, '''
child = subprocess.Popen(['sleep', '25'], start_new_session=True)
open(CONFIG['pidfile'], 'w').write(str(child.pid))
print('building', flush=True)
time.sleep(60)
''')
    started = time.monotonic()
    try:
        result = run_sandbox(tmp_path, maven_tree(), timeout=3, wait=90)
        elapsed = time.monotonic() - started
    finally:
        pidfile = tmp_path / 'sleeper.pid'
        if pidfile.exists():
            try:
                os.kill(int(pidfile.read_text()), signal.SIGKILL)
            except (OSError, ValueError):
                pass
    assert result.returncode == 0
    assert result.modules()[('app', 'maven')]['status'] == 'timed_out'
    assert elapsed < 15, f'a run with --timeout 3 took {elapsed:.1f} seconds'


# ---------------------------------------------------------------------------------------------------------------------
# MS07-11: discovery limits

def test_a_module_deeper_than_the_discovery_limit_is_written_down(tmp_path):
    """`discover` stops descending at `MAX_DEPTH` and at `MAX_MANIFESTS` and says nothing. A module that is not found is not
    in `modules`, so resolve.json reads as complete while its dependencies are in neither /build/deps nor a record."""
    deep = '/'.join('abcdefghijklmn')
    result = run_sandbox(tmp_path, {'top/pom.xml': POM.format(name='top', extra=''),
                                    f'{deep}/pom.xml': POM.format(name='deep', extra='')})
    assert result.returncode == 0
    assert deep in [m['path'] for m in result.meta['modules']], (
        'a module that was not resolved is not written down either: ' + json.dumps([m['path'] for m in result.meta['modules']]))
