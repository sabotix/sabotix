"""RUNNER-01 part 2.4: the runner's own scanner data (`scanner_data: cache`, design 7.1).

`scan-runner/runner_agent/datacache.py` refreshes the data with the runner's own binaries, which are small scripts of a
temporary directory here (they write the files the real ones do, and a marker file in the control directory switches
each failure on). No network, no database, no real scanner. Checked:

* a refresh makes one complete generation per component in the updater's layout (stage, `.complete`, one rename, a link),
  leaves no stage and no `.state/status.json`; the commands are the ones the design names and see only the environment
  they are given;
* nobody but the agent's user can write the data (modes, owner, private bookkeeping directories; a directory others may
  write is refused); a half download, a failed check, a missing OSV dump and a stop leave the live generation, its link
  and its files as they were, and no stage; a failed component is not tried again at once;
* two replicas never write at once (the updater's lock); the updater's status file makes the runner write nothing and
  announce `volume`; feed mode (and an unsaid one) starts no process at all;
* what is announced: a scanner that keeps a database only once its data is complete, and a binding of data the runner does
  not hold complete is refused;
* the loop calls the executor's idle work before it asks for a job, and a stop request ends it without a request;
* `apply_cache_mode` (the dashboard's side of the same mode) on the golden manifests: skip flags and no `--offline-scan`,
  bindings inside `/tmp`, Grype's own database place replaced; a job that needs the volume is a defect.

Timing: assertions are about order and outcome. The only waits are polls for a marker file with a generous ceiling.
"""
import importlib
import json
import os
import stat
import sys
import signal
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.runner_01_agent_support import (AGENT, FakeDashboard, FakeTime, InMemoryExecutor, Response, fill_cache,
                                           job_answer, make_agent)

protocol = AGENT['protocol']
loop = AGENT['loop']
datacache = AGENT['datacache']
in_process = importlib.import_module('runner_agent.executors.in_process')
base = AGENT['executors.base']
Refusal = base.Refusal
Status = base.Status

#: A ceiling for something that happens at once on an idle machine; never what a test asserts.
WAIT_SECONDS = 30
SDU = datacache._updater()
DAY = timedelta(hours=25)

FAKE_TOOL = r'''#!{python}
import json, os, sys, time
NAME = {name!r}
CONTROL = {control!r}
argv = sys.argv[1:]


def flag(name):
    return os.path.exists(os.path.join(CONTROL, name))


with open(os.path.join(CONTROL, 'calls.log'), 'a') as handle:
    handle.write(json.dumps({{
        'tool': NAME, 'argv': argv, 'cwd': os.getcwd(), 'pid': os.getpid(), 'env_names': sorted(os.environ),
        'env': {{k: v for k, v in os.environ.items() if k in (
            'HOME', 'TMPDIR', 'GRYPE_DB_CACHE_DIR', 'GRYPE_DB_AUTO_UPDATE', 'GRYPE_CHECK_FOR_APP_UPDATE',
            'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', 'TRIVY_DB_REPOSITORY', 'HTTPS_PROXY')}},
        'probe': sorted(os.listdir(argv[argv.index('-r') + 1])) if '-r' in argv else None}}) + '\n')


def pause():
    temporary = os.path.join(CONTROL, NAME + '.started.tmp')
    with open(temporary, 'w') as handle:
        handle.write(str(os.getpid()))
    os.replace(temporary, os.path.join(CONTROL, NAME + '.started'))      # whole or not there at all
    # `hang` holds every tool until `release` exists; `hang-<tool>` holds that tool until the flag is removed (or `release`).
    deadline = time.time() + 120
    while (flag('hang') or flag('hang-' + NAME)) and not flag('release') and time.time() < deadline:
        time.sleep(0.05)


def put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as handle:
        handle.write(data)


pause()
if NAME == 'trivy':
    cache = argv[argv.index('--cache-dir') + 1]
    java = '--download-java-db-only' in argv
    component = 'trivy-java-db' if java else 'trivy-db'
    directory = os.path.join(cache, 'java-db' if java else 'db')
    first = 'trivy-java.db' if java else 'trivy.db'
    if flag('half-' + component):
        put(os.path.join(directory, first), 'half')
        sys.exit(1)
    put(os.path.join(directory, first), component)
    put(os.path.join(directory, 'metadata.json'), '{{"Version": 2}}')
elif NAME == 'grype':
    cache = os.environ['GRYPE_DB_CACHE_DIR']
    if argv[:2] == ['db', 'update']:
        put(os.path.join(cache, '6', 'vulnerability.db'), 'grype')
        put(os.path.join(cache, '6', 'import.json'), '{{}}')
    elif flag('bad-status-grype'):
        sys.exit(1)
elif NAME == 'osv-scanner':
    cache = os.environ['OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY']
    skip = open(os.path.join(CONTROL, 'skip-ecosystem')).read().strip() if flag('skip-ecosystem') else None
    for ecosystem in {ecosystems!r}:
        if ecosystem != skip:
            put(os.path.join(cache, 'osv-scalibr', ecosystem, 'all.zip'), 'osv ' + ecosystem)
    sys.exit(1)             # OSV-Scanner's "vulnerabilities found": the probe lists real packages
'''
NO_OP = '#!/bin/sh\nexit 0\n'


class World:
    """A data directory, a directory of fake binaries and a control directory, all under one temporary directory."""

    def __init__(self, root):
        self.root = root
        self.data = root / 'data'
        self.bin = root / 'bin'
        self.control = root / 'control'
        for folder in (self.data, self.bin, self.control, root / 'workspace', root / 'tmp', root / 'commands',
                       root / 'secrets'):
            folder.mkdir()
        os.chmod(self.data, 0o755)
        for name in ('trivy', 'grype', 'osv-scanner'):
            self.tool(name, FAKE_TOOL.format(python=sys.executable, name=name, control=str(self.control),
                                              ecosystems=list(datacache.OSV_ECOSYSTEMS)))
        for name in ('semgrep', 'gitleaks', 'syft'):
            self.tool(name, NO_OP)
        for command in in_process.SUPPORTED_COMMANDS:
            self.tool(command, NO_OP, folder=root / 'commands')
        self.offset = timedelta(0)
        self.mono = 1000.0

    def tool(self, name, text, folder=None):
        path = (folder or self.bin) / name
        path.write_text(text)
        path.chmod(0o755)

    def flag(self, name, content=''):
        (self.control / name).write_text(content)

    def unflag(self, name):
        (self.control / name).unlink()

    def cache(self, *, components=None, **environ):
        values = {'PATH': str(self.bin), 'LANG': 'C.UTF-8', 'HTTPS_PROXY': 'http://proxy.example:3128'}
        values.update(environ)
        return datacache.DataCache(self.data, environ=values, components=components,
                                   now=lambda: datetime.now(timezone.utc) + self.offset, monotonic=lambda: self.mono)

    def calls(self):
        path = self.control / 'calls.log'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def wait_for(self, name):
        deadline = time.monotonic() + WAIT_SECONDS
        path = self.control / name
        while not path.exists():
            assert time.monotonic() < deadline, f'{name} did not appear'
            time.sleep(0.02)

    def link(self, component):
        return os.readlink(self.data / SDU.LINKS[component])

    def generations(self, component):
        return sorted(os.listdir(self.data / 'gen' / component)) if (self.data / 'gen' / component).is_dir() else []

    def snapshot(self):
        return {c: (self.link(c), self.generations(c)) for c in datacache.COMPONENTS}

    def assert_no_stage(self):
        assert os.listdir(self.data / '.stage') == [] and os.listdir(self.data / '.trash') == []


@pytest.fixture
def world(tmp_path, monkeypatch):
    state = World(tmp_path.resolve())
    # One clock for the refresher and for the generation ids the updater's layout stamps, so a test can age the data.
    monkeypatch.setattr(SDU, '_now', lambda: datetime.now(timezone.utc) + state.offset)
    yield state
    (state.control / 'release').touch()          # a fake that still waits (a failed test) ends
    for started in state.control.glob('*.started'):
        try:
            pid = int(started.read_text())
        except ValueError:
            continue
        if str(state.bin) in _command_of(pid):
            os.kill(pid, 9)                       # only a process this test's own fake binary started


def _command_of(pid):
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as handle:
            return handle.read().replace(b'\0', b' ').decode('utf-8', errors='replace')
    except OSError:
        return ''


def never():
    return False


# -- a refresh ----------------------------------------------------------------------------------------------------------

def test_a_refresh_makes_one_complete_generation_per_component(world):
    cache = world.cache()
    assert not any(cache.component_ready(c) for c in datacache.COMPONENTS)
    assert cache.maintain(False, never) == {c: 'updated' for c in datacache.COMPONENTS}
    for component in datacache.COMPONENTS:
        assert cache.component_ready(component), component
        generation = world.link(component).rsplit('/', 1)[1]
        assert world.link(component) == SDU.link_target(component, generation)
        complete = json.loads((world.data / 'gen' / component / generation / '.complete').read_text())
        assert complete['component'] == component and complete['files'] and complete['source']['tool']
        for relative, meta in complete['files'].items():
            assert meta['size'] > 0 and len(meta['sha256']) == 64, relative
    assert all(cache.scanner_ready(s) for s in ('Trivy', 'Trivy Image', 'OSV-Scanner', 'Grype'))
    # What a scan opens, through the links.
    assert (world.data / 'trivy' / 'db' / 'trivy.db').read_text() == 'trivy-db'
    assert (world.data / 'grype' / '6' / 'vulnerability.db').read_text() == 'grype'
    assert (world.data / 'osv' / 'osv-scalibr' / 'npm' / 'all.zip').is_file()
    # The record is the refresher's own: `.state/status.json` is the updater's, and stays absent.
    record = json.loads((world.data / '.state' / 'cache.json').read_text())
    assert {c: v['result'] for c, v in record['components'].items()} == {c: 'updated' for c in datacache.COMPONENTS}
    assert not (world.data / '.state' / 'status.json').exists() and not cache.external_writer()
    world.assert_no_stage()


def test_the_commands_are_the_designs_and_see_only_what_they_are_given(world):
    world.cache(AWS_SECRET='s3cr3t', SCAN_RUNNER_TOKEN_FILE='/run/secrets/runner-token',
                TRIVY_DB_REPOSITORY='mirror.example/trivy-db').maintain(False, never)
    by_tool = {}
    for call in world.calls():
        by_tool.setdefault(call['tool'], []).append(call)
    trivy_db, trivy_java = by_tool['trivy']
    for call, flag in ((trivy_db, '--download-db-only'), (trivy_java, '--download-java-db-only')):
        argv = call['argv']
        assert argv[:2] == ['image', flag]
        assert argv[argv.index('--cache-dir') + 1].startswith(str(world.data / '.stage'))
        assert {'--quiet', '--skip-version-check', '--disable-telemetry'} <= set(argv)
    assert [call['argv'] for call in by_tool['grype']] == [['db', 'update'], ['db', 'status']]
    assert by_tool['grype'][0]['env']['GRYPE_DB_AUTO_UPDATE'] == 'false'
    assert by_tool['grype'][0]['env']['GRYPE_DB_CACHE_DIR'].startswith(str(world.data / '.stage'))
    [osv] = by_tool['osv-scanner']
    assert {'--offline-vulnerabilities', '--download-offline-databases'} <= set(osv['argv'])
    assert osv['probe'] == sorted(datacache.PROBES)
    for call in world.calls():
        names = call['env_names']
        assert 'AWS_SECRET' not in names and 'SCAN_RUNNER_TOKEN_FILE' not in names
        assert call['env']['HOME'].startswith(str(world.data / '.stage')) and call['env']['HTTPS_PROXY']
        assert 's3cr3t' not in json.dumps(call)
    assert trivy_db['env']['TRIVY_DB_REPOSITORY'] == 'mirror.example/trivy-db'      # how a mirror reaches the runner


@pytest.mark.parametrize('umask', [0o022, 0o077])
def test_nobody_but_the_agents_user_can_write_the_data(world, umask):
    previous = os.umask(umask)
    try:
        world.cache().maintain(False, never)
    finally:
        os.umask(previous)
    me = os.geteuid()
    private = {'.lock', '.state', '.stage', '.trash', '.cache'}
    seen = 0
    for current, names, files in os.walk(world.data):
        for name in names + files:
            path = os.path.join(current, name)
            if os.path.islink(path):
                continue
            info = os.lstat(path)
            seen += 1
            assert info.st_uid == me, path
            assert not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH), path
            relative = os.path.relpath(path, world.data)
            if relative in private:
                assert stat.S_IMODE(info.st_mode) == 0o700, relative
            elif stat.S_ISREG(info.st_mode) and not relative.split(os.sep)[0] in private:
                assert info.st_mode & stat.S_IRGRP and info.st_mode & stat.S_IROTH, relative   # readable by a scan
            elif stat.S_ISDIR(info.st_mode) and not relative.split(os.sep)[0] in private:
                assert stat.S_IMODE(info.st_mode) & 0o055 == 0o055, relative
    assert seen


def test_a_directory_others_may_write_is_refused_before_anything_is_started(world, caplog):
    os.chmod(world.data, 0o777)
    assert world.cache().maintain(False, never) == {}
    assert world.calls() == [] and os.listdir(world.data) == []
    assert 'writable by others' in caplog.text


def test_only_the_components_older_than_a_day_are_refreshed(world):
    cache = world.cache()
    cache.maintain(False, never)
    calls = len(world.calls())
    assert cache.maintain(False, never) == {} and len(world.calls()) == calls
    world.offset = timedelta(hours=datacache.DATA_REFRESH_HOURS - 1)
    assert cache.maintain(False, never) == {} and len(world.calls()) == calls
    world.offset = timedelta(hours=datacache.DATA_REFRESH_HOURS + 1)
    results = cache.maintain(False, never)
    assert results == {c: 'updated' for c in datacache.COMPONENTS}
    assert all(len(world.generations(c)) == 2 for c in datacache.COMPONENTS)


def test_a_tool_the_runner_does_not_have_is_not_refreshed(world):
    (world.bin / 'grype').unlink()
    results = world.cache().maintain(False, never)
    assert results == {c: 'updated' for c in datacache.COMPONENTS if c != 'grype'}
    assert not os.path.lexists(world.data / 'grype')


# -- nothing half-made is ever live ---------------------------------------------------------------------------------------

@pytest.mark.parametrize('component, flag, content', [
    ('trivy-db', 'half-trivy-db', ''), ('trivy-java-db', 'half-trivy-java-db', ''),
    ('grype', 'bad-status-grype', ''), ('osv', 'skip-ecosystem', 'npm')])
def test_a_failed_download_leaves_the_live_generation_and_is_not_tried_again_at_once(world, component, flag, content):
    cache = world.cache()
    cache.maintain(False, never)
    before = world.snapshot()
    ready_before = {c: cache.component_ready(c) for c in datacache.COMPONENTS}
    world.offset = DAY
    world.flag(flag, content)
    results = cache.maintain(False, never)
    assert results[component] == 'failed'
    assert world.snapshot()[component] == before[component]            # the link, and every generation, as they were
    assert cache.component_ready(component) and all(ready_before.values())
    world.assert_no_stage()
    # Not again at once (the runner keeps taking jobs on the data it has); again once the pause has passed.
    calls = len(world.calls())
    assert component not in cache.maintain(False, never)
    assert len(world.calls()) == calls
    world.unflag(flag)
    world.mono += datacache.FAILURE_RETRY_SECONDS + 1
    assert cache.maintain(False, never)[component] == 'updated'
    assert world.link(component) != before[component][0]


def test_a_stop_ends_the_download_and_keeps_the_live_generation(world):
    cache = world.cache()
    cache.maintain(False, never)
    before = world.snapshot()
    world.offset = DAY
    world.flag('hang')
    stop_when = world.control / 'osv-scanner.started'
    (world.control / 'osv-scanner.started').unlink()
    results = cache.maintain(False, lambda: stop_when.exists())
    assert results == {'osv': 'stopped'}
    assert world.snapshot() == before
    world.assert_no_stage()
    pid = int(stop_when.read_text())
    deadline = time.monotonic() + WAIT_SECONDS
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        assert time.monotonic() < deadline, 'the download command is still running'
        time.sleep(0.02)
    assert all(cache.component_ready(c) for c in datacache.COMPONENTS)


def test_a_stop_before_the_first_command_starts_nothing(world):
    assert world.cache().maintain(False, lambda: True) == {'osv': 'stopped'}
    assert world.calls() == [] and not os.path.lexists(world.data / 'osv')
    world.assert_no_stage()


# -- who writes ----------------------------------------------------------------------------------------------------------

def test_a_second_replica_does_not_write_while_the_first_does(world):
    first, second = world.cache(), world.cache()
    world.flag('hang')
    outcome = {}

    def work():
        try:
            outcome['results'] = first.maintain(False, never)
        except BaseException as exc:      # noqa: BLE001 - handed to the test's thread
            outcome['error'] = exc

    thread = threading.Thread(target=work, name='runner-01-datacache-first', daemon=True)
    thread.start()
    try:
        world.wait_for('osv-scanner.started')
        calls = len(world.calls())
        assert second.maintain(False, never) == {}                # the lock is taken: it refreshes nothing
        assert len(world.calls()) == calls
    finally:
        (world.control / 'release').touch()
        thread.join(WAIT_SECONDS)
    assert 'error' not in outcome, outcome.get('error')
    assert outcome['results'] == {c: 'updated' for c in datacache.COMPONENTS}
    # What the first made is what the second reads: nothing is due, so it still starts nothing.
    calls = len(world.calls())
    assert second.maintain(False, never) == {} and len(world.calls()) == calls
    assert all(second.component_ready(c) for c in datacache.COMPONENTS)


def test_one_cache_object_never_refreshes_twice_at_once(world):
    cache = world.cache()
    world.flag('hang')
    outcome = {}
    thread = threading.Thread(target=lambda: outcome.update(results=cache.maintain(False, never)),
                              name='runner-01-datacache-one', daemon=True)
    thread.start()
    try:
        world.wait_for('osv-scanner.started')
        assert cache.refreshing() and cache.maintain(False, never) == {}
        assert len(cache.running_pids()) == 1 and len(world.calls()) == 1
    finally:
        (world.control / 'release').touch()
        thread.join(WAIT_SECONDS)
    assert outcome['results'] == {c: 'updated' for c in datacache.COMPONENTS}
    assert not cache.refreshing() and cache.running_pids() == set()


def test_a_replica_that_waited_for_the_lock_does_not_download_what_the_other_just_made(world):
    first, second = world.cache(), world.cache()
    first.maintain(False, never)
    calls = len(world.calls())
    # `second` decided before `first` finished (its list of due components is old); under the lock it asks again.
    results = second._refresh(list(datacache.COMPONENTS), never)
    assert results == {} and len(world.calls()) == calls


def test_with_the_updaters_status_file_the_runner_writes_nothing(world):
    cache = world.cache()
    (world.data / '.state').mkdir()
    (world.data / '.state' / 'status.json').write_text('{"schema": 1, "components": {}}')
    assert cache.external_writer()
    assert cache.maintain(False, never) == {}
    assert world.calls() == [] and sorted(os.listdir(world.data)) == ['.state']


def test_a_status_file_that_appears_while_the_runner_waits_for_the_lock_stops_it(world, monkeypatch):
    cache = world.cache()
    original = SDU.VolumeLock.acquire

    def acquire_then_the_updater_arrives(self):
        taken = original(self)
        (world.data / '.state' / 'status.json').write_text('{"schema": 1, "components": {}}')
        return taken

    monkeypatch.setattr(SDU.VolumeLock, 'acquire', acquire_then_the_updater_arrives)
    assert cache.maintain(False, never) == {}
    assert world.calls() == []


@pytest.mark.parametrize('feed_mode', [True, None])
def test_in_feed_mode_or_with_no_word_from_the_dashboard_nothing_is_started(world, feed_mode):
    cache = world.cache()
    assert cache.maintain(feed_mode, never) == {}
    assert world.calls() == [] and os.listdir(world.data) == []


# -- what is announced and what is bound ---------------------------------------------------------------------------------

def _executor(world, mode='cache', **extra):
    runner = SimpleNamespace(url='https://runner-view.example/', tls_ca_file=None,
                             output_limit_bytes=protocol.TRACE_STAGE_MAX_BYTES)
    options = {'workspace_dir': str(world.root / 'workspace'), 'tmp_dir': str(world.root / 'tmp'),
               'commands_dir': str(world.root / 'commands'), 'data_dir': str(world.data), 'scanner_data': mode,
               'credential_roots': [str(world.root / 'secrets')], 'wipe_unmounted_work_dirs': True,
               'harden_process': False, **extra}
    return in_process.InProcessExecutor(
        options, runner, identity=in_process.OwnUser(),
        base_environ={'PATH': str(world.bin), 'LANG': 'C.UTF-8', 'TRIVY_VERSION': '0.77.0', 'GRYPE_VERSION': '0.122.1',
                      'OSV_SCANNER_VERSION': '2.6.0'})


DATA_SCANNERS = {'Trivy', 'Trivy Image', 'OSV-Scanner', 'Grype'}


def test_a_cache_runner_announces_a_scanner_only_once_its_data_is_complete(world):
    executor = _executor(world)
    features = executor.features()
    assert features['scanner_data'] == 'cache'
    assert set(features['scanners']) == {'Semgrep', 'Gitleaks', 'Syft'}        # nothing that keeps a database yet
    fill_cache(world.data, ['trivy-db'])
    assert DATA_SCANNERS.isdisjoint(_executor(world).features()['scanners'])    # Trivy reads two databases
    fill_cache(world.data, ['trivy-java-db'])
    assert set(_executor(world).features()['scanners']) == {'Semgrep', 'Gitleaks', 'Syft', 'Trivy', 'Trivy Image'}
    fill_cache(world.data, ['osv', 'grype'])
    announced = set(_executor(world).features()['scanners'])
    assert announced == {'Semgrep', 'Gitleaks', 'Syft'} | DATA_SCANNERS         # Grype and OSV-Scanner are back
    assert 'Dependency-Check' not in announced


def test_data_that_is_damaged_or_gone_is_no_longer_announced(world):
    fill_cache(world.data)
    cache = world.cache()
    assert cache.scanner_ready('Trivy') and cache.scanner_ready('Grype')
    live = world.data / 'gen' / 'grype' / world.link('grype').rsplit('/', 1)[1]
    (live / '6' / 'vulnerability.db').write_text('truncated')                 # another size than `.complete` says
    assert not cache.component_ready('grype') and not cache.scanner_ready('Grype') and cache.scanner_ready('Trivy')
    (world.data / 'gen' / 'osv' / world.link('osv').rsplit('/', 1)[1] / '.complete').unlink()
    assert not cache.component_ready('osv')
    os.remove(world.data / 'trivy' / 'java-db')                                # the link
    assert not cache.scanner_ready('Trivy') and not cache.scanner_ready('Trivy Image')
    announced = set(_executor(world).features()['scanners'])
    assert DATA_SCANNERS.isdisjoint(announced) and 'Semgrep' in announced


def test_with_the_updaters_status_file_the_runner_announces_volume_not_cache(world):
    fill_cache(world.data)
    assert _executor(world).features()['scanner_data'] == 'cache'
    (world.data / '.state' / 'status.json').write_text('{"schema": 1, "components": {}}')
    features = _executor(world).features()
    assert features['scanner_data'] == 'volume'
    # The volume table applies (design 7.1): the dashboard refuses Grype with a volume, and OSV-Scanner has no place.
    assert set(features['scanners']) == {'Semgrep', 'Gitleaks', 'Syft', 'Trivy', 'Trivy Image'}
    # And the idle work writes nothing, whatever the mode it was configured in.
    _executor(world).maintain(False, never)
    assert world.calls() == []


def test_the_executors_idle_work_is_the_caches_and_only_in_cache_mode(world):
    _executor(world, 'none').maintain(False, never)
    _executor(world, 'volume').maintain(False, never)
    assert world.calls() == []
    _executor(world).maintain(True, never)
    assert world.calls() == []                                                # feed mode: not a request
    _executor(world).maintain(False, never)
    assert {call['tool'] for call in world.calls()} == {'trivy', 'grype', 'osv-scanner'}


def _bound_job(world, *mounts):
    work, tmp = str(world.root / 'workspace'), str(world.root / 'tmp')
    step = {'name': 'scanner-x', 'command': 'run-scanner', 'image': 'runner',
            'args': ['--scanner', 'Trivy', '--', 'fs', f'{work}/src'], 'env': {}, 'working_dir': f'{work}/src',
            'credentials': [], 'mounts': [{'volume': 'scanner-db', 'path': f'{tmp}/{name}', 'sub_path': sub_path,
                                           'read_only': True} for name, sub_path in mounts]}
    return {'id': 7, 'token': 'mscan_7_x', 'attempt': 1, 'contract': protocol.CONTRACT,
            'job_info': {'kind': 'repository', 'project_id': 1, 'environment_id': 1},
            'runner_info': {'timeout': 600, 'trace_update_interval': 3, 'keepalive': 30},
            'steps': [step], 'credentials': [],
            'volumes': [{'name': 'workspace', 'type': 'scratch'}, {'name': 'tmp', 'type': 'scratch'},
                        {'name': 'scanner-db', 'type': 'provided', 'read_only': True,
                         'source': {'kind': 'pvc', 'name': 'runner-data'}}],
            'files': [], 'images': {'zap': None, 'build': None}}


CACHE_BINDINGS = (('trivy-cache/db', 'trivy/db'), ('trivy-cache/java-db', 'trivy/java-db'), ('osv-db', 'osv'),
                  ('grype-db', 'grype'))


def test_a_cache_runner_binds_the_data_it_holds_complete_and_refuses_the_rest(world):
    executor = _executor(world)
    job = _bound_job(world, *CACHE_BINDINGS)
    with pytest.raises(Refusal):
        executor.admit(job)                                                    # no data at all: no scan starts
    fill_cache(world.data, ['trivy-db', 'trivy-java-db', 'osv'])
    with pytest.raises(Refusal):
        executor.admit(job)                                                    # Grype's data is still missing
    fill_cache(world.data, ['grype'])
    executor.admit(job)
    [step], _credentials, _files = executor._plan(job)
    # Each binding is the live generation's own directory, not the `current` link: a refresh that switches the link
    # while the scan runs does not change what the scan reads.
    generations = [executor.cache.resolve(datacache.SUB_PATH_COMPONENTS[sub_path]) for _name, sub_path in CACHE_BINDINGS]
    assert all(generation and generation.startswith(str(world.data / 'gen')) for generation in generations)
    assert [target for _where, target in step.links] == generations
    assert all(where.startswith(str(world.root / 'tmp')) for where, _target in step.links)


@pytest.mark.parametrize('sub_path', ['depcheck', 'maven'])
def test_a_cache_runner_holds_no_dependency_check_or_maven_data(world, sub_path):
    fill_cache(world.data)
    with pytest.raises(Refusal):
        _executor(world).admit(_bound_job(world, ('x', sub_path)))


def test_the_other_modes_bind_what_they_did_before(world):
    fill_cache(world.data)
    _executor(world, 'volume').admit(_bound_job(world, ('trivy-cache/db', 'trivy/db'), ('osv-db', 'osv')))
    with pytest.raises(Refusal):
        _executor(world, 'volume').admit(_bound_job(world, ('grype-db', 'grype')))   # `grype` is a cache sub-path
    with pytest.raises(Refusal):
        _executor(world, 'none').admit(_bound_job(world, ('trivy-cache/db', 'trivy/db')))
    # A volume is not checked for `.complete` (a hand-filled one has none): today's rule.
    empty = world.root / 'empty'
    empty.mkdir()
    world.data = empty
    _executor(world, 'volume').admit(_bound_job(world, ('osv-db', 'osv')))


# -- the loop: the refresh runs beside it, in a thread of its own --------------------------------------------------------------

# -- the scanners whose data the cache keeps (`data_scanners`, SCAN_RUNNER_DATA_SCANNERS) ----------------------------------

def _tools(world):
    """The names of the download commands the fake binaries saw, in order (a Grype refresh is two commands)."""
    return [call['tool'] for call in world.calls()]


def test_with_no_choice_the_cache_keeps_all_four_components_in_the_designs_order(world):
    assert world.cache().components == datacache.COMPONENTS == ('osv', 'trivy-db', 'trivy-java-db', 'grype')
    executor = _executor(world)
    assert executor.data_scanners is None and executor.cache.components == datacache.COMPONENTS
    assert executor.cache.maintain(False, never) == {c: 'updated' for c in datacache.COMPONENTS}
    assert _tools(world) == ['osv-scanner', 'trivy', 'trivy', 'grype', 'grype']


def test_a_choice_limits_what_is_downloaded_and_the_order_is_the_one_named(world):
    executor = _executor(world, data_scanners='Grype, trivy')
    assert executor.data_scanners == ('Grype', 'Trivy')                 # the application's spelling, case ignored
    assert executor.cache.components == ('grype', 'trivy-db', 'trivy-java-db')
    assert list(executor.cache.due_components(False)) == ['grype', 'trivy-db', 'trivy-java-db']
    results = executor.cache.maintain(False, never)
    assert list(results) == ['grype', 'trivy-db', 'trivy-java-db']
    assert set(results.values()) == {'updated'}
    assert _tools(world) == ['grype', 'grype', 'trivy', 'trivy']        # no osv-scanner, and Grype first
    assert not os.path.lexists(world.data / 'osv') and world.generations('osv') == []
    record = json.loads((world.data / '.state' / 'cache.json').read_text())
    assert set(record['components']) == {'grype', 'trivy-db', 'trivy-java-db'}
    assert list(_executor(world, data_scanners=['Trivy', 'OSV-Scanner']).cache.components) == [
        'trivy-db', 'trivy-java-db', 'osv']                             # a list in config.toml is the same
    assert datacache.components_for(('Trivy', 'Trivy Image', 'Grype')) == ('trivy-db', 'trivy-java-db', 'grype')
    world.assert_no_stage()


def test_a_component_out_of_scope_is_not_waited_for_reported_or_pruned_and_its_data_stays(world):
    # Three generations of Grype's data, made a day apart, that a full cache would prune to two.
    for hours in (-70, -60, -50):
        world.offset = timedelta(hours=hours)
        fill_cache(world.data, ['grype'])
    world.offset = timedelta(0)
    before = (world.link('grype'), world.generations('grype'))
    assert len(before[1]) == 3
    executor = _executor(world, data_scanners='Trivy')
    assert executor.cache.maintain(False, never) == {'trivy-db': 'updated', 'trivy-java-db': 'updated'}
    assert (world.link('grype'), world.generations('grype')) == before   # untouched: no deletion, no new generation
    assert 'grype' not in json.loads((world.data / '.state' / 'cache.json').read_text())['components']
    # The control: with every component in scope the same data is refreshed and pruned.
    full = world.cache()
    assert full.maintain(False, never)['grype'] == 'updated'
    assert len(world.generations('grype')) == 2


def test_a_scanner_that_keeps_no_database_maps_to_no_component(world):
    assert datacache.components_for(('Semgrep', 'Gitleaks')) == ()
    assert datacache.components_for(('Semgrep', 'Trivy', 'Gitleaks')) == ('trivy-db', 'trivy-java-db')
    executor = _executor(world, data_scanners='Semgrep,Gitleaks')
    assert executor.data_scanners == ('Semgrep', 'Gitleaks') and executor.cache.components == ()
    assert executor.maintenance_due(False) is False
    assert executor.cache.maintain(False, never) == {} and world.calls() == []
    features = executor.features()
    assert set(features['scanners']) == {'Semgrep', 'Gitleaks', 'Syft'}
    assert protocol.FEATURE_SCANNER_DATA_UPDATED not in features
    assert world.cache(components=()).due_components(False) == []


def test_what_is_announced_leaves_out_a_scanner_and_its_dates_when_its_data_is_out_of_scope(world):
    fill_cache(world.data)                                                # all four components are on disk and complete
    assert set(_executor(world).features()['scanners']) == {'Semgrep', 'Gitleaks', 'Syft'} | DATA_SCANNERS
    executor = _executor(world, data_scanners='Trivy,Semgrep,Gitleaks')
    features = executor.features()
    assert set(features['scanners']) == {'Semgrep', 'Gitleaks', 'Syft', 'Trivy', 'Trivy Image'}
    assert set(features[protocol.FEATURE_SCANNER_DATA_UPDATED]) == {'trivy-db', 'trivy-java-db'}
    assert set(executor.cache.generation_dates()) == {'trivy-db', 'trivy-java-db'}
    # One rule: a scanner whose data is out of scope is not ready, and its data is not read, whatever is on disk.
    assert not executor.cache.scanner_ready('Grype') and not executor.cache.scanner_ready('OSV-Scanner')
    assert executor.cache.resolve('grype') is None and executor.cache.resolve('osv') is None
    assert executor.cache.scanner_ready('Trivy') and executor.cache.scanner_ready('Semgrep')
    # A job that binds Grype's data is refused (it would not be leased: the scanner is not announced).
    with pytest.raises(Refusal):
        executor.admit(_bound_job(world, ('grype-db', 'grype')))
    executor.admit(_bound_job(world, ('trivy-cache/db', 'trivy/db'), ('trivy-cache/java-db', 'trivy/java-db')))
    # `volume` and `none` mode do not use the choice.
    assert set(_executor(world, 'volume', data_scanners='Trivy').features()['scanners']) == {
        'Semgrep', 'Gitleaks', 'Syft', 'Trivy', 'Trivy Image'}


@pytest.mark.parametrize('value', ['Trivvy', 'Trivy,Nope', 'Grype;Trivy', '', ' ', ',', ' , ', [], ['Trivy', 3], 3, None])
def test_an_unknown_name_or_an_empty_choice_stops_the_runner_and_the_message_names_the_allowed_values(world, value):
    with pytest.raises(AGENT['config'].ConfigError) as refused:
        _executor(world, data_scanners=value)
    message = str(refused.value)
    assert message.startswith('data_scanners') and 'Allowed:' in message
    for name in ('Trivy', 'Trivy Image', 'Semgrep', 'OSV-Scanner', 'Syft', 'Gitleaks', 'Grype', 'Dependency-Check', 'ZAP'):
        assert name in message


@pytest.mark.parametrize('environ, expected', [
    ({}, {}),
    ({'SCAN_RUNNER_DATA_SCANNERS': ''}, {}),                                      # Compose's empty default: not set
    ({'SCAN_RUNNER_DATA_SCANNERS': '  '}, {}),
    ({'SCAN_RUNNER_DATA_SCANNERS': ' Trivy, Semgrep ,Gitleaks '}, {'data_scanners': 'Trivy, Semgrep ,Gitleaks'}),
    ({'SCAN_RUNNER_DATA_SCANNERS': ','}, {'data_scanners': ','}),                 # the executor refuses it at start
])
def test_the_choice_comes_from_the_compose_variable(tmp_path, environ, expected):
    config = AGENT['config']
    token = tmp_path / 'token'
    token.write_text(protocol.RUNNER_TOKEN_PREFIX + 'a' * 40 + '\n')
    loaded = config.load_environment(dict({'SCAN_RUNNER_URL': 'https://dash.example',
                                           'SCAN_RUNNER_TOKEN_FILE': str(token),
                                           'SCAN_RUNNER_EXECUTOR': 'in-process'}, **environ))
    assert {k: v for k, v in loaded.executor_options.items() if k == 'data_scanners'} == expected


class Maintaining(InMemoryExecutor):
    """An executor with idle work that is due while the dashboard says `feed_mode` is off (as the real one), which hangs
    until `release` is set or it is asked to stop (`should_stop`), and records what the loop did with it."""

    def __init__(self, hang=True, polls=(), scanners=('Semgrep',), obeys_stop=True):
        super().__init__(polls=polls)
        self.hang = hang
        self.obeys_stop = obeys_stop
        self.entered = threading.Event()
        self.release = threading.Event()
        self.finished = threading.Event()
        self.stopped_when_asked = threading.Event()
        self.guard = threading.Lock()
        self.running = 0
        self.most_at_once = 0
        self.started = []            # the feed mode each refresh was started with
        self.scanners = list(scanners)

    def features(self):
        return dict(super().features(), scanners={name: '1.0' for name in self.scanners})

    def maintenance_due(self, feed_mode):
        return feed_mode is False

    def maintain(self, feed_mode, should_stop):
        with self.guard:
            self.running += 1
            self.most_at_once = max(self.most_at_once, self.running)
            self.started.append(feed_mode)
        self.entered.set()
        try:
            while self.hang and not self.release.is_set():
                if self.obeys_stop and should_stop():
                    self.stopped_when_asked.set()
                    time.sleep(0.05)             # the work of ending: the loop must wait for it on the way out
                    return
                time.sleep(0.01)
        finally:
            with self.guard:
                self.running -= 1
            self.finished.set()


@pytest.fixture
def dashboard():
    fake = FakeDashboard()
    try:
        yield fake
    finally:
        fake.close()


@pytest.fixture
def agents():
    """Every agent a test makes: at the end its refresh thread is released and joined, whatever the test did."""
    made = []
    yield made
    for agent in made:
        agent.executor.release.set()
        thread = agent._refresh_thread
        if thread is not None:
            thread.join(WAIT_SECONDS)


def _agent(dashboard, agents, executor, **overrides):
    agent = make_agent(dashboard, executor, FakeTime(), **overrides)
    agents.append(agent)
    return agent


def _wait(event):
    assert event.wait(WAIT_SECONDS), 'the refresh did not get there'


def _until(condition):
    deadline = time.monotonic() + WAIT_SECONDS
    while not condition():
        assert time.monotonic() < deadline, 'it did not happen'
        time.sleep(0.01)


def _requests(dashboard):
    return dashboard.calls('POST', protocol.PATH_REQUEST_JOB)


def _announced(call):
    return sorted(call.json()['info']['features']['scanners'])


def test_a_hanging_refresh_does_not_delay_the_job_requests(dashboard, agents):
    executor = Maintaining()
    agent = _agent(dashboard, agents, executor)
    assert agent.verify() is not None
    for _ in range(6):
        assert agent.run_once().kind == 'idle'
    _wait(executor.entered)
    assert len(_requests(dashboard)) == 6                      # asked every round, the refresh still hanging
    assert executor.started == [False] and not executor.finished.is_set()
    assert agent._refresh_thread.is_alive()


def test_there_is_never_a_second_refresh_while_one_runs(dashboard, agents):
    executor = Maintaining()
    agent = _agent(dashboard, agents, executor)
    agent.verify()
    for _ in range(4):
        agent.run_once()
        agent._maintain()
    _wait(executor.entered)
    assert executor.started == [False] and executor.most_at_once == 1
    first = agent._refresh_thread
    executor.release.set()
    first.join(WAIT_SECONDS)
    assert not first.is_alive()
    # Done: after the pause it may start again, and still one at a time.
    executor.release.clear()
    agent._clock = lambda: 10 ** 9
    agent.run_once()
    _until(lambda: len(executor.started) == 2)
    for _ in range(3):
        agent.run_once()
        agent._maintain()
    assert len(executor.started) == 2 and executor.most_at_once == 1
    assert agent._refresh_thread is not first


def test_an_ended_refresh_is_not_started_again_at_once(dashboard, agents):
    executor = Maintaining(hang=False)
    agent = _agent(dashboard, agents, executor)
    agent.verify()
    agent.run_once()
    _wait(executor.finished)
    agent._refresh_thread.join(WAIT_SECONDS)
    for _ in range(3):
        agent.run_once()
    assert executor.started == [False]                         # the pause (REFRESH_PAUSE_SECONDS) has not passed


def test_a_job_is_taken_run_and_ended_while_the_refresh_hangs(dashboard, agents):
    executor = Maintaining(polls=[None, None, Status.success()])
    agent = _agent(dashboard, agents, executor)
    agent.verify()
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(201, job_answer()))
    assert agent.run_once().kind == 'job'
    assert executor.calls[:2] == ['admit', 'start'] and executor.calls[-1] == 'cleanup'
    assert dashboard.calls('PUT', '/jobs/4812')[-1].json()['state'] == 'success'
    _wait(executor.entered)
    assert agent._refresh_thread.is_alive() and not executor.finished.is_set()      # the job did not end it
    assert agent.run_once().kind == 'idle'                                          # and the loop goes on asking


def test_the_refresh_is_stopped_by_a_stop_request_and_the_loop_waits_for_it(dashboard, agents):
    executor = Maintaining()
    agent = _agent(dashboard, agents, executor)

    def stop_when_it_hangs():
        _wait(executor.entered)
        agent.handle_signal()

    helper = threading.Thread(target=stop_when_it_hangs, name='runner-01-datacache-stopper', daemon=True)
    helper.start()
    assert agent.run() == loop.EXIT_OK
    helper.join(WAIT_SECONDS)
    # `run` returned only after the refresh was told to stop and had ended (its last act is `finished`).
    assert executor.stopped_when_asked.is_set() and executor.finished.is_set()
    assert agent._refresh_thread is None
    assert executor.started == [False]


def test_a_refresh_that_does_not_stop_is_waited_for_only_a_while(dashboard, agents, caplog):
    executor = Maintaining(obeys_stop=False)
    agent = _agent(dashboard, agents, executor)
    agent.verify()
    agent.run_once()
    _wait(executor.entered)
    agent.handle_signal()
    agent._stop_refresh(timeout=0.2)                           # returns with the refresh still there
    assert agent._refresh_thread.is_alive() and 'did not end' in caplog.text


def test_a_stop_during_a_job_does_not_wait_for_the_refresh_to_cancel_or_report(dashboard, agents):
    holder = {}

    def term(sink, executor):
        holder['agent'].handle_signal(signal.SIGTERM, None)

    executor = Maintaining(polls=[term, None, Status.success()])
    agent = holder['agent'] = _agent(dashboard, agents, executor)
    agent.verify()
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(201, job_answer()))
    assert agent.run_once().kind == 'job'
    assert dashboard.calls('PUT', '/jobs/4812')[-1].json()['state'] == 'success'
    _wait(executor.entered)
    _wait(executor.stopped_when_asked)                         # told to stop by the same signal, in its own thread


def test_the_dashboard_saying_feed_mode_stops_the_refresh_it_started(dashboard, agents):
    executor = Maintaining()
    agent = _agent(dashboard, agents, executor)
    agent.verify()
    agent.run_once()
    _wait(executor.entered)
    assert executor.started == [False] and not executor.stopped_when_asked.is_set()
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(204, None, {protocol.HEADER_FEED_MODE: '1'}))
    agent.run_once()
    assert agent.feed_mode is True and not agent.stop_requested
    _wait(executor.stopped_when_asked)
    agent._refresh_thread.join(WAIT_SECONDS)
    assert executor.finished.is_set()
    agent._clock = lambda: 10 ** 9
    agent.run_once()
    assert executor.started == [False]                         # in feed mode nothing is started again


def test_nothing_is_started_before_the_dashboard_has_said_its_feed_mode(dashboard, agents):
    executor = Maintaining()
    agent = _agent(dashboard, agents, executor)
    agent.run_once()                                           # no verify, no answer yet: the mode is unknown
    assert agent.feed_mode is False and executor.started == [] and agent._refresh_thread is None
    agent.run_once()                                           # the first answer said "off": now it may start
    _wait(executor.entered)
    assert executor.started == [False]


def test_a_failing_executor_check_never_stops_the_runner_from_asking(dashboard, agents, caplog):
    class Broken(Maintaining):
        def maintenance_due(self, feed_mode):
            raise RuntimeError('boom')

    agent = _agent(dashboard, agents, Broken())
    assert agent.run_once().kind == 'idle'
    assert len(_requests(dashboard)) == 1 and 'could not say whether' in caplog.text


# -- the real executor and cache under the loop -------------------------------------------------------------------------

def _real_agent(world, dashboard, agents, mode='cache'):
    executor = _executor(world, mode)
    agent = make_agent(dashboard, executor, FakeTime())
    agents.append(agent)
    return agent


@pytest.fixture
def real_agents(world):
    made = []
    yield made
    (world.control / 'release').touch()
    for agent in made:
        thread = agent._refresh_thread
        if thread is not None:
            agent.stop_requested = True
            thread.join(WAIT_SECONDS)


def test_the_first_request_announces_cache_and_no_scanner_that_needs_data(world, dashboard, real_agents):
    agent = _real_agent(world, dashboard, real_agents)
    # Feed mode is not known yet, so nothing is downloaded: this is what the dashboard is told by `verify`.
    assert agent.executor.maintenance_due(None) is False and agent.executor.maintenance_due(True) is False
    assert agent.executor.maintenance_due(False) is True
    agent.verify()
    [first] = dashboard.calls('POST', protocol.PATH_VERIFY)
    features = first.json()['info']['features']
    assert features['scanner_data'] == 'cache'
    assert set(features['scanners']) == {'Semgrep', 'Gitleaks', 'Syft'}
    assert world.calls() == []


def test_scanners_appear_in_what_is_announced_as_their_data_lands(world, dashboard, real_agents):
    agent = _real_agent(world, dashboard, real_agents)
    world.flag('hang-osv-scanner')
    agent.verify()
    agent.run_once()
    world.wait_for('osv-scanner.started')
    agent.run_once()
    world.flag('hang-grype')                                    # trivy-db and trivy-java-db land, then grype holds
    world.unflag('hang-osv-scanner')
    world.wait_for('grype.started')
    agent.run_once()
    world.unflag('hang-grype')
    agent._refresh_thread.join(WAIT_SECONDS)
    assert not agent._refresh_thread.is_alive()
    agent.run_once()
    base_set = ['Gitleaks', 'Semgrep', 'Syft']
    asked = [_announced(call) for call in dashboard.calls('POST', protocol.PATH_REQUEST_JOB)]
    assert asked[0] == base_set and asked[1] == base_set        # osv was still being downloaded: none of the four
    assert asked[2] == sorted(base_set + ['OSV-Scanner', 'Trivy', 'Trivy Image'])    # grype's data not there yet
    assert asked[3] == sorted(base_set + ['Grype', 'OSV-Scanner', 'Trivy', 'Trivy Image'])
    world.assert_no_stage()


def test_the_feed_mode_switching_on_stops_the_real_refresh_and_discards_its_stage(world, dashboard, real_agents):
    agent = _real_agent(world, dashboard, real_agents)
    world.flag('hang-trivy')
    agent.verify()
    agent.run_once()
    world.wait_for('trivy.started')                             # osv is done; the first trivy download hangs
    pid = int((world.control / 'trivy.started').read_text())
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(204, None, {protocol.HEADER_FEED_MODE: '1'}))
    agent.run_once()
    agent._refresh_thread.join(WAIT_SECONDS)
    assert not agent._refresh_thread.is_alive()
    world.assert_no_stage()
    assert not _alive(pid)
    calls = len(world.calls())
    agent._clock = lambda: 10 ** 9
    agent.run_once()
    assert len(world.calls()) == calls and agent.executor.cache.component_ready('osv')    # what landed stays


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return _command_of(pid) != ''                               # a zombie has no command line


class _Sink:
    def __init__(self):
        self.stages = {}

    def stage(self, name, record):
        self.stages[name] = {**self.stages.get(name, {}), **record}

    def log(self, name, lines):
        pass

    def image(self, name, ref):
        pass


@pytest.mark.parametrize('subreaper', [True, False])
def test_the_clean_up_after_a_job_never_signals_or_counts_the_refreshers_processes(world, subreaper):
    """The refresher's download commands run as the runner's own user. With the privilege switch the job's clean-up reaches
    only the scanner user's processes. Here the strict case, `isolation: none` (the same user), with the subreaper set: the
    clean-up takes every child of the runner for a leftover of a job. The refresh's process must still be alive when the
    job has ended and been verified, and must not be counted as one of the job's."""
    unverified = []
    executor = _executor(world)
    executor._on_unverified = lambda: unverified.append(True)
    executor._subreaper = subreaper
    assert executor.identity.isolation == protocol.ISOLATION_NONE
    stop = threading.Event()
    world.flag('hang-osv-scanner')
    refresh = threading.Thread(target=executor.maintain, args=(False, stop.is_set), name='runner-01-datacache-refresh',
                               daemon=True)
    refresh.start()
    try:
        world.wait_for('osv-scanner.started')
        pid = int((world.control / 'osv-scanner.started').read_text())
        assert executor.cache.running_pids() == {pid}
        job = _bound_job(world)
        job['steps'][0]['mounts'] = []
        job['steps'][0]['working_dir'] = str(world.root / 'workspace')
        sink = _Sink()
        handle = executor.start(job, sink)                      # its start-up and its end each verify "no process left"
        deadline = time.monotonic() + WAIT_SECONDS
        while executor.poll(handle).state == base.Status.RUNNING:
            assert time.monotonic() < deadline, 'the job did not end'
            time.sleep(0.02)
        assert executor.poll(handle).state == base.Status.SUCCESS
        executor.cleanup(handle)
        assert not executor.tainted and unverified == []        # the verification by process listing passed
        assert _alive(pid)                                      # and the download command was not touched
        assert pid not in {proc.pid for proc in executor._job_processes(in_process._Job(1, [], {}, None))}
        assert refresh.is_alive() and executor.cache.running_pids() == {pid}
    finally:
        stop.set()
        world.flag('release')
        refresh.join(WAIT_SECONDS)
    assert not refresh.is_alive() and executor.cache.running_pids() == set()
    world.assert_no_stage()


def test_a_job_binds_the_generation_it_resolved_not_the_link(world):
    """A refresh that switches the link in the middle of a scan cannot change what the scan reads: the step's binding is the
    generation directory the link named when the job was planned."""
    fill_cache(world.data)
    executor = _executor(world)
    job = _bound_job(world, *CACHE_BINDINGS)
    [step], _credentials, _files = executor._plan(job)
    before = {where: target for where, target in step.links}
    for where, target in step.links:
        assert not os.path.islink(target) and os.path.dirname(target).startswith(str(world.data / 'gen')), target
    links = {c: world.link(c) for c in datacache.COMPONENTS}
    world.offset = DAY                                          # a refresh now makes new generations and switches links
    assert world.cache().maintain(False, never) == {c: 'updated' for c in datacache.COMPONENTS}
    assert all(world.link(c) != links[c] for c in datacache.COMPONENTS)        # the links moved...
    for where, target in before.items():
        assert os.path.isdir(target)                            # ...the bound generations are still there, unchanged
    [again], _, _ = executor._plan(job)
    assert [t for _w, t in again.links] != [t for _w, t in step.links]     # a job planned now binds the new ones


# -- the dashboard's side: `apply_cache_mode` ---------------------------------------------------------------------------

def _plan_modules():
    """Imported here so that the tests above need no Flask import."""
    import services.k8s_scan_job_service as k8s
    import services.manual_scan_service as ms
    from services import scan_job_plan as plan
    from tests import manual_scan_golden_manifests as golden
    return k8s, ms, plan, golden


def _secret_data(manifest):
    from tests.test_runner_01_plan import _secret_data as plan_secret_data
    return plan_secret_data(manifest)


def _rendered(case):
    k8s, ms, plan, golden = _plan_modules()
    job, tasks, values = golden.cases()[case]
    settings = ms.ManualScanSettings(service=golden._Service(values))
    return plan.render_manifest(job, tasks, settings=settings, clone_username='x-access-token', clone_ca=True)


def _containers(manifest):
    pod = manifest['spec']['template']['spec']
    return {c['name']: c for c in list(pod.get('initContainers') or []) + list(pod.get('containers') or [])}


def _argv(container):
    args = container['args']
    return args[args.index('--') + 1:]


def test_the_cache_reading_of_a_trivy_and_osv_job():
    k8s, ms, plan, golden = _plan_modules()
    manifest = _rendered('mixed/feed-off')
    cached = plan.apply_cache_mode(manifest)
    before, after = _containers(manifest), _containers(cached)
    trivy_before, trivy_after = _argv(before['scanner-trivy']), _argv(after['scanner-trivy'])
    at = trivy_after.index('--cache-dir') + 2
    assert trivy_after[at:at + 2] == ['--skip-db-update', '--skip-java-db-update']
    assert '--offline-scan' not in trivy_after
    assert trivy_after[:at] + trivy_after[at + 2:] == trivy_before         # nothing else of the arguments moved
    assert [(m['mountPath'], m['subPath'], m['readOnly']) for m in after['scanner-trivy']['volumeMounts']
            if m['name'] == 'scanner-db'] == [('/tmp/trivy-cache/db', 'trivy/db', True),
                                               ('/tmp/trivy-cache/java-db', 'trivy/java-db', True)]
    osv_before, osv_after = _argv(before['scanner-osv']), _argv(after['scanner-osv'])
    at = osv_after.index('--output') + 2
    assert osv_after[at] == '--offline' and osv_after[:at] + osv_after[at + 1:] == osv_before
    assert {'name': 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', 'value': plan.CACHE_OSV_PATH} in after['scanner-osv']['env']
    assert [(m['mountPath'], m['subPath']) for m in after['scanner-osv']['volumeMounts']
            if m['name'] == 'scanner-db'] == [('/tmp/osv-db', 'osv')]
    for name in ('checkout', 'scanner-semgrep', 'scanner-syft', 'uploader'):
        assert after[name] == before[name], name                                   # the others are untouched
    assert 'scanner-db' not in [v['name'] for v in manifest['spec']['template']['spec']['volumes']]   # a copy was made
    parts = plan.plan_from_manifest(cached, secret_data=_secret_data(cached))
    [volume] = [v for v in parts['volumes'] if v['name'] == 'scanner-db']
    assert volume == {'name': 'scanner-db', 'type': 'provided', 'read_only': True,
                      'source': {'kind': 'pvc', 'name': plan.CACHE_SOURCE_NAME}}
    mounts = [m for step in parts['steps'] for m in step['mounts'] if isinstance(m, dict) and m['volume'] == 'scanner-db']
    assert {m['sub_path'] for m in mounts} == {'trivy/db', 'trivy/java-db', 'osv'}
    assert all(m['read_only'] and m['path'].startswith('/tmp/') for m in mounts)    # inside the runner's work directory


def test_the_cache_reading_of_a_trivy_image_job_and_a_mirror():
    k8s, ms, plan, golden = _plan_modules()
    cached = plan.apply_cache_mode(_rendered('mixed-with-image/feed-off'))
    for name in ('scanner-trivy', 'scanner-trivy-image'):
        argv = _argv(_containers(cached)[name])
        assert '--skip-db-update' in argv and '--skip-java-db-update' in argv and '--offline-scan' not in argv, name
    # A mirror the job froze is not passed on: with the update skipped nothing is fetched from it.
    job = golden._job({'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': 'mirror.example/trivy-db'})
    task = SimpleNamespace(id=1, scanner='Trivy', scope_paths=[],
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER['Trivy']))
    values = dict(golden.RUNNER_SETTINGS, MANUAL_SCAN_SCANNERS='Trivy')
    manifest = plan.render_manifest(job, [task], settings=ms.ManualScanSettings(service=golden._Service(values)))
    assert '--db-repository' in _argv(_containers(manifest)['scanner-trivy'])
    argv = _argv(_containers(plan.apply_cache_mode(manifest))['scanner-trivy'])
    assert '--db-repository' not in argv and '--java-db-repository' not in argv and 'mirror.example/trivy-db' not in argv
    assert '--skip-db-update' in argv


def test_the_cache_reading_of_a_grype_job_replaces_its_own_database_place():
    k8s, ms, plan, golden = _plan_modules()
    job = golden._job({'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''})
    task = SimpleNamespace(id=1, scanner='Grype', scope_paths=[],
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER['Grype']))
    values = dict(golden.RUNNER_SETTINGS, MANUAL_SCAN_SCANNERS='Grype')
    manifest = plan.render_manifest(job, [task], settings=ms.ManualScanSettings(service=golden._Service(values)))
    before = _containers(manifest)['scanner-grype']
    assert {'name': k8s.GRYPE_DB_VOLUME_NAME, 'mountPath': k8s.GRYPE_DB_PATH} in before['volumeMounts']
    cached = plan.apply_cache_mode(manifest)
    after = _containers(cached)['scanner-grype']
    assert _argv(after) == _argv(before)                                            # Grype's arguments do not change
    assert [m for m in after['volumeMounts'] if m['name'] == k8s.GRYPE_DB_VOLUME_NAME] == []
    assert [(m['mountPath'], m['subPath'], m['readOnly']) for m in after['volumeMounts']
            if m['name'] == 'scanner-db'] == [('/tmp/grype-db', 'grype', True)]
    env = {item['name']: item['value'] for item in after['env']}
    assert env['GRYPE_DB_CACHE_DIR'] == '/tmp/grype-db' and env['GRYPE_DB_AUTO_UPDATE'] == 'false'
    assert env['GRYPE_CHECK_FOR_APP_UPDATE'] == 'false'
    assert [item['name'] for item in after['env']].count('GRYPE_DB_CACHE_DIR') == 1
    names = [v['name'] for v in cached['spec']['template']['spec']['volumes']]
    assert k8s.GRYPE_DB_VOLUME_NAME not in names and 'scanner-db' in names          # no 6 GiB scratch volume any more
    parts = plan.plan_from_manifest(cached, secret_data=_secret_data(cached))
    assert 'grype-db' not in [v['name'] for v in parts['volumes']]


def test_a_job_that_froze_the_volume_is_a_defect_for_the_cache_reading_and_other_runners_keep_todays_arguments():
    k8s, ms, plan, golden = _plan_modules()
    with pytest.raises(plan.PlanError):
        plan.apply_cache_mode(_rendered('mixed/feed-off-volume'))
    for mode in (None, 'none', 'volume', 'sometimes'):
        info = {'features': {'scanner_data': mode}} if mode is not None else {}
        assert plan.runner_scanner_data(info) != 'cache'
    assert plan.runner_scanner_data({'features': {'scanner_data': 'cache'}}) == 'cache'
    assert plan.runner_scanner_data(None) == 'none'
