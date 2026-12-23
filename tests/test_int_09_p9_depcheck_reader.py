"""INT-09 part 9, P9-3 (ii): `run-scanner` reads the Dependency-Check database the updater built.

Plan: internal plan INT-09, P9-3 and the contract in the P9-4 note. A Dependency-Check Job
that runs `--noupdate` (the volume is set, or the feed is on: `k8s_scan_job_service._depcheck_argv`) mounts the volume's
`depcheck/` read-only at `/db/depcheck`. Before the scanner starts, `run-scanner`:

- copies `/db/depcheck/data` to the Job's `--data` directory (`/tmp/depcheck-data`; K5 = 2), without H2's lock and trace files;
- refuses to start Dependency-Check (exit 78, nothing run) when there is no built database (`depcheck no_database`), when
  the database was built by another Dependency-Check version than the image's (`depcheck db_version_mismatch: <built by> !=
  <image>`), or when the copy fails (`depcheck copy_failed: <reason>`), and says so in `db_version` and `error_tail`;
- otherwise records `task.db_version` as `depcheck <NVD data date, UTC> (dc <version>, feed <sequence>)`, which
  `scan_readiness_service` reads.

A Job without `--noupdate` (feed off, no volume) is untouched: no copy, no `db_version`. No Dependency-Check, no network and
no database is used here: the scanner process is replaced by a recorder.
"""
import errno
import importlib.util
import json
import os
import re
import shutil
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = Path(__file__).resolve().parent.parent


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_depcheck_reader', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()
AS_OF = '2026-10-09T22:00:06Z'


@pytest.fixture(autouse=True)
def _image(monkeypatch):
    monkeypatch.setenv('DEPENDENCY_CHECK_VERSION', '12.2.2')


def _volume(tmp_path, *, dc_version='12.2.2', sequence=7, database=True, state=True):
    """`<tmp>/db/depcheck` as the updater leaves it, and the Job's own data directory (not yet there)."""
    source = tmp_path / 'db' / 'depcheck'
    data = source / 'data'
    data.mkdir(parents=True)
    if database:
        (data / 'odc.mv.db').write_bytes(b'h2 database')
    (data / 'jsrepository.json').write_text('{}')
    (data / 'odc.mv.trace.db').write_text('trace')
    (data / 'odc.lock.db').write_text('lock')
    if state:
        (data / 'updated.json').write_text(json.dumps({'schema': 1, 'dc_version': dc_version, 'nvd_as_of': AS_OF,
                                                       'feed_sequence': sequence}))
    return source, tmp_path / 'tmp' / 'depcheck-data'


def _argv(target, *, offline=True):
    argv = ['--format', 'JSON', '--out', '/tmp/report.json', '--data', str(target)]
    return argv + (['--noupdate', '--disableCentral'] if offline else []) + ['--scan', '/workspace/source']


def test_a_built_database_is_copied_without_the_lock_and_trace_files_and_the_scan_may_start(tmp_path):
    source, target = _volume(tmp_path)
    assert runner.depcheck_prepare(_argv(target), os.environ, source=str(source)) is None
    assert sorted(path.name for path in target.iterdir()) == ['jsrepository.json', 'odc.mv.db', 'updated.json']
    assert (target / 'odc.mv.db').read_bytes() == b'h2 database'
    assert (source / 'data' / 'odc.lock.db').exists()               # the volume itself is not touched


def test_db_version_is_the_format_the_readiness_panel_reads(tmp_path):
    from services import scan_readiness_service as readiness
    source, target = _volume(tmp_path)
    runner.depcheck_prepare(_argv(target), os.environ, source=str(source))
    version = runner.scanner_db_version('Dependency-Check', _argv(target), os.environ)
    assert version == 'depcheck 2026-10-09T22:00:06 (dc 12.2.2, feed 7)'
    assert len(version) <= 100
    assert readiness._depcheck_date_of(version).strftime('%Y-%m-%dT%H:%M:%S') == '2026-10-09T22:00:06'
    assert readiness._DEPCHECK_REFUSED.match(version) is None
    for refusal in ('depcheck db_version_mismatch: 12.1.0 != 12.2.2', 'depcheck no_database'):
        assert readiness._DEPCHECK_REFUSED.match(refusal) and readiness._depcheck_date_of(refusal) is None


def test_a_feed_sequence_the_state_does_not_have_is_a_dash(tmp_path):
    source, target = _volume(tmp_path, sequence=None)
    runner.depcheck_prepare(_argv(target), os.environ, source=str(source))
    assert runner.scanner_db_version('Dependency-Check', _argv(target), os.environ).endswith('(dc 12.2.2, feed -)')


def test_a_database_built_by_another_version_is_not_started_and_not_copied(tmp_path):
    source, target = _volume(tmp_path, dc_version='12.1.0')
    version, message = runner.depcheck_prepare(_argv(target), os.environ, source=str(source))
    assert version == 'depcheck db_version_mismatch: 12.1.0 != 12.2.2'
    assert '12.1.0' in message and '12.2.2' in message and 'depcheck-update' in message
    assert not target.exists()


def test_the_image_version_defaults_to_the_one_the_updater_is_pinned_to(tmp_path, monkeypatch):
    monkeypatch.delenv('DEPENDENCY_CHECK_VERSION')
    source, target = _volume(tmp_path)
    assert runner.depcheck_prepare(_argv(target), os.environ, source=str(source)) is None
    source, target = _volume(tmp_path / 'other', dc_version='12.3.0')
    assert runner.depcheck_prepare(_argv(target), os.environ, source=str(source))[0].startswith('depcheck db_version_mismatch')


@pytest.mark.parametrize('damage', ['no state file', 'no database file', 'no data directory', 'state is not json',
                                    'state is a list', 'no --data'])
def test_no_database_means_no_scan(tmp_path, damage):
    source, target = _volume(tmp_path, state=damage != 'no state file', database=damage != 'no database file')
    argv = _argv(target)
    if damage == 'no data directory':
        shutil.rmtree(source / 'data')
    elif damage == 'state is not json':
        (source / 'data' / 'updated.json').write_text('{')
    elif damage == 'state is a list':
        (source / 'data' / 'updated.json').write_text('[]')
    elif damage == 'no --data':
        argv = ['--noupdate', '--scan', '/workspace/source']
    version, message = runner.depcheck_prepare(argv, os.environ, source=str(source))
    assert version == 'depcheck no_database'
    assert 'database' in message
    assert not target.exists()


def test_a_copy_that_does_not_fit_is_a_refusal_with_its_reason(tmp_path):
    source, target = _volume(tmp_path)
    with mock.patch.object(runner.shutil, 'copytree', side_effect=OSError(errno.ENOSPC, 'No space left on device')):
        version, message = runner.depcheck_prepare(_argv(target), os.environ, source=str(source))
    assert version == 'depcheck copy_failed: No space left on device'
    assert 'No space left on device' in message and 'MANUAL_SCAN_TMP_SIZE_LIMIT' in message


def test_a_leftover_target_is_replaced_not_merged(tmp_path):
    source, target = _volume(tmp_path)
    target.mkdir(parents=True)
    (target / 'stale.db').write_text('old')
    assert runner.depcheck_prepare(_argv(target), os.environ, source=str(source)) is None
    assert not (target / 'stale.db').exists() and (target / 'odc.mv.db').exists()


# -- run-scanner end to end, with the scanner replaced by a recorder -------------------------------------------------

def _run(tmp_path, scanner_argv, *, source=None, started=None):
    started = [] if started is None else started

    def fake_process(argv):
        data = runner._flag_value(argv, '--data')
        started.append({'argv': argv, 'data_existed': bool(data) and os.path.isfile(os.path.join(data, 'odc.mv.db'))})
        return 0, b''

    out = tmp_path / 'out'
    argv = ['--scanner', 'Dependency-Check', '--report-kind', 'dependency-check-json', '--report', str(out / 'report.json'),
            '--exit-file', str(out / 'exit'), '--meta-file', str(out / 'meta.json'), '--attempt', '1', '--', *scanner_argv]
    with mock.patch.object(runner, 'run_scanner_process', fake_process), \
            mock.patch.object(runner, 'DEPCHECK_VOLUME_PATH', str(source or tmp_path / 'absent')):
        assert runner.run_scanner(argv) == 0
    return (int((out / 'exit').read_text()), json.loads((out / 'meta.json').read_text()), started)


def test_run_scanner_copies_the_database_then_starts_dependency_check_and_records_the_date(tmp_path):
    source, target = _volume(tmp_path)
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == 0 and len(started) == 1 and started[0]['data_existed'], 'the copy is there before the scanner starts'
    assert meta['db_version'] == 'depcheck 2026-10-09T22:00:06 (dc 12.2.2, feed 7)'
    assert 'error_tail' not in meta and meta['scanner'] == 'Dependency-Check'


def test_run_scanner_does_not_start_dependency_check_for_a_missing_or_foreign_database(tmp_path):
    source, target = _volume(tmp_path, dc_version='12.1.0')
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == runner.DEPCHECK_NOT_STARTED == 78 and started == []
    assert meta['db_version'] == 'depcheck db_version_mismatch: 12.1.0 != 12.2.2'
    assert '12.1.0' in meta['error_tail'] and meta['exit_code'] == 78
    code, meta, started = _run(tmp_path / 'second', _argv(tmp_path / 'second' / 'tmp' / 'depcheck-data'), source=None)
    assert code == 78 and started == [] and meta['db_version'] == 'depcheck no_database'
    assert 'no Dependency-Check database' in meta['error_tail']


def test_a_job_without_noupdate_is_what_it_always_was(tmp_path):
    """Feed off and no volume: no copy, no reader, no db_version, and /db is never looked at."""
    source, target = _volume(tmp_path, dc_version='12.1.0')              # would be refused if it were read
    code, meta, started = _run(tmp_path, _argv(target, offline=False), source=source)
    assert code == 0 and len(started) == 1 and not started[0]['data_existed'] and not target.exists()
    assert 'db_version' not in meta


def test_the_paths_are_the_ones_the_job_builder_uses():
    from services import k8s_scan_job_service as jobs
    assert runner.DEPCHECK_VOLUME_PATH == jobs.DEPCHECK_DB_PATH
    assert jobs.DEPCHECK_DATA_PATH == '/tmp/depcheck-data'
    job = types.SimpleNamespace(config_snapshot={'feed_mode': True})
    argv = jobs.scanner_argv('Dependency-Check', report_path='/tmp/r.json', scope_paths=[], job=job)
    assert runner._flag_value(argv, '--data') == jobs.DEPCHECK_DATA_PATH and '--noupdate' in argv


def test_the_reader_only_acts_for_dependency_check_with_noupdate():
    assert re.search(r"args\.scanner == 'Dependency-Check' and '--noupdate' in scanner_argv",
                     (ROOT / 'scan-runner' / 'runner.py').read_text())
    assert runner.scanner_db_version('Dependency-Check', ['--scan', 'x'], os.environ) is None
