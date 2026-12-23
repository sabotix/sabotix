"""Manual Scan 07, part 07-3: `run-scanner` reads the build sandbox's `/build/resolve.json` for Dependency-Check.

Plan: internal plan MANUAL-SCAN-07, sections 1.7 and 6 (07-3). The build sandbox (an init container of the
same Job) writes `/build/resolve.json`; `scanner-depcheck` mounts `/build` read-only. Before Dependency-Check starts:

- no file (a Job without the sandbox): nothing changes, byte for byte, including the task meta;
- every module resolved, or some: Dependency-Check runs and the task meta gets `build_resolution_summary`
  (`resolved`, `failed`);
- no module resolved, or none listed: Dependency-Check does not start, exit 79 (`BUILD_UNRESOLVED`), the reason is
  `error_tail`;
- a file that does not parse, does not match the schema, is too large or is not a regular file: the same as no module
  resolved (fail closed), with its own text.

The scanner process is replaced by a recorder; no Dependency-Check, network or database is used.
"""
import importlib.util
import json
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = Path(__file__).resolve().parent.parent


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_ms07_reader', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()
AS_OF = '2026-10-09T22:00:06Z'


@pytest.fixture(autouse=True)
def _image(monkeypatch):
    monkeypatch.setenv('DEPENDENCY_CHECK_VERSION', '12.2.2')


def _module(path='backend', status='resolved', **extra):
    row = {'path': path, 'tool': 'maven', 'status': status, 'artifacts': 12, 'duration_s': 4.5, 'reason': None,
           'foreign_hosts': []}
    row.update(extra)
    return row


def _document(*modules, **extra):
    document = {'schema': 1, 'tool_versions': {'maven': '3.9.9', 'gradle': '8.10', 'java': '17.0.12'},
                'mirror_host': 'nexus.example.internal', 'registry_profile': 'nexus-maven', 'modules': list(modules),
                'started_at': '2026-10-10T08:00:00Z', 'finished_at': '2026-10-10T08:01:00Z', 'wrapper_versions': {}}
    document.update(extra)
    return document


def _write(tmp_path, document):
    path = tmp_path / 'build' / 'resolve.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(document if isinstance(document, str) else json.dumps(document))
    return path


def _volume(tmp_path, *, dc_version='12.2.2'):
    source = tmp_path / 'db' / 'depcheck'
    data = source / 'data'
    data.mkdir(parents=True)
    (data / 'odc.mv.db').write_bytes(b'h2 database')
    (data / 'updated.json').write_text(json.dumps({'schema': 1, 'dc_version': dc_version, 'nvd_as_of': AS_OF,
                                                   'feed_sequence': 7}))
    return source, tmp_path / 'tmp' / 'depcheck-data'


def _argv(target, *, offline=True):
    argv = ['--format', 'JSON', '--out', '/tmp/report.json']
    if target is not None:
        argv += ['--data', str(target)]
    return argv + (['--noupdate', '--disableCentral'] if offline else []) + ['--scan', '/workspace/src', '--scan', '/build/deps']


def _run(tmp_path, scanner_argv, *, resolve=None, source=None, scanner='Dependency-Check'):
    """run-scanner with the scanner replaced by a recorder; `resolve` is where this Job's /build/resolve.json is."""
    started = []

    def fake_process(argv):
        started.append(argv)
        return 0, b''

    out = tmp_path / 'out'
    argv = ['--scanner', scanner, '--report-kind', 'dependency-check-json', '--report', str(out / 'report.json'),
            '--exit-file', str(out / 'exit'), '--meta-file', str(out / 'meta.json'), '--attempt', '1', '--', *scanner_argv]
    with mock.patch.object(runner, 'run_scanner_process', fake_process), \
            mock.patch.object(runner, 'DEPCHECK_VOLUME_PATH', str(source or tmp_path / 'absent')), \
            mock.patch.object(runner, 'BUILD_RESOLVE_PATH', str(resolve or tmp_path / 'build' / 'resolve.json')):
        assert runner.run_scanner(argv) == 0
    return int((out / 'exit').read_text()), json.loads((out / 'meta.json').read_text()), started


def test_the_contract_values_are_the_plans():
    assert runner.BUILD_RESOLVE_PATH == '/build/resolve.json'
    assert runner.BUILD_UNRESOLVED == 79 and runner.DEPCHECK_NOT_STARTED == 78


# -- no file: an older Job, nothing changes --------------------------------------------------------------------------

@pytest.mark.parametrize('offline', [True, False])
def test_no_file_is_what_it_always_was(tmp_path, offline):
    source, target = _volume(tmp_path)
    code, meta, started = _run(tmp_path, _argv(target if offline else None, offline=offline), source=source)
    assert code == 0 and len(started) == 1
    assert 'build_resolution_summary' not in meta and 'error_tail' not in meta
    assert set(meta) == ({'scanner', 'report_kind', 'attempt', 'exit_code', 'duration_seconds', 'scanner_version',
                          'db_version'} if offline else
                         {'scanner', 'report_kind', 'attempt', 'exit_code', 'duration_seconds', 'scanner_version'})


def test_build_resolution_is_none_without_a_file(tmp_path):
    assert runner.build_resolution(str(tmp_path / 'build' / 'resolve.json')) is None


# -- resolved and partly resolved ------------------------------------------------------------------------------------

def test_every_module_resolved_starts_dependency_check_and_records_the_summary(tmp_path):
    _write(tmp_path, _document(_module('a'), _module('b', tool='gradle')))
    source, target = _volume(tmp_path)
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == 0 and len(started) == 1
    assert meta['build_resolution_summary'] == {'resolved': 2, 'failed': 0}
    assert meta['db_version'].startswith('depcheck 2026-10-09T22:00:06') and 'error_tail' not in meta


@pytest.mark.parametrize('bad_status', ['failed', 'timed_out', 'refused'])
def test_a_partly_resolved_project_is_scanned_and_the_task_says_how_many_failed(tmp_path, bad_status):
    _write(tmp_path, _document(_module('a'), _module('b', status=bad_status, reason='x'), _module('c', status='failed')))
    source, target = _volume(tmp_path)
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == 0 and len(started) == 1
    assert meta['build_resolution_summary'] == {'resolved': 1, 'failed': 2}
    assert 'error_tail' not in meta and meta['exit_code'] == 0


def test_the_sandbox_applies_without_noupdate_too(tmp_path):
    """Feed off and no volume: the sandbox still left its result, and it still decides."""
    _write(tmp_path, _document(_module('a', status='failed', reason='no route to mirror')))
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == [] and 'db_version' not in meta
    assert 'no route to mirror' in meta['error_tail']


def test_the_root_module_may_be_dot(tmp_path):
    _write(tmp_path, _document(_module('.')))
    assert runner.build_resolution(str(tmp_path / 'build' / 'resolve.json'))['refusal'] is None


# -- nothing resolved ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('status', ['failed', 'timed_out', 'refused'])
def test_no_module_resolved_means_no_dependency_check_and_exit_79(tmp_path, status):
    _write(tmp_path, _document(_module('backend', status=status, reason='Could not transfer artifact from nexus: 503'),
                               _module('worker', status='failed', reason='other')))
    source, target = _volume(tmp_path)
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == runner.BUILD_UNRESOLVED == 79 and started == []
    assert meta['exit_code'] == 79
    assert 'resolved no module' in meta['error_tail'] and 'backend' in meta['error_tail']
    assert 'Could not transfer artifact from nexus: 503' in meta['error_tail']
    assert '2 of 2 modules failed' in meta['error_tail']
    assert len(meta['error_tail']) <= runner.ERROR_TAIL_CHARS
    assert meta['build_resolution_summary'] == {'resolved': 0, 'failed': 2}
    # The database contract holds: the copy was made, so the task still says which data the scan would have used.
    assert meta['db_version'] == 'depcheck 2026-10-09T22:00:06 (dc 12.2.2, feed 7)'


def test_a_reason_is_redacted_and_cut_to_one_short_line(tmp_path):
    _write(tmp_path, _document(_module('backend', status='failed',
                                       reason='transfer failed\n  token=abcdef0123456789secret ' + 'x' * 900)))
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == []
    assert 'abcdef0123456789secret' not in meta['error_tail'] and '\n' not in meta['error_tail']
    assert len(meta['error_tail']) <= runner.ERROR_TAIL_CHARS


def test_a_file_that_lists_no_module_resolved_none(tmp_path):
    _write(tmp_path, _document())
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == []
    assert 'lists no module' in meta['error_tail']
    assert meta['build_resolution_summary'] == {'resolved': 0, 'failed': 0}


def test_a_refused_database_comes_first_and_is_78_not_79(tmp_path):
    _write(tmp_path, _document(_module('a', status='failed')))
    source, target = _volume(tmp_path, dc_version='12.1.0')
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == 78 and started == []
    assert meta['db_version'].startswith('depcheck db_version_mismatch') and 'build_resolution_summary' not in meta


# -- a whole-workspace refusal is top level (organizer decision, plan section 1.7) -------------------------------------

def test_a_workspace_refusal_names_its_top_level_reason(tmp_path):
    _write(tmp_path, _document(status='refused', reason='workspace_too_large'))
    source, target = _volume(tmp_path)
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == 79 and started == []
    assert 'workspace_too_large' in meta['error_tail'] and 'resolved no module' in meta['error_tail']
    assert 'was not used because' not in meta['error_tail']
    assert meta['build_resolution_summary'] == {'resolved': 0, 'failed': 0}


def test_a_top_level_reason_is_redacted_and_cut_to_100_characters(tmp_path):
    _write(tmp_path, _document(status='refused', reason='no space\n password=hunter2hunter2 ' + 'y' * 500))
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == []
    assert 'hunter2' not in meta['error_tail'] and '\n' not in meta['error_tail']
    assert 'y' * 100 not in meta['error_tail']
    assert len(meta['error_tail']) <= runner.ERROR_TAIL_CHARS


def test_top_level_status_and_reason_are_optional(tmp_path):
    _write(tmp_path, _document(_module('a'), reason=None))
    assert runner.build_resolution(str(tmp_path / 'build' / 'resolve.json'))['refusal'] is None
    _write(tmp_path, _document(status='refused'))                 # no reason: the generic "lists no module"
    result = runner.build_resolution(str(tmp_path / 'build' / 'resolve.json'))
    assert 'lists no module' in result['refusal']
    _write(tmp_path, _document(reason='sandbox note'))              # a reason without a status, no modules
    assert 'sandbox note' in runner.build_resolution(str(tmp_path / 'build' / 'resolve.json'))['refusal']


# -- hostile or broken files: fail closed ----------------------------------------------------------------------------

def _hostile_documents():
    ok = _module('a')
    yield 'not json', '{'
    yield 'empty file', ''
    yield 'binary', b'\xff\xfe\x00\x01'
    yield 'utf-8 byte order mark', '\ufeff' + json.dumps(_document(ok))
    yield 'a list', '[]'
    yield 'null', 'null'
    yield 'a string', '"resolved"'
    yield 'schema missing', {'modules': [ok]}
    yield 'schema 2', _document(ok, schema=2)
    yield 'schema "1"', _document(ok, schema='1')
    yield 'schema true', _document(ok, schema=True)
    yield 'schema a list', _document(ok, schema=[1])
    yield 'modules missing', {'schema': 1}
    yield 'modules an object', _document(ok, modules={'a': ok})
    yield 'modules a string', _document(ok, modules='a')
    yield 'a module that is a string', _document('backend')
    yield 'a module that is null', _document(None)
    yield 'unknown status', _document(_module('a', status='ok'))
    yield 'status a list', _document(_module('a', status=['resolved']))
    yield 'status missing', _document({k: v for k, v in ok.items() if k != 'status'})
    yield 'unknown tool', _document(_module('a', tool='npm'))
    yield 'tool missing', _document({k: v for k, v in ok.items() if k != 'tool'})
    yield 'path missing', _document({k: v for k, v in ok.items() if k != 'path'})
    yield 'path a number', _document(_module(7))
    yield 'path a list', _document(_module(['a']))
    yield 'path traversal', _document(_module('../../etc'))
    yield 'path traversal in the middle', _document(_module('a/../../b'))
    yield 'path just ..', _document(_module('..'))
    yield 'absolute path', _document(_module('/etc/passwd'))
    yield 'drive path', _document(_module('C:/x'))
    yield 'backslash path', _document(_module('a\\..\\b'))
    yield 'newline in path', _document(_module('a\nb'))
    yield 'nul in path', _document(_module('a\u0000b'))
    yield 'empty path (the root module is ".")', _document(_module(''))
    yield 'top-level status not refused', _document(status='resolved')
    yield 'top-level status a number', _document(status=1)
    yield 'top-level reason a number', _document(status='refused', reason=5)
    yield 'top-level reason huge', _document(status='refused', reason='x' * 1001)
    yield 'refused as a whole but with modules', _document(_module('a'), status='refused', reason='workspace_too_large')
    yield 'path too long', _document(_module('a' * 513))
    yield 'artifacts a string', _document(_module('a', artifacts='143'))
    yield 'artifacts negative', _document(_module('a', artifacts=-1))
    yield 'artifacts true', _document(_module('a', artifacts=True))
    yield 'artifacts a float', _document(_module('a', artifacts=1.5))
    yield 'duration a string', _document(_module('a', duration_s='41'))
    yield 'duration negative', _document(_module('a', duration_s=-1))
    yield 'duration NaN', '{"schema": 1, "modules": [{"path": "a", "tool": "maven", "status": "resolved", "duration_s": NaN}]}'
    yield 'duration Infinity', ('{"schema": 1, "modules": [{"path": "a", "tool": "maven", "status": "resolved", '
                                '"duration_s": Infinity}]}')
    yield 'reason a number', _document(_module('a', reason=5))
    yield 'reason huge', _document(_module('a', reason='x' * 1001))
    yield 'foreign_hosts a string', _document(_module('a', foreign_hosts='evil.example'))
    yield 'foreign_hosts with a number', _document(_module('a', foreign_hosts=[1]))
    yield 'too many foreign_hosts', _document(_module('a', foreign_hosts=['h'] * 101))
    yield 'too many modules', _document(*[_module(f'm{i}') for i in range(runner.BUILD_RESOLVE_MAX_MODULES + 1)])
    yield 'nested far too deep', '{"schema": 1, "modules": ' + '[' * 100000 + ']' * 100000 + '}'
    yield 'a valid module after a broken one', _document(_module('a', status='failed'), 'x', ok)
    yield 'huge', json.dumps(_document(ok, padding='p' * (runner.BUILD_RESOLVE_MAX_BYTES + 10)))


@pytest.mark.parametrize('label,document', list(_hostile_documents()), ids=[row[0] for row in _hostile_documents()])
def test_a_file_that_is_not_the_schema_is_treated_as_no_module_resolved(tmp_path, label, document):
    path = tmp_path / 'build' / 'resolve.json'
    path.parent.mkdir(parents=True)
    if isinstance(document, bytes):
        path.write_bytes(document)
    else:
        path.write_text(document if isinstance(document, str) else json.dumps(document))
    source, target = _volume(tmp_path)
    code, meta, started = _run(tmp_path, _argv(target), source=source)
    assert code == 79 and started == [], label
    assert 'was not used because' in meta['error_tail'] and 'resolve.json' in meta['error_tail']
    assert 'resolved no module' not in meta['error_tail']          # its own text, not the "nothing resolved" one
    assert 'build_resolution_summary' not in meta
    assert meta['exit_code'] == 79 and len(meta['error_tail']) <= runner.ERROR_TAIL_CHARS


def test_unknown_extra_keys_are_ignored(tmp_path):
    _write(tmp_path, _document(_module('a', future_field={'x': 1}), future_top=[1, 2]))
    result = runner.build_resolution(str(tmp_path / 'build' / 'resolve.json'))
    assert result['refusal'] is None and result['summary'] == {'resolved': 1, 'failed': 0}


def test_a_file_just_under_the_size_limit_is_read(tmp_path):
    document = json.dumps(_document(_module('a'), padding='p' * (runner.BUILD_RESOLVE_MAX_BYTES - 1000)))
    assert len(document) < runner.BUILD_RESOLVE_MAX_BYTES
    path = _write(tmp_path, document)
    assert runner.build_resolution(str(path))['refusal'] is None


def test_a_symbolic_link_is_not_followed(tmp_path):
    real = tmp_path / 'elsewhere.json'
    real.write_text(json.dumps(_document(_module('a'))))                # perfectly valid, but not at the path
    link = tmp_path / 'build' / 'resolve.json'
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == [] and 'was not used because' in meta['error_tail']


def test_a_dangling_symbolic_link_is_a_file_that_cannot_be_read_not_no_file(tmp_path):
    link = tmp_path / 'build' / 'resolve.json'
    link.parent.mkdir(parents=True)
    link.symlink_to(tmp_path / 'nowhere')
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == []


def test_a_directory_in_its_place_is_refused(tmp_path):
    (tmp_path / 'build' / 'resolve.json').mkdir(parents=True)
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == [] and 'was not used because' in meta['error_tail']


def test_a_named_pipe_in_its_place_is_refused_without_blocking(tmp_path):
    path = tmp_path / 'build' / 'resolve.json'
    path.parent.mkdir(parents=True)
    os.mkfifo(path)
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == [] and 'regular file' in meta['error_tail']


# -- who reads it ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('scanner', ['Trivy', 'Semgrep', 'OSV-Scanner', 'Syft'])
def test_other_scanners_never_read_the_file(tmp_path, scanner):
    _write(tmp_path, '{')                                               # would stop Dependency-Check
    code, meta, started = _run(tmp_path, ['--version'], scanner=scanner)
    assert code == 0 and len(started) == 1 and 'build_resolution_summary' not in meta


def test_the_reader_sits_in_run_scanner_for_dependency_check_only():
    source = (ROOT / 'scan-runner' / 'runner.py').read_text()
    assert "if args.scanner == 'Dependency-Check' and refusal is None:" in source
    assert source.count('build_resolution()') == 1


# -- the uploader's copy (decision a, 2026-10-10) -----------------------------------------------------------------------

def _copied(tmp_path):
    return tmp_path / 'out' / 'dependency-check--build-resolution.json'


def test_the_copy_is_where_the_uploader_reads_the_build_resolution_report():
    from types import SimpleNamespace
    from services import k8s_scan_job_service as k8s
    task = SimpleNamespace(scanner='Dependency-Check')
    assert k8s.report_path_for(task, 'build_resolution') == \
        f'{k8s.REPORTS_PATH}/{runner.BUILD_RESOLUTION_REPORT_NAME}'


@pytest.mark.parametrize('modules', [
    [_module('backend')],                                                   # all resolved
    [_module('backend'), _module('worker', 'failed', reason='boom')],       # some resolved
    [_module('backend', 'failed', reason='boom')],                          # none: exit 79, still reported
    [],                                                                     # no module at all: exit 79, still reported
])
def test_a_valid_file_is_copied_byte_for_byte(tmp_path, modules):
    path = _write(tmp_path, _document(*modules))
    _run(tmp_path, _argv(None, offline=False))
    assert _copied(tmp_path).read_bytes() == path.read_bytes()


def test_a_refused_workspace_is_copied_too(tmp_path):
    document = _document(status='refused', reason='workspace_too_large')
    path = _write(tmp_path, document)
    code, _, _ = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and _copied(tmp_path).read_bytes() == path.read_bytes()


@pytest.mark.parametrize('content', [
    '{',                                                                    # not JSON
    json.dumps({'schema': 2, 'modules': []}),                               # wrong schema
    json.dumps(_document(_module(path=''))),                                # empty module path
    json.dumps(_document(_module('a'), status='refused')),                  # refused as a whole, with modules
    'x' * (1024 * 1024 + 1),                                                # too large
])
def test_an_invalid_file_is_not_copied(tmp_path, content):
    _write(tmp_path, content)
    code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and started == [] and not _copied(tmp_path).exists()


def test_a_symbolic_link_is_not_copied(tmp_path):
    target = tmp_path / 'elsewhere.json'
    target.write_text(json.dumps(_document(_module())))
    link = tmp_path / 'build' / 'resolve.json'
    link.parent.mkdir(parents=True)
    os.symlink(target, link)
    code, _, _ = _run(tmp_path, _argv(None, offline=False))
    assert code == 79 and not _copied(tmp_path).exists()


def test_no_file_copies_nothing(tmp_path):
    _run(tmp_path, _argv(None, offline=False))
    assert not _copied(tmp_path).exists()


def test_other_scanners_copy_nothing(tmp_path):
    _write(tmp_path, _document(_module()))
    _run(tmp_path, ['--version'], scanner='Trivy')
    assert not _copied(tmp_path).exists()


def test_a_database_refusal_copies_nothing(tmp_path):
    # The offline database check comes first (exit 78); the sandbox result was never read, so it is not sent.
    _write(tmp_path, _document(_module()))
    code, _, started = _run(tmp_path, _argv(tmp_path / 'tmp' / 'depcheck-data'), source=tmp_path / 'no-volume')
    assert code == 78 and started == [] and not _copied(tmp_path).exists()


def test_a_copy_that_cannot_be_written_does_not_change_the_scan(tmp_path):
    _write(tmp_path, _document(_module()))
    with mock.patch.object(runner.os, 'replace', side_effect=PermissionError):
        code, meta, started = _run(tmp_path, _argv(None, offline=False))
    assert code == 0 and len(started) == 1 and meta['build_resolution_summary'] == {'resolved': 1, 'failed': 0}
    assert not _copied(tmp_path).exists()
