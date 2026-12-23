"""MS-07N, part 07N-3: `run-scanner` reads the build sandbox's result for Trivy, and scans the lock files it wrote.

Plan: internal plan MS-07N, sections 5, 6 and 7 (07N-3). The build sandbox restores .NET projects
and writes each project's packages.lock.json to /build/deps/<project directory>/ and its result to /build/deps/resolve.json
(the Trivy container sees only `deps` of the build volume). Before Trivy starts:

- no file and no `--require-build-resolution` (every Job without the sandbox): nothing changes, task meta included;
- `--require-build-resolution` (the scope has no manifest Trivy reads without the sandbox) and no file, an unreadable
  file, or no resolved .NET project: Trivy does not start, exit 79, the reason is `error_tail` and names Trivy;
- without the flag Trivy runs whatever the sandbox did; the task meta gets `build_resolution_summary` and a valid file
  is copied to trivy--build-resolution.json for the uploader;
- only `dotnet` modules count for Trivy and only Maven/Gradle modules for Dependency-Check;
- `trivy fs` takes one target, so with `--build-deps /build/deps` (before `--`, the 07N-2 contract) the lock files are
  scanned in a second pass over a copy of the lock files alone, merged into the report with each Target under
  /build/deps; a failing second pass is exit 78.

The scanner process is replaced by a recorder or by a small fake `trivy`; no Trivy, network or database is used.
Not run by the implementer (organizer brief, 2026-10-22: tests are written, the train run runs them).
"""
import importlib.util
import json
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_ms07n_trivy', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()


def _module(path, tool='dotnet', status='resolved', **extra):
    row = {'path': path, 'tool': tool, 'status': status, 'artifacts': 7, 'duration_s': 3.0, 'reason': None,
           'foreign_hosts': []}
    if tool == 'dotnet':
        row.update(restore_hooks=[], target_frameworks=['net8.0'])
    if status != 'resolved':
        row['reason'] = extra.pop('reason', 'source_unreachable: NU1301')
    row.update(extra)
    return row


def _document(*modules, **extra):
    document = {'schema': 1, 'tool_versions': {'maven': None, 'gradle': None, 'java': None, 'dotnet': '10.0.402'},
                'mirror_host': 'repo.maven.apache.org', 'registry_profile': None, 'modules': list(modules),
                'started_at': '2026-10-22T08:00:00Z', 'finished_at': '2026-10-22T08:01:00Z', 'wrapper_versions': {},
                'sdk': {'used': '10.0.402', 'pinned': None, 'pin_honoured': True, 'pins': []},
                'nuget_sources': [{'host': 'api.nuget.org', 'profile_id': 'public', 'status': 'mapped'}],
                'restore_roots': [], 'removed_response_files': [], 'removed_nuget_configs': []}
    document.update(extra)
    return document


def _deps(tmp_path):
    return tmp_path / 'build' / 'deps'


def _write(tmp_path, document):
    path = _deps(tmp_path) / 'resolve.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(document if isinstance(document, str) else json.dumps(document))
    return path


def _trivy_argv(*, deps=True, report='/reports/trivy--trivy-report.json'):
    """The scanner arguments `_trivy_argv` writes; `deps` is kept for the call sites and changes nothing here: the deps
    directory reaches run-scanner as --build-deps, before `--`, never as a second Trivy target."""
    return ['fs', '--format', 'json', '--output', report, '--scanners', 'vuln', '--no-progress', '--skip-dirs',
            '/reports', '/workspace/src']


def _run(tmp_path, scanner_argv, *, require=False, scanner='Trivy', process=None, resolve_dc=None, build_deps=True):
    """run-scanner with the scanner replaced by a recorder (or `process`); /build/deps is tmp_path/build/deps."""
    started = []

    def fake_process(argv):
        started.append(argv)
        return 0, b''

    out = tmp_path / 'out'
    argv = ['--scanner', scanner, '--report-kind', 'trivy-report', '--report', str(out / 'report.json'),
            '--exit-file', str(out / 'exit'), '--meta-file', str(out / 'meta.json'), '--attempt', '1']
    deps = _deps(tmp_path)
    if require:
        argv.append('--require-build-resolution')
    if build_deps:
        argv += ['--build-deps', str(deps)]
    argv += ['--', *scanner_argv]
    with mock.patch.object(runner, 'run_scanner_process', process or fake_process), \
            mock.patch.object(runner, 'BUILD_DEPS_PATH', str(deps)), \
            mock.patch.object(runner, 'BUILD_RESOLVE_TRIVY_PATH', str(deps / 'resolve.json')), \
            mock.patch.object(runner, 'BUILD_RESOLVE_PATH', str(resolve_dc or tmp_path / 'build' / 'resolve.json')), \
            mock.patch.object(runner, 'DEPCHECK_VOLUME_PATH', str(tmp_path / 'absent')):
        assert runner.run_scanner(argv) == 0
    return int((out / 'exit').read_text()), json.loads((out / 'meta.json').read_text()), started


def test_the_contract_values():
    assert runner.BUILD_DEPS_PATH == '/build/deps'
    assert runner.BUILD_RESOLVE_TRIVY_PATH == '/build/deps/resolve.json'
    assert runner.BUILD_UNRESOLVED == 79 and runner.TRIVY_BUILD_DEPS_FAILED == 78
    assert 'dotnet' in runner.BUILD_MODULE_TOOLS
    assert runner.BUILD_CONSUMED_TOOLS == {'Dependency-Check': ('maven', 'gradle'), 'Trivy': ('dotnet',)}
    assert runner.BUILD_RESOLUTION_REPORT_NAMES['Trivy'] == 'trivy--build-resolution.json'


def test_the_trivy_report_name_is_the_one_the_uploader_reads():
    from types import SimpleNamespace
    from services import k8s_scan_job_service as k8s
    task = SimpleNamespace(scanner='Trivy')
    assert k8s.report_path_for(task, 'build_resolution') == \
        f"{k8s.REPORTS_PATH}/{runner.BUILD_RESOLUTION_REPORT_NAMES['Trivy']}"


# -- no file, no flag: a Job without the sandbox -------------------------------------------------------------------------

def test_no_file_and_no_flag_is_what_it_always_was(tmp_path):
    code, meta, started = _run(tmp_path, _trivy_argv(deps=False), build_deps=False)
    assert code == 0 and started == [['trivy', *_trivy_argv(deps=False)]]
    assert 'build_resolution_summary' not in meta and 'error_tail' not in meta
    assert not (tmp_path / 'out' / 'trivy--build-resolution.json').exists()


def test_trivy_image_never_reads_the_file(tmp_path):
    _write(tmp_path, '{')
    code, meta, started = _run(tmp_path, ['image', 'example/app:1'], scanner='Trivy Image', require=True,
                               build_deps=False)
    assert code == 0 and len(started) == 1 and 'build_resolution_summary' not in meta


# -- the gate --------------------------------------------------------------------------------------------------------------

def test_flag_without_a_file_is_79_and_names_trivy(tmp_path):
    code, meta, started = _run(tmp_path, _trivy_argv(), require=True)
    assert code == 79 and started == []
    code, meta, started = _run(tmp_path, _trivy_argv(), require=True, build_deps=False)   # the fixed path is read
    assert code == 79 and started == []
    assert 'Trivy was not started' in meta['error_tail'] and 'resolve.json' in meta['error_tail']


@pytest.mark.parametrize('document', ['{', json.dumps({'schema': 2, 'modules': []}),
                                      json.dumps(_document(_module('a/A.csproj', tool='nuget')))])
def test_flag_with_an_unreadable_file_is_79(tmp_path, document):
    _write(tmp_path, document)
    code, meta, started = _run(tmp_path, _trivy_argv(), require=True)
    assert code == 79 and started == [] and 'Trivy was not started' in meta['error_tail']
    assert not (tmp_path / 'out' / 'trivy--build-resolution.json').exists()


def test_flag_with_no_resolved_project_is_79_and_the_file_still_reaches_the_uploader(tmp_path):
    _write(tmp_path, _document(_module('a/A.csproj', status='failed'), _module('b/B.csproj', status='refused',
                                                                               reason='unknown_feed: feed.example')))
    code, meta, started = _run(tmp_path, _trivy_argv(), require=True)
    assert code == 79 and started == []
    assert 'resolved no module' in meta['error_tail'] and 'Trivy was not started' in meta['error_tail']
    assert meta['build_resolution_summary'] == {'resolved': 0, 'failed': 2}
    assert (tmp_path / 'out' / 'trivy--build-resolution.json').is_file()


def test_a_whole_workspace_refusal_with_the_flag_is_79_and_says_why(tmp_path):
    _write(tmp_path, _document(status='refused', reason='invalid_arguments: a NuGet profile id is given twice'))
    code, meta, _ = _run(tmp_path, _trivy_argv(), require=True)
    assert code == 79 and 'NuGet profile id' in meta['error_tail']


def test_without_the_flag_trivy_runs_whatever_the_sandbox_did(tmp_path):
    _write(tmp_path, _document(_module('a/A.csproj', status='failed')))
    code, meta, started = _run(tmp_path, _trivy_argv(deps=False), build_deps=False)
    assert code == 0 and len(started) == 1
    assert meta['build_resolution_summary'] == {'resolved': 0, 'failed': 1}
    assert (tmp_path / 'out' / 'trivy--build-resolution.json').read_bytes() == \
        (_deps(tmp_path) / 'resolve.json').read_bytes()


def test_a_partial_result_runs_trivy_with_the_summary(tmp_path):
    _write(tmp_path, _document(_module('a/A.csproj'), _module('b/B.csproj', status='failed')))
    code, meta, started = _run(tmp_path, _trivy_argv(deps=False), require=True, build_deps=False)
    assert code == 0 and len(started) == 1
    assert meta['build_resolution_summary'] == {'resolved': 1, 'failed': 1}


def test_only_dotnet_modules_count_for_trivy(tmp_path):
    _write(tmp_path, _document(_module('backend', tool='maven'), _module('a/A.csproj', status='failed')))
    code, meta, started = _run(tmp_path, _trivy_argv(deps=False), require=True)
    assert code == 79 and started == []
    assert meta['build_resolution_summary'] == {'resolved': 0, 'failed': 1}


def test_only_maven_and_gradle_modules_count_for_dependency_check(tmp_path):
    path = tmp_path / 'build' / 'resolve.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_document(_module('a/A.csproj'), _module('backend', tool='maven', status='failed'))))
    result = runner.build_resolution(str(path))
    assert result['summary'] == {'resolved': 0, 'failed': 1}
    assert 'Dependency-Check was not started' in result['refusal']
    trivy = runner.build_resolution(str(path), scanner='Trivy')
    assert trivy['summary'] == {'resolved': 1, 'failed': 0} and trivy['refusal'] is None


def test_the_dependency_check_texts_did_not_change():
    path = '/nonexistent/resolve.json'
    assert runner.build_resolution(path) is None
    source = (ROOT / 'scan-runner' / 'runner.py').read_text()
    assert "if args.scanner == 'Dependency-Check' and refusal is None:" in source
    assert source.count('build_resolution()') == 1
    assert "build_resolution(resolve, scanner='Trivy')" in source and "'--build-deps'" in source


# -- the /build/deps target --------------------------------------------------------------------------------------------------

def test_without_build_deps_there_is_one_pass_even_with_lock_files(tmp_path):
    _write(tmp_path, _document(_module('src/A/A.csproj')))
    _deps_tree(tmp_path)
    process, calls = _fake_trivy()
    code, _, _ = _run(tmp_path, _trivy_argv(report=str(tmp_path / 'out' / 'report.json')), process=process,
                      build_deps=False)
    assert code == 0 and len(calls) == 1


def test_the_second_pass_gets_the_first_passes_flags_its_own_output_and_the_staged_target():
    argv = runner._with_output_and_target(_trivy_argv(deps=False) + ['--cache-dir', '/tmp/c'], '/tmp/x.json', '/tmp/s')
    assert argv == ['fs', '--format', 'json', '--output', '/tmp/x.json', '--scanners', 'vuln', '--no-progress',
                    '--skip-dirs', '/reports', '--cache-dir', '/tmp/c', '/tmp/s']


def _fake_trivy(fail_second=False, bad_json=False):
    """A `run_scanner_process` double that writes a Trivy-like report for its target: one result per packages.lock.json."""
    calls = []

    def process(argv):
        calls.append(argv)
        output = argv[argv.index('--output') + 1]
        target = argv[-1]
        if len(calls) == 2 and fail_second:
            return 1, b'FATAL scan error'
        results = []
        if target != '/workspace/src':
            for directory, _, files in os.walk(target):
                for name in files:
                    relative = os.path.relpath(os.path.join(directory, name), target)
                    results.append({'Target': relative, 'Type': 'nuget', 'Vulnerabilities': [
                        {'VulnerabilityID': 'CVE-2024-0001', 'PkgName': 'Newtonsoft.Json', 'InstalledVersion': '12.0.1'}]})
        else:
            results.append({'Target': 'app/app.deps.json', 'Type': 'dotnet-core'})
        with open(output, 'w') as handle:
            handle.write('{' if (bad_json and len(calls) == 2) else json.dumps({'SchemaVersion': 2, 'Results': results}))
        return 0, b''
    return process, calls


def _deps_tree(tmp_path):
    deps = _deps(tmp_path)
    for relative in ('src/A/packages.lock.json', '_root/packages.lock.json'):
        (deps / relative).parent.mkdir(parents=True, exist_ok=True)
        (deps / relative).write_text('{"version": 1, "dependencies": {}}')
    (deps / 'backend' / 'org' / 'x' / '1.0').mkdir(parents=True)
    (deps / 'backend' / 'org' / 'x' / '1.0' / 'x-1.0.jar').write_bytes(b'PK')        # Dependency-Check's, not Trivy's
    os.symlink('/etc', deps / 'link')                                                  # not followed


def test_the_lock_files_are_scanned_in_a_second_pass_and_merged_under_build_deps(tmp_path):
    _write(tmp_path, _document(_module('src/A/A.csproj'), _module('Root.csproj')))
    _deps_tree(tmp_path)
    process, calls = _fake_trivy()
    report = tmp_path / 'out' / 'report.json'
    code, meta, _ = _run(tmp_path, _trivy_argv(report=str(report)), require=True, process=process)
    assert code == 0 and 'error_tail' not in meta
    assert len(calls) == 2
    assert calls[0][-1] == '/workspace/src' and str(_deps(tmp_path)) not in calls[0]
    staged = calls[1][-1]
    assert staged != str(_deps(tmp_path)) and calls[1][calls[1].index('--output') + 1] != str(report)
    targets = sorted(result['Target'] for result in json.loads(report.read_text())['Results'])
    deps = str(_deps(tmp_path))
    assert targets == sorted(['app/app.deps.json', f'{deps}/_root/packages.lock.json',
                              f'{deps}/src/A/packages.lock.json'])
    assert not os.path.exists(staged) and not os.path.exists(f'{staged}.trivy.json')


def test_no_lock_file_means_one_pass(tmp_path):
    _write(tmp_path, _document(_module('src/A/A.csproj', status='failed')))
    _deps(tmp_path).mkdir(parents=True, exist_ok=True)
    process, calls = _fake_trivy()
    code, meta, _ = _run(tmp_path, _trivy_argv(report=str(tmp_path / 'out' / 'report.json')), process=process)
    assert code == 0 and len(calls) == 1


@pytest.mark.parametrize('broken', ['fail_second', 'bad_json'])
def test_a_failing_second_pass_is_78_and_the_report_is_not_complete(tmp_path, broken):
    _write(tmp_path, _document(_module('src/A/A.csproj')))
    _deps_tree(tmp_path)
    process, calls = _fake_trivy(**{broken: True})
    code, meta, _ = _run(tmp_path, _trivy_argv(report=str(tmp_path / 'out' / 'report.json')), process=process)
    assert code == 78 and len(calls) == 2
    assert 'lock file' in meta['error_tail']


def test_a_failing_first_pass_is_its_own_exit_code(tmp_path):
    _write(tmp_path, _document(_module('src/A/A.csproj')))
    _deps_tree(tmp_path)
    calls = []

    def process(argv):
        calls.append(argv)
        return 1, b'FATAL db'
    code, _, _ = _run(tmp_path, _trivy_argv(report=str(tmp_path / 'out' / 'report.json')), process=process)
    assert code == 1 and len(calls) == 1


def test_an_oversized_lock_file_is_not_staged(tmp_path, monkeypatch):
    deps = _deps(tmp_path)
    (deps / 'a').mkdir(parents=True)
    (deps / 'a' / 'packages.lock.json').write_text('x' * 64)
    monkeypatch.setattr(runner, 'BUILD_DEPS_MAX_LOCK_BYTES', 10)
    staging = tmp_path / 'staging'
    staging.mkdir()
    assert runner.stage_build_lock_files(str(deps), str(staging)) == 0
