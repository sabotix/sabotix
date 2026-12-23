"""MS-TRIVY-01: `trivy fs` takes one target, so a scope with several paths is one Trivy pass per path in the runner.

Plan: internal plan MS-TRIVY-01. The application's argument list keeps one `/workspace/src/<path>`
target per scope path (the Job manifest does not change); `run-scanner` splits them, gives each pass its own `--output`,
and writes one merged report where the uploader reads it. One target is the plain run, argument for argument. A failed
pass is Trivy's own exit code and leaves no report; a merge that fails is 77. With `--build-deps` the lock-file pass
(MS-07N) follows the source passes. Trivy Image takes an image, never paths.

The scanner process is replaced by a small fake `trivy`; no Trivy, network or database is used.
Not run by the implementer on a laptop: the VM runs it.
"""
import importlib.util
import json
import os
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_ms_trivy_01', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()
SRC = '/workspace/src'


def _argv(*paths, report='/reports/trivy--trivy-report.json'):
    """What `k8s_scan_job_service._trivy_argv` writes: one source target per scope path, last."""
    targets = [f'{SRC}/{path}' for path in paths] or [SRC]
    return ['fs', '--format', 'json', '--output', report, '--scanners', 'vuln', '--no-progress', '--skip-dirs',
            '/reports', '--cache-dir', '/tmp/trivy-cache'] + targets


def _fake(results_by_target=None, fail_at=None, bad_json_at=None, warnings=0):
    """A `run_scanner_process` double: writes a Trivy-like report for the target it is given."""
    calls = []
    results_by_target = results_by_target or {}

    def process(argv):
        calls.append(argv)
        number = len(calls)
        if fail_at == number:
            return 1, b'FATAL scan error'
        output = argv[argv.index('--output') + 1]
        target = argv[-1]
        results = results_by_target.get(target)
        if results is None:
            results = [{'Target': 'pom.xml', 'Type': 'pom',
                        'Vulnerabilities': [{'VulnerabilityID': 'CVE-2024-0001', 'PkgName': target}]}]
        with open(output, 'w') as handle:
            handle.write('{' if bad_json_at == number else json.dumps(
                {'SchemaVersion': 2, 'ArtifactName': target, 'ArtifactType': 'filesystem', 'Results': results}))
        tail = runner.StderrTail(b'')
        tail.maven_version_warnings = warnings
        return 0, tail
    return process, calls


def _run_sources(report, argv, process):
    with mock.patch.object(runner, 'run_scanner_process', process):
        return runner.run_trivy_sources('trivy', argv, str(report))


# -- which arguments are targets ---------------------------------------------------------------------------------------

def test_the_contract_values():
    assert runner.SOURCE_PATH == SRC
    assert runner.TRIVY_TARGETS_FAILED == 77 and runner.TRIVY_BUILD_DEPS_FAILED == 78


def test_the_targets_are_the_trailing_source_paths_in_order_without_repeats():
    assert runner.trivy_source_targets(_argv('a', 'b/c')) == [f'{SRC}/a', f'{SRC}/b/c']
    assert runner.trivy_source_targets(_argv('a', 'a', 'b')) == [f'{SRC}/a', f'{SRC}/b']
    assert runner.trivy_source_targets(_argv()) == [SRC]
    assert runner.trivy_source_targets(_argv('only')) == [f'{SRC}/only']


def test_trivy_image_has_no_source_targets():
    argv = ['image', '--format', 'json', '--output', '/reports/x.json', 'registry.example.com/team/app:1.2']
    assert runner.trivy_source_targets(argv) == []
    assert runner.trivy_source_targets([]) == []
    # an image reference that merely looks like a path is still not a `fs` target
    assert runner.trivy_source_targets(['image', f'{SRC}/a', f'{SRC}/b']) == []


# -- one target: the plain run ----------------------------------------------------------------------------------------

@pytest.mark.parametrize('paths', [(), ('only',)])
def test_one_target_is_one_plain_run_and_the_report_is_whatever_trivy_wrote(tmp_path, paths):
    report = tmp_path / 'report.json'
    argv = _argv(*paths, report=str(report))
    process, calls = _fake()
    rc, _ = _run_sources(report, argv, process)
    assert rc == 0 and calls == [['trivy', *argv]]
    assert json.loads(report.read_text())['Results'][0]['Target'] == 'pom.xml'      # Trivy's own --output, nothing merged


def test_one_target_passes_the_plain_run_through_untouched():
    seen = []

    def process(argv):
        seen.append(argv)
        return 5, b'tail'
    with mock.patch.object(runner, 'run_scanner_process', process):
        assert runner.run_trivy_sources('trivy', _argv('only'), '/nowhere/report.json') == (5, b'tail')
    assert seen == [['trivy', *_argv('only')]]


# -- several targets --------------------------------------------------------------------------------------------------

def test_each_path_gets_its_own_pass_with_the_same_flags_and_its_own_output(tmp_path):
    report = tmp_path / 'report.json'
    argv = _argv('api', 'web/ui', 'lib', report=str(report))
    process, calls = _fake()
    rc, _ = _run_sources(report, argv, process)
    assert rc == 0 and len(calls) == 3
    outputs = []
    for call, path in zip(calls, ('api', 'web/ui', 'lib')):
        assert call[0] == 'trivy' and call[-1] == f'{SRC}/{path}'
        assert [arg for arg in call if arg.startswith(SRC)] == [f'{SRC}/{path}']       # exactly one target
        assert call[call.index('--output') + 1] != str(report)
        outputs.append(call[call.index('--output') + 1])
        flags = [outputs[-1] if arg == str(report) else arg for arg in argv[:-3]]          # every flag, in order
        assert call == ['trivy', *flags, f'{SRC}/{path}']
    assert len(set(outputs)) == 3
    assert not any(os.path.exists(output) for output in outputs)                  # the staging directory is gone


def test_the_reports_are_merged_with_each_target_under_its_scope_path(tmp_path):
    report = tmp_path / 'report.json'
    process, _ = _fake({
        f'{SRC}/api': [{'Target': 'pom.xml', 'Type': 'pom'}, {'Target': 'sub/package-lock.json', 'Type': 'npm'}],
        f'{SRC}/web': [{'Target': 'pom.xml', 'Type': 'pom'}],
    })
    rc, _ = _run_sources(report, _argv('api', 'web', report=str(report)), process)
    assert rc == 0
    document = json.loads(report.read_text())
    assert [r['Target'] for r in document['Results']] == ['api/pom.xml', 'api/sub/package-lock.json', 'web/pom.xml']
    assert document['SchemaVersion'] == 2 and document['ArtifactName'] == SRC
    assert not [name for name in os.listdir(tmp_path) if name != 'report.json']        # no stray temporary file


def test_a_scope_with_the_whole_source_and_a_path_leaves_the_whole_source_targets_alone(tmp_path):
    report = tmp_path / 'report.json'
    argv = _argv(report=str(report))[:-1] + [SRC, f'{SRC}/api']
    process, _ = _fake({SRC: [{'Target': 'pom.xml'}], f'{SRC}/api': [{'Target': 'pom.xml'}]})
    rc, _ = _run_sources(report, argv, process)
    assert rc == 0
    assert [r['Target'] for r in json.loads(report.read_text())['Results']] == ['pom.xml', 'api/pom.xml']


def test_a_pass_with_no_results_adds_nothing(tmp_path):
    report = tmp_path / 'report.json'
    process, _ = _fake({f'{SRC}/a': [], f'{SRC}/b': [{'Target': 'go.mod'}]})
    rc, _ = _run_sources(report, _argv('a', 'b', report=str(report)), process)
    assert rc == 0 and [r['Target'] for r in json.loads(report.read_text())['Results']] == ['b/go.mod']


def test_the_version_warnings_of_every_pass_are_added_up(tmp_path):
    report = tmp_path / 'report.json'
    process, _ = _fake(warnings=2)
    rc, tail = _run_sources(report, _argv('a', 'b', 'c', report=str(report)), process)
    assert rc == 0 and tail.maven_version_warnings == 6


# -- a failed pass ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('failing', [1, 2, 3])
def test_a_failed_pass_is_trivys_own_exit_code_stops_the_rest_and_leaves_no_report(tmp_path, failing):
    report = tmp_path / 'report.json'
    process, calls = _fake(fail_at=failing)
    rc, tail = _run_sources(report, _argv('a', 'b', 'c', report=str(report)), process)
    assert rc == 1 and bytes(tail) == b'FATAL scan error'
    assert len(calls) == failing
    assert not report.exists() and os.listdir(tmp_path) == []


@pytest.mark.parametrize('bad', [1, 2])
def test_a_report_that_cannot_be_merged_is_77_and_leaves_no_report(tmp_path, bad):
    report = tmp_path / 'report.json'
    process, calls = _fake(bad_json_at=bad)
    rc, tail = _run_sources(report, _argv('a', 'b', report=str(report)), process)
    assert rc == runner.TRIVY_TARGETS_FAILED and len(calls) == 2
    assert b'could not be merged' in bytes(tail) and b'2 scope paths' in bytes(tail)
    assert not report.exists() and os.listdir(tmp_path) == []


def test_a_report_that_is_not_an_object_or_has_odd_results_is_77(tmp_path):
    for payload in ('[]', json.dumps({'Results': [1]}), json.dumps({'Results': 'x'})):
        report = tmp_path / 'report.json'

        def process(argv, payload=payload):
            with open(argv[argv.index('--output') + 1], 'w') as handle:
                handle.write(payload)
            return 0, b''
        rc, _ = _run_sources(report, _argv('a', 'b', report=str(report)), process)
        assert rc == runner.TRIVY_TARGETS_FAILED and not report.exists()


# -- run-scanner end to end -------------------------------------------------------------------------------------------

def _run_scanner(tmp_path, scanner, scanner_argv, process, *, build_deps=None):
    out = tmp_path / 'out'
    argv = ['--scanner', scanner, '--report-kind', 'trivy-report', '--report', str(out / 'report.json'),
            '--exit-file', str(out / 'exit'), '--meta-file', str(out / 'meta.json'), '--attempt', '1']
    if build_deps is not None:
        argv += ['--build-deps', str(build_deps)]
    argv += ['--', *scanner_argv]
    with mock.patch.object(runner, 'run_scanner_process', process), \
            mock.patch.object(runner, 'BUILD_DEPS_PATH', str(tmp_path / 'build' / 'deps')), \
            mock.patch.object(runner, 'BUILD_RESOLVE_TRIVY_PATH', str(tmp_path / 'build' / 'deps' / 'resolve.json')), \
            mock.patch.object(runner, 'DEPCHECK_VOLUME_PATH', str(tmp_path / 'absent')):
        assert runner.run_scanner(argv) == 0
    return int((out / 'exit').read_text()), json.loads((out / 'meta.json').read_text()), out / 'report.json'


def test_run_scanner_splits_a_trivy_scope_and_delivers_one_report(tmp_path):
    process, calls = _fake()
    report = tmp_path / 'out' / 'report.json'
    code, meta, _ = _run_scanner(tmp_path, 'Trivy', _argv('a', 'b', report=str(report)), process)
    assert code == 0 and 'error_tail' not in meta and len(calls) == 2
    assert [r['Target'] for r in json.loads(report.read_text())['Results']] == ['a/pom.xml', 'b/pom.xml']


def test_run_scanner_reports_a_failed_pass_like_a_failed_single_run(tmp_path):
    process, calls = _fake(fail_at=2)
    report = tmp_path / 'out' / 'report.json'
    code, meta, _ = _run_scanner(tmp_path, 'Trivy', _argv('a', 'b', report=str(report)), process)
    assert code == 1 and 'FATAL scan error' in meta['error_tail'] and not report.exists()


def test_run_scanner_single_target_is_the_one_plain_run(tmp_path):
    process, calls = _fake()
    argv = _argv('a', report=str(tmp_path / 'out' / 'report.json'))
    code, _, _ = _run_scanner(tmp_path, 'Trivy', argv, process)
    assert code == 0 and calls == [['trivy', *argv]]


def test_trivy_image_is_never_split(tmp_path):
    process, calls = _fake()
    argv = ['image', '--format', 'json', '--output', str(tmp_path / 'out' / 'report.json'), 'registry.example.com/app:1']
    code, _, _ = _run_scanner(tmp_path, 'Trivy Image', argv, process)
    assert code == 0 and calls == [['trivy', *argv]]
    # the same holds when a Trivy Image argument list ends in source-looking arguments
    process, calls = _fake()
    odd = ['image', '--output', str(tmp_path / 'out' / 'report.json'), f'{SRC}/a', f'{SRC}/b']
    _run_scanner(tmp_path, 'Trivy Image', odd, process)
    assert calls == [['trivy', *odd]]


# -- with --build-deps (MS-07N) ---------------------------------------------------------------------------------------

def _resolve(tmp_path):
    deps = tmp_path / 'build' / 'deps'
    (deps / 'src' / 'A').mkdir(parents=True, exist_ok=True)
    (deps / 'src' / 'A' / 'packages.lock.json').write_text('{"version": 1, "dependencies": {}}')
    document = {'schema': 1, 'modules': [{'path': 'src/A/A.csproj', 'tool': 'dotnet', 'status': 'resolved',
                                          'artifacts': 3, 'reason': None, 'foreign_hosts': [],
                                          'restore_hooks': [], 'target_frameworks': ['net8.0']}],
                'nuget_sources': [], 'restore_roots': [], 'removed_response_files': []}
    (deps / 'resolve.json').write_text(json.dumps(document))
    return deps


def _fake_with_deps(fail_deps=False, fail_source_at=None):
    calls = []

    def process(argv):
        calls.append(argv)
        target = argv[-1]
        output = argv[argv.index('--output') + 1]
        if target.startswith(SRC):
            if fail_source_at == len(calls):
                return 1, b'FATAL source'
            results = [{'Target': 'pom.xml', 'Type': 'pom'}]
        else:
            if fail_deps:
                return 1, b'FATAL deps'
            results = [{'Target': 'src/A/packages.lock.json', 'Type': 'nuget'}]
        with open(output, 'w') as handle:
            json.dump({'SchemaVersion': 2, 'Results': results}, handle)
        return 0, b''
    return process, calls


def test_several_source_targets_and_the_deps_pass_are_one_report(tmp_path):
    deps = _resolve(tmp_path)
    process, calls = _fake_with_deps()
    report = tmp_path / 'out' / 'report.json'
    code, meta, _ = _run_scanner(tmp_path, 'Trivy', _argv('a', 'b', report=str(report)), process, build_deps=deps)
    assert code == 0 and 'error_tail' not in meta
    assert [call[-1] for call in calls[:2]] == [f'{SRC}/a', f'{SRC}/b'] and len(calls) == 3
    assert not calls[2][-1].startswith(SRC)                                          # the staged lock files
    assert [arg for arg in calls[2] if arg.startswith(SRC)] == []
    targets = [r['Target'] for r in json.loads(report.read_text())['Results']]
    assert targets == ['a/pom.xml', 'b/pom.xml', f'{deps}/src/A/packages.lock.json']


def test_one_source_target_and_the_deps_pass_still_work_as_before(tmp_path):
    deps = _resolve(tmp_path)
    process, calls = _fake_with_deps()
    report = tmp_path / 'out' / 'report.json'
    code, _, _ = _run_scanner(tmp_path, 'Trivy', _argv('a', report=str(report)), process, build_deps=deps)
    assert code == 0 and len(calls) == 2 and calls[0] == ['trivy', *_argv('a', report=str(report))]
    targets = [r['Target'] for r in json.loads(report.read_text())['Results']]
    assert targets == ['pom.xml', f'{deps}/src/A/packages.lock.json']                # a single path keeps Trivy's Targets


def test_a_failed_source_pass_ends_the_task_before_the_deps_pass(tmp_path):
    deps = _resolve(tmp_path)
    process, calls = _fake_with_deps(fail_source_at=2)
    report = tmp_path / 'out' / 'report.json'
    code, meta, _ = _run_scanner(tmp_path, 'Trivy', _argv('a', 'b', report=str(report)), process, build_deps=deps)
    assert code == 1 and len(calls) == 2 and 'FATAL source' in meta['error_tail'] and not report.exists()


def test_a_failed_deps_pass_after_several_source_targets_is_still_78(tmp_path):
    deps = _resolve(tmp_path)
    process, calls = _fake_with_deps(fail_deps=True)
    report = tmp_path / 'out' / 'report.json'
    code, meta, _ = _run_scanner(tmp_path, 'Trivy', _argv('a', 'b', report=str(report)), process, build_deps=deps)
    assert code == runner.TRIVY_BUILD_DEPS_FAILED and len(calls) == 3 and 'lock file' in meta['error_tail']


# -- the application side does not change; the code has its sentence ---------------------------------------------------

def test_the_application_still_writes_one_target_per_scope_path():
    from services import k8s_scan_job_service as k8s
    argv = k8s._trivy_argv('/reports/r.json', ['a', 'b/c'])
    assert argv[-2:] == [f'{k8s.SOURCE_PATH}/a', f'{k8s.SOURCE_PATH}/b/c']
    assert k8s._trivy_argv('/reports/r.json', ['a'])[-1] == f'{k8s.SOURCE_PATH}/a'
    assert k8s._trivy_argv('/reports/r.json', [])[-1] == k8s.SOURCE_PATH


def test_exit_77_has_its_sentence_and_it_is_not_78s():
    from services import scan_diagnostics_service as diagnostics
    sentence = diagnostics.TRIVY_EXIT_CODES[runner.TRIVY_TARGETS_FAILED]
    assert 'exit code 77' in sentence and 'merged' in sentence
    assert sentence != diagnostics.TRIVY_EXIT_CODES[78]
    assert diagnostics.SCANNER_EXIT_CODES['Trivy'][77] == diagnostics.SCANNER_EXIT_CODES['Trivy Image'][77] == sentence


def test_the_turkish_sentence_for_77_is_in_the_catalogue():
    text = (ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po').read_text(encoding='utf-8')
    assert 'çıkış kodu 77' in text
