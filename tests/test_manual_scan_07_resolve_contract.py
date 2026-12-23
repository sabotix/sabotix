"""Manual scan 07: the `resolve.json` that the build sandbox WRITES is the one the runner and the application READ.

Writer: `scan-build-sandbox/sandbox.py` (part 07-1). Readers: `scan-runner/runner.py` `build_resolution()` (part 07-3, decides
whether Dependency-Check starts) and `services.scan_diagnostics_service.build_resolution_summary` (what the scan page shows).
Contract: internal plan MANUAL-SCAN-07 section 1.7, "Schema contract".

Each case below runs the real entry point (with the fake `mvn` and `gradle` of the entry-point tests, no real build tool)
for one kind of outcome, then gives the file it wrote to both readers. A document one reader refuses, or the two read
differently, fails here, not in a cluster.
"""
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from services import scan_diagnostics_service as diagnostics  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _load('scan_runner_ms07_contract', ROOT / 'scan-runner' / 'runner.py')
helpers = _load('ms07_entrypoint_helpers', ROOT / 'tests' / 'test_manual_scan_07_sandbox_entrypoint.py')
sandbox = helpers.sandbox
POM, SETTINGS_GRADLE, run_sandbox, maven_tree = helpers.POM, helpers.SETTINGS_GRADLE, helpers.run_sandbox, helpers.maven_tree


def both_readers(result):
    """(runner's build_resolution() answer, the application's summary) for the file the sandbox wrote."""
    path = result.meta_path
    return runner.build_resolution(str(path)), diagnostics.build_resolution_summary(path.read_text())


def assert_readers_agree(build, summary):
    """Whatever the runner counted, the page counts the same; a file the runner refuses is unreadable to the page too."""
    if build['summary'] is None:
        assert summary['readable'] is False
        return
    assert summary['readable'] is True
    assert (build['resolved'], build['failed']) == (summary['resolved'], summary['failed'])


# ---------------------------------------------------------------------------------------------------------------------
# Modules: every status the sandbox writes is accepted

def test_resolved_maven_and_gradle_modules_are_accepted_and_counted(tmp_path):
    result = run_sandbox(tmp_path, {**maven_tree(), 'g/settings.gradle': SETTINGS_GRADLE})
    build, summary = both_readers(result)
    assert build['refusal'] is None and build['summary'] == {'resolved': 2, 'failed': 0}
    # `complete` also needs every sibling stub checked against the registry (MS-07-F1-F R6); this run has no registry to ask
    assert summary['failed'] == 0 and summary['total'] == 2 and summary['refused'] is False
    assert summary['complete'] is (summary['unchecked'] == 0)
    assert {m['tool'] for m in summary['modules']} == {'maven', 'gradle'}
    assert_readers_agree(build, summary)
    assert build['raw'] == result.meta_path.read_bytes()               # what the uploader is handed is what was written


def test_the_root_module_is_dot_and_is_accepted(tmp_path):
    result = run_sandbox(tmp_path, {'pom.xml': POM.format(name='root', extra='')})
    assert [m['path'] for m in result.meta['modules']] == ['.']
    build, summary = both_readers(result)
    assert build['refusal'] is None and build['summary'] == {'resolved': 1, 'failed': 0}
    assert summary['modules'][0]['path'] == '.' and summary['failed'] == 0
    assert summary['complete'] is (summary['unchecked'] == 0)          # MS-07-F1-F R6: an unchecked stub is not complete
    assert (tmp_path / 'build' / 'deps' / '_root').is_dir()           # the jars of '.' are under deps/_root, see the plan


def test_a_failed_module_beside_a_resolved_one_is_partial(tmp_path):
    files = {'bad/pom.xml': POM.format(name='bad', extra=''), 'good/pom.xml': POM.format(name='good', extra='')}
    result = run_sandbox(tmp_path, files, by_dir={'bad': 'fail'})
    build, summary = both_readers(result)
    assert build['refusal'] is None and build['summary'] == {'resolved': 1, 'failed': 1}
    assert summary['resolved'] == 1 and summary['failed'] == 1 and summary['complete'] is False
    assert_readers_agree(build, summary)


def test_modules_that_all_failed_stop_dependency_check_with_the_first_reason(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), mode='fail')
    build, summary = both_readers(result)
    assert build['summary'] == {'resolved': 0, 'failed': 1}
    assert 'resolved no module' in build['refusal'] and 'app' in build['refusal'] and 'exit_code' in build['refusal']
    assert summary['resolved'] == 0 and summary['failed'] == 1 and summary['complete'] is False
    assert_readers_agree(build, summary)


def test_a_foreign_host_is_a_failed_module_both_readers_accept(tmp_path):
    result = run_sandbox(tmp_path, maven_tree(), mode='foreign')
    build, summary = both_readers(result)
    assert build['summary'] == {'resolved': 0, 'failed': 1} and 'foreign_host' in build['refusal']
    assert summary['modules'][0]['foreign_hosts'] == ['evil.example']
    assert_readers_agree(build, summary)


def test_timed_out_modules_count_as_failed(tmp_path):
    files = {'a/pom.xml': POM.format(name='a', extra=''), 'b/pom.xml': POM.format(name='b', extra='')}
    result = run_sandbox(tmp_path, files, mode='sleep', timeout=3, wait=60)
    assert {m['status'] for m in result.meta['modules']} == {'timed_out'}
    build, summary = both_readers(result)
    assert build['summary'] == {'resolved': 0, 'failed': 2} and 'timeout' in build['refusal']
    assert summary['failed'] == 2 and summary['complete'] is False
    assert_readers_agree(build, summary)


def test_a_refused_module_counts_as_failed(tmp_path):
    files = maven_tree(**{'app/.mvn/jvm.config': '-XX:+NoSuchFlag\n', 'ok/pom.xml': POM.format(name='ok', extra='')})
    result = run_sandbox(tmp_path, files, probe_ok=False)
    statuses = {m['path']: m['status'] for m in result.meta['modules']}
    assert statuses == {'app': 'refused', 'ok': 'resolved'}
    build, summary = both_readers(result)
    assert build['summary'] == {'resolved': 1, 'failed': 1} and build['refusal'] is None
    assert summary['failed'] == 1 and summary['complete'] is False
    assert_readers_agree(build, summary)


def test_modules_past_the_limit_are_written_down_as_refused_not_dropped(tmp_path, monkeypatch):
    files = {f'm{n:02d}/pom.xml': POM.format(name=f'm{n}', extra='') for n in range(5)}
    result = run_sandbox(tmp_path, files)
    assert all(m['status'] == 'resolved' for m in result.meta['modules'])
    # the sandbox's own function, with a small limit: the readers must take the refused extras
    monkeypatch.setattr(sandbox, 'MAX_MODULES', 3)
    sandbox_run = sandbox.Sandbox(sandbox.build_parser().parse_args(
        ['--source', str(tmp_path / 's2'), '--copy-from', str(tmp_path / 'workspace'), '--out', str(tmp_path / 'o2'),
         '--meta', str(tmp_path / 'r2.json'), '--timeout', '60', '--mirror', helpers.MIRROR,
         '--maven-bin', str(tmp_path / 'bin' / 'mvn'), '--java-home', str(tmp_path / 'jdk')]))
    document = sandbox_run.run()
    sandbox.write_meta(str(tmp_path / 'r2.json'), document)
    assert sorted(m['status'] for m in document['modules']) == ['refused', 'refused', 'resolved', 'resolved', 'resolved']
    assert all(m['reason'].startswith('too_many_modules') for m in document['modules'] if m['status'] == 'refused')
    build = runner.build_resolution(str(tmp_path / 'r2.json'))
    summary = diagnostics.build_resolution_summary((tmp_path / 'r2.json').read_text())
    assert build['summary'] == {'resolved': 3, 'failed': 2} and summary['complete'] is False
    assert_readers_agree(build, summary)


@pytest.mark.skipif(os.name != 'posix', reason='file names with a backslash need a POSIX file system')
def test_a_directory_name_the_file_cannot_carry_is_a_refused_module_with_a_clean_path(tmp_path):
    files = {'good/pom.xml': POM.format(name='good', extra=''), 'back\\slash/pom.xml': POM.format(name='b', extra='')}
    result = run_sandbox(tmp_path, files)
    statuses = {m['path']: (m['status'], m['reason']) for m in result.meta['modules']}
    assert statuses['good'][0] == 'resolved'
    assert statuses['back?slash'][0] == 'refused' and statuses['back?slash'][1].startswith('invalid_path')
    build, summary = both_readers(result)
    assert build['summary'] == {'resolved': 1, 'failed': 1} and build['refusal'] is None
    assert_readers_agree(build, summary)


# ---------------------------------------------------------------------------------------------------------------------
# The whole workspace refused: top-level status and reason, no module

@pytest.mark.parametrize('kwargs,reason', [
    ({'extra': ['--verify-tls', 'false']}, 'tls_verification_disabled'),
    ({'mirror': 'http://nexus.example.internal/repo'}, 'insecure_mirror'),
    ({'extra': ['--size-limit', '1Ki'], 'files': {'app/pom.xml': POM.format(name='app', extra=''), 'big': b'x' * 5000}},
     'workspace_too_large'),
    ({'scope': ['missing']}, 'scope_not_found'),
    ({'scope': ['../outside']}, 'scope_invalid'),
    ({'credential': {'secret': 'a\nb'}, 'extra': ['--auth-type', 'bearer']}, 'credential_invalid'),
    ({'extra': ['--copy-from', '/nonexistent/checkout']}, 'source_missing'),
])
def test_a_refusal_of_the_whole_workspace_is_top_level_and_has_no_module(tmp_path, kwargs, reason):
    kwargs = dict(kwargs)
    files = kwargs.pop('files', maven_tree())
    result = run_sandbox(tmp_path, files, **kwargs)
    assert result.meta['status'] == 'refused' and result.meta['reason'].startswith(reason)
    assert result.meta['modules'] == []
    build, summary = both_readers(result)
    assert build['resolved'] == 0 and build['summary'] == {'resolved': 0, 'failed': 0}
    assert reason in build['refusal'], build['refusal']                # the runner's error_tail says why
    assert summary['readable'] is True and summary['refused'] is True and summary['reason'].startswith(reason)
    assert summary['total'] == 0 and summary['complete'] is False
    assert not result.tool_runs()


def test_bad_arguments_and_an_internal_error_are_refused_as_a_whole_too(tmp_path, monkeypatch):
    meta = tmp_path / 'resolve.json'
    sandbox.main(['--bogus', '--meta', str(meta)])
    build = runner.build_resolution(str(meta))
    assert 'invalid_arguments' in build['refusal'] and build['summary'] == {'resolved': 0, 'failed': 0}
    assert diagnostics.build_resolution_summary(meta.read_text())['refused'] is True

    helpers.write_tree(tmp_path / 'workspace', maven_tree())
    monkeypatch.setattr(sandbox, 'discover', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('x')))
    second = tmp_path / 'build' / 'resolve.json'
    sandbox.main(['--source', str(tmp_path / 'build' / 'src'), '--copy-from', str(tmp_path / 'workspace'),
                  '--out', str(tmp_path / 'build' / 'deps'), '--meta', str(second), '--timeout', '30',
                  '--mirror', helpers.MIRROR])
    assert 'internal_error: RuntimeError' in runner.build_resolution(str(second))['refusal']


def test_a_result_over_the_size_limit_becomes_a_whole_refusal_the_readers_accept(tmp_path):
    modules = [sandbox.module_record(f'm{n}', 'maven', 'resolved') for n in range(10)]
    document = sandbox.meta_document(sandbox.now(), 'nexus.example.internal', None, {}, modules, {})
    document['wrapper_versions'] = {'gradle': 'x' * (sandbox.MAX_RESULT_BYTES + 10)}
    path = tmp_path / 'r.json'
    sandbox.write_meta(str(path), document)
    assert path.stat().st_size < sandbox.MAX_RESULT_BYTES
    build = runner.build_resolution(str(path))
    assert 'result_too_large' in build['refusal'] and build['summary'] == {'resolved': 0, 'failed': 0}


# ---------------------------------------------------------------------------------------------------------------------
# No manifest in the scope: the empty list, no top-level status

def test_a_scope_without_a_manifest_is_an_empty_module_list_both_readers_accept(tmp_path):
    result = run_sandbox(tmp_path, {'README.md': 'nothing'})
    assert result.meta['modules'] == [] and 'status' not in result.meta
    build, summary = both_readers(result)
    assert 'lists no module' in build['refusal'] and build['summary'] == {'resolved': 0, 'failed': 0}
    assert summary['readable'] is True and summary['refused'] is False and summary['total'] == 0


# ---------------------------------------------------------------------------------------------------------------------
# What the readers require of any document the writer can produce

def test_every_module_record_the_writer_builds_meets_the_readers_per_module_rules():
    for tool in ('maven', 'gradle'):
        for status in sandbox.STATUSES:
            record = sandbox.module_record('a/b', tool, status, 'exit_code: x', 3, 1.25, ['h.example'] * 200)
            assert record['path'] == 'a/b' and record['tool'] in runner.BUILD_MODULE_TOOLS
            assert record['status'] in runner.BUILD_MODULE_STATUSES
            assert len(record['foreign_hosts']) <= runner.BUILD_RESOLVE_MAX_HOSTS
    with pytest.raises(AssertionError):
        sandbox.module_record('a', 'auto', 'resolved')                  # `--tool auto` is never a module's tool
    with pytest.raises(AssertionError):
        sandbox.module_record('', 'maven', 'resolved')                  # the root is '.', never ''
    for unrepresentable in ('a\\b', 'a\x00b', 'x' * 513, '', 'a\udcffb'):
        cleaned = sandbox.record_path(unrepresentable)
        assert not sandbox.path_representable(unrepresentable)
        assert runner_accepts(cleaned) and cleaned != unrepresentable and cleaned


def runner_accepts(path):
    try:
        runner._build_module_path(path)
        return True
    except runner.BuildResolveInvalid:
        return False


def test_the_writers_limits_sit_inside_the_readers():
    assert sandbox.MAX_PATH_CHARS <= runner.BUILD_RESOLVE_MAX_PATH
    assert sandbox.MAX_HOST_CHARS <= 100 <= runner.BUILD_RESOLVE_MAX_HOSTS * 2
    assert sandbox.MAX_FOREIGN_HOSTS <= runner.BUILD_RESOLVE_MAX_HOSTS
    assert sandbox.MAX_RESULT_BYTES < runner.BUILD_RESOLVE_MAX_BYTES
    assert sandbox.MAX_MODULES + sandbox.MAX_REFUSED_EXTRAS + sandbox.MAX_SCOPE_ENTRIES < runner.BUILD_RESOLVE_MAX_MODULES
    assert sandbox.SCHEMA == 1
    assert set(sandbox.MODULE_TOOLS) == set(runner.BUILD_MODULE_TOOLS)
    assert set(sandbox.STATUSES) == set(runner.BUILD_MODULE_STATUSES)
    assert json.dumps(sandbox.REASONS)                                  # codes are plain text
