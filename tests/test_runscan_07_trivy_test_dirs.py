"""RUNSCAN-07 (owner decision K5 a): Trivy repository scans skip test directories by default.

Production scan job 31 (a .NET repository, 2026-12-10) reported two High findings on NuGet packages inside test
projects (`tests/.../*.Tests/packages.lock.json`): Semgrep already skips `tests/` and Trivy leaves out npm
devDependencies, but NuGet test projects are scanned unless skipped.

Covered here:
- `k8s_scan_job_service.TRIVY_DEFAULT_SKIP_DIRS` holds `('**/tests', '**/test', '**/*.Tests')` and is added to
  filesystem Trivy scans (`_trivy_argv`) right after `--skip-dirs /workspace/.reports`;
- container image scans (`_trivy_image_argv`) and other scanners never get the default skip patterns;
- a saved Trivy scan definition whose `extra_args` carry `--skip-dirs` (`--skip-dirs <pat>` or `--skip-dirs=<pat>`)
  replaces `TRIVY_DEFAULT_SKIP_DIRS`, while `--skip-dirs /workspace/.reports` always stays;
- typed `options['skip_dirs']` adds `/workspace/src/<path>` skips alongside the defaults (or alongside custom
  `--skip-dirs` extra arguments);
- `--skip-dirs` in `extra_args` is allowed for `Trivy` with the same glob/path validation as `--skip-files` (no `..`,
  no absolute path outside `/workspace/src`, joined into `--skip-dirs=<value>` so `scan-runner/runner.py` never reads
  a path value as a scan target), and stays protected for `Trivy Image`;
- `scan-runner/runner.py` (`_with_output_and_target`) preserves every `--skip-dirs` flag unchanged across multi-scope
  and build-deps passes.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
from services import scan_definition_form as forms
from services import scan_definition_service as sds
from tests import manual_scan_golden_manifests as golden
from tests.test_air_04_semgrep_local_rules import _Task
from tests.test_int_09_scanner_feed_mode import MIRROR, SECRET, _containers, _manifest

ROOT = Path(__file__).resolve().parent.parent
REPORT = '/workspace/.reports/task-1.json'
BASE = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''}
DEFAULTS = ('**/tests', '**/test', '**/*.Tests')


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_runscan_07', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()


def _definition(scanner='Trivy', options=None, extra_args=None, *, definition_id=19, version=1, name='trivy-def'):
    return SimpleNamespace(id=definition_id, name=name, version=version, scanner=scanner, options=options or {},
                           extra_args=extra_args or [])


def _job(scanner='Trivy', options=None, extra_args=None, **base):
    return golden._job(sds.apply_definition(dict(BASE, **base), _definition(scanner, options, extra_args)))


def _skip_dir_values(argv):
    """Every value passed to `--skip-dirs` in `argv`, in order (both `--skip-dirs <v>` and `--skip-dirs=<v>`)."""
    values = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == '--skip-dirs' and index + 1 < len(argv):
            values.append(argv[index + 1])
            index += 2
            continue
        if token.startswith('--skip-dirs='):
            values.append(token.split('=', 1)[1])
        index += 1
    return values


def test_the_default_skip_dirs_constant_names_the_three_test_patterns():
    assert k8s.TRIVY_DEFAULT_SKIP_DIRS == DEFAULTS


@pytest.mark.parametrize('snapshot', [
    {'feed_mode': False},
    {'feed_mode': True},
    {'feed_mode': False, 'scanner_db_volume': 'pvc/scanner-db'},
    {'feed_mode': True, 'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET},
])
def test_filesystem_trivy_adds_the_default_test_patterns_after_reports_skip(snapshot):
    argv = k8s._trivy_argv(REPORT, ['app'], job=golden._job(snapshot))
    assert _skip_dir_values(argv) == [k8s.REPORTS_PATH, *DEFAULTS]
    assert argv[-1] == '/workspace/src/app'


def test_trivy_image_never_gets_the_default_skip_patterns_and_refuses_skip_dirs_in_extra_args():
    for snapshot in (dict(BASE), {'feed_mode': True, 'scanner_db_volume': 'pvc/scanner-db'}):
        argv = k8s._trivy_image_argv(REPORT, [golden.IMAGE_TARGET], job=golden._job(snapshot))
        assert _skip_dir_values(argv) == []
        for pattern in DEFAULTS:
            assert pattern not in argv
    assert '--skip-dirs' in sds.protected_flags('Trivy Image')
    assert '--skip-dirs' not in sds.EXTRA_ARG_ALLOWLIST['Trivy Image']
    with pytest.raises(sds.ScanDefinitionError, match='set by Sabotix'):
        sds.assert_extra_args_allowed('Trivy Image', ['--skip-dirs', '**/vendor'])


def test_other_scanners_never_get_the_trivy_default_skip_patterns():
    tasks = [_Task(1, 'Semgrep', ['semgrep_report']), _Task(2, 'OSV-Scanner', ['osv_report']),
             _Task(3, 'Syft', ['sbom']), _Task(4, 'Gitleaks', ['gitleaks_report'])]
    manifest = _manifest({'feed_mode': False}, tasks, INTEL_FEED_ENABLED='false',
                         MANUAL_SCAN_SCANNERS='Semgrep,OSV-Scanner,Syft,Gitleaks')
    containers = _containers(manifest)
    for name in ('scanner-semgrep', 'scanner-osv', 'scanner-syft', 'scanner-gitleaks'):
        args = containers[name]['args']
        assert '--skip-dirs' not in args, name
        for pattern in DEFAULTS:
            assert pattern not in args, (name, pattern)


@pytest.mark.parametrize('extra_args, expected_custom', [
    (['--skip-dirs', '**/vendor'], ['**/vendor']),
    (['--skip-dirs=**/vendor'], ['**/vendor']),
    (['--skip-dirs', '**/vendor', '--skip-dirs', '**/fixtures'], ['**/vendor', '**/fixtures']),
    (['--skip-dirs=**/generated', '--include-dev-deps'], ['**/generated']),
    (['--skip-dirs', '/workspace/src/vendor'], ['/workspace/src/vendor']),
])
def test_definition_extra_args_skip_dirs_replaces_default_test_patterns_and_keeps_reports(extra_args, expected_custom):
    job = _job('Trivy', extra_args=extra_args)
    argv = k8s._trivy_argv(REPORT, ['app'], job=job)
    assert _skip_dir_values(argv) == [k8s.REPORTS_PATH, *expected_custom]
    for pattern in DEFAULTS:
        assert pattern not in argv
    # Every custom value is joined (`--skip-dirs=<v>`), so run-scanner never reads a `/workspace/src/...` skip as a target.
    assert runner.trivy_source_targets(argv) == ['/workspace/src/app']
    assert runner.maven_scan_targets(argv) == ['/workspace/src/app']


def test_definition_typed_skip_dirs_without_extra_args_keeps_defaults_and_reports():
    job = _job('Trivy', options={'skip_dirs': ['vendor', 'docs/api']}, extra_args=['--include-dev-deps'])
    argv = k8s._trivy_argv(REPORT, ['app'], job=job)
    assert _skip_dir_values(argv) == [k8s.REPORTS_PATH, *DEFAULTS, '/workspace/src/docs/api', '/workspace/src/vendor']


def test_definition_with_both_typed_skip_dirs_and_extra_args_skip_dirs_keeps_reports_and_replaces_defaults():
    job = _job('Trivy', options={'skip_dirs': ['vendor']}, extra_args=['--skip-dirs', '**/generated'])
    argv = k8s._trivy_argv(REPORT, ['app'], job=job)
    assert _skip_dir_values(argv) == [k8s.REPORTS_PATH, '/workspace/src/vendor', '**/generated']
    for pattern in DEFAULTS:
        assert pattern not in argv


def test_another_scanners_definition_extra_args_cannot_remove_trivy_defaults():
    snapshot = dict(BASE, definition_id=1, definition_scanner='Semgrep',
                    definition_extra_args=['--skip-dirs', '**/vendor'])
    argv = k8s._trivy_argv(REPORT, [], job=golden._job(snapshot))
    assert _skip_dir_values(argv) == [k8s.REPORTS_PATH, *DEFAULTS]


def test_skip_dirs_extra_arg_validation_matches_path_glob_rules():
    assert '--skip-dirs' in sds.EXTRA_ARG_ALLOWLIST['Trivy']
    assert sds.EXTRA_ARG_ALLOWLIST['Trivy']['--skip-dirs'] == sds.EXTRA_ARG_ALLOWLIST['Trivy']['--skip-files']
    assert '--skip-dirs' not in sds.protected_flags('Trivy')
    for good in (
        ['--skip-dirs', '**/tests'],
        ['--skip-dirs=**/*.Tests'],
        ['--skip-dirs', 'docs/generated'],
        ['--skip-dirs', '/workspace/src/vendor'],
    ):
        assert sds.assert_extra_args_allowed('Trivy', good) == good


@pytest.mark.parametrize('bad', [
    ['--skip-dirs'],
    ['--skip-dirs', '--include-dev-deps'],
    ['--skip-dirs='],
    ['--skip-dirs', '/etc'],
    ['--skip-dirs', '/workspace/.reports'],
    ['--skip-dirs=/workspace/.reports'],
    ['--skip-dirs', '/tmp/x'],
    ['--skip-dirs', '/workspace/srcx/a'],
    ['--skip-dirs', '../etc'],
    ['--skip-dirs', '/workspace/src/../etc'],
    ['--skip-dirs=a;b'],
    ['--skip-dirs', 'https://evil.example/x'],
    ['--skip-dirs', 'a,b'],
])
def test_skip_dirs_extra_arg_refuses_bad_values_and_paths_outside_workspace(bad):
    with pytest.raises(sds.ScanDefinitionError):
        sds.assert_extra_args_allowed('Trivy', bad)


def test_form_lists_skip_dirs_as_an_allowed_extra_flag_for_trivy_only():
    assert ('--skip-dirs', '<glob>') in forms.allowed_extra_flags('Trivy')
    assert all(flag != '--skip-dirs' for flag, _ in forms.allowed_extra_flags('Trivy Image'))


def test_runner_copies_default_and_custom_skip_dirs_unchanged_for_every_pass():
    plain = k8s._trivy_argv(REPORT, ['web', 'api'])
    pass_one = runner._with_output_and_target(plain, '/tmp/0.json', '/workspace/src/web')
    assert _skip_dir_values(pass_one) == [k8s.REPORTS_PATH, *DEFAULTS]
    assert pass_one[-1] == '/workspace/src/web'

    custom = k8s._trivy_argv(REPORT, ['web', 'api'], job=_job('Trivy', extra_args=['--skip-dirs', '/workspace/src/vendor']))
    pass_two = runner._with_output_and_target(custom, '/tmp/1.json', '/tmp/build-deps')
    assert _skip_dir_values(pass_two) == [k8s.REPORTS_PATH, '/workspace/src/vendor']
    assert pass_two[-1] == '/tmp/build-deps'
