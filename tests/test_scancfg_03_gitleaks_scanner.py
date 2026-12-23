"""SCANCFG-01 phase 3: Gitleaks as a manual-scan scanner.

Plan: internal plan SCANCFG-01 (phase 3). The application builds `gitleaks dir ...` and run-scanner's
exclusion flags; the runner writes the generated configuration. No Gitleaks binary, network or database is used: the
scanner process is not started, and the generated TOML is parsed with `tomllib` to prove it is valid TOML and says what it
should.
Not run by the implementer on a laptop: the VM runs it.
"""
import importlib.util
import json
import os
import re
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
import services.manual_scan_scm_service as scm
from services import scan_diagnostics_service as diagnostics
from services import setting_registry
from tests import manual_scan_golden_manifests as golden

ROOT = Path(__file__).resolve().parent.parent
REPORT = f'{k8s.REPORTS_PATH}/gitleaks--gitleaks-report.json'   # what report_path_for gives the Gitleaks task


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_scancfg_03', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()


class _Service:
    def __init__(self, values=None):
        self.values = values or {}

    def get(self, key, default=None):
        return self.values.get(key, default)

    def get_strict(self, key, default=None):
        return self.values.get(key, default)


def _settings(**values):
    merged = dict(golden.RUNNER_SETTINGS)
    merged.update(values)
    return ms.ManualScanSettings(service=_Service(merged))


def _job(**snapshot):
    return golden._job(dict({'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''}, **snapshot))


def _task(scope=()):
    return SimpleNamespace(id=7, scanner='Gitleaks', scope_paths=list(scope),
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER['Gitleaks']))


def _argv(scope=(), **snapshot):
    return k8s.scanner_argv('Gitleaks', report_path=REPORT, scope_paths=list(scope), settings=_settings(),
                            job=_job(**snapshot))


# -- registration -------------------------------------------------------------------------------------------------------

def test_gitleaks_is_registered_wherever_a_scanner_is():
    assert k8s.scanner_is_supported('Gitleaks')
    assert ms.REPORT_KINDS_BY_SCANNER['Gitleaks'] == ('gitleaks_report',)
    assert ms.IMPORT_SCAN_TYPE_BY_SCANNER['Gitleaks'] == 'Gitleaks Scan'
    assert k8s.SCANNER_CONTAINER_NAMES['Gitleaks'] == 'scanner-gitleaks'
    assert k8s.SCANNER_FINDINGS_EXIT_CODES['Gitleaks'] == ()
    assert set(setting_registry.RUNNER_SCANNERS) == set(k8s.SCANNER_ARGV_BUILDERS)
    assert 'Gitleaks' in setting_registry.RESOURCE_ROWS
    assert set(k8s.SCANNER_ARGV_BUILDERS) == set(ms.REPORT_KINDS_BY_SCANNER) == set(ms.IMPORT_SCAN_TYPE_BY_SCANNER)


def test_the_import_type_is_a_parser_the_catalogue_knows():
    from services.scanner_catalog_service import _CLOSES_ONLY_WITH_FINDINGS
    from services.parsers import _predefined_parsers
    assert ms.IMPORT_SCAN_TYPE_BY_SCANNER['Gitleaks'] in _predefined_parsers()
    assert 'Gitleaks Scan' in _CLOSES_ONLY_WITH_FINDINGS      # a clean `[]` never closes what an earlier scan found


# -- the switch: off by default, like every scanner that is not Trivy ---------------------------------------------------

def test_the_scanner_is_not_offered_until_an_administrator_enables_it():
    from routes.manual_scans import _scanner_options
    assert 'Gitleaks' not in _settings().scanners
    off = {o['name']: o for o in _scanner_options(_settings())}['Gitleaks']
    assert off['supported'] is False and off['disabled_reason'] == 'not enabled in Settings › Scans'
    on = {o['name']: o for o in _scanner_options(_settings(MANUAL_SCAN_SCANNERS='Trivy,Gitleaks'))}['Gitleaks']
    assert on['supported'] is True and on['disabled_reason'] is None


def test_the_seeded_default_of_the_switch_does_not_name_gitleaks():
    # MANUAL_SCAN_SCANNERS is a SETTINGS_META key (routes/config.py), not a setting_registry one: its defaults are the
    # value the settings page shows for an empty key and the reader's own fallback.
    from routes.config import SETTINGS_SHOWN_DEFAULTS
    assert 'Gitleaks' not in SETTINGS_SHOWN_DEFAULTS['MANUAL_SCAN_SCANNERS']
    assert 'Gitleaks' not in ms.ManualScanSettings(service=_Service({})).scanners


# -- argv ---------------------------------------------------------------------------------------------------------------

def test_the_argument_list_scans_the_checkout_redacted_with_a_json_report_and_exit_code_zero():
    assert _argv() == ['dir', '--no-banner', '--redact', '--report-format', 'json', '--report-path', REPORT,
                       '--exit-code', '0', '--config', k8s.GITLEAKS_CONFIG_PATH, '.']
    # The container's working directory is the checkout, so a repository-relative path is what is scanned and reported.
    manifest_container = k8s.scanner_container(_task(), _job(), image='registry.example/scan-runner@' + golden.DIGEST,
                                               settings=_settings())
    assert manifest_container['workingDir'] == k8s.SOURCE_PATH


def test_a_scope_path_is_the_target_and_two_are_refused():
    assert _argv(['services/api'])[-1] == 'services/api'
    with pytest.raises(ms.ManualScanConflict):
        _argv(['a', 'b'])
    # The enqueue-time refusal (`manual_scan_scm_service`) is the same rule as the builder's, a line in a function that
    # needs a database to run; it is read from its source.
    source = (ROOT / 'services' / 'manual_scan_scm_service.py').read_text(encoding='utf-8')
    assert "'Gitleaks' in scanner_list and scope and len(scope) > 1" in source


def test_the_argument_list_never_carries_a_secret_flag_or_a_history_mode():
    argv = _argv()
    assert argv[0] == 'dir' and 'git' not in argv       # the clone is --depth 1: nothing to read but the tree
    assert '--redact' in argv and '--verbose' not in argv
    assert argv[argv.index('--exit-code') + 1] == '0'


def test_the_run_scanner_flags_carry_the_ci_template_defaults_and_follow_the_snapshot():
    flags = k8s._gitleaks_runner_flags(_job(), _settings())
    assert [f for f in flags if f.startswith(k8s.GITLEAKS_EXCLUDE_DIR_FLAG + '=')] == [
        f'--gitleaks-exclude-dir={name}' for name in
        ('docs', 'doc', 'tests', 'test', '__tests__', 'testdata', 'spec', 'fixtures', 'e2e', 'mocks', '.compose', '.k8s')]
    assert [f for f in flags if f.startswith(k8s.GITLEAKS_EXCLUDE_FILE_FLAG + '=')] == [
        '--gitleaks-exclude-file=*_test.go', '--gitleaks-exclude-file=*.test.*', '--gitleaks-exclude-file=*.spec.*',
        '--gitleaks-exclude-file=test_*.py']
    own = k8s._gitleaks_runner_flags(
        _job(gitleaks_exclude_paths=['vendor', '-odd'], gitleaks_exclude_files=['*.min.js']), _settings())
    assert own == ['--gitleaks-exclude-dir=vendor', '--gitleaks-exclude-dir=-odd', '--gitleaks-exclude-file=*.min.js']
    none = k8s._gitleaks_runner_flags(_job(gitleaks_exclude_paths=[], gitleaks_exclude_files=[]), _settings())
    assert none == []                       # an explicit empty list excludes nothing, it is not "use the defaults"


@pytest.mark.parametrize('key,value', [
    ('gitleaks_exclude_paths', ['a/b']), ('gitleaks_exclude_paths', ['..']), ('gitleaks_exclude_paths', ['.']),
    ('gitleaks_exclude_paths', ['x y']), ('gitleaks_exclude_paths', ['*']), ('gitleaks_exclude_paths', 'docs'),
    ('gitleaks_exclude_paths', [f'd{i}' for i in range(51)]),
    ('gitleaks_exclude_files', ['*']), ('gitleaks_exclude_files', ['*.*']), ('gitleaks_exclude_files', ['a/b.py']),
    ('gitleaks_exclude_files', ["it's"]), ('gitleaks_exclude_files', ['x\ny']),
    ('gitleaks_exclude_files', [f'*.{i}' for i in range(51)]),
])
def test_a_bad_exclusion_is_refused_before_a_job_exists(key, value):
    with pytest.raises(ms.ManualScanConflict):
        _argv(**{key: value})


def test_the_container_gets_the_flags_before_the_separator_and_the_argument_list_after_it():
    container = k8s.scanner_container(_task(['src']), _job(), image='registry.example/scan-runner@' + golden.DIGEST,
                                      settings=_settings())
    args = container['args']
    separator = args.index('--')
    assert args[:separator][:2] == ['--scanner', 'Gitleaks']
    assert '--gitleaks-exclude-dir=docs' in args[:separator] and '--gitleaks-exclude-file=test_*.py' in args[:separator]
    assert args[separator + 1:] == _argv(['src'])
    assert args[-1] == 'src'
    assert container['name'] == 'scanner-gitleaks'
    # Gitleaks needs no database volume, no credential, no build sandbox.
    assert [m['name'] for m in container['volumeMounts']] == [k8s.WORKSPACE_MOUNT['name'], k8s.TMP_MOUNT['name']]


def test_other_scanners_get_no_gitleaks_flags():
    for scanner in ('Trivy', 'Semgrep', 'OSV-Scanner', 'Syft'):
        task = SimpleNamespace(id=1, scanner=scanner, scope_paths=[], expected_report_kinds=[golden.KINDS[scanner]])
        container = k8s.scanner_container(task, _job(), image='registry.example/scan-runner@' + golden.DIGEST,
                                          settings=_settings())
        assert not any(arg.startswith('--gitleaks') for arg in container['args']), scanner


def test_the_golden_manifests_of_the_existing_scanners_are_unchanged():
    expected = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
    for name, case in golden.cases().items():
        assert json.loads(json.dumps(golden.render(name, case))) == expected[name], name
    assert 'Gitleaks' not in json.dumps(expected)


# -- the generated configuration ----------------------------------------------------------------------------------------

DIRS = k8s.GITLEAKS_DEFAULT_EXCLUDE_DIRS
FILES = k8s.GITLEAKS_DEFAULT_EXCLUDE_FILES


def _paths(toml_text):
    return tomllib.loads(toml_text)['allowlists'][0]['paths']


def _excluded(paths, candidate):
    return any(re.search(pattern, candidate) for pattern in paths)


def test_the_generated_config_extends_the_defaults_without_a_repository_file():
    text = runner.gitleaks_config_toml('.', DIRS, FILES)
    parsed = tomllib.loads(text)
    assert parsed['extend'] == {'useDefault': True}
    assert 'path' not in parsed['extend']
    paths = _paths(text)
    for name in DIRS:
        assert _excluded(paths, f'{name}/readme.md') and _excluded(paths, f'src/{name}/deep/x.py'), name
    for hit in ('main_test.go', 'src/a_test.go', 'app.test.js', 'a/b.spec.ts', 'test_x.py', 'pkg/test_y.py'):
        assert _excluded(paths, hit), hit
    for miss in ('src/main.go', 'docsmith/x.py', 'src/mydocs/x.py', 'testament.md', 'src/contest_x.py', 'app.py',
                 'config/.env', 'src/test.py', '.gitignore', '.github/workflows/ci.yml', 'src/.gitattributes',
                 'a.git/x', 'src/my.git/y'):
        assert not _excluded(paths, miss), miss
    # SCANCFG-01 phase 2 (organizer decision): a `dir` scan never reads the clone's .git directory, nor a nested one.
    for git_path in ('.git/config', '.git/objects/pack/p.pack', 'vendor/lib/.git/HEAD', './.git/config'):
        assert _excluded(paths, git_path), git_path


def test_the_generated_config_extends_the_repositorys_own_file_when_there_is_one():
    text = runner.gitleaks_config_toml('.', DIRS, FILES, '/workspace/src/.gitleaks.toml')
    assert tomllib.loads(text)['extend'] == {'path': '/workspace/src/.gitleaks.toml'}


def test_without_exclusions_the_allowlist_holds_only_the_git_directory_and_the_file_still_extends():
    text = runner.gitleaks_config_toml('.', [], [])
    parsed = tomllib.loads(text)
    assert parsed['title'] == 'Sabotix manual scan' and parsed['extend'] == {'useDefault': True}
    assert len(parsed['allowlists']) == 1 and parsed['allowlists'][0]['paths'] == [r'^(?:.*/)?\.git/']
    assert runner.GITLEAKS_GIT_DIR_PATH == r'^(?:.*/)?\.git/'
    # Below a scope path too: the pattern is not anchored under the target, so a .git anywhere is left out.
    scoped = _paths(runner.gitleaks_config_toml('svc', [], []))
    assert _excluded(scoped, 'svc/.git/config') and not _excluded(scoped, 'svc/app.py')


def test_exclusions_apply_below_the_scope_path_so_an_explicit_scope_is_not_excluded_by_its_own_name():
    paths = _paths(runner.gitleaks_config_toml('tests/e2e', DIRS, FILES))
    assert not _excluded(paths, 'tests/e2e/login.py') and not _excluded(paths, 'tests/e2e/a/b.js')
    assert _excluded(paths, 'tests/e2e/mocks/x.json') and _excluded(paths, 'tests/e2e/a_test.go')
    assert not _excluded(paths, 'other/mocks/x.json')          # outside the scope: Gitleaks never reads it anyway
    dotted = _paths(runner.gitleaks_config_toml('./svc.v1', ['docs'], []))
    assert _excluded(dotted, 'svc.v1/docs/a') and not _excluded(dotted, 'svcXv1/docs/a')


def test_hostile_values_cannot_leave_their_toml_string():
    text = runner.gitleaks_config_toml('a"b\\c', ['x.y', 'q-r'], ['*.a"b'], '/w/.gitleaks.toml')
    parsed = tomllib.loads(text)
    assert len(parsed['allowlists']) == 1 and set(parsed) == {'title', 'extend', 'allowlists'}


def test_the_prepare_step_writes_the_file_and_refuses_what_the_application_would_have(tmp_path, monkeypatch):
    target = tmp_path / 'gitleaks.toml'
    monkeypatch.setattr(runner, 'GITLEAKS_CONFIG_PATH', str(target))
    argv = ['dir', '--config', str(target), '.']
    assert runner.gitleaks_prepare(argv, ['docs'], ['*.spec.*'], source_root=str(tmp_path)) is None
    assert tomllib.loads(target.read_text(encoding='utf-8'))['extend'] == {'useDefault': True}
    (tmp_path / '.gitleaks.toml').write_text('[extend]\nuseDefault = true\n', encoding='utf-8')
    assert runner.gitleaks_prepare(argv, ['docs'], [], source_root=str(tmp_path)) is None
    assert tomllib.loads(target.read_text(encoding='utf-8'))['extend']['path'] == str(tmp_path / '.gitleaks.toml')
    for dirs, files in ((['a/b'], []), (['*'], []), ([], ['*']), ([], ['x y']), ([f'd{i}' for i in range(51)], [])):
        refusal = runner.gitleaks_prepare(argv, dirs, files, source_root=str(tmp_path))
        assert refusal and refusal[0] == '' and 'refused' in refusal[1], (dirs, files)
    assert runner.gitleaks_prepare(['dir', '.'], [], [], source_root=str(tmp_path))[1].startswith('the argument list')
    assert runner.gitleaks_prepare(['dir', '--config', '/etc/x.toml', '.'], [], [])[1].startswith('the argument list')
    for bad in ('/etc', '../x', 'a/../b', 'a\nb', ''):
        assert runner.gitleaks_prepare(['dir', '--config', str(target), bad], [], [], source_root=str(tmp_path))
    unwritable = tmp_path / 'no-such-dir' / 'gitleaks.toml'
    monkeypatch.setattr(runner, 'GITLEAKS_CONFIG_PATH', str(unwritable))
    refusal = runner.gitleaks_prepare(['dir', '--config', str(unwritable), '.'], [], [], source_root=str(tmp_path))
    assert refusal and 'could not be written' in refusal[1]


def test_a_repository_config_that_is_a_link_or_too_large_is_not_extended(tmp_path, capsys):
    (tmp_path / 'real.toml').write_text('x', encoding='utf-8')
    os.symlink(tmp_path / 'real.toml', tmp_path / '.gitleaks.toml')
    assert runner.gitleaks_repo_config(str(tmp_path)) == (None, 'not a regular file')
    os.unlink(tmp_path / '.gitleaks.toml')
    (tmp_path / '.gitleaks.toml').write_bytes(b'#' * (runner.GITLEAKS_REPO_CONFIG_MAX_BYTES + 1))
    assert runner.gitleaks_repo_config(str(tmp_path))[0] is None
    os.unlink(tmp_path / '.gitleaks.toml')
    assert runner.gitleaks_repo_config(str(tmp_path)) == (None, None)


def test_run_scanner_starts_gitleaks_with_the_application_argument_list(tmp_path, monkeypatch):
    calls = []
    config = tmp_path / 'gitleaks.toml'
    monkeypatch.setattr(runner, 'GITLEAKS_CONFIG_PATH', str(config))
    monkeypatch.setattr(runner, 'SOURCE_PATH', str(tmp_path / 'src'))

    def process(argv):
        calls.append(argv)
        return 0, runner.StderrTail(b'')

    monkeypatch.setattr(runner, 'run_scanner_process', process)
    monkeypatch.setenv('GITLEAKS_VERSION', '8.30.1')
    report, exit_file, meta = tmp_path / 'r' / 'g.json', tmp_path / 'g.exit', tmp_path / 'g.meta'
    argv = ['--scanner', 'Gitleaks', '--report-kind', 'gitleaks_report', '--report', str(report),
            '--exit-file', str(exit_file), '--meta-file', str(meta), '--attempt', '1',
            '--gitleaks-exclude-dir=docs', '--gitleaks-exclude-file=*_test.go', '--',
            'dir', '--no-banner', '--redact', '--config', str(config), '.']
    assert runner.run_scanner(argv) == 0
    assert calls == [['gitleaks', 'dir', '--no-banner', '--redact', '--config', str(config), '.']]
    assert exit_file.read_text() == '0'
    assert json.loads(meta.read_text())['scanner_version'] == '8.30.1'
    assert _excluded(_paths(config.read_text(encoding='utf-8')), 'docs/a.md')


def test_run_scanner_does_not_start_gitleaks_when_the_configuration_is_refused(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(runner, 'run_scanner_process', lambda argv: calls.append(argv) or (0, runner.StderrTail(b'')))
    exit_file, meta = tmp_path / 'g.exit', tmp_path / 'g.meta'
    argv = ['--scanner', 'Gitleaks', '--report-kind', 'gitleaks_report', '--report', str(tmp_path / 'g.json'),
            '--exit-file', str(exit_file), '--meta-file', str(meta), '--attempt', '1',
            '--gitleaks-exclude-file=*', '--', 'dir', '--config', runner.GITLEAKS_CONFIG_PATH, '.']
    assert runner.run_scanner(argv) == 0
    assert calls == [] and exit_file.read_text() == str(runner.GITLEAKS_NOT_STARTED) == '78'
    assert 'refused' in json.loads(meta.read_text())['error_tail']


# -- constants the runner image and the application keep equal ------------------------------------------------------------

def test_the_runner_and_the_application_agree_on_the_config_path_the_lists_and_the_flags():
    assert runner.GITLEAKS_CONFIG_PATH == k8s.GITLEAKS_CONFIG_PATH
    assert runner.GITLEAKS_EXCLUDE_DIR_RE.pattern == k8s.GITLEAKS_EXCLUDE_DIR_RE.pattern
    assert runner.GITLEAKS_EXCLUDE_FILE_RE.pattern == k8s.GITLEAKS_EXCLUDE_FILE_RE.pattern
    assert runner.GITLEAKS_EXCLUDE_MAX == k8s.GITLEAKS_EXCLUDE_MAX
    assert runner.SOURCE_PATH == k8s.SOURCE_PATH
    source = (ROOT / 'scan-runner' / 'runner.py').read_text(encoding='utf-8')
    assert k8s.GITLEAKS_EXCLUDE_DIR_FLAG in source and k8s.GITLEAKS_EXCLUDE_FILE_FLAG in source
    assert runner.GITLEAKS_REPO_CONFIG_NAME == '.gitleaks.toml'


def test_the_runner_image_pins_gitleaks_by_version_and_digest_and_checks_the_download():
    text = (ROOT / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')
    assert re.search(r'^ARG GITLEAKS_VERSION=8\.30\.1\nARG GITLEAKS_SHA256=[0-9a-f]{64}$', text, re.M)
    assert 'GITLEAKS_VERSION=${GITLEAKS_VERSION}' in text
    assert re.search(r'echo "\$\{GITLEAKS_SHA256\}  /tmp/downloads/gitleaks\.tar\.gz" \| sha256sum --strict --check -', text)
    assert 'tar -xzf /tmp/downloads/gitleaks.tar.gz -C /opt/tools gitleaks' in text
    assert '/opt/tools/gitleaks' in text.split('chmod 0755', 1)[1].split('\n', 1)[0]


# -- exit codes ---------------------------------------------------------------------------------------------------------

def test_exit_codes_have_sentences_and_a_finding_is_not_one_of_them():
    assert diagnostics.explain_exit_code('Gitleaks', 0) is None            # `--exit-code 0`: findings are exit 0
    one = diagnostics.explain_exit_code('Gitleaks', 1)
    assert one is not None and 'exit code 1' in str(one)
    assert diagnostics.explain_exit_code('Gitleaks', runner.GITLEAKS_NOT_STARTED) is not None
    assert diagnostics.explain_exit_code('Gitleaks', 137) is not None      # killed: the generic OOM sentence
    assert diagnostics.explain_exit_code('Gitleaks', 2) is None
    assert set(diagnostics.GITLEAKS_EXIT_CODES) == {1, 78}
    assert diagnostics.SCANNER_EXIT_CODES['Gitleaks'] is diagnostics.GITLEAKS_EXIT_CODES


def test_a_clean_report_is_a_json_array_the_parser_accepts():
    import io
    from services.parsers.secrets import GitleaksParser
    ok, complete, _notes, summary = GitleaksParser().describe_report(io.BytesIO(b'[]'), 'g.json')
    assert ok is True and summary == {'secrets': 0}
    finding = [{'RuleID': 'aws-access-token', 'Description': 'AWS', 'File': 'src/a.py', 'StartLine': 3,
                'Secret': 'REDACTED', 'Match': 'key = REDACTED'}]
    parsed = GitleaksParser().parse(io.BytesIO(json.dumps(finding).encode()), 'g.json')
    assert len(parsed) == 1 and parsed[0].file_path == 'src/a.py'
