"""AIR-04: Semgrep scans can run from locally mounted rules, with the Semgrep Registry refused.

One setting, `MANUAL_SCAN_SEMGREP_RULES_VOLUME` (`configmap/<name>` or `pvc/<name>`), switches it on. The rules are the
customer's own: the Semgrep Registry rules may not be distributed in our image (Semgrep Rules License v1.0), so none
are bundled. When it is set, the volume is mounted read-only at `/rules/semgrep`, `--config` is only that path,
registry packs and URLs are refused with a reason instead of producing a clean scan, and metrics are off.
"""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms

ROOT = Path(__file__).resolve().parent.parent
LOCAL = ms.SEMGREP_LOCAL_RULES_PATH


class _Service:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)

    def get_strict(self, key, default=None):
        # SettingsService.get_strict: the same answer when the backend can be read (the feed decision reads strictly)
        return self.values.get(key, default)


def _settings(**values):
    return ms.ManualScanSettings(service=_Service(values))


class _Task:
    def __init__(self, task_id, scanner, kinds):
        self.id, self.scanner, self.scope_paths, self.expected_report_kinds = task_id, scanner, [], kinds


def _job(snapshot):
    return SimpleNamespace(
        id=7, attempt=1, config_snapshot=snapshot, scope_snapshot={}, k8s_namespace='scan-runner', deadline_at=None,
        scm_uri='https://gitlab.example/g/p.git', ref='main', commit_sha='a' * 40, scm_project_path='g/p',
        environment_id=3)


_DIGEST = 'sha256:' + 'b' * 64
_MANIFEST_SETTINGS = {'MANUAL_SCAN_AGENT_IMAGE': f'registry.example/scan-runner@{_DIGEST}'}


def _manifest(snapshot, tasks, **values):
    return k8s.build_job_manifest(_job(snapshot), tasks, callback_base_url='https://secops.example',
                                  callback_secret='cb', clone_secret='clone', namespace='scan-runner',
                                  service_account='scan-runner', settings=_settings(**dict(_MANIFEST_SETTINGS, **values)))


# -- the setting --------------------------------------------------------------------------------------------------------

def test_the_volume_setting_accepts_a_configmap_or_a_claim_and_nothing_else():
    from services import setting_registry as registry
    spec = registry.spec_for('MANUAL_SCAN_SEMGREP_RULES_VOLUME')
    assert spec is not None and spec.default == '' and spec.edit_role == registry.ADMIN
    for good in ('', 'configmap/semgrep-rules', 'pvc/rules.v2', 'configmap/a'):
        assert registry.parse(spec, good) == good
    for bad in ('hostpath/rules', 'secret/rules', 'configmap/', 'configmap/Rules', 'pvc/-rules', 'rules',
                'configmap/rules/extra', 'configmap/' + 'a' * 254):
        with pytest.raises(registry.SettingValueError):
            registry.parse(spec, bad)


def test_the_volume_value_is_read_into_a_kind_and_a_name():
    assert ms.parse_semgrep_rules_volume('') is None
    assert ms.parse_semgrep_rules_volume('configmap/semgrep-rules') == ('configmap', 'semgrep-rules')
    assert ms.parse_semgrep_rules_volume(' pvc/rules.v2 ') == ('pvc', 'rules.v2')
    with pytest.raises(ms.ManualScanConflict, match='configmap/<name> or pvc/<name>'):
        ms.parse_semgrep_rules_volume('hostpath/etc')


# -- rulesets -----------------------------------------------------------------------------------------------------------

def test_local_rules_replace_the_registry_packs():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULES_VOLUME='configmap/semgrep-rules',
                         MANUAL_SCAN_SEMGREP_RULESET='p/default,p/secrets')
    # AIR-08 (K3a): the bundled open rules run beside the volume by default; a scan may still pick the volume alone.
    assert settings.semgrep_rulesets == (LOCAL, ms.SEMGREP_BUNDLED_RULES_PATH)
    options = ms.semgrep_ruleset_options(settings)
    assert [option['value'] for option in options] == [LOCAL, ms.SEMGREP_BUNDLED_RULES_PATH]
    assert ms.normalize_semgrep_rulesets(None, settings) == (LOCAL, ms.SEMGREP_BUNDLED_RULES_PATH)
    assert ms.normalize_semgrep_rulesets([LOCAL], settings) == (LOCAL,)


@pytest.mark.parametrize('value', ['p/default', 'r/python.lang.security', 'https://rules.example/r.yml',
                                   'http://rules.example/r.yml'])
def test_a_registry_pack_or_url_is_refused_with_its_reason_when_rules_are_local(value):
    settings = _settings(MANUAL_SCAN_SEMGREP_RULES_VOLUME='pvc/rules')
    with pytest.raises(ms.ManualScanConflict, match='local rules only'):
        ms.normalize_semgrep_rulesets([value], settings)


def test_without_the_volume_the_registry_catalog_is_unchanged():
    # PROD-02-F2-4: once an administrator turned the Registry rules on
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default', MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true')
    assert settings.semgrep_rulesets == ('p/default',)
    assert 'p/security-audit' in [option['value'] for option in ms.semgrep_ruleset_options(settings)]


def test_the_snapshot_freezes_the_volume():
    from services import manual_scan_scm_service as scm
    settings = _settings(MANUAL_SCAN_SEMGREP_RULES_VOLUME='configmap/semgrep-rules')
    snapshot = scm.build_config_snapshot(settings, ['Semgrep'])
    assert snapshot['semgrep_rules_volume'] == 'configmap/semgrep-rules'
    assert snapshot['semgrep_rulesets'] == [LOCAL, ms.SEMGREP_BUNDLED_RULES_PATH]      # AIR-08 K3a
    assert scm.build_config_snapshot(_settings(), ['Semgrep'])['semgrep_rules_volume'] == ''


# -- argv ---------------------------------------------------------------------------------------------------------------

def test_local_argv_reads_only_the_mounted_path_and_sends_no_metrics():
    job = _job({'semgrep_ruleset': LOCAL, 'semgrep_rules_volume': 'configmap/semgrep-rules'})
    argv = k8s.scanner_argv('Semgrep', report_path='/reports/s.sarif', scope_paths=[], job=job)
    configs = [argv[i + 1] for i, arg in enumerate(argv) if arg == '--config']
    assert configs == [LOCAL]
    assert argv[argv.index('--metrics') + 1] == 'off'


def test_a_snapshot_mixing_local_rules_and_a_registry_pack_is_not_dispatched():
    job = _job({'semgrep_ruleset': f'{LOCAL},p/default', 'semgrep_rules_volume': 'pvc/rules'})
    with pytest.raises(ms.ManualScanConflict, match='local rules only'):
        k8s.scanner_argv('Semgrep', report_path='/reports/s.sarif', scope_paths=[], job=job)


def test_registry_mode_argv_is_unchanged():
    job = _job({'semgrep_ruleset': 'p/default'})
    argv = k8s.scanner_argv('Semgrep', report_path='/reports/s.sarif', scope_paths=[], job=job,
                            settings=_settings(MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true'))
    assert '--metrics' not in argv
    assert argv[argv.index('--config') + 1] == 'p/default'


# -- manifest and admission ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize('value, volume', [
    ('configmap/semgrep-rules', {'name': 'semgrep-rules', 'configMap': {'name': 'semgrep-rules', 'defaultMode': 0o444}}),
    ('pvc/rules.v2', {'name': 'semgrep-rules', 'persistentVolumeClaim': {'claimName': 'rules.v2', 'readOnly': True}}),
])
def test_the_manifest_mounts_the_rules_read_only_into_the_semgrep_container_only(value, volume):
    snapshot = {'semgrep_ruleset': LOCAL, 'semgrep_rules_volume': value}
    manifest = _manifest(snapshot, [_Task(1, 'Semgrep', ['semgrep_report']), _Task(2, 'Trivy', ['trivy_report'])])
    pod = manifest['spec']['template']['spec']
    assert volume in pod['volumes']
    mounts = {c['name']: c.get('volumeMounts', []) for c in pod['initContainers'] + pod['containers']}
    rule_mounts = {name: [m for m in ms_ if m['name'] == 'semgrep-rules'] for name, ms_ in mounts.items()}
    assert rule_mounts.pop('scanner-semgrep') == [{'name': 'semgrep-rules', 'mountPath': LOCAL, 'readOnly': True}]
    assert all(found == [] for found in rule_mounts.values())
    assert k8s.admission_violations(manifest) == []


def test_no_rules_volume_without_a_semgrep_task_or_in_registry_mode():
    local = {'semgrep_ruleset': LOCAL, 'semgrep_rules_volume': 'configmap/semgrep-rules'}
    for snapshot, tasks in ((local, [_Task(2, 'Trivy', ['trivy_report'])]),
                            ({'semgrep_ruleset': 'p/default'}, [_Task(1, 'Semgrep', ['semgrep_report'])])):
        pod = _manifest(snapshot, tasks, MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true')['spec']['template']['spec']
        assert all(v['name'] != 'semgrep-rules' for v in pod['volumes'])


def test_admission_refuses_a_writable_configmap_or_claim_and_any_host_path():
    snapshot = {'semgrep_ruleset': LOCAL, 'semgrep_rules_volume': 'pvc/rules'}
    manifest = _manifest(snapshot, [_Task(1, 'Semgrep', ['semgrep_report'])])
    pod = manifest['spec']['template']['spec']
    semgrep = next(c for c in pod['initContainers'] if c['name'] == 'scanner-semgrep')
    mount = next(m for m in semgrep['volumeMounts'] if m['name'] == 'semgrep-rules')
    mount['readOnly'] = False
    assert 'scanner-semgrep: volume semgrep-rules must be mounted read-only' in k8s.admission_violations(manifest)
    mount['readOnly'] = True
    volume = next(v for v in pod['volumes'] if v['name'] == 'semgrep-rules')
    volume['persistentVolumeClaim']['readOnly'] = False
    assert 'volume semgrep-rules: a persistentVolumeClaim must be read-only' in k8s.admission_violations(manifest)
    pod['volumes'] = [{'name': 'semgrep-rules', 'hostPath': {'path': '/srv/rules'}}] + [
        v for v in pod['volumes'] if v['name'] != 'semgrep-rules']
    assert 'volume semgrep-rules: hostPath is not allowed' in k8s.admission_violations(manifest)


def test_a_malformed_frozen_volume_is_not_dispatched():
    snapshot = {'semgrep_ruleset': LOCAL, 'semgrep_rules_volume': 'hostpath/srv'}
    with pytest.raises(ms.ManualScanConflict, match='configmap/<name> or pvc/<name>'):
        _manifest(snapshot, [_Task(1, 'Semgrep', ['semgrep_report'])])


# -- readiness ----------------------------------------------------------------------------------------------------------

class _Unavailable:
    @staticmethod
    def available():
        return False


def _rules_row(**values):
    from services.scan_readiness_service import check_readiness
    values.setdefault('MANUAL_SCAN_SCANNERS', 'Trivy,Semgrep')
    rows = check_readiness(None, settings=_settings(**values), client=_Unavailable())['checks']
    return next((row for row in rows if row['key'] == 'semgrep_rules'), None)


def test_readiness_names_where_semgrep_rules_come_from():
    local = _rules_row(MANUAL_SCAN_SEMGREP_RULES_VOLUME='configmap/semgrep-rules')
    assert local['status'] == 'ready' and 'configmap/semgrep-rules' in local['detail']
    registry = _rules_row(MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true')       # PROD-02-F2-4
    assert registry['status'] == 'ready' and 'Semgrep Registry' in registry['detail']
    broken = _rules_row(MANUAL_SCAN_SEMGREP_RULES_VOLUME='hostpath/srv')
    assert broken['status'] == 'blocked' and broken['remediation']
    assert _rules_row(MANUAL_SCAN_SCANNERS='Trivy') is None


# -- runner: ruleset_version --------------------------------------------------------------------------------------------

def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_main', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _configmap_like(root, files):
    """A ConfigMap volume: each key a symlink to ..data/<key>, ..data a symlink to a timestamped directory."""
    stamp = root / '..2026_09_30_00_00_00.000000001'
    stamp.mkdir()
    for name, text in files.items():
        (stamp / name).write_text(text)
    (root / '..data').symlink_to(stamp.name)
    for name in files:
        (root / name).symlink_to(f'..data/{name}')


def test_the_local_ruleset_version_is_a_stable_digest_of_the_rule_files(tmp_path):
    runner = _runner()
    a, b = tmp_path / 'a', tmp_path / 'b'
    a.mkdir(), b.mkdir()
    _configmap_like(a, {'python.yml': 'rules: [x]\n', 'java.yml': 'rules: [y]\n'})
    for name, text in (('java.yml', 'rules: [y]\n'), ('python.yml', 'rules: [x]\n')):   # other order, no symlinks
        (b / name).write_text(text)
    version = runner.semgrep_ruleset_version(['scan', '--config', str(a), '--metrics', 'off'], {})
    assert version.startswith('sha256:') and len(version) == 71
    assert version == runner.semgrep_ruleset_version(['--config', str(b)], {})
    (b / 'java.yml').write_text('rules: [z]\n')
    assert version != runner.semgrep_ruleset_version(['--config', str(b)], {})


def test_the_registry_ruleset_version_names_the_packs_and_the_semgrep_version():
    runner = _runner()
    argv = ['scan', '--config', 'p/default', '--config', 'p/secrets']
    assert runner.semgrep_ruleset_version(argv, {'SEMGREP_VERSION': '1.177.0'}) == 'p/default,p/secrets@semgrep-1.177.0'


def test_run_scanner_records_the_ruleset_version_for_semgrep_only(tmp_path, monkeypatch):
    runner = _runner()
    monkeypatch.setattr(runner, '_run', lambda argv: 1)
    monkeypatch.setenv('SEMGREP_VERSION', '1.177.0')
    rules = tmp_path / 'rules'
    rules.mkdir()
    (rules / 'r.yml').write_text('rules: []\n')
    for scanner, argv, expected in (
            ('Semgrep', ['scan', '--config', str(rules)], 'sha256:'),
            ('Trivy', ['fs', '--format', 'json'], None)):
        meta = tmp_path / f'{scanner}.json'
        runner.run_scanner(['--scanner', scanner, '--report-kind', 'k', '--report', str(tmp_path / 'r' / 'x'),
                            '--exit-file', str(tmp_path / f'{scanner}.exit'), '--meta-file', str(meta),
                            '--attempt', '1', '--', *argv])
        recorded = json.loads(meta.read_text()).get('ruleset_version')
        if expected is None:
            assert recorded is None
        else:
            assert recorded.startswith(expected)
