"""AIR-06: Trivy and OSV-Scanner read their databases from a volume the installation provides, or not offline at all.

`MANUAL_SCAN_TRIVY_OFFLINE` / `MANUAL_SCAN_OSV_OFFLINE` switched the scanners offline without any database reaching the
pod, so a scan could only fail. One setting replaces them: `MANUAL_SCAN_SCANNER_DB_VOLUME = pvc/<name>` (a ConfigMap
holds 1 MiB; the Trivy database is hundreds of MB). Its layout: `trivy/db`, `trivy/java-db`, `osv/osv-scalibr/<eco>`.
The Trivy mirror (`MANUAL_SCAN_TRIVY_DB_REPOSITORY`) now brings the Java database from the same mirror too.
"""
import json
import zipfile
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests.test_air_04_semgrep_local_rules import _Service, _Task, _Unavailable, _manifest, _runner


def _settings(**values):
    return ms.ManualScanSettings(service=_Service(values))


def _job(snapshot):
    return SimpleNamespace(attempt=1, config_snapshot=snapshot, scope_snapshot={})


def _argv(scanner, snapshot, scope=None):
    return k8s.scanner_argv(scanner, report_path='/reports/r.json',
                            scope_paths=scope or ([] if scanner != 'Trivy Image' else [f'reg/app@sha256:{"c" * 64}']),
                            job=_job(snapshot))


# -- the setting --------------------------------------------------------------------------------------------------------

def test_the_database_volume_is_a_claim_only():
    from services import setting_registry as registry
    spec = registry.spec_for('MANUAL_SCAN_SCANNER_DB_VOLUME')
    assert spec is not None and spec.default == '' and spec.edit_role == registry.ADMIN
    for good in ('', 'pvc/scanner-db', 'pvc/db.v2'):
        assert registry.parse(spec, good) == good
    for bad in ('configmap/scanner-db', 'hostpath/db', 'pvc/', 'pvc/DB', 'scanner-db'):
        with pytest.raises(registry.SettingValueError):
            registry.parse(spec, bad)
    assert ms.parse_scanner_db_volume('pvc/scanner-db') == 'scanner-db'
    assert ms.parse_scanner_db_volume('') is None
    with pytest.raises(ms.ManualScanConflict, match='pvc/<name>'):
        ms.parse_scanner_db_volume('configmap/scanner-db')


def test_the_two_offline_switches_are_gone():
    from routes.config import SETTINGS_KEY_CATEGORY, SETTINGS_SWITCHES
    settings = _settings(MANUAL_SCAN_TRIVY_OFFLINE='true', MANUAL_SCAN_OSV_OFFLINE='true')
    assert not hasattr(settings, 'trivy_offline') and not hasattr(settings, 'osv_offline')
    for key in ('MANUAL_SCAN_TRIVY_OFFLINE', 'MANUAL_SCAN_OSV_OFFLINE'):
        assert key not in SETTINGS_KEY_CATEGORY and key not in SETTINGS_SWITCHES
    from services import manual_scan_scm_service as scm
    snapshot = scm.build_config_snapshot(_settings(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db'), ['Trivy'])
    assert snapshot['scanner_db_volume'] == 'pvc/scanner-db'
    assert 'trivy_offline' not in snapshot and 'osv_offline' not in snapshot


# -- argv ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('scanner', ['Trivy', 'Trivy Image'])
def test_offline_trivy_skips_both_databases_and_uses_one_cache_dir(scanner):
    argv = _argv(scanner, {'scanner_db_volume': 'pvc/scanner-db', 'trivy_db_repository': 'mirror.example/trivy-db:2'})
    for flag in ('--skip-db-update', '--skip-java-db-update', '--offline-scan'):
        assert flag in argv
    assert argv[argv.index('--cache-dir') + 1] == k8s.TRIVY_CACHE_DIR
    assert '--db-repository' not in argv and '--java-db-repository' not in argv    # the volume wins


@pytest.mark.parametrize('scanner', ['Trivy', 'Trivy Image'])
def test_the_mirror_brings_the_java_database_too(scanner):
    argv = _argv(scanner, {'trivy_db_repository': 'registry.internal:5000/aquasec/trivy-db:2'})
    assert argv[argv.index('--db-repository') + 1] == 'registry.internal:5000/aquasec/trivy-db:2'
    assert argv[argv.index('--java-db-repository') + 1] == 'registry.internal:5000/aquasec/trivy-java-db:1'
    assert '--skip-db-update' not in argv
    assert argv[argv.index('--cache-dir') + 1] == k8s.TRIVY_CACHE_DIR


@pytest.mark.parametrize('mirror, java', [
    ('registry.internal/aquasec/trivy-db', 'registry.internal/aquasec/trivy-java-db:1'),
    ('registry.internal/trivy-db:2', 'registry.internal/trivy-java-db:1'),
    ('trivy-db:2', 'trivy-java-db:1'),
])
def test_the_java_mirror_is_derived_by_the_repository_name(mirror, java):
    assert k8s.java_db_repository(mirror) == java


def test_a_mirror_that_cannot_be_paired_is_refused_rather_than_leaking_to_ghcr():
    with pytest.raises(ms.ManualScanConflict, match='trivy-db'):
        _argv('Trivy', {'trivy_db_repository': 'registry.internal/vulndb:2'})


def test_online_trivy_and_osv_are_unchanged_but_trivy_image_gets_the_cache_dir():
    fs = _argv('Trivy', {})
    assert '--skip-db-update' not in fs and '--db-repository' not in fs
    image = _argv('Trivy Image', {})
    assert image[image.index('--cache-dir') + 1] == k8s.TRIVY_CACHE_DIR
    assert '--offline' not in _argv('OSV-Scanner', {})


def test_offline_osv_reads_the_mounted_database():
    assert '--offline' in _argv('OSV-Scanner', {'scanner_db_volume': 'pvc/scanner-db'})


# -- manifest -----------------------------------------------------------------------------------------------------------

def test_the_claim_is_mounted_read_only_where_each_scanner_reads_its_database():
    snapshot = {'scanner_db_volume': 'pvc/scanner-db', 'semgrep_ruleset': ms.SEMGREP_BUNDLED_RULES_PATH}
    tasks = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'OSV-Scanner', ['osv_report']),
             _Task(3, 'Semgrep', ['semgrep_report'])]
    manifest = _manifest(snapshot, tasks)
    pod = manifest['spec']['template']['spec']
    assert {'name': 'scanner-db', 'persistentVolumeClaim': {'claimName': 'scanner-db', 'readOnly': True}} \
        in pod['volumes']
    containers = {c['name']: c for c in pod['initContainers'] + pod['containers']}
    mounts = {name: [m for m in c.get('volumeMounts', []) if m['name'] == 'scanner-db']
              for name, c in containers.items()}
    assert mounts.pop('scanner-trivy') == [
        {'name': 'scanner-db', 'mountPath': f'{k8s.TRIVY_CACHE_DIR}/db', 'subPath': 'trivy/db', 'readOnly': True},
        {'name': 'scanner-db', 'mountPath': f'{k8s.TRIVY_CACHE_DIR}/java-db', 'subPath': 'trivy/java-db',
         'readOnly': True}]
    assert mounts.pop('scanner-osv') == [
        {'name': 'scanner-db', 'mountPath': k8s.OSV_DB_PATH, 'subPath': 'osv', 'readOnly': True}]
    assert all(found == [] for found in mounts.values())
    assert {'name': 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', 'value': k8s.OSV_DB_PATH} in containers['scanner-osv']['env']
    assert k8s.admission_violations(manifest) == []


def _db_manifest():
    snapshot = {'scanner_db_volume': 'pvc/scanner-db', 'semgrep_ruleset': ms.SEMGREP_BUNDLED_RULES_PATH}
    tasks = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'OSV-Scanner', ['osv_report'])]
    return _manifest(snapshot, tasks)


def _db_mounts(manifest):
    pod = manifest['spec']['template']['spec']
    return [m for c in pod.get('initContainers', []) + pod['containers'] for m in c.get('volumeMounts', [])
            if m['name'] == 'scanner-db']


def test_a_scan_mounts_only_the_scanner_db_subpaths():
    """K8S-1 4.3: the shipped manifest uses only the five directories (INT-09-MVN-B added `maven`), and nothing else of
    the claim is mountable."""
    assert k8s.SCANNER_DB_SUBPATHS == ('osv', 'trivy/db', 'trivy/java-db', 'depcheck', 'maven')
    manifest = _db_manifest()
    assert {m['subPath'] for m in _db_mounts(manifest)} <= set(k8s.SCANNER_DB_SUBPATHS)
    for bad in (None, 'staging', 'trivy', 'trivy/db/..', '.lock', 'osv/osv-scalibr', 'gen-1/osv'):
        broken = _db_manifest()
        mount = _db_mounts(broken)[0]
        if bad is None:
            mount.pop('subPath')
        else:
            mount['subPath'] = bad
        assert any('scanner-db volume may only be mounted as one of its subPaths' in v
                   for v in k8s.admission_violations(broken)), bad


def test_an_init_container_cannot_mount_the_scanner_db_root_either():
    manifest = _db_manifest()
    pod = manifest['spec']['template']['spec']
    init = dict(pod['containers'][0])
    init['name'] = 'sneaky-init'
    init['volumeMounts'] = [{'name': 'scanner-db', 'mountPath': '/db-root', 'readOnly': True}]
    pod['initContainers'] = list(pod.get('initContainers') or []) + [init]
    assert any('sneaky-init: the scanner-db volume may only be mounted' in v
               for v in k8s.admission_violations(manifest))


def test_the_scanner_db_claim_must_be_read_only_in_the_volume_and_in_every_mount():
    """K8S-1 4.3: a writable claim or a writable mount of it is refused (the updater is the only writer, in its own pod)."""
    writable_claim = _db_manifest()
    for volume in writable_claim['spec']['template']['spec']['volumes']:
        if volume['name'] == 'scanner-db':
            volume['persistentVolumeClaim']['readOnly'] = False
    assert any('volume scanner-db: a persistentVolumeClaim must be read-only' in v
               for v in k8s.admission_violations(writable_claim))
    no_flag = _db_manifest()
    for volume in no_flag['spec']['template']['spec']['volumes']:
        if volume['name'] == 'scanner-db':
            volume['persistentVolumeClaim'].pop('readOnly')
    assert any('a persistentVolumeClaim must be read-only' in v for v in k8s.admission_violations(no_flag))
    writable_mount = _db_manifest()
    _db_mounts(writable_mount)[0]['readOnly'] = False
    assert any('volume scanner-db must be mounted read-only' in v
               for v in k8s.admission_violations(writable_mount))
    unflagged_mount = _db_manifest()
    _db_mounts(unflagged_mount)[0].pop('readOnly')
    assert any('volume scanner-db must be mounted read-only' in v
               for v in k8s.admission_violations(unflagged_mount))


def test_no_database_volume_online_or_without_a_database_scanner():
    for snapshot, tasks in (({}, [_Task(1, 'Trivy', ['trivy_report'])]),
                            ({'scanner_db_volume': 'pvc/scanner-db', 'semgrep_ruleset': ms.SEMGREP_BUNDLED_RULES_PATH},
                             [_Task(3, 'Semgrep', ['semgrep_report'])])):
        pod = _manifest(snapshot, tasks)['spec']['template']['spec']
        assert all(v['name'] != 'scanner-db' for v in pod['volumes'])


def test_a_malformed_frozen_database_volume_is_not_dispatched():
    with pytest.raises(ms.ManualScanConflict, match='pvc/<name>'):
        _manifest({'scanner_db_volume': 'configmap/db'}, [_Task(1, 'Trivy', ['trivy_report'])])


# -- readiness ----------------------------------------------------------------------------------------------------------

def _db_row(**values):
    from services.scan_readiness_service import check_readiness
    values.setdefault('MANUAL_SCAN_SCANNERS', 'Trivy,OSV-Scanner')
    rows = check_readiness(None, settings=_settings(**values), client=_Unavailable())['checks']
    return next((row for row in rows if row['key'] == 'scanner_db'), None)


def test_readiness_names_where_scanner_databases_come_from():
    offline = _db_row(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
    assert offline['status'] == 'ready' and 'pvc/scanner-db' in offline['detail']
    mirror = _db_row(MANUAL_SCAN_TRIVY_DB_REPOSITORY='registry.internal/trivy-db:2')
    assert mirror['status'] == 'ready' and 'registry.internal/trivy-java-db:1' in mirror['detail']
    online = _db_row()
    assert online['status'] == 'ready' and 'ghcr.io' in online['detail']
    for broken in ({'MANUAL_SCAN_SCANNER_DB_VOLUME': 'configmap/db'},
                   {'MANUAL_SCAN_TRIVY_DB_REPOSITORY': 'registry.internal/vulndb'}):
        row = _db_row(**broken)
        assert row['status'] == 'blocked' and row['remediation'], broken
    assert _db_row(MANUAL_SCAN_SCANNERS='Semgrep') is None


# -- runner: db_version -------------------------------------------------------------------------------------------------

def _metadata(directory, version, updated):
    directory.mkdir(parents=True)
    (directory / 'metadata.json').write_text(json.dumps(
        {'Version': version, 'NextUpdate': '2026-09-30T18:00:00Z', 'UpdatedAt': updated,
         'DownloadedAt': '2026-09-29T19:00:00Z'}))


def test_the_trivy_db_version_names_both_databases(tmp_path):
    runner = _runner()
    _metadata(tmp_path / 'db', 2, '2026-09-29T18:00:00.123Z')
    _metadata(tmp_path / 'java-db', 1, '2026-09-29T01:00:00Z')
    argv = ['fs', '--cache-dir', str(tmp_path), '--skip-db-update']
    assert runner.scanner_db_version('Trivy', argv, {}) == 'trivy-db 2 2026-09-29T18:00:00Z; java-db 1 2026-09-29T01:00:00Z'
    (tmp_path / 'java-db' / 'metadata.json').unlink()
    assert runner.scanner_db_version('Trivy Image', argv, {}) == 'trivy-db 2 2026-09-29T18:00:00Z'
    assert runner.scanner_db_version('Trivy', ['fs', '--cache-dir', str(tmp_path / 'none')], {}) is None


def test_the_osv_db_version_is_the_oldest_dump_in_the_local_databases(tmp_path):
    runner = _runner()
    for eco, stamp in (('npm', (2026, 9, 28, 10, 0, 0)), ('PyPI', (2026, 9, 29, 7, 30, 0))):
        (tmp_path / 'osv-scalibr' / eco).mkdir(parents=True)
        with zipfile.ZipFile(tmp_path / 'osv-scalibr' / eco / 'all.zip', 'w') as archive:
            archive.writestr(zipfile.ZipInfo('GHSA-x.json', date_time=stamp), '{}')
    env = {'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(tmp_path)}
    assert runner.scanner_db_version('OSV-Scanner', ['--offline'], env) == 'osv offline 2026-09-28T10:00:00 (2 ecosystems)'
    # INT-02-F6: one stale ecosystem shows; the line keeps its format, so readiness' regex still reads it
    assert runner.scanner_db_version('OSV-Scanner', ['--format', 'json'], {}) == 'osv online'
    assert runner.scanner_db_version('Semgrep', ['scan'], {}) is None


def test_run_scanner_records_the_db_version(tmp_path, monkeypatch):
    runner = _runner()
    monkeypatch.setattr(runner, '_run', lambda argv: 0)
    _metadata(tmp_path / 'cache' / 'db', 2, '2026-09-29T18:00:00Z')
    meta = tmp_path / 'meta.json'
    runner.run_scanner(['--scanner', 'Trivy', '--report-kind', 'trivy_report', '--report', str(tmp_path / 'r' / 'x'),
                        '--exit-file', str(tmp_path / 'exit'), '--meta-file', str(meta), '--attempt', '1', '--',
                        'fs', '--cache-dir', str(tmp_path / 'cache')])
    assert json.loads(meta.read_text())['db_version'] == 'trivy-db 2 2026-09-29T18:00:00Z'


# -- runner: an offline OSV scan with no dump on the volume does not start ---------------------------------------------------

def _osv_dump(root, ecosystem='PyPI', stamp=(2026, 9, 28, 10, 0, 0)):
    """A hand-filled volume: a real all.zip and no `.complete` (AIR-06)."""
    (root / 'osv-scalibr' / ecosystem).mkdir(parents=True)
    with zipfile.ZipFile(root / 'osv-scalibr' / ecosystem / 'all.zip', 'w') as archive:
        archive.writestr(zipfile.ZipInfo('GHSA-x.json', date_time=stamp), '{}')


def _run_osv(runner, tmp_path, scanner_argv, env, monkeypatch):
    started = []
    monkeypatch.setattr(runner, 'run_scanner_process', lambda argv: (started.append(argv) or (0, b'')))
    monkeypatch.delenv('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY', raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    out = tmp_path / 'out'
    runner.run_scanner(['--scanner', 'OSV-Scanner', '--report-kind', 'osv', '--report', str(out / 'r.json'),
                        '--exit-file', str(out / 'exit'), '--meta-file', str(out / 'meta.json'), '--attempt', '1', '--',
                        *scanner_argv])
    return int((out / 'exit').read_text()), json.loads((out / 'meta.json').read_text()), started


def test_an_offline_osv_scan_needs_one_ecosystem_dump():
    runner = _runner()
    import tempfile
    from pathlib import Path
    argv = ['--format', 'json', '--offline', '-r', '/src']
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        env = {'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(root)}
        for label, prepare in (
                ('an empty directory', lambda: None),
                ('osv-scalibr with no ecosystem', lambda: (root / 'osv-scalibr').mkdir()),
                ('an ecosystem directory without all.zip', lambda: (root / 'osv-scalibr' / 'npm').mkdir()),
                ('an all.zip with no bytes', lambda: (root / 'osv-scalibr' / 'npm' / 'all.zip').write_bytes(b''))):
            prepare()
            version, message = runner.osv_offline_prepare(argv, env)
            assert version == 'osv offline: no local database', label
            assert 'no OSV database in' in message and 'would have read as clean' in message, label
        assert runner.osv_offline_prepare(argv, {})[0] == 'osv offline: no local database'
        assert runner.osv_offline_prepare(argv, {'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(root / 'missing')})
        # a hand-filled volume has no `.complete` and still passes: the guard is "data present"
        _osv_dump(root, 'PyPI')
        assert not (root / '.complete').exists() and not list(root.rglob('.complete'))
        assert runner.osv_offline_prepare(argv, env) is None
        # an online scan reads no local database and is never refused
        assert runner.osv_offline_prepare(['--format', 'json', '-r', '/src'], {}) is None


def test_run_scanner_does_not_start_an_offline_osv_scan_on_an_empty_volume(tmp_path, monkeypatch):
    runner = _runner()
    (tmp_path / 'db').mkdir()
    code, meta, started = _run_osv(runner, tmp_path, ['--format', 'json', '--offline', '-r', '/src'],
                                   {'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(tmp_path / 'db')}, monkeypatch)
    assert code == runner.OSV_NOT_STARTED == 78 and started == []
    assert code not in k8s.SCANNER_FINDINGS_EXIT_CODES['OSV-Scanner'], 'the dashboard must read it as a failure'
    assert meta['exit_code'] == 78 and meta['db_version'] == 'osv offline: no local database'
    assert 'no OSV database in' in meta['error_tail'] and 'Traceback' not in meta['error_tail']


def test_run_scanner_starts_an_offline_osv_scan_on_a_hand_filled_volume(tmp_path, monkeypatch):
    runner = _runner()
    _osv_dump(tmp_path / 'db')
    code, meta, started = _run_osv(runner, tmp_path, ['--format', 'json', '--offline', '-r', '/src'],
                                   {'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(tmp_path / 'db')}, monkeypatch)
    assert code == 0 and len(started) == 1 and started[0][0] == 'osv-scanner'
    assert meta['db_version'] == 'osv offline 2026-09-28T10:00:00 (1 ecosystem)' and 'error_tail' not in meta


def test_run_scanner_starts_an_online_osv_scan_without_a_volume(tmp_path, monkeypatch):
    runner = _runner()
    code, meta, started = _run_osv(runner, tmp_path, ['--format', 'json', '-r', '/src'], {}, monkeypatch)
    assert code == 0 and len(started) == 1 and meta['db_version'] == 'osv online'


def test_the_dashboard_explains_an_osv_scan_that_was_not_started():
    from services import scan_diagnostics_service as diagnostics
    from services.manual_scan_callback_service import _exit_code_is_failure
    assert _exit_code_is_failure('OSV-Scanner', 78) is True and _exit_code_is_failure('OSV-Scanner', 1) is False
    text = str(diagnostics.explain_exit_code('OSV-Scanner', 78))
    assert 'was not started (exit code 78)' in text and 'would have read as clean' in text


# -- database-backed: the detail page and migration 171 -----------------------------------------------------------------

from tests.manual_scan_test_utils import ManualScanTestBase  # noqa: E402


class DatabaseBackedTestCase(ManualScanTestBase):

    def test_the_task_shows_its_database_and_rules_versions(self):
        from models import db
        from models.manual_scan import ManualScanTask
        self.enable_manual_scans()
        job = self.enqueue()
        task = ManualScanTask.query.filter_by(job_id=job.id).one()
        task.db_version = 'trivy-db 2 2026-09-29T18:00:00Z'
        task.ruleset_version = 'sha256:' + 'd' * 64
        db.session.commit()
        self.login(self.maintainer.id)
        html = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
        self.assertIn('database trivy-db 2 2026-09-29T18:00:00Z', html)
        self.assertIn('rules sha256:' + 'd' * 12, html)

    def _rows(self):
        from models import db
        from sqlalchemy import text
        return dict(db.session.execute(text(
            "SELECT key, value FROM system_setting WHERE key IN "
            "('MANUAL_SCAN_TRIVY_OFFLINE', 'MANUAL_SCAN_OSV_OFFLINE')")).all())

    def _seed(self, trivy, osv):
        from models import db
        from models.dashboard import SystemSetting
        db.session.add_all([SystemSetting(key='MANUAL_SCAN_TRIVY_OFFLINE', value=trivy),
                            SystemSetting(key='MANUAL_SCAN_OSV_OFFLINE', value=osv)])
        db.session.commit()

    def test_migration_171_deletes_the_switched_off_rows(self):
        from services.migration_service import _migrate_171_drop_scanner_offline_switches
        self._seed('false', 'false')
        _migrate_171_drop_scanner_offline_switches(self.app)
        self.assertEqual(self._rows(), {})
        _migrate_171_drop_scanner_offline_switches(self.app)       # safe to run again

    def test_migration_171_refuses_while_a_switch_is_on(self):
        from services.migration_service import _migrate_171_drop_scanner_offline_switches
        self._seed('false', 'true')
        with self.assertLogs('services.migration_service', level='ERROR') as logs, \
                self.assertRaises(RuntimeError):
            _migrate_171_drop_scanner_offline_switches(self.app)
        self.assertIn('MANUAL_SCAN_OSV_OFFLINE', '\n'.join(logs.output))
        self.assertEqual(self._rows(), {'MANUAL_SCAN_TRIVY_OFFLINE': 'false', 'MANUAL_SCAN_OSV_OFFLINE': 'true'})

    def test_migration_171_deletes_an_on_switch_once_the_volume_keeps_it_offline(self):
        from models import db
        from models.dashboard import SystemSetting
        from services.migration_service import _migrate_171_drop_scanner_offline_switches
        self._seed('true', 'false')
        db.session.add(SystemSetting(key='MANUAL_SCAN_SCANNER_DB_VOLUME', value='pvc/scanner-db'))
        db.session.commit()
        _migrate_171_drop_scanner_offline_switches(self.app)
        self.assertEqual(self._rows(), {})
