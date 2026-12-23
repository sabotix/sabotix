"""MS-GRYPE-01, parts 1 and 2: Anchore Grype as a Run scan scanner.

Plan: internal plan MS-GRYPE-01; measurements: internal review evidence MS-GRYPE-01.
The application builds `grype dir:... --output json --file ...`, the pod's database emptyDir, its admission rules and the
refusals; the runner image carries the binary. No Grype binary, network or database is used: the scanner process is never
started, and the runner's database line is read from a stubbed `grype db status`.
Not run by the implementer on a laptop: the VM runs it.
"""
import copy
import importlib.util
import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_scm_service as scm
import services.manual_scan_service as ms
from services import outbound_registry as outbound
from services import scan_definition_service as sds
from services import scan_diagnostics_service as diagnostics
from services import setting_registry
from tests import manual_scan_golden_manifests as golden
from tests.test_air_04_semgrep_local_rules import _Unavailable

ROOT = Path(__file__).resolve().parent.parent
GRYPE_IMAGE = 'registry.example/scan-runner@' + golden.DIGEST


def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner_ms_grype_01', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _runner()


def _settings(**values):
    merged = dict(golden.RUNNER_SETTINGS, MANUAL_SCAN_SCANNERS='Trivy,Grype')
    merged.update(values)
    return ms.ManualScanSettings(service=golden._Service(merged))


def _job(**snapshot):
    return golden._job(dict({'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''}, **snapshot))


def _task(task_id=7, scanner='Grype', scope=()):
    return SimpleNamespace(id=task_id, scanner=scanner, scope_paths=list(scope),
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))


REPORT = k8s.report_path_for(_task(), 'grype_report')


def _argv(scope=(), **snapshot):
    return k8s.scanner_argv('Grype', report_path=REPORT, scope_paths=list(scope), settings=_settings(), job=_job(**snapshot))


def _manifest(scanners=('Trivy', 'Grype'), snapshot=None, **values):
    tasks = [_task(index + 1, scanner) for index, scanner in enumerate(scanners)]
    return k8s.build_job_manifest(
        _job(**(snapshot or {})), tasks, callback_base_url='https://secops.example', callback_secret='cb',
        clone_secret='clone', namespace='scan-runner', service_account='scan-runner', settings=_settings(**values))


def _pod(manifest):
    return manifest['spec']['template']['spec']


def _containers(manifest):
    pod = _pod(manifest)
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _volumes(manifest):
    return {v['name']: v for v in _pod(manifest)['volumes']}


GIB = 1024 ** 3


def _bytes(quantity):
    match = re.fullmatch(r'(\d+)(Gi|Mi)', quantity)
    return int(match.group(1)) * (GIB if match.group(2) == 'Gi' else 1024 ** 2)


# -- registration -------------------------------------------------------------------------------------------------------

def test_grype_is_registered_wherever_a_scanner_is():
    assert k8s.scanner_is_supported('Grype')
    assert ms.REPORT_KINDS_BY_SCANNER['Grype'] == ('grype_report',)
    assert ms.IMPORT_SCAN_TYPE_BY_SCANNER['Grype'] == 'Anchore Grype'
    assert k8s.SCANNER_CONTAINER_NAMES['Grype'] == 'scanner-grype'
    assert k8s.SCANNER_FINDINGS_EXIT_CODES['Grype'] == ()        # `--fail-on` is never passed: a finding is exit 0
    assert set(setting_registry.RUNNER_SCANNERS) == set(k8s.SCANNER_ARGV_BUILDERS)
    assert set(k8s.SCANNER_ARGV_BUILDERS) == set(ms.REPORT_KINDS_BY_SCANNER) == set(ms.IMPORT_SCAN_TYPE_BY_SCANNER)
    assert 'Grype' in setting_registry.RESOURCE_ROWS


def test_the_import_type_is_the_parser_that_already_exists():
    from services.parsers import _predefined_parsers
    assert ms.import_scan_type('Grype') in _predefined_parsers()


def test_grype_is_not_a_shared_database_scanner_in_part_two():
    job = _job()
    assert 'Grype' not in k8s.DB_SCANNERS
    assert k8s.uses_scanner_db_volume('Grype', job, _settings()) is False
    assert k8s.uses_scanner_db_volume('Grype', _job(scanner_db_volume='pvc/scanner-db'), _settings()) is False


def test_the_scanner_is_not_offered_until_an_administrator_enables_it():
    from routes.manual_scans import _scanner_options
    off = {o['name']: o for o in _scanner_options(_settings(MANUAL_SCAN_SCANNERS='Trivy'))}['Grype']
    assert off['supported'] is False and off['disabled_reason'] == 'not enabled in Settings › Scans'
    on = {o['name']: o for o in _scanner_options(_settings())}['Grype']
    assert on['supported'] is True and on['disabled_reason'] is None
    from routes.config import SETTINGS_SHOWN_DEFAULTS
    assert 'Grype' not in SETTINGS_SHOWN_DEFAULTS['MANUAL_SCAN_SCANNERS']      # K3 a: the code default is unchanged


def test_the_scanner_list_on_the_settings_page_names_grype():
    # RUNNER-01 F10 moved the list of boxes from the template to `routes/config.py`; the template loops over it.
    from routes.config import SETTINGS_REPOSITORY_SCANNERS
    assert SETTINGS_REPOSITORY_SCANNERS[-2:] == ('Gitleaks', 'Grype')
    text = (ROOT / 'templates' / 'settings.html').read_text(encoding='utf-8')
    assert '{% for scanner in repository_scanners %}' in text


# -- the command ----------------------------------------------------------------------------------------------------------

def test_the_command_scans_the_source_tree_with_a_json_report_and_the_default_test_exclusions():
    argv = _argv()
    assert argv[:5] == [f'dir:{k8s.SOURCE_PATH}', '--output', 'json', '--file', REPORT]
    excludes = [argv[i + 1] for i, token in enumerate(argv) if token == '--exclude']
    assert tuple(excludes) == k8s.TRIVY_DEFAULT_SKIP_DIRS == ('**/tests', '**/test', '**/*.Tests')
    assert len(argv) == 5 + 2 * len(k8s.TRIVY_DEFAULT_SKIP_DIRS)
    assert REPORT.endswith('grype--grype-report.json')


def test_the_command_never_fails_on_a_finding_and_never_reads_a_filter():
    argv = _argv()
    assert not any(token.startswith('--fail-on') or token == '-f' for token in argv)
    for flag in ('--only-fixed', '--only-notfixed', '--ignore-states', '--by-cve', '--config', '--platform', '--distro'):
        assert flag not in argv


def test_a_scope_path_is_the_target_and_two_are_refused():
    assert _argv(['services/api'])[0] == f'dir:{k8s.SOURCE_PATH}/services/api'
    with pytest.raises(ms.ManualScanConflict) as caught:
        _argv(['a', 'b'])
    assert 'at most one directory scope' in caught.value.user_message()
    # The enqueue-time refusal (`manual_scan_scm_service`) is the same rule as the builder's: a line in a function that
    # needs a database to run; it is read from its source, like Syft's and Gitleaks'.
    source = (ROOT / 'services' / 'manual_scan_scm_service.py').read_text(encoding='utf-8')
    assert "'Grype' in scanner_list and scope and len(scope) > 1" in source


def test_nothing_a_person_types_reaches_the_command():
    assert sds.EXTRA_ARG_ALLOWLIST['Grype'] == {}
    with pytest.raises(sds.ScanDefinitionError):
        sds.assert_extra_args_allowed('Grype', ['--only-fixed'])
    with pytest.raises(sds.ScanDefinitionError):
        sds.assert_extra_args_allowed('Grype', ['--distro=debian:12'])


def test_every_flag_the_builder_writes_and_every_v0_122_1_filter_is_protected():
    flags = {token for token in _argv(['a']) if token.startswith('--')}
    assert flags == {'--output', '--file', '--exclude'}
    protected = sds.protected_flags('Grype')
    assert flags <= protected
    for flag in ('--output', '-o', '--file', '--template', '-t', '--fail-on', '-f', '--config', '-c', '--exclude',
                 '--only-fixed', '--only-notfixed', '--ignore-states', '--by-cve', '--add-cpes-if-none', '--distro',
                 '--platform', '--from', '--scope', '--name', '--show-suppressed', '--vex', '--sort-by',
                 '--db-cache-dir', '--db-auto-update', '--db-update-url', '--db-validate-age', '--check-for-app-update'):
        assert flag in protected, flag
    assert not set(sds.EXTRA_ARG_ALLOWLIST['Grype']) & protected


def test_a_protected_flag_is_refused_with_its_own_sentence():
    for flag in ('--fail-on', '--only-fixed', '--ignore-states', '--by-cve', '--config', '--distro', '--output'):
        for token in (flag, f'{flag}=x'):
            with pytest.raises(sds.ScanDefinitionError) as caught:
                sds.assert_extra_args_allowed('Grype', [token, 'x'] if '=' not in token else [token])
            assert 'set by Sabotix' in caught.value.user_message(), token


# -- the container and the pod ------------------------------------------------------------------------------------------

def test_the_grype_container_mounts_its_database_volume_and_sets_its_environment():
    container = k8s.scanner_container(_task(), _job(), image=GRYPE_IMAGE, settings=_settings())
    assert container['name'] == 'scanner-grype'
    assert [m['name'] for m in container['volumeMounts']] == ['workspace', 'tmp', k8s.GRYPE_DB_VOLUME_NAME]
    db_mount = container['volumeMounts'][-1]
    assert db_mount == {'name': 'grype-db', 'mountPath': '/grype-db'} and 'readOnly' not in db_mount
    env = {item['name']: item['value'] for item in container['env']}
    assert env['GRYPE_DB_CACHE_DIR'] == '/grype-db' == k8s.GRYPE_DB_PATH
    assert env['GRYPE_CHECK_FOR_APP_UPDATE'] == 'false'
    assert 'GRYPE_DB_AUTO_UPDATE' not in env                     # part 3 (the shared volume) sets that, not this part
    assert container['args'][container['args'].index('--scanner') + 1] == 'Grype'
    assert container['args'][container['args'].index('--report-kind') + 1] == 'grype_report'
    assert container['workingDir'] == k8s.SOURCE_PATH


def test_no_other_container_sees_the_database_volume_or_its_environment():
    containers = _containers(_manifest(('Trivy', 'Syft', 'Grype')))
    for name, container in containers.items():
        mounted = [m['name'] for m in container.get('volumeMounts') or []]
        env = [item['name'] for item in container.get('env') or []]
        if name == 'scanner-grype':
            assert 'grype-db' in mounted and 'GRYPE_DB_CACHE_DIR' in env
        else:
            assert 'grype-db' not in mounted, name
            assert not [item for item in env if item.startswith('GRYPE_')], name


def test_the_pod_has_the_database_emptydir_only_with_a_grype_task_and_never_the_shared_volume():
    manifest = _manifest()
    volume = _volumes(manifest)['grype-db']
    assert volume == {'name': 'grype-db', 'emptyDir': {'sizeLimit': '6Gi'}}
    assert k8s.GRYPE_DB_SIZE_LIMIT == '6Gi'
    assert 'grype-db' not in _volumes(_manifest(('Trivy',)))
    # Part 3 reads the shared database; part 2 never mounts it, even for a Job whose snapshot names the volume.
    assert k8s.SCANNER_DB_VOLUME_NAME not in _volumes(manifest)
    assert not [m for m in _containers(manifest)['scanner-grype']['volumeMounts'] if m['name'] == 'scanner-db']


def test_the_manifest_passes_admission_and_the_database_volume_is_on_the_sandbox_deny_list():
    assert k8s.admission_violations(_manifest()) == []
    assert k8s.GRYPE_DB_VOLUME_NAME in k8s.SANDBOX_FORBIDDEN_VOLUMES


def test_the_pods_storage_limit_covers_the_database_volume():
    """The kubelet evicts on the pod's own limit, which counts every emptyDir: the largest init container's (the checkout and
    the uploader set none) is Grype's 8Gi, above the 6Gi the volume may hold and the 3.5 GiB the database measured."""
    manifest = _manifest(('Trivy', 'Syft', 'Grype'))
    pod = _pod(manifest)

    def limit(container):
        return _bytes((container.get('resources') or {}).get('limits', {}).get('ephemeral-storage', '0Mi'))
    effective = max(sum(limit(c) for c in pod['containers']), *(limit(c) for c in pod['initContainers']))
    assert effective == _bytes('8Gi')
    assert effective >= _bytes(k8s.GRYPE_DB_SIZE_LIMIT)
    assert effective >= 3_780_247_552                             # vulnerability.db of schema v6.1.10, 2026-12-11
    request = _containers(manifest)['scanner-grype']['resources']['requests']['ephemeral-storage']
    assert request == '4Gi'


# -- admission --------------------------------------------------------------------------------------------------------------

def _violations(mutate):
    manifest = copy.deepcopy(_manifest())
    mutate(manifest)
    return k8s.admission_violations(manifest)


def test_admission_refuses_the_database_volume_without_a_size_limit():
    def drop(manifest):
        _volumes(manifest)['grype-db']['emptyDir'].pop('sizeLimit')
    assert any('without a sizeLimit' in v for v in _violations(drop))

    def blank(manifest):
        _volumes(manifest)['grype-db']['emptyDir']['sizeLimit'] = ' '
    assert any('without a sizeLimit' in v for v in _violations(blank))


def test_admission_refuses_a_memory_backed_or_another_kind_of_database_volume():
    def memory(manifest):
        _volumes(manifest)['grype-db']['emptyDir']['medium'] = 'Memory'
    assert any('disk-backed' in v for v in _violations(memory))

    def claim(manifest):
        volume = _volumes(manifest)['grype-db']
        volume.pop('emptyDir')
        volume['persistentVolumeClaim'] = {'claimName': 'x', 'readOnly': True}
    assert any('volume grype-db: must be an emptyDir' in v for v in _violations(claim))


@pytest.mark.parametrize('other', ['checkout', 'scanner-trivy', 'uploader'])
def test_admission_refuses_the_database_volume_in_any_other_container(other):
    def mount(manifest):
        container = _containers(manifest)[other]
        container['volumeMounts'].append({'name': 'grype-db', 'mountPath': '/grype-db'})
    assert any(f'{other}: the grype-db volume may only be mounted in scanner-grype' in v for v in _violations(mount))


def test_admission_refuses_a_read_only_or_moved_or_partial_mount_in_the_grype_container():
    for change in ({'readOnly': True}, {'mountPath': '/tmp/grype-db'}, {'subPath': 'x'}):
        def edit(manifest, change=change):
            mount = next(m for m in _containers(manifest)['scanner-grype']['volumeMounts'] if m['name'] == 'grype-db')
            mount.update(change)
        assert any('is mounted read-write at /grype-db, whole' in v for v in _violations(edit)), change


def test_the_build_sandbox_may_never_mount_the_database_volume():
    sandbox = {'name': k8s.BUILD_SANDBOX_CONTAINER, 'volumeMounts': [{'name': 'grype-db', 'mountPath': '/grype-db'}]}
    assert any('build-sandbox: the grype-db volume may only be mounted in scanner-grype' in v
               for v in k8s._grype_db_violations({'volumes': [{'name': 'grype-db', 'emptyDir': {'sizeLimit': '6Gi'}}]},
                                                 [sandbox]))


# -- the refusal while the installation scans offline -----------------------------------------------------------------------

def test_a_scan_that_selects_grype_is_refused_while_the_feed_is_on_or_a_volume_is_set():
    for snapshot in ({'feed_mode': True}, {'scanner_db_volume': 'pvc/scanner-db'},
                     {'feed_mode': True, 'scanner_db_volume': 'pvc/scanner-db'}):
        with pytest.raises(ms.ManualScanConflict) as caught:
            ms.assert_grype_database_available(_settings(), ['Trivy', 'Grype'], snapshot)
        assert caught.value.user_message() == ms.GRYPE_OFFLINE_REFUSAL
        assert 'not available to an installation that scans offline yet' in ms.GRYPE_OFFLINE_REFUSAL
    ms.assert_grype_database_available(_settings(), ['Grype'], {'feed_mode': False, 'scanner_db_volume': ''})
    ms.assert_grype_database_available(_settings(), ['Grype'], {})                    # nothing live, nothing frozen
    for snapshot in ({'feed_mode': True}, {'scanner_db_volume': 'pvc/scanner-db'}):
        ms.assert_grype_database_available(_settings(), ['Trivy', 'Semgrep'], snapshot)   # not selected: nothing refused


def test_the_job_snapshot_wins_over_the_live_settings():
    live_offline = _settings(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db', **golden.FEED_ON)
    ms.assert_grype_database_available(live_offline, ['Grype'], {'feed_mode': False, 'scanner_db_volume': ''})
    with pytest.raises(ms.ManualScanConflict):
        ms.assert_grype_database_available(_settings(), ['Grype'], {'feed_mode': True})
    with pytest.raises(ms.ManualScanConflict):
        ms.assert_grype_database_available(live_offline, ['Grype'])       # no snapshot: the live values count


def test_the_job_is_refused_when_it_is_built_for_an_offline_installation():
    for snapshot in ({'feed_mode': True}, {'scanner_db_volume': 'pvc/scanner-db'}):
        with pytest.raises(ms.ManualScanConflict) as caught:
            _manifest(snapshot=snapshot)
        assert caught.value.user_message() == ms.GRYPE_OFFLINE_REFUSAL
    with pytest.raises(ms.ManualScanConflict):
        _manifest(('Grype',), snapshot={'feed_mode': True}, **golden.FEED_ON)
    assert _manifest(('Trivy',), snapshot={'feed_mode': True}, **golden.FEED_ON)      # Trivy alone is as it was


def test_the_run_scan_form_and_readiness_and_connected_features_say_the_same():
    from routes.manual_scans import _scanner_options
    for values in ({'MANUAL_SCAN_SCANNER_DB_VOLUME': 'pvc/scanner-db'}, dict(golden.FEED_ON)):
        option = {o['name']: o for o in _scanner_options(_settings(**values))}['Grype']
        assert option['supported'] is False and 'needs an online database' in option['disabled_reason']
    from services.scan_readiness_service import check_readiness

    def row(**values):
        rows = check_readiness(None, settings=_settings(**values), client=_Unavailable())['checks']
        return next(item for item in rows if item['key'] == 'grype_db')
    assert row()['status'] == 'ready' and 'grype.anchore.io' in row()['detail']
    for values in ({'MANUAL_SCAN_SCANNER_DB_VOLUME': 'pvc/scanner-db'}, dict(golden.FEED_ON)):
        warned = row(**values)
        assert warned['status'] == 'warning' and ms.GRYPE_OFFLINE_REFUSAL in warned['detail']
        # Review fix: a Grype row never blocks the environment's other scanners.
        readiness = check_readiness(None, settings=_settings(**values), client=_Unavailable())
        assert 'grype_db' in readiness['warnings']
        assert all(item['status'] != 'blocked' for item in readiness['checks'] if item['key'] == 'grype_db')
    rows = check_readiness(None, settings=_settings(MANUAL_SCAN_SCANNERS='Trivy'), client=_Unavailable())['checks']
    assert not [item for item in rows if item['key'] == 'grype_db']


def test_the_connected_features_row_is_on_only_for_an_online_installation_that_enabled_grype():
    base = {'MANUAL_SCAN_ENABLED': 'true', 'MANUAL_SCAN_SCANNERS': 'Trivy,Grype'}
    path = outbound.BY_KEY['grype_db']
    assert path.runner and path.group == 'scanner_data' and path.destination(None) == 'grype.anchore.io'

    def state(**values):
        return path.state(golden._Service(dict(base, **values)))
    assert state() == outbound.ON
    assert state(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db') == outbound.OFF
    assert state(**golden.FEED_ON) == outbound.OFF
    assert state(MANUAL_SCAN_SCANNERS='Trivy') == outbound.OFF


# -- scope profile, lifecycle ------------------------------------------------------------------------------------------------

def test_grype_has_the_scope_profile_of_the_manifest_scanners():
    assert 'Grype' in scm.MANIFEST_SCANNERS
    snapshot = scm.detect_manifests(['.docker/Dockerfile'])
    with pytest.raises(ms.ScopeError) as caught:
        scm.assert_dispatchable_scope(snapshot, ['Grype'])
    assert 'container build definitions' in str(caught.value)
    assert scm.assert_dispatchable_scope(snapshot, ['Semgrep']) is True       # a source scanner is not refused


def test_grype_declares_no_scan_scope_so_the_reimport_closes_within_its_own_stream():
    """RUNSCAN-01: only Trivy declares `--scanners vuln`; for Grype the parser's own evidence decides (its report holds
    vulnerability matches only), and the stream is the scanner's own (`Anchore Grype`), so Trivy's findings are not touched."""
    assert k8s.declared_scan_scope('Grype') is None
    assert ms.import_scan_type('Grype') != ms.import_scan_type('Trivy')


# -- resources ---------------------------------------------------------------------------------------------------------------

def test_grype_has_its_own_storage_defaults_and_the_common_ones_for_the_rest():
    assert setting_registry.SCANNER_RESOURCE_DEFAULTS['Grype'] == {'STORAGE_REQUEST': '4Gi', 'STORAGE_LIMIT': '8Gi'}
    common = {name: value for name, _kind, value, _max in setting_registry.RESOURCE_FIELDS}
    for name, value in (('CPU_REQUEST', common['CPU_REQUEST']), ('CPU_LIMIT', common['CPU_LIMIT']),
                        ('MEMORY_REQUEST', common['MEMORY_REQUEST']), ('MEMORY_LIMIT', common['MEMORY_LIMIT']),
                        ('STORAGE_REQUEST', '4Gi'), ('STORAGE_LIMIT', '8Gi')):
        assert setting_registry.spec_for(f'MANUAL_SCAN_RESOURCES__GRYPE__{name}').default == value, name
    resources = k8s._scanner_resources('Grype', settings=_settings())
    assert resources['requests']['ephemeral-storage'] == '4Gi' and resources['limits']['ephemeral-storage'] == '8Gi'
    assert resources['limits']['memory'] == '4Gi'
    other = k8s._scanner_resources('Trivy', settings=_settings())
    assert other['limits']['ephemeral-storage'] == '4Gi'


def test_an_administrators_value_for_the_storage_limit_wins():
    resources = k8s._scanner_resources('Grype', settings=_settings(MANUAL_SCAN_RESOURCES__GRYPE__STORAGE_LIMIT='10Gi'))
    assert resources['limits']['ephemeral-storage'] == '10Gi'


# -- diagnostics -------------------------------------------------------------------------------------------------------------

def test_exit_one_has_a_sentence_and_a_finding_is_not_an_exit_code():
    assert diagnostics.explain_exit_code('Grype', 0) is None
    one = diagnostics.explain_exit_code('Grype', 1)
    assert one is not None and 'exit code 1' in one.user_message()
    assert diagnostics.SCANNER_EXIT_CODES['Grype'] is diagnostics.GRYPE_EXIT_CODES
    assert diagnostics.explain_exit_code('Grype', 137) is not None          # the generic OOM sentence


@pytest.mark.parametrize('output, expected', [
    ('[0000] ERROR failed to load vulnerability db: database does not exist', 'could not download its vulnerability '
                                                                              'database from grype.anchore.io'),
    ('[0000] ERROR failed to update db: Get "https://grype.anchore.io/databases/v6/latest.json": dial tcp: lookup '
     'grype.anchore.io: no such host', 'could not download its vulnerability database from grype.anchore.io'),
    ('[0000] ERROR failed to unpack: write /grype-db/6/vulnerability.db: no space left on device',
     'no space left in the database directory'),
    ('[0000] ERROR the vulnerability database was built 2 hours ago (max allowed age is 1 hour)',
     'older than the age Grype allows'),
])
def test_each_database_failure_gets_one_fixed_sentence_that_does_not_repeat_the_output(output, expected):
    sentence = diagnostics.grype_database_failure('Grype', 1, output)
    assert sentence is not None and expected in sentence.user_message()
    assert 'dial tcp' not in sentence.user_message() and '/grype-db/6' not in sentence.user_message()


def test_no_space_wins_over_the_missing_database_it_causes():
    both = '[0000] ERROR no space left on device\n[0000] ERROR failed to load vulnerability db: database does not exist'
    assert 'no space left' in diagnostics.grype_database_failure('Grype', 1, both).user_message()


def test_the_database_sentences_apply_only_to_a_failed_grype_run_with_a_known_cause():
    assert diagnostics.grype_database_failure('Grype', 0, 'database does not exist') is None
    assert diagnostics.grype_database_failure('Trivy', 1, 'database does not exist') is None
    assert diagnostics.grype_database_failure('Grype', 1, 'some other error') is None
    assert diagnostics.grype_database_failure('Grype', 1, '') is None


def test_a_failed_grype_task_stores_the_exit_sentence_the_cause_and_the_redacted_output():
    job = SimpleNamespace(config_snapshot={})
    task = SimpleNamespace(scanner='Grype', image='registry.example/scan-runner', image_digest=None)
    errors = diagnostics.scanner_failure_errors(job, task, 1, output='failed to load vulnerability db: database does not exist')
    texts = [error.user_message() for error in errors]
    assert any('Grype failed (exit code 1)' in text for text in texts)
    assert any('could not download its vulnerability database' in text for text in texts)


# -- the runner image and the runner ---------------------------------------------------------------------------------------

DOCKERFILE = (ROOT / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')


def test_the_dockerfile_pins_grype_by_version_and_digest_and_installs_only_the_binary():
    assert re.search(r'^ARG GRYPE_VERSION=0\.122\.1$', DOCKERFILE, re.M)
    assert re.search(r'^ARG GRYPE_SHA256=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538$', DOCKERFILE, re.M)
    # RUNNER-ARM64-01: the file name carries the build's architecture (amd64 or arm64), the digest is chosen by it.
    assert re.search(r'^ARG GRYPE_SHA256_ARM64=[0-9a-f]{64}$', DOCKERFILE, re.M)
    assert 'releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_${arch}.tar.gz' in DOCKERFILE
    assert 'echo "${GRYPE_SHA256}  /tmp/downloads/grype.tar.gz" | sha256sum --strict --check -' in DOCKERFILE
    assert 'tar -xzf /tmp/downloads/grype.tar.gz -C /opt/tools grype' in DOCKERFILE
    assert 'GRYPE_VERSION=${GRYPE_VERSION}' in DOCKERFILE and '/opt/tools/grype' in DOCKERFILE.split('chmod 0755')[1].split('\n')[0]
    assert 'GRYPE_DB' not in DOCKERFILE            # nothing about the database is baked in: the pod sets it


def test_the_notices_and_the_manifest_carry_grype():
    manifest = json.loads((ROOT / 'third_party' / 'manifest.json').read_text(encoding='utf-8'))
    component = next(c for c in manifest['runner']['components'] if c['name'] == 'Grype')
    assert component['arg'] == 'GRYPE_VERSION' and component['licence'] == 'Apache-2.0'
    assert component['path'] == '/opt/tools/grype' and component['texts'] == ['Grype-LICENSE.txt']
    assert (ROOT / 'third_party' / 'licenses' / 'Grype-LICENSE.txt').read_text(encoding='utf-8').lstrip().startswith('Apache License')
    notices = (ROOT / 'scan-runner' / 'notices' / 'THIRD_PARTY_NOTICES.txt').read_text(encoding='utf-8')
    offer = (ROOT / 'scan-runner' / 'notices' / 'WRITTEN_OFFER.txt').read_text(encoding='utf-8')
    for text in (notices, offer):
        assert 'Grype 0.122.1' in text and 'https://github.com/anchore/grype/archive/refs/tags/v0.122.1.tar.gz' in text
    inventory = json.loads((ROOT / 'third_party' / 'runner_go_modules.json').read_text(encoding='utf-8'))
    assert inventory['read_for']['Grype']['version'] == '0.122.1'


def test_the_runner_runs_the_grype_binary_and_reports_its_version():
    source = (ROOT / 'scan-runner' / 'runner.py').read_text(encoding='utf-8')
    assert "'Gitleaks': 'gitleaks', 'Grype': 'grype'," in source
    assert "'Grype': 'GRYPE_VERSION'," in source


class _Done:
    def __init__(self, stdout, returncode=0):
        self.stdout, self.returncode = stdout, returncode


STATUS = json.dumps({'schemaVersion': 'v6.1.10', 'from': 'https://grype.anchore.io/databases/v6/x.tar.zst',
                     'built': '2026-12-11T06:24:32Z', 'path': '/grype-db/6/vulnerability.db', 'valid': True}).encode()


def test_the_runner_writes_the_database_build_date_and_schema(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen['argv'], seen['env'] = argv, kwargs['env']
        return _Done(STATUS)
    monkeypatch.setattr(runner.subprocess, 'run', fake_run)
    environ = {'GRYPE_DB_CACHE_DIR': '/grype-db', 'HOME': '/tmp'}
    assert runner.scanner_db_version('Grype', [], environ) == 'grype-db v6.1.10 built 2026-12-11T06:24:32Z'
    assert seen['argv'] == ['grype', 'db', 'status', '-o', 'json']
    assert seen['env']['GRYPE_DB_AUTO_UPDATE'] == 'false' and seen['env']['GRYPE_CHECK_FOR_APP_UPDATE'] == 'false'
    assert seen['env']['GRYPE_DB_CACHE_DIR'] == '/grype-db'


@pytest.mark.parametrize('result', [
    _Done(b'not json'), _Done(b''), _Done(json.dumps({'schemaVersion': '', 'valid': False, 'error': 'x'}).encode()),
    _Done(b'[]'), OSError('no grype'), subprocess.TimeoutExpired('grype', 30)])
def test_a_database_line_that_cannot_be_read_is_none_and_never_raises(monkeypatch, result):
    def fake_run(argv, **kwargs):
        if isinstance(result, BaseException):
            raise result
        return result
    monkeypatch.setattr(runner.subprocess, 'run', fake_run)
    assert runner.scanner_db_version('Grype', [], {'GRYPE_DB_CACHE_DIR': '/grype-db'}) is None


def test_without_a_cache_directory_the_runner_does_not_start_grype_for_the_database_line(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError('grype was started')
    monkeypatch.setattr(runner.subprocess, 'run', boom)
    assert runner.scanner_db_version('Grype', [], {}) is None


def test_an_apache_header_with_the_https_address_is_recognised():
    """Review fix: github.com/cyberphone/json-canonicalization (a Grype module) states Apache-2.0 with the https address,
    which the inventory classified as unknown."""
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / 'scripts' / 'runner_go_modules_from_proxy.py'
    spec = importlib.util.spec_from_file_location('runner_go_modules_from_proxy_grype', path)
    proxy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proxy)
    header = ('Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in '
              'compliance with the License. You may obtain a copy of the License at '
              'https://www.apache.org/licenses/LICENSE-2.0 Unless required by applicable law or agreed to in writing, '
              'software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR '
              'CONDITIONS OF ANY KIND, either express or implied.')
    assert proxy.identify(header) == ['Apache-2.0']
