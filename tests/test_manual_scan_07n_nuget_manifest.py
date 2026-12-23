"""MS-07N 07N-2: the build sandbox restores .NET projects for Trivy; the Job, its Secret, labels and admission rules.

Plan: internal plan MS-07N, sections 2, 3, 5, 6 and part 07N-2.

- Every Job without the sandbox is byte for byte what it was (the 24 golden manifests), and so is a Dependency-Check Job
  whose snapshot froze no NuGet feed.
- A Trivy Job whose snapshot froze `build_nuget_registries` runs `build-sandbox` right before `scanner-trivy` with
  `--tool dotnet` and the NuGet arguments; Trivy sees only `subPath: deps`, read-only, and run-scanner gets
  `--build-deps` (and `--require-build-resolution` only when the scope has no supported manifest).
- The NuGet credential is read at dispatch and written only into the attempt Secret as `nuget-<id>-secret` /
  `nuget-<id>-username`; it is in no manifest.
- Admission refuses every loosening of the Trivy mount and of the NuGet labels.

Pure: no database and no application context.
"""
import copy
import json
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
import services.manual_scan_scm_service as scm
from tests import manual_scan_golden_manifests as golden
from tests.test_air_04_semgrep_local_rules import _Service

BUILD_IMAGE = f'registry.example/scan-build-sandbox@{golden.BUILD_DIGEST}'
RUNNER_IMAGE = f'registry.example/scan-runner@{golden.DIGEST}'
NUGET_CREDENTIAL = 'nuget-pat-91c2e7-never-shown'
AZURE = {'id': 12, 'name': 'Corp NuGet', 'base_url': 'https://pkgs.dev.azure.com/corp/_packaging/main/nuget/v3/index.json',
         'auth_type': 'basic', 'username': 'pat', 'secret_setting_key': 'PACKAGE_REGISTRY_12_SECRET', 'verify_tls': True}
OPEN = {'id': 15, 'name': 'Open NuGet', 'base_url': 'https://nuget.example.org/v3/index.json', 'auth_type': 'none',
        'username': None, 'secret_setting_key': None, 'verify_tls': True}
MAVEN = {'id': 7, 'name': 'Corp Maven', 'base_url': 'https://nexus.corp.example/repository/maven-public/',
         'auth_type': 'none', 'auth_header': None, 'username': None, 'secret_setting_key': None, 'verify_tls': True}
SECRET_NAME = 'secops-build-registry-41-2'          # golden._job: id 41, attempt 2
DOTNET_SCOPE = {'supported': [], 'build_required': [
    {'path': 'Dataskope.sln', 'ecosystem': 'nuget', 'profile': 'build-required'}]}


def _settings(feed=False, **values):
    merged = dict(golden.FEED_ON if feed else {}, **golden.RUNNER_SETTINGS)
    merged.update(golden.BUILD_SETTINGS)
    merged['PACKAGE_REGISTRY_12_SECRET'] = NUGET_CREDENTIAL      # there to prove the Job builder never reads it
    merged.update(values)
    return ms.ManualScanSettings(service=_Service(merged))


def _task(task_id, scanner, scope=(), nuget=True):
    kinds = list(ms.REPORT_KINDS_BY_SCANNER[scanner])
    if scanner == 'Trivy' and nuget:
        kinds.append('build_resolution')
    return SimpleNamespace(id=task_id, scanner=scanner, scope_paths=list(scope), expected_report_kinds=kinds)


def _snapshot(profiles=(AZURE,), public=True, feed=False, **overrides):
    snapshot = {'feed_mode': feed, 'scanner_db_volume': '', 'trivy_db_repository': '', 'build_image': BUILD_IMAGE,
                'build_nuget_registries': [dict(p) for p in profiles], 'build_nuget_public': public}
    snapshot.update(overrides)
    return snapshot


def _job(snapshot, scope=None):
    job = golden._job(snapshot)
    job.scope_snapshot = copy.deepcopy(DOTNET_SCOPE if scope is None else scope)
    return job


def _manifest(snapshot=None, tasks=None, *, scope=None, feed=False, **values):
    tasks = tasks if tasks is not None else [_task(1, 'Trivy')]
    return k8s.build_job_manifest(_job(_snapshot() if snapshot is None else snapshot, scope), tasks,
                                  callback_base_url='https://secops.example', callback_secret='cb',
                                  clone_secret='clone', namespace='scan-runner', service_account='scan-runner',
                                  settings=_settings(feed, **values))


def _pod(manifest):
    return manifest['spec']['template']['spec']


def _containers(manifest):
    pod = _pod(manifest)
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _labels(manifest):
    return manifest['spec']['template']['metadata']['labels']


def _violations(manifest, build_registry_secret=SECRET_NAME):
    return k8s.admission_violations(manifest, build_image=BUILD_IMAGE, build_registry_secret=build_registry_secret)


# -- every other Job: byte for byte ----------------------------------------------------------------------------------

def test_every_job_without_the_sandbox_is_byte_for_byte_what_it_was():
    expected = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
    cases = golden.cases()
    assert set(cases) == set(expected) and len(cases) == 24
    for name, case in cases.items():
        rendered = json.loads(json.dumps(golden.render(name, case)))
        assert rendered == expected[name], name
        assert '/build/deps' not in json.dumps(rendered) and 'nuget' not in json.dumps(rendered)


def test_a_trivy_job_whose_snapshot_froze_no_nuget_feed_has_no_sandbox():
    snapshot = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': '', 'build_image': BUILD_IMAGE}
    manifest = _manifest(snapshot, [_task(1, 'Trivy', nuget=False)])
    assert k8s.BUILD_SANDBOX_CONTAINER not in _containers(manifest)
    assert k8s.LABEL_BUILD_SANDBOX not in _labels(manifest)
    trivy = _containers(manifest)['scanner-trivy']
    assert '--build-deps' not in trivy['args'] and '--require-build-resolution' not in trivy['args']
    assert all(m['name'] != 'build' for m in trivy['volumeMounts'])


def test_a_dependency_check_job_without_a_nuget_feed_is_what_it_was():
    snapshot = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': '', 'build_image': BUILD_IMAGE,
                'build_registry': dict(MAVEN)}
    manifest = _manifest(snapshot, [_task(1, 'Dependency-Check'), _task(2, 'Trivy', nuget=False)])
    sandbox = _containers(manifest)['build-sandbox']
    assert sandbox['args'][:2] == ['--tool', 'auto']
    assert not any(str(a).startswith('--nuget') or a in ('--with-dotnet', '--meta-copy') for a in sandbox['args'])
    assert set(_labels(manifest)) >= {k8s.LABEL_BUILD_SANDBOX, k8s.LABEL_BUILD_REGISTRY}
    assert not [key for key in _labels(manifest) if 'nuget' in key]
    assert '--build-deps' not in _containers(manifest)['scanner-trivy']['args']


def test_the_snapshot_freezes_nuget_only_with_trivy_build_sca_and_a_dotnet_project():
    class _Nuget(ms.ManualScanSettings):
        @property
        def nuget_registries(self):
            return [dict(AZURE)]

    settings = _Nuget(service=_Service(dict(golden.BUILD_SETTINGS, PACKAGE_REGISTRY_12_SECRET=NUGET_CREDENTIAL)))
    frozen = scm.build_config_snapshot(settings, ['Trivy'], scope_snapshot=DOTNET_SCOPE)
    assert frozen['build_image'] == golden.BUILD_SETTINGS['MANUAL_SCAN_BUILD_IMAGE']
    assert frozen['build_nuget_registries'] == [{field: AZURE[field] for field in ms.BUILD_NUGET_FIELDS}]
    assert frozen['build_nuget_public'] is True
    assert frozen['images']['Trivy']['report_kinds'] == ['trivy_report', 'build_resolution']
    assert NUGET_CREDENTIAL not in json.dumps(frozen)
    for scanners, scope in ((['Semgrep'], DOTNET_SCOPE), (['Trivy'], {'build_required': []}), (['Trivy'], None)):
        other = scm.build_config_snapshot(settings, scanners, scope_snapshot=scope)
        assert 'build_nuget_registries' not in other and 'build_image' not in other
    off = _Nuget(service=_Service(dict(golden.BUILD_SETTINGS, MANUAL_SCAN_BUILD_SCA_ENABLED='false')))
    assert 'build_nuget_registries' not in scm.build_config_snapshot(off, ['Trivy'], scope_snapshot=DOTNET_SCOPE)


def test_the_trivy_task_kinds_gain_build_resolution_only_with_the_frozen_feeds():
    assert ms.job_report_kinds('Trivy', {'build_nuget_registries': []}) == ('trivy_report', 'build_resolution')
    assert ms.job_report_kinds('Trivy', {}) == ('trivy_report',)
    assert ms.job_report_kinds('Semgrep', {'build_nuget_registries': []}) == ('semgrep_report',)
    assert ms.job_report_kinds('Dependency-Check', {'build_nuget_registries': []}) == (
        'depcheck_report', 'build_resolution')


# -- the sandbox for Trivy ---------------------------------------------------------------------------------------------

def test_the_sandbox_runs_right_before_trivy_with_the_dotnet_arguments():
    manifest = _manifest(snapshot=_snapshot(profiles=(AZURE, OPEN)),
                         tasks=[_task(1, 'OSV-Scanner'), _task(2, 'Trivy', ['src'])])
    pod = _pod(manifest)
    assert [c['name'] for c in pod['initContainers']] == ['checkout', 'scanner-osv', 'build-sandbox',
                                                          'scanner-trivy']
    sandbox = _containers(manifest)['build-sandbox']
    assert sandbox['image'] == BUILD_IMAGE
    assert sandbox['args'] == [
        '--tool', 'dotnet', '--source', '/build/src', '--out', '/build/deps',
        '--credential-dir', '/var/run/secrets/secops-build-registry',
        f"--nuget-source=12={AZURE['base_url']}", f"--nuget-source=15={OPEN['base_url']}", '--nuget-public',
        '--scope=src', '--size-limit', '6Gi', '--timeout', '1200', '--meta', '/build/resolve.json',
        '--meta-copy', '/build/deps/resolve.json']
    assert {'name': 'build-registry-credential', 'mountPath': '/var/run/secrets/secops-build-registry',
            'readOnly': True} in sandbox['volumeMounts']
    volumes = {v['name']: v for v in pod['volumes']}
    assert volumes['build-registry-credential'] == {
        'name': 'build-registry-credential', 'secret': {'secretName': SECRET_NAME, 'defaultMode': 0o400}}
    assert _violations(manifest) == []


def test_trivy_sees_only_the_copied_lock_files_and_gets_the_runner_flags():
    trivy = _containers(_manifest())['scanner-trivy']
    builds = [m for m in trivy['volumeMounts'] if m['name'] == 'build']
    assert builds == [{'name': 'build', 'mountPath': '/build/deps', 'subPath': 'deps', 'readOnly': True}]
    head = trivy['args'][:trivy['args'].index('--')]
    assert head[-3:] == ['--require-build-resolution', '--build-deps', '/build/deps']
    # The Trivy argument list itself (after `--`) is the one a Job without the sandbox has: one target.
    tail = trivy['args'][trivy['args'].index('--') + 1:]
    assert tail[-1] == '/workspace/src' and '/build/deps' not in tail


def test_a_scope_with_a_lock_file_trivy_reads_runs_trivy_without_requiring_the_sandbox():
    scope = dict(DOTNET_SCOPE, supported=[{'path': 'libs/x.deps.json', 'ecosystem': 'nuget', 'profile': 'trivy-fs'}])
    trivy = _containers(_manifest(scope=scope))['scanner-trivy']
    head = trivy['args'][:trivy['args'].index('--')]
    assert '--require-build-resolution' not in head and head[-2:] == ['--build-deps', '/build/deps']


def test_the_uploader_sends_the_sandbox_account_before_the_trivy_report():
    uploader = _containers(_manifest())['uploader']
    reports = [arg.split(':')[2] for arg in uploader['args'] if arg.count(':') == 5]
    assert reports == ['build_resolution', 'trivy_report']
    assert '/workspace/.reports/trivy--build-resolution.json' in json.dumps(uploader['args'])


def test_the_pod_is_labelled_per_feed_profile_and_for_public_nuget_org():
    labels = _labels(_manifest(snapshot=_snapshot(profiles=(AZURE, OPEN))))
    assert labels[k8s.LABEL_BUILD_SANDBOX] == 'true'
    assert labels['secops.io/nuget-feed-12'] == labels['secops.io/nuget-feed-15'] == 'true'
    assert labels[k8s.LABEL_NUGET_PUBLIC] == 'true'
    assert k8s.LABEL_BUILD_REGISTRY not in labels          # no Maven profile in a Trivy-only sandbox


def test_feed_mode_replaces_every_source_with_the_one_profile():
    manifest = _manifest(snapshot=_snapshot(public=False, feed=True), feed=True)
    sandbox = _containers(manifest)['build-sandbox']
    assert f"--nuget-mirror=12={AZURE['base_url']}" in sandbox['args']
    assert not any(a.startswith('--nuget-source') or a == '--nuget-public' for a in sandbox['args'])
    assert k8s.LABEL_NUGET_PUBLIC not in _labels(manifest)
    with pytest.raises(ms.ManualScanConflict, match='NuGet registry profile of your own'):
        _manifest(snapshot=_snapshot(profiles=(), public=False, feed=True), feed=True)


def test_a_profile_without_a_credential_writes_no_secret():
    manifest = _manifest(snapshot=_snapshot(profiles=(OPEN,)))
    assert 'build-registry-credential' not in {v['name'] for v in _pod(manifest)['volumes']}
    assert _violations(manifest, build_registry_secret=None) == []


def test_a_job_with_both_scanners_runs_one_sandbox_before_dependency_check():
    snapshot = _snapshot(build_registry=dict(MAVEN))
    manifest = _manifest(snapshot, [_task(1, 'Dependency-Check'), _task(2, 'Trivy')])
    names = [c['name'] for c in _pod(manifest)['initContainers']]
    assert names == ['checkout', 'build-sandbox', 'scanner-depcheck', 'scanner-trivy']
    args = _containers(manifest)['build-sandbox']['args']
    assert args[:2] == ['--tool', 'auto'] and '--with-dotnet' in args and '--mirror' in args
    labels = _labels(manifest)
    assert labels[k8s.LABEL_BUILD_REGISTRY] == 'build-registry-7' and labels['secops.io/nuget-feed-12'] == 'true'
    # The Maven profile has no credential; the NuGet one does, so the attempt Secret is written for it.
    assert _containers(manifest)['build-sandbox']['volumeMounts'][-1]['name'] == 'build-registry-credential'
    assert _violations(manifest) == []


def test_an_unusable_frozen_profile_refuses_the_job():
    bearer = dict(AZURE, auth_type='bearer')
    with pytest.raises(ms.ManualScanConflict, match='NuGet registry profile Corp NuGet'):
        _manifest(snapshot=_snapshot(profiles=(bearer,)))
    plain_http = dict(AZURE, base_url='http://pkgs.example/v3/index.json')
    with pytest.raises(ms.ManualScanConflict, match='https'):
        _manifest(snapshot=_snapshot(profiles=(plain_http,)))
    with pytest.raises(ms.ManualScanConflict, match='MANUAL_SCAN_BUILD_IMAGE'):
        _manifest(snapshot=_snapshot(build_image='registry.example/scan-build-sandbox:latest'))


# -- the credential ------------------------------------------------------------------------------------------------------

def test_the_credential_goes_only_into_the_secret_under_its_profile_keys():
    job = _job(_snapshot(profiles=(AZURE, OPEN)))
    plan = k8s.job_sandbox_plan(job, [_task(1, 'Trivy')], _settings())
    assert plan['secret_name'] == SECRET_NAME
    data = k8s.nuget_secret_data(plan['nuget'], {12: NUGET_CREDENTIAL})
    assert data == {'nuget-12-secret': NUGET_CREDENTIAL, 'nuget-12-username': 'pat'}
    manifest = _manifest(snapshot=_snapshot(profiles=(AZURE, OPEN)))
    assert NUGET_CREDENTIAL not in json.dumps(manifest)
    for container in _pod(manifest)['initContainers'] + _pod(manifest)['containers']:
        assert all('valueFrom' not in env for env in container.get('env') or [])


def test_the_dispatcher_reads_the_credential_now_and_refuses_a_changed_profile(monkeypatch):
    from services import scan_runner_service as runner
    job = _job(_snapshot(profiles=(AZURE,)))
    job.tasks = [_task(1, 'Trivy')]
    settings = _settings()
    monkeypatch.setattr(ms, 'live_nuget_registry', lambda profile_id: dict(AZURE) if profile_id == 12 else None)
    sandbox, data = runner._build_sandbox_for(job, settings)
    assert sandbox['secret_name'] == SECRET_NAME
    assert data == {'nuget-12-secret': NUGET_CREDENTIAL, 'nuget-12-username': 'pat'}
    monkeypatch.setattr(ms, 'live_nuget_registry',
                        lambda profile_id: dict(AZURE, base_url='https://evil.example/v3/index.json'))
    with pytest.raises(ms.ManualScanConflict, match='gone, disabled or changed'):
        runner._build_sandbox_for(job, settings)
    monkeypatch.setattr(ms, 'live_nuget_registry', lambda profile_id: dict(AZURE))
    with pytest.raises(ms.ManualScanConflict, match='no longer set'):
        runner._build_sandbox_for(job, _settings(PACKAGE_REGISTRY_12_SECRET=''))


def test_the_credential_is_masked_in_what_the_sandbox_influences():
    from services.scan_log_service import mask_registry_credential, nuget_registry_secrets
    job = _job(_snapshot(profiles=(AZURE, OPEN)))
    forms = nuget_registry_secrets(job, _settings())
    assert NUGET_CREDENTIAL in forms
    masked = mask_registry_credential(forms, f'restore log: Password={NUGET_CREDENTIAL}')
    assert NUGET_CREDENTIAL not in masked and '[REDACTED]' in masked
    assert nuget_registry_secrets(golden._job({}), _settings()) == []


# -- admission -----------------------------------------------------------------------------------------------------------

def _broken(mutate, **kwargs):
    manifest = copy.deepcopy(_manifest())
    mutate(manifest)
    return _violations(manifest, **kwargs)


def _trivy_build_mount(manifest):
    return next(m for m in _containers(manifest)['scanner-trivy']['volumeMounts'] if m['name'] == 'build')


@pytest.mark.parametrize('mutate, expected', [
    (lambda m: _trivy_build_mount(m).pop('subPath'),
     'scanner-trivy: the build volume may only be mounted as subPath deps, read-only, at /build/deps'),
    (lambda m: _trivy_build_mount(m).update(readOnly=False),
     'scanner-trivy: the build volume may only be mounted as subPath deps, read-only, at /build/deps'),
    (lambda m: _trivy_build_mount(m).update(mountPath='/build'),
     'scanner-trivy: the build volume may only be mounted as subPath deps, read-only, at /build/deps'),
    (lambda m: _containers(m)['scanner-trivy']['volumeMounts'].append(
        {'name': 'build-registry-credential', 'mountPath': '/r', 'readOnly': True}),
     'scanner-trivy: build-registry-credential may only be mounted in build-sandbox'),
    (lambda m: _labels(m).update({'secops.io/nuget-feed-abc': 'true'}),
     'pod label secops.io/nuget-feed-abc must be secops.io/nuget-public or secops.io/nuget-feed-<profile id>, '
     'set to "true"'),
    (lambda m: _labels(m).update({k8s.LABEL_NUGET_PUBLIC: 'yes'}),
     'pod label secops.io/nuget-public must be secops.io/nuget-public or secops.io/nuget-feed-<profile id>, '
     'set to "true"'),
])
def test_admission_refuses_every_loosening_of_the_trivy_mount_and_the_labels(mutate, expected):
    assert expected in _broken(mutate)


def test_admission_refuses_a_nuget_label_on_a_job_without_the_sandbox():
    manifest = copy.deepcopy(golden.render('trivy/feed-off', golden.cases()['trivy/feed-off']))
    assert k8s.admission_violations(manifest) == []
    manifest['spec']['template']['metadata']['labels']['secops.io/nuget-feed-12'] = 'true'
    assert ('pod must not carry the secops.io/nuget-feed-12 label without the build-sandbox container'
            in k8s.admission_violations(manifest))


def test_admission_refuses_a_trivy_build_mount_without_the_sandbox():
    manifest = copy.deepcopy(golden.render('trivy/feed-off', golden.cases()['trivy/feed-off']))
    trivy = next(c for c in _pod(manifest)['initContainers'] if c['name'] == 'scanner-trivy')
    trivy['volumeMounts'].append(dict(k8s.BUILD_TRIVY_MOUNT))
    assert ('scanner-trivy: the build volume may only be mounted as subPath deps, read-only, at /build/deps'
            in k8s.admission_violations(manifest))


def test_an_image_scan_with_a_registry_credential_is_never_in_the_pod_of_a_dotnet_restore():
    snapshot = _snapshot(image_registry_profile='corp', image_registry_id=3, image_registry_host='registry.corp.example')
    with pytest.raises(ms.ManualScanConflict, match='build sandbox'):
        _manifest(snapshot, [_task(1, 'Trivy'), _task(2, 'Trivy Image', [golden.IMAGE_TARGET])])
