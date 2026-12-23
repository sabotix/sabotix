"""DAST-20-B: the Kubernetes Job of a DAST scan (ZAP), built from the job's frozen snapshot.

Plan: internal plan DAST-20 (sections 2.1 to 2.3, 7 and part B of section 9); owner decision Q6 a
(ZAP in its own digest-pinned container, `runner.py` copied in by an init container, the runner image unchanged).

- ZAP is registered wherever a scanner is (container name, findings exit codes, report kinds, import type, resource
  row), and is a DAST scanner: a repository Job refuses it, a DAST Job runs only it;
- the ZAP image is deploy configuration and must be pinned by digest; without it nothing is built;
- the argument list is DAST-13's (`-t -m -T -I -x -r --hook`), from the snapshot only; active mode needs the frozen
  permission; spider minutes are bounded; nothing a person typed reaches it but the validated address;
- the golden DAST manifest: runner-tools then scanner-zap as init containers, the uploader; no checkout, no clone
  Secret, no clone-credential volume; the restricted context everywhere (ZAP as uid 1000); no Secret in the ZAP
  container; resources from ZAP's own defaults;
- the admission check passes the manifest and refuses each way of weakening it.
No cluster, no database row, no network: the manifest is a pure function. Not run on a laptop: the VM runs it.
"""
import copy
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import scan_diagnostics_service as diagnostics
from services import setting_registry

RUNNER_DIGEST = 'sha256:' + 'b' * 64
ZAP_DIGEST = 'sha256:' + 'e' * 64
RUNNER_IMAGE = f'registry.example/scan-runner@{RUNNER_DIGEST}'
ZAP_IMAGE = f'ghcr.io/zaproxy/zaproxy@{ZAP_DIGEST}'
TARGET = 'https://app.example.com/shop'
REPORTS = k8s.REPORTS_PATH


class _Service:
    def __init__(self, values=None):
        self.values = values or {}

    def get(self, key, default=None):
        return self.values.get(key, default)

    def get_strict(self, key, default=None):
        return self.values.get(key, default)


def _settings(**values):
    merged = {'MANUAL_SCAN_AGENT_IMAGE': RUNNER_IMAGE, 'MANUAL_SCAN_IMAGE__ZAP': ZAP_IMAGE,
              'MANUAL_SCAN_SCANNERS': 'Trivy,ZAP', 'MANUAL_SCAN_ENABLED': 'true'}
    merged.update(values)
    return ms.ManualScanSettings(service=_Service({k: v for k, v in merged.items() if v is not None}))


def _snapshot(**overrides):
    snapshot = {'zap_target_url': TARGET, 'dast_target_url': TARGET, 'zap_spider_minutes': 5, 'zap_mode': 'passive',
                'zap_service': 'web', 'zap_stream_title': 'DAST web-baseline', 'dast_case': 'saved',
                'dast_stream_title': 'DAST web-baseline', 'dast_active_allowed': False, 'service': 'web',
                'definition_id': 9, 'definition_scanner': 'ZAP', 'definition_extra_args': []}
    snapshot.update(overrides)
    return snapshot


def _job(kind='dast', **snapshot):
    return SimpleNamespace(id=41, attempt=2, kind=kind, config_snapshot=_snapshot(**snapshot), scope_snapshot={},
                           k8s_namespace='scan-runner', deadline_at=None, environment_id=3, ref=None, commit_sha=None,
                           scm_uri=None, scm_project_path=None, target_url=TARGET, target_host='app.example.com')


def _task(scanner='ZAP'):
    return SimpleNamespace(id=7, scanner=scanner, scope_paths=[],
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))


def _manifest(job=None, settings=None):
    return k8s.build_job_manifest(job or _job(), [_task()], callback_base_url='https://dash.example/',
                                  callback_secret='mscan-callback-41-2', clone_secret='mscan-clone-41-2',
                                  settings=settings or _settings())


def _container(manifest, name):
    spec = manifest['spec']['template']['spec']
    return next(c for c in spec['initContainers'] + spec['containers'] if c['name'] == name)


RESTRICTED = {'allowPrivilegeEscalation': False, 'privileged': False, 'readOnlyRootFilesystem': True,
              'runAsNonRoot': True, 'capabilities': {'drop': ['ALL']}, 'seccompProfile': {'type': 'RuntimeDefault'}}
RUNNER_CONTEXT = dict(RESTRICTED, runAsUser=65532, runAsGroup=65532)
ZAP_CONTEXT = dict(RESTRICTED, runAsUser=1000, runAsGroup=1000)
LABELS = {'app.kubernetes.io/managed-by': 'secops-center', 'app.kubernetes.io/component': 'scan-runner',
          'secops.io/manual-scan-job': '41', 'secops.io/manual-scan-attempt': '2', 'secops.io/kind': 'dast'}

#: The golden DAST Job (plan 2.1). A change here is a change of the runner contract: review it as one.
GOLDEN = {
    'apiVersion': 'batch/v1',
    'kind': 'Job',
    'metadata': {'name': 'mscan-41-2', 'namespace': 'scan-runner', 'labels': LABELS},
    'spec': {
        'backoffLimit': 0,
        'activeDeadlineSeconds': 3600,
        'ttlSecondsAfterFinished': 3600,
        'template': {
            'metadata': {'labels': LABELS,
                         'annotations': {'secops.io/target-host': 'app.example.com', 'secops.io/environment-id': '3'}},
            'spec': {
                'restartPolicy': 'Never',
                'automountServiceAccountToken': False,
                'enableServiceLinks': False,
                'serviceAccountName': 'scan-runner',
                'securityContext': {'runAsNonRoot': True, 'runAsUser': 65532, 'runAsGroup': 65532, 'fsGroup': 65532,
                                    'seccompProfile': {'type': 'RuntimeDefault'}},
                'initContainers': [
                    {'name': 'runner-tools', 'image': RUNNER_IMAGE, 'command': ['/bin/cp'],
                     'args': ['/opt/scan-runner/runner.py', '/opt/scan-runner/run-scanner', '/runner-tools/'],
                     'securityContext': RUNNER_CONTEXT,
                     'resources': {'requests': {'cpu': '10m', 'memory': '16Mi'},
                                   'limits': {'cpu': '100m', 'memory': '64Mi'}},
                     'volumeMounts': [{'name': 'runner-tools', 'mountPath': '/runner-tools'}]},
                    {'name': 'scanner-zap', 'image': ZAP_IMAGE,
                     'command': ['/usr/bin/python3', '-I', '/opt/scan-runner/runner.py', 'run-scanner'],
                     'args': ['--scanner', 'ZAP', '--report-kind', 'zap_report',
                              '--report', f'{REPORTS}/zap--zap-report.json',
                              '--exit-file', f'{REPORTS}/zap--zap-report.exit-code',
                              '--meta-file', f'{REPORTS}/zap--task.json', '--attempt', '2',
                              f'--zap-html={REPORTS}/zap--zap-html.json',
                              f'--zap-visited={REPORTS}/zap--zap-visited-urls.json', '--',
                              'zap-baseline.py', '-t', TARGET, '-m', '5', '-T', '15', '-I',
                              '-x', 'zap-report.xml', '-r', 'zap-report.html',
                              '--hook=/zap/wrk/secops-zap-hook.py'],
                     'securityContext': ZAP_CONTEXT,
                     'resources': {'requests': {'cpu': '1', 'memory': '1Gi', 'ephemeral-storage': '1Gi'},
                                   'limits': {'cpu': '2', 'memory': '3Gi', 'ephemeral-storage': '2Gi'}},
                     'workingDir': '/zap/wrk',
                     'volumeMounts': [{'name': 'runner-tools', 'mountPath': '/opt/scan-runner', 'readOnly': True},
                                      {'name': 'zap-wrk', 'mountPath': '/zap/wrk'},
                                      {'name': 'zap-home', 'mountPath': '/home/zap'},
                                      {'name': 'tmp', 'mountPath': '/tmp'},
                                      {'name': 'workspace', 'mountPath': '/workspace'}],
                     'env': [{'name': 'HOME', 'value': '/home/zap'}, {'name': 'IS_CONTAINERIZED', 'value': 'true'}]},
                ],
                'containers': [
                    {'name': 'uploader', 'image': RUNNER_IMAGE, 'command': ['/opt/scan-runner/upload-report'],
                     'args': ['--callback-base', 'https://dash.example', '--token-file',
                              '/var/run/secrets/secops-callback/token', '--job', '41', '--attempt', '2',
                              '--retries', '5', '--retry-delay', '10',
                              # The artifact-only kinds go first: the report can finish the job.
                              '--report', f'7:2:zap_html:{REPORTS}/zap--zap-html.json:'
                                          f'{REPORTS}/zap--zap-html.exit-code:{REPORTS}/zap--task.json',
                              '--report', f'7:2:zap_visited_urls:{REPORTS}/zap--zap-visited-urls.json:'
                                          f'{REPORTS}/zap--zap-visited-urls.exit-code:{REPORTS}/zap--task.json',
                              '--report', f'7:2:zap_report:{REPORTS}/zap--zap-report.json:'
                                          f'{REPORTS}/zap--zap-report.exit-code:{REPORTS}/zap--task.json'],
                     'securityContext': RUNNER_CONTEXT,
                     'resources': {'requests': {'cpu': '50m', 'memory': '128Mi'},
                                   'limits': {'cpu': '500m', 'memory': '512Mi'}},
                     'volumeMounts': [{'name': 'workspace', 'mountPath': '/workspace'},
                                      {'name': 'tmp', 'mountPath': '/tmp'},
                                      {'name': 'callback-credential', 'mountPath': '/var/run/secrets/secops-callback',
                                       'readOnly': True}],
                     'env': [{'name': 'HOME', 'value': '/tmp'}]},
                ],
                'volumes': [
                    {'name': 'workspace', 'emptyDir': {'sizeLimit': '2Gi'}},
                    {'name': 'tmp', 'emptyDir': {'sizeLimit': '2Gi'}},
                    {'name': 'callback-credential', 'secret': {'secretName': 'mscan-callback-41-2', 'defaultMode': 0o400}},
                    {'name': 'runner-tools', 'emptyDir': {'sizeLimit': '64Mi'}},
                    {'name': 'zap-wrk', 'emptyDir': {'sizeLimit': '2Gi'}},
                    {'name': 'zap-home', 'emptyDir': {'sizeLimit': '2Gi'}},
                ],
            },
        },
    },
}


# -- registration ---------------------------------------------------------------------------------------------------

def test_zap_is_registered_as_a_dast_scanner():
    assert k8s.scanner_is_supported('ZAP')
    assert k8s.DAST_SCANNERS == ('ZAP',)
    assert k8s.SCANNER_CONTAINER_NAMES['ZAP'] == 'scanner-zap'
    assert k8s.SCANNER_FINDINGS_EXIT_CODES['ZAP'] == (1, 2)
    assert ms.REPORT_KINDS_BY_SCANNER['ZAP'] == ('zap_report', 'zap_html', 'zap_visited_urls')
    assert {'zap_html', 'zap_visited_urls'} <= set(ms.ARTIFACT_ONLY_REPORT_KINDS)
    assert 'zap_report' not in ms.ARTIFACT_ONLY_REPORT_KINDS
    assert ms.import_scan_type('ZAP') == 'ZAP Scan'
    assert 'ZAP' in setting_registry.RUNNER_SCANNERS
    assert set(setting_registry.RUNNER_SCANNERS) == set(k8s.SCANNER_ARGV_BUILDERS)
    assert set(diagnostics.ZAP_EXIT_CODES) == {3, 78, 79}    # 79: DAST-20-E, the API document refused
    assert diagnostics.SCANNER_EXIT_CODES['ZAP'] is diagnostics.ZAP_EXIT_CODES


def test_zap_resource_row_has_its_own_defaults():
    assert setting_registry.spec_for(setting_registry.resource_key('ZAP', 'MEMORY_LIMIT')).default == '3Gi'
    assert setting_registry.spec_for(setting_registry.resource_key('ZAP', 'CPU_REQUEST')).default == '1'
    # Another scanner keeps the shared defaults.
    assert setting_registry.spec_for(setting_registry.resource_key('Trivy', 'MEMORY_LIMIT')).default == '4Gi'
    raised = _container(_manifest(settings=_settings(MANUAL_SCAN_RESOURCES__ZAP__MEMORY_LIMIT='6Gi')), 'scanner-zap')
    assert raised['resources']['limits']['memory'] == '6Gi'


# -- the image ------------------------------------------------------------------------------------------------------

def test_the_zap_image_must_be_configured_and_pinned():
    assert k8s.zap_image(_settings()) == ZAP_IMAGE
    assert k8s.zap_image(_settings(MANUAL_SCAN_IMAGE__ZAP='ghcr.io/zaproxy/zaproxy:2.16.1',
                                   MANUAL_SCAN_IMAGE_DIGEST__ZAP=ZAP_DIGEST)) == ZAP_IMAGE
    with pytest.raises(ms.ManualScanConflict, match='MANUAL_SCAN_IMAGE__ZAP'):
        k8s.zap_image(_settings(MANUAL_SCAN_IMAGE__ZAP=None))
    with pytest.raises(ms.ManualScanConflict, match='digest'):
        k8s.zap_image(_settings(MANUAL_SCAN_IMAGE__ZAP='ghcr.io/zaproxy/zaproxy:2.16.1'))
    with pytest.raises(ms.ManualScanConflict):
        _manifest(settings=_settings(MANUAL_SCAN_IMAGE__ZAP='ghcr.io/zaproxy/zaproxy:latest'))


# -- the argument list ------------------------------------------------------------------------------------------------

def _argv(**snapshot):
    return k8s.scanner_argv('ZAP', report_path=f'{REPORTS}/zap--zap-report.json', scope_paths=[],
                            settings=_settings(), job=_job(**snapshot))


def test_passive_argv_is_dast_13s_flags_from_the_snapshot():
    assert _argv() == ['zap-baseline.py', '-t', TARGET, '-m', '5', '-T', '15', '-I', '-x', 'zap-report.xml',
                       '-r', 'zap-report.html', '--hook=/zap/wrk/secops-zap-hook.py']
    assert _argv(zap_spider_minutes=30)[4:7] == ['30', '-T', '40']


def test_active_mode_needs_the_frozen_permission():
    with pytest.raises(ms.ManualScanConflict, match='confirmation'):
        _argv(zap_mode='active')
    assert _argv(zap_mode='active', dast_active_allowed=True)[0] == 'zap-full-scan.py'
    with pytest.raises(ms.ManualScanConflict):
        _argv(zap_mode='aggressive')


def test_argv_refuses_a_bad_snapshot():
    for snapshot in ({'zap_spider_minutes': 0}, {'zap_spider_minutes': 31}, {'dast_target_url': 'https://10.0.0.1/'},
                     {'dast_target_url': 'https://user:pw@app.example.com/'}, {'dast_target_url': None}):
        with pytest.raises(ms.ManualScanConflict):
            _argv(**snapshot)
    with pytest.raises(ms.ManualScanConflict):
        k8s.scanner_argv('ZAP', report_path='r', scope_paths=['src'], settings=_settings(), job=_job())


def test_the_effective_target_is_scanned_not_the_saved_one():
    argv = _argv(dast_target_url='https://app.example.com/admin', dast_case='path')
    assert argv[argv.index('-t') + 1] == 'https://app.example.com/admin'


# -- the manifest ---------------------------------------------------------------------------------------------------

def test_golden_dast_manifest():
    assert _manifest() == GOLDEN


def test_no_checkout_no_clone_secret_and_no_secret_in_zap():
    manifest = _manifest()
    spec = manifest['spec']['template']['spec']
    names = [c['name'] for c in spec['initContainers'] + spec['containers']]
    assert names == ['runner-tools', 'scanner-zap', 'uploader']
    assert 'clone-credential' not in [v['name'] for v in spec['volumes']]
    assert 'mscan-clone-41-2' not in repr(manifest)
    zap = _container(manifest, 'scanner-zap')
    assert all(not v.get('valueFrom') for v in zap['env'])
    assert {m['name'] for m in zap['volumeMounts']} == {'runner-tools', 'zap-wrk', 'zap-home', 'tmp', 'workspace'}
    tools = _container(manifest, 'runner-tools')
    assert tools['image'] == RUNNER_IMAGE and zap['image'] == ZAP_IMAGE
    assert 'commit' not in repr(spec) and 'secops.io/ref' not in repr(manifest)


def test_a_repository_job_refuses_a_zap_task_and_a_dast_job_runs_only_zap():
    with pytest.raises(ms.ManualScanConflict, match='DAST'):
        k8s.build_job_manifest(_job(kind='repository'), [_task()], callback_base_url='https://dash.example/',
                               callback_secret='c', clone_secret='k', settings=_settings())
    with pytest.raises(ms.ManualScanConflict, match='exactly one ZAP task'):
        k8s.build_job_manifest(_job(), [_task(), _task('Trivy')], callback_base_url='https://dash.example/',
                               callback_secret='c', clone_secret='k', settings=_settings())


# -- admission --------------------------------------------------------------------------------------------------------

def test_admission_passes_the_dast_manifest():
    assert k8s.admission_violations(_manifest(), zap_image_ref=ZAP_IMAGE) == []
    assert k8s.admission_violations(_manifest()) == []


def _weakened(change):
    manifest = copy.deepcopy(_manifest())
    change(manifest['spec']['template'], manifest)
    return k8s.admission_violations(manifest, zap_image_ref=ZAP_IMAGE)


def _zap_of(template):
    return next(c for c in template['spec']['initContainers'] if c['name'] == 'scanner-zap')


@pytest.mark.parametrize('change, expected', [
    (lambda t, m: _zap_of(t)['volumeMounts'].append(
        {'name': 'callback-credential', 'mountPath': '/x', 'readOnly': True}), 'may not be mounted'),
    (lambda t, m: _zap_of(t)['volumeMounts'][0].pop('readOnly'), 'runner-tools must be mounted read-only'),
    (lambda t, m: _zap_of(t).update(image=f'ghcr.io/other/zap@{ZAP_DIGEST}'), 'not the configured ZAP image'),
    (lambda t, m: _zap_of(t).update(image='ghcr.io/zaproxy/zaproxy:latest'), 'pinned by sha256 digest'),
    (lambda t, m: t['metadata']['labels'].pop('secops.io/kind'), 'labelled secops.io/kind=dast'),
    (lambda t, m: t['spec']['initContainers'].insert(0, dict(_zap_of(t), name='checkout')), 'no checkout container'),
    (lambda t, m: t['spec']['volumes'].append(
        {'name': 'clone-credential', 'secret': {'secretName': 'k', 'defaultMode': 0o400}}), 'no clone-credential'),
    (lambda t, m: _zap_of(t)['env'].append({'name': 'X', 'valueFrom': {'secretKeyRef': {'name': 's', 'key': 'k'}}}),
     'not env vars'),
    (lambda t, m: _zap_of(t)['securityContext'].update(readOnlyRootFilesystem=False), 'read-only'),
    (lambda t, m: _zap_of(t)['securityContext'].update(runAsNonRoot=False, runAsUser=0), 'non-root user'),
    (lambda t, m: t['spec']['volumes'][3].update(emptyDir=None, hostPath={'path': '/'}), 'hostPath'),
])
def test_admission_refuses_each_weakening(change, expected):
    violations = _weakened(change)
    assert any(expected in v for v in violations), violations


def test_admission_refuses_a_zap_container_in_a_repository_pod():
    manifest = copy.deepcopy(_manifest())
    manifest['spec']['template']['metadata']['labels'].pop('secops.io/kind')
    assert any('labelled secops.io/kind=dast' in v for v in k8s.admission_violations(manifest))
