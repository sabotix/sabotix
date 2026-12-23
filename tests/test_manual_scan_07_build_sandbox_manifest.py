"""Manual scan 07-2: the build sandbox in the Job, its admission rules, its registry Secret and its account of the build.

Plan: internal plan MANUAL-SCAN-07, sections 1 to 3 and part 07-2.

- Every Job without Dependency-Check is byte for byte what it was (golden manifests rendered before 07-2).
- A Dependency-Check Job runs the `build-sandbox` init container right before `scanner-depcheck`, with the
  `resolve-deps` arguments of plan section 1.5, its own image, a read-only view of the source and its own volumes; the
  pod is labelled for the installation's NetworkPolicy; Dependency-Check also scans /build/deps, read-only.
- The six admission rules refuse every way of loosening that shape.
- The registry credential is read at dispatch, from the profile's secret setting, and written only into the attempt's
  Secret: never into the Job, the snapshot, a log line, an audit row, the stored report or the page. The Secret is
  removed with the attempt's other Secrets.
- The sandbox's `resolve.json` is stored as the task's `build_resolution` report and never imported; the scan page
  shows its modules, and exit code 79 has a sentence.
"""
import base64
import copy
import json
import logging
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
import services.manual_scan_scm_service as scm
from services import scan_diagnostics_service as diagnostics
from tests import manual_scan_golden_manifests as golden
from tests.manual_scan_test_utils import FakeGitLabService, FakeK8sTransport, ManualScanTestBase
from tests.test_air_04_semgrep_local_rules import _Service

BUILD_IMAGE = f'registry.example/scan-build-sandbox@{golden.BUILD_DIGEST}'
RUNNER_IMAGE = f'registry.example/scan-runner@{golden.DIGEST}'
CREDENTIAL = 'reg-cred-7f3a9c-never-shown'
CORP = {'id': 7, 'name': 'Corp Maven', 'base_url': 'https://nexus.corp.example/repository/maven-public/',
        'auth_type': 'basic', 'auth_header': None, 'username': 'ci-reader',
        'secret_setting_key': 'PACKAGE_REGISTRY_1_SECRET', 'verify_tls': True}
SECRET_NAME = 'secops-build-registry-41-2'          # golden._job: id 41, attempt 2
DC_SCAN = ['--scan', k8s.BUILD_DEPS_PATH]


def _settings(feed=False, **values):
    merged = dict(golden.FEED_ON if feed else {}, **golden.RUNNER_SETTINGS)
    merged.update(golden.BUILD_SETTINGS)
    merged['PACKAGE_REGISTRY_1_SECRET'] = CREDENTIAL      # there to prove the Job builder never reads it
    merged.update(values)
    return ms.ManualScanSettings(service=_Service(merged))


def _task(task_id, scanner, scope=()):
    return SimpleNamespace(id=task_id, scanner=scanner, scope_paths=list(scope),
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))


def _snapshot(**overrides):
    snapshot = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': '', 'build_image': BUILD_IMAGE,
                'build_registry': dict(CORP)}
    snapshot.update(overrides)
    return snapshot


def _manifest(snapshot=None, tasks=None, *, feed=False, **values):
    tasks = tasks if tasks is not None else [_task(1, 'Dependency-Check')]
    return k8s.build_job_manifest(golden._job(_snapshot() if snapshot is None else snapshot), tasks,
                                  callback_base_url='https://secops.example', callback_secret='cb',
                                  clone_secret='clone', namespace='scan-runner', service_account='scan-runner',
                                  settings=_settings(feed, **values))


def _pod(manifest):
    return manifest['spec']['template']['spec']


def _containers(manifest):
    pod = _pod(manifest)
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _volumes(manifest):
    return {v['name']: v for v in _pod(manifest)['volumes']}


def _violations(manifest, build_image=BUILD_IMAGE, build_registry_secret=SECRET_NAME):
    return k8s.admission_violations(manifest, build_image=build_image, build_registry_secret=build_registry_secret)


# -- every other Job: byte for byte ----------------------------------------------------------------------------------

def test_every_job_without_dependency_check_is_byte_for_byte_what_it_was():
    expected = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
    cases = golden.cases()
    assert set(cases) == set(expected) and len(cases) == 24
    for name, case in cases.items():
        rendered = json.loads(json.dumps(golden.render(name, case)))
        assert rendered == expected[name], name
        # The build sandbox settings sit in every case's settings and reach none of these Jobs.
        assert k8s.BUILD_SANDBOX_CONTAINER not in json.dumps(rendered)
        assert k8s.LABEL_BUILD_SANDBOX not in rendered['spec']['template']['metadata']['labels']


def test_a_job_without_dependency_check_freezes_no_build_sandbox():
    snapshot = scm.build_config_snapshot(_settings(), ['Trivy', 'Semgrep'])
    assert 'build_image' not in snapshot and 'build_registry' not in snapshot


# -- the sandbox container ---------------------------------------------------------------------------------------------

def test_the_sandbox_runs_right_before_dependency_check_with_the_contract_arguments():
    manifest = _manifest(tasks=[_task(1, 'Dependency-Check', ['backend', 'libs/core']), _task(2, 'Trivy')])
    pod = _pod(manifest)
    assert [c['name'] for c in pod['initContainers']] == ['checkout', 'build-sandbox', 'scanner-depcheck',
                                                          'scanner-trivy']
    sandbox = _containers(manifest)['build-sandbox']
    assert sandbox['image'] == BUILD_IMAGE
    assert sandbox['command'] == ['/opt/scan-sandbox/resolve-deps']
    assert sandbox['args'] == [
        '--tool', 'auto', '--source', '/build/src', '--out', '/build/deps',
        '--mirror', CORP['base_url'], '--auth-type', 'basic',
        '--credential-dir', '/var/run/secrets/secops-build-registry',
        '--scope=backend', '--scope=libs/core',
        '--size-limit', '6Gi',                                      # MANUAL_SCAN_BUILD_SIZE_LIMIT, as the emptyDir gets it
        '--timeout', '1200', '--meta', '/build/resolve.json']
    assert sandbox['securityContext'] == k8s._hardened_security_context()
    assert sandbox['env'] == [{'name': 'HOME', 'value': '/tmp'}]
    assert sandbox['volumeMounts'] == [
        {'name': 'workspace', 'mountPath': '/workspace/src', 'subPath': 'src', 'readOnly': True},
        {'name': 'build', 'mountPath': '/build'},
        {'name': 'sandbox-tmp', 'mountPath': '/tmp'},
        {'name': 'build-registry-credential', 'mountPath': '/var/run/secrets/secops-build-registry',
         'readOnly': True}]
    assert sandbox['resources'] == {
        'requests': {'cpu': '500m', 'memory': '1Gi', 'ephemeral-storage': '2Gi'},
        'limits': {'cpu': '2', 'memory': '4Gi', 'ephemeral-storage': '8Gi'}}
    depcheck = _containers(manifest)['scanner-depcheck']
    assert dict(k8s.BUILD_DEPCHECK_MOUNT) in depcheck['volumeMounts']
    assert depcheck['image'] == RUNNER_IMAGE
    assert depcheck['args'][-6:] == ['--scan', '/workspace/src/backend', '--scan', '/workspace/src/libs/core'] + DC_SCAN
    volumes = _volumes(manifest)
    assert volumes['build'] == {'name': 'build', 'emptyDir': {'sizeLimit': '6Gi'}}       # MANUAL_SCAN_BUILD_SIZE_LIMIT
    sandbox_args = _containers(_manifest())['build-sandbox']['args']
    assert sandbox_args[sandbox_args.index('--size-limit') + 1] == '6Gi'                  # the same value the sandbox is held to
    assert volumes['sandbox-tmp'] == {'name': 'sandbox-tmp', 'emptyDir': {'sizeLimit': '1Gi'}}
    assert volumes['build-registry-credential'] == {
        'name': 'build-registry-credential', 'secret': {'secretName': SECRET_NAME, 'defaultMode': 0o400}}
    for labels in (manifest['spec']['template']['metadata']['labels'], manifest['metadata']['labels']):
        assert labels[k8s.LABEL_BUILD_SANDBOX] == 'true'
        assert labels[k8s.LABEL_BUILD_REGISTRY] == 'build-registry-7'
    assert _violations(manifest) == []


def test_the_credential_and_its_user_name_are_nowhere_in_the_job():
    text = json.dumps(_manifest())
    for value in (CREDENTIAL, base64.b64encode(CREDENTIAL.encode()).decode(), 'ci-reader',
                  CORP['secret_setting_key']):
        assert value not in text


def test_a_profile_without_a_credential_gets_no_secret():
    manifest = _manifest(_snapshot(build_registry=dict(CORP, auth_type='none', username=None,
                                                       secret_setting_key=None)))
    sandbox = _containers(manifest)['build-sandbox']
    assert 'build-registry-credential' not in _volumes(manifest)
    assert 'build-registry-credential' not in [m['name'] for m in sandbox['volumeMounts']]
    assert sandbox['args'][sandbox['args'].index('--auth-type') + 1] == 'none'
    assert _violations(manifest, build_registry_secret=None) == []


def test_a_custom_header_names_its_header_and_a_bearer_token_does_not():
    header = _containers(_manifest(_snapshot(build_registry=dict(CORP, auth_type='header',
                                                                 auth_header='X-JFrog-Art-Api'))))['build-sandbox']
    assert header['args'][header['args'].index('--auth-header') + 1] == 'X-JFrog-Art-Api'
    bearer = _containers(_manifest(_snapshot(build_registry=dict(CORP, auth_type='bearer'))))['build-sandbox']
    assert '--auth-header' not in bearer['args']
    assert bearer['args'][bearer['args'].index('--auth-type') + 1] == 'bearer'


def test_with_the_feed_off_and_no_profile_the_build_resolves_from_maven_central():
    """S3 = 1: no profile of the installation's own with the feed off is public Maven Central, labelled so."""
    manifest = _manifest(_snapshot(build_registry=None))
    sandbox = _containers(manifest)['build-sandbox']
    assert sandbox['args'][sandbox['args'].index('--mirror') + 1] == k8s.PUBLIC_BUILD_MIRROR
    assert sandbox['args'][sandbox['args'].index('--auth-type') + 1] == 'none'
    assert manifest['metadata']['labels'][k8s.LABEL_BUILD_REGISTRY] == 'maven-central'
    assert _violations(manifest, build_registry_secret=None) == []


def test_the_resolution_never_outlasts_the_job():
    sandbox = _containers(_manifest(MANUAL_SCAN_JOB_TIMEOUT_MINUTES='5'))['build-sandbox']
    assert sandbox['args'][sandbox['args'].index('--timeout') + 1] == '300'


@pytest.mark.parametrize('snapshot, message', [
    (_snapshot(build_image='registry.example/scan-build-sandbox:1.0'), 'MANUAL_SCAN_BUILD_IMAGE'),
    (_snapshot(build_image=''), 'MANUAL_SCAN_BUILD_IMAGE'),
    (_snapshot(build_registry=dict(CORP, base_url='http://nexus.corp.example/maven/')), 'https with TLS verification'),
    (_snapshot(build_registry=dict(CORP, verify_tls=False)), 'https with TLS verification'),
    (_snapshot(build_registry=dict(CORP, base_url='https://u:p@nexus.corp.example/maven/')),
     'https with TLS verification'),
    (_snapshot(build_registry=dict(CORP, base_url='https://nexus.corp.example/maven/?token=x')),
     'https with TLS verification'),
    (_snapshot(build_registry=dict(CORP, auth_type='header', auth_header='')), 'authentication is not complete'),
    (_snapshot(build_registry=dict(CORP, secret_setting_key='')), 'authentication is not complete'),
    (_snapshot(build_registry=dict(CORP, auth_type='ntlm')), 'authentication is not complete'),
])
def test_the_job_is_refused_with_a_sentence(snapshot, message):
    with pytest.raises(ms.ManualScanConflict) as refused:
        _manifest(snapshot)
    assert message in refused.value.user_message()
    assert CREDENTIAL not in refused.value.user_message()


def test_in_feed_mode_without_a_profile_the_sandbox_is_refused():
    snapshot = _snapshot(feed_mode=True, scanner_db_volume='pvc/scanner-db', build_registry_profile='corp-maven',
                         build_registry=None)
    with pytest.raises(ms.ManualScanConflict, match='Maven registry profile'):
        _manifest(snapshot, feed=True)


# -- the six admission rules -------------------------------------------------------------------------------------------

def _broken(mutate, **kwargs):
    manifest = copy.deepcopy(_manifest(tasks=[_task(1, 'Dependency-Check'), _task(2, 'Trivy')]))
    mutate(manifest)
    return _violations(manifest, **kwargs)


def _mounts(manifest, name):
    return _containers(manifest)[name]['volumeMounts']


def _workspace(manifest, **changes):
    for mount in _mounts(manifest, 'build-sandbox'):
        if mount['name'] == 'workspace':
            mount.update(changes)
            if changes.get('subPath') is None:
                mount.pop('subPath', None)


def _set_read_only(manifest, container, volume, value):
    for mount in _mounts(manifest, container):
        if mount['name'] == volume:
            mount['readOnly'] = value


@pytest.mark.parametrize('mutate, expected', [
    # 1
    (lambda m: _mounts(m, 'build-sandbox').append({'name': 'tmp', 'mountPath': '/shared-tmp'}),
     'build-sandbox: must not mount tmp'),
    (lambda m: _mounts(m, 'build-sandbox').append(
        {'name': 'clone-credential', 'mountPath': '/c', 'readOnly': True}), 'build-sandbox: must not mount clone-credential'),
    (lambda m: _mounts(m, 'build-sandbox').append(
        {'name': 'callback-credential', 'mountPath': '/c', 'readOnly': True}),
     'build-sandbox: must not mount callback-credential'),
    (lambda m: _workspace(m, subPath=None, mountPath='/workspace'),
     'build-sandbox: must see the workspace only as subPath src, read-only'),
    (lambda m: _workspace(m, subPath='src', readOnly=False),
     'build-sandbox: must see the workspace only as subPath src, read-only'),
    # 2
    (lambda m: _mounts(m, 'scanner-depcheck').append(
        {'name': 'build-registry-credential', 'mountPath': '/r', 'readOnly': True}),
     'scanner-depcheck: build-registry-credential may only be mounted in build-sandbox'),
    (lambda m: _volumes(m)['build-registry-credential']['secret'].update(secretName='someone-else'),
     "volume build-registry-credential: must be the attempt's registry Secret, for the build-sandbox container"),
    # 3
    (lambda m: _set_read_only(m, 'scanner-depcheck', 'build', False),
     'scanner-depcheck: the build volume must be mounted read-only'),
    (lambda m: _mounts(m, 'uploader').append({'name': 'build', 'mountPath': '/build', 'readOnly': True}),
     'uploader: the build volume may only be mounted in build-sandbox and scanner-depcheck'),
    (lambda m: _mounts(m, 'scanner-trivy').append({'name': 'sandbox-tmp', 'mountPath': '/x'}),
     'scanner-trivy: sandbox-tmp may only be mounted in build-sandbox'),
    # 4
    (lambda m: _pod(m)['volumes'].append({'name': 'extra', 'secret': {'secretName': 'x', 'defaultMode': 0o400}}),
     'volume extra: a Secret volume must be one of clone-credential, callback-credential, build-registry-credential, '
     'feed-registry, image-registry-credential, registry-ca, dast-login'),
    # 5
    (lambda m: _containers(m)['build-sandbox'].update(image=RUNNER_IMAGE),
     'build-sandbox: image must be the build sandbox image the scan froze, pinned by sha256 digest'),
    (lambda m: _containers(m)['scanner-trivy'].update(image=BUILD_IMAGE),
     'every container but the build sandbox must run the one runner image'),
    # 6
    (lambda m: m['spec']['template']['metadata']['labels'].pop(k8s.LABEL_BUILD_SANDBOX),
     'pod must carry the secops.io/build-sandbox label exactly when it has the build-sandbox container'),
    # 7: the sandbox's own tests' switch (07-1) is never in a Job
    (lambda m: _containers(m)['build-sandbox']['args'].append('--allow-loopback-http'),
     "build-sandbox: --allow-loopback-http is for the sandbox's tests and is not allowed in a Job"),
    (lambda m: _containers(m)['build-sandbox']['args'].append('--allow-loopback-http=true'),
     "build-sandbox: --allow-loopback-http is for the sandbox's tests and is not allowed in a Job"),
    (lambda m: _containers(m)['build-sandbox'].update(
        command=['/opt/scan-sandbox/resolve-deps', '--allow-loopback-http']),
     "build-sandbox: --allow-loopback-http is for the sandbox's tests and is not allowed in a Job"),
])
def test_admission_refuses_every_loosening_of_the_sandbox(mutate, expected):
    assert expected in _broken(mutate)


def test_the_flag_admission_refuses_is_the_one_the_sandbox_defines_and_it_takes_no_abbreviation():
    import importlib.util
    from pathlib import Path
    source = Path(__file__).resolve().parent.parent / 'scan-build-sandbox' / 'sandbox.py'
    spec = importlib.util.spec_from_file_location('ms07_sandbox_for_admission', source)
    sandbox = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sandbox)
    parser = sandbox.build_parser()
    assert k8s.SANDBOX_TEST_ONLY_FLAG in parser._option_string_actions
    base = ['--source', 's', '--out', 'o', '--meta', 'm', '--timeout', '9']
    assert parser.parse_args(base + [k8s.SANDBOX_TEST_ONLY_FLAG]).allow_loopback_http is True
    with pytest.raises(sandbox.UsageError):                           # an abbreviation would pass the check above
        parser.parse_args(base + ['--allow-loop'])


def test_a_job_the_application_builds_never_carries_the_loopback_switch():
    manifest = _manifest()
    assert '--allow-loopback-http' not in json.dumps(manifest)
    assert _violations(manifest) == []


def test_admission_refuses_a_sandbox_the_scan_did_not_freeze_an_image_for():
    assert ('build-sandbox: image must be the build sandbox image the scan froze, pinned by sha256 digest'
            in _broken(lambda m: None, build_image=None))


def test_admission_refuses_a_registry_secret_the_attempt_did_not_write():
    assert any(v.startswith('volume build-registry-credential:')
               for v in _broken(lambda m: None, build_registry_secret=None))


def test_admission_refuses_the_sandbox_label_on_a_job_without_the_sandbox():
    manifest = copy.deepcopy(golden.render('trivy/feed-off', golden.cases()['trivy/feed-off']))
    assert k8s.admission_violations(manifest) == []
    manifest['spec']['template']['metadata']['labels'][k8s.LABEL_BUILD_SANDBOX] = 'true'
    assert ('pod must carry the secops.io/build-sandbox label exactly when it has the build-sandbox container'
            in k8s.admission_violations(manifest))


# -- the snapshot and the uploader -------------------------------------------------------------------------------------

class _CorpSettings(ms.ManualScanSettings):
    @property
    def build_registry(self):
        return dict(CORP)


def test_the_snapshot_freezes_the_image_and_the_profile_but_never_the_credential():
    settings = _CorpSettings(service=_Service(dict(golden.BUILD_SETTINGS, PACKAGE_REGISTRY_1_SECRET=CREDENTIAL)))
    snapshot = scm.build_config_snapshot(settings, ['Dependency-Check', 'Trivy'])
    assert snapshot['build_image'] == BUILD_IMAGE
    assert snapshot['build_registry'] == CORP
    assert CREDENTIAL not in json.dumps(snapshot)
    assert scm.build_config_snapshot(ms.ManualScanSettings(service=_Service(golden.BUILD_SETTINGS)),
                                     ['Dependency-Check'])['build_registry'] is None    # outside an app: no profile


def test_the_uploader_delivers_the_build_resolution_before_the_scanner_report():
    uploader = _containers(_manifest())['uploader']
    reports = [arg for index, arg in enumerate(uploader['args']) if uploader['args'][index - 1] == '--report']
    assert [spec.split(':')[2] for spec in reports] == ['build_resolution', 'depcheck_report']
    assert reports[0].split(':')[3] == '/workspace/.reports/dependency-check--build-resolution.json'
    assert ms.REPORT_KINDS_BY_SCANNER['Dependency-Check'][0] == 'depcheck_report'    # the scanner writes the first


# -- the account of the build and exit code 79 ---------------------------------------------------------------------------

RESOLVE = {'schema': 1, 'tool_versions': {'maven': '3.9.9', 'java': '17.0.12'}, 'mirror_host': 'nexus.corp.example',
           'registry_profile': 'Corp Maven',
           'modules': [{'path': 'backend', 'tool': 'maven', 'status': 'resolved', 'artifacts': 143, 'duration_s': 41.2,
                        'reason': None, 'foreign_hosts': []},
                       {'path': 'legacy', 'tool': 'gradle', 'status': 'failed', 'artifacts': 0, 'duration_s': 3.5,
                        'reason': 'could not resolve org.example:core:1.0', 'foreign_hosts': ['evil.example']}]}


def test_the_build_resolution_summary_is_derived_from_the_artifact():
    summary = diagnostics.build_resolution_summary(json.dumps(RESOLVE))
    assert (summary['readable'], summary['total'], summary['resolved'], summary['failed']) == (True, 2, 1, 1)
    assert summary['complete'] is False
    assert summary['modules'][1]['foreign_hosts'] == ['evil.example']
    # failed counts failed, timed_out and refused modules; a root module is "."
    statuses = [{'path': '.', 'tool': 'maven', 'status': status} for status in ('resolved', 'timed_out', 'refused')]
    summary = diagnostics.build_resolution_summary(json.dumps({'modules': statuses}))
    assert (summary['resolved'], summary['failed'], summary['complete']) == (1, 2, False)
    assert diagnostics.build_resolution_summary(json.dumps({'modules': statuses[:1]}))['complete'] is True
    # A whole-workspace refusal is top level, with no module.
    refused = diagnostics.build_resolution_summary(json.dumps(
        {'status': 'refused', 'reason': 'workspace_too_large', 'modules': []}))
    assert (refused['readable'], refused['refused'], refused['reason'], refused['complete']) == (
        True, True, 'workspace_too_large', False)


@pytest.mark.parametrize('text', [
    '', 'not json', '[]', '{"modules": "x"}', '{"modules": [{"path": "", "tool": "maven", "status": "resolved"}]}',
    '{"modules": [{"tool": "maven", "status": "resolved"}]}',
    '{"modules": [{"path": "a", "tool": "ant", "status": "resolved"}]}',
    '{"modules": [{"path": "a", "tool": "maven", "status": "resolved-ish"}]}',
    '{"status": "ok", "modules": []}',
    '{"status": "refused", "modules": [{"path": ".", "tool": "maven", "status": "resolved"}]}',
])
def test_an_artifact_outside_the_schema_reads_as_nothing_resolved(text):
    summary = diagnostics.build_resolution_summary(text)
    assert (summary['readable'], summary['resolved'], summary['complete'], summary['modules']) == (False, 0, False, [])


def test_the_build_resolution_is_bounded():
    # MS-07N raised the list to 1000 modules (a .NET solution has one per project): more than that, under the 1 MiB cap.
    many = [{'path': 'x' * 400, 'tool': 'gradle', 'status': 'failed', 'artifacts': 'many', 'duration_s': -1}] * 1200
    summary = diagnostics.build_resolution_summary(json.dumps({'modules': many}))
    assert summary['total'] == summary['failed'] == 1200
    assert len(summary['modules']) == diagnostics.BUILD_RESOLUTION_MAX_MODULES
    module = summary['modules'][0]
    assert (module['artifacts'], module['duration_s'], len(module['path'])) == (
        None, None, diagnostics.BUILD_RESOLUTION_MAX_TEXT)
    assert diagnostics.build_resolution_summary(None) is None


def test_exit_code_79_says_no_module_was_resolved():
    explanation = diagnostics.explain_exit_code('Dependency-Check', 79)
    assert 'exit code 79' in str(explanation) and 'resolved the dependencies of no module' in str(explanation)
    # MS-07N: Trivy's 79 is the runner's own .NET code (no project restored, no lock file Trivy reads directly); the
    # Maven sentence belongs to Dependency-Check only.
    trivy = str(diagnostics.explain_exit_code('Trivy', 79))
    assert 'exit code 79' in trivy and 'restored no .NET project' in trivy
    assert 'resolved the dependencies of no module' not in trivy


# -- with a database: dispatch, the Secret, the callback, the page -------------------------------------------------------

class BuildSandboxDispatchTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLabService(paths=['pom.xml', 'backend/pom.xml'])
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)
        self.profile = self.registry()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def registry(self, **overrides):
        from models import SystemSetting, db
        from models.native import NativePackageRegistry
        values = dict(name='Corp Maven', ecosystem='maven', protocol='maven_layout',
                      base_url='https://nexus.corp.example/repository/maven-public/', auth_type='basic',
                      username='ci-reader', secret_setting_key='PACKAGE_REGISTRY_77_SECRET', verify_tls=True,
                      enabled=True)
        values.update(overrides)
        profile = NativePackageRegistry(**values)
        db.session.add(profile)
        db.session.add(SystemSetting(key='PACKAGE_REGISTRY_77_SECRET', value=CREDENTIAL, is_secret=True))
        db.session.commit()
        return profile

    def dispatch(self):
        from models import db
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Dependency-Check'])
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        return job, result

    def deliver(self, job, report_kind, payload, **kwargs):
        from models import db
        from services import manual_scan_callback_service as callback
        task = job.tasks[0]
        token = self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']
        return callback.ingest_report(db.session, job_id=job.id, task_id=task.id, raw_token=token,
                                      attempt=task.attempt, report_kind=report_kind,
                                      filename=f'{report_kind}.json', payload=payload, **kwargs)

    def assert_nowhere(self, *texts):
        from models import db
        from models.dashboard import AuditLog
        for row in db.session.query(AuditLog).all():
            for text in texts:
                self.assertNotIn(text, json.dumps([row.detail, row.target_id, row.action], default=str))

    def test_dispatch_writes_the_credential_only_into_the_attempts_secret(self):
        from models import db
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger('secops.test').debug('capture')
            job, result = self.dispatch()
        self.assertTrue(result['dispatched'], result)
        name = f'secops-build-registry-{job.id}-1'
        self.assertEqual(self.transport.secret_data(name), {'secret': CREDENTIAL, 'username': 'ci-reader'})
        self.assertEqual(self.transport.secrets[name]['metadata']['labels'],
                         k8s.job_labels(job.id, 1))
        submitted = json.dumps(self.transport.jobs[f'mscan-{job.id}-1'])
        encoded = base64.b64encode(CREDENTIAL.encode()).decode()
        for text in (CREDENTIAL, encoded):
            self.assertNotIn(text, submitted)
            self.assertNotIn(text, json.dumps(job.config_snapshot))
            self.assertNotIn(text, '\n'.join(logs.output))
        self.assert_nowhere(CREDENTIAL, encoded)
        self.assertEqual(job.config_snapshot['build_registry']['name'], 'Corp Maven')
        self.assertEqual(job.config_snapshot['build_registry_secret'], name)
        pod = self.transport.jobs[f'mscan-{job.id}-1']['spec']['template']['spec']
        self.assertEqual([c['name'] for c in pod['initContainers']], ['checkout', 'build-sandbox', 'scanner-depcheck'])

        # The Secret goes with the attempt's other Secrets.
        from services import scan_runner_service as runner
        cleaned = runner.cleanup_job_resources(db.session, job, client=self.k8s)
        self.assertIn(name, cleaned)
        self.assertNotIn(name, self.transport.secrets)
        self.assertEqual(set(self.transport.secrets), set())

    def test_a_credential_removed_before_dispatch_fails_the_job_with_a_sentence(self):
        from models import SystemSetting, db
        job = self.enqueue(scanners=['Dependency-Check'])
        db.session.delete(db.session.get(SystemSetting, 'PACKAGE_REGISTRY_77_SECRET'))
        db.session.commit()
        from services import scan_runner_service as runner
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertIn('Corp Maven is no longer set', result['reason'])
        self.assertIn(job.status, (ms.FAILED, ms.DEAD_LETTER))
        self.assertEqual(self.transport.jobs, {})
        self.assertNotIn(f'secops-build-registry-{job.id}-1', self.transport.secrets)

    def test_a_profile_disabled_before_dispatch_fails_the_job(self):
        from models import db
        job = self.enqueue(scanners=['Dependency-Check'])
        self.profile.enabled = False
        db.session.commit()
        from services import scan_runner_service as runner
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertIn('gone or disabled', result['reason'])
        self.assertEqual(self.transport.jobs, {})

    def test_the_build_resolution_is_stored_not_imported_and_moves_nothing(self):
        from models import db
        from models.manual_scan import ManualScanReport, ManualScanTask
        job, result = self.dispatch()
        self.assertTrue(result['dispatched'], result)
        resolve = dict(RESOLVE, modules=[RESOLVE['modules'][0],
                                         dict(RESOLVE['modules'][1], reason=f'401 with {CREDENTIAL}')])
        payload = json.dumps(resolve).encode()
        answer = self.deliver(job, 'build_resolution', payload)
        self.assertEqual(answer['scan_status'], 'stored')
        self.assertIsNone(answer['import_id'])
        receipt = db.session.get(ManualScanReport, answer['receipt_id'])
        self.assertEqual(receipt.status, ManualScanReport.STATUS_STORED)
        self.assertIsNone(receipt.result_test_import_id)
        self.assertNotIn(CREDENTIAL, receipt.artifact_data)                 # masked when stored
        self.assertIn('[REDACTED]', receipt.artifact_data)
        task = job.tasks[0]
        self.assertIn(task.status, (ManualScanTask.STATUS_PENDING, ManualScanTask.STATUS_RUNNING))
        self.assertFalse(job.is_terminal)
        self.assertTrue(self.deliver(job, 'build_resolution', payload)['duplicate'])

        with open('tests/fixtures/parsers/Dependency Check Scan/findings.json', 'rb') as handle:
            report = handle.read()
        imported = self.deliver(job, 'depcheck_report', report, exit_code='0')
        self.assertIsNotNone(imported['import_id'])
        db.session.refresh(job)
        self.assertEqual(task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertTrue(job.is_terminal)
        # A lost response after the job finished: the same bytes are a replay, other bytes are refused.
        self.assertTrue(self.deliver(job, 'build_resolution', payload)['duplicate'])
        with self.assertRaises(ms.CallbackRejected):
            self.deliver(job, 'build_resolution', b'{"modules": []}')
        self.assert_nowhere(CREDENTIAL)

        # The page: the module table, the partial-resolution chip, and no credential.
        self.login(self.maintainer.id)
        html = self.client.get(f'/manual-scans/{job.id}').get_data(as_text=True)
        self.assertIn('data-build-resolution', html)
        self.assertIn('1 module of 2 could not be resolved', html)
        self.assertIn('legacy', html)
        self.assertIn('evil.example', html)
        self.assertNotIn(CREDENTIAL, html)

    def test_exit_79_fails_the_task_with_the_reason_and_without_the_credential(self):
        from models.manual_scan import ManualScanTask
        job, result = self.dispatch()
        self.assertTrue(result['dispatched'], result)
        answer = self.deliver(job, 'depcheck_report', b'', exit_code='79',
                              scanner_error=f'no module resolved: legacy: 401 {CREDENTIAL}')
        self.assertEqual(answer['scan_status'], 'failed')
        task = job.tasks[0]
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertIn('exit code 79', task.error)
        self.assertNotIn(CREDENTIAL, task.error)
        self.assertNotIn(CREDENTIAL, json.dumps(task.error_i18n))

    def _page_after_exit_79(self, resolve):
        job, result = self.dispatch()
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.deliver(job, 'build_resolution', json.dumps(resolve).encode())['scan_status'], 'stored')
        self.deliver(job, 'depcheck_report', b'', exit_code='79', scanner_error='the build sandbox resolved no module')
        self.login(self.maintainer.id)
        return self.client.get(f'/manual-scans/{job.id}').get_data(as_text=True)

    def test_the_page_tells_the_three_ways_nothing_resolved_apart(self):
        # (b) A scope with no Maven or Gradle module: its own sentence (the runner exits 79 for it too).
        html = self._page_after_exit_79(dict(RESOLVE, modules=[]))
        self.assertIn('No Maven, Gradle or .NET project was found in the scanned paths', html)
        self.assertIn('data-build-no-module', html)
        self.assertNotIn('data-build-none-resolved', html)
        self.assertNotIn('could not be resolved', html)
        self.assertNotIn('refused the workspace', html)

    def test_the_page_names_modules_that_all_failed_not_a_scope_without_modules(self):
        failed = [dict(RESOLVE['modules'][1], path=path) for path in ('legacy', 'other')]
        html = self._page_after_exit_79(dict(RESOLVE, modules=failed))
        self.assertIn('None of the 2 modules could be resolved', html)
        self.assertIn('data-build-none-resolved', html)
        self.assertNotIn('No Maven, Gradle or .NET project was found', html)
        self.assertNotIn('refused the workspace', html)

    def test_the_page_names_a_refusal_of_the_whole_workspace_by_its_reason(self):
        html = self._page_after_exit_79({'schema': 1, 'status': 'refused', 'reason': 'workspace_too_large',
                                         'modules': []})
        self.assertIn('refused the workspace', html)
        self.assertIn('workspace_too_large', html)
        self.assertNotIn('No Maven, Gradle or .NET project was found', html)
        self.assertNotIn('None of the', html)
