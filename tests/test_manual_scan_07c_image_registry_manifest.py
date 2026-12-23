"""MS-07C part 2 (owner decision t58): the image registry login in the Job, its admission rules, its Secret and its life.

Plan: internal plan MANUAL-SCAN-07C, sections 3.3 and 3.4.

- A Trivy Image scan that froze a profile gets one Secret volume (the attempt's Secret, only `.dockerconfigjson` as
  `config.json`, mode 0440), mounted read-only in `scanner-trivy-image` only, with a plain `DOCKER_CONFIG`; the pod
  carries the network label. A scan with no profile is byte for byte what it was (the golden manifests of
  test_manual_scan_07_build_sandbox_manifest.py).
- The credential, the user name and the setting's name are nowhere in the Job, the snapshot, a log line or an audit row.
- Admission refuses every other place for the volume, the Secret and `DOCKER_CONFIG`.
- The Secret is written at dispatch, deleted when the pod is over, when the job ends (done, failed, timed out), when the
  submit does not create the Job, and by the cleanup sweep when it was left behind.
"""
import base64
import copy
import json
import logging
from datetime import timedelta
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests import manual_scan_golden_manifests as golden
from tests.manual_scan_test_utils import FakeGitLabService, FakeK8sTransport, ManualScanTestBase
from tests.test_air_04_semgrep_local_rules import _Service

CREDENTIAL = 'oci-cred-9b7e21-never-shown'
USER = 'robot$ci-reader'
HOST = 'harbor.corp.example'
PROFILE = {'id': 4, 'name': 'Harbor', 'base_url': f'https://{HOST}', 'auth_type': 'basic', 'username': USER,
           'secret_setting_key': 'PACKAGE_REGISTRY_4_SECRET', 'verify_tls': True, 'enabled': True}
SECRET_NAME = 'secops-image-registry-41-2'          # golden._job: id 41, attempt 2
IMAGE = f'{HOST}/team/api@sha256:' + 'd' * 64
RUNNER_IMAGE = f'registry.example/scan-runner@{golden.DIGEST}'
IMAGE_CONTAINER = 'scanner-trivy-image'


def _settings(**values):
    merged = dict(golden.RUNNER_SETTINGS, MANUAL_SCAN_SCANNERS='Trivy,Semgrep,Trivy Image')
    merged['PACKAGE_REGISTRY_4_SECRET'] = CREDENTIAL      # there to prove the Job builder never reads it
    merged.update(values)
    return ms.ManualScanSettings(service=_Service(merged))


def _task(task_id, scanner, scope=()):
    return SimpleNamespace(id=task_id, scanner=scanner, scope_paths=list(scope),
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))


def _snapshot(profile=True, **overrides):
    snapshot = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': '', 'image_target': IMAGE}
    if profile:
        snapshot.update(image_registry_profile='Harbor', image_registry_id=4, image_registry_host=HOST)
    snapshot.update(overrides)
    return snapshot


def _manifest(snapshot=None, tasks=None, **values):
    tasks = tasks if tasks is not None else [_task(1, 'Trivy Image', [IMAGE])]
    return k8s.build_job_manifest(golden._job(_snapshot() if snapshot is None else snapshot), tasks,
                                  callback_base_url='https://secops.example', callback_secret='cb',
                                  clone_secret='clone', namespace='scan-runner', service_account='scan-runner',
                                  settings=_settings(**values))


def _pod(manifest):
    return manifest['spec']['template']['spec']


def _containers(manifest):
    pod = _pod(manifest)
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _volumes(manifest):
    return {v['name']: v for v in _pod(manifest)['volumes']}


def _violations(manifest, secret=SECRET_NAME):
    return k8s.admission_violations(manifest, image_registry_secret=secret)


# -- the Job -------------------------------------------------------------------------------------------------------------

def test_a_scan_with_no_frozen_profile_is_byte_for_byte_what_it_was():
    plain = _manifest(_snapshot(profile=False))
    assert k8s.IMAGE_REGISTRY_VOLUME_NAME not in json.dumps(plain)
    assert k8s.LABEL_IMAGE_REGISTRY not in plain['spec']['template']['metadata']['labels']
    assert 'DOCKER_CONFIG' not in json.dumps(plain)
    assert _violations(plain, secret=None) == []
    expected = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
    for name, case in golden.cases().items():
        assert json.loads(json.dumps(golden.render(name, case))) == expected[name], name


def test_the_image_container_gets_the_login_as_a_read_only_file_and_a_plain_docker_config():
    manifest = _manifest()
    image_scan = _containers(manifest)[IMAGE_CONTAINER]
    assert {'name': 'image-registry-credential', 'mountPath': '/etc/image-registry', 'readOnly': True} \
        in image_scan['volumeMounts']
    assert image_scan['env'] == [{'name': 'HOME', 'value': '/tmp'},
                                 {'name': 'DOCKER_CONFIG', 'value': '/etc/image-registry'}]
    assert _volumes(manifest)['image-registry-credential'] == {
        'name': 'image-registry-credential',
        'secret': {'secretName': SECRET_NAME, 'items': [{'key': '.dockerconfigjson', 'path': 'config.json'}],
                   'defaultMode': 0o440}}
    labels = manifest['spec']['template']['metadata']['labels']
    assert labels[k8s.LABEL_IMAGE_REGISTRY] == 'image-registry-4'
    # the application's own arguments are what they were: no login on the command line
    plain = _containers(_manifest(_snapshot(profile=False)))[IMAGE_CONTAINER]
    assert image_scan['args'] == plain['args']
    assert image_scan['command'] == plain['command'] and image_scan['image'] == plain['image']


def test_only_the_image_container_mounts_the_login():
    manifest = _manifest(tasks=[_task(1, 'Trivy'), _task(2, 'Trivy Image', [IMAGE]), _task(3, 'Semgrep')])
    containers = _containers(manifest)
    assert set(containers) >= {'checkout', 'scanner-trivy', 'scanner-semgrep', IMAGE_CONTAINER, 'uploader'}
    for name, container in containers.items():
        mounted = [m for m in container['volumeMounts'] if m['name'] == 'image-registry-credential']
        assert bool(mounted) == (name == IMAGE_CONTAINER), name
        env = {e['name']: e.get('value') for e in container.get('env') or []}
        assert ('DOCKER_CONFIG' in env) == (name == IMAGE_CONTAINER), name
    assert _violations(manifest) == []


def test_the_feed_login_never_reaches_the_image_scan_and_the_two_logins_stay_apart():
    manifest = _manifest(tasks=[_task(1, 'Trivy'), _task(2, 'Trivy Image', [IMAGE])])
    assert all(m['name'] != 'feed-registry' for c in _containers(manifest).values() for m in c['volumeMounts'])
    assert _violations(manifest) == []
    # an image scan is refused outright while the feed login is frozen (assert_scanner_data_allowed, INT-08 part 4)
    frozen = _snapshot(feed_mode=True, trivy_db_repository='feed.example.com/trivy/trivy-db:2',
                       feed_credential_secret='feed-login')
    with pytest.raises(ms.ManualScanConflict):
        _manifest(frozen, **golden.FEED_ON)


def test_the_credential_the_user_name_and_the_settings_name_are_nowhere_in_the_job():
    manifest = _manifest()
    text = json.dumps(manifest)
    data = k8s.image_registry_secret_data(PROFILE, HOST, CREDENTIAL)
    secret_text = data['.dockerconfigjson']
    encoded = base64.b64encode(f'{USER}:{CREDENTIAL}'.encode()).decode()
    for needle in (CREDENTIAL, USER, encoded, secret_text, PROFILE['secret_setting_key'], 'PACKAGE_REGISTRY_'):
        found = needle in text
        assert not found, 'a credential-bearing value is in the Job spec'
    assert 'valueFrom' not in text and 'secretKeyRef' not in text and 'envFrom' not in text


def test_a_scan_that_froze_a_profile_without_its_id_is_refused_with_a_sentence():
    with pytest.raises(ms.ManualScanConflict) as raised:
        _manifest(_snapshot(image_registry_id=None))
    assert 'without its identity' in str(raised.value)


@pytest.mark.parametrize('profile_id, label', [(7, 'image-registry-7'), (0, None), (-1, None), (None, None),
                                               ('7', None), (True, None)])
def test_the_label_comes_from_the_numeric_id_only(profile_id, label):
    assert k8s.image_registry_label(profile_id) == label


def test_the_secret_name_is_the_attempts_and_the_label_never_carries_the_name():
    assert k8s.image_registry_secret_name(41, 2) == 'secops-image-registry-41-2'
    manifest = _manifest(_snapshot(image_registry_profile='Harbor (prod) / <img>'))
    assert 'Harbor' not in json.dumps(manifest['spec']['template']['metadata']['labels'])


def test_the_image_scan_never_reads_the_repositorys_trivy_config():
    """MS-07C review: in a mixed scan the working directory is the repository; an empty config is always passed."""
    for snapshot in (_snapshot(), _snapshot(profile=False)):
        for tasks in ([_task(1, 'Trivy Image', [IMAGE])], MIXED):
            args = _containers(_manifest(snapshot, tasks))[IMAGE_CONTAINER]['args']
            trivy = args[args.index('--') + 1:]
            at = trivy.index('--config')
            assert trivy[at:at + 2] == ['--config', '/dev/null'], trivy
            assert trivy.count('--config') == 1
    assert k8s.TRIVY_EMPTY_CONFIG == '/dev/null'


def test_the_build_sandbox_and_a_credentialed_image_scan_never_share_a_job():
    build = {'build_image': f'registry.example/scan-build-sandbox@{golden.BUILD_DIGEST}', 'build_registry': None}
    tasks = [_task(1, 'Dependency-Check'), _task(2, 'Trivy Image', [IMAGE])]
    with pytest.raises(ms.ManualScanConflict) as raised:
        _manifest(_snapshot(**build), tasks, **golden.BUILD_SETTINGS)
    assert 'Run the image scan on its own' in str(raised.value)
    # without a frozen profile the same two scanners are one Job, as before
    plain = _manifest(_snapshot(profile=False, **build), tasks, **golden.BUILD_SETTINGS)
    assert k8s.LABEL_IMAGE_REGISTRY not in plain['spec']['template']['metadata']['labels']


def test_admission_refuses_the_registry_label_or_volume_on_a_pod_with_the_build_sandbox():
    broken = _manifest(tasks=MIXED)
    sandbox = copy.deepcopy(_containers(broken)['scanner-trivy'])
    sandbox['name'] = 'build-sandbox'
    _pod(broken)['initContainers'].append(sandbox)
    assert any('may not be on a pod with the build-sandbox container' in v for v in _violations(broken))


# -- the Secret -----------------------------------------------------------------------------------------------------------

def _config(profile, host, credential=CREDENTIAL):
    (raw,) = k8s.image_registry_secret_data(profile, host, credential).values()
    return json.loads(raw)


def test_a_basic_profile_writes_one_host_with_the_base64_of_user_and_credential():
    config = _config(PROFILE, HOST)
    assert list(config) == ['auths'] and list(config['auths']) == [HOST]
    entry = config['auths'][HOST]
    assert list(entry) == ['auth']
    ok = base64.b64decode(entry['auth']).decode() == f'{USER}:{CREDENTIAL}'
    assert ok, 'the auth field is not base64(user:credential)'
    assert list(k8s.image_registry_secret_data(PROFILE, HOST, CREDENTIAL)) == ['.dockerconfigjson']


def test_a_bearer_profile_writes_a_registry_token_and_no_user_name():
    config = _config(dict(PROFILE, auth_type='bearer'), HOST)
    entry = config['auths'][HOST]
    assert list(entry) == ['registrytoken']
    ok = entry['registrytoken'] == CREDENTIAL
    assert ok, 'the registrytoken field is not the credential'
    assert USER not in json.dumps(config)


def test_docker_hub_is_keyed_by_its_legacy_address_and_only_that():
    for host in ('docker.io', 'index.docker.io'):
        assert list(_config(dict(PROFILE, base_url='https://index.docker.io'), host)['auths']) == [
            'https://index.docker.io/v1/']


# -- admission --------------------------------------------------------------------------------------------------------------

def _volume(manifest):
    return _volumes(manifest)['image-registry-credential']


def _mounts(manifest, name):
    return _containers(manifest)[name]['volumeMounts']


def _env(manifest, name):
    return _containers(manifest)[name]['env']


MIXED = [_task(1, 'Trivy'), _task(2, 'Trivy Image', [IMAGE])]

BROKEN = [
    # the volume itself
    ('wrong secret', lambda m: _volume(m)['secret'].update(secretName='secops-image-registry-99-1'),
     "volume image-registry-credential: must be the attempt's image registry Secret"),
    ('extra key', lambda m: _volume(m)['secret'].update(items=[
        {'key': '.dockerconfigjson', 'path': 'config.json'}, {'key': 'other', 'path': 'other'}]),
     'volume image-registry-credential: must project only .dockerconfigjson as config.json'),
    ('no items', lambda m: _volume(m)['secret'].pop('items'),
     'volume image-registry-credential: must project only .dockerconfigjson as config.json'),
    ('world readable', lambda m: _volume(m)['secret'].update(defaultMode=0o644),
     'volume image-registry-credential: a Secret volume must set defaultMode 0440 or narrower'),
    ('not a secret', lambda m: _volume(m).pop('secret') and _volume(m).update(emptyDir={}),
     "volume image-registry-credential: must be the attempt's image registry Secret"),
    ('same secret, another volume', lambda m: _pod(m)['volumes'].append(
        {'name': 'extra', 'secret': {'secretName': SECRET_NAME, 'defaultMode': 0o400}}),
     'volume extra: a Secret volume must be one of clone-credential, callback-credential, build-registry-credential, '
     'feed-registry, image-registry-credential, registry-ca, dast-login'),
    # where it is mounted
    ('in the filesystem scan', lambda m: _mounts(m, 'scanner-trivy').append(
        dict(k8s.IMAGE_REGISTRY_MOUNT)),
     'scanner-trivy: the image registry login may only be mounted in scanner-trivy-image'),
    ('in the uploader', lambda m: _mounts(m, 'uploader').append(dict(k8s.IMAGE_REGISTRY_MOUNT)),
     'uploader: the image registry login may only be mounted in scanner-trivy-image'),
    ('in the checkout', lambda m: _mounts(m, 'checkout').append(dict(k8s.IMAGE_REGISTRY_MOUNT)),
     'checkout: the image registry login may only be mounted in scanner-trivy-image'),
    ('writable', lambda m: _mounts(m, IMAGE_CONTAINER).__setitem__(
        slice(None), [dict(x, readOnly=False) if x['name'] == 'image-registry-credential' else x
                      for x in _mounts(m, IMAGE_CONTAINER)]),
     f'{IMAGE_CONTAINER}: volume image-registry-credential must be mounted read-only'),
    ('elsewhere', lambda m: _mounts(m, IMAGE_CONTAINER).__setitem__(
        slice(None), [dict(x, mountPath='/etc/other') if x['name'] == 'image-registry-credential' else x
                      for x in _mounts(m, IMAGE_CONTAINER)]),
     f'{IMAGE_CONTAINER}: the image registry login must be mounted read-only at /etc/image-registry'),
    ('with a subPath', lambda m: _mounts(m, IMAGE_CONTAINER).__setitem__(
        slice(None), [dict(x, subPath='config.json') if x['name'] == 'image-registry-credential' else x
                      for x in _mounts(m, IMAGE_CONTAINER)]),
     f'{IMAGE_CONTAINER}: the image registry login must be mounted read-only at /etc/image-registry'),
    # environment
    ('secretKeyRef', lambda m: _env(m, IMAGE_CONTAINER).append(
        {'name': 'TRIVY_PASSWORD', 'valueFrom': {'secretKeyRef': {'name': SECRET_NAME, 'key': 'x'}}}),
     f'{IMAGE_CONTAINER}: secrets must be mounted as files, not env vars'),
    ('valueFrom', lambda m: _env(m, IMAGE_CONTAINER).append(
        {'name': 'X', 'valueFrom': {'fieldRef': {'fieldPath': 'metadata.name'}}}),
     f'{IMAGE_CONTAINER}: the image scan takes no environment value from a reference'),
    ('envFrom', lambda m: _containers(m)[IMAGE_CONTAINER].update(envFrom=[{'secretRef': {'name': SECRET_NAME}}]),
     f'{IMAGE_CONTAINER}: secrets must be mounted as files, not env vars'),
    ('docker config in another container', lambda m: _env(m, 'scanner-trivy').append(
        {'name': 'DOCKER_CONFIG', 'value': '/etc/image-registry'}),
     'scanner-trivy: DOCKER_CONFIG may only name /etc/image-registry in scanner-trivy-image'),
    ('docker config elsewhere', lambda m: _env(m, IMAGE_CONTAINER).__setitem__(
        slice(None), [dict(x, value='/tmp/x') if x['name'] == 'DOCKER_CONFIG' else x for x in _env(m, IMAGE_CONTAINER)]),
     f'{IMAGE_CONTAINER}: DOCKER_CONFIG must be /etc/image-registry, and only with the image registry login mounted'),
    # the label
    ('label dropped', lambda m: m['spec']['template']['metadata']['labels'].pop(k8s.LABEL_IMAGE_REGISTRY),
     'pod must carry the secops.io/image-registry label exactly when it has the image-registry-credential volume'),
]


@pytest.mark.parametrize('label, mutate, expected', BROKEN, ids=[case[0] for case in BROKEN])
def test_admission_refuses_every_loosening_of_the_image_login(label, mutate, expected):
    manifest = _manifest(tasks=MIXED)
    assert _violations(manifest) == []
    broken = copy.deepcopy(manifest)
    mutate(broken)
    assert expected in _violations(broken), _violations(broken)


def test_admission_refuses_the_image_volume_when_the_scan_froze_no_secret_for_it():
    manifest = _manifest()
    assert any('must be the attempt' in v for v in _violations(manifest, secret=None))
    assert any('must be the attempt' in v for v in _violations(manifest, secret='secops-image-registry-1-1'))


def test_admission_refuses_the_label_without_the_volume():
    manifest = _manifest(_snapshot(profile=False))
    manifest['spec']['template']['metadata']['labels'][k8s.LABEL_IMAGE_REGISTRY] = 'image-registry-4'
    assert any('exactly when it has' in v for v in _violations(manifest, secret=None))


def test_the_feed_login_volume_is_still_refused_in_the_image_container():
    manifest = _manifest(tasks=MIXED)
    manifest['spec']['template']['spec']['volumes'].append(k8s.feed_registry_volume('feed-login'))
    _mounts(manifest, IMAGE_CONTAINER).append(dict(k8s.FEED_REGISTRY_MOUNT))
    violations = k8s.admission_violations(manifest, feed_credential_secret='feed-login',
                                          image_registry_secret=SECRET_NAME)
    assert f'{IMAGE_CONTAINER}: the feed login may only be mounted in scanner-trivy' in violations


def test_the_build_sandbox_may_never_mount_the_image_login():
    assert k8s.IMAGE_REGISTRY_VOLUME_NAME in k8s.SANDBOX_FORBIDDEN_VOLUMES
    assert k8s.IMAGE_REGISTRY_VOLUME_NAME in k8s.ALLOWED_SECRET_VOLUMES


# -- dispatch and the Secret's life -------------------------------------------------------------------------------------------

class ImageRegistryDispatchTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLabService()
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Trivy Image', MANUAL_SCAN_IMAGE_SCAN_ENABLED='true')
        self.profile = self.registry()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def registry(self, **overrides):
        from models import SystemSetting, db
        from models.native import NativePackageRegistry
        values = dict(name='Harbor', ecosystem='oci', protocol='oci_registry', base_url=f'https://{HOST}',
                      auth_type='basic', username=USER, verify_tls=True, enabled=True)
        values.update(overrides)
        profile = NativePackageRegistry(**values)
        db.session.add(profile)
        db.session.flush()
        profile.secret_setting_key = f'PACKAGE_REGISTRY_{profile.id}_SECRET'
        db.session.add(SystemSetting(key=profile.secret_setting_key, value=CREDENTIAL, is_secret=True))
        db.session.commit()
        return profile

    def queue(self, image=IMAGE):
        return self.enqueue(scanners=['Trivy Image'], image_ref=image)

    def dispatch(self, job=None):
        from models import db
        from services import scan_runner_service as runner
        job = job or self.queue()
        return job, runner.dispatch_job(db.session, job, k8s_client=self.k8s)

    def secret_name(self, job, attempt=1):
        return f'secops-image-registry-{job.id}-{attempt}'

    def assert_nowhere(self, *texts):
        from models import db
        from models.dashboard import AuditLog
        for row in db.session.query(AuditLog).all():
            for text in texts:
                found = text in json.dumps([row.detail, row.target_id, row.action], default=str)
                self.assertFalse(found, 'a credential-bearing value is in an audit row')

    def test_dispatch_writes_the_login_only_into_the_attempts_typed_secret(self):
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger('secops.test').debug('capture')
            job, result = self.dispatch()
        self.assertTrue(result['dispatched'], result)
        name = self.secret_name(job)
        body = self.transport.secrets[name]
        self.assertEqual(body['type'], 'kubernetes.io/dockerconfigjson')
        self.assertEqual(body['metadata']['labels'], k8s.job_labels(job.id, 1))
        data = self.transport.secret_data(name)
        self.assertEqual(list(data), ['.dockerconfigjson'])
        config = json.loads(data['.dockerconfigjson'])
        self.assertEqual(list(config['auths']), [HOST])
        ok = base64.b64decode(config['auths'][HOST]['auth']).decode() == f'{USER}:{CREDENTIAL}'
        self.assertTrue(ok, 'the auth field is not base64(user:credential)')
        # the other two Secrets are the clone and callback ones, untouched
        self.assertEqual(set(self.transport.secrets),
                         {name, f'mscan-clone-{job.id}-1', f'mscan-callback-{job.id}-1'})

        submitted = json.dumps(self.transport.jobs[f'mscan-{job.id}-1'])
        encoded = base64.b64encode(f'{USER}:{CREDENTIAL}'.encode()).decode()
        snapshot_text = json.dumps(job.config_snapshot)
        for needle in (CREDENTIAL, USER, encoded, self.profile.secret_setting_key):
            for where, text in (('the Job', submitted), ('the snapshot', snapshot_text),
                                ('a log line', '\n'.join(logs.output))):
                self.assertFalse(needle in text, f'a credential-bearing value is in {where}')
        self.assert_nowhere(CREDENTIAL, USER, encoded)
        self.assertEqual(job.config_snapshot['image_registry_profile'], 'Harbor')
        self.assertEqual(job.config_snapshot['image_registry_secret'], name)
        pod = self.transport.jobs[f'mscan-{job.id}-1']['spec']['template']['spec']
        self.assertEqual([c['name'] for c in pod['initContainers']], [IMAGE_CONTAINER])
        self.assertIn('image-registry-credential', [v['name'] for v in pod['volumes']])

    def test_an_image_on_a_registry_with_no_profile_writes_no_image_secret(self):
        job, result = self.dispatch(self.queue(f'public.example/team/api@sha256:{"d" * 64}'))
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(set(self.transport.secrets), {f'mscan-clone-{job.id}-1', f'mscan-callback-{job.id}-1'})
        self.assertNotIn('image_registry_secret', job.config_snapshot)
        pod = self.transport.jobs[f'mscan-{job.id}-1']['spec']['template']['spec']
        self.assertNotIn('image-registry-credential', [v['name'] for v in pod['volumes']])

    def fail_with(self, mutate, expected):
        from models import db
        from services import scan_runner_service as runner
        job = self.queue()
        mutate()
        db.session.commit()
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertIn(expected, result['reason'])
        self.assertIn(job.status, (ms.FAILED, ms.DEAD_LETTER))
        self.assertEqual(self.transport.jobs, {})
        self.assertEqual(self.transport.secrets, {})        # not even the clone and callback Secrets
        self.assertFalse(CREDENTIAL in result['reason'])

    def test_a_credential_removed_before_dispatch_fails_the_job_with_a_sentence(self):
        from models import SystemSetting, db
        self.fail_with(lambda: db.session.delete(db.session.get(SystemSetting, self.profile.secret_setting_key)),
                       'The credential of the image registry profile Harbor is no longer set')

    def test_a_profile_disabled_before_dispatch_fails_the_job(self):
        def disable():
            self.profile.enabled = False
        self.fail_with(disable, 'Harbor this scan was queued with is gone, disabled or changed')

    def test_a_profile_deleted_and_created_again_is_not_the_one_the_scan_froze(self):
        from models import SystemSetting, db
        def recreate():
            db.session.delete(db.session.get(SystemSetting, self.profile.secret_setting_key))
            db.session.delete(self.profile)
            db.session.flush()
            self.registry()
        self.fail_with(recreate, 'gone, disabled or changed')

    def test_a_profile_moved_to_another_host_never_gets_the_credential_sent_there(self):
        def move():
            self.profile.base_url = 'https://other.corp.example'
        self.fail_with(move, 'gone, disabled or changed')

    def test_a_profile_made_unusable_after_queueing_is_refused(self):
        def weaken():
            self.profile.verify_tls = False
        self.fail_with(weaken, 'cannot be used for image scans')

    # -- cleanup --------------------------------------------------------------------------------------------------------
    def test_the_secret_goes_when_the_pod_completes_and_the_other_secrets_stay_for_the_callback(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        name = self.secret_name(job)
        self.transport.complete(job.k8s_job_name)
        self.assertEqual(runner.reconcile_job(db.session, job, client=self.k8s), 'complete')
        self.assertNotIn(name, self.transport.secrets)
        self.assertIn(f'mscan-callback-{job.id}-1', self.transport.secrets)
        self.assertTrue(job.config_snapshot[runner.IMAGE_SECRET_DELETED_KEY])
        self.assertEqual(job.config_snapshot['image_registry_secret'], name)      # the name stays, for the record

    def test_the_secret_goes_when_the_pod_fails(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        self.transport.fail(job.k8s_job_name, 'unauthorized')
        runner.reconcile_job(db.session, job, client=self.k8s)
        self.assertNotIn(self.secret_name(job), self.transport.secrets)

    def test_the_secret_goes_when_the_job_times_out(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        job.deadline_at = ms._now() - timedelta(minutes=30)
        db.session.commit()
        self.assertEqual(runner.reconcile_job(db.session, job, client=self.k8s), 'timed-out')
        self.assertEqual(job.status, ms.TIMED_OUT)
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertNotIn(self.secret_name(job), self.transport.secrets)

    def test_a_terminal_job_loses_the_secret_even_while_its_callback_credential_lives(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        job.status = ms.SUCCEEDED
        job.finished_at = ms._now()
        db.session.commit()
        self.assertTrue(any(c.revoked_at is None for c in job.credentials))     # the lost-response window is open
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertNotIn(self.secret_name(job), self.transport.secrets)
        self.assertIn(f'mscan-callback-{job.id}-1', self.transport.secrets)
        self.assertIsNone(job.resources_cleaned_at)

    def test_a_job_parked_in_failed_loses_the_secret_at_the_next_cleanup_pass(self):
        # DAST-20-D-F2 (observation f of the mscan acceptance): the callback parks a job whose scanner failed in
        # `failed`, a status neither the reconcile pass (in flight only) nor the terminal cleanup reads, so the login
        # (the very Secret a refused registry login leaves behind) waited for the retry or the dead letter.
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        name = self.secret_name(job)
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertIn(name, self.transport.secrets)                 # a running job keeps it
        job.status = ms.FAILED
        db.session.commit()
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertNotIn(name, self.transport.secrets)
        self.assertIn(f'mscan-callback-{job.id}-1', self.transport.secrets)
        self.assertTrue(job.config_snapshot[runner.IMAGE_SECRET_DELETED_KEY])
        calls = len(self.transport.calls)
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertEqual(len(self.transport.calls), calls)           # asked once

    def test_a_secret_left_behind_is_swept_and_the_sweep_is_not_repeated(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        name = self.secret_name(job)
        job.status = ms.CANCELLED
        job.finished_at = ms._now()
        for credential in job.credentials:
            credential.expires_at = ms._now() - timedelta(seconds=1)
        db.session.commit()
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertEqual(self.transport.secrets, {})
        self.assertIsNotNone(job.resources_cleaned_at)
        calls = len(self.transport.calls)
        # a Secret written again by hand is not touched once the job is cleaned: nothing asks for it a second time
        self.transport.secrets[name] = {'metadata': {'name': name}}
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertEqual(len(self.transport.calls), calls)

    def test_the_cleanup_names_every_attempts_secret(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        job.attempt = 2
        self.transport.secrets[self.secret_name(job, 1)] = {'metadata': {'name': 'x'}}
        self.transport.secrets[self.secret_name(job, 2)] = {'metadata': {'name': 'y'}}
        db.session.commit()
        cleaned = runner.cleanup_job_resources(db.session, job, client=self.k8s)
        for attempt in (1, 2):
            self.assertIn(self.secret_name(job, attempt), cleaned)
        self.assertEqual(self.transport.secrets, {})

    def test_a_delete_the_api_does_not_acknowledge_is_tried_again_by_the_next_sweep(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        name = self.secret_name(job)
        job.status = ms.SUCCEEDED
        job.finished_at = ms._now()
        db.session.commit()
        real = self.transport.request

        def refuse(method, path, body=None):
            if method == 'DELETE' and name in path:
                return 500, {'message': 'busy'}
            return real(method, path, body)

        self.transport.request = refuse
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertIn(name, self.transport.secrets)
        self.assertNotIn(runner.IMAGE_SECRET_DELETED_KEY, job.config_snapshot)
        self.transport.request = real
        runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertNotIn(name, self.transport.secrets)
        self.assertTrue(job.config_snapshot[runner.IMAGE_SECRET_DELETED_KEY])

    def test_a_submit_that_does_not_create_the_job_deletes_the_secret_it_wrote(self):
        job, result = self.dispatch_with_failing_create()
        self.assertFalse(result['dispatched'])
        self.assertNotIn(self.secret_name(job), self.transport.secrets)

    def dispatch_with_failing_create(self):
        self.transport.fail_job_create = True
        return self.dispatch()

    def test_a_retry_writes_the_secret_again_for_its_attempt_and_forgets_the_deleted_marker(self):
        from models import db
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        self.transport.fail(job.k8s_job_name, 'pod failed')
        runner.reconcile_job(db.session, job, client=self.k8s)
        self.assertEqual(job.status, ms.FAILED)
        self.assertNotIn(self.secret_name(job, 1), self.transport.secrets)
        self.assertTrue(job.config_snapshot[runner.IMAGE_SECRET_DELETED_KEY])
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(job.attempt, 2)
        self.assertIn(self.secret_name(job, 2), self.transport.secrets)
        self.assertNotIn(runner.IMAGE_SECRET_DELETED_KEY, job.config_snapshot)
        self.assertEqual(job.config_snapshot['image_registry_secret'], self.secret_name(job, 2))

    def test_a_job_without_a_trivy_image_task_gets_no_image_login_even_with_a_profile_in_its_snapshot(self):
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Trivy'])
        job.config_snapshot = dict(job.config_snapshot, image_registry_profile='Harbor', image_registry_id=4,
                                   image_registry_host=HOST)
        self.assertEqual(runner._image_registry_for(job, ms.get_settings()), (None, None))

    def test_a_retry_that_raced_the_sweep_is_not_hidden_by_the_deleted_marker(self):
        """MS-07C review: the marker is written onto the row as it is now, and only when the row still describes the
        attempts that were deleted."""
        from sqlalchemy.orm import Session
        from sqlalchemy.orm.attributes import flag_modified
        from models import db
        from models.manual_scan import ManualScanJob
        from services import scan_runner_service as runner
        job, _ = self.dispatch()
        job.status = ms.SUCCEEDED
        job.finished_at = ms._now()
        db.session.commit()
        job_id = job.id
        raced = []
        retry_secret = f'secops-image-registry-{job_id}-2'

        class RacingClient:
            def __init__(self, inner):
                self.inner = inner

            def delete_secret(self, name, **kwargs):
                if not raced:
                    raced.append(name)
                    with Session(db.engine) as other:      # a manual retry commits while the sweep is deleting
                        row = other.get(ManualScanJob, job_id)
                        row.attempt = 2
                        row.config_snapshot = dict(row.config_snapshot, image_registry_secret=retry_secret)
                        flag_modified(row, 'config_snapshot')
                        other.commit()
                return self.inner.delete_secret(name, **kwargs)

        gone = runner.delete_image_registry_secrets(db.session, job, client=RacingClient(self.k8s), force=True)
        self.assertFalse(gone)
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job_id)
        self.assertNotIn(runner.IMAGE_SECRET_DELETED_KEY, job.config_snapshot)
        self.assertEqual(job.config_snapshot['image_registry_secret'], retry_secret)
        self.assertEqual(job.attempt, 2)
        # nothing raced the second time: the marker is written onto the row's current snapshot
        self.assertTrue(runner.delete_image_registry_secrets(db.session, job, client=self.k8s, force=True))
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job_id)
        self.assertTrue(job.config_snapshot[runner.IMAGE_SECRET_DELETED_KEY])
        self.assertEqual(job.config_snapshot['image_registry_secret'], retry_secret)

    def test_the_registry_credential_is_masked_in_what_the_scan_page_keeps(self):
        from services.scan_log_service import image_registry_secrets, mask_registry_credential, redact_log
        job, _ = self.dispatch()
        forms = image_registry_secrets(job)
        self.assertTrue(forms)
        encoded = base64.b64encode(f'{USER}:{CREDENTIAL}'.encode()).decode()
        raw = f'GET failed: password {CREDENTIAL} and {{"auth": "{encoded}"}}'
        masked = mask_registry_credential(forms, raw)
        self.assertFalse(CREDENTIAL in masked or encoded in masked, 'a credential form survived masking')
        # and the runner's own redaction table already covers a config.json shaped line
        shaped = redact_log(json.dumps({'auths': {HOST: {'auth': encoded}}}) + ' ' +
                            json.dumps({'registrytoken': CREDENTIAL}))
        self.assertFalse(CREDENTIAL in shaped or encoded in shaped, 'a config.json line survived redaction')
