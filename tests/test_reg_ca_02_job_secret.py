"""REG-CA-01 part 2: the registry profiles' CA certificates in the Job (dispatch and manifest).

Plan: internal plan REG-CA-01, section "İş tarafı".

- The dispatcher reads the CA of the registry profiles the Job uses (the build sandbox's Maven profile and NuGet feeds,
  the image scan's `oci` profile) when it dispatches, writes every certificate once into one Opaque Secret
  `secops-registry-ca-<job>-<attempt>` (key `ca.pem`) and records only its name.
- The Secret is a read-only volume in `build-sandbox` (`--ca-file`) and in `scanner-trivy-image` (`SSL_CERT_DIR`), and
  in no other container; admission refuses every other place.
- A Job whose profiles have no CA is byte for byte what it was (the golden manifests).
- The certificate text is in no Job manifest, snapshot, log line or audit row; the Secret goes with the attempt's others.
"""
import json
import logging
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests import manual_scan_golden_manifests as golden
from tests.manual_scan_test_utils import FakeGitLabService, FakeK8sTransport, ManualScanTestBase
from tests.test_air_04_semgrep_local_rules import _Service

BUILD_IMAGE = f'registry.example/scan-build-sandbox@{golden.BUILD_DIGEST}'
CREDENTIAL = 'reg-ca-cred-5d1e44-never-shown'
CORP = {'id': 7, 'name': 'Corp Maven', 'base_url': 'https://nexus.corp.example/repository/maven-public/',
        'auth_type': 'basic', 'auth_header': None, 'username': 'ci-reader',
        'secret_setting_key': 'PACKAGE_REGISTRY_1_SECRET', 'verify_tls': True}
HOST = 'harbor.corp.example'
IMAGE = f'{HOST}/team/api@sha256:' + 'd' * 64
BUILD_SECRET = 'secops-build-registry-41-2'          # golden._job: id 41, attempt 2
IMAGE_SECRET = 'secops-image-registry-41-2'
CA_SECRET = 'secops-registry-ca-41-2'
IMAGE_CONTAINER = 'scanner-trivy-image'
CA_MOUNT = {'name': 'registry-ca', 'mountPath': '/var/run/secrets/secops-registry-ca', 'readOnly': True}


def _certificate(common_name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365))
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode('ascii')


ROOT_PEM = _certificate('Corp Root CA')
ISSUING_PEM = _certificate('Corp Issuing CA')


def _body_of(pem):
    """A stretch of the certificate's base64 body: it is in the Secret and nowhere else."""
    return ''.join(pem.split('\n')[1:-2])[20:60]


def _settings(**values):
    merged = dict(golden.RUNNER_SETTINGS, **golden.BUILD_SETTINGS)
    merged['MANUAL_SCAN_SCANNERS'] = 'Trivy,Semgrep,Trivy Image,Dependency-Check'
    merged['PACKAGE_REGISTRY_1_SECRET'] = CREDENTIAL      # there to prove the Job builder never reads it
    merged.update(values)
    return ms.ManualScanSettings(service=_Service(merged))


def _task(task_id, scanner, scope=()):
    return SimpleNamespace(id=task_id, scanner=scanner, scope_paths=list(scope),
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))


def _sandbox_snapshot(**overrides):
    snapshot = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': '', 'build_image': BUILD_IMAGE,
                'build_registry': dict(CORP)}
    snapshot.update(overrides)
    return snapshot


def _image_snapshot(**overrides):
    snapshot = {'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': '', 'image_target': IMAGE,
                'image_registry_profile': 'Harbor', 'image_registry_id': 4, 'image_registry_host': HOST}
    snapshot.update(overrides)
    return snapshot


def _manifest(snapshot, tasks, **kwargs):
    return k8s.build_job_manifest(golden._job(snapshot), tasks, callback_base_url='https://secops.example',
                                  callback_secret='cb', clone_secret='clone', namespace='scan-runner',
                                  service_account='scan-runner', settings=_settings(), **kwargs)


def _sandbox_manifest(**kwargs):
    return _manifest(_sandbox_snapshot(), [_task(1, 'Dependency-Check', ['backend'])], **kwargs)


def _image_manifest(tasks=None, **kwargs):
    return _manifest(_image_snapshot(), tasks or [_task(1, 'Trivy Image', [IMAGE])], **kwargs)


def _pod(manifest):
    return manifest['spec']['template']['spec']


def _containers(manifest):
    pod = _pod(manifest)
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _volumes(manifest):
    return {v['name']: v for v in _pod(manifest)['volumes']}


def _mounting(manifest):
    return {name for name, c in _containers(manifest).items()
            if any(m['name'] == 'registry-ca' for m in c['volumeMounts'])}


def _sandbox_violations(manifest, ca=CA_SECRET):
    return k8s.admission_violations(manifest, build_image=BUILD_IMAGE, build_registry_secret=BUILD_SECRET,
                                    registry_ca_secret=ca)


def _image_violations(manifest, ca=CA_SECRET):
    return k8s.admission_violations(manifest, image_registry_secret=IMAGE_SECRET, registry_ca_secret=ca)


# -- the Secret's data -----------------------------------------------------------------------------------------------

def test_the_secret_name_is_the_attempts():
    assert k8s.registry_ca_secret_name(41, 2) == 'secops-registry-ca-41-2'
    assert k8s.registry_ca_secret_name('41', '3') == 'secops-registry-ca-41-3'


def test_the_same_certificate_in_two_profiles_is_written_once():
    reflowed = ROOT_PEM.replace('\n', '\r\n') + '\n\n'
    data = k8s.registry_ca_secret_data([ROOT_PEM, ROOT_PEM + ISSUING_PEM, reflowed])
    assert list(data) == ['ca.pem']
    text = data['ca.pem']
    assert text.count('-----BEGIN CERTIFICATE-----') == 2 and text.endswith('-----END CERTIFICATE-----\n')
    assert text == ''.join(k8s.registry_ca_certificates(ROOT_PEM) + k8s.registry_ca_certificates(ISSUING_PEM))
    assert all(len(line) <= 64 for line in text.splitlines())


def test_no_certificate_is_no_secret():
    assert k8s.registry_ca_secret_data([]) is None
    assert k8s.registry_ca_secret_data(['', '   ', None, 'not a certificate']) is None


# -- the Job ---------------------------------------------------------------------------------------------------------

def test_a_job_without_a_ca_is_byte_for_byte_what_it_was():
    expected = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
    for name, case in golden.cases().items():
        assert json.loads(json.dumps(golden.render(name, case))) == expected[name], name
    for build in (_sandbox_manifest, _image_manifest):
        plain = build()
        assert plain == build(registry_ca_secret=None)
        text = json.dumps(plain)
        assert 'registry-ca' not in text and '--ca-file' not in text and 'SSL_CERT_DIR' not in text


def test_the_sandbox_gets_the_ca_file_argument_and_a_read_only_mount():
    plain = _containers(_sandbox_manifest())['build-sandbox']
    manifest = _sandbox_manifest(registry_ca_secret=CA_SECRET)
    sandbox = _containers(manifest)['build-sandbox']
    assert CA_MOUNT in sandbox['volumeMounts']
    credential_dir = sandbox['args'].index('--credential-dir')
    assert sandbox['args'][credential_dir + 2:credential_dir + 4] == ['--ca-file', k8s.REGISTRY_CA_FILE]
    assert k8s.REGISTRY_CA_FILE == '/var/run/secrets/secops-registry-ca/ca.pem'
    # nothing else of the container changes
    assert [a for a in sandbox['args'] if a not in ('--ca-file', k8s.REGISTRY_CA_FILE)] == plain['args']
    assert [m for m in sandbox['volumeMounts'] if m != CA_MOUNT] == plain['volumeMounts']
    assert {key: value for key, value in sandbox.items() if key not in ('args', 'volumeMounts')} == \
        {key: value for key, value in plain.items() if key not in ('args', 'volumeMounts')}
    assert _volumes(manifest)['registry-ca'] == {
        'name': 'registry-ca', 'secret': {'secretName': CA_SECRET, 'defaultMode': 0o440}}
    assert _mounting(manifest) == {'build-sandbox'}
    assert _sandbox_violations(manifest) == []


def test_the_image_scan_gets_the_ca_directory_next_to_the_system_one():
    plain = _containers(_image_manifest())[IMAGE_CONTAINER]
    manifest = _image_manifest(registry_ca_secret=CA_SECRET)
    image_scan = _containers(manifest)[IMAGE_CONTAINER]
    assert CA_MOUNT in image_scan['volumeMounts']
    assert image_scan['env'][-1] == {'name': 'SSL_CERT_DIR',
                                     'value': '/etc/ssl/certs:/var/run/secrets/secops-registry-ca'}
    assert image_scan['env'][:-1] == plain['env']
    assert image_scan['args'] == plain['args']          # nothing on the command line
    assert _mounting(manifest) == {IMAGE_CONTAINER}
    assert _image_violations(manifest) == []


def test_only_the_two_containers_mount_the_ca_and_no_other_gets_the_variable():
    manifest = _image_manifest([_task(1, 'Trivy'), _task(2, 'Semgrep'), _task(3, 'Trivy Image', [IMAGE])],
                               registry_ca_secret=CA_SECRET)
    containers = _containers(manifest)
    assert set(containers) >= {'checkout', 'scanner-trivy', 'scanner-semgrep', IMAGE_CONTAINER, 'uploader'}
    assert _mounting(manifest) == {IMAGE_CONTAINER}
    for name, container in containers.items():
        names = [e['name'] for e in container.get('env') or []]
        assert ('SSL_CERT_DIR' in names) == (name == IMAGE_CONTAINER), name
    sandboxed = _sandbox_manifest(registry_ca_secret=CA_SECRET)
    assert _mounting(sandboxed) == {'build-sandbox'}
    assert 'SSL_CERT_DIR' not in json.dumps(sandboxed)


def test_a_secret_with_no_container_to_mount_it_adds_no_volume():
    manifest = _manifest(_image_snapshot(image_registry_profile=None), [_task(1, 'Trivy')],
                         registry_ca_secret=CA_SECRET)
    assert 'registry-ca' not in json.dumps(manifest)
    # an image scan that froze no profile does not get a sandbox profile's CA either
    manifest = _manifest(_image_snapshot(image_registry_profile=''), [_task(1, 'Trivy Image', [IMAGE])],
                         registry_ca_secret=CA_SECRET)
    assert _mounting(manifest) == set()


def test_the_certificate_is_nowhere_in_the_manifest():
    for manifest in (_sandbox_manifest(registry_ca_secret=CA_SECRET), _image_manifest(registry_ca_secret=CA_SECRET)):
        text = json.dumps(manifest)
        assert 'BEGIN CERTIFICATE' not in text and _body_of(ROOT_PEM) not in text


# -- admission -------------------------------------------------------------------------------------------------------

def _mutate_mount(container, change):
    def mutate(manifest):
        for mount in _containers(manifest)[container]['volumeMounts']:
            if mount['name'] == 'registry-ca':
                change(mount)
    return mutate


def _add_mount(container, mount):
    def mutate(manifest):
        _containers(manifest)[container]['volumeMounts'].append(dict(mount))
    return mutate


def _volume(change):
    def mutate(manifest):
        change(_volumes(manifest)['registry-ca']['secret'])
    return mutate


def _another_volume(manifest):
    _pod(manifest)['volumes'].append({'name': 'sneaky', 'secret': {'secretName': CA_SECRET, 'defaultMode': 0o440}})


@pytest.mark.parametrize('label, mutate, expected', [
    ('writable', _mutate_mount('build-sandbox', lambda m: m.update(readOnly=False)), 'must be mounted read-only'),
    ('no readOnly', _mutate_mount('build-sandbox', lambda m: m.pop('readOnly')), 'must be mounted read-only'),
    ('another path', _mutate_mount('build-sandbox', lambda m: m.update(mountPath='/etc/ssl/certs')),
     'must be mounted read-only at /var/run/secrets/secops-registry-ca'),
    ('a subPath', _mutate_mount('build-sandbox', lambda m: m.update(subPath='x')), 'must be mounted read-only at'),
    ('the checkout', _add_mount('checkout', CA_MOUNT), 'checkout: the registry CA may only be mounted in'),
    ('the uploader', _add_mount('uploader', CA_MOUNT), 'uploader: the registry CA may only be mounted in'),
    ('depcheck', _add_mount('scanner-depcheck', CA_MOUNT), 'scanner-depcheck: the registry CA may only be mounted in'),
    ('another secret', _volume(lambda s: s.update(secretName='other')), "must be the attempt's registry CA Secret"),
    ('items', _volume(lambda s: s.update(items=[{'key': 'ca.pem', 'path': 'ca.pem'}])),
     "must be the attempt's registry CA Secret"),
    ('wide mode', _volume(lambda s: s.update(defaultMode=0o644)), 'must set defaultMode 0440 or narrower'),
    ('under another name', _another_volume, 'the registry CA Secret may only be the registry-ca volume'),
])
def test_admission_refuses_every_loosening_of_the_sandbox_ca(label, mutate, expected):
    manifest = _sandbox_manifest(registry_ca_secret=CA_SECRET)
    assert _sandbox_violations(manifest) == []
    mutate(manifest)
    violations = _sandbox_violations(manifest)
    assert any(expected in v for v in violations), (label, violations)


def test_admission_refuses_the_image_ca_in_another_container_or_path():
    for container in ('uploader', 'checkout', 'scanner-trivy'):
        manifest = _image_manifest([_task(1, 'Trivy'), _task(2, 'Trivy Image', [IMAGE])], registry_ca_secret=CA_SECRET)
        assert _image_violations(manifest) == []
        _add_mount(container, CA_MOUNT)(manifest)
        assert any(f'{container}: the registry CA may only be mounted' in v for v in _image_violations(manifest))
    manifest = _image_manifest(registry_ca_secret=CA_SECRET)
    _mutate_mount(IMAGE_CONTAINER, lambda m: m.update(readOnly=False))(manifest)
    assert any('must be mounted read-only' in v for v in _image_violations(manifest))


def test_admission_refuses_the_volume_when_the_job_has_no_ca_secret():
    manifest = _sandbox_manifest(registry_ca_secret=CA_SECRET)
    assert any("must be the attempt's registry CA Secret" in v for v in _sandbox_violations(manifest, ca=None))
    assert any("must be the attempt's registry CA Secret" in v for v in _sandbox_violations(manifest, ca='x'))


# -- dispatch and the Secret's life -------------------------------------------------------------------------------------

class RegistryCaDispatchTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLabService(paths=['pom.xml', 'backend/pom.xml'])
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check,Trivy Image',
                                 MANUAL_SCAN_BUILD_SCA_ENABLED='true', MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE,
                                 MANUAL_SCAN_IMAGE_SCAN_ENABLED='true')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def registry(self, ecosystem='maven', ca=None, **overrides):
        from models import SystemSetting, db
        from models.native import NativePackageRegistry
        if ecosystem == 'maven':
            values = dict(name='Corp Maven', ecosystem='maven', protocol='maven_layout',
                          base_url='https://nexus.corp.example/repository/maven-public/')
        else:
            values = dict(name='Harbor', ecosystem='oci', protocol='oci_registry', base_url=f'https://{HOST}')
        values.update(auth_type='basic', username='ci-reader', verify_tls=True, enabled=True, ca_bundle_pem=ca)
        values.update(overrides)
        profile = NativePackageRegistry(**values)
        db.session.add(profile)
        db.session.flush()
        profile.secret_setting_key = f'PACKAGE_REGISTRY_{profile.id}_SECRET'
        db.session.add(SystemSetting(key=profile.secret_setting_key, value=CREDENTIAL, is_secret=True))
        db.session.commit()
        return profile

    def maven_job(self):
        return self.enqueue(scanners=['Dependency-Check'])

    def image_job(self):
        return self.enqueue(scanners=['Trivy Image'], image_ref=IMAGE)

    def dispatch(self, job):
        from models import db
        from services import scan_runner_service as runner
        return runner.dispatch_job(db.session, job, k8s_client=self.k8s)

    def pod(self, job, attempt=1):
        return self.transport.jobs[f'mscan-{job.id}-{attempt}']['spec']['template']['spec']

    def ca_name(self, job, attempt=1):
        return f'secops-registry-ca-{job.id}-{attempt}'

    def assert_nowhere(self, pem, *containers):
        from models import db
        from models.dashboard import AuditLog
        body = _body_of(pem)
        for row in db.session.query(AuditLog).all():
            self.assertNotIn(body, json.dumps([row.detail, row.target_id, row.action], default=str))
        for text in containers:
            self.assertNotIn(body, text)
            self.assertNotIn('BEGIN CERTIFICATE', text)

    def test_a_maven_profile_with_a_ca_writes_one_opaque_secret_mounted_in_the_sandbox_only(self):
        self.registry(ca=ROOT_PEM + ISSUING_PEM)
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger('secops.test').debug('capture')
            job = self.maven_job()
            result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        name = self.ca_name(job)
        body = self.transport.secrets[name]
        self.assertEqual(body['type'], 'Opaque')
        self.assertEqual(body['metadata']['labels'], k8s.job_labels(job.id, 1))
        data = self.transport.secret_data(name)
        self.assertEqual(list(data), ['ca.pem'])
        self.assertEqual(data['ca.pem'], ''.join(k8s.registry_ca_certificates(ROOT_PEM)
                                                 + k8s.registry_ca_certificates(ISSUING_PEM)))
        self.assertEqual(set(self.transport.secrets),
                         {name, f'secops-build-registry-{job.id}-1', f'mscan-clone-{job.id}-1',
                          f'mscan-callback-{job.id}-1'})
        pod = self.pod(job)
        mounting = [c['name'] for c in pod['initContainers'] + pod['containers']
                    if any(m['name'] == 'registry-ca' for m in c['volumeMounts'])]
        self.assertEqual(mounting, ['build-sandbox'])
        sandbox = next(c for c in pod['initContainers'] if c['name'] == 'build-sandbox')
        self.assertIn(k8s.REGISTRY_CA_FILE, sandbox['args'])
        self.assertEqual(next(v for v in pod['volumes'] if v['name'] == 'registry-ca')['secret']['secretName'], name)
        self.assertEqual(job.config_snapshot['registry_ca_secret'], name)
        self.assert_nowhere(ROOT_PEM, json.dumps(self.transport.jobs[f'mscan-{job.id}-1']),
                            json.dumps(job.config_snapshot), '\n'.join(logs.output))

    def test_a_maven_profile_without_a_ca_writes_no_ca_secret_and_no_mount(self):
        self.registry(ca=None)
        job = self.maven_job()
        self.assertTrue(self.dispatch(job)['dispatched'])
        self.assertNotIn(self.ca_name(job), self.transport.secrets)
        self.assertNotIn('registry_ca_secret', job.config_snapshot)
        text = json.dumps(self.transport.jobs[f'mscan-{job.id}-1'])
        self.assertNotIn('registry-ca', text)
        self.assertNotIn('--ca-file', text)

    def test_an_oci_profile_with_a_ca_reaches_the_image_scan_only(self):
        self.registry('oci', ca=ROOT_PEM)
        job = self.image_job()
        with self.assertLogs(level=logging.DEBUG) as logs:
            logging.getLogger('secops.test').debug('capture')
            result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        name = self.ca_name(job)
        self.assertEqual(self.transport.secrets[name]['type'], 'Opaque')
        self.assertEqual(self.transport.secret_data(name), {'ca.pem': k8s.registry_ca_certificates(ROOT_PEM)[0]})
        pod = self.pod(job)
        image_scan = next(c for c in pod['initContainers'] if c['name'] == IMAGE_CONTAINER)
        self.assertIn(CA_MOUNT, image_scan['volumeMounts'])
        self.assertIn({'name': 'SSL_CERT_DIR', 'value': '/etc/ssl/certs:/var/run/secrets/secops-registry-ca'},
                      image_scan['env'])
        self.assertEqual([c['name'] for c in pod['containers']], ['uploader'])
        self.assertFalse(any(m['name'] == 'registry-ca' for m in pod['containers'][0]['volumeMounts']))
        self.assert_nowhere(ROOT_PEM, json.dumps(self.transport.jobs[f'mscan-{job.id}-1']),
                            json.dumps(job.config_snapshot), '\n'.join(logs.output))

    def test_the_certificates_of_all_the_jobs_profiles_are_deduplicated_into_one_secret(self):
        from services import scan_runner_service as runner
        maven = self.registry(ca=ROOT_PEM)
        nuget = self.registry('maven', name='Corp NuGet', ca=ROOT_PEM + ISSUING_PEM)
        job = self.maven_job()
        job.attempt = 1
        sandbox = {'profile': 'Corp Maven', 'nuget': {'sources': [{'id': nuget.id}]}}
        self.assertEqual(job.config_snapshot['build_registry']['id'], maven.id)
        name, data = runner._registry_ca_for(job, sandbox, None)
        self.assertEqual(name, self.ca_name(job))
        self.assertEqual(data['ca.pem'].count('BEGIN CERTIFICATE'), 2)
        self.assertEqual(data, k8s.registry_ca_secret_data([ROOT_PEM, ISSUING_PEM]))

    def test_the_ca_is_read_at_dispatch_so_a_rotation_reaches_a_queued_scan(self):
        from models import db
        profile = self.registry(ca=ROOT_PEM)
        job = self.maven_job()
        self.assertNotIn(_body_of(ROOT_PEM), json.dumps(job.config_snapshot))   # the snapshot never holds the text
        profile.ca_bundle_pem = ISSUING_PEM
        db.session.commit()
        self.assertTrue(self.dispatch(job)['dispatched'])
        self.assertEqual(self.transport.secret_data(self.ca_name(job)),
                         {'ca.pem': k8s.registry_ca_certificates(ISSUING_PEM)[0]})

    def test_a_profile_text_with_no_certificate_fails_the_job_with_a_sentence(self):
        self.registry(ca='this is not a certificate, and this is a very distinctive stretch of text')
        job = self.maven_job()
        result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertIn('Corp Maven holds no certificate', result['reason'])
        self.assertNotIn('distinctive', result['reason'])
        self.assertEqual(self.transport.jobs, {})
        self.assertEqual(self.transport.secrets, {})

    def test_the_secret_goes_with_the_attempts_others(self):
        from models import db
        from services import scan_runner_service as runner
        self.registry(ca=ROOT_PEM)
        job = self.maven_job()
        self.assertTrue(self.dispatch(job)['dispatched'])
        cleaned = runner.cleanup_job_resources(db.session, job, client=self.k8s)
        self.assertIn(self.ca_name(job), cleaned)
        self.assertEqual(set(self.transport.secrets), set())

    def test_the_cleanup_names_every_attempts_ca_secret(self):
        from models import db
        from services import scan_runner_service as runner
        self.registry(ca=ROOT_PEM)
        job = self.maven_job()
        self.assertTrue(self.dispatch(job)['dispatched'])
        job.attempt = 2             # a retry whose profile had no CA: the marker of attempt 1 still names its Secret
        self.transport.secrets[self.ca_name(job, 2)] = {'metadata': {'name': 'x'}}
        db.session.commit()
        cleaned = runner.cleanup_job_resources(db.session, job, client=self.k8s)
        for attempt in (1, 2):
            self.assertIn(self.ca_name(job, attempt), cleaned)
        self.assertEqual(self.transport.secrets, {})

    def test_a_job_without_a_ca_marker_asks_for_no_ca_secret_delete(self):
        from models import db
        from services import scan_runner_service as runner
        self.registry(ca=None)
        job = self.maven_job()
        self.assertTrue(self.dispatch(job)['dispatched'])
        cleaned = runner.cleanup_job_resources(db.session, job, client=self.k8s)
        self.assertFalse(any('registry-ca' in name for name in cleaned))
        self.assertFalse(any(call for call in self.transport.calls if 'secops-registry-ca' in json.dumps(call, default=str)))

