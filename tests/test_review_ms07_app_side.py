"""Review of manual scan 07 (branch review/ms07, commit 215eb8d): findings on the application side.

Each test here fails on the reviewed commit and passes once its finding is fixed. REPORT.md (cloud/review-ms07) says what
each one pins. The sandbox entry point's findings (MS07-02, -03, -04, -11) are in tests/test_review_ms07_sandbox_entrypoint.py, and the findings
about the `resolve.json` that the runner and the page read are in tests/test_review_ms07_resolve_input.py.

- MS07-06 the registry Secret of an earlier attempt is never deleted (needs the database and a fake Kubernetes API)
- MS07-05 the pod label that selects the NetworkPolicy overlay is made from an administrator-chosen profile name
- MS07-07 admission looks at env `secretKeyRef` and not at `envFrom`
- MS07-08 the application masks the registry credential in fewer forms than the sandbox does
- MS07-10 a scope path that starts with `-` is read by the sandbox's argument parser as an option
- MS07-01 the registry credential is masked in the build resolution only, not in the scanner report the build code can influence
- MS07-09 (page) a stored build resolution whose text cannot be encoded turns the scan page into a 500
"""
import base64
import json
from types import SimpleNamespace
from urllib.parse import quote

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests import manual_scan_golden_manifests as golden
from tests.manual_scan_test_utils import FakeGitLabService, FakeK8sTransport, ManualScanTestBase
from tests.test_manual_scan_07_build_sandbox_manifest import (
    BUILD_IMAGE, CORP, SECRET_NAME, _containers, _manifest, _settings, _snapshot, _task, _violations,
)

CREDENTIAL = 'reg-cred-7f3a9c-never-shown'


# ---------------------------------------------------------------------------------------------------------------------
# MS07-06: the Secret of an earlier attempt


class _RegistryProfileBase(ManualScanTestBase):
    """A Corp Maven registry profile with a basic credential, a fake Kubernetes API and a dispatchable repository."""

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLabService(paths=['pom.xml', 'backend/pom.xml'])
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)
        from models import SystemSetting, db
        from models.native import NativePackageRegistry
        db.session.add(NativePackageRegistry(
            name='Corp Maven', ecosystem='maven', protocol='maven_layout',
            base_url='https://nexus.corp.example/repository/maven-public/', auth_type='basic', username='ci-reader',
            secret_setting_key='PACKAGE_REGISTRY_77_SECRET', verify_tls=True, enabled=True))
        db.session.add(SystemSetting(key='PACKAGE_REGISTRY_77_SECRET', value=CREDENTIAL, is_secret=True))
        db.session.commit()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def registry_secrets(self):
        return sorted(name for name in self.transport.secrets if name.startswith('secops-build-registry-'))


class RegistrySecretsOfEveryAttemptTestCase(_RegistryProfileBase):
    """A Job that is dispatched twice (a retry) writes two registry Secrets, `secops-build-registry-<job>-1` and `-2`.
    `cleanup_job_resources` deletes the one named in `config_snapshot['build_registry_secret']`, and `_submit` overwrites
    that name with every attempt. Nothing else ever deletes a Secret, so the first attempt's copy of the customer's
    registry credential stays in the runner namespace for good."""

    def test_every_attempts_registry_secret_is_deleted_with_the_job(self):
        from models import db
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Dependency-Check'])
        first = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(first['dispatched'], first)
        self.assertEqual(self.registry_secrets(), [f'secops-build-registry-{job.id}-1'])

        # The first attempt fails after it was submitted; the budgeted retry dispatches attempt 2.
        job.status = ms.FAILED
        job.k8s_submitted_at = ms._now()
        job.lease_owner = None
        job.lease_expires_at = None
        db.session.commit()
        second = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(second['dispatched'], second)
        self.assertEqual(job.attempt, 2)
        self.assertEqual(self.registry_secrets(),
                         [f'secops-build-registry-{job.id}-1', f'secops-build-registry-{job.id}-2'])

        # The job ends; its attempt's Secrets are cleaned the way the sweep cleans them.
        job.status = ms.DEAD_LETTER
        db.session.commit()
        runner.cleanup_job_resources(db.session, job, client=self.k8s)
        self.assertEqual(self.registry_secrets(), [],
                         'a registry credential is left in the cluster after the job is cleaned up')


# ---------------------------------------------------------------------------------------------------------------------
# MS07-05: the pod label that picks the NetworkPolicy overlay


def _plan_for(name, profile_id=CORP['id']):
    registry = dict(CORP, name=name, id=profile_id)
    return k8s.build_sandbox_plan(golden._job(_snapshot(build_registry=registry)), _settings())


def test_no_profile_name_can_produce_the_label_that_opens_public_https():
    """07-4 opens public HTTPS for pods labelled `secops.io/build-registry: maven-central` (the no-profile case). The label
    of a pod with a profile is made from the profile's name, which an administrator types: a profile called "Maven
    Central" gets the public label and, with it, the whole internet for a pod that holds a private registry credential."""
    for name in ('Maven Central', 'maven-central', 'MAVEN_CENTRAL', 'maven.central'):
        label = _plan_for(name)['registry_label']
        assert label != k8s.PUBLIC_BUILD_REGISTRY_LABEL, (name, label)


def test_two_profiles_never_share_a_registry_label():
    """The installation writes one overlay NetworkPolicy per label. Two profiles whose names differ only in characters the
    label drops used to share one, so one profile's pod was allowed to reach the other profile's registry. Adapted after
    the organizer's answer 1: the label is `build-registry-<id>`, so the profiles are told apart by id (the first version
    of this test varied the name only) and the name never changes the label."""
    names = ('nexus_a', 'nexus-a', 'Nexus A', 'nexus.a')
    labels = {name: _plan_for(name, profile_id)['registry_label'] for profile_id, name in enumerate(names, start=10)}
    assert len(set(labels.values())) == len(labels), labels
    assert set(labels.values()) == {f'build-registry-{i}' for i in range(10, 14)}
    assert len({_plan_for(name, 10)['registry_label'] for name in names}) == 1, 'the label follows the name'


def test_a_frozen_profile_without_an_id_is_refused_not_labelled_by_its_name():
    """Snapshots frozen before the id was part of `BUILD_REGISTRY_FIELDS` have no id: the plan is refused with a sentence."""
    registry = {key: value for key, value in CORP.items() if key != 'id'}
    with pytest.raises(ms.ManualScanConflict):
        k8s.build_sandbox_plan(golden._job(_snapshot(build_registry=registry)), _settings())


# ---------------------------------------------------------------------------------------------------------------------
# MS07-07: envFrom


def _with_sandbox_field(field, value):
    manifest = _manifest()
    sandbox = _containers(manifest)['build-sandbox']
    sandbox[field] = value
    return manifest


def test_admission_refuses_a_sandbox_that_takes_a_secret_through_envfrom():
    """`admission_violations` states "No environment variable may name any Secret" and checks `env[].valueFrom.secretKeyRef`.
    `envFrom[].secretRef` puts every key of a Secret into the environment of the container, and it is not looked at."""
    for name in (f'mscan-callback-{golden._job({}).id}-2', f'mscan-clone-{golden._job({}).id}-2', SECRET_NAME):
        manifest = _with_sandbox_field('envFrom', [{'secretRef': {'name': name}}])
        assert _violations(manifest), f'envFrom secretRef {name} was accepted'
    assert _violations(_manifest()) == []


def test_admission_refuses_envfrom_in_every_container():
    """The same hole is open in the checkout, scanner and uploader containers (it is older than the sandbox)."""
    for container in ('checkout', 'scanner-depcheck', 'uploader'):
        manifest = _manifest()
        _containers(manifest)[container]['envFrom'] = [{'secretRef': {'name': 'mscan-callback-41-2'}}]
        assert _violations(manifest), f'{container}: envFrom secretRef was accepted'


# ---------------------------------------------------------------------------------------------------------------------
# MS07-08: the application's masking is narrower than the sandbox's own


def _job_with_registry(auth_type, secret_setting_key='PACKAGE_REGISTRY_1_SECRET'):
    registry = dict(CORP, auth_type=auth_type, auth_header='X-Api-Token' if auth_type == 'header' else None,
                    secret_setting_key=secret_setting_key)
    return SimpleNamespace(id=1, config_snapshot={'build_registry': registry})


def test_the_application_masks_every_form_of_the_credential_the_sandbox_masks():
    """README: the credential's "URL-encoded, base64 and Bearer forms are replaced by [REDACTED] in everything the sandbox
    writes". The sandbox's scrubber runs on the pipe it reads; build code can write straight to the container's stderr,
    where only the application's masking (`build_registry_secrets`: the value, and for basic the encoded pair) stands
    between the text and the log page and the stored artifact."""
    from services.scan_log_service import build_registry_secrets, redact_log
    secret = 'p@ss/w+rd=Zq9 xX'
    settings = _settings(PACKAGE_REGISTRY_1_SECRET=secret)
    for auth_type in ('basic', 'bearer', 'header'):
        job = _job_with_registry(auth_type)
        masked = redact_log('\n'.join([quote(secret, safe=''), base64.b64encode(secret.encode()).decode(), secret]),
                            secret=build_registry_secrets(job, settings))
        assert quote(secret, safe='') not in masked, (auth_type, 'url-encoded')
        assert base64.b64encode(secret.encode()).decode() not in masked, (auth_type, 'base64')
        assert secret not in masked, (auth_type, 'raw')


# ---------------------------------------------------------------------------------------------------------------------
# MS07-09 (page): text in a stored build resolution that cannot be encoded


class StoredResolutionPageTestCase(ManualScanTestBase):
    """`build_resolution` is stored as received and parsed again for the page. A JSON string with a lone surrogate
    (`"\\ud800"`) is valid to the runner's check, to the callback and to `json.loads`; the page then holds a string that UTF-8
    cannot encode, and Flask answers the scan page with a 500 for as long as the job exists."""

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLabService(paths=['pom.xml', 'backend/pom.xml'])
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def test_a_resolution_with_a_lone_surrogate_does_not_break_the_scan_page(self):
        from models import db
        from services import manual_scan_callback_service as callback
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Dependency-Check'])
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        document = ('{"schema": 1, "modules": [{"path": "backend\\ud800", "tool": "maven", "status": "failed", '
                    '"reason": "x\\ud800y", "foreign_hosts": ["h\\ud800"]}]}')
        task = job.tasks[0]
        token = self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']
        answer = callback.ingest_report(db.session, job_id=job.id, task_id=task.id, raw_token=token,
                                        attempt=task.attempt, report_kind='build_resolution',
                                        filename='dependency-check--build-resolution.json',
                                        payload=document.encode('ascii'))
        self.assertEqual(answer['scan_status'], 'stored')
        self.login(self.maintainer.id)
        response = self.client.get(f'/manual-scans/{job.id}')
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-build-resolution', response.get_data(as_text=True))


# ---------------------------------------------------------------------------------------------------------------------
# MS07-01: what build code writes into the files the uploader sends

class ScannerReportCarriesTheCredentialTestCase(_RegistryProfileBase):
    """Repository build code runs next to the credential (it is in `settings.xml` / `init.gradle` and in the mounted
    directory) and writes into `/build/deps` and `/build/src`, which Dependency-Check then reads. A file whose name holds
    the credential is in the DC report as `fileName`/`filePath`. `_store_artifact` masks the registry credential in the
    `build_resolution` document only; the scanner report takes the other branch of `ingest_report`, is stored raw in
    `manual_scan_report.artifact_data` (shown and downloadable on the scan page) and its paths become the findings'
    `file_path` (shown to everyone who can see the Project). The uploader container has no credential to mask with."""

    def test_the_stored_scanner_report_and_its_findings_never_hold_the_registry_credential(self):
        from models import db
        from models.manual_scan import ManualScanReport
        from models.native import NativeFinding
        from services import manual_scan_callback_service as callback
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Dependency-Check'])
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        with open('tests/fixtures/parsers/Dependency Check Scan/findings.json', encoding='utf-8') as handle:
            report = json.load(handle)
        hostile = f'/build/deps/app/{CREDENTIAL}/example-core-3.1.0.jar'
        report['dependencies'][0]['filePath'] = hostile
        report['dependencies'][0]['fileName'] = f'{CREDENTIAL}.jar'
        task = job.tasks[0]
        token = self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']
        answer = callback.ingest_report(db.session, job_id=job.id, task_id=task.id, raw_token=token,
                                        attempt=task.attempt, report_kind='depcheck_report',
                                        filename='depcheck_report.json', payload=json.dumps(report).encode(),
                                        exit_code='0')
        self.assertIsNotNone(answer['import_id'])
        receipt = db.session.get(ManualScanReport, answer['receipt_id'])
        problems = []
        if CREDENTIAL in receipt.artifact_data:
            problems.append('the stored scanner report holds the registry credential')
        if any(CREDENTIAL in json.dumps([f.file_path, f.component_name, f.title, f.description], default=str)
               for f in db.session.query(NativeFinding).all()):
            problems.append('an imported finding holds the registry credential')
        self.assertEqual(problems, [])


# ---------------------------------------------------------------------------------------------------------------------
# MS07-10: scope paths on the sandbox's command line

def test_a_scope_path_that_looks_like_an_option_reaches_the_sandbox_as_a_path():
    """The Job passes each scope path as `--scope <path>`. The paths are directory names of the scanned repository; the
    sandbox's argparse reads a value that starts with `-` as an option, so `--scope -odd` is "expected at least one
    argument" and the whole run is refused (`invalid_arguments`). The arguments the application builds must come out of the
    sandbox's own parser unchanged, whatever the directories are called."""
    from tests.test_manual_scan_07_sandbox_entrypoint import sandbox
    settings = _settings()
    plan = k8s.build_sandbox_plan(golden._job(_snapshot(build_registry=dict(CORP))), settings)
    scope = ['-odd', '--mirror=https://evil.example/m2', 'app']
    container = k8s.build_sandbox_container(_task(7, 'Dependency-Check', scope), plan, deadline_seconds=3600,
                                            settings=settings)
    try:
        parsed = sandbox.build_parser().parse_args(container['args'])
    except sandbox.UsageError as exc:
        pytest.fail(f'the sandbox refuses the arguments the Job gives it: {exc}')
    assert parsed.scope == scope
    assert parsed.mirror == plan['mirror']
