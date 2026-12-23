import pytest

from models import db
from models.manual_scan import ManualScanJob, ManualScanTask
import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
import services.manual_scan_scm_service as scm
from tests.manual_scan_test_utils import ManualScanTestBase, FakeGitLabService


class TestPhase07BuildAndImageScans(ManualScanTestBase):
    @staticmethod
    def _image_settings(enabled=True):
        values = {
            'MANUAL_SCAN_ENABLED': 'true',
            'MANUAL_SCAN_SCANNERS': 'Trivy Image',
            'MANUAL_SCAN_IMAGE_SCAN_ENABLED': 'true' if enabled else 'false',
            'MANUAL_SCAN_NAMESPACE': 'scan-runner',
            # INTG-03 D: the Environment's host needs a connection (the legacy GITLAB_URL one) to enqueue.
            'GITLAB_URL': 'https://gitlab.example.com',
        }

        class SettingsSource:
            def get(self, key, default=None):
                return values.get(key, default)

        return ms.ManualScanSettings(SettingsSource())

    def test_image_target_is_separate_from_repository_scope(self):
        image_ref = 'registry.example/team/api@sha256:' + 'b' * 64
        gitlab = FakeGitLabService(paths=['pom.xml'])

        job = scm.prepare_and_enqueue(
            db.session, self.environment, ref='main', scope_paths='services/api',
            scanners=['Trivy Image'], image_ref=image_ref,
            requested_by=self.maintainer, gitlab_service=gitlab,
            settings=self._image_settings(),
        )

        assert job.scope_paths == ['services/api']
        assert job.scope_snapshot['image_target'] == image_ref
        assert job.config_snapshot['image_target'] == image_ref
        assert len(job.tasks) == 1
        assert job.tasks[0].scope_paths == [image_ref]

    def test_image_scan_is_rejected_before_enqueue_when_disabled(self):
        image_ref = 'registry.example/team/api@sha256:' + 'b' * 64
        with pytest.raises(ms.ManualScanConflict, match='disabled'):
            scm.prepare_and_enqueue(
                db.session, self.environment, ref='main',
                scanners=['Trivy Image'], image_ref=image_ref,
                requested_by=self.maintainer, gitlab_service=FakeGitLabService(),
                settings=self._image_settings(enabled=False),
            )

        assert db.session.query(ManualScanJob).count() == 0

    def test_image_scan_requires_a_separate_immutable_target(self):
        for target in ('', 'registry.example/team/api:latest'):
            with pytest.raises(ms.ManualScanConflict):
                scm.prepare_and_enqueue(
                    db.session, self.environment, ref='main', scope_paths='services/api',
                    scanners=['Trivy Image'], image_ref=target,
                    requested_by=self.maintainer, gitlab_service=FakeGitLabService(),
                    settings=self._image_settings(),
                )

    def test_dependency_check_argv_and_container(self):
        assert k8s.scanner_is_supported('Dependency-Check') is True

        argv = k8s.scanner_argv('Dependency-Check', report_path='/reports/dc.json', scope_paths=['backend'])
        assert '--format' in argv
        assert 'JSON' in argv
        assert '--out' in argv
        assert '/reports/dc.json' in argv
        assert '--scan' in argv
        assert f'{k8s.SOURCE_PATH}/backend' in argv

        class DummyTask:
            id = 1
            scanner = 'Dependency-Check'
            scope_paths = []
            expected_report_kinds = ['depcheck_report']

        class DummyJob:
            attempt = 1

        c = k8s.scanner_container(DummyTask(), DummyJob(), image='registry.example/scan-runner@sha256:' + 'a' * 64)
        assert c['name'] == 'scanner-depcheck'
        assert '--scanner' in c['args'] and 'Dependency-Check' in c['args']
        # Manual scan 07-2: it also scans what the build sandbox resolved, read-only.
        assert c['args'][-2:] == ['--scan', k8s.BUILD_DEPS_PATH]
        assert k8s.BUILD_DEPCHECK_MOUNT in c['volumeMounts']

    def test_trivy_image_argv_and_container(self):
        assert k8s.scanner_is_supported('Trivy Image') is True

        pinned_image = 'docker.io/library/nginx@sha256:' + 'b' * 64
        argv = k8s.scanner_argv('Trivy Image', report_path='/reports/image.json', scope_paths=[pinned_image])
        assert 'image' in argv
        assert '--format' in argv
        assert 'json' in argv
        assert '--output' in argv
        assert '/reports/image.json' in argv
        assert pinned_image in argv

        class DummyTask:
            id = 2
            scanner = 'Trivy Image'
            scope_paths = [pinned_image]
            expected_report_kinds = ['trivy_image_report']

        class DummyJob:
            attempt = 1

        c = k8s.scanner_container(DummyTask(), DummyJob(), image='trivy:latest')
        assert c['name'] == 'scanner-trivy-image'
        assert '--scanner' in c['args'] and 'Trivy Image' in c['args']

    def test_trivy_image_rejects_mutable_tag(self):
        """MSR-07A: Mutable container tags like nginx:latest must be rejected."""
        with pytest.raises(ms.ManualScanConflict, match="immutable digest reference"):
            k8s.scanner_argv('Trivy Image', report_path='/reports/image.json', scope_paths=['docker.io/library/nginx:latest'])

        with pytest.raises(ms.ManualScanConflict, match="immutable digest reference"):
            k8s.scanner_argv('Trivy Image', report_path='/reports/image.json', scope_paths=[''])

        for malformed in (
            'registry.example/team/api@sha256:' + 'b' * 64 + '\n',
            'registry.example/team/api latest@sha256:' + 'b' * 64,
            'registry.example/team@api@sha256:' + 'b' * 64,
        ):
            with pytest.raises(ms.ManualScanConflict, match="immutable digest reference"):
                k8s.scanner_argv(
                    'Trivy Image', report_path='/reports/image.json',
                    scope_paths=[malformed])

    def test_feature_toggles_gate_dispatch(self):
        job = ManualScanJob(
            environment_id=self.environment.id,
            project_id=self.project.id,
            commit_sha="a" * 40,
            ref="main",
            status=ms.QUEUED,
            attempt=1,
            requested_by_id=self.maintainer.id,
        )
        task_dc = ManualScanTask(
            job_id=job.id,
            scanner="Dependency-Check",
            expected_report_kinds=["depcheck_report"],
            status=ManualScanTask.STATUS_PENDING,
            attempt=1,
        )
        task_img = ManualScanTask(
            job_id=job.id,
            scanner="Trivy Image",
            expected_report_kinds=["trivy_image_report"],
            status=ManualScanTask.STATUS_PENDING,
            attempt=1,
        )

        class DisabledSettings(ms.ManualScanSettings):
            def __init__(self):
                pass
            @property
            def build_sca_enabled(self):
                return False
            @property
            def image_scan_enabled(self):
                return False
            @property
            def namespace(self):
                return 'scan-runner'
            @property
            def job_timeout_minutes(self):
                return 60
            def _get(self, key, default):
                return default

        # 1. Dependency-Check disabled -> raises ManualScanConflict
        with pytest.raises(ms.ManualScanConflict, match="Build-required SCA"):
            k8s.build_job_manifest(
                job, [task_dc], callback_base_url="http://callback",
                callback_secret="cb-secret", clone_secret="cl-secret",
                settings=DisabledSettings()
            )

        # 2. Trivy Image disabled -> raises ManualScanConflict
        with pytest.raises(ms.ManualScanConflict, match="Container image scanning"):
            k8s.build_job_manifest(
                job, [task_img], callback_base_url="http://callback",
                callback_secret="cb-secret", clone_secret="cl-secret",
                settings=DisabledSettings()
            )

    def test_image_scan_omits_checkout_container(self):
        job = ManualScanJob(
            id=1,
            environment_id=self.environment.id,
            project_id=self.project.id,
            commit_sha="a" * 40,
            ref="main",
            status=ms.QUEUED,
            attempt=1,
            requested_by_id=self.maintainer.id,
        )
        task_img = ManualScanTask(
            id=1,
            job_id=job.id,
            scanner="Trivy Image",
            scope_paths=['nginx@sha256:' + 'b' * 64],
            expected_report_kinds=["trivy_image_report"],
            status=ManualScanTask.STATUS_PENDING,
            attempt=1,
        )

        class EnabledSettings(ms.ManualScanSettings):
            def __init__(self):
                pass
            @property
            def image_scan_enabled(self):
                return True
            @property
            def namespace(self):
                return 'scan-runner'
            @property
            def job_timeout_minutes(self):
                return 60
            def _get(self, key, default):
                if key == 'MANUAL_SCAN_AGENT_IMAGE_DIGEST':
                    return 'sha256:' + 'a' * 64
                return default

        manifest = k8s.build_job_manifest(
            job, [task_img], callback_base_url="http://callback",
            callback_secret="cb-secret", clone_secret="cl-secret",
            settings=EnabledSettings()
        )
        init_containers = manifest['spec']['template']['spec']['initContainers']
        # When only Trivy Image is run, checkout container is bypassed!
        assert len(init_containers) == 1
        assert init_containers[0]['name'] == 'scanner-trivy-image'

    def test_mixed_scan_includes_checkout_container(self):
        job = ManualScanJob(
            id=1,
            environment_id=self.environment.id,
            project_id=self.project.id,
            commit_sha="a" * 40,
            ref="main",
            status=ms.QUEUED,
            attempt=1,
            requested_by_id=self.maintainer.id,
        )
        task_trivy = ManualScanTask(
            id=1,
            job_id=job.id,
            scanner="Trivy",
            expected_report_kinds=["trivy_report"],
            status=ManualScanTask.STATUS_PENDING,
            attempt=1,
        )
        task_img = ManualScanTask(
            id=2,
            job_id=job.id,
            scanner="Trivy Image",
            scope_paths=['nginx@sha256:' + 'b' * 64],
            expected_report_kinds=["trivy_image_report"],
            status=ManualScanTask.STATUS_PENDING,
            attempt=1,
        )

        class EnabledSettings(ms.ManualScanSettings):
            def __init__(self):
                pass
            @property
            def image_scan_enabled(self):
                return True
            @property
            def namespace(self):
                return 'scan-runner'
            @property
            def job_timeout_minutes(self):
                return 60
            def _get(self, key, default):
                if key == 'MANUAL_SCAN_AGENT_IMAGE_DIGEST':
                    return 'sha256:' + 'a' * 64
                return default

        manifest = k8s.build_job_manifest(
            job, [task_trivy, task_img], callback_base_url="http://callback",
            callback_secret="cb-secret", clone_secret="cl-secret",
            settings=EnabledSettings()
        )
        init_containers = manifest['spec']['template']['spec']['initContainers']
        # Mixed scan -> checkout container is present as initContainer[0]
        assert len(init_containers) == 3
        assert init_containers[0]['name'] == 'checkout'


# -- manual scan 07-2: the gates, the scope and readiness of the build sandbox -----------------------------------------

BUILD_IMAGE = 'registry.example/scan-build-sandbox@sha256:' + 'c' * 64


class TestPhase07BuildSandboxGates(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLabService(paths=['pom.xml', 'app/settings.gradle.kts'])
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)

    def registry(self, **overrides):
        from models.native import NativePackageRegistry
        values = dict(name='Corp Maven', ecosystem='maven', protocol='maven_layout',
                      base_url='https://nexus.corp.example/repository/maven-public/', auth_type='none',
                      verify_tls=True, enabled=True)
        values.update(overrides)
        db.session.add(NativePackageRegistry(**values))
        db.session.commit()

    def test_a_maven_or_gradle_scope_is_dispatchable_for_dependency_check_once_the_sandbox_is_on(self):
        job = self.enqueue(scanners=['Dependency-Check'])
        assert job.config_snapshot['build_image'] == BUILD_IMAGE
        assert job.config_snapshot['build_registry'] is None              # feed off, no profile: Maven Central
        assert [t.expected_report_kinds for t in job.tasks] == [['depcheck_report', 'build_resolution']]
        # Trivy alone cannot read a pom.xml: still refused, nothing queued.
        ms.release_active_slot(db.session, self.environment.id, job_id=job.id)
        job.status = ms.SUCCEEDED
        db.session.commit()
        with pytest.raises(ms.ScopeError):
            self.enqueue(scanners=['Trivy'])

    def test_the_scope_rule(self):
        maven = scm.detect_manifests(['pom.xml'])
        gradle = scm.detect_manifests(['app/build.gradle'])
        dotnet = scm.detect_manifests(['App/App.csproj'])
        for snapshot in (maven, gradle):
            assert scm.assert_dispatchable_scope(snapshot, ['Dependency-Check'], build_sca_enabled=True) is True
            with pytest.raises(ms.ScopeError):
                scm.assert_dispatchable_scope(snapshot, ['Dependency-Check'], build_sca_enabled=False)
            with pytest.raises(ms.ScopeError):
                scm.assert_dispatchable_scope(snapshot, ['Trivy'], build_sca_enabled=True)
            with pytest.raises(ms.ScopeError):
                scm.assert_dispatchable_scope(snapshot)
        with pytest.raises(ms.ScopeError):
            scm.assert_dispatchable_scope(dotnet, ['Dependency-Check'], build_sca_enabled=True)

    def test_without_the_build_image_dependency_check_is_refused_and_nothing_is_queued(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE='registry.example/scan-build-sandbox:1.0')
        with pytest.raises(ms.ManualScanConflict, match='MANUAL_SCAN_BUILD_IMAGE'):
            self.enqueue(scanners=['Dependency-Check'])
        assert db.session.query(ManualScanJob).count() == 0

    def test_a_profile_without_tls_verification_is_refused_when_queued(self):
        self.registry(verify_tls=False)
        with pytest.raises(ms.ManualScanConflict, match='https with TLS verification'):
            self.enqueue(scanners=['Dependency-Check'])
        assert db.session.query(ManualScanJob).count() == 0

    def test_the_switch_off_names_its_setting(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='false')
        self.gitlab.paths = ['package-lock.json', 'pom.xml']     # a scope Trivy can read: the switch speaks first
        with pytest.raises(ms.ManualScanConflict, match='MANUAL_SCAN_BUILD_SCA_ENABLED'):
            self.enqueue(scanners=['Dependency-Check'])

    def test_the_run_form_says_what_the_sandbox_needs(self):
        from routes.manual_scans import _scanner_options
        settings = ms.get_settings()
        assert {o['name']: o['disabled_reason'] for o in _scanner_options(settings)}['Dependency-Check'] is None
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE='')
        reasons = {o['name']: o['disabled_reason'] for o in _scanner_options(ms.get_settings())}
        assert reasons['Dependency-Check'] == 'needs the build sandbox image (MANUAL_SCAN_BUILD_IMAGE)'

    # -- readiness ---------------------------------------------------------------------------------------------------

    def readiness_row(self):
        from services.scan_readiness_service import check_readiness

        class Unreachable:
            @staticmethod
            def available():
                return False
        rows = check_readiness(db.session, settings=ms.get_settings(), client=Unreachable())['checks']
        return next((row for row in rows if row['key'] == 'build_sandbox'), None)

    def test_readiness_without_a_profile_warns_that_the_build_goes_to_maven_central(self):
        row = self.readiness_row()
        assert row['status'] == 'warning'
        assert 'public Maven Central' in row['detail'] and 'NetworkPolicies' in row['detail']

    def test_readiness_with_a_profile_is_ready_and_names_its_host(self):
        self.registry()
        row = self.readiness_row()
        assert row['status'] == 'ready'
        assert 'Corp Maven (nexus.corp.example)' in row['detail']

    def test_readiness_blocks_an_unpinned_image_an_insecure_profile_and_a_missing_credential(self):
        self.registry(verify_tls=False)
        assert self.readiness_row()['status'] == 'blocked'
        from models.native import NativePackageRegistry
        profile = db.session.query(NativePackageRegistry).one()
        profile.verify_tls, profile.auth_type, profile.username = True, 'basic', 'ci-reader'
        profile.secret_setting_key = 'PACKAGE_REGISTRY_9_SECRET'
        db.session.commit()
        row = self.readiness_row()
        assert row['status'] == 'blocked' and 'needs a credential and none is set' in row['detail']
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE='')
        row = self.readiness_row()
        assert row['status'] == 'blocked' and 'MANUAL_SCAN_BUILD_IMAGE' in row['remediation']

    def test_readiness_has_no_sandbox_row_while_build_sca_is_off(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='false')
        assert self.readiness_row() is None
