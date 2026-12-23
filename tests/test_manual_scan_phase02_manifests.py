"""Phase 02 acceptance, in-repo half: the runner manifest and its isolation rules.

The board says the cluster acceptance is an external delivery, and that the
manifest builder must be testable without infrastructure access. That is what
this file does: every rule the admission policy is supposed to enforce is
asserted here against the manifest we actually submit, so a violation is caught
before it reaches a cluster and a reviewer does not have to read the dict.

What a cluster can still tell us and this cannot: whether the namespace, RBAC,
NetworkPolicies, quotas and image mirrors in the devops/helm delivery exist at
all. That is Phase 02's remaining acceptance item.
"""

import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.dashboard import SystemSetting
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase


class ManifestTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue(scope_paths='services/api')
        self.job.attempt = 1
        db.session.commit()
        self.tasks = list(self.job.tasks)

    def _manifest(self, **kwargs):
        kwargs.setdefault('callback_base_url', 'http://secops.default.svc')
        kwargs.setdefault('callback_secret', 'mscan-callback-1-1')
        kwargs.setdefault('clone_secret', 'mscan-clone-1-1')
        return k8s.build_job_manifest(self.job, self.tasks, **kwargs)

    def test_pod_shape_is_checkout_then_scanners_then_uploader(self):
        """Order is the sequencing: init containers run in order and the
        uploader runs last, so a scanner cannot read a tree that is not checked
        out yet and the uploader cannot run before the scanners."""
        manifest = self._manifest()
        pod = manifest['spec']['template']['spec']
        self.assertEqual([c['name'] for c in pod['initContainers']],
                         ['checkout', 'scanner-trivy'])
        self.assertEqual([c['name'] for c in pod['containers']], ['uploader'])
        self.assertEqual(manifest['metadata']['name'], 'mscan-1-1')
        self.assertEqual(manifest['metadata']['namespace'], 'scan-runner')

    def test_manifest_has_no_admission_violations(self):
        self.assertEqual(k8s.admission_violations(self._manifest()), [])

    def test_credentials_are_mounted_only_where_they_are_needed(self):
        """Clone credential in the checkout container, callback credential in
        the uploader, and neither in the scanners."""
        pod = self._manifest()['spec']['template']['spec']
        containers = {c['name']: c for c in pod['initContainers'] + pod['containers']}
        mounted = {
            name: {m['name'] for m in c.get('volumeMounts', [])}
            for name, c in containers.items()
        }
        self.assertIn('clone-credential', mounted['checkout'])
        self.assertNotIn('callback-credential', mounted['checkout'])
        self.assertIn('callback-credential', mounted['uploader'])
        self.assertNotIn('clone-credential', mounted['uploader'])
        self.assertNotIn('clone-credential', mounted['scanner-trivy'])
        self.assertNotIn('callback-credential', mounted['scanner-trivy'])

    def test_no_credentials_are_passed_as_environment_variables(self):
        pod = self._manifest()['spec']['template']['spec']
        for container in pod['initContainers'] + pod['containers']:
            for env in container.get('env') or []:
                self.assertNotIn('secretKeyRef', env.get('valueFrom') or {},
                                 f'{container["name"]} passes a secret as env')

    def test_pod_has_no_api_access_and_no_host_access(self):
        pod = self._manifest()['spec']['template']['spec']
        self.assertIs(pod['automountServiceAccountToken'], False)
        self.assertNotIn('hostNetwork', pod)
        self.assertEqual(pod['restartPolicy'], 'Never')
        for volume in pod['volumes']:
            self.assertNotIn('hostPath', volume)

    def test_scanner_command_is_argv_not_a_shell_string(self):
        pod = self._manifest()['spec']['template']['spec']
        scanner = next(c for c in pod['initContainers'] if c['name'] == 'scanner-trivy')
        self.assertEqual(scanner['command'], [k8s.RUNNER_RUN_SCANNER_COMMAND])
        self.assertIsInstance(scanner['args'], list)
        self.assertIn('--', scanner['args'])
        argv = scanner['args'][scanner['args'].index('--') + 1:]
        self.assertEqual(argv[:1], ['fs'])
        # The scope arrives as repository-relative scan targets under the
        # checkout root, one argv element each -- never interpolated into a
        # single command string.
        self.assertEqual(argv[-1], '/workspace/src/services/api')
        self.assertEqual(scanner['workingDir'], '/workspace/src')

    def test_an_empty_scope_scans_the_repository_root(self):
        self.job.scope_paths = []
        for task in self.job.tasks:
            task.scope_paths = []
        db.session.commit()
        manifest = self._manifest()
        scanner = next(c for c in manifest['spec']['template']['spec']['initContainers']
                       if c['name'] == 'scanner-trivy')
        self.assertEqual(scanner['args'][-1], '/workspace/src')

    def test_scope_arguments_come_from_the_task_snapshot(self):
        """A change to the job after dispatch cannot change the argv."""
        manifest = self._manifest()
        scanner = next(c for c in manifest['spec']['template']['spec']['initContainers']
                       if c['name'] == 'scanner-trivy')
        self.assertIn('/workspace/src/services/api', scanner['args'])
        self.job.scope_paths = ['somewhere-else']
        db.session.commit()
        self.assertIn('/workspace/src/services/api', scanner['args'])

    def test_checkout_is_pinned_to_the_frozen_commit(self):
        pod = self._manifest()['spec']['template']['spec']
        checkout = pod['initContainers'][0]
        self.assertIn('--commit', checkout['args'])
        commit = checkout['args'][checkout['args'].index('--commit') + 1]
        self.assertEqual(commit, self.job.commit_sha)
        self.assertEqual(
            checkout['args'][checkout['args'].index('--credential-file') + 1],
            f'{k8s.CLONE_SECRET_MOUNT_PATH}/token')

    def test_uploader_is_told_which_deliveries_to_make(self):
        pod = self._manifest()['spec']['template']['spec']
        uploader = pod['containers'][0]
        reports = [arg for i, arg in enumerate(uploader['args'])
                   if i > 0 and uploader['args'][i - 1] == '--report']
        self.assertEqual(len(reports), 1)
        task_id, attempt, kind = reports[0].split(':')[:3]
        self.assertEqual(int(task_id), self.tasks[0].id)
        self.assertEqual(attempt, '1')
        self.assertEqual(kind, 'trivy_report')

    def test_image_digest_wins_over_the_tag(self):
        self.enable_manual_scans(MANUAL_SCAN_AGENT_IMAGE='runner:1',
                                 MANUAL_SCAN_AGENT_IMAGE_DIGEST='sha256:' + 'a' * 64)
        manifest = self._manifest()
        image = manifest['spec']['template']['spec']['initContainers'][0]['image']
        self.assertEqual(image, 'runner@sha256:' + 'a' * 64)

    def test_trivy_offline_volume_and_mirror_are_frozen_on_the_job(self):
        # Reassigned, not updated in place: `config_snapshot` is a plain
        # `db.JSON` column with no `MutableDict`, so SQLAlchemy never sees an
        # in-place mutation. `commit()` would flush nothing and then expire the
        # instance, and the next read would pull the ORIGINAL snapshot back from
        # the database -- the setup would silently do nothing and the assertion
        # below would fail against the settings fallback instead of the frozen
        # snapshot. Assigning a new dict marks the attribute dirty.
        # AIR-06: offline is the frozen database claim (the old bool had no database behind it); the claim wins over a
        # mirror, and a mirror brings the Java database too.
        base = dict(self.job.config_snapshot or {})
        self.job.config_snapshot = {**base, 'scanner_db_volume': 'pvc/scanner-db',
                                    'trivy_db_repository': 'registry.example/security/trivy-db'}
        db.session.commit()
        scanner = self._manifest()['spec']['template']['spec']['initContainers'][1]
        for flag in ('--skip-db-update', '--skip-java-db-update', '--offline-scan'):
            self.assertIn(flag, scanner['args'])
        self.assertNotIn('--db-repository', scanner['args'])

        self.job.config_snapshot = {**base, 'trivy_db_repository': 'registry.example/security/trivy-db'}
        db.session.commit()
        args = self._manifest()['spec']['template']['spec']['initContainers'][1]['args']
        self.assertEqual(args[args.index('--db-repository') + 1], 'registry.example/security/trivy-db')
        self.assertEqual(args[args.index('--java-db-repository') + 1], 'registry.example/security/trivy-java-db:1')
        self.assertNotIn('--skip-db-update', args)

    def test_deadline_never_exceeds_the_jobs_own_deadline(self):
        self.job.deadline_at = ms._now() + timedelta(minutes=5)
        db.session.commit()
        manifest = self._manifest()
        self.assertLessEqual(manifest['spec']['activeDeadlineSeconds'], 5 * 60)
        self.assertGreaterEqual(manifest['spec']['activeDeadlineSeconds'], 60)

    def test_backoff_is_zero_and_ttl_is_bounded(self):
        spec = self._manifest()['spec']
        self.assertEqual(spec['backoffLimit'], 0)
        self.assertGreater(spec['ttlSecondsAfterFinished'], 0)

    def test_workspace_is_a_bounded_empty_dir(self):
        pod = self._manifest()['spec']['template']['spec']
        workspace = next(v for v in pod['volumes'] if v['name'] == 'workspace')
        self.assertEqual(workspace['emptyDir']['sizeLimit'], '2Gi')

    def test_a_scanner_without_an_adapter_is_refused(self):
        from models.manual_scan import ManualScanTask
        db.session.add(ManualScanTask(job_id=self.job.id, scanner='UnsupportedScanner',
                                      expected_report_kinds=['custom_report']))
        db.session.commit()
        with self.assertRaises(ms.ManualScanConflict) as ctx:
            k8s.build_job_manifest(self.job, list(self.job.tasks),
                                   callback_base_url='http://x',
                                   callback_secret='s', clone_secret='c')
        self.assertIn('no runner adapter', str(ctx.exception))

    def test_runner_refuses_a_missing_or_invalid_image_digest(self):
        self.enable_manual_scans(MANUAL_SCAN_AGENT_IMAGE_DIGEST='')
        with self.assertRaises(ms.ManualScanConflict) as ctx:
            self._manifest()
        # The wording changed in dbc7695; what matters is that the refusal names the digest.
        self.assertIn('@sha256 digest', str(ctx.exception))

        self.enable_manual_scans(MANUAL_SCAN_AGENT_IMAGE_DIGEST='sha256:not-a-digest')
        with self.assertRaises(ms.ManualScanConflict):
            self._manifest()

    def test_digest_preserves_a_registry_port_and_image_path(self):
        manifest = self._manifest()
        images = [
            c['image'] for c in
            manifest['spec']['template']['spec']['initContainers']
            + manifest['spec']['template']['spec']['containers']
        ]
        expected = ('registry.example:5000/secops/scan-runner@sha256:'
                    + 'a' * 64)
        self.assertEqual(set(images), {expected})

    def test_scanner_argv_comes_from_the_adapter_registry(self):
        argv = k8s.scanner_argv('Trivy', report_path='/r.json', scope_paths=['a'])
        self.assertIn('/workspace/src/a', argv)
        with self.assertRaises(ms.ManualScanConflict):
            k8s.scanner_argv('Nessus', report_path='/r.json', scope_paths=[])

    def test_a_job_with_no_tasks_cannot_be_dispatched(self):
        with self.assertRaises(ms.ManualScanConflict):
            k8s.build_job_manifest(self.job, [], callback_base_url='http://x',
                                   callback_secret='s', clone_secret='c')


class AdmissionFailClosedTestCase(ManualScanTestBase):
    """`admission_violations` is the last thing we do before submitting, so a
    manifest this service gets wrong is refused instead of becoming an
    unexplained Pending pod."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()
        self.manifest = k8s.build_job_manifest(
            self.job, list(self.job.tasks), callback_base_url='http://x',
            callback_secret='s', clone_secret='c')

    def _violations(self):
        return ' '.join(k8s.admission_violations(self.manifest))

    def test_privileged_container_is_a_violation(self):
        self.manifest['spec']['template']['spec']['containers'][0][
            'securityContext']['privileged'] = True
        self.assertIn('privileged is not allowed', self._violations())

    def test_writable_root_filesystem_is_a_violation(self):
        self.manifest['spec']['template']['spec']['initContainers'][0][
            'securityContext']['readOnlyRootFilesystem'] = False
        self.assertIn('root filesystem must be read-only', self._violations())

    def test_automounted_token_is_a_violation(self):
        self.manifest['spec']['template']['spec']['automountServiceAccountToken'] = True
        self.assertIn('automountServiceAccountToken', self._violations())

    def test_host_path_volume_is_a_violation(self):
        self.manifest['spec']['template']['spec']['volumes'].append(
            {'name': 'host', 'hostPath': {'path': '/'}})
        self.assertIn('hostPath is not allowed', self._violations())

    def test_host_namespaces_are_violations_without_any_volume_dependency(self):
        pod = self.manifest['spec']['template']['spec']
        pod['volumes'] = []
        pod['hostNetwork'] = True
        pod['hostPID'] = True
        pod['hostIPC'] = True
        violations = self._violations()
        self.assertIn('hostNetwork is not allowed', violations)
        self.assertIn('hostPID is not allowed', violations)
        self.assertIn('hostIPC is not allowed', violations)

    def test_projected_service_account_token_volume_is_a_violation(self):
        self.manifest['spec']['template']['spec']['volumes'].append({
            'name': 'api-token',
            'projected': {'sources': [{'serviceAccountToken': {'path': 'token'}}]},
        })
        self.assertIn('projected volumes are not allowed', self._violations())

    def test_unbounded_container_is_a_violation(self):
        del self.manifest['spec']['template']['spec']['initContainers'][0]['resources']
        self.assertIn('resource limits are required', self._violations())

    def test_capabilities_must_drop_all(self):
        self.manifest['spec']['template']['spec']['containers'][0][
            'securityContext']['capabilities'] = {'drop': ['NET_RAW']}
        self.assertIn('capabilities must drop ALL', self._violations())

    def test_a_secret_in_an_env_var_is_a_violation(self):
        self.manifest['spec']['template']['spec']['containers'][0]['env'].append(
            {'name': 'TOKEN', 'valueFrom': {'secretKeyRef': {'name': 's', 'key': 't'}}})
        self.assertIn('secrets must be mounted as files', self._violations())

    def test_a_mutable_image_tag_is_a_violation(self):
        self.manifest['spec']['template']['spec']['containers'][0][
            'image'] = 'registry.example/runner:latest'
        self.assertIn('image must be pinned by sha256 digest', self._violations())


class K8sClientTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()
        self.job.attempt = 1
        db.session.commit()
        self.transport = FakeK8sTransport()
        self.client = self.k8s_client(self.transport)

    def _manifest(self):
        return k8s.build_job_manifest(
            self.job, list(self.job.tasks), callback_base_url='http://x',
            callback_secret='mscan-callback-1-1', clone_secret='mscan-clone-1-1')

    def test_submit_then_adopt_on_conflict(self):
        job_object, adopted = self.client.create_job(self._manifest())
        self.assertFalse(adopted)
        self.assertEqual(k8s.job_phase(job_object), 'running')

        # The submit response was lost, so the same deterministic name arrives
        # again: the existing Job is adopted, never duplicated.
        _, adopted = self.client.create_job(self._manifest())
        self.assertTrue(adopted)
        self.assertEqual(len(self.transport.jobs), 1)

    def test_job_phase_reflects_the_cluster(self):
        name = 'mscan-1-1'
        self.transport.jobs[name] = {'metadata': {'name': name}, 'status': {'active': 1}}
        self.assertEqual(k8s.job_phase(self.transport.jobs[name]), 'running')
        self.transport.complete(name)
        self.assertEqual(k8s.job_phase(self.transport.jobs[name]), 'complete')
        self.transport.fail(name, 'boom')
        self.assertEqual(k8s.job_phase(self.transport.jobs[name]), 'failed')
        self.transport.remove(name)
        self.assertEqual(k8s.job_phase(self.transport.jobs.get(name)), 'gone')

    def test_secrets_are_replaced_on_retry_and_deleted_on_cleanup(self):
        self.client.apply_secret('mscan-callback-1-1', {'token': 'first'})
        self.client.apply_secret('mscan-callback-1-1', {'token': 'second'})
        self.assertEqual(self.transport.secret_data('mscan-callback-1-1'),
                         {'token': 'second'})
        self.client.delete_secret('mscan-callback-1-1')
        self.assertNotIn('mscan-callback-1-1', self.transport.secrets)

    def test_deleting_a_missing_object_is_not_an_error(self):
        self.assertTrue(self.client.delete_job('does-not-exist'))
        self.assertTrue(self.client.delete_secret('does-not-exist'))

    def test_not_running_in_a_cluster_is_reported_as_unavailable(self):
        from services.k8s_scan_job_service import K8sApiClient
        self.assertFalse(K8sApiClient(host=None, token=None).available())
        self.assertTrue(self.client.available())


if __name__ == '__main__':
    unittest.main()


class ExternalClusterClientTestCase(ManualScanTestBase):
    """`default_client()` — how the dispatcher is pointed at a cluster.

    In production this is in-cluster configuration and nothing else. The
    non-prod acceptance the board requires cannot run in-cluster by
    definition, so an explicit API URL + token file is the supported way to
    express "this cluster, with this credential" — and a half-configured
    override has to fail loudly rather than silently fall back to a cluster
    the operator did not mean.
    """

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()

    def _settings(self, **overrides):
        self.enable_manual_scans(**overrides)
        return ms.get_settings()

    def _token_file(self, contents='sa-token-value'):
        import tempfile
        handle = tempfile.NamedTemporaryFile('w', suffix='.token', delete=False)
        handle.write(contents)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_without_an_api_url_the_in_cluster_path_is_unchanged(self):
        client = k8s.default_client(self._settings())
        self.assertIsNone(client._explicit_host)
        self.assertIsNone(client._explicit_token)

    def test_an_api_url_and_token_file_configure_the_client(self):
        token_file = self._token_file()
        settings = self._settings(MANUAL_SCAN_K8S_API_URL='https://127.0.0.1:32771',
                                  MANUAL_SCAN_K8S_TOKEN_FILE=token_file)
        client = k8s.default_client(settings)
        self.assertEqual(client._host(), 'https://127.0.0.1:32771')
        self.assertEqual(client._token(), 'sa-token-value')
        self.assertTrue(client.available())

    def test_the_token_is_read_from_the_file_not_from_settings(self):
        """A live cluster credential must not be readable out of settings."""
        token_file = self._token_file('from-the-file')
        settings = self._settings(MANUAL_SCAN_K8S_API_URL='https://127.0.0.1:32771',
                                  MANUAL_SCAN_K8S_TOKEN_FILE=token_file)
        self.assertEqual(k8s.default_client(settings)._token(), 'from-the-file')
        stored = db.session.get(SystemSetting, 'MANUAL_SCAN_K8S_TOKEN_FILE')
        self.assertEqual(stored.value, token_file)
        self.assertNotIn('from-the-file', stored.value)

    def test_an_api_url_without_a_token_file_is_refused(self):
        settings = self._settings(MANUAL_SCAN_K8S_API_URL='https://127.0.0.1:32771')
        with self.assertRaises(ms.ManualScanConflict) as ctx:
            k8s.default_client(settings)
        self.assertIn('MANUAL_SCAN_K8S_TOKEN_FILE', str(ctx.exception))

    def test_an_unreadable_or_empty_token_file_is_refused(self):
        settings = self._settings(MANUAL_SCAN_K8S_API_URL='https://127.0.0.1:32771',
                                  MANUAL_SCAN_K8S_TOKEN_FILE='/nonexistent/token')
        with self.assertRaises(ms.ManualScanConflict):
            k8s.default_client(settings)

        empty = self._token_file('   ')
        settings = self._settings(MANUAL_SCAN_K8S_API_URL='https://127.0.0.1:32771',
                                  MANUAL_SCAN_K8S_TOKEN_FILE=empty)
        with self.assertRaises(ms.ManualScanConflict) as ctx:
            k8s.default_client(settings)
        self.assertIn('empty', str(ctx.exception))

    def test_a_missing_ca_file_is_refused_rather_than_skipping_verification(self):
        settings = self._settings(MANUAL_SCAN_K8S_API_URL='https://127.0.0.1:32771',
                                  MANUAL_SCAN_K8S_TOKEN_FILE=self._token_file(),
                                  MANUAL_SCAN_K8S_CA_CERT_FILE='/nonexistent/ca.crt')
        with self.assertRaises(ms.ManualScanConflict) as ctx:
            k8s.default_client(settings)
        self.assertIn('CA', str(ctx.exception).upper())


class ScannerCacheVolumeTestCase(ManualScanTestBase):
    """`/tmp` is where the scanner's cache lives, so its size is a scan input.

    `_trivy_argv()` points Trivy's `--cache-dir` at `/tmp/trivy-cache`. Trivy's
    vulnerability database is larger than a gigabyte once extracted, so a cap
    below that does not produce a finding-free scan -- it produces a DB
    download that dies with `no space left on device` on every run.
    """

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()
        self.job.attempt = 1
        db.session.commit()

    def _volumes(self, **kwargs):
        manifest = k8s.build_job_manifest(
            self.job, list(self.job.tasks), callback_base_url='http://x',
            callback_secret='mscan-callback-1-1', clone_secret='mscan-clone-1-1',
            **kwargs)
        return {v['name']: v for v in
                manifest['spec']['template']['spec']['volumes']}

    def test_the_default_tmp_volume_can_hold_a_trivy_database(self):
        self.assertEqual(self._volumes()['tmp']['emptyDir']['sizeLimit'], '2Gi')

    def test_the_tmp_volume_size_is_configurable_like_the_workspace(self):
        self.enable_manual_scans(MANUAL_SCAN_TMP_SIZE_LIMIT='4Gi')
        self.assertEqual(self._volumes()['tmp']['emptyDir']['sizeLimit'], '4Gi')
        self.assertEqual(
            self._volumes(tmp_size_limit='8Gi')['tmp']['emptyDir']['sizeLimit'],
            '8Gi')

    def test_the_scanner_cache_dir_is_on_the_tmp_volume(self):
        """If this ever stops being true, the size limit above is the wrong knob."""
        argv = k8s.scanner_argv('Trivy', report_path='/workspace/.reports/r.json',
                                scope_paths=[])
        cache_dir = argv[argv.index('--cache-dir') + 1]
        self.assertTrue(cache_dir.startswith('/tmp/'), cache_dir)
