"""OSS-01 P4h: the runner namespace (`MANUAL_SCAN_NAMESPACE`) has no default.

An installation names the namespace that carries its runner manifests. Until it does:

* `ManualScanSettings.namespace` is empty and nothing stands in for it, neither a code literal, nor the migration 108
  seed, nor the pod's own namespace file, nor `default`;
* the readiness check reports the namespace as blocked with a fixed sentence and does not probe the cluster;
* the dispatcher refuses before any Kubernetes call and the client itself refuses to build a request path;
* an explicit value keeps working exactly as before.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.dashboard import SystemSetting
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from services.scan_readiness_service import check_readiness
from tests.manual_scan_test_utils import ManualScanTestBase

# The namespace name this guard is about, built from parts so that this file does not carry it.
OLD_LITERAL = 'devops' + '-dev'
REPO_ROOT = Path(__file__).resolve().parent.parent


class _Service:
    """The one method ManualScanSettings reads settings through."""

    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


def _settings(**values):
    return ms.ManualScanSettings(service=_Service(values))


def _row(result, key):
    return next(row for row in result['checks'] if row['key'] == key)


class NamespaceSettingTestCase(unittest.TestCase):

    def test_an_explicit_value_wins(self):
        settings = _settings(MANUAL_SCAN_NAMESPACE='  scan-runner ')
        self.assertEqual(settings.namespace, 'scan-runner')
        self.assertTrue(settings.namespace_configured)

    def test_unset_and_empty_mean_no_namespace(self):
        for values in ({}, {'MANUAL_SCAN_NAMESPACE': ''}, {'MANUAL_SCAN_NAMESPACE': '   '},
                       {'MANUAL_SCAN_NAMESPACE': None}):
            settings = _settings(**values)
            self.assertEqual(settings.namespace, '', values)
            self.assertFalse(settings.namespace_configured, values)

    def test_the_pod_namespace_file_never_stands_in_for_the_setting(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'namespace').write_text('the-pods-own-namespace\n')
            with patch.object(k8s, 'SERVICE_ACCOUNT_DIR', directory):
                self.assertEqual(_settings().namespace, '')
                client = k8s.default_client(_settings())
                with self.assertRaises(k8s.K8sError):
                    client.namespace()

    def test_the_old_code_default_is_gone_from_the_code(self):
        for relative in ('services/manual_scan_service.py', 'services/migration_service.py',
                         'services/k8s_scan_job_service.py', 'services/scan_readiness_service.py',
                         'services/scan_runner_service.py', 'services/scanner_updater_status.py',
                         'routes/manual_scans.py', 'routes/config.py'):
            self.assertNotIn(OLD_LITERAL, (REPO_ROOT / relative).read_text(), relative)


class ClientRefusesWithoutANamespaceTestCase(unittest.TestCase):
    """No path with an empty namespace is ever built, so nothing reaches the transport."""

    def setUp(self):
        self.transport = Mock()
        # A pod-namespace file that would have been picked up by the old fallback.
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        Path(self.directory.name, 'namespace').write_text('the-pods-own-namespace\n')
        patcher = patch.object(k8s, 'SERVICE_ACCOUNT_DIR', self.directory.name)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = k8s.K8sApiClient(namespace=_settings().namespace, transport=self.transport)

    def test_every_call_refuses_before_the_transport(self):
        manifest = {'metadata': {'name': 'mscan-1-1', 'namespace': ''}}
        calls = (
            lambda: self.client.apply_secret('s', {'k': 'v'}),
            lambda: self.client.apply_secret('s', {'k': 'v'}, namespace=''),
            lambda: self.client.apply_config_map('c', {'k': 'v'}),
            lambda: self.client.delete_secret('s'),
            lambda: self.client.delete_config_map('c'),
            lambda: self.client.create_job(manifest),
            lambda: self.client.get_job('mscan-1-1'),
            lambda: self.client.get_cronjob('scanner-data-updater'),
            lambda: self.client.delete_job('mscan-1-1'),
            lambda: self.client.list_jobs(label_selector='a=b'),
            lambda: self.client.list_job_pods(1, 1, namespace=''),
            lambda: self.client.pod_logs('pod', 'container', namespace=''),
        )
        for call in calls:
            with self.assertRaises(k8s.K8sError):
                call()
        self.transport.request.assert_not_called()

    def test_an_explicit_namespace_still_reaches_the_cluster(self):
        self.transport.request.return_value = (200, {'items': []})
        client = k8s.K8sApiClient(namespace='scan-runner', transport=self.transport)
        self.assertEqual(client.list_jobs(), [])
        method, path, _ = self.transport.request.call_args.args
        self.assertEqual((method, path), ('GET', '/apis/batch/v1/namespaces/scan-runner/jobs'))

    def test_a_call_may_still_name_the_namespace_of_its_own_job(self):
        self.transport.request.return_value = (200, {'items': []})
        self.client.list_jobs(namespace='scan-runner')
        self.assertEqual(self.transport.request.call_args.args[1], '/apis/batch/v1/namespaces/scan-runner/jobs')


class ReadinessAndDispatchTestCase(ManualScanTestBase):

    def test_migration_108_seeds_no_namespace_on_a_fresh_schema(self):
        self.assertIsNotNone(db.session.get(SystemSetting, 'MANUAL_SCAN_ENABLED'))
        self.assertIsNone(db.session.get(SystemSetting, 'MANUAL_SCAN_NAMESPACE'))
        self.assertEqual(db.session.query(SystemSetting).filter(SystemSetting.value == OLD_LITERAL).count(), 0)
        self.assertEqual(ms.ManualScanSettings(self.app.config['SETTINGS_SERVICE']).namespace, '')

    def test_readiness_blocks_with_a_fixed_reason_and_does_not_probe(self):
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='')
        transport = Mock()
        client = k8s.K8sApiClient(namespace='', transport=transport)
        result = check_readiness(db.session, settings=ms.get_settings(), client=client)
        row = _row(result, 'namespace')
        self.assertEqual(row['status'], 'blocked')
        self.assertIn('MANUAL_SCAN_NAMESPACE', row['detail'])
        self.assertTrue(row.get('remediation'))
        self.assertEqual(result['status'], 'blocked')
        self.assertEqual(_row(result, 'kubernetes')['status'], 'unknown')
        transport.request.assert_not_called()

    def test_readiness_is_ready_for_the_namespace_when_it_is_set(self):
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='scan-runner')
        transport = Mock()
        transport.request.return_value = (200, {'items': []})
        client = k8s.K8sApiClient(namespace='scan-runner', transport=transport)
        result = check_readiness(db.session, settings=ms.get_settings(), client=client)
        self.assertEqual(_row(result, 'namespace')['status'], 'ready')
        self.assertEqual(_row(result, 'kubernetes')['status'], 'ready')
        self.assertTrue(any('/namespaces/scan-runner/jobs' in call.args[1] for call in transport.request.call_args_list))

    def test_dispatch_refuses_before_any_kubernetes_call(self):
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='')
        job = self.enqueue()
        transport = Mock()
        client = k8s.K8sApiClient(namespace='', transport=transport)
        settings = ms.get_settings()

        result = runner.dispatch_job(db.session, job, settings=settings, k8s_client=client, base_url='http://dashboard.invalid')
        self.assertFalse(result['dispatched'])
        self.assertIn('namespace', result['reason'])
        self.assertEqual(runner.dispatch_pending_jobs(db.session, settings=settings, k8s_client=client,
                                                      base_url='http://dashboard.invalid'), [])
        transport.request.assert_not_called()
        db.session.refresh(job)
        self.assertEqual(job.status, ms.QUEUED)
        self.assertIsNone(job.k8s_submitted_at)

    def test_the_reconcile_of_a_job_without_a_namespace_degrades_to_an_api_error(self):
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='')
        job = self.enqueue()
        job.status = ms.RUNNING
        job.k8s_job_name = f'mscan-{job.id}-1'
        job.k8s_namespace = ''
        db.session.commit()
        transport = Mock()
        client = k8s.K8sApiClient(namespace='', transport=transport)
        outcome = runner.reconcile_job(db.session, job, settings=ms.get_settings(), client=client)
        self.assertEqual(outcome, 'api-error')
        transport.request.assert_not_called()

    def test_the_updater_status_is_not_configured_without_a_namespace(self):
        from services import scanner_updater_status as updater
        transport = Mock()
        client = k8s.K8sApiClient(namespace='', transport=transport)
        settings = _settings(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
        status = updater._read_status(settings, client=client, now=None)
        self.assertEqual(status['state'], updater.NOT_CONFIGURED)
        transport.request.assert_not_called()


if __name__ == '__main__':
    unittest.main()
