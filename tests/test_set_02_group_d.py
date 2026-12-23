"""SET-02 group D: Scans / Runner and the per-scanner container resources, on Settings → Scans (admin)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse, resource_key

DIGEST = 'sha256:' + 'b' * 64
RUNNER = 'scans|Runner'
RESOURCES = 'scans|Runner resources'
GROUP_D = {'MANUAL_SCAN_DISPATCH_MODE',   # RUNNER-01 part 1.3
           'MANUAL_SCAN_AGENT_IMAGE', 'MANUAL_SCAN_AGENT_IMAGE_DIGEST', 'MANUAL_SCAN_MAX_CONCURRENT_JOBS',
           'MANUAL_SCAN_QUEUE_LIMIT', 'MANUAL_SCAN_DEFAULT_BRANCH', 'MANUAL_SCAN_SERVICE_ACCOUNT',
           'MANUAL_SCAN_LOG_RETENTION_DAYS', 'MANUAL_SCAN_REPORT_RETENTION_DAYS',
           'MANUAL_SCAN_JOB_TIMEOUT_MINUTES', 'MANUAL_SCAN_LEASE_SECONDS', 'MANUAL_SCAN_MAX_ATTEMPTS',
           'MANUAL_SCAN_CALLBACK_GRACE_MINUTES', 'MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS',
           'MANUAL_SCAN_REPORT_MAX_BYTES', 'MANUAL_SCAN_TMP_SIZE_LIMIT', 'MANUAL_SCAN_WORKSPACE_SIZE_LIMIT',
           'MANUAL_SCAN_SEMGREP_RULES_VOLUME', 'MANUAL_SCAN_SCANNER_DB_VOLUME',   # AIR-04, AIR-06
           'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED',                              # PROD-02-F2-4
           'MANUAL_SCAN_FEED_CREDENTIAL_SECRET', 'MANUAL_SCAN_TRIVY_TIMEOUT',     # INT-09 part 6, INT-08 part 4
           'MANUAL_SCAN_BUILD_IMAGE', 'MANUAL_SCAN_BUILD_SIZE_LIMIT',             # manual scan 07-2
           'MANUAL_SCAN_IMAGE__ZAP', 'MANUAL_SCAN_IMAGE_DIGEST__ZAP',            # ZAP-IMAGE-UI-01
           'MANUAL_SCAN_PUBLIC_CLONE_ENABLED'}                                  # MS-PUBLIC-01


class GroupDRegistryTestCase(unittest.TestCase):

    def test_the_runner_group_and_the_resource_table_are_registered_whole_and_admin_only(self):
        runner = registry.specs_in(registry.RUNNER_PAGE)
        self.assertEqual({s.key for s in runner}, GROUP_D)
        resources = registry.specs_in(registry.RESOURCES_PAGE)
        # Manual scan 07-2: the build sandbox has a row of its own after the scanners.
        self.assertEqual(registry.RESOURCE_ROWS, registry.RUNNER_SCANNERS + ('Build Sandbox',))
        self.assertEqual(len(resources), len(registry.RESOURCE_ROWS) * 6)
        self.assertEqual({s.edit_role for s in runner + resources}, {'admin'})
        semgrep = registry.spec_for('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED')
        self.assertTrue(semgrep.confirm and semgrep.warning)

    def test_the_resource_rows_are_the_scanners_with_a_runner_adapter(self):
        from services.k8s_scan_job_service import SCANNER_ARGV_BUILDERS
        self.assertEqual(set(registry.RUNNER_SCANNERS), set(SCANNER_ARGV_BUILDERS))

    def test_the_agent_image_left_the_old_settings_page(self):
        from routes.config import SETTINGS_KEY_CATEGORY
        self.assertNotIn('MANUAL_SCAN_AGENT_IMAGE', SETTINGS_KEY_CATEGORY)

    def test_types(self):
        cases = {
            'MANUAL_SCAN_AGENT_IMAGE': (['registry.example:5000/secops/scan-runner:1.0.0',
                                         f'registry.example/scan-runner@{DIGEST}'],
                                        ['', 'has space:1', '-lead']),
            'MANUAL_SCAN_AGENT_IMAGE_DIGEST': (['', DIGEST, DIGEST.upper().replace('SHA256', 'sha256')],
                                               ['sha256:abc', 'md5:' + 'b' * 64]),
            'MANUAL_SCAN_DEFAULT_BRANCH': (['main', 'release/1.2', 'v1.0.0'],
                                           ['', 'a..b', 'feat x', 'a~1', 'x:y', 'end/', 'x.lock', '-x']),
            'MANUAL_SCAN_SERVICE_ACCOUNT': (['scan-runner', 'a'], ['Scan-Runner', '-x', 'x-', 'a_b', 'a' * 64]),
            'MANUAL_SCAN_TMP_SIZE_LIMIT': (['512Mi', '2Gi', '50Gi'], ['511Mi', '51Gi', '4GB', '-1', '1.5.0', '2G']),
            resource_key('Trivy', 'CPU_LIMIT'): (['2', '0.5', '500m', '8'], ['9', '8001m', 'x', '-1', '1.5.0']),
            resource_key('Trivy', 'MEMORY_LIMIT'): (['4Gi', '16Gi'], ['17Gi', '4GB', '1.5Gi']),
        }
        for key, (good, bad) in cases.items():
            spec = registry.spec_for(key)
            for value in good:
                with self.subTest(key=key, good=value):
                    parse(spec, value)
            for value in bad:
                with self.subTest(key=key, bad=value), self.assertRaises(SettingValueError):
                    parse(spec, value)

    def test_readers_take_their_defaults_from_the_registry(self):
        from services import k8s_scan_job_service as k8s
        from services.manual_scan_service import ManualScanSettings

        class Empty:
            def get(self, key, default=None):
                return default
        settings = ManualScanSettings(Empty())
        for attr, key in (('max_concurrent_jobs', 'MANUAL_SCAN_MAX_CONCURRENT_JOBS'),
                          ('queue_limit', 'MANUAL_SCAN_QUEUE_LIMIT'),
                          ('job_timeout_minutes', 'MANUAL_SCAN_JOB_TIMEOUT_MINUTES'),
                          ('callback_grace_minutes', 'MANUAL_SCAN_CALLBACK_GRACE_MINUTES'),
                          ('report_max_bytes', 'MANUAL_SCAN_REPORT_MAX_BYTES'),
                          ('retention_days', 'MANUAL_SCAN_REPORT_RETENTION_DAYS'),
                          ('max_attempts', 'MANUAL_SCAN_MAX_ATTEMPTS'),
                          ('lease_seconds', 'MANUAL_SCAN_LEASE_SECONDS'),
                          ('reconcile_interval_seconds', 'MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS')):
            with self.subTest(key):
                self.assertEqual(getattr(settings, attr), registry.default_of(key))
        self.assertEqual(k8s.DEFAULT_AGENT_IMAGE, registry.default_of('MANUAL_SCAN_AGENT_IMAGE'))
        self.assertEqual(k8s.DEFAULT_TMP_SIZE_LIMIT, registry.default_of('MANUAL_SCAN_TMP_SIZE_LIMIT'))
        self.assertEqual(k8s.DEFAULT_WORKSPACE_SIZE_LIMIT, registry.default_of('MANUAL_SCAN_WORKSPACE_SIZE_LIMIT'))
        self.assertEqual(k8s._scanner_resources('Trivy', settings),
                         {'requests': {'cpu': '200m', 'memory': '512Mi', 'ephemeral-storage': '1Gi'},
                          'limits': {'cpu': '2', 'memory': '4Gi', 'ephemeral-storage': '4Gi'}})

    def test_the_migration_seeds_write_the_registry_defaults(self):
        from pathlib import Path
        source = (Path(__file__).resolve().parent.parent / 'services/migration_service.py').read_text()
        for key in ('MANUAL_SCAN_MAX_CONCURRENT_JOBS', 'MANUAL_SCAN_QUEUE_LIMIT', 'MANUAL_SCAN_JOB_TIMEOUT_MINUTES',
                    'MANUAL_SCAN_CALLBACK_GRACE_MINUTES', 'MANUAL_SCAN_REPORT_MAX_BYTES',
                    'MANUAL_SCAN_REPORT_RETENTION_DAYS', 'MANUAL_SCAN_MAX_ATTEMPTS', 'MANUAL_SCAN_LEASE_SECONDS',
                    'MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS'):
            with self.subTest(key):
                self.assertIn(f"('{key}', '{registry.default_of(key)}',", source)


class GroupDSaveTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='d-admin', name='A', email='a@d.test'); self.admin.role = 'admin'
        self.sec = User(id='d-sec', name='S', email='s@d.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _save(self, group, user=None, **changes):
        page = registry.RUNNER_PAGE if group == RUNNER else registry.RESOURCES_PAGE
        data = {'group': group}
        for spec in registry.specs_in(page):
            value = registry.to_page(spec, registry.current(spec)[0])
            data[spec.key] = value
            data[f'original__{spec.key}'] = value
        data.update(changes)
        self._login(user or self.admin)
        return self.client.post('/config/settings/registry/save', data=data)

    def _row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    def _page(self, user=None):
        self._login(user or self.admin)
        resp = self.client.get('/config/settings/scans')
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode()

    # -- the agent image pair (user decision 2) ------------------------------

    def test_a_tag_without_a_digest_is_refused(self):
        self._save(RUNNER, MANUAL_SCAN_AGENT_IMAGE='registry.example/scan-runner:2.0')
        self.assertIsNone(self._row('MANUAL_SCAN_AGENT_IMAGE'))
        self.assertIn('The runner image must be pinned', self._page())

    def test_an_inline_digest_is_enough(self):
        image = f'registry.example/scan-runner@{DIGEST}'
        self._save(RUNNER, MANUAL_SCAN_AGENT_IMAGE=image)
        self.assertEqual(self._row('MANUAL_SCAN_AGENT_IMAGE'), image)

    def test_a_tag_and_its_digest_are_saved_together(self):
        self._save(RUNNER, MANUAL_SCAN_AGENT_IMAGE='registry.example/scan-runner:2.0',
                   MANUAL_SCAN_AGENT_IMAGE_DIGEST=DIGEST)
        self.assertEqual(self._row('MANUAL_SCAN_AGENT_IMAGE'), 'registry.example/scan-runner:2.0')
        self.assertEqual(self._row('MANUAL_SCAN_AGENT_IMAGE_DIGEST'), DIGEST)
        from services import k8s_scan_job_service as k8s
        from services import manual_scan_service as ms
        # image_ref() pins the repository to the digest (the tag is dropped): what the runner will execute.
        self.assertEqual(k8s.agent_image(ms.get_settings()), f'registry.example/scan-runner@{DIGEST}')
        # Removing the digest alone would leave a mutable tag: refused, both stay.
        self._save(RUNNER, MANUAL_SCAN_AGENT_IMAGE_DIGEST='')
        self.assertEqual(self._row('MANUAL_SCAN_AGENT_IMAGE_DIGEST'), DIGEST)

    def test_a_malformed_digest_is_refused(self):
        self._save(RUNNER, MANUAL_SCAN_AGENT_IMAGE_DIGEST='sha256:nothex')
        self.assertIsNone(self._row('MANUAL_SCAN_AGENT_IMAGE_DIGEST'))
        self.assertIn('Enter sha256: followed by 64 hexadecimal characters', self._page())

    # -- the build sandbox image (manual scan 07-2) -------------------------------

    def test_the_build_image_is_empty_or_pinned(self):
        self._save(RUNNER, MANUAL_SCAN_BUILD_IMAGE='registry.example/scan-build-sandbox:1.0')
        self.assertIsNone(self._row('MANUAL_SCAN_BUILD_IMAGE'))
        self.assertIn('The build sandbox image must be pinned', self._page())
        image = f'registry.example/scan-build-sandbox@{DIGEST}'
        self._save(RUNNER, MANUAL_SCAN_BUILD_IMAGE=image)
        self.assertEqual(self._row('MANUAL_SCAN_BUILD_IMAGE'), image)
        from services import manual_scan_service as ms
        self.assertEqual(ms.get_settings().build_image, image)
        self._save(RUNNER, MANUAL_SCAN_BUILD_IMAGE='')
        self.assertEqual(self._row('MANUAL_SCAN_BUILD_IMAGE') or '', '')

    # -- the ZAP image (ZAP-IMAGE-UI-01, 0.9.2.1) ---------------------------------

    ZAP = 'ghcr.io/zaproxy/zaproxy'

    def _audit_of(self, key):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='settings_update', target_id=key).all()

    def test_a_zap_tag_without_a_digest_is_refused(self):
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP=f'{self.ZAP}:2.16.1')
        self.assertIsNone(self._row('MANUAL_SCAN_IMAGE__ZAP'))
        self.assertEqual(self._audit_of('MANUAL_SCAN_IMAGE__ZAP'), [])
        self.assertIn('The ZAP image must be pinned', self._page())

    def test_a_pinned_zap_image_is_saved_and_audited_with_old_and_new_value(self):
        image = f'{self.ZAP}@{DIGEST}'
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP=image)
        self.assertEqual(self._row('MANUAL_SCAN_IMAGE__ZAP'), image)
        [row] = self._audit_of('MANUAL_SCAN_IMAGE__ZAP')
        self.assertIn('MANUAL_SCAN_IMAGE__ZAP:', row.detail)
        self.assertIn(f'\u2192 {image} (database)', row.detail)
        newer = f'{self.ZAP}@sha256:' + 'c' * 64
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP=newer)
        detail = self._audit_of('MANUAL_SCAN_IMAGE__ZAP')[-1].detail
        self.assertIn(f'{image} (database) \u2192 {newer} (database)', detail)

    def test_a_zap_tag_and_its_digest_are_saved_together_and_pinned_to_the_digest(self):
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP=f'{self.ZAP}:2.16.1', MANUAL_SCAN_IMAGE_DIGEST__ZAP=DIGEST)
        self.assertEqual(self._row('MANUAL_SCAN_IMAGE__ZAP'), f'{self.ZAP}:2.16.1')
        self.assertEqual(self._row('MANUAL_SCAN_IMAGE_DIGEST__ZAP'), DIGEST)
        from services import k8s_scan_job_service as k8s
        from services import manual_scan_service as ms
        self.assertEqual(k8s.zap_image(ms.get_settings()), f'{self.ZAP}@{DIGEST}')

    def test_an_empty_zap_image_is_allowed_and_means_platform_dast_off(self):
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP=f'{self.ZAP}@{DIGEST}')
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP='')
        self.assertEqual(self._row('MANUAL_SCAN_IMAGE__ZAP') or '', '')
        from services import dast_scan_service
        self.assertIsNotNone(dast_scan_service.not_running_reason())

    def test_a_security_admin_cannot_change_the_zap_image(self):
        self._save(RUNNER, self.sec, MANUAL_SCAN_IMAGE__ZAP=f'{self.ZAP}@{DIGEST}')
        self.assertIsNone(self._row('MANUAL_SCAN_IMAGE__ZAP'))
        self.assertEqual(self._audit_of('MANUAL_SCAN_IMAGE__ZAP'), [])

    def test_the_old_form_cannot_write_the_zap_image(self):
        self._login(self.admin)
        self.client.post('/config/settings/update', data={'MANUAL_SCAN_IMAGE__ZAP': f'{self.ZAP}@{DIGEST}',
                                                          'active_category': 'scans'})
        self.assertIsNone(self._row('MANUAL_SCAN_IMAGE__ZAP'))

    def test_the_gate_and_the_readiness_row_follow_the_saved_setting_at_once(self):
        """The DAST gate reads through SettingsService (database first, environment as the fallback) on every call: a
        saved image and ZAP among the scanners open it with no restart and no cached copy."""
        from services import dast_scan_service
        from services import manual_scan_service as ms
        from services.scan_readiness_service import _zap_image_check
        from services.settings_service import SettingsService
        image = f'{self.ZAP}@{DIGEST}'
        settings = ms.get_settings()
        self.assertIsNotNone(dast_scan_service.not_running_reason(settings))
        self.assertEqual(_zap_image_check(settings, dast=True)['status'], 'blocked')
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP=image)
        self.assertIsNotNone(dast_scan_service.not_running_reason(ms.get_settings()))      # ZAP not enabled yet
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,ZAP')
        self.assertIsNone(dast_scan_service.not_running_reason(ms.get_settings()))
        self.assertEqual(_zap_image_check(ms.get_settings(), dast=True)['status'], 'ready')
        self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP='')
        self.assertIsNotNone(dast_scan_service.not_running_reason(ms.get_settings()))
        self.assertEqual(_zap_image_check(ms.get_settings(), dast=True)['status'], 'blocked')

    def test_the_environment_still_feeds_the_zap_gate_when_there_is_no_row(self):
        from unittest import mock
        from services import dast_scan_service
        from services import manual_scan_service as ms
        from services.settings_service import SettingsService
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,ZAP')
        self.assertIsNotNone(dast_scan_service.not_running_reason(ms.get_settings()))
        with mock.patch.dict(os.environ, {'MANUAL_SCAN_IMAGE__ZAP': f'{self.ZAP}@{DIGEST}'}):
            self.assertIsNone(dast_scan_service.not_running_reason(ms.get_settings()))
            self._save(RUNNER, MANUAL_SCAN_IMAGE__ZAP='')       # the database row wins, even when empty
            self.assertIsNotNone(dast_scan_service.not_running_reason(ms.get_settings()))

    def test_the_build_sandbox_resources_have_their_own_row_and_defaults(self):
        from services import k8s_scan_job_service as k8s
        from services import manual_scan_service as ms
        self.assertEqual(k8s._scanner_resources('Build Sandbox', ms.get_settings()),
                         {'requests': {'cpu': '500m', 'memory': '1Gi', 'ephemeral-storage': '2Gi'},
                          'limits': {'cpu': '2', 'memory': '4Gi', 'ephemeral-storage': '8Gi'}})
        self._save(RESOURCES, MANUAL_SCAN_RESOURCES__BUILD_SANDBOX__MEMORY_LIMIT='6Gi')
        self.assertEqual(self._row('MANUAL_SCAN_RESOURCES__BUILD_SANDBOX__MEMORY_LIMIT'), '6Gi')
        self.assertEqual(k8s._scanner_resources('Build Sandbox', ms.get_settings())['limits']['memory'], '6Gi')
        self.assertIn('data-resource-scanner="Build Sandbox"', self._page())

    # -- runner values ----------------------------------------------------------

    def test_the_report_cap_may_not_exceed_the_import_limit(self):
        self._save(RUNNER, MANUAL_SCAN_REPORT_MAX_BYTES='512')          # MB; the import limit is 256 MB
        self.assertNotEqual(self._row('MANUAL_SCAN_REPORT_MAX_BYTES'), str(512 * 1024 * 1024))
        self.assertIn('Must be at most the largest report an import accepts (256 MB).', self._page())
        self._save(RUNNER, MANUAL_SCAN_REPORT_MAX_BYTES='128')
        self.assertEqual(self._row('MANUAL_SCAN_REPORT_MAX_BYTES'), str(128 * 1024 * 1024))

    def test_a_saved_limit_is_seen_by_the_next_dispatch(self):
        from services import manual_scan_service as ms
        self._save(RUNNER, MANUAL_SCAN_MAX_CONCURRENT_JOBS='7')
        self.assertEqual(ms.get_settings().max_concurrent_jobs, 7)

    def test_semgrep_registry_needs_the_confirmation_step(self):
        self._save(RUNNER, MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true')
        self.assertIsNone(self._row('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED'))
        self.assertIn('data-confirmation="MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED"', self._page())
        self._save(RUNNER, MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='true',
                   confirm__MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED='yes')
        self.assertEqual(self._row('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED'), 'true')

    def test_branch_and_service_account(self):
        self._save(RUNNER, MANUAL_SCAN_DEFAULT_BRANCH='release/2.x', MANUAL_SCAN_SERVICE_ACCOUNT='Bad_Name')
        self.assertEqual(self._row('MANUAL_SCAN_DEFAULT_BRANCH'), 'release/2.x')
        self.assertIsNone(self._row('MANUAL_SCAN_SERVICE_ACCOUNT'))

    def test_a_security_admin_cannot_change_the_runner(self):
        self._save(RUNNER, self.sec, MANUAL_SCAN_MAX_CONCURRENT_JOBS='9')
        self.assertNotEqual(self._row('MANUAL_SCAN_MAX_CONCURRENT_JOBS'), '9')

    def test_the_old_form_cannot_write_the_image(self):
        self._login(self.admin)
        self.client.post('/config/settings/update', data={'MANUAL_SCAN_AGENT_IMAGE': 'x:latest',
                                                          'active_category': 'scans'})
        self.assertIsNone(self._row('MANUAL_SCAN_AGENT_IMAGE'))

    # -- resources -----------------------------------------------------------------

    def test_one_cell_writes_one_row(self):
        key = resource_key('Semgrep', 'MEMORY_LIMIT')
        self._save(RESOURCES, **{key: '8Gi'})
        self.assertEqual(self._row(key), '8Gi')
        from services import k8s_scan_job_service as k8s
        from services import manual_scan_service as ms
        self.assertEqual(k8s._scanner_resources('Semgrep', ms.get_settings())['limits']['memory'], '8Gi')

    def test_a_request_above_its_limit_is_refused(self):
        request = resource_key('Trivy', 'CPU_REQUEST')
        self._save(RESOURCES, **{request: '3'})                      # the limit is 2
        self.assertIsNone(self._row(request))
        self.assertIn('The request may not exceed the limit.', self._page())
        limit = resource_key('Trivy', 'CPU_LIMIT')
        self._save(RESOURCES, **{request: '3', limit: '4'})
        self.assertEqual((self._row(request), self._row(limit)), ('3', '4'))

    def test_above_the_caps_is_refused(self):
        self._save(RESOURCES, **{resource_key('Syft', 'CPU_LIMIT'): '9',
                                 resource_key('Syft', 'MEMORY_LIMIT'): '32Gi',
                                 resource_key('Syft', 'STORAGE_LIMIT'): '4GB'})
        for field_name in ('CPU_LIMIT', 'MEMORY_LIMIT', 'STORAGE_LIMIT'):
            self.assertIsNone(self._row(resource_key('Syft', field_name)))

    def test_a_typed_key_name_is_not_a_setting(self):
        self._save(RESOURCES, MANUAL_SCAN_RESOURCES__FOO__CPU_LIMIT='1', MANUAL_SCAN_IMAGE__TRIVY='evil:latest')
        self.assertIsNone(self._row('MANUAL_SCAN_RESOURCES__FOO__CPU_LIMIT'))
        self.assertIsNone(self._row('MANUAL_SCAN_IMAGE__TRIVY'))

    def test_the_scans_tab_shows_the_three_sections(self):
        html = self._page()
        for group in ('scans|Import and stream identity', RUNNER, RESOURCES):
            self.assertIn(f'data-registry-group="{group}"', html)
        self.assertIn('data-resource-scanner="Dependency-Check"', html)
        self.assertIn(f'data-setting="{resource_key("Trivy Image", "CPU_LIMIT")}"', html)


if __name__ == '__main__':
    unittest.main()
