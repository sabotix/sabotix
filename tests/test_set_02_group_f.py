"""SET-02 group F (application and security), 2026-09-30.

Two keys are policy the security team sets, so they are settings: the Scans tab's "Coverage policy" section. The
other four answered "who changes it?" with nobody: METRICS_MAX_DAYS and DEV_REPORT_MAX_ROWS are constants in their
readers, RATE_LIMIT_LOGIN, whose limiter was built and never applied, is gone, and RATE_LIMIT_AUTH_FAILURE becomes a
constant with SEC-12, which owns services/rate_limiter.py.
"""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse

ROOT = Path(__file__).resolve().parent.parent
GROUP = 'scans|Coverage policy'
NOT_SETTINGS = ('METRICS_MAX_DAYS', 'DEV_REPORT_MAX_ROWS', 'RATE_LIMIT_AUTH_FAILURE', 'RATE_LIMIT_LOGIN')


class GroupFRegistryTestCase(unittest.TestCase):

    def test_the_coverage_policy_is_registered_for_security_admins(self):
        specs = registry.specs_in(registry.COVERAGE_PAGE)
        self.assertEqual({s.key for s in specs}, {'COVERAGE_EXPECTED_CATEGORIES', 'COVERAGE_FRESHNESS_DAYS'})
        self.assertEqual({s.edit_role for s in specs}, {'security_config'})
        self.assertFalse(any(s.confirm for s in specs))

    def test_the_other_four_are_not_settings(self):
        for key in NOT_SETTINGS:
            with self.subTest(key):
                self.assertIsNone(registry.spec_for(key))
                for path in ('routes', 'services', 'utils', 'app.py'):
                    for source in ((ROOT / path).rglob('*.py') if (ROOT / path).is_dir() else [ROOT / path]):
                        self.assertNotIn(f"get('{key}'", source.read_text(), f'{source} reads {key}')

    def test_the_constants(self):
        from services import metrics_scope_service, report_service
        self.assertEqual(metrics_scope_service.DEFAULT_MAX_DAYS, 365)
        self.assertEqual(report_service.DEV_REPORT_MAX_ROWS, 100)
        auth = (ROOT / 'routes/auth.py').read_text()
        # The no-op limit built from RATE_LIMIT_LOGIN is gone; the sign-in limit is SEC-13's constant.
        self.assertNotIn('get_dynamic_limit', auth)
        self.assertNotIn('RATE_LIMIT_LOGIN', auth)
        self.assertIn('rate_limiter.LOGIN_LIMIT', auth)

    def test_expected_categories_are_a_multi_choice_over_coverages_categories(self):
        from services import coverage_service
        spec = registry.spec_for('COVERAGE_EXPECTED_CATEGORIES')
        self.assertEqual(list(spec.choices), coverage_service.CATEGORIES)
        self.assertEqual(parse(spec, 'SAST, SCA, Secrets'), 'SAST,SCA,Secrets')     # what the old test fixture wrote
        self.assertEqual(parse(spec, 'secrets,sca'), 'SCA,Secrets')
        for bad in ('', 'Container', ' , '):
            with self.subTest(bad), self.assertRaises(SettingValueError):
                parse(spec, bad)

    def test_freshness_bounds(self):
        spec = registry.spec_for('COVERAGE_FRESHNESS_DAYS')
        self.assertEqual(parse(spec, '14'), 14)
        for bad in ('0', '366', 'x', ''):
            with self.subTest(bad), self.assertRaises(SettingValueError):
                parse(spec, bad)

    def test_readers_take_their_defaults_from_the_registry(self):
        from services import coverage_service
        self.assertEqual(coverage_service.DEFAULT_FRESHNESS_DAYS, registry.default_of('COVERAGE_FRESHNESS_DAYS'))
        source = (ROOT / 'services/coverage_service.py').read_text()
        self.assertNotIn('"SCA,Secrets"', source)


class GroupFPageTestCase(unittest.TestCase):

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
        self.admin = User(id='f-admin', name='A', email='a@f.test'); self.admin.role = 'admin'
        self.sec = User(id='f-sec', name='S', email='s@f.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _set(self, **values):
        from services.settings_service import SettingsService
        for key, value in values.items():
            SettingsService().set(key, value)

    def _row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    def _save(self, user, **changes):
        from werkzeug.datastructures import MultiDict
        data = MultiDict([('group', GROUP)])
        for spec in registry.specs_in(registry.COVERAGE_PAGE):
            value = registry.to_page(spec, registry.current(spec)[0])
            data.add(f'original__{spec.key}', str(value))
            if spec.key in changes:
                continue
            if spec.type == 'multi':
                for item in [''] + str(value).split(','):
                    data.add(spec.key, item)
            else:
                data.add(spec.key, str(value))
        for key, value in changes.items():
            for item in (value if isinstance(value, list) else [value]):
                data.add(key, item)
        self._login(user)
        return self.client.post('/config/settings/registry/save', data=data)

    def test_a_security_admin_edits_the_policy_on_the_scans_tab(self):
        self._login(self.sec)
        html = self.client.get('/config/settings/scans').data.decode()
        self.assertIn(f'data-registry-group="{GROUP}"', html)
        self.assertNotRegex(html, re.compile(r'id="reg-COVERAGE_FRESHNESS_DAYS"[^>]*disabled'))
        self.assertIn('name="COVERAGE_EXPECTED_CATEGORIES" value="IaC"', html)
        self._save(self.sec, COVERAGE_EXPECTED_CATEGORIES=['', 'Secrets', 'SAST', 'SCA'], COVERAGE_FRESHNESS_DAYS='14')
        self.assertEqual(self._row('COVERAGE_EXPECTED_CATEGORIES'), 'SAST,SCA,Secrets')
        self.assertEqual(self._row('COVERAGE_FRESHNESS_DAYS'), '14')
        from services.coverage_service import get_expected_categories, get_freshness_threshold_days
        self.assertEqual(get_expected_categories(), ['SAST', 'SCA', 'Secrets'])
        self.assertEqual(get_freshness_threshold_days(), 14)

    def test_out_of_range_values_are_refused(self):
        self._save(self.sec, COVERAGE_EXPECTED_CATEGORIES=[''], COVERAGE_FRESHNESS_DAYS='400')
        self.assertIsNone(self._row('COVERAGE_EXPECTED_CATEGORIES'))
        self.assertIsNone(self._row('COVERAGE_FRESHNESS_DAYS'))

    def test_the_readers(self):
        from services.coverage_service import get_expected_categories, get_freshness_threshold_days
        self.assertEqual(get_expected_categories(), ['SCA', 'Secrets'])            # the default
        self.assertEqual(get_freshness_threshold_days(), 30)
        self._set(COVERAGE_EXPECTED_CATEGORIES='secrets, sast', COVERAGE_FRESHNESS_DAYS='7')
        self.assertEqual(get_expected_categories(), ['SAST', 'Secrets'])           # canonical names and order
        self.assertEqual(get_freshness_threshold_days(), 7)
        self._set(COVERAGE_EXPECTED_CATEGORIES='Container', COVERAGE_FRESHNESS_DAYS='0')
        self.assertEqual(get_expected_categories(), ['SCA', 'Secrets'])            # unreadable: the default
        self.assertEqual(get_freshness_threshold_days(), 30)

    def test_the_coverage_page_links_to_the_policy(self):
        self._login(self.sec)
        html = self.client.get('/config/scan-coverage').data.decode()
        self.assertRegex(html, r'href="/config/settings/scans#registry-scans-coverage-policy" data-coverage-policy-link')

    def test_a_stored_metrics_cap_changes_nothing(self):
        self._set(METRICS_MAX_DAYS='1000')
        self._login(self.admin)
        resp = self.client.get('/metrics/posture?days=400')
        self.assertEqual(resp.status_code, 400)                                    # the cap is still 365


if __name__ == '__main__':
    unittest.main()
