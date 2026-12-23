"""I18N-06 part 6a: routes/config.py messages reach the person as gettext text, in the person's language.

The static check is tests/test_i18n_06_config_flash_marking.py; this file runs the routes whose message changed shape
(a plural, a date, a percent, the adoption texts that were written in Turkish) and the access pages whose wrapper
sentences sat as plain literals inside `{% with %}`. The Turkish catalogue fills in I18N-08, so a Turkish view still
shows the English msgid here; what the locale changes today is the date.
"""
import os
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support


class ConfigMessagesTranslationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        from models.native import NativeProduct, NativeProject
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['SESSION_PROTECTION'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='i6a-admin', name='Admin', email='admin@i6a.test'); self.admin.role = 'admin'
        self.users = [User(id=f'i6a-u{n}', name=f'User {n}', email=f'u{n}@i6a.test') for n in (1, 2, 3)]
        self.portfolio = NativeProduct(name='i6a-portfolio')
        db.session.add_all([self.admin, self.portfolio, *self.users])
        db.session.flush()
        self.project = NativeProject(name='i6a-project', prod_type_id=self.portfolio.id)
        db.session.add(self.project)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, locale):
        from models import User
        user = self.db.session.get(User, self.admin.id)
        user.locale = locale
        self.db.session.commit()
        # One app context spans the test, so Flask-Babel's locale sits on `g` from the first
        # request; without this every later request keeps its language.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _, message in sess.pop('_flashes', [])]

    def test_the_next_report_time_is_written_in_the_viewers_language(self):
        """OPS-02 S4: the time comes from the Mail settings (default Monday 05:00, Turkey time), no longer from the
        scheduler's in-memory job."""
        sunday_noon = datetime(2026, 10, 4, 9, 0, tzinfo=timezone.utc)
        for locale, expected in (('en', 'Mon, Oct 5, 05:00 +03'), ('tr', '5 Eki Pzt 05:00 +03')):
            with self.subTest(locale):
                self._login(locale)
                with patch('services.job_claim_service.utc_now', return_value=sunday_noon):
                    html = self.client.get('/config/settings/mail').get_data(as_text=True)
                self.assertIn(expected, html)

    def test_granting_access_counts_users_with_a_plural_form(self):
        self._login('en')
        for url in (f'/config/products/{self.project.id}/access/users',
                    f'/config/product-types/{self.portfolio.id}/access/users'):
            with self.subTest(url):
                self.client.post(url, data={'user_id': [self.users[0].id], 'access_level': 'viewer'})
                self.assertIn('User access granted.', self._flashes())
                self.client.post(url, data={'user_id': [u.id for u in self.users[1:]], 'access_level': 'viewer'})
                self.assertIn('Access granted to 2 users.', self._flashes())

    def test_a_percent_in_a_message_without_values_prints_once(self):
        self._login('en')
        html = self.client.post('/config/prioritization-engines', data={
            'action': 'create', 'name': 'i6a-engine', 'w_severity': '90'}).get_data(as_text=True)
        self.assertIn('Total sum of prioritization weights must equal 100%.', html)   # the page renders the flash
        self.assertNotIn('100%%', html)

    def test_the_adoption_failure_is_english_for_an_english_reader(self):
        from services.scan_stream_service import StreamKey
        self._login('en')
        with patch('services.scan_stream_service.adopt_scan_stream', side_effect=RuntimeError('boom')):
            self.client.post('/config/scan-streams/adopt', data={
                'source_token': StreamKey(1, 1, 'a', None, None).to_token(),
                'target_token': StreamKey(1, 1, 'b', None, None).to_token()})
        self.assertEqual(self._flashes(), ['The adoption could not be completed; no stream was moved.'])

    def test_the_adoption_result_counts_the_colliding_identities_with_a_plural_form(self):
        from services.scan_stream_service import StreamKey
        self._login('en')
        for count, expected in ((1, '1 finding identity is already active'), (3, '3 finding identities are already')):
            with self.subTest(count):
                result = SimpleNamespace(tests_moved=2, active_findings_moved=5, colliding_identities=count,
                                         audit_detail=lambda source, target: 'adopted')
                with patch('services.scan_stream_service.adopt_scan_stream', return_value=result):
                    self.client.post('/config/scan-streams/adopt', data={
                        'source_token': StreamKey(1, 1, 'a', None, None).to_token(),
                        'target_token': StreamKey(1, 1, 'b', None, None).to_token()})
                success, warning = self._flashes()
                self.assertIn('2 tests and 5 active findings moved. No finding was closed', success)
                self.assertTrue(warning.startswith(expected), warning)

    def test_the_registry_test_flash_is_translated_and_its_audit_row_stays_english(self):
        from models.dashboard import AuditLog
        from models.native import NativePackageRegistry
        self._login('en')
        with patch('services.package_registry_service._resolved_addresses_are_safe', return_value=True):
            self.client.post('/config/package-registries/save', data={
                'name': 'i6a-npm', 'ecosystem': 'npm', 'protocol': 'npm_registry', 'auth_type': 'none',
                'base_url': 'https://nexus.internal.example/repository/npm/', 'timeout_seconds': '10', 'enabled': '1'})
        self._flashes()
        profile_id = self.db.session.query(NativePackageRegistry.id).filter_by(name='i6a-npm').scalar()
        cases = ((SimpleNamespace(ok=True, latest_version='2.0.0'),
                  'Registry test succeeded for left-pad: newer version 2.0.0.', 'Test succeeded for left-pad; newer'),
                 (SimpleNamespace(ok=True, latest_version=None),
                  'Registry test succeeded for left-pad: no newer version.', 'Test succeeded for left-pad; no newer'),
                 (SimpleNamespace(ok=False, error='Could not connect to npm registry.', error_code='connection',
                                  correlation_id='abc123def456'),
                  'Registry test failed: Could not connect to npm registry. (reference abc123def456)',
                  'Test failed for left-pad; error_code=connection; Could not connect to npm registry. '
                  '(reference abc123def456)'))
        for result, flashed, audited in cases:
            with self.subTest(flashed):
                with patch('services.package_registry_service.check_registry_target', return_value=result):
                    self.client.post(f'/config/package-registries/{profile_id}/test',
                                     data={'package_name': 'left-pad', 'installed_version': '1.0.0'})
                self.assertEqual(self._flashes(), [flashed])
                detail = self.db.session.query(AuditLog.detail).order_by(AuditLog.id.desc()).limit(1).scalar()
                self.assertTrue(detail.startswith(audited), detail)

    def test_the_access_page_wrapper_sentences_render(self):
        project_page = f'/config/products/{self.project.id}/access'
        product_page = f'/config/product-types/{self.portfolio.id}/access'
        expected = {'en': {project_page: ('Back to Projects', 'Direct Project Members'),
                           product_page: ('Back to Product Details', 'Direct Product Members')},
                    'tr': {project_page: ('Projelere dön', 'Doğrudan proje üyeleri'),
                           product_page: ('Ürün ayrıntılarına dön', 'Doğrudan ürün üyeleri')}}
        for locale, pages in expected.items():
            self._login(locale)
            for path, texts in pages.items():
                with self.subTest(path=path, locale=locale):
                    html = self.client.get(path).get_data(as_text=True)
                    for text in texts:
                        self.assertIn(text, html)


if __name__ == '__main__':
    unittest.main()
