"""I18N-05 part 3: the remaining configuration pages render in English and Turkish, with stored values kept raw.

environments, API tokens, manual findings, package registries, job health, vulnerability intelligence, scan
coverage, product notifications, access management (project and product), scan streams, risk-acceptance approval,
project mappings and the changelog shell.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support


class RemainingConfigPagesTranslationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        from models.dashboard import ProjectMapping
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['SESSION_PROTECTION'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='i5c-admin', name='Admin', email='admin@i5c.test'); self.admin.role = 'admin'
        self.portfolio = NativeProduct(name='i5c-portfolio')
        db.session.add_all([self.admin, self.portfolio])
        db.session.flush()
        self.project = NativeProject(name='i5c-project', prod_type_id=self.portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        self.environment = NativeEnvironment(name='main', product_id=self.project.id, status='completed',
                                             source_code_management_uri='https://gitlab.example/g/p')
        db.session.add_all([self.environment,
                            ProjectMapping(product_name='i5c-project', gitlab_path='g/p',
                                           created_at=datetime(2026, 9, 27, tzinfo=timezone.utc))])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, path, locale):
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
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, (path, locale))
        return resp.get_data(as_text=True)

    def _pages(self):
        return (f'/config/products/{self.project.id}/environments', '/config/api-tokens',
                f'/config/environments/{self.environment.id}/findings', '/config/package-registries',
                '/config/job-health', '/config/vuln-intel', '/config/scan-coverage',
                f'/config/products/{self.project.id}/notifications', f'/config/products/{self.project.id}/access',
                f'/config/product-types/{self.portfolio.id}/access', '/config/scan-streams',
                f'/config/products/{self.project.id}/risk-approval', '/config', '/changelog')

    def test_every_page_renders_in_english_and_turkish(self):
        for path in self._pages():
            for locale in ('en', 'tr'):
                with self.subTest(path=path, locale=locale):
                    self._get(path, locale)

    def test_no_inline_confirm_is_left(self):
        for path in self._pages():
            with self.subTest(path):
                self.assertNotIn('return confirm(', self._get(path, 'tr'))

    def test_stored_values_stay_raw_and_english_keeps_its_words(self):
        environments = self._get(f'/config/products/{self.project.id}/environments', 'en')
        self.assertIn('Completed', environments)                              # the status chip, as before
        for value in ('ci_cd', 'pentest', 'active', 'completed', 'archived'):
            self.assertIn(f'<option value="{value}"', environments)
        mappings = self._get('/config', 'en')
        self.assertIn('Added Sep 27, 2026', mappings)                         # month name through ldate
        streams = self._get('/config/scan-streams', 'en')
        self.assertNotIn('gün', streams)                                       # no Turkish left in the source
        access = self._get(f'/config/products/{self.project.id}/access', 'tr')
        for value in ('viewer', 'developer', 'maintainer', 'owner'):
            self.assertIn(f'<option value="{value}"', access)


if __name__ == '__main__':
    unittest.main()
