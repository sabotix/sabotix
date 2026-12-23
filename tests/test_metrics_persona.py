from tests import pg_support
import os
import sys
import unittest
from datetime import datetime, date, timezone, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User, NativeProduct


class TestMetricsPersona(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="admin1", name="Admin User", email="admin@test.com")
        self.admin.role = "admin"
        self.sec_admin = User(id="secadmin1", name="Sec Admin", email="secadmin@test.com")
        self.sec_admin.role = "sec_admin"
        self.dev_user = User(id="dev1", name="Dev User", email="dev@test.com")
        self.dev_user.role = "user"
        db.session.add_all([self.admin, self.sec_admin, self.dev_user])

        self.product = NativeProduct(name="Test Product Persona")
        db.session.add(self.product)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login_as(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    # -- who sees which page (MCON-00 decision 9, MCON-05) --------------------

    def _status(self, user, path):
        self.login_as(user)
        return self.client.get(path)

    def test_everyone_sees_posture_and_flow(self):
        for user in (self.admin, self.sec_admin, self.dev_user):
            for path, title in (('/metrics/posture', b'Security Posture'), ('/metrics/flow', b'Security Flow')):
                res = self._status(user, path)
                self.assertEqual(res.status_code, 200, (user.role, path))
                self.assertIn(title, res.data)

    def test_operations_is_admin_and_sec_admin_only(self):
        self.assertEqual(self._status(self.admin, '/metrics/operations').status_code, 200)
        self.assertEqual(self._status(self.sec_admin, '/metrics/operations').status_code, 200)
        self.assertEqual(self._status(self.dev_user, '/metrics/operations').status_code, 403)

    def test_old_tabs_land_on_the_page_that_answers_their_question(self):
        admin_targets = {
            '/metrics': '/metrics/posture',
            '/metrics?tab=remediation': '/metrics/flow',
            '/metrics/executive': '/metrics/posture',
            '/metrics/program': '/metrics/posture',
            '/metrics/remediation/': '/metrics/flow',
            '/metrics/secops': '/metrics/operations',
            '/metrics/tools': '/metrics/operations',
        }
        for path, target in admin_targets.items():
            res = self._status(self.admin, path)
            self.assertEqual(res.status_code, 302, path)
            self.assertEqual(res.headers['Location'].split('?')[0], target, path)
        # Operations is not theirs, so the operational tabs send a developer to Posture.
        for path in ('/metrics/secops', '/metrics/tools'):
            res = self._status(self.dev_user, path)
            self.assertEqual(res.headers['Location'].split('?')[0], '/metrics/posture', path)

    def test_redirect_keeps_the_scope_and_drops_what_the_page_would_reject(self):
        res = self._status(self.admin, '/metrics/remediation?days=90&severity=high&product_id=7&environment_id=3&tab=x')
        location = res.headers['Location']
        for part in ('days=90', 'severity=High', 'product_id=7', 'environment_id=3'):
            self.assertIn(part, location)
        # `severity=All` was never a severity; an environment needs its project.
        location = self._status(self.admin, '/metrics/executive?severity=All&environment_id=3&days=30').headers['Location']
        self.assertEqual(location, '/metrics/posture')

    def test_sidebar_lists_three_pages_by_role(self):
        admin_page = self._status(self.admin, '/metrics/posture').data
        self.assertIn(b'Security posture', admin_page)
        self.assertIn(b'Security flow', admin_page)
        self.assertIn(b'href="/metrics/operations"', admin_page)
        for gone in (b'SecOps insights', b'Executive insights', b'Program health', b'Remediation SLA', b'Tool analytics'):
            self.assertNotIn(gone, admin_page)
        dev_page = self._status(self.dev_user, '/metrics/posture').data
        self.assertNotIn(b'metrics/operations', dev_page)

    def test_sidebar_carries_metrics_filters_only_between_metrics_pages(self):
        import re
        from models.native import NativeProject
        project = NativeProject(name="persona-api", prod_type_id=self.product.id)
        db.session.add(project); db.session.commit()
        page = self._status(self.admin, f'/metrics/flow?days=90&product_id={project.id}').data.decode()
        posture = re.search(r'href="(/metrics/posture[^"]*)"', page).group(1)
        self.assertIn(f'product_id={project.id}', posture)
        self.assertNotIn('days=', posture)   # Posture has no range
        flow = re.search(r'href="(/metrics/flow[^"]*)"', page).group(1)
        self.assertIn('days=90', flow)
        # A findings filter is not a metrics scope: `Critical,High` would be a 400 there.
        page = self._status(self.admin, '/findings?severity=Critical,High').data.decode()
        self.assertIn('href="/metrics/posture"', page)

if __name__ == '__main__':
    unittest.main()
