"""
routes/auth.py's callback() -- post-login default redirect target.

Regression/feature: with no saved next_url, every role used to land on
dashboard.index (the org-wide Products dashboard) after login. Per request,
the 'user' role now lands on their personal "My Security" overview
(dashboard.developer_home, /home) instead -- admin/sec_admin/po keep the
org-wide Products dashboard, since they manage/oversee across products
rather than working their own assigned set. ('po' is being phased out
long-term in favor of per-product/project owner assignment, so it's
deliberately grouped with admin/sec_admin here rather than given its own
carve-out.)
"""
import os
import sys
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _fake_token(email, groups):
    return {
        'id_token': 'fake-id-token',
        'userinfo': {
            'sub': f'keycloak-{email}',
            'preferred_username': email.split('@')[0],
            'email': email,
            'groups': groups,
        },
    }

from tests import pg_support


# The Keycloak client is replaced as a whole (`routes.auth.oauth`), as in
# test_login_open_redirect.py, so these tests need neither KEYCLOAK_CLIENT_ID
# nor a .env and run everywhere, CI included. 2026-09-28, user: the client is
# mocked and the test runs everywhere (supersedes the 2026-09-20 skip).
class LoginRedirectByRoleTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.oauth = MagicMock()
        self.patcher = patch('routes.auth.oauth', self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _login_via_callback(self, email, groups):
        self.oauth.keycloak.authorize_access_token.return_value = _fake_token(email, groups)
        return self.client.get('/auth/callback')

    def test_plain_user_role_lands_on_my_security(self):
        resp = self._login_via_callback('regular.user@test.com', groups=[])
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/home', resp.headers['Location'])

    def test_admin_role_lands_on_products_dashboard(self):
        resp = self._login_via_callback('the.admin@test.com', groups=['/admin'])
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn('/home', resp.headers['Location'])

    def test_sec_admin_role_lands_on_products_dashboard(self):
        resp = self._login_via_callback('the.secadmin@test.com', groups=['/sec-admin'])
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn('/home', resp.headers['Location'])

    def test_po_role_lands_on_products_dashboard(self):
        """'po' is being phased out in favor of per-product/project owner
        assignment -- deliberately NOT given the same My Security default
        as 'user', to avoid building new behavior around a role on its way
        out."""
        resp = self._login_via_callback('the.po@test.com', groups=['/product-owner'])
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn('/home', resp.headers['Location'])

    def test_saved_next_url_still_wins_over_role_default(self):
        with self.client.session_transaction() as sess:
            sess['next_url'] = '/finding/42'
        resp = self._login_via_callback('regular.user@test.com', groups=[])
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/finding/42', resp.headers['Location'])


if __name__ == '__main__':
    unittest.main()
