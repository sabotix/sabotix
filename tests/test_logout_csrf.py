"""Regression coverage for logout being a CSRF-protected POST action."""

import os
import unittest

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class LogoutCsrfTestCase(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)

        from models import User, db
        self.db = db
        self.user = User(id='logout-user', name='Logout User', email='logout@example.com')
        self.user.role = 'user'
        db.session.add(self.user)
        db.session.commit()
        with self.client.session_transaction() as session:
            session['_user_id'] = self.user.id
            session['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_logout_rejects_get_and_accepts_post(self):
        get_response = self.client.get('/auth/logout')
        self.assertEqual(get_response.status_code, 405)

        post_response = self.client.post('/auth/logout')
        self.assertEqual(post_response.status_code, 302)

    def test_navigation_renders_logout_as_post_form(self):
        response = self.client.get('/home')
        self.assertEqual(response.status_code, 200)
        body = response.data.decode()
        self.assertIn('method="POST" action="/auth/logout"', body)
        self.assertNotIn('href="/auth/logout"', body)


if __name__ == '__main__':
    unittest.main()
