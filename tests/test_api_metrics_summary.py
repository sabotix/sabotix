"""MCON-05: /api/v1/metrics/summary answered 500 on every call.

It imported get_date_range from `services.helpers`, a module that does not
exist (the helper lives in `utils.helpers`). No test called the endpoint, so
nothing noticed. The numbers it returns are unchanged: get_global_stats over
the cached product list, the same figures as before the import broke.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User


class MetricsSummaryApiTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        admin = User(id="admin-api", name="Admin", email="admin@api.test"); admin.role = "admin"
        db.session.add(admin); db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id; sess['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def test_summary_answers(self):
        res = self.client.get('/api/v1/metrics/summary')
        self.assertEqual(res.status_code, 200, res.data[:300])
        body = res.get_json()
        for key in ('active', 'critical', 'high', 'medium', 'low', 'breaches'):
            self.assertIn(key, body)

    def test_summary_requires_authentication(self):
        self.assertEqual(self.app.test_client().get('/api/v1/metrics/summary').status_code, 401)


if __name__ == '__main__':
    unittest.main()
