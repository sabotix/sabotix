"""
routes/developer.py — /developers (Developer Profiles list).

Regression: developer_list() called dojo_service.calculate_security_grade(dev)
but never assigned a local `dojo_service` variable in that function (unlike
the neighboring developer_profile() route, which does
`dojo_service = current_app.config['DOJO_SERVICE']` at the top) -- a bare
NameError on every request that reached that line, i.e. any time at least
one product had a technical contact assigned. No test ever exercised this
route, so it shipped and 500'd in production ("Developer Profiles tab
returns 500", reported live).
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _fake_products(product_id):
    return {
        'products': [
            {
                'info': {'id': product_id, 'name': 'Proj A', 'contacts': {'technical': 'Unassigned', 'manager': 'Unassigned'}},
                'stats': {'active': 5, 'critical': 1, 'high': 2, 'mitigated': 3, 'breaches': 1, 'total': 10, 'score': 42},
            },
        ]
    }

from tests import pg_support


class DeveloperListRouteTestCase(unittest.TestCase):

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

        from models import db, User
        self.db = db
        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def test_developer_list_renders_with_an_rbac_developer_assigned(self):
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        from models import User

        dev_user = User(id="dev-jane", name="Jane Doe", email="jane@test.com")
        dev_user.role = "user"
        self.db.session.add(dev_user)

        pt = NativeProduct(name="Type A")
        self.db.session.add(pt)
        self.db.session.flush()
        prod = NativeProject(name="Proj A", prod_type_id=pt.id)
        self.db.session.add(prod)
        self.db.session.flush()
        self.db.session.add(NativeProjectMember(product_id=prod.id, user_id=dev_user.id, access_level="developer"))
        self.db.session.commit()

        self._login()
        with patch('routes.developer.get_cached_products', return_value=_fake_products(prod.id)):
            resp = self.client.get('/developers')

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Jane Doe", resp.data)


if __name__ == '__main__':
    unittest.main()
