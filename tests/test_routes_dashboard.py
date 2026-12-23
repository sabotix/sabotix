import os
import sys
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from app import create_app
from models import (
    db, User, NativeProduct, NativeProject, NativeEngagement, NativeEnvironment, NativeTest, NativeFinding
)
from services.findings_service import FindingsService
from services.migration_service import run_migrations

from tests import pg_support


class TestRoutesDashboardSearch(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        run_migrations(self.app)

        # Create authenticated user
        self.user = User(id="test-user-1", name="Test User", email="test@example.com")
        self.user.role = "admin"
        db.session.add(self.user)
        db.session.commit()

        # Clear cache before each test
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()

    def tearDown(self):
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        db.session.remove()
        self.ctx.pop()

    def test_search_api_empty_query(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.user.id
            sess['_fresh'] = True

        res = self.client.get('/api/search?q=')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json(), [])

        res_spaces = self.client.get('/api/search?q=   ')
        self.assertEqual(res_spaces.status_code, 200)
        self.assertEqual(res_spaces.get_json(), [])

    def test_search_api_mixed_results(self):
        # 0. Portfolio (NativeProduct)
        portfolio = NativeProduct(name="alpha-portfolio", description="Alpha Portfolio Suite")
        db.session.add(portfolio)
        db.session.commit()

        # 1. Project
        proj = NativeProject(name="alpha-service", description="Alpha project")
        db.session.add(proj)
        db.session.commit()

        # 2. Developer
        dev = User(id="dev-alpha", name="Alpha Developer", email="alpha.dev@example.com")
        dev.role = "developer"
        db.session.add(dev)
        db.session.commit()

        # 3. Environment, Test & Finding
        env = NativeEnvironment(product_id=proj.id, name="prod")
        db.session.add(env)
        db.session.commit()

        test = NativeTest(environment_id=env.id, title="SCA Scan")
        db.session.add(test)
        db.session.commit()

        finding = NativeFinding(
            test_id=test.id,
            title="SQL Injection in alpha module",
            cve="CVE-2024-5555",
            severity="High",
            component_name="alpha-lib"
        )
        db.session.add(finding)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.user.id
            sess['_fresh'] = True

        # Searching for finding ID
        res_finding = self.client.get(f'/api/search?q={finding.id}')
        self.assertEqual(res_finding.status_code, 200)
        items_finding = res_finding.get_json()
        finding_types = [item['type'] for item in items_finding]
        self.assertIn('finding', finding_types)
        finding_item = next(item for item in items_finding if item['type'] == 'finding')
        self.assertEqual(finding_item['id'], finding.id)
        self.assertEqual(finding_item['title'], finding.title)
        self.assertEqual(finding_item['severity'], "High")
        self.assertEqual(finding_item['component_name'], "alpha-lib")

        # Searching for finding CVE
        res_cve = self.client.get('/api/search?q=CVE-2024-5555')
        self.assertEqual(res_cve.status_code, 200)
        items_cve = res_cve.get_json()
        cve_types = [item['type'] for item in items_cve]
        self.assertIn('finding', cve_types)
        cve_item = next(item for item in items_cve if item['type'] == 'finding')
        self.assertEqual(cve_item['id'], finding.id)
        self.assertEqual(cve_item['title'], finding.title)

        # Searching for "alpha" -> matches portfolio + project + developer
        res_alpha = self.client.get('/api/search?q=alpha')
        self.assertEqual(res_alpha.status_code, 200)
        items_alpha = res_alpha.get_json()
        types_alpha = [item['type'] for item in items_alpha]
        self.assertIn('portfolio', types_alpha)
        self.assertIn('project', types_alpha)
        self.assertIn('developer', types_alpha)

        # Verify items structure
        port_item = next(item for item in items_alpha if item['type'] == 'portfolio')
        self.assertEqual(port_item['id'], portfolio.id)
        self.assertEqual(port_item['name'], "alpha-portfolio")

        proj_item = next(item for item in items_alpha if item['type'] == 'project')
        self.assertEqual(proj_item['id'], proj.id)
        self.assertEqual(proj_item['name'], "alpha-service")

        dev_item = next(item for item in items_alpha if item['type'] == 'developer')
        self.assertEqual(dev_item['id'], "dev-alpha")
        self.assertEqual(dev_item['name'], "Alpha Developer")
        self.assertEqual(dev_item['email'], "alpha.dev@example.com")

    def test_search_api_cache_hit(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.user.id
            sess['_fresh'] = True

        dojo_service = self.app.config['DOJO_SERVICE']

        with patch.object(dojo_service, 'search_product_portfolios', return_value=[{'id': 1, 'name': 'cached-port'}]) as mock_port, \
             patch.object(dojo_service, 'search_products', return_value=[{'id': 10, 'name': 'cached-proj', 'type': 'Unknown'}]) as mock_proj, \
             patch.object(dojo_service, 'search_developers', return_value=[{'id': 'u1', 'name': 'Cached Dev', 'email': 'c@test.com'}]) as mock_dev, \
             patch.object(dojo_service, 'search_finding_by_id', return_value=[]) as mock_find:

            # First request - cache miss
            res1 = self.client.get('/api/search?q=cachedquery')
            self.assertEqual(res1.status_code, 200)
            data1 = res1.get_json()
            # portfolio, project, developer and, last, the Components search row (GSEARCH-PKG-01)
            self.assertEqual(len(data1), 4)
            self.assertEqual(data1[-1]['type'], 'components_search')
            self.assertEqual(mock_port.call_count, 1)
            self.assertEqual(mock_proj.call_count, 1)
            self.assertEqual(mock_dev.call_count, 1)
            self.assertEqual(mock_find.call_count, 1)

            # Second request - cache hit
            res2 = self.client.get('/api/search?q=cachedquery')
            self.assertEqual(res2.status_code, 200)
            data2 = res2.get_json()
            self.assertEqual(data1, data2)
            # Service methods should NOT have been called a second time
            self.assertEqual(mock_port.call_count, 1)
            self.assertEqual(mock_proj.call_count, 1)
            self.assertEqual(mock_dev.call_count, 1)
            self.assertEqual(mock_find.call_count, 1)

    def test_search_api_cache_none_fallback(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.user.id
            sess['_fresh'] = True

        # Temporarily set CACHE to None
        orig_cache = self.app.config.get('CACHE')
        self.app.config['CACHE'] = None
        try:
            res = self.client.get('/api/search?q=test')
            self.assertEqual(res.status_code, 200)
            self.assertIsInstance(res.get_json(), list)
        finally:
            self.app.config['CACHE'] = orig_cache

    def test_search_api_hides_staff_results_from_regular_users(self):
        dev = User(id="private-dev", name="Private Developer", email="private.dev@example.com")
        dev.role = "user"
        regular = User(id="regular-user", name="Regular User", email="regular@example.com")
        regular.role = "user"
        db.session.add_all([dev, regular])
        db.session.commit()

        # Prime the shared cache with the privileged response first. The
        # regular-user request below must not receive this cached PII.
        with patch('flask_login.utils._get_user', return_value=self.user):
            admin_response = self.client.get('/api/search?q=Private')
        self.assertTrue(any(item['type'] == 'developer' for item in admin_response.get_json()))

        with patch('flask_login.utils._get_user', return_value=regular):
            res = self.client.get('/api/search?q=Private')
        self.assertEqual(res.status_code, 200)
        self.assertFalse(any(item['type'] == 'developer' for item in res.get_json()))
        self.assertNotIn(b'private.dev@example.com', res.data)

    def test_search_api_treats_like_wildcards_as_literals(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.user.id
            sess['_fresh'] = True

        percent = self.client.get('/api/search?q=%25')
        underscore = self.client.get('/api/search?q=_')

        self.assertEqual(percent.status_code, 200)
        self.assertEqual(percent.get_json(), [])
        self.assertEqual(underscore.status_code, 200)
        self.assertEqual(underscore.get_json(), [])


if __name__ == '__main__':
    unittest.main()
