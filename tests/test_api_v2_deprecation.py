"""IAV-04 — API v2 import is marked deprecated; admins see who still uses it."""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

TRIVY_ONE = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()


class V2DeprecationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ.pop('API_KEY', None)
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct
        from services.api_token_service import generate_api_token
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        self.token, self.raw = generate_api_token('gitlab-ci-legacy', scopes='import,read', all_projects=True)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _headers(self):
        return {'Authorization': f'Token {self.raw}'}

    def _v2(self, endpoint='reimport-scan'):
        data = {'product_type_name': 'contoso', 'product_name': 'legacy-project', 'engagement_name': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'svc',
                'file': (io.BytesIO(TRIVY_ONE), 'trivy.json')}
        return self.client.post(f'/api/v2/{endpoint}/', data=data, headers=self._headers(),
                                content_type='multipart/form-data')

    def test_v2_import_responses_carry_the_deprecation(self):
        for endpoint in ('reimport-scan', 'import-scan'):
            resp = self._v2(endpoint)
            self.assertEqual(resp.status_code, 201, resp.get_json())
            self.assertEqual(resp.headers.get('Deprecation'), 'true')
            self.assertIn('/api/v3/import-scan/', resp.headers.get('Link', ''))
            self.assertTrue(any('/api/v3/import-scan/' in w for w in resp.get_json()['warnings']))
        self.assertEqual(resp.get_json()['close_skip_reason'], 'not_reimport: the import endpoint never closes findings')

    def test_other_v2_endpoints_are_not_marked(self):
        resp = self.client.get('/api/v2/products/', headers=self._headers())
        self.assertNotIn('Deprecation', resp.headers)

    def test_usage_lists_the_token_still_on_v2(self):
        from services.api_token_service import v2_import_usage
        self._v2()
        self._v2()
        usage = v2_import_usage(days=30)
        self.assertEqual(len(usage), 1)
        self.assertEqual(usage[0]['token_name'], 'gitlab-ci-legacy')
        self.assertEqual(usage[0]['imports'], 2)
        self.assertEqual((usage[0]['last_project'], usage[0]['last_environment']), ('legacy-project', 'Tag Release'))

    def test_v3_imports_are_not_counted_as_v2(self):
        from services.api_token_service import v2_import_usage
        data = {'product_name': 'contoso', 'project_name': 'new-project', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'svc',
                'close_old_findings': 'true', 'scan_scope': 'vuln,secret',
                'file': (io.BytesIO(TRIVY_ONE), 'trivy.json')}
        resp = self.client.post('/api/v3/import-scan/', data=data, headers=self._headers(),
                                content_type='multipart/form-data')
        self.assertEqual(resp.status_code, 201, resp.get_json())
        self.assertNotIn('Deprecation', resp.headers)
        self.assertEqual(v2_import_usage(days=30), [])

    def test_admin_page_shows_the_usage(self):
        from models import User
        admin = User(id='sec', name='Sec', email='sec@test.com')
        admin.role = 'sec_admin'
        self.db.session.add(admin)
        self.db.session.commit()
        self._v2()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'sec'
            sess['_fresh'] = True
        body = self.client.get('/config/api-tokens').get_data(as_text=True)
        self.assertIn('Imports still using API v2', body)
        self.assertIn('gitlab-ci-legacy', body)


if __name__ == '__main__':
    unittest.main()
