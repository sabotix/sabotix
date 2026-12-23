"""IAV-03 — POST /api/v3/import-scan/preflight/: resolve without writing."""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

TOKEN = 'v3-preflight-token'
TRIVY_ONE = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()


class APIv3PreflightTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add_all([NativeProduct(name='contoso'), NativeProduct(name='driftwood')])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _fields(self, **overrides):
        data = {'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'anomaly-engine',
                'close_old_findings': 'true', 'scan_scope': 'vuln,secret'}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def _post(self, url, data):
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})

    def _preflight(self, **overrides):
        return self._post('/api/v3/import-scan/preflight/', self._fields(**overrides))

    def _row_counts(self):
        from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest, NativeTestImport)
        self.db.session.expire_all()
        return tuple(self.db.session.query(m).count() for m in (
            NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest, NativeTestImport))

    def test_new_target_reports_what_would_be_created_and_writes_nothing(self):
        before = self._row_counts()
        resp = self._preflight()
        self.assertEqual(resp.status_code, 200, resp.get_json())
        body = resp.get_json()
        self.assertEqual(body['would_create'], {'project': True, 'environment': True, 'stream': True,
                                                'first_stream_in_environment': True,
                                                'first_stream_of_scan_type': True})
        self.assertEqual(body['scanner'], 'Trivy Scan')
        self.assertEqual(body['closing_capability'], 'closes')
        self.assertIsNone(body['project_id'])
        self.assertEqual(self._row_counts(), before)

    def test_existing_stream_is_found_with_its_open_findings(self):
        data = self._fields()
        data['file'] = (io.BytesIO(TRIVY_ONE), 'trivy.json')
        imported = self._post('/api/v3/import-scan/', data).get_json()
        before = self._row_counts()
        body = self._preflight(scan_type='trivyscan').get_json()
        self.assertEqual(body['would_create'], {'project': False, 'environment': False, 'stream': False,
                                                'first_stream_in_environment': False,
                                                'first_stream_of_scan_type': False})
        self.assertEqual(body['environment_id'], imported['environment_id'])
        self.assertEqual(body['stream']['existing']['open_findings'], 1)
        self.assertIsNotNone(body['stream']['existing']['last_import_at'])
        self.assertEqual(self._row_counts(), before)
        body = self._preflight(test_title='Trivy Container Scan (arm64)').get_json()
        self.assertEqual(body['would_create'], {'project': False, 'environment': False, 'stream': True,
                                                'first_stream_in_environment': False,
                                                'first_stream_of_scan_type': False})

    def test_same_refusals_as_the_import(self):
        self.assertEqual(self._preflight(product_name='nope').status_code, 422)
        self.assertEqual(self._preflight(engagement_name='x').status_code, 400)
        self.assertEqual(self._preflight(close_old_findings='1').status_code, 422)
        self.assertEqual(self._preflight(scan_type='SARIF', scan_scope=None).status_code, 422)
        self.assertEqual(self._preflight(scan_scope=None).status_code, 422)
        data = self._fields()
        data['file'] = (io.BytesIO(TRIVY_ONE), 'trivy.json')
        self._post('/api/v3/import-scan/', data)
        resp = self._preflight(product_name='driftwood')
        self.assertEqual(resp.status_code, 409)

    def test_preflight_requires_the_import_scope(self):
        resp = self.client.post('/api/v3/import-scan/preflight/', data=self._fields(),
                                content_type='multipart/form-data')
        self.assertEqual(resp.status_code, 401)


if __name__ == '__main__':
    unittest.main()
