"""SEC-03: the app knows it is behind a proxy (ProxyFix), and nothing else reads the raw headers.

Production sits behind Traefik (TLS ends there; one trusted hop). Without
ProxyFix the app saw http and the proxy's address: url_for(_external=True) built
http:// OIDC redirect URIs, and request.is_secure was False, so Flask-WTF's
strict Referer check never ran. The rate limiter and the audit log parsed the
FIRST X-Forwarded-For element themselves, which is whatever the client sent
whenever no proxy overwrote it.

ProxyFix is off unless PROXY_FIX_X_FOR / PROXY_FIX_X_PROTO say how many hops to
trust; both readers now use request.remote_addr.
"""
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

TOKEN = 'sec03-token'
ON = {'PROXY_FIX_X_FOR': '1', 'PROXY_FIX_X_PROTO': '1'}
TRIVY_ONE = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()


def _build_app(env, csrf=False):
    pg_support.reset_schema()
    clean = {k: v for k, v in os.environ.items() if k not in ('PROXY_FIX_X_FOR', 'PROXY_FIX_X_PROTO')}
    clean.update(env)
    clean['API_KEY'] = TOKEN
    with patch.dict(os.environ, clean, clear=True):
        from app import create_app
        app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = csrf

    def probe():
        from flask import jsonify, request, url_for
        from flask_wtf.csrf import generate_csrf
        from services.rate_limiter import get_client_ip
        from utils.audit import _client_ip
        return jsonify(scheme=request.scheme, is_secure=request.is_secure, remote_addr=request.remote_addr,
                       external=url_for('auth.callback', _external=True), client_ip=get_client_ip(),
                       audit_ip=_client_ip(), csrf=generate_csrf())
    app.add_url_rule('/__sec03_probe', 'sec03_probe', probe)
    with app.app_context():
        from models import User, db
        from models.native import NativeProduct
        db.create_all()
        admin = User(id='admin_sec03', name='Admin SEC03', email='admin_sec03@test.com')
        admin.role = 'admin'
        db.session.add_all([admin, NativeProduct(name='contoso')])
        db.session.commit()
        from services.api_token_service import generate_api_token
        _, app.config['SEC03_IMPORT_TOKEN'] = generate_api_token('sec03-import', scopes='import', all_projects=True)
        db.session.remove()
    return app


class ProxyOnTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = _build_app(ON)
        cls.client = cls.app.test_client()

    def _probe(self, headers):
        return self.client.get('/__sec03_probe', headers=headers,
                               environ_base={'REMOTE_ADDR': '10.0.0.5'}).get_json()

    def test_forwarded_proto_makes_external_urls_https(self):
        body = self._probe({'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '203.0.113.7'})
        self.assertEqual(body['scheme'], 'https')
        self.assertTrue(body['is_secure'])
        self.assertTrue(body['external'].startswith('https://'), body['external'])

    def test_client_address_comes_from_the_one_trusted_hop(self):
        body = self._probe({'X-Forwarded-For': '203.0.113.7'})
        self.assertEqual((body['remote_addr'], body['client_ip'], body['audit_ip']),
                         ('203.0.113.7', '203.0.113.7', '203.0.113.7'))

    def test_an_entry_the_client_adds_on_the_left_is_not_trusted(self):
        body = self._probe({'X-Forwarded-For': '198.51.100.66, 203.0.113.7'})
        self.assertEqual((body['remote_addr'], body['client_ip'], body['audit_ip']),
                         ('203.0.113.7', '203.0.113.7', '203.0.113.7'))

    def test_logout_sends_an_https_post_logout_redirect_uri(self):
        self.app.config['KEYCLOAK_LOGOUT_URL'] = 'https://kc.example/logout'
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_sec03'
            sess['_fresh'] = True
            sess['id_token'] = 'id-token-sec03'
        res = self.client.post('/auth/logout', headers={'X-Forwarded-Proto': 'https'})
        self.assertIn(res.status_code, (301, 302, 303))
        self.assertIn('post_logout_redirect_uri=https%3A%2F%2F', res.headers['Location'])


class ProxyOffByDefaultTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = _build_app({})
        cls.client = cls.app.test_client()

    def test_forwarded_headers_are_ignored_without_configuration(self):
        body = self.client.get('/__sec03_probe', environ_base={'REMOTE_ADDR': '10.0.0.5'}, headers={
            'X-Forwarded-For': '198.51.100.66', 'X-Real-IP': '198.51.100.67', 'X-Forwarded-Proto': 'https'}).get_json()
        self.assertEqual(body['scheme'], 'http')
        self.assertFalse(body['is_secure'])
        self.assertTrue(body['external'].startswith('http://'))
        # The client cannot choose its rate-limit key or its audit address.
        self.assertEqual((body['remote_addr'], body['client_ip'], body['audit_ip']),
                         ('10.0.0.5', '10.0.0.5', '10.0.0.5'))


class HopConfigTest(unittest.TestCase):

    def test_invalid_values_leave_proxyfix_off(self):
        from app import _proxy_hops
        for raw in ('abc', '-1', '1.5'):
            with self.subTest(raw=raw), patch.dict(os.environ, {'PROXY_FIX_X_FOR': raw}), \
                    self.assertLogs('app', level='WARNING'):
                self.assertEqual(_proxy_hops('PROXY_FIX_X_FOR'), 0)
        with patch.dict(os.environ, {'PROXY_FIX_X_FOR': '2'}):
            self.assertEqual(_proxy_hops('PROXY_FIX_X_FOR'), 2)
        env = {k: v for k, v in os.environ.items() if k != 'PROXY_FIX_X_FOR'}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(_proxy_hops('PROXY_FIX_X_FOR'), 0)


class StrictCsrfBehindHttpsTest(unittest.TestCase):
    """is_secure turns on Flask-WTF's same-origin Referer check; machine endpoints stay exempt."""

    @classmethod
    def setUpClass(cls):
        cls.app = _build_app(ON, csrf=True)
        cls.client = cls.app.test_client()

    HTTPS = {'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '203.0.113.7'}

    def _login_and_token(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_sec03'
            sess['_fresh'] = True
        return self.client.get('/__sec03_probe', headers=self.HTTPS).get_json()['csrf']

    def test_a_form_post_without_referer_is_refused(self):
        token = self._login_and_token()
        res = self.client.post('/auth/logout', data={'csrf_token': token}, headers=self.HTTPS)
        self.assertEqual(res.status_code, 400)

    def test_a_same_origin_form_post_passes(self):
        token = self._login_and_token()
        res = self.client.post('/auth/logout', data={'csrf_token': token},
                               headers=dict(self.HTTPS, Referer='https://localhost/findings'))
        self.assertIn(res.status_code, (301, 302, 303))

    def test_v3_import_without_referer_still_succeeds(self):
        res = self.client.post('/api/v3/import-scan/', content_type='multipart/form-data', headers=dict(
            self.HTTPS, Authorization=f"Token {self.app.config['SEC03_IMPORT_TOKEN']}"), data={
            'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
            'scan_type': 'Trivy Scan', 'test_title': 'Trivy', 'service': 'svc', 'close_old_findings': 'true',
            'scan_scope': 'vuln,secret', 'file': (io.BytesIO(TRIVY_ONE), 'trivy.json')})
        self.assertEqual(res.status_code, 201, res.get_data(as_text=True)[:300])

    def test_v2_import_without_referer_still_succeeds(self):
        res = self.client.post('/api/v2/import-scan/', content_type='multipart/form-data', headers=dict(
            self.HTTPS, Authorization=f"Token {self.app.config['SEC03_IMPORT_TOKEN']}"), data={
            'product_type_name': 'contoso', 'product_name': 'contoso-v2-sec03', 'engagement_name': 'Tag Release',
            'scan_type': 'Trivy Scan', 'test_title': 'Trivy', 'service': 'svc',
            'file': (io.BytesIO(TRIVY_ONE), 'trivy.json')})
        self.assertEqual(res.status_code, 201, res.get_data(as_text=True)[:300])

    def test_manual_scan_callback_without_referer_reaches_its_own_check(self):
        # No job exists: the endpoint's own credential check answers (401), not the CSRF layer (400).
        res = self.client.post('/api/manual-scans/1/tasks/1/reports', headers=dict(
            self.HTTPS, Authorization='Bearer not-a-job-credential'), data={'report_kind': 'trivy', 'attempt': '1'})
        self.assertNotEqual(res.status_code, 400, res.get_data(as_text=True)[:300])
        self.assertNotIn('referrer', res.get_data(as_text=True).lower())


if __name__ == '__main__':
    unittest.main()
