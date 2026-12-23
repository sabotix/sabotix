"""API-KEY-NONASCII: a non-ASCII API key header is a 401 counted by the auth-failure limiter, never a 500, and a
non-ASCII configured API_KEY does not break an ordinary token. The ASCII legacy key keeps working and is still logged."""
import unittest

from app import create_app
from models import db
from services import api_token_service, rate_limiter
from services.settings_service import SettingsService

LEGACY = 'legacy-secret-12345'
NON_ASCII = 'kéy-über-çok'   # latin-1 range: what a WSGI header can carry


class NonAsciiApiKeyTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()
        db.create_all()
        SettingsService().set('API_KEY', LEGACY)
        api_token_service._RECORD_LEGACY_USE = False
        rate_limiter._local_auth_failure_storage.reset()

    def tearDown(self):
        api_token_service._RECORD_LEGACY_USE = False
        rate_limiter._local_auth_failure_storage.reset()
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _calls(self):
        return [
            ('v1', lambda h: self.client.get('/api/v1/products', headers=h)),
            ('v2', lambda h: self.client.get('/api/v2/products/', headers=h)),
            ('v3', lambda h: self.client.post('/api/v3/import-scan/', headers=h)),
        ]

    def test_resolve_returns_none_for_a_non_ascii_token(self):
        self.assertIsNone(api_token_service.resolve_api_token(NON_ASCII))

    def test_non_ascii_x_api_key_is_401_on_v1_v2_and_v3(self):
        for name, call in self._calls():
            with self.subTest(api=name):
                self.assertEqual(call({'X-API-Key': NON_ASCII}).status_code, 401)

    def test_non_ascii_authorization_is_401_on_v1_v2_and_v3(self):
        for name, call in self._calls():
            with self.subTest(api=name):
                self.assertEqual(call({'Authorization': f'Bearer {NON_ASCII}'}).status_code, 401)

    def test_non_ascii_failures_are_counted_by_the_limiter(self):
        limit = rate_limiter.AUTH_FAILURE_LIMIT_PER_MINUTE
        for i in range(limit):
            res = self.client.get('/api/v2/products/', headers={'X-API-Key': NON_ASCII})
            self.assertEqual(res.status_code, 401, f'attempt {i + 1}')
        res = self.client.get('/api/v2/products/', headers={'X-API-Key': NON_ASCII})
        self.assertEqual(res.status_code, 429)
        res = self.client.get('/api/v1/products', headers={'X-API-Key': NON_ASCII})
        self.assertEqual(res.status_code, 429)

    def test_a_non_ascii_configured_key_does_not_break_an_ordinary_token(self):
        SettingsService().set('API_KEY', NON_ASCII)
        _, raw = api_token_service.generate_api_token('ci', scopes='read', all_projects=True)
        for name, call in self._calls()[:2]:
            with self.subTest(api=name):
                self.assertEqual(call({'X-API-Key': raw}).status_code, 200)
        self.assertEqual(self.client.get('/api/v2/products/', headers={'X-API-Key': 'wrong'}).status_code, 401)

    def test_the_ascii_legacy_key_still_authenticates_and_is_logged(self):
        with self.assertLogs('services.api_token_service', level='WARNING') as logs:
            res = self.client.get('/api/v2/products/', headers={'X-API-Key': LEGACY})
        self.assertEqual(res.status_code, 200)
        self.assertTrue(any('shared API_KEY' in line for line in logs.output))

    def test_the_legacy_use_audit_row_is_still_written(self):
        from models.dashboard import AuditLog
        api_token_service._RECORD_LEGACY_USE = True
        api_token_service._legacy_use.update(count=0, since=None, last_row=None)
        self.assertEqual(self.client.get('/api/v2/products/', headers={'X-API-Key': LEGACY}).status_code, 200)
        rows = db.session.query(AuditLog).filter(AuditLog.action == api_token_service.LEGACY_USE_AUDIT_ACTION).all()
        self.assertEqual(len(rows), 1)


if __name__ == '__main__':
    unittest.main()
