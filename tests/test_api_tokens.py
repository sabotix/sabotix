import unittest
import hashlib
from datetime import datetime, timezone
from app import create_app
from models import db, User, ApiToken
from services.api_token_service import generate_api_token, resolve_api_token, revoke_api_token, token_has_scope

class TestApiTokenManagement(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        db.create_all()

        self.admin = User(id="admin1", name="Admin User", email="admin@test.com")
        self.admin.role = "admin"
        self.dev_user = User(id="dev1", name="Dev User", email="dev@test.com")
        self.dev_user.role = "user"
        db.session.add_all([self.admin, self.dev_user])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login_as(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def test_generate_and_resolve_token(self):
        token_obj, raw_token = generate_api_token("ci-gate-client", scopes="read,gate", created_by_email="admin@test.com", all_projects=True)
        self.assertTrue(raw_token.startswith("sec_live_"))
        self.assertNotEqual(token_obj.token_hash, raw_token)
        self.assertEqual(token_obj.token_hash, hashlib.sha256(raw_token.encode()).hexdigest())

        # Resolve token
        resolved = resolve_api_token(raw_token)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.id, token_obj.id)
        self.assertTrue(token_has_scope(resolved, "gate"))
        self.assertTrue(token_has_scope(resolved, "read"))
        self.assertFalse(token_has_scope(resolved, "import"))

    def test_revoked_token(self):
        token_obj, raw_token = generate_api_token("short-lived-client", scopes="read", all_projects=True)
        self.assertTrue(revoke_api_token(token_obj.id))

        # Resolution fails for revoked token
        resolved = resolve_api_token(raw_token)
        self.assertIsNone(resolved)

    def test_scope_enforcement_on_api_v2_gate(self):
        # Create token with only 'read' scope (no 'gate')
        _, read_only_raw = generate_api_token("read-only-bot", scopes="read", all_projects=True)

        res = self.client.get('/api/v2/gate/?product_id=1', headers={'X-API-Key': read_only_raw})
        self.assertEqual(res.status_code, 403)
        self.assertIn(b"Token missing required scope", res.data)

        # Create token with 'gate' scope
        _, gate_raw = generate_api_token("gate-bot", scopes="gate", all_projects=True)
        res_ok = self.client.get('/api/v2/gate/?product_id=1', headers={'X-API-Key': gate_raw})
        # Should proceed past auth (400 if product missing in DB or 200, but not 401/403)
        self.assertNotIn(res_ok.status_code, (401, 403))

    def test_legacy_api_key_fallback(self):
        # Set legacy API_KEY in settings service
        from services.settings_service import SettingsService
        SettingsService().set('API_KEY', 'legacy-test-key')

        # Test auth with legacy key
        res = self.client.get('/api/v2/products/', headers={'X-API-Key': 'legacy-test-key'})
        self.assertEqual(res.status_code, 200)

    def test_admin_ui_token_management(self):
        self.login_as(self.admin)

        # 1. Access token list page
        res = self.client.get('/config/api-tokens')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Create and manage per-client API tokens', res.data)

        # 2. Create token via admin route
        res_create = self.client.post('/config/api-tokens/create', data={
            'name': 'ui-created-token',
            'scopes': ['read', 'import'],
            'all_projects': '1',        # TOK-01: a token names its projects, or all of them
        }, follow_redirects=True)
        self.assertEqual(res_create.status_code, 200)
        self.assertIn(b'ui-created-token', res_create.data)
        self.assertIn(b'sec_live_', res_create.data)

        # Verify DB entry
        token_db = ApiToken.query.filter_by(name='ui-created-token').first()
        self.assertIsNotNone(token_db)
        self.assertEqual(token_db.scopes, 'read,import')

        # 3. Revoke token via admin route
        res_revoke = self.client.post(f'/config/api-tokens/{token_db.id}/revoke', follow_redirects=True)
        self.assertEqual(res_revoke.status_code, 200)
        self.assertIn(b'Revoked', res_revoke.data)

        token_db_after = db.session.get(ApiToken, token_db.id)
        self.assertFalse(token_db_after.is_active)

if __name__ == '__main__':
    unittest.main()
