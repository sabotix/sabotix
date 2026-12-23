import unittest
from app import create_app
from models import db, User
from services.rate_limiter import record_and_check_auth_failure

class TestRateLimitingAndCSRF(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = True  # Enable CSRF for testing
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        db.create_all()

        self.user = User(id="user1", name="Test User", email="user@test.com")
        self.user.role = "user"
        db.session.add(self.user)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login_session(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.user.id)
            sess['_fresh'] = True

    def test_health_endpoint_is_exempt(self):
        # Health check should return 200 regardless of request volume
        for _ in range(50):
            res = self.client.get('/health')
            self.assertEqual(res.status_code, 200)

    def test_auth_failure_rate_limit_guard(self):
        test_ip = "192.168.1.100"
        # Simulate 10 auth failures
        for i in range(10):
            allowed, _ = record_and_check_auth_failure(test_ip)
            self.assertTrue(allowed, f"Attempt {i+1} should be allowed")

        # 11th failure should be blocked
        allowed, msg = record_and_check_auth_failure(test_ip)
        self.assertFalse(allowed)
        self.assertIn("Too many failed authentication attempts", msg)

    def test_invalid_api_key_401_or_429(self):
        # Test bad API key attempts
        headers = {'X-API-Key': 'invalid-key-attempt'}
        for i in range(12):
            res = self.client.get('/api/v2/products/', headers=headers)
            self.assertIn(res.status_code, (401, 429))

if __name__ == '__main__':
    unittest.main()
