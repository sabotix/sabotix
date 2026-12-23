
import unittest
import sys
import os

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app

class TestConfigRoutes(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False  # Disable CSRF for testing
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()

    def tearDown(self):
        self.app_context.pop()

    def test_ownership_route_access(self):
        """Test that the ownership route connects without 500"""
        # Note: This route requires login, so we expect a redirect (302) or 200 if we mocked login.
        # For this quick verification, we just want to ensure it DOES NOT raise an ImportError (500).
        # Since we are not authenticated, it should redirect to login.
        response = self.client.get('/config/ownership')
        self.assertIn(response.status_code, [200, 302]) 
        if response.status_code == 302:
             self.assertIn('auth/login', response.location)

if __name__ == '__main__':
    unittest.main()
