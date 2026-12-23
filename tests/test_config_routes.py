
import unittest
from unittest.mock import MagicMock, patch
import sys
import os
from flask import Flask

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from routes.config import config_bp

class TestConfigRoutes(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        import os
        self.app.secret_key = os.urandom(24)
        self.app.config['WTF_CSRF_ENABLED'] = False
        
        # Mock Login Manager
        from flask_login import LoginManager, UserMixin
        login_manager = LoginManager()
        login_manager.init_app(self.app)
        
        # Create a mock user class
        class MockUser(UserMixin):
            id = 1
            role = 'admin'
            is_authenticated = True
            is_active = True
            
        @login_manager.user_loader
        def load_user(user_id):
            return MockUser()
            
        self.app.register_blueprint(config_bp)
        
        # Register dummy dashboard for redirect targets
        from flask import Blueprint
        dashboard_bp = Blueprint('dashboard', __name__)
        @dashboard_bp.route('/')
        def index(): return "Dashboard"
        self.app.register_blueprint(dashboard_bp)
        
        self.client = self.app.test_client()

    def test_ownership_route_redirects_to_products(self):
        """
        Test that /config/ownership redirects to /config/products.
        """
        with self.client.session_transaction() as sess:
            sess['_user_id'] = '1'
            sess['_fresh'] = True
            
        response = self.client.get('/config/ownership')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/config/products', response.location)

    def test_update_ownership_route_redirects_to_products(self):
        """
        Test that /config/ownership/update redirects to /config/products.
        """
        with self.client.session_transaction() as sess:
            sess['_user_id'] = '1'
            sess['_fresh'] = True
            
        response = self.client.post('/config/ownership/update', data={'product_id': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertIn('/config/products', response.location)

if __name__ == '__main__':
    unittest.main()
