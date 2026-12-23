import unittest
from unittest.mock import MagicMock, patch
from flask import Flask, json
import os
import sys

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from models import db, User
from services.findings_service import FindingsService
from tests import pg_support


class TestFeaturesBatch2(unittest.TestCase):
    @patch.dict(os.environ, {
        'FLASK_SECRET_KEY': 'test-secret'
    })
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()
        
        # Setup Admin User
        self.admin = User(id='admin1', name='Admin', email='admin@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_security_grade_calculation(self):
        """Test the logic for letter grade calculation."""
        # F grade
        stats_f = {'critical': 6, 'breaches': 1}
        grade, css = FindingsService.calculate_security_grade(stats_f)
        self.assertEqual(grade, 'F')
        
        # A+ grade
        stats_ap = {'active': 0, 'critical': 0, 'high': 0, 'breaches': 0}
        grade, css = FindingsService.calculate_security_grade(stats_ap)
        self.assertEqual(grade, 'A+')
        
        # C grade
        stats_c = {'active': 10, 'critical': 1, 'high': 0, 'breaches': 0}
        grade, css = FindingsService.calculate_security_grade(stats_c)
        self.assertEqual(grade, 'F')

    def test_security_grade_respects_ui_saved_grading_enabled_value(self):
        """Regression: the settings UI's <select> for GRADING_ENABLED writes
        '1'/'0' (same convention as AI_REVIEW_ENABLED), not 'true'/'false' —
        only the migration seed uses 'True'. calculate_security_grade() used
        to only recognize the literal string 'true', so saving the Application
        settings page (for any reason) silently reset grading to disabled for
        every product from then on."""
        from models import SystemSetting

        setting = db.session.get(SystemSetting, 'GRADING_ENABLED')
        if not setting:
            setting = SystemSetting(key='GRADING_ENABLED')
            db.session.add(setting)
        setting.value = '1'
        db.session.commit()

        stats = {'active': 0, 'critical': 0, 'high': 0, 'breaches': 0}
        grade, css = FindingsService.calculate_security_grade(stats)
        self.assertEqual(grade, 'A+')

        setting.value = '0'
        db.session.commit()
        grade, css = FindingsService.calculate_security_grade(stats)
        self.assertEqual(grade, '—')

    @patch('services.findings_service.FindingsService.get_mttr_stats')
    def test_metrics_route_with_mttr(self, mock_mttr):
        """Test that metrics route includes MTTR data."""
        mock_mttr.return_value = {'global': 12.5, 'by_severity': {'Critical': 5.0}}
        
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin1'
            
        # Remediation became the Flow page (MCON-05); time to fix lives there.
        response = self.client.get('/metrics/flow')
        self.assertEqual(response.status_code, 200)








        self.assertIn(b'Time to fix', response.data)
        self.assertIn(b'12.5', response.data)

    def test_api_health_endpoint(self):
        """Test the unauthenticated API health check."""
        response = self.client.get('/api/v1/health')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertEqual(data['status'], 'healthy')

    @patch('routes.dashboard.get_cached_products')
    def test_api_products_auth(self, mock_cache):
        """Test API authentication (failure and success via API Key)."""
        mock_cache.return_value = {'products': []}
        
        # 1. Failure (No auth)
        response = self.client.get('/api/v1/products')
        self.assertEqual(response.status_code, 401)
        
        # 2. Success (API Key)
        with patch('services.settings_service.SettingsService.get', return_value='test-api-key'):
            response = self.client.get('/api/v1/products', headers={'X-API-Key': 'test-api-key'})
            self.assertEqual(response.status_code, 200)
            data = json.loads(response.data)
            self.assertEqual(data['count'], 0)

if __name__ == '__main__':
    unittest.main()
