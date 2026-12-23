
import unittest
from unittest.mock import MagicMock, patch
from flask import Flask, json
import sys
import os

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


from app import create_app
from models import User, db
from tests import pg_support
from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs


class TestSMTPDebug(unittest.TestCase):
    @patch.dict(os.environ, {
        'MAIL_SERVER': 'localhost',
        'MAIL_PORT': '1025',
        'MAIL_USERNAME': 'test',
        'MAIL_PASSWORD': 'test'
    })
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()

        # The app is already pointed at this worker's PostgreSQL schema by the
        # shared test configuration; overriding the URI here would only put the
        # mail tests on a different database than everything else.
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()


    @patch('smtplib.SMTP')
    def test_smtp_connection_success(self, mock_smtp):
        """Test the SMTP connection endpoint with real login and mocked SMTP."""
        
        # Create a user in the db
        user = User(id='1', name='Admin User', email='admin@example.com')
        user.role = 'admin'
        db.session.add(user)
        db.session.commit()

        # Login via session
        with self.client.session_transaction() as sess:
            sess['_user_id'] = '1'
            sess['_fresh'] = True

        # Configure mock SMTP
        mock_server = MagicMock()
        mock_smtp.return_value = mock_server
        
        # Payload
        payload = {
            'MAIL_SERVER': 'smtp.test.com',
            'MAIL_PORT': 587,
            'MAIL_USERNAME': 'user',
            'MAIL_PASSWORD': 'password',
            'MAIL_USE_TLS': 'true'
        }

        response = self.client.post('/config/test/smtp', 
                                   data=json.dumps(payload),
                                   content_type='application/json')

        print(f"\nResponse Status: {response.status_code}")
        print(f"Response Data: {response.get_json()}")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['success'])
        
        mock_smtp.assert_called()

    @patch('smtplib.SMTP')
    def test_smtp_connection_failure(self, mock_smtp):
        """Test the SMTP connection endpoint with mocked failure and real login."""
        
        # Create a user in the db
        user = User(id='1', name='Admin User', email='admin@example.com')
        user.role = 'admin'
        # Create a user in the db
        user = User(id='1', name='Admin User', email='admin@example.com')
        user.role = 'admin'
        db.session.add(user)
        db.session.commit()

        # Login via session
        with self.client.session_transaction() as sess:
            sess['_user_id'] = '1'
            sess['_fresh'] = True

        # Configure mock SMTP failure. SEC-11: the exception's text is for the log, never the answer.
        mock_smtp.side_effect = Exception(f"Connection timed out {FAKE_SECRET}")
        
        payload = {
            'MAIL_SERVER': 'smtp.test.com',
            'MAIL_PORT': 587,
            'MAIL_USERNAME': 'user',
            'MAIL_PASSWORD': 'password',
            'MAIL_USE_TLS': 'true'
        }

        with captured_logs() as logs:
            response = self.client.post('/config/test/smtp',
                                        data=json.dumps(payload),
                                        content_type='application/json')

        self.assertEqual(response.status_code, 200)
        json_resp = response.get_json()
        self.assertFalse(json_resp['success'])
        # The kind of failure and a reference; the text (and anything it carries) only in the log, under it.
        assert_hidden(self, json_resp['message'], logs, contains='The SMTP server')
        self.assertNotIn('Connection timed out', json_resp['message'])


if __name__ == '__main__':
    unittest.main()
