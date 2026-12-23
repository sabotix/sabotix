"""
Security Tests for dd-dashboard

Tests all security fixes applied during the security audit:
- C3: Open redirect prevention
- C4: Hardcoded admin removal
- H1: Debug token logging removal (verified by code inspection)
- H2: XSS via Markup() prevention
- H3: Dev login returns 404 in production
- H4: SSRF URL validation
- H5: Note authorization
- M5: Variable ordering bug
- Security headers
- Session cookie flags
"""

import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ─── Standalone Unit Tests (no Flask app needed) ───

class TestOpenRedirectValidation(unittest.TestCase):
    """C3: Ensure next_url is validated as a relative path."""

    def _simulate_login_redirect(self, next_url):
        """Simulate the auth.py login logic for next_url handling."""
        from urllib.parse import urlparse
        parsed = urlparse(next_url)
        return not parsed.netloc and not parsed.scheme

    def test_relative_path_allowed(self):
        self.assertTrue(self._simulate_login_redirect('/dashboard'))

    def test_relative_path_with_query_allowed(self):
        self.assertTrue(self._simulate_login_redirect('/project/123?tab=findings'))

    def test_absolute_url_blocked(self):
        self.assertFalse(self._simulate_login_redirect('https://evil.com'))

    def test_protocol_relative_blocked(self):
        self.assertFalse(self._simulate_login_redirect('//evil.com'))

    def test_javascript_scheme_blocked(self):
        self.assertFalse(self._simulate_login_redirect('javascript:alert(1)'))

    def test_ftp_scheme_blocked(self):
        self.assertFalse(self._simulate_login_redirect('ftp://internal-server/data'))

    def test_empty_string_allowed(self):
        self.assertTrue(self._simulate_login_redirect(''))


class TestHardcodedAdminRemoval(unittest.TestCase):
    """C4: Ensure no hardcoded admin role assignment in User model."""

    def test_specific_user_not_auto_admin(self):
        from models.dashboard import User
        user = User('some-id', 'jane.admin', 'jane.admin@example.com')
        # After removing hardcoded backdoor, role should NOT be 'admin'
        self.assertNotEqual(user.role, 'admin')

    def test_regular_user_role_default(self):
        from models.dashboard import User
        user = User('id-123', 'test.user', 'test@example.com')
        # Column default 'user' only applies on DB commit; constructor yields None
        self.assertNotEqual(user.role, 'admin')


class TestSSRFUrlValidation(unittest.TestCase):
    """H4: Validate SSRF URL protection in config routes."""

    def setUp(self):
        from routes.config import _is_safe_url
        self.is_safe = _is_safe_url

    def test_valid_https_url(self):
        self.assertTrue(self.is_safe('https://gitlab.example.com'))

    def test_valid_http_url(self):
        self.assertTrue(self.is_safe('http://gitlab.example.com'))

    def test_cloud_metadata_blocked(self):
        self.assertFalse(self.is_safe('http://169.254.169.254/latest/meta-data/'))

    def test_localhost_blocked(self):
        self.assertFalse(self.is_safe('http://localhost:8080'))

    def test_127_blocked(self):
        self.assertFalse(self.is_safe('http://127.0.0.1:9200'))

    def test_private_10_blocked(self):
        self.assertFalse(self.is_safe('http://10.0.0.1/admin'))

    def test_private_192_blocked(self):
        self.assertFalse(self.is_safe('http://192.168.1.1/'))

    def test_private_172_blocked(self):
        self.assertFalse(self.is_safe('http://172.16.0.1/'))

    def test_ftp_scheme_blocked(self):
        self.assertFalse(self.is_safe('ftp://some-server.com'))

    def test_file_scheme_blocked(self):
        self.assertFalse(self.is_safe('file:///etc/passwd'))

    def test_empty_url(self):
        self.assertFalse(self.is_safe(''))

    def test_google_metadata_blocked(self):
        self.assertFalse(self.is_safe('http://metadata.google.internal/'))

    def test_ipv6_loopback_blocked(self):
        self.assertFalse(self.is_safe('http://[::1]:8080/'))


class TestXSSEscaping(unittest.TestCase):
    """H2: Verify Markup escaping with escape()."""

    def test_escape_removes_html_in_url(self):
        from markupsafe import escape
        malicious_url = "https://evil.com/' onclick='alert(1)"
        escaped = escape(malicious_url)
        self.assertNotIn("'", str(escaped))
        self.assertIn("&#39;", str(escaped))

    def test_escape_script_tag(self):
        from markupsafe import escape
        xss = "<script>alert('xss')</script>"
        escaped = escape(xss)
        self.assertNotIn("<script>", str(escaped))

    def test_normal_url_unchanged(self):
        from markupsafe import escape
        url = "https://gitlab.example.com/group/project/-/issues/42"
        escaped = escape(url)
        self.assertEqual(str(escaped), url)


# ─── Flask App Integration Tests ───

class FlaskAppTestBase(unittest.TestCase):
    """Base class with Flask app setup for integration tests."""

    def setUp(self):
        from flask import Flask
        from flask_login import LoginManager, UserMixin
        from routes.config import config_bp

        self.app = Flask(__name__)
        self.app.secret_key = 'test-secret-key-for-testing'
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        # The config routes' messages go through gettext (I18N-06), which needs Babel on the app; create_app
        # sets it up, this bare app has to as well. No locale selector: the English source text is what is checked.
        from flask_babel import Babel
        Babel(self.app)

        # Login manager
        login_manager = LoginManager()
        login_manager.init_app(self.app)

        class MockUser(UserMixin):
            id = '1'
            role = 'admin'
            email = 'admin@test.com'
            name = 'Admin'
            is_authenticated = True
            is_active = True

        self.MockUser = MockUser

        @login_manager.user_loader
        def load_user(user_id):
            return MockUser()

        self.app.register_blueprint(config_bp)

        # Dummy blueprints for redirect targets
        from flask import Blueprint
        dashboard_bp = Blueprint('dashboard', __name__)
        @dashboard_bp.route('/')
        def index(): return "Dashboard"
        self.app.register_blueprint(dashboard_bp)

        auth_bp = Blueprint('auth', __name__, url_prefix='/auth')
        @auth_bp.route('/login')
        def login(): return "Login"
        self.app.register_blueprint(auth_bp)

        # Mock settings service
        mock_settings = MagicMock()
        mock_settings.get.return_value = None
        mock_settings.get_list.return_value = []
        mock_settings.get_all.return_value = []
        self.app.config['SETTINGS_SERVICE'] = mock_settings

        self.client = self.app.test_client()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = '1'
            sess['_fresh'] = True


class TestSSRFEndpoints(FlaskAppTestBase):
    """H4: Test SSRF protection in test endpoints."""

    def test_keycloak_ssrf_blocked(self):
        self._login()
        response = self.client.post('/config/test/keycloak',
            json={'KEYCLOAK_URL': 'http://10.0.0.1', 'KEYCLOAK_REALM': 'test'},
            content_type='application/json')
        data = response.get_json()
        self.assertFalse(data['success'])
        self.assertIn('not allowed', data['message'])

    def test_keycloak_file_scheme_blocked(self):
        self._login()
        response = self.client.post('/config/test/keycloak',
            json={'KEYCLOAK_URL': 'file:///etc/passwd', 'KEYCLOAK_REALM': 'test'},
            content_type='application/json')
        data = response.get_json()
        self.assertFalse(data['success'])


class TestMaskedSecretPlaceholderSubstitution(FlaskAppTestBase):
    """Regression: settings.html masks stored secrets with 9 asterisks
    ('*********'), but test_smtp/test_ai_review only recognized
    an 8-asterisk placeholder ('********'). Clicking "Test Connection"
    without first re-typing or revealing the field sent the literal
    9-asterisk masked string as the real credential — e.g. AI Review's test
    button sent 'Bearer *********' to OpenRouter, which reported "Missing
    Authentication header" instead of the test actually validating the
    real stored key."""

    def test_ai_review_test_substitutes_real_key_for_masked_placeholder(self):
        self._login()
        self.app.config['SETTINGS_SERVICE'].get.side_effect = lambda key, *a, **kw: {
            'OPENAI_API_KEY': 'sk-real-key-123',
            'AI_REVIEW_MODEL': 'google/gemini-2.0-flash-001',
        }.get(key)

        with patch('requests.post') as mock_post:
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.json.return_value = {'choices': [{'message': {'content': 'ok'}}]}
            mock_post.return_value = mock_resp

            response = self.client.post('/config/test/ai-review',
                json={'OPENAI_API_KEY': '*********', 'AI_REVIEW_MODEL': 'google/gemini-2.0-flash-001'},
                content_type='application/json')

        self.assertTrue(response.get_json()['success'])
        sent_headers = mock_post.call_args.kwargs['headers']
        self.assertEqual(sent_headers['Authorization'], 'Bearer sk-real-key-123')

    def test_google_ai_studio_test_substitutes_real_key_for_masked_placeholder(self):
        self._login()
        self.app.config['SETTINGS_SERVICE'].get.side_effect = lambda key, *a, **kw: {
            'GOOGLE_AI_STUDIO_API_KEY': 'AIza-real-key-789',
            'GOOGLE_AI_STUDIO_MODEL': 'gemini-2.0-flash',
        }.get(key)

        with patch('requests.post') as mock_post:
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.json.return_value = {'candidates': [{'content': {'parts': [{'text': 'ok'}]}}]}
            mock_post.return_value = mock_resp

            response = self.client.post('/config/test/ai-review',
                json={'GOOGLE_AI_STUDIO_API_KEY': '*********', 'GOOGLE_AI_STUDIO_MODEL': 'gemini-2.0-flash'},
                content_type='application/json')

        self.assertTrue(response.get_json()['success'])
        # GOOGLE-KEY-LOG: the real key goes in Google's header; the URL (which a requests error names) has none.
        self.assertEqual(mock_post.call_args.kwargs['headers']['x-goog-api-key'], 'AIza-real-key-789')
        sent_url = mock_post.call_args.args[0]
        self.assertNotIn('AIza-real-key-789', sent_url)
        self.assertNotIn('key=', sent_url)

    @patch('smtplib.SMTP')
    def test_smtp_test_substitutes_real_password_for_masked_placeholder(self, mock_smtp):
        self._login()
        self.app.config['SETTINGS_SERVICE'].get.side_effect = lambda key, *a, **kw: {
            'MAIL_PASSWORD': 'real-smtp-password',
        }.get(key)
        mock_server = MagicMock()
        mock_smtp.return_value = mock_server

        response = self.client.post('/config/test/smtp',
            json={
                'MAIL_SERVER': 'smtp.example.com', 'MAIL_PORT': 587,
                'MAIL_USERNAME': 'user@example.com', 'MAIL_PASSWORD': '*********',
                'MAIL_USE_TLS': 'true',
            },
            content_type='application/json')

        self.assertTrue(response.get_json()['success'])
        mock_server.login.assert_called_once_with('user@example.com', 'real-smtp-password')


class TestDevLoginSecurity(unittest.TestCase):
    """H3: Dev login must 404 in non-debug mode."""

    def _create_app(self, debug=False):
        from app import create_app
        app = create_app()
        app.config['TESTING'] = True
        app.debug = debug
        return app

    def test_dev_login_returns_404_in_production(self):
        app = self._create_app(debug=False)
        client = app.test_client()
        response = client.get('/auth/dev_login')
        self.assertEqual(response.status_code, 404)

    def test_dev_login_works_in_debug(self):
        app = self._create_app(debug=True)
        client = app.test_client()
        response = client.get('/auth/dev_login')
        # Should redirect to dashboard (302) after login
        self.assertEqual(response.status_code, 302)


class TestSecurityHeaders(unittest.TestCase):
    """Verify security headers are set on all responses."""

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()

    def test_health_endpoint_has_security_headers(self):
        response = self.client.get('/health')
        self.assertEqual(response.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(response.headers.get('X-Frame-Options'), 'SAMEORIGIN')
        # SEC-01: `1; mode=block` is deprecated and an XS-leak itself; OWASP says 0.
        self.assertEqual(response.headers.get('X-XSS-Protection'), '0')
        self.assertEqual(response.headers.get('Referrer-Policy'), 'strict-origin-when-cross-origin')
        self.assertIn('geolocation=()', response.headers.get('Permissions-Policy', ''))


class TestSessionCookieConfig(unittest.TestCase):
    """Verify secure session cookie configuration."""

    def test_cookie_httponly_enabled(self):
        from app import create_app
        app = create_app()
        self.assertTrue(app.config.get('SESSION_COOKIE_HTTPONLY'))

    def test_cookie_samesite_lax(self):
        from app import create_app
        app = create_app()
        self.assertEqual(app.config.get('SESSION_COOKIE_SAMESITE'), 'Lax')


class TestNoteAuthorization(unittest.TestCase):
    """H5: Test note edit/delete authorization check."""

    def test_is_note_owner_admin_always_allowed(self):
        from routes.notes import _is_note_owner_or_admin
        mock_service = MagicMock()

        with patch('routes.notes.current_user') as mock_user:
            mock_user.role = 'admin'
            mock_user.email = 'admin@test.com'
            result = _is_note_owner_or_admin(mock_service, 1)
            self.assertTrue(result)

    def test_is_note_owner_non_owner_denied(self):
        from routes.notes import _is_note_owner_or_admin
        mock_service = MagicMock()
        mock_service.get_user_id_by_email.return_value = 10

        mock_note = MagicMock()
        mock_note.author_id = 99  # Different from user's ID
        mock_service.get_note_by_id.return_value = mock_note

        with patch('routes.notes.current_user') as mock_user:
            mock_user.role = 'user'
            mock_user.email = 'user@test.com'
            result = _is_note_owner_or_admin(mock_service, 1)
            self.assertFalse(result)

    def test_is_note_owner_owner_allowed(self):
        from routes.notes import _is_note_owner_or_admin
        mock_service = MagicMock()
        mock_service.get_user_id_by_email.return_value = 10

        mock_note = MagicMock()
        mock_note.author_id = 10  # Same as user's ID
        mock_service.get_note_by_id.return_value = mock_note

        with patch('routes.notes.current_user') as mock_user:
            mock_user.role = 'user'
            mock_user.email = 'user@test.com'
            result = _is_note_owner_or_admin(mock_service, 1)
            self.assertTrue(result)


class TestBulkActionVariableOrder(unittest.TestCase):
    """M5: Verify action is parsed before use in bulk_action."""

    def test_action_parsed_before_token_check(self):
        """Verify the variable ordering fix by inspecting source."""
        import inspect
        from routes.projects import bulk_action
        source = inspect.getsource(bulk_action)

        # Find the positions of key statements
        json_loads_pos = source.find('json.loads')
        action_assign_pos = source.find("action = request.form.get('action')")
        token_pos = source.find('token = get_gitlab_token()')

        # action assignment must come before the token fetch
        self.assertLess(action_assign_pos, token_pos,
                       "action must be assigned before the token is checked")
        # json.loads must also come before token fetch
        self.assertLess(json_loads_pos, token_pos,
                       "finding_ids parsing must come before token check")



if __name__ == '__main__':
    unittest.main()
