import io
import os
import sys
import unittest
from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("TESTING", "1")

from app import create_app
from models import db
from models.dashboard import User
from services.branding_service import (
    BrandingService,
    BrandingValidationError,
    MAX_LOGO_SIZE,
    MAX_FAVICON_SIZE,
)
from services.settings_service import SettingsService


def create_test_image(format='PNG', size=(32, 32), color='red') -> io.BytesIO:
    bio = io.BytesIO()
    img = Image.new('RGB', size, color=color)
    img.save(bio, format=format)
    bio.seek(0)
    bio.filename = f"test.{format.lower()}"
    return bio

from tests import pg_support
from tests import sql_counter


class TestBrandingService(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        BrandingService.invalidate_cache()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def test_default_site_name(self):
        settings_service = SettingsService()
        settings_service.set('SITE_NAME', '')
        BrandingService.invalidate_cache()
        self.assertEqual(BrandingService.get_site_name(), "Sabotix")

    def test_custom_site_name(self):
        settings_service = SettingsService()
        settings_service.set('SITE_NAME', 'Acme Corp Security Portal')
        BrandingService.invalidate_cache()
        self.assertEqual(BrandingService.get_site_name(), "Acme Corp Security Portal")

    def test_header_and_footer_markdown_and_sanitization(self):
        settings_service = SettingsService()
        
        # Test empty
        settings_service.set('HEADER_TEXT', '')
        settings_service.set('FOOTER_TEXT', '')
        BrandingService.invalidate_cache()
        self.assertIsNone(BrandingService.get_header_html())
        self.assertIsNone(BrandingService.get_footer_html())

        # Test markdown rendering with malicious script tag and event handler
        raw_header = "**Warning:** Scheduled downtime at midnight! <script>alert('xss')</script><img src=x onerror=alert('xss')>"
        settings_service.set('HEADER_TEXT', raw_header)
        BrandingService.invalidate_cache()
        
        html = str(BrandingService.get_header_html())
        self.assertIn("<strong>Warning:</strong>", html)
        self.assertIn("Scheduled downtime at midnight!", html)
        # Verify script tag and unsafe attributes are sanitized
        self.assertNotIn("<script>", html)
        self.assertNotIn("onerror", html)

        # Test footer markdown
        raw_footer = "Confidential - [Example Security](https://example.com)"
        settings_service.set('FOOTER_TEXT', raw_footer)
        BrandingService.invalidate_cache()

        footer_html = str(BrandingService.get_footer_html())
        self.assertIn("Confidential -", footer_html)
        self.assertIn('<a href="https://example.com"', footer_html)

    def test_logo_lifecycle_and_validation(self):
        # Empty file
        with self.assertRaises(BrandingValidationError):
            BrandingService.save_logo(None)

        empty_bio = io.BytesIO(b"")
        empty_bio.filename = "empty.png"
        with self.assertRaises(BrandingValidationError):
            BrandingService.save_logo(empty_bio)

        # Corrupted / invalid image
        bad_bio = io.BytesIO(b"This is not a real image file content")
        bad_bio.filename = "fake.png"
        with self.assertRaises(BrandingValidationError):
            BrandingService.save_logo(bad_bio)

        # Oversized file
        large_data = b"x" * (MAX_LOGO_SIZE + 1024)
        large_bio = io.BytesIO(large_data)
        large_bio.filename = "huge.png"
        with self.assertRaises(BrandingValidationError):
            BrandingService.save_logo(large_bio)

        # Valid image save
        valid_img = create_test_image(format='PNG', size=(100, 40), color='blue')
        mime = BrandingService.save_logo(valid_img)
        self.assertEqual(mime, "image/png")
        self.assertTrue(BrandingService.has_custom_logo())

        data, retrieved_mime = BrandingService.get_logo_data()
        self.assertIsNotNone(data)
        self.assertEqual(retrieved_mime, "image/png")

        # Reset logo
        BrandingService.reset_logo()
        self.assertFalse(BrandingService.has_custom_logo())
        no_data, no_mime = BrandingService.get_logo_data()
        self.assertIsNone(no_data)
        self.assertIsNone(no_mime)

    def test_logo_upload_derives_favicon_when_none_set(self):
        BrandingService.reset_logo()
        BrandingService.reset_favicon()
        self.assertFalse(BrandingService.has_custom_favicon())

        BrandingService.save_logo(create_test_image(size=(256, 256), color='blue'))

        self.assertTrue(BrandingService.has_custom_favicon())
        data, mime = BrandingService.get_favicon_data()
        self.assertEqual(mime, 'image/x-icon')
        with Image.open(io.BytesIO(data)) as ico:
            self.assertEqual(ico.format, 'ICO')
            self.assertIn((32, 32), ico.info.get('sizes', []))

    def test_logo_upload_never_overwrites_an_explicit_favicon(self):
        BrandingService.reset_logo()
        BrandingService.reset_favicon()
        BrandingService.save_favicon(create_test_image(size=(64, 64), color='red'))
        explicit_bytes, explicit_mime = BrandingService.get_favicon_data()

        BrandingService.save_logo(create_test_image(size=(256, 256), color='green'))

        self.assertEqual(BrandingService.get_favicon_data(), (explicit_bytes, explicit_mime))

    def test_generate_favicon_without_a_logo_is_rejected(self):
        BrandingService.reset_logo()
        BrandingService.reset_favicon()
        with self.assertRaises(BrandingValidationError):
            BrandingService.generate_favicon_from_logo()

    def test_favicon_lifecycle_and_validation(self):
        # Oversized file
        large_data = b"x" * (MAX_FAVICON_SIZE + 1024)
        large_bio = io.BytesIO(large_data)
        large_bio.filename = "huge.ico"
        with self.assertRaises(BrandingValidationError):
            BrandingService.save_favicon(large_bio)

        # Valid favicon save
        valid_favicon = create_test_image(format='PNG', size=(16, 16), color='green')
        mime = BrandingService.save_favicon(valid_favicon)
        self.assertEqual(mime, "image/png")
        self.assertTrue(BrandingService.has_custom_favicon())

        data, retrieved_mime = BrandingService.get_favicon_data()
        self.assertIsNotNone(data)
        self.assertEqual(retrieved_mime, "image/png")

        # Reset favicon
        BrandingService.reset_favicon()
        self.assertFalse(BrandingService.has_custom_favicon())
        no_data, no_mime = BrandingService.get_favicon_data()
        self.assertIsNone(no_data)
        self.assertIsNone(no_mime)


class TestBrandingContextReadsInOneQuery(unittest.TestCase):
    """get_branding_context() reads its six keys with one query; every value reads as it did key by key."""

    KEYS = ('SITE_NAME', 'HEADER_TEXT', 'FOOTER_TEXT', 'SITE_LOGO_MIME', 'FAVICON_MIME', 'DEFAULT_LOCALE')

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True

    def setUp(self):
        from models import SystemSetting
        self.ctx = self.app.app_context()
        self.ctx.push()
        self._cache = self.app.config.get('CACHE')
        self.app.config['CACHE'] = None
        self._env = {k: os.environ.pop(k, None) for k in self.KEYS}
        db.session.query(SystemSetting).filter(SystemSetting.key.in_(self.KEYS)).delete(synchronize_session=False)
        db.session.commit()
        db.session.remove()

    def tearDown(self):
        from models import SystemSetting
        db.session.rollback()
        db.session.query(SystemSetting).filter(SystemSetting.key.in_(self.KEYS)).delete(synchronize_session=False)
        db.session.commit()
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.app.config['CACHE'] = self._cache
        db.session.remove()
        self.ctx.pop()

    def _context(self):
        """(context, queries on system_setting) of one cold read inside a request."""
        db.session.remove()
        with self.app.test_request_context('/'):
            with sql_counter.statements(db.engine, where=lambda s, p: 'system_setting' in s) as statements:
                context = BrandingService.get_branding_context()
        return context, len(statements)

    def test_values_from_the_database(self):
        for key, value in (('SITE_NAME', ' Acme Portal '), ('HEADER_TEXT', '**Hi**'), ('FOOTER_TEXT', 'bye'),
                           ('SITE_LOGO_MIME', 'image/png'), ('FAVICON_MIME', 'image/x-icon'),
                           ('DEFAULT_LOCALE', 'tr')):
            SettingsService().set(key, value)
        db.session.remove()
        context, queries = self._context()
        self.assertEqual(queries, 1)
        self.assertEqual(context['site_name'], 'Acme Portal')
        self.assertEqual(str(context['header_html']), '<p><strong>Hi</strong></p>')
        self.assertEqual(str(context['footer_html']), '<p>bye</p>')
        self.assertTrue(context['has_custom_logo'])
        self.assertTrue(context['has_custom_favicon'])
        self.assertEqual(context['default_locale'], 'tr')

    def test_empty_values_read_as_unset(self):
        for key in self.KEYS:
            SettingsService().set(key, '')
        db.session.remove()
        context, queries = self._context()
        self.assertEqual(queries, 1)
        self.assertEqual(context['site_name'], 'Sabotix')
        self.assertIsNone(context['header_html'])
        self.assertIsNone(context['footer_html'])
        self.assertFalse(context['has_custom_logo'])
        self.assertFalse(context['has_custom_favicon'])
        self.assertEqual(context['default_locale'], 'en')

    def test_missing_rows_are_answered_by_the_environment(self):
        os.environ['SITE_NAME'] = 'From Env'
        os.environ['FOOTER_TEXT'] = 'env footer'
        os.environ['FAVICON_MIME'] = 'image/png'
        context, queries = self._context()
        self.assertEqual(queries, 1)
        self.assertEqual(context['site_name'], 'From Env')
        self.assertIsNone(context['header_html'])
        self.assertEqual(str(context['footer_html']), '<p>env footer</p>')
        self.assertFalse(context['has_custom_logo'])
        self.assertTrue(context['has_custom_favicon'])

    def test_presence_flags_never_load_a_blob(self):
        SettingsService().set('SITE_LOGO_MIME', 'image/png')
        SettingsService().set('SITE_LOGO_BASE64', 'AAAA')
        db.session.remove()
        with self.app.test_request_context('/'):
            with sql_counter.statements(db.engine) as statements:
                BrandingService.get_branding_context()
        seen = [repr(parameters) for _statement, parameters in statements.records]
        self.assertFalse(any('SITE_LOGO_BASE64' in s or 'FAVICON_BASE64' in s for s in seen))
        from models import SystemSetting
        db.session.query(SystemSetting).filter_by(key='SITE_LOGO_BASE64').delete()
        db.session.commit()


class TestBrandingRoutes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False

        cls.admin_id = "admin-001"
        cls.sec_admin_id = "sec-001"
        cls.regular_user_id = "dev-001"

        with cls.app.app_context():
            admin = User.query.filter_by(id=cls.admin_id).first()
            if not admin:
                admin = User(id=cls.admin_id, name="Admin User", email="admin@test.local")
                admin.role = "admin"
                db.session.add(admin)

            sec_admin = User.query.filter_by(id=cls.sec_admin_id).first()
            if not sec_admin:
                sec_admin = User(id=cls.sec_admin_id, name="Sec Admin User", email="sec_admin@test.local")
                sec_admin.role = "sec_admin"
                db.session.add(sec_admin)

            regular_user = User.query.filter_by(id=cls.regular_user_id).first()
            if not regular_user:
                regular_user = User(id=cls.regular_user_id, name="Dev User", email="dev@test.local")
                regular_user.role = "user"
                db.session.add(regular_user)

            db.session.commit()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()
        BrandingService.invalidate_cache()
        BrandingService.reset_logo()
        BrandingService.reset_favicon()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def test_public_logo_and_favicon_serving(self):
        # 204 when no custom assets
        res = self.client.get('/branding/logo')
        self.assertEqual(res.status_code, 204)

        res = self.client.get('/branding/favicon')
        self.assertEqual(res.status_code, 204)

        # Set custom assets
        logo = create_test_image(format='PNG', size=(40, 40), color='purple')
        BrandingService.save_logo(logo)

        favicon = create_test_image(format='PNG', size=(16, 16), color='orange')
        BrandingService.save_favicon(favicon)

        # Logo served with Cache-Control
        res_logo = self.client.get('/branding/logo')
        self.assertEqual(res_logo.status_code, 200)
        self.assertEqual(res_logo.content_type, "image/png")
        self.assertIn("max-age=3600", res_logo.headers.get('Cache-Control', ''))

        # Favicon served with Cache-Control
        res_fav = self.client.get('/branding/favicon')
        self.assertEqual(res_fav.status_code, 200)
        self.assertEqual(res_fav.content_type, "image/png")
        self.assertIn("max-age=3600", res_fav.headers.get('Cache-Control', ''))

    def test_admin_settings_access_anonymous(self):
        # Anonymous -> redirect to login
        res = self.client.get('/config/settings/branding')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/auth/login', res.headers.get('Location', ''))

    def test_admin_settings_access_sec_admin(self):
        # Non-admin (sec_admin) -> 403 Forbidden (handled in settings() category check)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.sec_admin_id
            sess['_fresh'] = True
        res = self.client.get('/config/settings/branding')
        self.assertEqual(res.status_code, 403)

    def test_admin_settings_access_regular_user(self):
        # Regular user -> 302 redirect to dashboard (handled by config_viewer_required)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.regular_user_id
            sess['_fresh'] = True
        res = self.client.get('/config/settings/branding')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/', res.headers.get('Location', ''))

    def test_admin_settings_access_admin(self):
        # Admin -> 200 OK
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True
        res = self.client.get('/config/settings/branding')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Instance Branding", res.data)
        self.assertIn(b"Visual Assets", res.data)

    def test_admin_upload_and_reset_endpoints(self):
        # Admin upload logo
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True

        logo_img = create_test_image(format='PNG', size=(50, 50), color='cyan')
        res = self.client.post(
            '/config/branding/upload-logo',
            data={'logo_file': (logo_img, 'logo.png')},
            content_type='multipart/form-data',
            follow_redirects=True
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(BrandingService.has_custom_logo())

        # Admin reset logo
        res = self.client.post('/config/branding/reset-logo', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertFalse(BrandingService.has_custom_logo())

        # Admin upload favicon
        fav_img = create_test_image(format='PNG', size=(16, 16), color='yellow')
        res = self.client.post(
            '/config/branding/upload-favicon',
            data={'favicon_file': (fav_img, 'favicon.png')},
            content_type='multipart/form-data',
            follow_redirects=True
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(BrandingService.has_custom_favicon())

        # Admin reset favicon
        res = self.client.post('/config/branding/reset-favicon', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertFalse(BrandingService.has_custom_favicon())

    def test_global_branding_context_injection(self):
        from flask import render_template
        SettingsService().set('SITE_NAME', 'Custom Enterprise Portal')
        SettingsService().set('HEADER_TEXT', '**Notice:** Scheduled System Maintenance')
        BrandingService.invalidate_cache()

        # Rendered admin page contains custom site name and broadcast banner
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True
        res = self.client.get('/config/settings/branding')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Custom Enterprise Portal", res.data)
        self.assertIn(b"Scheduled System Maintenance", res.data)

        # Standalone login template also receives global branding context
        with self.app.test_request_context():
            rendered_login = render_template('login.html')
            self.assertIn("Custom Enterprise Portal", rendered_login)
    def test_page_footer_has_no_fixed_credit_and_shows_the_branding_footer(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True

        SettingsService().set('FOOTER_TEXT', '')
        BrandingService.invalidate_cache()
        res = self.client.get('/config/settings/branding')
        self.assertEqual(res.status_code, 200)
        page = res.get_data(as_text=True)
        self.assertNotIn('Developed by', page)
        self.assertNotIn('with Love', page)
        self.assertNotIn('instance-footer-custom', page)
        self.assertIn('Copyright', page)

        SettingsService().set('FOOTER_TEXT', 'Operated by the Acme security team')
        BrandingService.invalidate_cache()
        res = self.client.get('/config/settings/branding')
        page = res.get_data(as_text=True)
        self.assertIn('instance-footer-custom', page)
        self.assertIn('Operated by the Acme security team', page)
        self.assertNotIn('Developed by', page)
        SettingsService().set('FOOTER_TEXT', '')
        BrandingService.invalidate_cache()

    def test_generate_button_and_route_round_trip(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True

        with self.app.app_context():
            BrandingService.reset_logo()
            BrandingService.reset_favicon()

        # No logo yet -> button hidden
        page = self.client.get('/config/settings/branding')
        self.assertNotIn(b"Generate from Logo", page.data)

        self.client.post('/config/branding/upload-logo',
                         data={'logo_file': (create_test_image(size=(256, 256), color='blue'), 'logo.png')},
                         content_type='multipart/form-data', follow_redirects=True)

        page = self.client.get('/config/settings/branding')
        self.assertIn(b"Generate from Logo", page.data)
        self.assertIn(b"favicon-from-logo", page.data)

        res = self.client.post('/config/branding/favicon-from-logo', follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        served = self.client.get('/branding/favicon')
        self.assertEqual(served.status_code, 200)
        self.assertIn(served.content_type, ('image/x-icon', 'image/vnd.microsoft.icon'))

    def test_non_admin_cannot_generate(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.sec_admin_id
            sess['_fresh'] = True
        res = self.client.post('/config/branding/favicon-from-logo')
        self.assertEqual(res.status_code, 403)
