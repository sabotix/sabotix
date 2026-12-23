"""I18N-08 part (c): texts the WebKit acceptance found in English on Turkish pages (F1, F7).

F1: the dashboard's "Now act" card built its titles, sentences and buttons as plain Python strings.
F7: the login page's "authentication server unreachable" error was not marked.
Both are translated at request time (the priority list is rebuilt per request, nothing translated is cached).
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

import flask_babel

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class BrowserFixesTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()
        from models import db, User
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
        self.db = db
        self.admin = User(id='admin1', name='Admin', email='admin@test.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='contoso-gateway', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        db.session.add(NativeFinding(test_id=test.id, title='Critical thing', severity='Critical', active=True,
                                     false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _dashboard(self, locale):
        self.admin.locale = locale
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin1'
            sess['_fresh'] = True
        return self.client.get('/').get_data(as_text=True)

    def test_the_now_act_card_is_turkish_for_a_turkish_user(self):
        html = self._dashboard('tr')
        self.assertIn('Kritik bulguları triyajla', html)
        self.assertIn('contoso-gateway projesinde 1 açık kritik bulgu var.', html)
        self.assertIn('Kritik bulguları aç', html)
        self.assertNotIn('Triage critical findings', html)

    def test_the_english_sentence_now_agrees_with_its_number(self):
        html = self._dashboard('en')
        self.assertIn('Triage critical findings', html)
        self.assertIn('contoso-gateway has 1 active critical finding.', html)
        self.assertIn('Open critical findings', html)

    def test_the_login_error_follows_the_language(self):
        from routes import auth
        from services.branding_service import BrandingService
        # The login page is anonymous: it follows the admin's default language. English first, with no default set
        # (the suite pins DEFAULT_LOCALE=en); then the admin sets Turkish.
        # LOGIN-02: "Continue" (POST) fails, and the page (GET) shows the unreachable state once.
        for locale, text in (('en', 'Sign-in is unavailable right now'),
                             ('tr', 'Giriş şu anda yapılamıyor')):
            if locale == 'tr':
                self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'tr')
                BrandingService.invalidate_cache()
            # The requests share the app context setUp pushed, and Flask-Babel keeps the locale on its g.
            flask_babel.refresh()
            with self.subTest(locale=locale), patch.object(auth.oauth, 'keycloak', create=True) as keycloak:
                keycloak.authorize_redirect.side_effect = RuntimeError('down')
                self.assertEqual(self.client.post('/auth/login').status_code, 302)
                flask_babel.refresh()
                self.assertIn(text, self.client.get('/auth/login').get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
