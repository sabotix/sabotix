"""I18N-08 (F11): settings help text that contains < or & is printed escaped, in every language.

A lazy_gettext value printed in a template is not escaped: flask_babel's LazyString.__html__ returns the plain string,
so Jinja takes it as safe HTML. "Token <key>" lost its "<key>" to the browser, and "<base>/<ecosystem>/all.zip" its
two placeholders. The descriptions and the registry help and warnings are printed with |forceescape.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import flask_babel

from tests import pg_support


class EscapedHelpTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()
        from models import db, User
        self.db = db
        self.admin = User(id='admin1', name='Admin', email='admin@test.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _page(self, category, locale):
        self.admin.locale = locale
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin1'
            sess['_fresh'] = True
        flask_babel.refresh()   # the requests share the app context setUp pushed
        return self.client.get(f'/config/settings/{category}').get_data(as_text=True)

    def test_the_api_key_description_keeps_its_placeholder(self):
        for locale in ('en', 'tr'):
            with self.subTest(locale=locale):
                html = self._page('application', locale)
                self.assertIn('Token &lt;key&gt;', html)
                self.assertNotIn('Token <key>', html)

    def test_the_osv_base_url_help_keeps_its_placeholders(self):
        for locale in ('en', 'tr'):
            with self.subTest(locale=locale):
                html = self._page('advisory', locale)
                self.assertIn('&lt;base&gt;/&lt;ecosystem&gt;/all.zip', html)
                self.assertNotIn('<base>/<ecosystem>', html)


if __name__ == '__main__':
    unittest.main()
