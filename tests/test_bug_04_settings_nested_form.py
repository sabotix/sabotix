"""BUG-04: no <form> inside the settings form, on any settings page.

The branding page's "Generate from Logo" was a <form> inside #settingsForm. HTML does not nest forms: the browser drops
the inner start tag, and the inner </form> closes #settingsForm early. Once a logo existed, the button submitted the
settings form to update_settings instead of generating the favicon, and everything after it, the save bar included,
fell outside the settings form. The check is generic: every settings category, with a logo set so the button renders.
"""
import os
import sys
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

CATEGORIES = ('authentication', 'mail', 'application', 'scans', 'ai-review', 'siem', 'branding')
# 1x1 transparent PNG
PNG = ('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==')


class _Forms(HTMLParser):
    """Form start tags seen while #settingsForm is open (as written, before any browser repair), and form ids."""

    def __init__(self):
        super().__init__()
        self.depth = 0          # open <form> tags inside #settingsForm, counting itself
        self.nested = []
        self.form_ids = []
        self.buttons = []       # (form attribute, text) of submit buttons

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form':
            if a.get('id'):
                self.form_ids.append(a['id'])
            if self.depth:
                self.nested.append(a.get('action') or a.get('id') or '?')
                self.depth += 1
            elif a.get('id') == 'settingsForm':
                self.depth = 1
        elif tag == 'button' and a.get('type') == 'submit':
            self.buttons.append(a.get('form'))

    def handle_endtag(self, tag):
        if tag == 'form' and self.depth:
            self.depth -= 1


class SettingsNestedFormTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.app.config['CACHE'] = None
        with cls.app.app_context():
            from models import db, User, SystemSetting
            db.create_all()
            admin = User(id='admin_bug04', name='Admin BUG04', email='admin_bug04@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            for key, value in (('SITE_LOGO_BASE64', PNG), ('SITE_LOGO_MIME', 'image/png')):
                row = db.session.get(SystemSetting, key) or SystemSetting(key=key)
                row.value = value
                db.session.add(row)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_bug04'
            sess['_fresh'] = True

    def _parse(self, category):
        response = self.client.get(f'/config/settings/{category}')
        self.assertEqual(response.status_code, 200, category)
        parser = _Forms()
        parser.feed(response.get_data(as_text=True))
        return parser, response.get_data(as_text=True)

    def test_no_settings_page_nests_a_form_in_the_settings_form(self):
        for category in CATEGORIES:
            parser, _ = self._parse(category)
            self.assertEqual(parser.nested, [], category)

    def test_generate_from_logo_still_posts_to_its_own_endpoint(self):
        parser, html = self._parse('branding')
        self.assertIn('Generate from Logo', html)
        self.assertIn('favicon-from-logo-form', parser.form_ids)
        self.assertIn('favicon-from-logo-form', parser.buttons)
        start = html.index('id="favicon-from-logo-form"')
        form_tag = html[html.rindex('<form', 0, start):html.index('>', start)]
        self.assertIn('/config/branding/favicon-from-logo', form_tag)


if __name__ == '__main__':
    unittest.main()
