"""Enter in a field of a registry section saves; it never resets.

A browser answers Enter in a text field with the form's default button: the first submit button, in document order, that
the form owns. The Reset buttons used to sit in the section's form above Save, so Enter deleted a saved value. They now
belong to a small form of their own (the `form` attribute), which carries the CSRF token and nothing else.
"""
import os
import sys
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

SAVE = '/config/settings/registry/save'
RESET = '/config/settings/registry/reset'
#: A page with registry sections -> a key of one of them that gets a saved value, so that a Reset button is drawn.
PAGES = {
    '/config/settings/branding': 'SOURCE_CODE_URL',
    '/config/settings/scans': 'MANUAL_SCAN_RESOURCES__TRIVY__CPU_REQUEST',   # the resources table
    '/config/settings/advisory': 'VULN_INTEL_ADVISORY_ECOSYSTEMS',
    '/config/vuln-intel': 'VULN_INTEL_EPSS_URL',
    '/config/connected-features': 'RENOVATE_REFRESH_ENABLED',
}
VALUES = {'SOURCE_CODE_URL': 'https://example.org/src', 'MANUAL_SCAN_RESOURCES__TRIVY__CPU_REQUEST': '250m',
          'VULN_INTEL_ADVISORY_ECOSYSTEMS': 'PyPI', 'VULN_INTEL_EPSS_URL': 'https://example.org/epss',
          'RENOVATE_REFRESH_ENABLED': 'true'}


class Forms(HTMLParser):
    """The page's forms, each with the fields it sends and the submit buttons it owns, in document order."""

    def __init__(self, html):
        super().__init__()
        self.forms, self.by_id, self._open, self._loose = [], {}, None, []
        self.feed(html)
        for control in self._loose:       # `form="id"`: the owner is named, wherever the control stands
            owner = self.by_id.get(control['form'])
            if owner is not None:
                self._give(owner, control)
        for form in self.forms:
            form['buttons'].sort(key=lambda b: b['at'])

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self._open = {'attrs': attrs, 'fields': [], 'buttons': []}
            self.forms.append(self._open)
            if attrs.get('id'):
                self.by_id[attrs['id']] = self._open
        elif tag in ('input', 'button', 'select', 'textarea'):
            control = {**attrs, 'tag': tag, 'at': self.getpos()}
            if 'form' in control:
                self._loose.append(control)
            elif self._open is not None:
                self._give(self._open, control)

    def handle_endtag(self, tag):
        if tag == 'form':
            self._open = None

    @staticmethod
    def _give(form, control):
        kind = control.get('type') or ('submit' if control['tag'] == 'button' else 'text')
        if kind in ('submit', 'image'):
            form['buttons'].append(control)
        elif control.get('name'):
            form['fields'].append(control['name'])


class EnterSavesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        cls.app.config['CACHE'] = None
        with cls.app.app_context():
            from models import NativeAppUser, User, db
            from services.settings_service import SettingsService
            user = User(id='enter-admin', name='enter-admin', email='enter-admin@example.test')
            user.role = 'admin'
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name='e', last_name='', username='enter-admin'))
            db.session.commit()
            for key, value in VALUES.items():
                SettingsService().set(key, value)
            db.session.remove()

    def setUp(self):
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'enter-admin'
            sess['_fresh'] = True

    def forms(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return Forms(response.get_data(as_text=True))

    def test_the_default_button_of_every_section_form_is_save(self):
        for path, key in PAGES.items():
            with self.subTest(path):
                sections = [f for f in self.forms(path).forms
                            if f['attrs'].get('action') == SAVE and 'data-unsaved-title' in f['attrs']]
                self.assertTrue(sections)
                for form in sections:
                    self.assertTrue(form['buttons'])
                    for button in form['buttons']:
                        # Save alone: nothing with its own name or address, so Enter can only save.
                        self.assertNotIn('formaction', button)
                        self.assertNotIn('name', button)

    def test_reset_has_its_own_form_that_sends_the_key_alone(self):
        for path, key in PAGES.items():
            with self.subTest(path):
                page = self.forms(path)
                resets = [f for f in page.forms if f['attrs'].get('action') == RESET]
                buttons = [b for f in resets for b in f['buttons']]
                self.assertIn(key, [b.get('value') for b in buttons])
                for form in resets:
                    self.assertEqual(form['fields'], ['csrf_token'])
                for button in buttons:
                    self.assertEqual(button.get('name'), 'key')
                    self.assertNotIn('formaction', button)
                ids = [f['attrs'].get('id') for f in resets]
                self.assertEqual(len(ids), len(set(ids)))

    def test_every_reset_button_on_the_page_belongs_to_a_reset_form(self):
        for path in PAGES:
            with self.subTest(path):
                page = self.forms(path)
                named = [b for f in page.forms if f['attrs'].get('action') == RESET for b in f['buttons']]
                html = self.client.get(path).get_data(as_text=True)
                self.assertEqual(html.count('name="key" value="'), len(named))


if __name__ == '__main__':
    unittest.main()
