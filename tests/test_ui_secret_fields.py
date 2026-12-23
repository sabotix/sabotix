"""A secret field never carries its value, and a password field is drawn in a face that has the mask glyph.

Safari drew a row of empty squares in a password field set in IBM Plex (a latin / latin-ext subset web font with no
U+25CF). The settings page also filled the field with a fake `*********` and kept it there with inline onfocus/onblur
handlers. Now a stored secret renders an empty field whose placeholder says it is set, a blank submit keeps it, and
`clear_secret__<KEY>` is the only way to clear one.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INLINE_HANDLER = re.compile(r'\son[a-z]+\s*=', re.IGNORECASE)


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as handle:
        return handle.read()


def _input_tag(html, name):
    match = re.search(r'<input\b[^>]*\bname="%s"[^>]*>' % re.escape(name), html, re.DOTALL)
    assert match, name
    return match.group(0)


class SecretFieldRenderingTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from models import db, User
            db.create_all()
            admin = User(id='admin_uisf', name='Admin UISF', email='admin_uisf@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import SystemSetting, db
        with self.app.app_context():
            for key, value in (('KEYCLOAK_CLIENT_SECRET', 'kc-secret-uisf'), ('MAIL_PASSWORD', '')):
                row = db.session.get(SystemSetting, key) or SystemSetting(key=key)
                row.value, row.is_secret = value, True
                db.session.add(row)
            db.session.commit()
            db.session.remove()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_uisf'
            sess['_fresh'] = True

    def _stored(self, key):
        from models import SystemSetting, db
        with self.app.app_context():
            value = db.session.get(SystemSetting, key).value
            db.session.remove()
            return value

    def _save(self, **fields):
        data = {'active_category': 'authentication'}
        data.update(fields)
        res = self.client.post('/config/settings/update', data=data)
        self.assertEqual(res.status_code, 302)

    def _page(self, category):
        res = self.client.get(f'/config/settings/{category}')
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)

    def test_stored_secret_renders_empty_with_the_set_placeholder(self):
        html = self._page('authentication')
        tag = _input_tag(html, 'KEYCLOAK_CLIENT_SECRET')
        self.assertIn('type="password"', tag)
        self.assertIn('value=""', tag)
        self.assertIn('Set — leave blank to keep', tag)
        self.assertIn('data-secret-set="true"', tag)
        self.assertNotIn('kc-secret-uisf', html)
        self.assertNotIn('*********', html)
        self.assertIn('data-secret-toggle="KEYCLOAK_CLIENT_SECRET"', html)
        self.assertIn('name="clear_secret__KEYCLOAK_CLIENT_SECRET"', html)

    def test_unset_secret_says_not_set(self):
        tag = _input_tag(self._page('mail'), 'MAIL_PASSWORD')
        self.assertIn('placeholder="Not set"', tag)
        self.assertNotIn('data-secret-set', tag)

    def test_settings_page_has_no_inline_handlers(self):
        # The page's own content: the base layout's sidebar, theme and activity-centre handlers are not the page's.
        html = self._page('authentication')
        content = html[html.index('<!-- CONTENT -->'):html.index('<!-- FOOTER -->')]
        self.assertIsNone(INLINE_HANDLER.search(content))

    def test_blank_submit_keeps_the_stored_secret(self):
        self._save(KEYCLOAK_CLIENT_SECRET='')
        self.assertEqual(self._stored('KEYCLOAK_CLIENT_SECRET'), 'kc-secret-uisf')

    def test_whitespace_submit_keeps_the_stored_secret(self):
        self._save(KEYCLOAK_CLIENT_SECRET='   ')
        self.assertEqual(self._stored('KEYCLOAK_CLIENT_SECRET'), 'kc-secret-uisf')

    def test_legacy_mask_submit_keeps_the_stored_secret(self):
        self._save(KEYCLOAK_CLIENT_SECRET='*********')
        self.assertEqual(self._stored('KEYCLOAK_CLIENT_SECRET'), 'kc-secret-uisf')

    def test_new_value_replaces_the_stored_secret(self):
        self._save(KEYCLOAK_CLIENT_SECRET='kc-secret-uisf-new')
        self.assertEqual(self._stored('KEYCLOAK_CLIENT_SECRET'), 'kc-secret-uisf-new')

    def test_clear_box_clears_the_secret(self):
        self._save(KEYCLOAK_CLIENT_SECRET='', clear_secret__KEYCLOAK_CLIENT_SECRET='1')
        self.assertFalse(self._stored('KEYCLOAK_CLIENT_SECRET'))

    def test_clear_box_for_a_plain_setting_is_ignored(self):
        self._save(KEYCLOAK_URL='https://kc.uisf.example', clear_secret__KEYCLOAK_URL='1')
        self.assertEqual(self._stored('KEYCLOAK_URL'), 'https://kc.uisf.example')


class PasswordFontStaticTest(unittest.TestCase):

    def test_password_inputs_use_the_system_face(self):
        css = _read('static', 'css', 'components.css')
        self.assertRegex(css, r'input\[type="password"\]\s*\{\s*font-family:\s*var\(--font-secret\)\s*!important;')
        tokens = _read('static', 'css', 'tokens.css')
        self.assertRegex(tokens, r'--font-secret:\s*system-ui')
        self.assertNotRegex(tokens.split('--font-secret:')[1].split(';')[0], r'Plex')

    def test_no_fake_mask_value_in_templates(self):
        for name in (('settings.html',), ('product_detail.html',), ('project.html',)):
            with self.subTest(template=name[-1]):
                source = _read('templates', *name)
                self.assertNotIn('data-masked', source)
                self.assertNotIn("value=\"{{ '*********'", source)
                self.assertNotIn('{% if has_clone_token %}********{% endif %}', source)

    def test_secret_inputs_carry_no_inline_handler(self):
        for name in (('settings.html',), ('product_detail.html',), ('project.html',)):
            source = _read('templates', *name)
            for tag in re.findall(r'<input\b[^>]*type="(?:password|\{\{ \'password\' if)[^>]*>', source, re.DOTALL):
                with self.subTest(template=name[-1]):
                    self.assertIsNone(INLINE_HANDLER.search(tag))
        self.assertIsNone(INLINE_HANDLER.search(_read('templates', 'settings.html')))


if __name__ == '__main__':
    unittest.main()
