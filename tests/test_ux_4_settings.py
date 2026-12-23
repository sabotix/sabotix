"""UX-4 (audit A4, A5): the settings page's labels are not upper-cased and its script is a static file.

A4: `text-uppercase` over a translated label turns Turkish `i` into `I` (and shouts 15 labels a section), so the
setting labels use the small-label style without the transform.
A5: the 220-line inline script moved to `static/js/settings_page.js`, loaded through `asset_url()`; the server's values
(the reveal URL, the read-only flag, the translated words, the AI service card's figures) reach it as data attributes.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INLINE_HANDLER = re.compile(r'\son[a-z]+\s*=', re.IGNORECASE)
SCRIPT_BLOCK = re.compile(r'<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>', re.DOTALL | re.IGNORECASE)
#: An inline block above this many characters is a page script that belongs in static/js.
SMALL_INLINE_LIMIT = 400


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as handle:
        return handle.read()


def _own_content(html):
    """What the settings page itself emits: its <main> content and its `scripts` block. The base layout's own theme
    script, handlers (sidebar, theme toggle, activity centre) and i18n data are not the page's."""
    content = html[html.index('<!-- CONTENT -->'):html.index('<!-- FOOTER -->')]
    tail = html[html.rindex('<script', 0, html.index('js/settings_page.js')):]
    return content + tail


def _inline_blocks(html):
    return [m.group('body') for m in SCRIPT_BLOCK.finditer(html) if 'src=' not in m.group('attrs')]


class SettingsSourceTest(unittest.TestCase):
    TEMPLATES = (('settings.html',), ('config', 'partials', 'ai_gateway_card.html'))

    def test_templates_carry_no_inline_script_above_a_small_size(self):
        for parts in self.TEMPLATES:
            for body in _inline_blocks(_read('templates', *parts)):
                with self.subTest(template=parts[-1]):
                    self.assertLessEqual(len(body.strip()), SMALL_INLINE_LIMIT)
        self.assertEqual(_inline_blocks(_read('templates', 'settings.html')), [])

    def test_templates_carry_no_inline_handlers(self):
        for parts in self.TEMPLATES:
            with self.subTest(template=parts[-1]):
                self.assertIsNone(INLINE_HANDLER.search(_read('templates', *parts)))

    def test_the_static_file_is_loaded_through_asset_url(self):
        source = _read('templates', 'settings.html')
        self.assertIn("asset_url('js/settings_page.js')", source)
        self.assertNotIn('/static/js/settings_page.js', source)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, 'static', 'js', 'settings_page.js')))

    def test_setting_labels_do_not_use_the_uppercase_transform(self):
        for parts in self.TEMPLATES:
            source = _read('templates', *parts)
            with self.subTest(template=parts[-1]):
                self.assertNotIn('text-uppercase', source)
                self.assertNotIn('text-transform', source)
        self.assertIn('<span class="fw-semibold small text-body-secondary">', _read('templates', 'settings.html'))

    def test_the_script_takes_server_values_from_data_attributes_not_jinja(self):
        script = _read('static', 'js', 'settings_page.js')
        self.assertNotIn('{{', script)
        self.assertNotIn('{%', script)
        template = _read('templates', 'settings.html')
        for attribute in ('data-reveal-url="{{ url_for(\'config.reveal_setting\') }}"', 'data-readonly=',
                          'data-msg-no-recipients="{{ _(', 'data-msg-invalid-email="{{ _(',
                          'data-msg-duplicate-email="{{ _(', 'data-msg-remove-email="{{ _(',
                          'data-msg-generating="{{ _(', 'data-msg-sending="{{ _('):
            with self.subTest(attribute=attribute):
                self.assertIn(attribute, template)
        card = _read('templates', 'config', 'partials', 'ai_gateway_card.html')
        for attribute in ('data-gw-near-percent=', 'data-gw-periods=', "data-gw-msg-testing=\"{{ _('Testing...') }}\""):
            with self.subTest(attribute=attribute):
                self.assertIn(attribute, card)

    def test_reveal_and_connection_test_hooks_are_present(self):
        script = _read('static', 'js', 'settings_page.js')
        # The secret reveal: one delegated listener on [data-secret-toggle], the URL and the CSRF token from the page.
        self.assertIn("closest('[data-secret-toggle]')", script)
        self.assertIn('fetch(data.revealUrl', script)
        self.assertIn("'X-CSRFToken'", script)
        self.assertIn("document.querySelector('input[name=\"csrf_token\"]')", script)
        self.assertIn("data-secret-set", script)
        # The manager report's preview and send buttons, the AI service card's test form.
        for hook in ('previewManagerReportBtn', 'sendManagerReportModalConfirmBtn', 'sendManagerReportForm',
                     'managerRecipientsChipsList', 'gw-test-form', 'gw-test-button'):
            with self.subTest(hook=hook):
                self.assertIn(hook, script)
        self.assertIn('data-secret-toggle="', _read('templates', 'settings.html'))
        # Test Connection and the tabs stay in secops.js (SET-06).
        self.assertIn('window.SecOps.initSettingsTabs', _read('static', 'js', 'secops.js'))


class SettingsPageRenderTest(unittest.TestCase):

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
            admin = User(id='admin_ux4', name='Admin UX4', email='admin_ux4@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_ux4'
            sess['_fresh'] = True

    def _page(self, category):
        res = self.client.get(f'/config/settings/{category}')
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)

    def test_the_rendered_pages_load_the_static_file_and_carry_no_inline_script(self):
        for category in ('mail', 'authentication', 'ai-review'):
            html = self._page(category)
            with self.subTest(category=category):
                self.assertRegex(html, r'<script src="[^"]*js/settings_page\.js[^"]*"></script>')
                own = _own_content(html)
                self.assertEqual([b for b in _inline_blocks(own) if len(b.strip()) > SMALL_INLINE_LIMIT], [])
                self.assertIsNone(INLINE_HANDLER.search(own))
                self.assertIn('id="settingsPageConfig"', html)
                self.assertRegex(html, r'data-reveal-url="[^"]*/config/[^"]*"')

    def test_the_rendered_labels_do_not_shout(self):
        html = self._page('mail')
        form = html[html.index('id="settingsForm"'):]
        form = form[:form.index('</form>')]
        self.assertNotIn('text-uppercase', form)
        self.assertIn('data-setting-key', form)

    def test_the_words_the_script_shows_stay_translatable_data_attributes(self):
        html = self._page('mail')
        self.assertIn('data-msg-no-recipients="No recipients added yet."', html)
        self.assertIn('data-msg-generating="Generating..."', html)
        self.assertIn('data-msg-remove-email="Remove __EMAIL__"', html)


if __name__ == '__main__':
    unittest.main()
