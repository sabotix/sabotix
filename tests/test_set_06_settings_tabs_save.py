"""SET-06: the settings page has its sections as tabs on top, and Save writes only what changed.

The user changed one setting and got "Successfully updated 21 settings."; production audit row 33424 listed all 21,
the masked API_KEY that was not even written among them. A save posted the whole form and wrote every field, so a value
the page showed from the environment was frozen into the database too (SET-01 finding 3). Now the server compares each
posted value with what the page showed and writes only the difference; the flash names it and the audit row lists only
the changed keys, old -> new, with no value for a secret.

The forms here are built the way a browser builds them: from the rendered page (`_form_of`), then one field edited.
"""
import os
import sys
import unittest
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class _SettingsForm(HTMLParser):
    """The fields a browser would submit from `#settingsForm`: inputs, checked boxes, selected options, textareas."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.fields = []
        self._in_form = False
        self._depth = 0
        self._select = None
        self._select_value = None
        self._first_option = None
        self._option_value = None
        self._textarea = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form' and a.get('id') == 'settingsForm':
            self._in_form, self._depth = True, 1
            return
        if not self._in_form:
            return
        if tag == 'form':
            self._depth += 1
        if tag == 'input' and a.get('name') and 'disabled' not in a:
            kind = a.get('type', 'text')
            if kind in ('checkbox', 'radio') and 'checked' not in a:
                return
            if kind in ('file', 'submit', 'button'):
                return
            self.fields.append((a['name'], a.get('value', '')))
        elif tag == 'select' and 'disabled' not in a:
            self._select, self._select_value, self._first_option = a.get('name'), None, None
        elif tag == 'option' and self._select:
            value = a.get('value', '')
            if self._first_option is None:
                self._first_option = value
            if 'selected' in a:
                self._select_value = value
        elif tag == 'textarea' and a.get('name') and 'disabled' not in a:
            self._textarea, self._text = a['name'], []

    def handle_endtag(self, tag):
        if not self._in_form:
            return
        if tag == 'form':
            self._depth -= 1
            if self._depth == 0:
                self._in_form = False
        elif tag == 'select' and self._select:
            value = self._select_value if self._select_value is not None else self._first_option
            self.fields.append((self._select, value or ''))
            self._select = None
        elif tag == 'textarea' and self._textarea:
            self.fields.append((self._textarea, ''.join(self._text)))
            self._textarea = None

    def handle_data(self, data):
        if self._textarea:
            self._text.append(data)


def _form_of(html):
    parser = _SettingsForm()
    parser.feed(html)
    return parser.fields


def _with(fields, **changes):
    """The browser's form with some fields edited (the first field of each name, as a browser posts it first)."""
    edited, seen = [], set()
    for name, value in fields:
        if name in changes and name not in seen:
            edited.append((name, changes[name]))
            seen.add(name)
        else:
            edited.append((name, value))
    return edited


class SettingsSaveTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        db.create_all()
        admin = User(id='admin_set06', name='Admin SET06', email='admin_set06@test.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_set06'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------------

    def _page(self, category):
        response = self.client.get(f'/config/settings/{category}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def _post(self, fields):
        from werkzeug.datastructures import MultiDict
        return self.client.post('/config/settings/update', data=MultiDict(fields))

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return ' | '.join(message for _category, message in sess.pop('_flashes', []))

    def _rows(self):
        from models import SystemSetting
        self.db.session.expire_all()
        return {row.key: row.value for row in self.db.session.query(SystemSetting).all()}

    def _audits(self):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='settings_update').all()

    def _set(self, key, value, secret=False):
        from models import SystemSetting
        row = self.db.session.get(SystemSetting, key) or SystemSetting(key=key)
        row.value, row.is_secret = value, secret
        self.db.session.add(row)
        self.db.session.commit()

    # -- (c) changed-only save -----------------------------------------------------

    def test_changing_one_field_writes_names_and_audits_only_that_field(self):
        self._set('DASHBOARD_URL', 'https://old.set06.example')
        fields = _form_of(self._page('application'))
        before = self._rows()
        self._post(_with(fields, DASHBOARD_URL='https://new.set06.example'))
        after = self._rows()
        changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        self.assertEqual(changed, {'DASHBOARD_URL'})
        flashed = self._flashes()
        self.assertIn('Saved', flashed)
        self.assertIn('DASHBOARD URL', flashed)
        self.assertNotIn('Successfully updated', flashed)
        (audit,) = self._audits()
        self.assertIn('DASHBOARD_URL: https://old.set06.example → https://new.set06.example', audit.detail)
        for other in ('APP_MODE', 'DEFAULT_LOCALE', 'API_KEY', 'GRADE_CAP_CRITICAL', 'HINTS_ENABLED'):
            self.assertNotIn(other, audit.detail)

    def test_a_value_shown_from_the_environment_is_not_frozen_into_the_database(self):
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter_by(key='GRADE_PENALTY_BREACH').delete()  # seeded by a migration
        self.db.session.commit()
        os.environ['GRADE_PENALTY_BREACH'] = '7'
        try:
            fields = _form_of(self._page('application'))
            self.assertIn(('GRADE_PENALTY_BREACH', '7'), fields)
            self._post(_with(fields, DASHBOARD_URL='https://changed.set06.example'))
        finally:
            del os.environ['GRADE_PENALTY_BREACH']
        self.assertNotIn('GRADE_PENALTY_BREACH', self._rows())

    def test_saving_an_unchanged_page_writes_nothing(self):
        for category in ('application', 'ai-review', 'mail', 'scans'):
            before = self._rows()
            self._post(_form_of(self._page(category)))
            self.assertEqual(self._rows(), before, category)
            self.assertIn('No changes to save.', self._flashes(), category)
        self.assertEqual(self._audits(), [])

    def test_a_changed_secret_is_audited_without_its_value(self):
        # The SCM Integration tab (GITLAB_API_TOKEN) is gone; the same rule on a tab that still has a secret.
        fields = _form_of(self._page('mail'))
        self._post(_with(fields, MAIL_PASSWORD='SET06-new-secret'))
        self.assertEqual(self._rows().get('MAIL_PASSWORD'), 'SET06-new-secret')
        (audit,) = self._audits()
        self.assertIn('MAIL_PASSWORD: changed', audit.detail)
        self.assertNotIn('SET06-new-secret', audit.detail)

    def test_the_redirect_returns_to_the_tab_that_was_open(self):
        fields = _form_of(self._page('application'))
        self.assertIn(('active_section', ''), fields)  # the page's own field, set by the tab script
        response = self._post(_with(fields, active_section='Grading', GRADE_CAP_LOW='90'))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/settings/application#section-Grading'),
                        response.headers['Location'])

    # -- (c) GRADE_* validation ----------------------------------------------------

    def test_an_empty_or_non_numeric_grade_value_is_refused(self):
        from services.findings_service import FindingsService
        self._set('GRADE_CAP_CRITICAL', '40')  # explicit: whether a migration seeded it depends on file order
        fields = _form_of(self._page('application'))
        seeded = self._rows().get('GRADE_CAP_CRITICAL')
        for bad in ('', 'abc', '101', '-1'):
            self._post(_with(fields, GRADE_CAP_CRITICAL=bad))
            self.assertIn('GRADE CAP CRITICAL', self._flashes(), bad)
            self.assertEqual(self._rows().get('GRADE_CAP_CRITICAL'), seeded, bad)
        self.assertEqual(FindingsService.get_grading_settings()['GRADE_CAP_CRITICAL'], 40)

    def test_grade_thresholds_out_of_order_are_not_written(self):
        for key, value in zip(('A', 'B', 'C', 'D'), ('90', '75', '60', '40')):
            self._set(f'GRADE_THRESHOLD_{key}', value)
        fields = _form_of(self._page('application'))
        before = self._rows()
        self._post(_with(fields, GRADE_THRESHOLD_A='50', GRADE_THRESHOLD_B='75'))
        rows = self._rows()
        for key in ('GRADE_THRESHOLD_A', 'GRADE_THRESHOLD_B'):
            self.assertEqual(rows.get(key), before.get(key), key)
        self.assertIn('A > B > C > D', self._flashes())

    # -- (a) tabs, (b) sections and Test Connection, (d) API_KEY ---------------------

    def _tab_bar(self, html):
        import re
        # base.html has its own tablist (the activity drawer); the settings one is `#settings-tabs`.
        return re.search(r'<div[^>]*id="settings-tabs"[^>]*>.*?</div>', html, re.S)

    def test_sections_are_tabs_and_the_first_is_open(self):
        import re
        html = self._page('application')
        bar = self._tab_bar(html)
        self.assertIsNotNone(bar, 'no settings tab bar')
        self.assertIn('role="tablist"', bar.group(0))
        tabs = re.findall(r'<button[^>]*role="tab"[^>]*>', bar.group(0))
        self.assertEqual([re.search(r'aria-controls="section-([^"]+)"', t).group(1) for t in tabs],
                         ['General', 'Filters', 'Grading', 'Hints'])
        panels = re.findall(r'<section id="section-[^"]+"[^>]*role="tabpanel"', html)
        self.assertEqual(len(tabs), len(panels))
        self.assertIn('aria-selected="true"', tabs[0])
        self.assertTrue(all('aria-selected="false"' in tab for tab in tabs[1:]))
        self.assertNotIn('settings-navbar', html)
        self.assertNotIn('onclick="testConnection', html)

    def test_a_category_with_one_section_has_no_tab_bar(self):
        self.assertIsNone(self._tab_bar(self._page('authentication')))
        self.assertIsNotNone(self._tab_bar(self._page('mail')))

    def test_application_has_no_empty_scans_section_and_links_to_the_scans_page(self):
        html = self._page('application')
        self.assertNotIn('id="section-Scans"', html)
        self.assertIn('Scan settings have their own page.', html)
        self.assertIn('/config/settings/scans', html)

    def test_test_connection_shows_only_where_a_test_exists(self):
        import re

        def panel(html, name):
            match = re.search(rf'<section id="section-{name}"[^>]*>.*?</section>', html, re.S)
            self.assertIsNotNone(match, name)
            return match.group(0)
        application = self._page('application')
        for name in ('General', 'Filters', 'Grading', 'Hints'):
            self.assertNotIn('Test Connection', panel(application, name), name)
        self.assertIn('Test Connection', panel(self._page('mail'), 'Server-Settings'))
        self.assertNotIn('Test Connection', panel(self._page('mail'), 'Weekly-Reports'))
        self.assertIn('Test Connection', panel(self._page('authentication'), 'Keycloak'))

    def test_the_legacy_api_key_is_marked_deprecated_with_a_link_to_api_tokens(self):
        html = self._page('application')
        self.assertIn('Deprecated', html)
        self.assertIn('Legacy shared API key', html)
        self.assertIn('/config/api-tokens', html)


if __name__ == '__main__':
    unittest.main()
