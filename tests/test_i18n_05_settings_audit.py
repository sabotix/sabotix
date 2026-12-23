"""I18N-05 part 1: the settings pages, the setting registry and the audit page are marked for translation.

What must not change with the language: setting keys, category ids, section keys (tab ids, anchors) and anything
written to the database. `system_setting.description` in particular stays English: the old settings form never
writes it, and the registry's save writes the English label whatever language the request is in.
"""
import dataclasses
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support

CATEGORIES = ('authentication', 'mail', 'application', 'scans', 'ai-review', 'advisory', 'siem',
              'branding')


class SettingsAndAuditTranslationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['SESSION_PROTECTION'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='i5-admin', name='Admin', email='admin@i5.test'); self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _as(self, locale):
        from models import User
        user = self.db.session.get(User, self.admin.id)
        user.locale = locale
        self.db.session.commit()
        # One app context spans the test, so Flask-Babel's locale sits on `g` from the first
        # request; without refresh() every later request keeps that language.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def _get(self, path, locale='en'):
        self._as(locale)
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, path)
        return resp.get_data(as_text=True)

    def _description(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.description if row else None

    # -- every page renders in both languages ------------------------------------------------------------------

    def test_every_settings_tab_renders_in_english_and_turkish(self):
        for category in CATEGORIES:
            for locale in ('en', 'tr'):
                with self.subTest(category=category, locale=locale):
                    self._get(f'/config/settings/{category}', locale)

    def test_the_audit_page_renders_in_english_and_turkish(self):
        from utils.audit import log_action, system_actor
        log_action('settings_update', target_type='setting', target_id='APP_MODE', detail='APP_MODE: a → b',
                   actor=system_actor('I18N-05 test'))
        english = self._get('/config/audit', 'en')
        self.assertIn('Audit log', english)
        self.assertIn('Settings Update', english)                   # the action name is data, shown as before
        turkish = self._get('/config/audit', 'tr')
        self.assertIn('Settings Update', turkish)                   # and not translated
        self.assertIn('APP_MODE: a → b', turkish)                   # nor is the stored detail

    # -- ids stay raw, labels translate ---------------------------------------------------------------------------

    def test_section_labels_translate_while_tab_ids_stay_raw(self):
        from flask_babel import lazy_gettext
        import routes.config as config
        # 'Settings' is in the Turkish catalog ("Ayarlar"); stand it in for the General section's label.
        with patch.dict(config.SETTINGS_GROUP_LABELS, {'General': lazy_gettext('Settings')}):
            html = self._get('/config/settings/application', 'tr')
        self.assertIn('id="tab-General"', html)
        self.assertIn('id="section-General"', html)
        self.assertIn('Ayarlar', html)

    def test_the_tab_bar_keeps_its_ids_when_given_labels(self):
        from flask import render_template_string
        with self.app.test_request_context():
            html = render_template_string(
                "{% import 'partials/components.html' as ui %}"
                "{{ ui.tab_bar(['General', 'Late streams'], id='t', label='x', labels={'Late streams': 'Geç akışlar'}) }}")
        self.assertIn('id="tab-Late-streams"', html)
        self.assertIn('Geç akışlar', html)
        self.assertIn('<span>General</span>', html)

    # -- nothing translated reaches the database ---------------------------------------------------------------

    def test_the_old_settings_form_leaves_the_stored_description_alone(self):
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key='DEFAULT_LOCALE', value='en', description='Stored long ago'))
        self.db.session.commit()
        html = self._get('/config/settings/application', 'tr')
        self.assertNotIn('Stored long ago', html)                   # the page shows the SETTINGS_META text
        self.assertEqual(self._description('DEFAULT_LOCALE'), 'Stored long ago')
        self._as('tr')
        self.client.post('/config/settings/update', data={'DEFAULT_LOCALE': 'tr', 'active_category': 'application'})
        self.assertEqual(self._description('DEFAULT_LOCALE'), 'Stored long ago')

    def test_a_registry_save_in_turkish_stores_the_english_label(self):
        from services import setting_registry as registry
        from flask_babel import lazy_gettext
        spec = registry.spec_for('COVERAGE_FRESHNESS_DAYS')
        # 'Save' is "Kaydet" in the Turkish catalog: a label that really translates.
        with patch.dict(registry.SETTINGS, {spec.key: dataclasses.replace(spec, label=lazy_gettext('Save'))}):
            self._as('tr')
            self.client.post('/config/settings/registry/save', data={
                'group': 'scans|Coverage policy', 'COVERAGE_FRESHNESS_DAYS': '14',
                'original__COVERAGE_FRESHNESS_DAYS': '30'})
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, 'COVERAGE_FRESHNESS_DAYS')
        self.assertEqual(row.value, '14')
        self.assertEqual(row.description, 'Save')

    def test_every_registry_label_is_translated_when_shown(self):
        """A constant label is a lazy string. A label with a value in it (the scanner resource fields) is a
        `_ShownLabel`, translated each time it is shown (I18N-09): a lazy string with parameters would be printed
        unescaped."""
        from flask_babel.speaklater import LazyString
        from services import setting_registry as registry
        for spec in registry.SETTINGS.values():
            with self.subTest(spec.key):
                self.assertIsInstance(spec.label, (LazyString, registry._ShownLabel))
                if spec.help:
                    self.assertIsInstance(spec.help, LazyString)

    def test_a_label_with_a_value_is_shown_in_turkish(self):
        from flask_babel import force_locale
        from services import setting_registry as registry
        label = registry.SETTINGS[registry.resource_key('Trivy', 'CPU_REQUEST')].label
        self.assertIsInstance(label, registry._ShownLabel)
        with self.app.test_request_context(), force_locale('tr'):
            self.assertEqual(str(label), 'Trivy CPU isteği')
        with self.app.test_request_context(), force_locale('en'):
            self.assertEqual(str(label), 'Trivy CPU request')


if __name__ == '__main__':
    unittest.main()
