"""I18N-08 (F6): settings fields show a translated label with the key under it.

The page used to print the key as the label ("DASHBOARD URL") on every tab but Scans. Each SETTINGS_META key now has a
short label in routes/config.SETTINGS_LABELS; the key stays visible under it because admins set it as an environment
variable. The Scans tab's labels moved there from the template, with the same English.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import flask_babel

from tests import pg_support

#: What the Scans tab's fields were called in templates/settings.html before the move (the two OFFLINE switches
#: went with AIR-06, migration 171).
SCAN_LABELS_BEFORE = {
    'MANUAL_SCAN_ENABLED': 'Enable Scans',
    'MANUAL_SCAN_CALLBACK_BASE_URL': 'Runner callback URL',
    'MANUAL_SCAN_NAMESPACE': 'Kubernetes namespace',
    'MANUAL_SCAN_SCANNERS': 'Enabled scanners',
    'MANUAL_SCAN_IMAGE_SCAN_ENABLED': 'Enable container image scans',
    'MANUAL_SCAN_BUILD_SCA_ENABLED': 'Enable build SCA',
    'MANUAL_SCAN_TRIVY_DB_REPOSITORY': 'Trivy database mirror',
    'MANUAL_SCAN_SEMGREP_RULESET': 'Semgrep security rulesets',
    'MANUAL_SCAN_SEMGREP_EXCLUDE': 'Semgrep path exclusions',
    'MANUAL_SCAN_SEMGREP_EXCLUDE_RULES': 'Suppressed Semgrep rule IDs',
}


class SettingsLabelsTest(unittest.TestCase):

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

    def test_every_settings_key_has_a_label(self):
        from routes.config import SETTINGS_LABELS, SETTINGS_META
        missing = [row[0] for row in SETTINGS_META if not SETTINGS_LABELS.get(row[0])]
        self.assertEqual(missing, [], 'add a short lazy_gettext label to routes/config.SETTINGS_LABELS')
        self.assertEqual(set(SETTINGS_LABELS) - {row[0] for row in SETTINGS_META}, set(), 'a label for no setting')

    def test_the_scans_tab_keeps_its_english_labels(self):
        from routes.config import SETTINGS_LABELS
        with flask_babel.force_locale('en'):
            moved = {key: str(SETTINGS_LABELS[key]) for key in SCAN_LABELS_BEFORE}
        self.assertEqual(moved, SCAN_LABELS_BEFORE)
        html = self._page('scans', 'en')
        for label in ('Runner callback URL', 'Kubernetes namespace', 'Enable Scans'):
            self.assertIn(label, html)

    def test_a_turkish_page_shows_the_turkish_label_and_the_key(self):
        html = self._page('application', 'tr')
        self.assertIn("Panel URL'si", html)
        self.assertIn('<code class="text-muted" style="font-size: 10.5px;" data-setting-key>DASHBOARD_URL</code>',
                      html)
        self.assertNotIn('DASHBOARD URL', html)


if __name__ == '__main__':
    unittest.main()
