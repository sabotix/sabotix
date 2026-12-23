"""SET-05 (3): the settings page masks the secrets it names, not every key containing KEY.

Before, anything whose name contained PASSWORD/TOKEN/SECRET/KEY was masked --
KEYCLOAK_URL, KEYCLOAK_REALM and KEYCLOAK_CLIENT_ID showed as `*********` -- and
a save wrote that guess into the row's is_secret. The page also set is_secret
and description on the live ORM rows during a GET, where the next query in the
request flushes them.
"""
import os
import sys
import unittest

from sqlalchemy import event
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class SecretMaskTest(unittest.TestCase):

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
            admin = User(id='admin_set05s', name='Admin SET05S', email='admin_set05s@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import SystemSetting, db
        with self.app.app_context():
            for key, value, secret in (
                ('KEYCLOAK_URL', 'https://kc.set05.example', True),       # flagged by the old guess
                ('KEYCLOAK_REALM', 'realm-set05', True),
                ('KEYCLOAK_CLIENT_ID', 'client-id-set05', True),
                ('KEYCLOAK_CLIENT_SECRET', 'kc-secret-set05', True),
                ('MAIL_PASSWORD', 'mail-pw-set05', True),
                ('MAIL_SERVER', 'smtp.set05.example', False),
            ):
                row = db.session.get(SystemSetting, key) or SystemSetting(key=key)
                row.value, row.is_secret, row.description = value, secret, None
                db.session.add(row)
            db.session.commit()
            db.session.remove()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_set05s'
            sess['_fresh'] = True

    def _page(self, category):
        res = self.client.get(f'/config/settings/{category}')
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)

    def test_non_secret_keycloak_values_are_shown(self):
        html = self._page('authentication')
        for value in ('https://kc.set05.example', 'realm-set05', 'client-id-set05'):
            with self.subTest(value=value):
                self.assertIn(f'value="{value}"', html)

    def test_secrets_stay_masked(self):
        self.assertNotIn('kc-secret-set05', self._page('authentication'))
        self.assertNotIn('mail-pw-set05', self._page('mail'))

    def test_save_writes_is_secret_from_the_named_set(self):
        from models import SystemSetting, db
        res = self.client.post('/config/settings/update', data={
            'active_category': 'authentication',
            'KEYCLOAK_URL': 'https://kc2.set05.example',
            'KEYCLOAK_CLIENT_SECRET': 'kc-secret-set05-new',
        })
        self.assertEqual(res.status_code, 302)
        with self.app.app_context():
            self.assertFalse(db.session.get(SystemSetting, 'KEYCLOAK_URL').is_secret)
            self.assertTrue(db.session.get(SystemSetting, 'KEYCLOAK_CLIENT_SECRET').is_secret)
            db.session.remove()

    def test_named_secrets_are_settings_page_keys(self):
        # Every named secret is a key a page shows: a Settings tab, or (since INTG-SCM-TAB-RETIRE-01 part D took the
        # SCM Integration tab away) the Legacy settings card on Integrations > Connections, which masks the four
        # legacy credentials from this same set.
        from routes.config import SECRET_SETTING_KEYS, SETTINGS_META
        from services.integrations.connections import LEGACY_SECRET_KEYS
        self.assertLessEqual(SECRET_SETTING_KEYS, {row[0] for row in SETTINGS_META} | LEGACY_SECRET_KEYS)

    def test_viewing_the_page_does_not_modify_rows(self):
        from models import SystemSetting, db
        dirty = []

        def capture(session, _ctx, _instances):
            dirty.extend(obj.key for obj in session.dirty if isinstance(obj, SystemSetting))

        event.listen(Session, 'before_flush', capture)
        try:
            self._page('mail')          # MAIL_SERVER has no description; the old code filled it in
        finally:
            event.remove(Session, 'before_flush', capture)
        self.assertEqual(dirty, [])
        with self.app.app_context():
            self.assertIsNone(db.session.get(SystemSetting, 'MAIL_SERVER').description)
            db.session.remove()


if __name__ == '__main__':
    unittest.main()
