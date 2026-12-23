"""Security review L1: the generic settings form writes only the keys its page owns.

`POST /config/settings/update` wrote every key it was sent for an admin; it skipped only a key the setting registry
owns and, for a security admin, other categories. A crafted request could overwrite the installed licence
(INTEL_LICENCE) past `licence_service.install_licence`: no signature or "older licence" check, a `settings_update`
audit row carrying the whole record, and no cache drop. The same went for a package registry profile's credential, the
branding images, a clone token and the names that stay in the environment. Checked here:

- an admin's post of INTEL_LICENCE changes nothing, writes no audit row, and is logged by name, never by value;
- every OWN_EDITOR and ENV_ONLY name (`services/setting_key_policy.py`), family members included, and a key nobody
  owns are ignored the same way, for an admin and a security admin, and the answer is the page's redirect;
- a setting the page owns, posted beside a refused key, is still saved and audited, and its audit row names only it;
- the refusal holds even if such a key were added to SETTINGS_META, and no key the page owns is refused.
"""
import logging
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_service as ls

UPDATE = '/config/settings/update'
LICENCE_ROW = '{"licence": "the installed record", "signature": "kept"}'
FORGED = 'L1-FORGED-VALUE'
#: A plain setting of the page that a security admin may change too (ai-review).
OWNED = 'AI_REVIEW_MODEL'

#: What the form must refuse: OWN_EDITOR names and family members, ENV_ONLY names and a family member, and a key no
#: list knows.
REFUSED = (
    ls.SETTING_KEY,
    'PACKAGE_REGISTRY_7_SECRET',
    'SITE_LOGO_BASE64', 'SITE_LOGO_MIME', 'FAVICON_BASE64', 'FAVICON_MIME',
    'CLONE_TOKEN_PROJECT_3', 'CLONE_TOKEN_PRODUCT_4',
    'DATABASE_URL', 'FLASK_SECRET_KEY', 'SECOPS_LICENCE_REQUIRED', 'MANUAL_SCAN_CLONE_TOKEN',
    'MANUAL_SCAN_IMAGE__Trivy',
    'L1_NOT_A_SETTING',
)


class OwnedKeysTestCase(unittest.TestCase):
    """The rule itself, without a database."""

    def test_the_licence_is_refused(self):
        from routes.config import _settings_form_owns
        self.assertEqual(ls.SETTING_KEY, 'INTEL_LICENCE')
        self.assertFalse(_settings_form_owns('INTEL_LICENCE'))

    def test_every_refused_name_is_refused(self):
        from routes.config import _settings_form_owns
        for key in REFUSED:
            with self.subTest(key=key):
                self.assertFalse(_settings_form_owns(key))

    def test_no_key_the_page_owns_is_refused(self):
        from routes.config import SETTINGS_META, _settings_form_owns
        self.assertGreater(len(SETTINGS_META), 50)
        self.assertEqual([row[0] for row in SETTINGS_META if not _settings_form_owns(row[0])], [])

    def test_a_family_entry_lists_its_members_only(self):
        from services.setting_key_policy import ENV_ONLY, OWN_EDITOR, listed_in
        self.assertTrue(listed_in('PACKAGE_REGISTRY_12_SECRET', OWN_EDITOR))
        self.assertTrue(listed_in('CLONE_TOKEN_PROJECT_9', OWN_EDITOR, ENV_ONLY))
        self.assertTrue(listed_in('MANUAL_SCAN_IMAGE__Semgrep', ENV_ONLY))
        self.assertTrue(listed_in('DATABASE_URL', OWN_EDITOR, ENV_ONLY))
        self.assertFalse(listed_in('PACKAGE_REGISTRY__SECRET', OWN_EDITOR))          # the varying part is never empty
        self.assertFalse(listed_in('PACKAGE_REGISTRY_7_SECRET_X', OWN_EDITOR))       # the whole name, not a prefix
        self.assertFalse(listed_in('MANUAL_SCAN_IMAGE_SCAN_ENABLED', ENV_ONLY))      # a setting, not the image family
        self.assertFalse(listed_in('DATABASE_URL', OWN_EDITOR))                      # only the lists asked about
        self.assertFalse(listed_in('SITE_NAME', OWN_EDITOR, ENV_ONLY))

    def test_zap_is_the_one_scanner_image_that_is_not_env_only(self):
        """ZAP-IMAGE-UI-01: the image and digest of ZAP are Settings, Runner values (registry); every other scanner's
        stay deploy configuration, and the policy names the exception instead of dropping the family."""
        from services import setting_registry as registry
        from services.setting_key_policy import ENV_ONLY, ENV_ONLY_EXCEPTIONS, listed_in
        self.assertEqual(ENV_ONLY_EXCEPTIONS, {'MANUAL_SCAN_IMAGE__ZAP', 'MANUAL_SCAN_IMAGE_DIGEST__ZAP'})
        for key in ENV_ONLY_EXCEPTIONS:
            self.assertFalse(listed_in(key, ENV_ONLY))
            self.assertIn(key, registry.SETTINGS)
        for scanner in ('Trivy', 'Semgrep', 'OSV-SCANNER', 'ZAPX'):
            self.assertTrue(listed_in(f'MANUAL_SCAN_IMAGE__{scanner}', ENV_ONLY))
            self.assertTrue(listed_in(f'MANUAL_SCAN_IMAGE_DIGEST__{scanner}', ENV_ONLY))
        self.assertIn('MANUAL_SCAN_IMAGE__{}', ENV_ONLY)        # the family stays, for every other scanner


class SettingsFormTestCase(unittest.TestCase):
    """The route (PostgreSQL)."""

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(OWNED, None)
        self._clean()

    def tearDown(self):
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(REFUSED + (OWNED,))).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.action == 'settings_update').delete(synchronize_session=False)
        self.db.session.commit()
        ls.invalidate_cache()

    def client_for(self, role):
        from flask_babel import refresh
        from models import User
        uid = f'l1-settings-{role}'
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    @staticmethod
    def flashes(client):
        with client.session_transaction() as sess:
            return [tuple(item) for item in sess.pop('_flashes', [])]

    def row(self, key):
        from models import SystemSetting
        self.db.session.expire_all()
        return self.db.session.get(SystemSetting, key)

    def audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='settings_update').order_by(AuditLog.id).all()

    def audits_naming(self, text):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter(AuditLog.detail.contains(text, autoescape=True)).all()

    def install_licence_row(self):
        self.app.config['SETTINGS_SERVICE'].set(ls.SETTING_KEY, LICENCE_ROW)
        self.assertEqual(self.row(ls.SETTING_KEY).value, LICENCE_ROW)

    def test_an_admin_post_of_the_licence_changes_nothing_and_writes_no_audit_row(self):
        self.install_licence_row()
        admin = self.client_for('admin')
        with self.assertLogs('routes.config', logging.WARNING) as logged:
            response = admin.post(UPDATE, data={ls.SETTING_KEY: FORGED, 'active_category': 'application'})
        self.assertEqual(response.status_code, 302)                     # the page's redirect, not an error page
        self.assertIn('/config/settings/application', response.headers['Location'])
        self.assertEqual(self.row(ls.SETTING_KEY).value, LICENCE_ROW)
        self.assertEqual(self.audits(), [])
        self.assertEqual(self.audits_naming(ls.SETTING_KEY), [])
        self.assertEqual(self.flashes(admin), [('info', 'No changes to save.')])
        output = '\n'.join(logged.output)
        self.assertIn("ignored 1 field(s) this page does not own: 'INTEL_LICENCE'", output)
        self.assertIn('l1-settings-admin', output)
        self.assertNotIn(FORGED, output)
        self.assertNotIn(LICENCE_ROW, output)

    def test_every_key_the_page_does_not_own_is_ignored_and_logged_for_both_roles(self):
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                client = self.client_for(role)
                data = {key: f'{FORGED}-{number}' for number, key in enumerate(REFUSED)}
                data['active_category'] = 'ai-review'
                with self.assertLogs('routes.config', logging.WARNING) as logged:
                    response = client.post(UPDATE, data=data)
                self.assertEqual(response.status_code, 302)
                output = '\n'.join(logged.output)
                self.assertIn(f'ignored {len(REFUSED)} field(s)', output)
                for key in REFUSED:
                    self.assertIsNone(self.row(key), key)
                    self.assertIn(repr(key), output)
                self.assertNotIn(FORGED, output)
                self.assertEqual(self.audits(), [])
                self.assertEqual(self.flashes(client), [('info', 'No changes to save.')])

    def test_a_setting_the_page_owns_is_still_saved_beside_a_refused_one(self):
        self.install_licence_row()
        admin = self.client_for('admin')
        with self.assertLogs('routes.config', logging.WARNING):
            response = admin.post(UPDATE, data={ls.SETTING_KEY: FORGED, OWNED: 'l1/model-saved',
                                                'active_category': 'ai-review'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.row(OWNED).value, 'l1/model-saved')
        self.assertEqual(self.row(ls.SETTING_KEY).value, LICENCE_ROW)
        [audit] = self.audits()
        self.assertIn(f'Changed 1 setting(s) in ai-review: {OWNED}:', audit.detail)
        self.assertIn('l1/model-saved', audit.detail)
        self.assertNotIn(ls.SETTING_KEY, audit.detail)
        self.assertNotIn(FORGED, audit.detail)

    def test_audit_insert_failure_keeps_all_posted_settings_unchanged(self):
        from sqlalchemy import event
        from models import AuditLog, SystemSetting
        client = self.client_for('admin')
        self.db.session.add(SystemSetting(key=OWNED, value='original-model'))
        self.db.session.commit()
        other = 'AI_REVIEW_MAX_CONCURRENT_JOBS'
        before_other = self.row(other)
        old_value = before_other.value if before_other else None

        def reject_audit(_mapper, _connection, row):
            if row.action == 'settings_update':
                raise RuntimeError('audit insert refused')

        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            with self.assertRaisesRegex(RuntimeError, 'audit insert refused'):
                client.post(UPDATE, data={OWNED: 'replacement-model', other: '3' if old_value != '3' else '4',
                                          'active_category': 'ai-review'})
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)
        self.db.session.expire_all()
        self.assertEqual(self.row(OWNED).value, 'original-model')
        stored_other = self.row(other)
        self.assertEqual(stored_other.value if stored_other else None, old_value)
        self.assertEqual(self.audits(), [])

    def test_a_normal_save_logs_nothing_about_ignored_fields(self):
        admin = self.client_for('admin')
        with self.assertNoLogs('routes.config', logging.WARNING):
            response = admin.post(UPDATE, data={OWNED: 'l1/plain-save', 'active_category': 'ai-review',
                                                'active_section': 'OpenRouter', 'csrf_token': 'x'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.row(OWNED).value, 'l1/plain-save')
        self.assertEqual(len(self.audits()), 1)

    def test_the_refusal_holds_even_if_the_key_were_listed_on_the_page(self):
        self.install_licence_row()
        admin = self.client_for('admin')
        with mock.patch.dict('routes.config.SETTINGS_KEY_CATEGORY', {ls.SETTING_KEY: 'application'}), \
                self.assertLogs('routes.config', logging.WARNING):
            admin.post(UPDATE, data={ls.SETTING_KEY: FORGED, 'active_category': 'application'})
        self.assertEqual(self.row(ls.SETTING_KEY).value, LICENCE_ROW)
        self.assertEqual(self.audits(), [])


if __name__ == '__main__':
    unittest.main()
