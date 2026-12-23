"""SET-02 group A: saving registry settings on the Threat Intel page.

Only changed fields are written; env and default values are not frozen; invalid fields say why; a confirmed flag
needs its confirmation step; roles; reset; one audit row per key; the old settings endpoint refuses registry keys.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.dashboard import AuditLog, SystemSetting

GROUP = 'threat-intel|No-Fix'
SAVE = '/config/settings/registry/save'
RESET = '/config/settings/registry/reset'
PAGE = '/config/vuln-intel'


class RegistrySaveTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.admin = User(id='s2-admin', name='Admin', email='a@s2.test'); self.admin.role = 'admin'
        self.sec = User(id='s2-sec', name='Sec', email='s@s2.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()
        for key in ('NO_FIX_EVIDENCE_MAX_AGE_DAYS', 'NO_FIX_RECHECK_INTERVAL_DAYS'):
            os.environ.pop(key, None)
        # What migrations seeded in this section (NO_FIX_AUTO_RA_ENABLED, migration 063) is not a save's doing.
        self.seeded = self._group_rows()

    def tearDown(self):
        os.environ.pop('NO_FIX_RECHECK_INTERVAL_DAYS', None)
        db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _page(self, user=None):
        self._login(user or self.admin)
        resp = self.client.get(PAGE)
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode()

    def _form(self, **changes):
        """The whole section as the page posts it: every field with its shown value, then the changes."""
        from services import setting_registry as registry
        data = {'group': GROUP}
        for spec in registry.specs_in(registry.NO_FIX_PAGE):
            value, _ = registry.current(spec)
            data[spec.key] = value
            data[f'original__{spec.key}'] = value
        data.update(changes)
        return data

    def _save(self, user=None, **changes):
        self._login(user or self.admin)
        return self.client.post(SAVE, data=self._form(**changes))

    def _row(self, key):
        db.session.expire_all()
        row = db.session.get(SystemSetting, key)
        return row.value if row else None

    def _audit(self, action='settings_update'):
        db.session.expire_all()
        return db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    def _group_rows(self):
        from services import setting_registry as registry
        db.session.expire_all()
        keys = [s.key for s in registry.specs_in(registry.NO_FIX_PAGE)]
        return {r.key: r.value for r in db.session.query(SystemSetting).filter(SystemSetting.key.in_(keys))}

    def _rows_of_group(self):
        """The section's rows a test added or changed, not the ones the migrations seeded."""
        return {key: value for key, value in self._group_rows().items() if self.seeded.get(key) != value}

    # -- only what changed -----------------------------------------------------

    def test_one_change_writes_one_row_and_one_audit(self):
        self._save(NO_FIX_EVIDENCE_MAX_AGE_DAYS='21')
        self.assertEqual(self._rows_of_group(), {'NO_FIX_EVIDENCE_MAX_AGE_DAYS': '21'})
        [row] = self._audit()
        self.assertEqual(row.target_id, 'NO_FIX_EVIDENCE_MAX_AGE_DAYS')
        self.assertIn('14 (default) → 21 (database)', row.detail)

    def test_an_environment_value_is_not_frozen_into_the_database(self):
        os.environ['NO_FIX_RECHECK_INTERVAL_DAYS'] = '3'
        html = self._page()
        self.assertIn('data-setting="NO_FIX_RECHECK_INTERVAL_DAYS"', html)
        self._save(NO_FIX_EVIDENCE_MAX_AGE_DAYS='20')
        self.assertNotIn('NO_FIX_RECHECK_INTERVAL_DAYS', self._rows_of_group())

    def test_two_changes_two_audit_rows(self):
        self._save(NO_FIX_EVIDENCE_MAX_AGE_DAYS='20', NO_FIX_TARGET_BRANCH_POLICY='manual')
        self.assertEqual({r.target_id for r in self._audit()},
                         {'NO_FIX_EVIDENCE_MAX_AGE_DAYS', 'NO_FIX_TARGET_BRANCH_POLICY'})

    def test_an_invalid_field_is_not_saved_and_the_others_are(self):
        self._save(NO_FIX_EVIDENCE_MAX_AGE_DAYS='999', NO_FIX_RECHECK_INTERVAL_DAYS='2')
        self.assertEqual(self._rows_of_group(), {'NO_FIX_RECHECK_INTERVAL_DAYS': '2'})
        html = self._page()
        self.assertIn('data-error="NO_FIX_EVIDENCE_MAX_AGE_DAYS"', html)
        self.assertIn('Enter a number from 1 to 365.', html)

    def test_the_backoff_cap_may_not_fall_below_the_retry_days(self):
        self._save(NO_FIX_BACKOFF_CAP_DAYS='5')                        # unknown retry days is 7
        self.assertEqual(self._rows_of_group(), {})
        self.assertIn('Must be at least the unknown-retry days (7).', self._page())
        self._save(NO_FIX_BACKOFF_CAP_DAYS='5', NO_FIX_UNKNOWN_RETRY_DAYS='3')
        self.assertEqual(self._rows_of_group(), {'NO_FIX_BACKOFF_CAP_DAYS': '5', 'NO_FIX_UNKNOWN_RETRY_DAYS': '3'})

    def test_keys_outside_the_registry_group_are_ignored(self):
        # VULN_INTEL_AUTO_FETCH_ENABLED is registered, but in the other Threat Intel section: this form ignores it too.
        before = {k: self._row(k) for k in ('MAIL_PASSWORD', 'API_KEY', 'VULN_INTEL_AUTO_FETCH_ENABLED')}
        self._save(MAIL_PASSWORD='x', VULN_INTEL_AUTO_FETCH_ENABLED='true', API_KEY='y')
        self.assertEqual({k: self._row(k) for k in before}, before)
        self.assertEqual(self._audit(), [])

    def test_an_unknown_group_is_refused(self):
        self._login(self.admin)
        self.assertEqual(self.client.post(SAVE, data={'group': 'mail|Server'}).status_code, 400)

    # -- the confirmed flag ------------------------------------------------------

    def test_a_confirmed_flag_without_confirmation_changes_nothing(self):
        self._save(NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='true')
        self.assertIsNone(self._row('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES'))
        self.assertEqual(self._audit(), [])
        html = self._page()
        self.assertIn('data-confirmation="NO_FIX_TRUST_LOCAL_ADVISORY_RANGES"', html)
        self.assertIn('Relaxes risk acceptance', html)

    def test_the_confirmation_step_writes_one_row_and_one_audit(self):
        self._save(NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='true',
                   confirm__NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='yes')
        self.assertEqual(self._row('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES'), 'true')
        [row] = self._audit()
        self.assertIn('false (default) → true (database)', row.detail)
        self.assertNotIn('data-confirmation=', self._page())

    def test_cancelling_the_confirmation_drops_it(self):
        self._save(NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='true')
        self._login(self.admin)
        self.client.post(SAVE, data={'group': GROUP, 'cancel_confirmation': '1'})
        self.assertNotIn('data-confirmation=', self._page())
        self.assertIsNone(self._row('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES'))

    # -- roles -----------------------------------------------------------------

    def test_a_security_admin_saves_the_group_but_not_the_admin_flag(self):
        self._save(self.sec, NO_FIX_EVIDENCE_MAX_AGE_DAYS='30', NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='true',
                   confirm__NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='yes')
        self.assertEqual(self._rows_of_group(), {'NO_FIX_EVIDENCE_MAX_AGE_DAYS': '30'})
        html = self._page(self.sec)
        self.assertRegex(html, r'id="reg-NO_FIX_TRUST_LOCAL_ADVISORY_RANGES"[^>]*disabled')

    def test_a_developer_cannot_post(self):
        dev = User(id='s2-dev', name='Dev', email='d@s2.test'); dev.role = 'developer'
        db.session.add(dev); db.session.commit()
        self._save(dev, NO_FIX_EVIDENCE_MAX_AGE_DAYS='30')
        self.assertEqual(self._rows_of_group(), {})

    # -- source and reset ----------------------------------------------------------

    def test_source_badges_and_reset(self):
        os.environ['NO_FIX_RECHECK_INTERVAL_DAYS'] = '3'
        self._save(NO_FIX_EVIDENCE_MAX_AGE_DAYS='21')
        html = self._page()
        for key, source in (('NO_FIX_EVIDENCE_MAX_AGE_DAYS', 'database'), ('NO_FIX_RECHECK_INTERVAL_DAYS', 'env'),
                            ('NO_FIX_CATCHUP_PAGE_SIZE', 'default')):
            block = html[html.index(f'data-setting="{key}"'):]
            block = block[:block.index('</div>\n</div>') if '</div>\n</div>' in block else 3000]
            self.assertIn(f'data-source="{source}"', block[:3000], key)
        self._login(self.admin)
        self.client.post(RESET, data={'key': 'NO_FIX_EVIDENCE_MAX_AGE_DAYS'})
        self.assertIsNone(self._row('NO_FIX_EVIDENCE_MAX_AGE_DAYS'))
        [row] = self._audit('settings_reset')
        self.assertIn('21 (database) → 14 (default)', row.detail)

    def test_reset_of_an_admin_key_by_a_security_admin_is_refused(self):
        self._save(NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='true', confirm__NO_FIX_TRUST_LOCAL_ADVISORY_RANGES='yes')
        self._login(self.sec)
        self.client.post(RESET, data={'key': 'NO_FIX_TRUST_LOCAL_ADVISORY_RANGES'})
        self.assertEqual(self._row('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES'), 'true')

    # -- audit of a secret, the old endpoint, effect -----------------------------

    def test_a_secret_key_is_never_written_into_the_audit(self):
        # INT-03 part 2: only the write-only `secret` type is secret (another type's value is printed into the page),
        # so the test key is one; tests/test_int_03_settings.py checks the page and the other answers.
        from services import setting_registry as registry
        spec = registry.SettingSpec('NO_FIX_TEST_SECRET', 'secret', '', registry.NO_FIX_PAGE, 'Secret')
        with mock.patch.dict(registry.SETTINGS, {spec.key: spec}), \
                mock.patch.object(registry, '_SPECS', registry._SPECS + (spec,)):
            self._save(NO_FIX_TEST_SECRET='sfk_Seven7')
            self.assertEqual(self._row('NO_FIX_TEST_SECRET'), 'sfk_Seven7')
        [row] = self._audit()
        self.assertIn('*** (default) → *** (database)', row.detail)
        self.assertNotIn('Seven7', row.detail)

    def test_the_old_settings_endpoint_refuses_registry_keys(self):
        self._login(self.admin)
        resp = self.client.post('/config/settings/update', data={
            'NO_FIX_TRUST_LOCAL_ADVISORY_RANGES': 'true', 'NO_FIX_EVIDENCE_MAX_AGE_DAYS': '999',
            'active_category': 'application'}, follow_redirects=True)
        self.assertIsNone(self._row('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES'))
        self.assertIsNone(self._row('NO_FIX_EVIDENCE_MAX_AGE_DAYS'))
        self.assertIn('2 settings have their own section with validation and were not saved here.',
                      resp.data.decode())

    def test_a_saved_value_is_read_on_the_next_use(self):
        from services.no_fix_auto_ra_service import _no_fix_queue_setting
        # NOFIX-BOUNDS-01: NO_FIX_RECHECK_ROW_LIMIT, the key this used, is gone; any int key of the group shows it.
        self.assertEqual(_no_fix_queue_setting('NO_FIX_ROUTE_REQUEUE_LIMIT'), 2000)
        self._save(NO_FIX_ROUTE_REQUEUE_LIMIT='250')
        self.assertEqual(_no_fix_queue_setting('NO_FIX_ROUTE_REQUEUE_LIMIT'), 250)

    def test_page_shows_basic_fields_and_advanced_under_details(self):
        html = self._page()
        section = html[html.index('id="registry-threat-intel-no-fix"'):]
        self.assertLess(section.index('data-setting="NO_FIX_TARGET_BRANCH_POLICY"'), section.index('<details'))
        self.assertGreater(section.index('data-setting="NO_FIX_CATCHUP_PAGE_SIZE"'), section.index('<details'))


if __name__ == '__main__':
    unittest.main()
