"""SET-02 follow-up to SET-04: the Threat Intel page's two switches are registry settings.

`NO_FIX_AUTO_RA_ENABLED` and `VULN_INTEL_AUTO_FETCH_ENABLED` were saved by a form of the page's own that wrote both
keys on every Save and left one audit row naming both. They had no source badge and no changed-only save, and a full
admin could write either through the old settings endpoint without any check (SET-04 listed both in KNOWN_GAPS).
Now they are the first rows of the No-Fix and the feeds sections: changed fields only, one audit row per key, the
No-Fix switch admin-only and confirmed (it lets the application risk-accept findings with no approver).
"""
import ast
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from services import setting_key_policy as policy
from services import setting_registry as registry

ROOT = Path(__file__).resolve().parent.parent
FETCH, NO_FIX = 'VULN_INTEL_AUTO_FETCH_ENABLED', 'NO_FIX_AUTO_RA_ENABLED'
SOURCES, NO_FIX_GROUP = 'threat-intel|Sources and threshold', 'threat-intel|No-Fix'
SAVE, RESET, PAGE = '/config/settings/registry/save', '/config/settings/registry/reset', '/config/vuln-intel'


class SwitchRegistryTestCase(unittest.TestCase):

    def test_the_fetch_switch_heads_the_feeds_section_for_security_admins(self):
        spec = registry.spec_for(FETCH)
        self.assertEqual((spec.type, spec.default, spec.group), ('bool', False, registry.INTEL_SOURCES_PAGE))
        self.assertEqual((spec.edit_role, spec.confirm), ('security_config', False))
        self.assertEqual(registry.specs_in(registry.INTEL_SOURCES_PAGE)[0].key, FETCH)

    def test_the_no_fix_switch_heads_its_section_admin_only_and_confirmed(self):
        spec = registry.spec_for(NO_FIX)
        self.assertEqual((spec.type, spec.default, spec.group), ('bool', False, registry.NO_FIX_PAGE))
        self.assertEqual((spec.edit_role, spec.confirm), ('admin', True))
        self.assertTrue(str(spec.warning))
        self.assertEqual(registry.specs_in(registry.NO_FIX_PAGE)[0].key, NO_FIX)

    def test_neither_is_a_known_gap_any_more(self):
        for key in (FETCH, NO_FIX):
            self.assertNotIn(key, policy.KNOWN_GAPS)
            self.assertIn(key, registry.TAKEN_OVER_FROM_OLD_FORMS)

    def test_the_seeds_write_the_registry_defaults(self):
        source = (ROOT / 'services/migration_service.py').read_text()
        for key in (FETCH, NO_FIX):
            self.assertIn(f"('{key}', '{registry.stored(registry.spec_for(key), registry.default_of(key))}',", source)

    def test_readers_take_the_default_from_the_registry(self):
        """No reader of either key repeats the default as a literal True/False next to it."""
        reads, literal = [], []
        for path in ('app.py', 'routes/config.py', 'services/import_service.py', 'services/retro_service.py',
                     'services/intel_chain_service.py'):
            tree = ast.parse((ROOT / path).read_text())
            parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
                        and node.args[0].value in (FETCH, NO_FIX)):
                    continue
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', '')
                reader = node
                if name == 'get':           # settings.get(KEY) inside parse_bool(..., default, key=KEY)
                    reader = parent.get(node)
                    if not (isinstance(reader, ast.Call) and getattr(reader.func, 'id', '') == 'parse_bool'):
                        continue
                elif name != 'get_bool':
                    continue
                reads.append(f'{path}:{node.lineno}')
                if len(reader.args) > 1 and isinstance(reader.args[1], ast.Constant):
                    literal.append(f'{path}:{node.lineno} {node.args[0].value}')
        # Both daily jobs (steps of the threat intel chain), the import trigger, the two No-Fix pages and the retro card.
        self.assertGreaterEqual(len(reads), 6, reads)
        self.assertEqual(literal, [], 'a reader repeats the default: take it from registry.default_of(key)')


class _PageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='ti-admin', name='A', email='a@ti.test'); self.admin.role = 'admin'
        self.sec = User(id='ti-sec', name='S', email='s@ti.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()
        for key in (FETCH, NO_FIX):
            os.environ.pop(key, None)

    def tearDown(self):
        for key in (FETCH, NO_FIX):
            os.environ.pop(key, None)
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ----------------------------------------------------------------------------------------------

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _page(self, user=None):
        self._login(user or self.admin)
        resp = self.client.get(PAGE)
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode()

    def _row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    def _drop_row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.query(SystemSetting).filter_by(key=key).delete()
        self.db.session.commit()

    def _set_row(self, key, value):
        from models.dashboard import SystemSetting
        self._drop_row(key)
        self.db.session.add(SystemSetting(key=key, value=value))
        self.db.session.commit()

    def _audit(self, action='settings_update'):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    def _form(self, group, page, **changes):
        """The whole section as the browser posts it: every field with the value it showed, then the changes."""
        self.db.session.expire_all()        # what the page would show now, not what this session loaded earlier
        data = {'group': group}
        for spec in registry.specs_in(page):
            value = registry.to_page(spec, registry.current(spec)[0])
            data[spec.key] = value
            data[f'original__{spec.key}'] = value
        data.update(changes)
        return data

    def _save(self, group, page, user=None, **changes):
        self._login(user or self.admin)
        return self.client.post(SAVE, data=self._form(group, page, **changes))

    def _save_sources(self, user=None, **changes):
        return self._save(SOURCES, registry.INTEL_SOURCES_PAGE, user, **changes)

    def _save_no_fix(self, user=None, **changes):
        return self._save(NO_FIX_GROUP, registry.NO_FIX_PAGE, user, **changes)


class SwitchPageTestCase(_PageTestCase):

    def test_the_switches_are_rows_of_their_sections_not_a_form_of_their_own(self):
        html = self._page()
        for gone in ('name="auto_fetch_enabled"', 'name="no_fix_auto_ra_enabled"', 'value="save_settings"',
                     'id="autoFetch"', 'id="noFixAutoRA"'):
            self.assertNotIn(gone, html)
        sources = html.index(f'data-registry-group="{SOURCES}"')
        no_fix = html.index(f'data-registry-group="{NO_FIX_GROUP}"')
        self.assertLess(sources, no_fix)
        self.assertTrue(sources < html.index(f'data-setting="{FETCH}"') < no_fix)
        self.assertGreater(html.index(f'data-setting="{NO_FIX}"'), no_fix)
        self.assertLess(html.index(f'data-setting="{NO_FIX}"'), html.index('data-setting="NO_FIX_EVIDENCE_MAX_AGE_DAYS"'))
        # The AIR-01 note still sits under each switch, from the registry row.
        for key in (FETCH, NO_FIX):
            self.assertIn(f'data-network-note="{key}"', html)

    def test_the_no_fix_dashboard_opens_the_settings_at_its_switch(self):
        self._login(self.admin)
        html = self.client.get('/config/no-fix-auto-ra').data.decode()
        self.assertIn(f'href="{PAGE}#{registry.anchor_of(registry.NO_FIX_PAGE)}"', html)
        self.assertIn(f'id="{registry.anchor_of(registry.NO_FIX_PAGE)}"', self._page())

    def test_each_switch_shows_where_its_value_comes_from(self):
        self._drop_row(FETCH)
        os.environ[NO_FIX] = 'true'
        self._drop_row(NO_FIX)
        html = self._page()
        for key, source in ((FETCH, 'default'), (NO_FIX, 'env')):
            block = html[html.index(f'data-setting="{key}"'):]
            self.assertIn(f'data-source="{source}"', block[:block.index('</select>') + 700], key)
        self._set_row(FETCH, 'true')
        html = self._page()
        block = html[html.index(f'data-setting="{FETCH}"'):]
        self.assertIn('data-source="database"', block[:block.index('</select>') + 700])

    # -- one switch changed, one audit row ----------------------------------------------------------------------

    def test_one_switch_changed_writes_one_audit_row_for_that_key_only(self):
        """The old form wrote both keys on every Save and left one audit row naming both."""
        self._save_sources(**{FETCH: 'true'})
        self.assertEqual(self._row(FETCH), 'true')
        [row] = self._audit()
        self.assertEqual(row.target_id, FETCH)
        self.assertRegex(row.detail, rf'^{FETCH}: false \((database|default)\) → true \(database\)$')
        self.assertNotIn(NO_FIX, row.detail)
        self.assertNotEqual(self._row(NO_FIX), 'true')
        self.assertEqual(self._audit('update_vuln_intel_settings'), [])

    def test_the_no_fix_switch_changed_with_its_confirmation_writes_one_audit_row_for_that_key_only(self):
        self._save_no_fix(**{NO_FIX: 'true', f'confirm__{NO_FIX}': 'yes'})
        self.assertEqual(self._row(NO_FIX), 'true')
        [row] = self._audit()
        self.assertEqual(row.target_id, NO_FIX)
        self.assertRegex(row.detail, rf'^{NO_FIX}: false \((database|default)\) → true \(database\)$')
        self.assertNotEqual(self._row(FETCH), 'true')
        self.assertEqual(self._audit('update_vuln_intel_settings'), [])

    def test_a_save_that_leaves_both_switches_as_shown_writes_neither(self):
        """Another field changes, the switches come back as shown: neither key is written or audited."""
        self._set_row(FETCH, 'true')
        self._set_row(NO_FIX, 'true')
        self._save_sources(EPSS_THRESHOLD='0.3')
        self._save_no_fix(NO_FIX_EVIDENCE_MAX_AGE_DAYS='21')
        self.assertEqual({r.target_id for r in self._audit()}, {'EPSS_THRESHOLD', 'NO_FIX_EVIDENCE_MAX_AGE_DAYS'})
        self.assertEqual((self._row(FETCH), self._row(NO_FIX)), ('true', 'true'))

    def test_a_save_with_nothing_changed_writes_nothing(self):
        before = (self._row(FETCH), self._row(NO_FIX))
        self._save_sources()
        self._save_no_fix()
        self.assertEqual(self._audit(), [])
        self.assertEqual((self._row(FETCH), self._row(NO_FIX)), before)

    def test_an_environment_value_is_not_frozen_into_the_database(self):
        self._drop_row(FETCH)
        os.environ[FETCH] = 'true'
        self._save_sources(EPSS_THRESHOLD='0.3')
        self.assertIsNone(self._row(FETCH))
        self.assertEqual([r.target_id for r in self._audit()], ['EPSS_THRESHOLD'])

    # -- the confirmation and the roles --------------------------------------------------------------------------

    def test_the_no_fix_switch_without_its_confirmation_changes_nothing_and_asks(self):
        before = self._row(NO_FIX)
        self._save_no_fix(**{NO_FIX: 'true'})
        self.assertEqual(self._row(NO_FIX), before)
        self.assertEqual(self._audit(), [])
        html = self._page()
        card = html[html.index(f'data-confirmation="{NO_FIX}"'):]
        self.assertIn('There is no approver', card[:card.index('</form>')])
        self.assertIn('Confirm change', card[:card.index('</form>')])
        # Declining drops it.
        self._login(self.admin)
        self.client.post(SAVE, data={'group': NO_FIX_GROUP, 'cancel_confirmation': '1'})
        self.assertNotIn('data-confirmation=', self._page())
        self.assertEqual(self._row(NO_FIX), before)

    def test_the_fetch_switch_needs_no_confirmation(self):
        self._save_sources(**{FETCH: 'true'})
        self.assertEqual(self._row(FETCH), 'true')
        self.assertNotIn('data-confirmation=', self._page())

    def test_a_security_admin_sets_the_fetch_switch_but_not_the_no_fix_switch(self):
        self._save_sources(self.sec, **{FETCH: 'true'})
        self.assertEqual(self._row(FETCH), 'true')
        before = self._row(NO_FIX)
        self._save_no_fix(self.sec, **{NO_FIX: 'true', f'confirm__{NO_FIX}': 'yes'})
        self.assertEqual(self._row(NO_FIX), before)
        self.assertEqual([r.target_id for r in self._audit()], [FETCH])
        html = self._page(self.sec)
        self.assertRegex(html, rf'id="reg-{NO_FIX}"[^>]*disabled')
        self.assertNotRegex(html, rf'id="reg-{FETCH}"[^>]*disabled')

    def test_reset_puts_a_switch_back_to_the_environment_or_default_and_is_audited(self):
        self._save_sources(**{FETCH: 'true'})
        self._login(self.admin)
        self.client.post(RESET, data={'key': FETCH})
        self.assertIsNone(self._row(FETCH))
        [row] = self._audit('settings_reset')
        self.assertEqual((row.target_id, row.detail), (FETCH, f'{FETCH}: true (database) → false (default)'))

    # -- the old ways in are closed ------------------------------------------------------------------------------

    def test_the_old_form_posted_by_a_page_opened_before_the_change_writes_nothing(self):
        before = (self._row(FETCH), self._row(NO_FIX))
        self._login(self.admin)
        resp = self.client.post(PAGE, data={'action': 'save_settings', 'auto_fetch_enabled': '1',
                                            'no_fix_auto_ra_enabled': '1'}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn('are saved from their own sections now', resp.data.decode())
        self.assertEqual((self._row(FETCH), self._row(NO_FIX)), before)
        self.assertEqual(self._audit() + self._audit('update_vuln_intel_settings'), [])

    def test_the_old_settings_endpoint_refuses_both_keys(self):
        """A full admin could write either through the settings page's endpoint: they had no registry entry."""
        before = (self._row(FETCH), self._row(NO_FIX))
        self._login(self.admin)
        resp = self.client.post('/config/settings/update', data={
            FETCH: 'true', NO_FIX: 'true', 'active_category': 'application'}, follow_redirects=True)
        self.assertEqual((self._row(FETCH), self._row(NO_FIX)), before)
        self.assertIn('2 settings have their own section with validation and were not saved here.',
                      resp.data.decode())

    def test_a_saved_switch_is_what_the_readers_see_on_their_next_use(self):
        from services.settings_service import SettingsService

        def read(key):                      # the way the jobs and the import read it, from a fresh session
            self.db.session.expire_all()
            return SettingsService(self.app).get_bool(key, registry.default_of(key))
        self.assertFalse(read(NO_FIX))
        self._save_no_fix(**{NO_FIX: 'true', f'confirm__{NO_FIX}': 'yes'})
        self.assertTrue(read(NO_FIX))
        self._save_sources(**{FETCH: 'true'})
        self.assertTrue(read(FETCH))
        self._save_no_fix(**{NO_FIX: 'false', f'confirm__{NO_FIX}': 'yes'})
        self.assertFalse(read(NO_FIX))
        self.assertTrue(read(FETCH))


class ScheduledSwitchJobsTestCase(unittest.TestCase):
    """The two daily jobs read their switch with the registry default. Since OPS-02 part B they are steps of the
    nightly threat intel chain (services/intel_chain_service.py), which the scheduler registers inside `create_app()`
    and which catches and logs a failed step, so a broken read would switch the job off without a failing request:
    call the steps themselves, the way the chain does, in an app context of the app that registered them (the pattern
    test_bug_07_ra_revalidation_producer uses: lock taken, scheduler never started)."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        with patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '',
                                     'REDIS_URL': ''}), \
                patch('fcntl.lockf'), patch('flask_apscheduler.APScheduler.start'):
            from app import create_app
            cls.app = create_app()
        cls.app.config['TESTING'] = True

    def setUp(self):
        self.assertIsNotNone(self.app.apscheduler.get_job('intel_chain_job'), 'the threat intel chain is registered')
        for key in (FETCH, NO_FIX):
            os.environ.pop(key, None)

    def run_step(self, name):
        """One step of the chain, as the chain runs it."""
        from services import intel_chain_service
        with self.app.app_context():
            getattr(intel_chain_service, name)(self.app)

    def _switch(self, key, value):
        """Store `value` (None: no row at all) the way the settings page would."""
        from models import db
        from models.dashboard import SystemSetting
        with self.app.app_context():
            row = db.session.get(SystemSetting, key)
            if value is None:
                if row is not None:
                    db.session.delete(row)
            elif row is None:
                db.session.add(SystemSetting(key=key, value=value))
            else:
                row.value = value
            db.session.commit()

    def test_the_fetch_job_is_off_until_the_switch_is_on(self):
        for stored in (None, 'false'):
            self._switch(FETCH, stored)
            with patch('services.vuln_intel_service._claim_vuln_intel_daily_slot', return_value=True) as claim, \
                    patch('services.vuln_intel_service.fetch_and_ingest_epss') as epss, \
                    patch('services.vuln_intel_service.fetch_and_ingest_kev') as kev:
                self.run_step('run_vuln_intel_fetch')
            with self.subTest(stored=stored):
                claim.assert_not_called()
                epss.assert_not_called()
                kev.assert_not_called()
        self._switch(FETCH, 'true')
        with patch('services.vuln_intel_service._claim_vuln_intel_daily_slot', return_value=True) as claim, \
                patch('services.vuln_intel_service.fetch_and_ingest_epss') as epss, \
                patch('services.vuln_intel_service.fetch_and_ingest_kev') as kev:
            self.run_step('run_vuln_intel_fetch')
        claim.assert_called_once()
        epss.assert_called_once()
        kev.assert_called_once()

    def test_the_no_fix_job_accepts_nothing_new_until_the_switch_is_on(self):
        for stored in (None, 'false'):
            self._switch(NO_FIX, stored)
            with patch('services.job_claim_service.claim_date', return_value=True) as claim, \
                    patch('services.no_fix_auto_ra_service.run_no_fix_daily_job') as run:
                self.run_step('run_no_fix_auto_ra')
            with self.subTest(stored=stored):      # nothing tracked either: the job has nothing to do
                claim.assert_not_called()
                run.assert_not_called()
        self._switch(NO_FIX, 'true')
        with patch('services.job_claim_service.claim_date', return_value=True) as claim, \
                patch('services.no_fix_auto_ra_service.run_no_fix_daily_job') as run:
            self.run_step('run_no_fix_auto_ra')
        claim.assert_called_once()
        run.assert_called_once()
        self.assertIs(run.call_args.kwargs['allow_new_acceptances'], True)


if __name__ == '__main__':
    unittest.main()
