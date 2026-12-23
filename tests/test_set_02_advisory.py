"""The Advisory tab (organizer, 2026-09-30): advisory data and the package content check in one place.

Also locks the bug the move closes: /config/vuln-intel's Save wrote VULN_INTEL_ADVISORY_ECOSYSTEMS back to its
default every time (the form had no field for it).
"""
import io
import os
import re
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse

DATA, CONTENT = 'advisory|Advisory data', 'advisory|Package matching and content check'
MOVED = ('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'VULN_INTEL_ADVISORY_ECOSYSTEMS', 'ADV_CONTENT_CHECK_ENABLED',
         'ADV_CONTENT_AUTO_DISMISS_ENABLED')


class AdvisoryRegistryTestCase(unittest.TestCase):

    def test_sections_and_roles(self):
        groups = {s.key: s for s in registry.SETTINGS.values() if s.group[0] == 'advisory'}
        # MOVED came from older forms. Three keys were born in the registry instead: the OSV bucket URL, ADV-15's
        # switch for downloading from the public registries (split off ADV_CONTENT_CHECK_ENABLED by migration 177),
        # ADV-25's kernel header rule, ADV-29's cross-ecosystem rule, CPE-EXTRAS-02's pip extras CPE rule and ADV-14's derived findings. CPE-02 part 4's CPE check section adds its two
        # switches and the optional NVD API key (a write-only secret only an administrator sets). CVP-11 adds the
        # switch for NVD's content sync: a security_config switch, confirmed (its warning names services.nvd.nist.gov
        # and the volume of the first fill, plan CVP-11 "Anahtar").
        self.assertEqual(set(groups), set(MOVED) | {'VULN_INTEL_OSV_BASE_URL', 'ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED',
                                                    'OS_KERNEL_HEADER_AUTO_FP_ENABLED', 'ADV_DERIVED_FINDINGS_ENABLED',
                                                    'ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED', 'CPE_EXTRAS_AUTO_FP_ENABLED',
                                                    'MALICIOUS_PACKAGE_FINDINGS_ENABLED',
                                                    'INVENTORY_MATCH_FINDINGS_ENABLED',
                                                    'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED',
                                                    'CPE_CHECK_ENABLED', 'CPE_NVD_FETCH_ENABLED', 'NVD_API_KEY',
                                                    'NVD_CVE_CONTENT_SYNC_ENABLED'})
        content_sync = groups.pop('NVD_CVE_CONTENT_SYNC_ENABLED')
        self.assertEqual((content_sync.type, content_sync.default, content_sync.edit_role, content_sync.confirm),
                         ('bool', False, 'admin', True))   # a confirmed switch is admin only (SET-02)
        self.assertTrue(content_sync.warning)
        nvd_key = groups.pop('NVD_API_KEY')
        self.assertEqual((nvd_key.type, nvd_key.edit_role), ('secret', 'admin'))
        public = groups['ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED']
        self.assertEqual((public.group, public.edit_role), (registry.group_from(CONTENT), 'security_config'))
        for key in ('ADV_CONTENT_AUTO_DISMISS_ENABLED', 'OS_KERNEL_HEADER_AUTO_FP_ENABLED', 'ADV_DERIVED_FINDINGS_ENABLED',
                    'ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED', 'CPE_EXTRAS_AUTO_FP_ENABLED',
                    'MALICIOUS_PACKAGE_FINDINGS_ENABLED', 'INVENTORY_MATCH_FINDINGS_ENABLED',
                    'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED'):
            closing = groups.pop(key)
            self.assertEqual((closing.edit_role, closing.confirm), ('admin', True))
        self.assertEqual({s.edit_role for s in groups.values()}, {'security_config'})

    def test_the_moved_keys_left_their_old_places(self):
        from routes.config import SETTINGS_KEY_CATEGORY, SETTINGS_SELECT_TOGGLES, SETTINGS_SWITCHES
        for key in MOVED:
            self.assertNotIn(key, SETTINGS_KEY_CATEGORY)
            self.assertNotIn(key, SETTINGS_SWITCHES)
            self.assertNotIn(key, SETTINGS_SELECT_TOGGLES)
        self.assertLessEqual(set(MOVED), set(registry.TAKEN_OVER_FROM_OLD_FORMS))
        # ADV_CONTENT_MAX_ARTIFACT_MB is gone everywhere: 0.7.9 made it a constant and migration 168 deleted its row.
        self.assertNotIn('ADV_CONTENT_MAX_ARTIFACT_MB', SETTINGS_KEY_CATEGORY)
        self.assertIsNone(registry.spec_for('ADV_CONTENT_MAX_ARTIFACT_MB'))

    def test_ecosystems_are_a_multi_choice_stored_canonically(self):
        spec = registry.spec_for('VULN_INTEL_ADVISORY_ECOSYSTEMS')
        self.assertEqual(parse(spec, 'npm,pypi,maven,nuget,go'), 'npm,PyPI,Maven,NuGet,Go')   # what the old form wrote
        self.assertEqual(parse(spec, 'Go, npm'), 'npm,Go')
        for bad in ('', 'npm,cobol', ',,'):
            with self.subTest(bad), self.assertRaises(SettingValueError):
                parse(spec, bad)

    def test_readers_take_their_defaults_from_the_registry(self):
        from services import vuln_intel_service
        from services.advisory_content_service import auto_dismiss_enabled, content_check_enabled

        class Empty:
            def get(self, key, default=None):
                return default
        self.assertEqual(vuln_intel_service.DEFAULT_ADVISORY_ECOSYSTEMS,
                         ['npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'RubyGems', 'Packagist'])   # ADV-20
        self.assertFalse(content_check_enabled(Empty()))
        self.assertFalse(auto_dismiss_enabled(Empty()))


class AdvisoryTabTestCase(unittest.TestCase):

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
        self.admin = User(id='adv-admin', name='A', email='a@adv.test'); self.admin.role = 'admin'
        self.sec = User(id='adv-sec', name='S', email='s@adv.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _page(self, user=None, path='/config/settings/advisory'):
        self._login(user or self.admin)
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode()

    def _row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    def _set(self, **values):
        from models.dashboard import SystemSetting
        for key, value in values.items():
            row = self.db.session.get(SystemSetting, key)
            if row is None:
                self.db.session.add(SystemSetting(key=key, value=value))
            else:
                row.value = value
        self.db.session.commit()

    def _form(self, group, page, **changes):
        from werkzeug.datastructures import MultiDict
        data = MultiDict([('group', group)])
        for spec in registry.specs_in(page):
            value = registry.to_page(spec, registry.current(spec)[0])
            data.add(f'original__{spec.key}', value)
            if spec.key in changes:
                continue
            if spec.type == 'multi':
                data.add(spec.key, '')
                for item in value.split(','):
                    data.add(spec.key, item)
            else:
                data.add(spec.key, value)
        for key, value in changes.items():
            for item in (value if isinstance(value, list) else [value]):
                data.add(key, item)
        return data

    def _save(self, group, page, user=None, **changes):
        self._login(user or self.admin)
        return self.client.post('/config/settings/registry/save', data=self._form(group, page, **changes))

    def _dry_run(self, summary):
        from models.native import NativeAdvisoryContentRun
        self.db.session.add(NativeAdvisoryContentRun(computed_at=datetime(2026, 9, 30, 8, 15), trigger='manual',
                                                     summary=summary))
        self.db.session.commit()

    # -- the tab -------------------------------------------------------------------

    def test_the_tab_has_its_sections_and_no_empty_old_form(self):
        html = self._page(self.sec)
        for group in (DATA, CONTENT):
            self.assertIn(f'data-registry-group="{group}"', html)
        # INT-09 part 8: the live GitHub lookup is gone, and with it the section that held only its switch.
        self.assertNotIn('Advisory in AI review', html)
        self.assertNotIn('AI_REVIEW_ADVISORY_LOOKUP_ENABLED', html)
        self.assertNotIn('id="settingsForm"', html)
        self.assertIn("/config/settings/advisory", html)                 # sidebar link
        self.assertNotIn('Enable TLS Encryption', html)
        self.assertRegex(html, re.compile(r'data-setting="ADV_CONTENT_AUTO_DISMISS_ENABLED".*?'
                                          r'id="reg-ADV_CONTENT_AUTO_DISMISS_ENABLED"[^>]*disabled', re.S))
        self.assertNotRegex(html, re.compile(r'id="reg-ADV_CONTENT_CHECK_ENABLED"[^>]*disabled'))

    def test_the_old_places_point_to_the_tab(self):
        ai = self._page(path='/config/settings/ai-review')
        self.assertIn('data-moved-note="advisory"', ai)
        for key in ('ADV_CONTENT_CHECK_ENABLED', 'ADV_CONTENT_AUTO_DISMISS_ENABLED'):
            self.assertNotIn(f'name="{key}"', ai)
        intel = self._page(path='/config/vuln-intel')
        self.assertIn('data-moved-note="advisory"', intel)
        self.assertNotIn('advisory_auto_fetch_enabled', intel)
        self.assertNotIn('upload_advisory', intel)

    # -- ecosystems: the overwrite bug, and the multi-select ---------------------

    def test_saving_the_vuln_intel_page_no_longer_resets_the_ecosystems(self):
        self._set(VULN_INTEL_ADVISORY_ECOSYSTEMS='npm,Go')
        # The Threat Intel page saves through its registry sections now (the daily-fetch switch is in the feeds
        # section). The form that wrote the ecosystems back to the default on every save is gone: a page opened
        # before that change may still post it, and it writes nothing.
        self._save('threat-intel|Sources and threshold', registry.INTEL_SOURCES_PAGE, VULN_INTEL_AUTO_FETCH_ENABLED='true')
        self.assertEqual(self._row('VULN_INTEL_AUTO_FETCH_ENABLED'), 'true')
        self.assertEqual(self._row('VULN_INTEL_ADVISORY_ECOSYSTEMS'), 'npm,Go')
        self._login(self.admin)
        self.client.post('/config/vuln-intel', data={'action': 'save_settings', 'auto_fetch_enabled': '1'})
        self.assertEqual(self._row('VULN_INTEL_ADVISORY_ECOSYSTEMS'), 'npm,Go')

    def test_choosing_ecosystems(self):
        self._save(DATA, registry.ADVISORY_DATA_PAGE, VULN_INTEL_ADVISORY_ECOSYSTEMS=['', 'Go', 'npm'])
        self.assertEqual(self._row('VULN_INTEL_ADVISORY_ECOSYSTEMS'), 'npm,Go')
        self._save(DATA, registry.ADVISORY_DATA_PAGE, VULN_INTEL_ADVISORY_ECOSYSTEMS=[''])     # every box unticked
        self.assertEqual(self._row('VULN_INTEL_ADVISORY_ECOSYSTEMS'), 'npm,Go')
        self.assertIn('Choose at least one.', self._page())

    def test_the_lowercase_value_the_old_form_wrote_is_not_rewritten_by_an_untouched_save(self):
        self._set(VULN_INTEL_ADVISORY_ECOSYSTEMS='npm,pypi,maven,nuget,go')
        self._save(DATA, registry.ADVISORY_DATA_PAGE)
        self.assertEqual(self._row('VULN_INTEL_ADVISORY_ECOSYSTEMS'), 'npm,pypi,maven,nuget,go')
        html = self._page()
        self.assertRegex(html, r'name="VULN_INTEL_ADVISORY_ECOSYSTEMS" value="Maven" checked')

    # -- automatic false positives ------------------------------------------------

    def test_auto_dismiss_confirmation_names_the_dry_run_count(self):
        self._dry_run({'would_close': 7, 'held_by_full_blocker': 0, 'left_to_people': {}})
        self._save(CONTENT, registry.ADVISORY_CONTENT_PAGE, ADV_CONTENT_AUTO_DISMISS_ENABLED='true')
        self.assertEqual(self._row('ADV_CONTENT_AUTO_DISMISS_ENABLED'), 'false')       # the seed; not written yet
        html = self._page()
        self.assertIn('data-confirmation="ADV_CONTENT_AUTO_DISMISS_ENABLED"', html)
        self.assertIn('About 7 findings will be marked false positive at the next sweep (dry run of 2026-09-30 08:15 UTC).',
                      html)
        self._save(CONTENT, registry.ADVISORY_CONTENT_PAGE, ADV_CONTENT_AUTO_DISMISS_ENABLED='true',
                   confirm__ADV_CONTENT_AUTO_DISMISS_ENABLED='yes')
        self.assertEqual(self._row('ADV_CONTENT_AUTO_DISMISS_ENABLED'), 'true')

    def test_auto_dismiss_confirmation_without_a_dry_run(self):
        self._save(CONTENT, registry.ADVISORY_CONTENT_PAGE, ADV_CONTENT_AUTO_DISMISS_ENABLED='true')
        self.assertIn('No dry run has been computed yet, so how many findings', self._page())

    def test_a_security_admin_cannot_turn_on_auto_dismiss_but_can_the_check(self):
        self._save(CONTENT, registry.ADVISORY_CONTENT_PAGE, self.sec, ADV_CONTENT_AUTO_DISMISS_ENABLED='true',
                   confirm__ADV_CONTENT_AUTO_DISMISS_ENABLED='yes', ADV_CONTENT_CHECK_ENABLED='true')
        self.assertEqual(self._row('ADV_CONTENT_AUTO_DISMISS_ENABLED'), 'false')
        self.assertEqual(self._row('ADV_CONTENT_CHECK_ENABLED'), 'true')

    # -- the dry-run line ------------------------------------------------------------

    def test_the_dry_run_line_without_risk_untracked(self):
        self._dry_run({'would_close': 3, 'left_to_people': {'kev': 1}})
        html = self._page()
        self.assertIn('Last dry run: 2026-09-30 08:15 UTC', html)
        self.assertIn('data-would-close="3"', html)
        self.assertNotIn('data-risk-untracked', html)
        self.assertIn('preset=advisory_mismatch', html)

    def test_the_dry_run_line_with_risk_untracked(self):
        self._dry_run({'would_close': 3, 'left_to_people': {'risk_untracked': 4}})
        html = self._page()
        self.assertIn('data-risk-untracked="4"', html)
        self.assertIn('4 left to people: risk not tracked', html)

    def test_the_dry_run_line_shows_advisory_id_only_next_to_risk_untracked(self):
        # SET-02 / ADV-17-F2: findings that carry only a GHSA id are left to people; the stored summary had the count
        # but the line did not draw it.
        self._dry_run({'would_close': 3, 'left_to_people': {'risk_untracked': 4, 'advisory_id_only': 12}})
        html = self._page()
        self.assertIn('data-advisory-id-only="12"', html)
        self.assertIn('12 left to people: they carry only an advisory id', html)
        self.assertLess(html.index('data-risk-untracked="4"'), html.index('data-advisory-id-only="12"'))
        self._dry_run({'would_close': 3, 'left_to_people': {'advisory_id_only': 1}})
        self.assertIn('1 left to people: it carries only an advisory id', self._page())

    def test_the_dry_run_line_without_advisory_id_only(self):
        self._dry_run({'would_close': 3, 'left_to_people': {'risk_untracked': 4}})
        self.assertNotIn('data-advisory-id-only', self._page())

    def test_no_dry_run_yet(self):
        self.assertIn('data-dry-run-at="none"', self._page())

    # -- the moved manual paths --------------------------------------------------------

    def test_upload_and_fetch_return_to_the_tab(self):
        self._login(self.sec)
        resp = self.client.post('/config/advisory/data', data={
            'action': 'upload_advisory', 'advisory_file': (io.BytesIO(b'not json'), 'wrong.json')},
            content_type='multipart/form-data')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/config/settings/advisory', resp.headers['Location'])
        with mock.patch('services.vuln_intel_service.trigger_async_advisory_fetch',
                        return_value=(True, 'Started.')) as fetch:
            self._login(self.sec)
            self.client.post('/config/advisory/data', data={'action': 'fetch_now_advisory'})
        fetch.assert_called_once()
        self._login(self.sec)
        self.assertEqual(self.client.post('/config/advisory/data', data={'action': 'nope'}).status_code, 400)


if __name__ == '__main__':
    unittest.main()
