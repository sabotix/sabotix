"""SET-02 group B (Threat Intel / sources and threshold), and two settings-page fixes found in production.

Fixes (2026-09-29): a switch with no label of its own read "Enable TLS Encryption" (the ADV content switches did),
and AI_REVIEW_REQUIRE_SCANNED_COMMIT, read as on when empty, was drawn as an empty text box.
"""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse

ROOT = Path(__file__).resolve().parent.parent
GROUP = 'threat-intel|Sources and threshold'
# VULN_INTEL_OSV_BASE_URL moved to the Advisory tab (2026-09-30). The daily-fetch switch joined the section from the
# Threat Intel page's own form (SET-01 classed it `ui`, already on a page, so it was never in the plan's table).
GROUP_B = {'VULN_INTEL_EPSS_URL', 'VULN_INTEL_KEV_URL', 'EPSS_THRESHOLD', 'VULN_INTEL_AUTO_FETCH_ENABLED'}


class GroupBRegistryTestCase(unittest.TestCase):

    def test_group_b_is_registered_whole_for_security_admins(self):
        specs = registry.specs_in(registry.INTEL_SOURCES_PAGE)
        self.assertEqual({s.key for s in specs}, GROUP_B)
        self.assertEqual({s.edit_role for s in specs}, {'security_config'})

    def test_urls(self):
        spec = registry.spec_for('VULN_INTEL_KEV_URL')
        for good in ('https://www.cisa.gov/feeds/kev.json', 'http://mirror.internal:8080/kev.json'):
            with self.subTest(good=good):
                self.assertEqual(parse(spec, good), good)
        for bad in ('', 'ftp://x/y', 'file:///etc/passwd', 'https://', 'https://u:p@mirror/kev.json',
                    'https://mirror/ kev.json', 'javascript:alert(1)'):
            with self.subTest(bad=bad), self.assertRaises(SettingValueError):
                parse(spec, bad)

    def test_threshold_bounds(self):
        spec = registry.spec_for('EPSS_THRESHOLD')
        self.assertEqual(parse(spec, '0.35'), 0.35)
        for bad in ('-0.1', '1.01', 'x'):
            with self.subTest(bad), self.assertRaises(SettingValueError):
                parse(spec, bad)

    def test_readers_take_their_defaults_from_the_registry(self):
        from services import metrics_snapshot_service, vuln_intel_service
        self.assertEqual(vuln_intel_service.DEFAULT_EPSS_URL, registry.default_of('VULN_INTEL_EPSS_URL'))
        self.assertEqual(vuln_intel_service.DEFAULT_KEV_URL, registry.default_of('VULN_INTEL_KEV_URL'))
        self.assertEqual(vuln_intel_service.DEFAULT_OSV_BASE_URL, registry.default_of('VULN_INTEL_OSV_BASE_URL'))
        self.assertEqual(metrics_snapshot_service.DEFAULT_EPSS_THRESHOLD, registry.default_of('EPSS_THRESHOLD'))
        # The findings list reads the cut-off through the one reader, not its own copy with 0.1.
        source = (ROOT / 'services/findings_service.py').read_text()
        self.assertNotIn('epss_cutoff = 0.1', source)
        # The rescore bounds are constants, not settings ("no idle settings"): nothing reads the old keys.
        from services.vuln_intel_service import RECOMPUTE_BATCH_SIZE, RECOMPUTE_MAX_FINDINGS, _recompute_limits
        self.assertEqual(_recompute_limits(), (RECOMPUTE_BATCH_SIZE, RECOMPUTE_MAX_FINDINGS))
        self.assertEqual((RECOMPUTE_BATCH_SIZE, RECOMPUTE_MAX_FINDINGS), (500, 50000))
        self.assertIsNone(registry.spec_for('VULN_INTEL_RECOMPUTE_BATCH_SIZE'))
        vuln = (ROOT / 'services/vuln_intel_service.py').read_text()
        self.assertNotIn("settings.get('VULN_INTEL_RECOMPUTE", vuln)

    def test_the_seeds_write_the_registry_defaults(self):
        source = (ROOT / 'services/migration_service.py').read_text()
        self.assertIn(f"('VULN_INTEL_EPSS_URL', '{registry.default_of('VULN_INTEL_EPSS_URL')}',", source)
        self.assertIn(f"('VULN_INTEL_KEV_URL', '{registry.default_of('VULN_INTEL_KEV_URL')}',", source)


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
        self.admin = User(id='b-admin', name='A', email='a@b.test'); self.admin.role = 'admin'
        self.sec = User(id='b-sec', name='S', email='s@b.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None


class GroupBSaveTestCase(_PageTestCase):

    def _save(self, user=None, **changes):
        data = {'group': GROUP}
        for spec in registry.specs_in(registry.INTEL_SOURCES_PAGE):
            value = registry.to_page(spec, registry.current(spec)[0])
            data[spec.key] = value
            data[f'original__{spec.key}'] = value
        data.update(changes)
        self._login(user or self.admin)
        return self.client.post('/config/settings/registry/save', data=data)

    def test_the_section_is_on_the_threat_intel_page_above_no_fix(self):
        self._login(self.sec)
        html = self.client.get('/config/vuln-intel').data.decode()
        self.assertLess(html.index(f'data-registry-group="{GROUP}"'),
                        html.index('data-registry-group="threat-intel|No-Fix"'))

    def test_a_mirror_url_is_saved_and_used_by_the_next_fetch(self):
        self._save(self.sec, VULN_INTEL_EPSS_URL='http://mirror.internal/epss.csv.gz')
        self.assertEqual(self._row('VULN_INTEL_EPSS_URL'), 'http://mirror.internal/epss.csv.gz')
        from unittest.mock import patch
        from services import vuln_intel_service
        with patch('requests.get', side_effect=RuntimeError('stop')) as get:
            with self.assertRaises(RuntimeError):
                vuln_intel_service.fetch_and_ingest_epss(self.db.session, self.app.config['SETTINGS_SERVICE'])
        self.assertEqual(get.call_args[0][0], 'http://mirror.internal/epss.csv.gz')

    def test_a_url_with_credentials_is_refused(self):
        before = self._row('VULN_INTEL_KEV_URL')
        self._save(VULN_INTEL_KEV_URL='https://user:secret@mirror.internal/kev.json')
        self.assertEqual(self._row('VULN_INTEL_KEV_URL'), before)

    def test_saving_the_threshold_drops_the_finding_pages_cached_copy(self):
        class Cache(dict):
            def get(self, key):
                return dict.get(self, key)

            def set(self, key, value, timeout=None):
                self[key] = value

            def delete(self, key):
                self.pop(key, None)
        cache = Cache({'threat_intel:epss_threshold': 0.1})
        self.app.config['CACHE'] = cache
        self._save(EPSS_THRESHOLD='0.3')
        self.assertEqual(self._row('EPSS_THRESHOLD'), '0.3')
        self.assertNotIn('threat_intel:epss_threshold', cache)
        from services.metrics_snapshot_service import epss_threshold
        self.assertEqual(epss_threshold(), 0.3)


class SettingsPageFixesTestCase(_PageTestCase):

    def test_no_switch_but_mail_tls_is_labelled_tls(self):
        from routes.config import SETTINGS_KEY_CATEGORY, SETTINGS_SWITCHES
        self._login(self.admin)
        seen = 0
        for key in SETTINGS_SWITCHES:
            category = SETTINGS_KEY_CATEGORY.get(key)
            if category is None:
                continue
            html = self.client.get(f'/config/settings/{category}').data.decode()
            match = re.search(rf'<label class="form-check-label[^"]*" for="input-{key}">\s*(.*?)\s*</label>', html, re.S)
            self.assertIsNotNone(match, key)
            seen += 1
            if key == 'MAIL_USE_TLS':
                self.assertEqual(match.group(1), 'Enable TLS Encryption')
            else:
                self.assertNotIn('TLS', match.group(1), key)
        self.assertGreater(seen, 1)

    def test_a_switch_without_its_own_label_reads_enabled_not_tls(self):
        # On this branch every switch but MAIL_USE_TLS has its own label, so the fallback is exercised with a
        # switch added for the test (on dev the ADV content switches reach it).
        from unittest.mock import patch
        import routes.config as config
        with patch.dict(config.SETTINGS_SWITCHES, {'SIEM_ENABLED': False}):
            self._login(self.admin)
            html = self.client.get('/config/settings/siem').data.decode()
        match = re.search(r'<label class="form-check-label[^"]*" for="input-SIEM_ENABLED">\s*(.*?)\s*</label>', html, re.S)
        self.assertEqual(match.group(1), 'Enabled')

    def test_dev_reports_and_siem_are_switches_that_read_an_empty_value_as_off(self):
        # SET-02-F2: both were drawn as a free text box. A stored value keeps its meaning: '1'/'true' on, empty off.
        from models.dashboard import SystemSetting
        from routes.config import SETTINGS_SWITCHES, _setting_form_value
        for key in ('ENABLE_DEV_REPORTS', 'SIEM_ENABLED'):
            self.assertIs(SETTINGS_SWITCHES[key], False, key)
            for stored in ('1', 'true', 'True', 'yes', 'on'):
                self.assertEqual(_setting_form_value(key, stored), 'true', (key, stored))
            for stored in ('', '0', 'false', 'off', None):
                self.assertEqual(_setting_form_value(key, stored), 'false', (key, stored))
        for key, value in (('ENABLE_DEV_REPORTS', ''), ('SIEM_ENABLED', '1')):
            row = self.db.session.get(SystemSetting, key)
            if row is None:
                self.db.session.add(SystemSetting(key=key, value=value))
            else:
                row.value = value
        self.db.session.commit()
        self._login(self.admin)
        mail = self.client.get('/config/settings/mail').data.decode()
        siem = self.client.get('/config/settings/siem').data.decode()
        self.assertRegex(mail, r'<input[^>]*type="checkbox"[^>]*name="ENABLE_DEV_REPORTS"(?![^>]*checked)[^>]*>')
        self.assertRegex(siem, r'<input[^>]*type="checkbox"[^>]*name="SIEM_ENABLED"[^>]*checked')
        self.assertNotIn('type="text" name="ENABLE_DEV_REPORTS"', mail)
        self.assertNotIn('type="text" name="SIEM_ENABLED"', siem)

    def test_a_switch_save_is_read_as_on_by_the_real_readers_and_off_when_cleared(self):
        # SET-02-F2: the page posts the checkbox's 'true' first, then the hidden 'false' (the route reads the first); what lands in system_setting must be
        # on for the readers that gate weekly developer reports (report_service) and SIEM (siem_service).
        from services.settings_service import parse_bool
        for key, category in (('ENABLE_DEV_REPORTS', 'mail'), ('SIEM_ENABLED', 'siem')):
            self._login(self.admin)
            self.client.post('/config/settings/update', data={key: ['true', 'false'], 'active_category': category})
            self.assertEqual(self._row(key), 'true', key)
            self.assertTrue(parse_bool(self.app.config['SETTINGS_SERVICE'].get(key), False, key=key), key)
            self._login(self.admin)
            self.client.post('/config/settings/update', data={key: ['false'], 'active_category': category})
            self.assertEqual(self._row(key), 'false', key)
            self.assertFalse(parse_bool(self.app.config['SETTINGS_SERVICE'].get(key), False, key=key), key)

    def test_require_scanned_commit_is_a_toggle_that_shows_an_empty_value_as_on(self):
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key='AI_REVIEW_REQUIRE_SCANNED_COMMIT', value=''))   # production's value
        self.db.session.commit()
        self._login(self.admin)
        html = self.client.get('/config/settings/ai-review').data.decode()
        block = html[html.index('name="AI_REVIEW_REQUIRE_SCANNED_COMMIT"'):][:600]
        self.assertIn('<option value="1" selected>Enabled (True)</option>', block)
        self.assertNotIn('type="text" name="AI_REVIEW_REQUIRE_SCANNED_COMMIT"', html)

    def test_saving_the_page_untouched_writes_nothing_for_it(self):
        # SET-06: the page shows "" as Enabled and posts 1; shown and posted values compare equal, so the stored ""
        # is not rewritten (the code reads both as on).
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key='AI_REVIEW_REQUIRE_SCANNED_COMMIT', value=''))
        self.db.session.commit()
        self._login(self.admin)
        self.client.post('/config/settings/update', data={'AI_REVIEW_REQUIRE_SCANNED_COMMIT': '1',
                                                          'active_category': 'ai-review'})
        self.assertEqual(self._row('AI_REVIEW_REQUIRE_SCANNED_COMMIT'), '')
        # Turning it off is a change, and is written.
        self._login(self.admin)
        self.client.post('/config/settings/update', data={'AI_REVIEW_REQUIRE_SCANNED_COMMIT': '0',
                                                          'active_category': 'ai-review'})
        self.assertEqual(self._row('AI_REVIEW_REQUIRE_SCANNED_COMMIT'), '0')


if __name__ == '__main__':
    unittest.main()
