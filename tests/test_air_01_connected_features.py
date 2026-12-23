"""AIR-01 part 1: every outbound path in one registry, and the Settings > Connected features page that shows it.

- A fresh installation has no path ON (offline-first, user decision 2026-09-23): each is OFF, NOT_CONFIGURED or,
  for the test buttons, ON_DEMAND.
- The state is read from the same settings the calling code reads, so turning a switch on flips its row; there is
  no second state.
- A scan-runner path is on while scans are enabled, its scanner is enabled and the local volume that would replace
  the download is not set (organizer decision K2).
- An address that carries a login is shown with the login masked (K3).
- A setting that cannot be read gives UNKNOWN, never ON or OFF.
- The page lists every path with its state and a link to the page of its switch; admin and sec_admin see it, other
  roles do not; it carries no raw colour and no inline script.
"""
import os
import re
import unittest
from pathlib import Path

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent


class RegistryTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _states(self):
        from services.outbound_registry import evaluate
        return {row['key']: row for row in evaluate(self.settings)}

    def test_a_fresh_installation_goes_nowhere(self):
        from services.outbound_registry import ON
        states = self._states()
        self.assertEqual({key for key, row in states.items() if row['state'] == ON}, set())
        self.assertEqual(states['connection_tests']['state'], 'on_demand')
        self.assertEqual(states['gitlab']['state'], 'not_configured')
        self.assertEqual(states['epss']['state'], 'off')

    def test_a_switch_turns_its_row_on(self):
        self.settings.set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        self.settings.set('ADV_CONTENT_CHECK_ENABLED', 'true')
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')     # ADV-15: the download is its own switch
        states = self._states()
        self.assertEqual((states['epss']['state'], states['kev']['state'], states['package_content']['state']),
                         ('on', 'on', 'on'))
        self.assertEqual(states['osv_advisories']['state'], 'off')
        self.assertIn('epss', states['epss']['destination'])

    def test_the_cpe_check_turns_the_package_content_row_on_with_the_public_download(self):
        """CPE-02 part 5 (K6 = a): the CPE check downloads releases through the content check's `http_get` and its
        public switch, so with the content check off, the CPE check on and the public download on, the row is ON;
        the CPE check alone (no public download) is not a way out. Before part 5 the row said OFF while the CPE check
        was downloading, and the drift test could not see it: `http_get` was already a registered caller."""
        state = lambda: self._states()['package_content']
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        self.assertEqual(state()['state'], 'off', 'no public download: profiles only, which are not this row')
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')
        self.assertEqual(state()['state'], 'on')
        self.assertIn('CPE_CHECK_ENABLED', state()['switches'])
        self.assertIn('CPE check', str(state()['purpose']))
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        self.assertEqual(state()['state'], 'off', 'both checks off: nothing downloads')

    def test_the_direct_downloads_step_aside_while_the_intel_feed_is_on(self):
        """INT-03 K9 = 1 and K22: the intel feed row is NOT_CONFIGURED until the address and the key are set, then
        its switch decides; while it is on, the EPSS, KEV and OSV rows are OFF whatever their own switches say (the
        daily chain skips them), and say so; turning the feed off brings them back."""
        direct = ('epss', 'kev', 'osv_advisories')
        self.settings.set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        self.settings.set('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'true')
        states = self._states()
        self.assertEqual({key: states[key]['state'] for key in direct}, dict.fromkeys(direct, 'on'))
        self.assertEqual(states['intel_feed']['state'], 'not_configured')
        self.settings.set('INTEL_FEED_ENABLED', 'true')      # the switch alone configures nothing
        states = self._states()
        self.assertEqual(states['intel_feed']['state'], 'not_configured')
        self.assertEqual({key: states[key]['state'] for key in direct}, dict.fromkeys(direct, 'on'))
        self.settings.set('INTEL_FEED_URL', 'https://feed.example.com/intel/')
        self.settings.set('INTEL_FEED_LICENCE_KEY', 'sfk_connected-features-test-key', is_secret=True)
        states = self._states()
        self.assertEqual(states['intel_feed']['state'], 'on')
        self.assertEqual(states['intel_feed']['destination'], 'feed.example.com')
        self.assertEqual({key: states[key]['state'] for key in direct}, dict.fromkeys(direct, 'off'))
        for key in direct:
            with self.subTest(key):
                self.assertIn('Off while the intel feed is on', str(states[key]['purpose']))
        self.assertIn('licence renewal', str(states['intel_feed']['purpose']))
        self.settings.set('INTEL_FEED_ENABLED', 'false')
        states = self._states()
        self.assertEqual(states['intel_feed']['state'], 'off')
        self.assertEqual({key: states[key]['state'] for key in direct}, dict.fromkeys(direct, 'on'))

    def test_runner_paths_follow_scans_scanner_and_local_volume(self):
        self.settings.set('MANUAL_SCAN_ENABLED', 'true')
        # INTG-03 D: the clone goes to an SCM connection's host; without one, nothing is cloned (not configured).
        self.settings.set('GITLAB_URL', 'https://gitlab.example.com')
        self.settings.set('MANUAL_SCAN_SCANNERS', 'Trivy,Semgrep,OSV-Scanner')
        states = self._states()
        # PROD-02-F2-4: Semgrep runs the bundled rules and fetches nothing until the Registry rules are turned on.
        self.assertEqual({k: states[k]['state'] for k in ('semgrep_rules', 'trivy_db', 'osv_scanner_db',
                                                          'source_clone', 'kubernetes', 'nvd')},
                         {'semgrep_rules': 'off', 'trivy_db': 'on', 'osv_scanner_db': 'on', 'source_clone': 'on',
                          'kubernetes': 'on', 'nvd': 'off'})
        self.settings.set('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED', 'true')
        self.assertEqual(self._states()['semgrep_rules']['state'], 'on')
        self.settings.set('MANUAL_SCAN_SEMGREP_RULES_VOLUME', 'configmap/semgrep-rules')
        self.settings.set('MANUAL_SCAN_SCANNER_DB_VOLUME', 'pvc/scanner-db')
        states = self._states()
        self.assertEqual({k: states[k]['state'] for k in ('semgrep_rules', 'trivy_db', 'osv_scanner_db')},
                         {'semgrep_rules': 'off', 'trivy_db': 'off', 'osv_scanner_db': 'off'})
        self.settings.set('MANUAL_SCAN_SCANNERS', 'Trivy')
        self.settings.set('MANUAL_SCAN_SCANNER_DB_VOLUME', '')
        states = self._states()
        self.assertEqual((states['trivy_db']['state'], states['semgrep_rules']['state']), ('on', 'off'))

    def test_a_configured_address_is_on_and_its_login_is_masked(self):
        self.settings.set('GITLAB_URL', 'https://ci-bot:s3cr3t-token@gitlab.example.com')
        row = self._states()['gitlab']
        self.assertEqual(row['state'], 'on')
        self.assertEqual(row['destination'], 'https://***@gitlab.example.com')
        self.assertNotIn('s3cr3t', row['destination'])

    def test_masking(self):
        from services.outbound_registry import mask_credentials
        self.assertEqual(mask_credentials('https://u:p@host/x'), 'https://***@host/x')
        self.assertEqual(mask_credentials('smtp://only-user@mail:25'), 'smtp://***@mail:25')
        self.assertEqual(mask_credentials('https://host/path@v1'), 'https://host/path@v1')
        self.assertEqual(mask_credentials('mail.example.com:587'), 'mail.example.com:587')
        self.assertEqual(mask_credentials(None), '')

    def _lose_the_settings_key(self):
        """From here on the installation holds another key: every value sealed so far no longer opens (the suite's key
        comes back after the test). Made up, as every key in these tests."""
        from unittest import mock
        from services import secret_seal, settings_service
        self.addCleanup(secret_seal.load_keys)          # runs after the environment is back
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ[secret_seal.KEY_ENV] = 'fedcba9876543210' * 4
        os.environ.pop(secret_seal.PREVIOUS_KEY_ENV, None)
        secret_seal.load_keys()
        settings_service._unreadable_logged_at.clear()

    def test_the_openrouter_row_reads_the_key_as_the_calls_do(self):
        """SEC-24: the row asks `ai_review_service.openrouter_api_key`, so it and the caller never disagree. A stored
        `OPENAI_API_KEY` that cannot be opened is "not set" (the row is OFF), and the other key the environment holds
        does not make it ON; with the newer key readable the row is ON, and a key that is simply not set keeps the
        older name's fallback."""
        from unittest import mock
        from models import SystemSetting, db
        from services import ai_review_service, secret_seal
        self.settings.set('AI_REVIEW_ENABLED', 'true')
        self.assertEqual(self._states()['openrouter']['state'], 'off', 'no key at all')
        sealed = secret_seal.seal('OPENAI_API_KEY', 'made-up-key-0000-not-real')
        db.session.add(SystemSetting(key='OPENAI_API_KEY', value=sealed, is_secret=True))
        db.session.commit()
        self.assertEqual(self._states()['openrouter']['state'], 'on')

        self._lose_the_settings_key()
        env = {'OPENROUTER_API_KEY': 'made-up-environment-key-0000', 'OPENAI_API_KEY': 'made-up-environment-key-0001'}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(ai_review_service.openrouter_api_key(self.settings), '', 'the caller says not set')
            row = self._states()['openrouter']
        self.assertEqual(row['state'], 'off', 'the registry says the same')
        self.assertNotIn('made-up', str(row))

        # Not stored at all: the older name (here from the environment) keeps being the fallback, for both.
        db.session.query(SystemSetting).filter(SystemSetting.key == 'OPENAI_API_KEY').delete()
        db.session.commit()
        with mock.patch.dict(os.environ, {'OPENROUTER_API_KEY': 'made-up-environment-key-0000'}):
            os.environ.pop('OPENAI_API_KEY', None)
            self.assertTrue(ai_review_service.openrouter_api_key(self.settings))
            self.assertEqual(self._states()['openrouter']['state'], 'on')

    def test_an_unreadable_setting_is_unknown(self):
        from services.outbound_registry import evaluate

        class Broken:
            def get(self, key, default=None):
                raise RuntimeError('database gone')
        rows = evaluate(Broken())
        self.assertTrue(rows)
        # connection_tests reads nothing; chat_webhooks reads the database, not settings, while no project has one.
        self.assertEqual({row['state'] for row in rows if row['key'] not in ('connection_tests', 'chat_webhooks')},
                         {'unknown'})

    def test_every_path_is_in_a_group_and_links_to_a_page(self):
        from flask import url_for
        from services.outbound_registry import GROUPS, PATHS
        groups = {key for key, _ in GROUPS}
        with self.app.test_request_context():
            for path in PATHS:
                with self.subTest(path=path.key):
                    self.assertIn(path.group, groups)
                    endpoint, kwargs = path.settings_link
                    self.assertTrue(url_for(endpoint, **kwargs))
        self.assertEqual(len({p.key for p in PATHS}), len(PATHS))


class PageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        for uid, role in (('air-admin', 'admin'), ('air-sec', 'sec_admin'), ('air-dev', 'user')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            db.session.add(user)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, uid, path='/config/connected-features'):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client.get(path)

    def test_the_page_lists_every_path_with_its_state_and_switch_page(self):
        from services.outbound_registry import PATHS
        self.app.config['SETTINGS_SERVICE'].set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        response = self._get('air-admin')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for path in PATHS:
            if path.key == 'intel_feed':        # ONBOARD-01 S5: follows the Intel feed card, not set up here
                continue
            with self.subTest(path=path.key):
                self.assertIn(f'data-outbound="{path.key}"', html)
        self.assertRegex(html, r'data-outbound="epss"[^>]*data-state="on"')
        self.assertRegex(html, r'data-outbound="gitlab"[^>]*data-state="not_configured"')
        self.assertIn('href="/config/vuln-intel"', html)

    def test_sec_admin_sees_it_and_other_roles_do_not(self):
        self.assertEqual(self._get('air-sec').status_code, 200)
        self.assertNotEqual(self._get('air-dev').status_code, 200)

    def test_the_sidebar_links_to_it(self):
        html = self._get('air-admin', '/config/connected-features').get_data(as_text=True)
        self.assertIn('href="/config/connected-features"', html)

    def test_the_page_points_to_the_install_note(self):
        html = self._get('air-admin').get_data(as_text=True)
        self.assertRegex(html, r'data-install-note[^>]*>[^<]*<svg[\s\S]*?docs/deployment-network\.md')
        self.assertTrue((ROOT / 'docs/deployment-network.md').is_file())

    def test_the_github_lookup_is_gone(self):
        """K4 (user, 2026-09-30) kept the lookup, off by default, until the offline feed brought GitHub's advisories;
        INT-09 part 8 removed it. Its row, its switch and its page section are all gone."""
        from services.outbound_registry import BY_KEY
        from services.setting_registry import SETTINGS
        self.assertNotIn('github_advisories', BY_KEY)
        self.assertNotIn('AI_REVIEW_ADVISORY_LOOKUP_ENABLED', SETTINGS)
        html = self._get('air-admin').get_data(as_text=True)
        self.assertNotIn('data-outbound="github_advisories"', html)

    def test_no_raw_colour_and_no_inline_script(self):
        source = (ROOT / 'templates/config/connected_features.html').read_text(encoding='utf-8')
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('<script', source)
        self.assertIsNone(re.search(r'\son[a-z]+=', source))
