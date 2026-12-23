"""INTG-03 part B, §3.9: Connected features reads GitLab's destination and state from the connections.

- The GitLab row lists every enabled GitLab connection's address, saved and legacy; with none it is NOT_CONFIGURED,
  and a disabled saved connection is not a destination. Its page is Settings > Integrations.
- The AIR-01 drift check stays green: every outbound call is registered and every registered caller still calls out
  (`test_gitlab` left the test buttons row: its call is the HTTP layer's, under the GitLab row).
- `network_notes` still evaluates (the GitLab row turns on with no switch, so it gives no note).
- The legacy `test_gitlab` route is gone (INTG-SCM-TAB-RETIRE-01 part B; its checks live on in the saved connection's
  Test, `test_intg_03_connections.py`); `tests/test_intg_15_legacy_settings_card.py` pins that it answers 404.
"""
import os
import socket
import unittest
from unittest.mock import patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TOKEN = 'glpat-intg03b-cf-token'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')


def resolving_to(address):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, port or 443))]
    return resolve


class _Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def setUp(self):
        from models import User, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._clean()
        if not db.session.get(User, 'intg03b-cf-admin'):
            admin = User(id='intg03b-cf-admin', name='Admin', email='intg03b-cf-admin@test.example')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to('203.0.113.20'))
        resolver.start()
        self.addCleanup(resolver.stop)

    def tearDown(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('INTEGRATION_CONNECTION_%') | SystemSetting.key.in_(LEGACY_ENV)).delete(
            synchronize_session=False)
        self.db.session.commit()

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'intg03b-cf-admin'
            sess['_fresh'] = True
        return client

    def add(self, name, web_url, *, enabled=True):
        from models.native import NativeIntegrationConnection
        from urllib.parse import urlsplit
        row = NativeIntegrationConnection(provider='gitlab', edition='self_hosted', name=name, web_url=web_url,
                                          host=urlsplit(web_url).hostname, auth_kind='private_token', enabled=enabled)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def gitlab_row(self):
        from services.outbound_registry import evaluate
        return {row['key']: row for row in evaluate(self.settings)}['gitlab']


class GitLabRowTest(_Case):

    def test_with_no_connection_it_goes_nowhere(self):
        row = self.gitlab_row()
        self.assertEqual((row['state'], row['destination']), ('not_configured', ''))
        self.assertEqual(row['settings_link'], ('integration_connections.list_connections', {}))

    def test_the_legacy_address_alone_is_on(self):
        self.settings.set('GITLAB_URL', 'https://gitlab.legacy.example')
        row = self.gitlab_row()
        self.assertEqual((row['state'], row['destination']), ('on', 'https://gitlab.legacy.example'))

    def test_a_saved_and_a_legacy_connection_show_both_hosts(self):
        self.settings.set('GITLAB_URL', 'https://gitlab.legacy.example')
        self.add('Company GitLab', 'https://gitlab.corp.example')
        row = self.gitlab_row()
        self.assertEqual(row['state'], 'on')
        self.assertEqual(row['destination'], 'https://gitlab.corp.example, https://gitlab.legacy.example')
        page = self.client().get('/config/connected-features').get_data(as_text=True)
        self.assertRegex(page, r'data-outbound="gitlab"[\s\S]*?gitlab\.corp\.example, https://gitlab\.legacy\.example')
        self.assertIn('href="/config/integrations/"', page)

    def test_a_saved_connection_on_the_legacy_host_is_one_destination(self):
        self.settings.set('GITLAB_URL', 'https://gitlab.legacy.example/')
        self.add('Legacy host', 'https://gitlab.legacy.example')
        self.assertEqual(self.gitlab_row()['destination'], 'https://gitlab.legacy.example')

    def test_a_disabled_saved_connection_is_not_a_destination(self):
        self.add('Old GitLab', 'https://gitlab-old.corp.example', enabled=False)
        row = self.gitlab_row()
        self.assertEqual((row['state'], row['destination']), ('not_configured', ''))
        self.add('Company GitLab', 'https://gitlab.corp.example')
        self.assertEqual(self.gitlab_row()['destination'], 'https://gitlab.corp.example')

    def test_a_login_in_the_legacy_address_is_masked(self):
        self.settings.set('GITLAB_URL', 'https://ci-bot:s3cr3t-token@gitlab.legacy.example')
        row = self.gitlab_row()
        self.assertEqual(row['destination'], 'https://***@gitlab.legacy.example')

    def test_network_notes_still_evaluate(self):
        from services.outbound_registry import network_notes
        self.add('Company GitLab', 'https://gitlab.corp.example')
        notes = network_notes(self.settings)
        self.assertFalse([note for entries in notes.values() for note in entries if note['path'] == 'gitlab'])


class DriftTest(unittest.TestCase):
    """AIR-01's drift check, both ways, with the INTG-03 part B code in place."""

    def test_every_outbound_call_is_registered_and_every_caller_still_calls_out(self):
        from tests.test_air_01_outbound_drift import _registered_callers, outbound_call_sites
        sites, registered = set(outbound_call_sites()), _registered_callers()
        self.assertEqual(sorted(sites - registered), [])
        self.assertEqual(sorted(registered - sites), [])

    def test_the_gitlab_tests_go_through_the_http_layer(self):
        from services.outbound_registry import BY_KEY
        self.assertNotIn('routes/config.py:test_gitlab', BY_KEY['connection_tests'].callers)
        self.assertIn('services/integrations/http.py:IntegrationHttp._new_session', BY_KEY['gitlab'].callers)


class TemplateRulesTest(unittest.TestCase):
    """Browser check 0.8.27: the paths tables of Connected features."""

    def test_an_address_or_a_setting_key_breaks_inside_its_cell(self):
        """At 1440 px the long feed URLs stretched the Threat intelligence table past its card (1500 px in a 1146 px
        card) and the Setting column sat behind the card's own horizontal scroll."""
        from pathlib import Path
        source = (Path(__file__).resolve().parent.parent / 'templates' / 'config' / 'connected_features.html').read_text(
            encoding='utf-8')
        self.assertIn('.outbound-table td code { overflow-wrap: anywhere; }', source)
        self.assertIn('class="table align-middle mb-0 outbound-table"', source)


if __name__ == '__main__':
    unittest.main()
