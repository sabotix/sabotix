"""AIR-01 part 6: the switch that turns an outbound path on says, on its own settings page, where the path goes.

The note is not written by hand: services/outbound_registry.network_notes() builds it from each path's `enables`
keys, its current destination and its offline alternative, and the settings page, the registry sections and the
Threat Intel page print it under the field. So the drift check is one test: every `enables` key of every path shows
that path's note on the page the path links to.

Also checked: a path the application or the runner reaches on its own has a switch that carries the note; a local
volume that replaces a download never does; hosts from settings are printed escaped.
"""
import os
import unittest
from unittest.mock import patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

#: Settings that keep a path offline when set; a note under them would say the opposite.
LOCAL_VOLUMES = {'MANUAL_SCAN_SEMGREP_RULES_VOLUME', 'MANUAL_SCAN_SCANNER_DB_VOLUME'}


class RegistryShapeTest(unittest.TestCase):

    def test_enables_are_switches_of_their_path(self):
        from services.outbound_registry import PATHS
        for path in PATHS:
            with self.subTest(path=path.key):
                self.assertLessEqual(set(path.enables), set(path.switches))

    def test_every_path_that_goes_out_on_its_own_has_a_switch_with_the_note(self):
        """Services you configure are reached at the address you type there; every other path needs a switch."""
        from services.outbound_registry import PATHS
        missing = [p.key for p in PATHS if p.group not in ('configured', 'on_demand') and not p.enables]
        self.assertEqual(missing, [])

    def test_a_local_volume_never_carries_the_note(self):
        from services.outbound_registry import PATHS
        self.assertEqual({key for path in PATHS for key in path.enables} & LOCAL_VOLUMES, set())


class NotesOnPagesTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        admin = User(id='air-admin', name='air-admin', email='air-admin@example.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        self.pages = {}

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _page(self, url):
        if url not in self.pages:
            client = self.app.test_client()
            with client.session_transaction() as sess:
                sess['_user_id'] = 'air-admin'
                sess['_fresh'] = True
            # ONBOARD-01 S5: the Intel feed's card and row are drawn only where the feed can matter; here they are.
            with patch('services.intel_feed_card_service.card_shown', return_value=True):
                response = client.get(url)
            self.assertEqual(response.status_code, 200, url)
            self.pages[url] = response.get_data(as_text=True)
        return self.pages[url]

    def _url(self, path):
        from flask import url_for
        endpoint, kwargs = path.settings_link
        with self.app.test_request_context():
            return url_for(endpoint, **kwargs)

    def test_every_switch_shows_its_paths_note_on_its_settings_page(self):
        from services.outbound_registry import PATHS
        for path in PATHS:
            for key in path.enables:
                with self.subTest(path=path.key, key=key):
                    html = self._page(self._url(path))
                    self.assertIn(f'data-network-note="{key}" data-outbound-path="{path.key}"', html)

    def test_the_note_names_the_hosts_and_the_offline_alternative(self):
        from services.outbound_registry import BY_KEY
        html = self._page(self._url(BY_KEY['package_content']))
        start = html.index('data-network-note="ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED"')
        note = html[start:html.index('</div>', start)]
        self.assertIn('repo1.maven.org', note)
        # ADV-15: what replaces the download is the local index first, then your own registries.
        self.assertIn('Load a content index package on the Advisory tab, or use package registry profiles '
                      'pointing at your own mirror.', note)
        self.assertIn('href="/config/connected-features#outbound-package_content"', note)

    def test_the_no_fix_switch_on_the_threat_intel_page_has_its_note(self):
        html = self._page('/config/vuln-intel')
        start = html.index('data-network-note="NO_FIX_AUTO_RA_ENABLED"')
        self.assertIn('pypi.org', html[start:html.index('</div>', start)])

    def test_hosts_from_settings_are_escaped(self):
        from services.outbound_registry import BY_KEY
        self.app.config['SETTINGS_SERVICE'].set('GITLAB_URL', 'https://git.example/<b>x</b>')
        html = self._page(self._url(BY_KEY['source_clone']))
        start = html.index('data-network-note="MANUAL_SCAN_ENABLED" data-outbound-path="source_clone"')
        note = html[start:html.index('</div>', start)]
        self.assertIn('git.example/&lt;b&gt;x&lt;/b&gt;', note)
        self.assertNotIn('<b>x</b>', note)

    def test_the_connected_features_rows_are_link_targets(self):
        from services.outbound_registry import PATHS
        html = self._page('/config/connected-features')
        for path in PATHS:
            with self.subTest(path=path.key):
                self.assertIn(f'id="outbound-{path.key}"', html)


if __name__ == '__main__':
    unittest.main()
