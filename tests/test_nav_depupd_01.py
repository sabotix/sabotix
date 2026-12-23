"""NAV-DEPUPD-01: the menu lists "Dependency updates" only while its switch (`RENOVATE_REFRESH_ENABLED`) is on.

Owner request, 2026-10-24: with Dependency updates off, the left menu must not show it. The page stays reachable by its
address and says it is off, with a link to the switch for the two roles that may turn it on. The menu is built on every
page, so the read of the switch must not add a statement to a page: it goes through the app cache, a save of the switch
drops that entry, and the branding read that opens every cold page fetches the key in its own query.

Also pinned here: on Connected features the "Needs network access ..." note under a switch does not link to the page it
is on.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from sqlalchemy import text

from services import navigation
from services import setting_registry as registry
from tests import pg_support, sql_counter

KEY = 'RENOVATE_REFRESH_ENABLED'
SAVE = '/config/settings/registry/save'
NAV_LINK = re.compile(r'<a href="/renovate[^"]*"\s+class="nav-item[^"]*"')


class DependencyUpdatesMenuTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    def setUp(self):
        from models import SystemSetting, User, db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.session.query(SystemSetting).filter(SystemSetting.key == KEY).delete(synchronize_session=False)
        for role in ('admin', 'sec_admin', 'user'):
            if db.session.get(User, f'nd-{role}') is None:
                user = User(id=f'nd-{role}', name=f'nd-{role}', email=f'nd-{role}@example.com')
                user.role = role
                db.session.add(user)
        db.session.commit()
        self.cache = self.app.config['CACHE']
        self.cache.clear()

    def tearDown(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key == KEY).delete(synchronize_session=False)
        self.db.session.commit()
        self.cache.clear()
        self.db.session.remove()
        self.ctx.pop()

    def client_for(self, role):
        from flask_babel import refresh
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = f'nd-{role}'
            sess['_fresh'] = True
        return client

    def switch(self, value):
        """Set the switch the way a test does (a direct write), and forget the menu's cached answer."""
        from services.settings_service import SettingsService
        SettingsService().set(KEY, value)
        self.cache.delete(navigation._SWITCH_CACHE_KEY)

    def menu_items(self, role, path='/'):
        response = self.client_for(role).get(path, follow_redirects=True)
        self.assertEqual(response.status_code, 200, path)
        return len(NAV_LINK.findall(response.get_data(as_text=True)))

    # -- the menu ------------------------------------------------------------------------------------------------

    def test_hidden_when_off_for_an_admin_and_a_normal_user(self):
        for role in ('admin', 'user'):
            with self.subTest(role=role):
                self.assertEqual(self.menu_items(role), 0)
        self.switch('0')
        for role in ('admin', 'user'):
            with self.subTest(role=role, saved='0'):
                self.assertEqual(self.menu_items(role), 0)

    def test_shown_when_on_for_an_admin_a_sec_admin_and_a_normal_user(self):
        self.switch('1')
        for role in ('admin', 'sec_admin', 'user'):
            with self.subTest(role=role):
                self.assertEqual(self.menu_items(role), 1)

    def test_the_item_is_on_every_page_the_menu_is_on(self):
        self.switch('1')
        self.assertEqual(self.menu_items('admin', '/config/connected-features'), 1)
        self.switch('0')
        self.assertEqual(self.menu_items('admin', '/config/connected-features'), 0)

    def test_a_state_built_without_a_request_lists_the_item(self):
        # The default of `NavState`: only a request's own answer can hide the item.
        from services.navigation import NavState, build_sidebar
        def endpoints(state):
            return [item['endpoint'] for section in build_sidebar(state) for item in section['items']]

        self.assertIn('renovate.renovate_dashboard', endpoints(NavState(role='admin')))
        self.assertNotIn('renovate.renovate_dashboard', endpoints(NavState(role='admin', dependency_updates_on=False)))

    # -- saving the switch ---------------------------------------------------------------------------------------

    def test_a_save_of_the_switch_changes_the_menu_at_once(self):
        admin = self.client_for('admin')
        self.assertEqual(self.menu_items('user'), 0)        # fills the cache with "off"
        data = {'group': '|'.join(registry.DEPENDENCY_UPDATES_PAGE), KEY: 'true', f'original__{KEY}': 'false'}
        self.assertEqual(admin.post(SAVE, data=data).status_code, 302)
        self.assertEqual(self.menu_items('user'), 1)
        data.update({KEY: 'false', f'original__{KEY}': 'true'})
        self.assertEqual(admin.post(SAVE, data=data).status_code, 302)
        self.assertEqual(self.menu_items('user'), 0)

    def test_the_registry_drops_the_cache_entry_the_menu_reads(self):
        self.assertEqual(registry.spec_for(KEY).invalidates, (navigation._SWITCH_CACHE_KEY,))

    # -- the page by its address ---------------------------------------------------------------------------------

    def test_the_page_opens_by_address_when_off_with_the_note(self):
        for role, linked in (('admin', True), ('sec_admin', True), ('user', False)):
            with self.subTest(role=role):
                response = self.client_for(role).get('/renovate')
                self.assertEqual(response.status_code, 200)
                body = response.get_data(as_text=True)
                self.assertIn('Renovate tracking is off', body)
                self.assertIn('Integrations › Connected features › Dependency updates', body)
                self.assertEqual('href="/config/connected-features#dependency-updates"' in body, linked)

    def test_the_page_has_no_note_when_on(self):
        self.switch('1')
        body = self.client_for('admin').get('/renovate').get_data(as_text=True)
        self.assertNotIn('Renovate tracking is off', body)

    # -- no statement of its own ---------------------------------------------------------------------------------

    PAGES = {'admin': '/', 'user': '/home'}

    def _statements(self, role, cold, patched):
        """Statements of one request to the person's home page after two warm-up renders (the locale prompt and
        What's new take the first two), with the cache cleared first when `cold`. `patched` answers the menu's
        question without reading it: the page as it was before this change."""
        path = self.PAGES[role]
        client = self.client_for(role)
        for _ in range(2):
            client.get(path)
        if cold:
            self.cache.clear()
        self.db.session.remove()
        answer = {'return_value': True} if patched else {'wraps': navigation.dependency_updates_on}
        with mock.patch.object(navigation, 'dependency_updates_on', **answer):
            with sql_counter.statements(self.db.engine) as seen:
                response = client.get(path)
        self.assertEqual(response.status_code, 200)
        return list(seen)

    def test_a_page_pays_no_statement_for_the_switch_warm_or_cold(self):
        for cold in (False, True):
            for role in ('admin', 'user'):
                with self.subTest(cold=cold, role=role):
                    before = self._statements(role, cold, patched=True)
                    after = self._statements(role, cold, patched=False)
                    print(f'NAV-DEPUPD-01 statements: role={role} cold={cold} before={len(before)} after={len(after)}')
                    self.assertEqual(len(after), len(before), '\n'.join(s[:100] for s in after))

    def test_the_switch_has_no_statement_of_its_own_cold_and_none_warm(self):
        client = self.client_for('admin')
        client.get('/')
        self.cache.clear()
        with sql_counter.statements(self.db.engine, where=lambda s, p: 'system_setting' in s,
                                    include_parameters=True) as cold:
            client.get('/')
        # It rides the branding read's one IN (...) query; a statement for the key alone would be `key = %(pk_1)s`.
        alone = [s for s in cold if KEY in s and ' IN ' not in s.upper()]
        self.assertEqual(alone, [])
        self.assertTrue([s for s in cold if KEY in s], 'the branding query carries the key')
        with sql_counter.statements(self.db.engine, where=lambda s, p: KEY in repr(p)) as warm:
            client.get('/')
        self.assertEqual(list(warm), [], 'a warm page does not read the switch')

    def test_the_cache_serves_the_answer_for_a_minute(self):
        self.switch('1')
        client = self.client_for('admin')
        client.get('/')
        # A write that is not a save of the switch is seen only when the entry ends (the documented bound).
        self.db.session.execute(text("UPDATE system_setting SET value = 'false' WHERE key = :k"), {'k': KEY})
        self.db.session.commit()
        self.assertEqual(self.menu_items('admin'), 1)
        self.cache.delete(navigation._SWITCH_CACHE_KEY)
        self.assertEqual(self.menu_items('admin'), 0)


class NetworkNoteLinkTest(unittest.TestCase):
    """The note under a switch on Connected features does not link to Connected features."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    def setUp(self):
        from models import User, db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        if db.session.get(User, 'nd-note-admin') is None:
            user = User(id='nd-note-admin', name='nd', email='nd-note@example.com')
            user.role = 'admin'
            db.session.add(user)
            db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, path):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'nd-note-admin'
            sess['_fresh'] = True
        response = client.get(path)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_no_self_link_on_connected_features(self):
        body = self._get('/config/connected-features')
        start = body.index('data-network-note="RENOVATE_REFRESH_ENABLED"')
        note = body[start:body.index('</div>', start)]
        self.assertIn('Needs network access', note)
        self.assertNotIn('<a ', note)

    def test_the_link_stays_on_the_settings_pages(self):
        body = self._get('/config/settings/ai-review')
        notes = re.findall(r'data-network-note="[^"]+".*?</div>', body, re.S)
        self.assertTrue(notes, 'the page has a network note to check')
        self.assertTrue(any('/config/connected-features#outbound-' in note for note in notes))


if __name__ == '__main__':
    unittest.main()
