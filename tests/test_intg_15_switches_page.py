"""INTG-SCM-TAB-RETIRE-01 part A: the three integration switches are on Integrations > Connected features.

`RENOVATE_REFRESH_ENABLED` (Dependency updates), `INTEGRATION_WEBHOOKS_ENABLED` (Inbound webhooks) and
`ISSUE_RULES_ENABLED` (Automatic issues) used to be on the SCM Integration tab. They keep their keys, defaults, edit
roles and confirmations; only the page changed. These tests pin:

- the page renders the three sections under `#integration-switches` for the tab's three roles, editable as before
  (admin: all three; sec_admin: Dependency updates only; manager: none, no Save button), and a plain user cannot open it;
- each switch saves from the page's own form, is audited as before (`settings_update`, target the key), the two admin
  switches ask for their confirmation first, and the save returns to Connected features;
- the old tab is gone: its address redirects (part D, tests/test_intg_15_tab_retired.py) and a post through its old
  form writes nothing;
- every link that used to point at the tab for a switch points at an anchor the page has, and no template links the
  tab for a switch any more.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import setting_registry as registry

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVE = '/config/settings/registry/save'
PAGE = '/config/connected-features'
SWITCHES = {
    'RENOVATE_REFRESH_ENABLED': (registry.DEPENDENCY_UPDATES_PAGE, 'dependency-updates', False),
    'INTEGRATION_WEBHOOKS_ENABLED': (registry.INTEGRATIONS_INBOUND_PAGE, 'inbound-webhooks', True),
    'ISSUE_RULES_ENABLED': (registry.ISSUE_RULES_PAGE, 'automatic-issues', True),
}


#: The templates that link a switch (plan section 1.2), named, not discovered: a test that walks the template tree
#: would need a place in tests/guard_set.txt.
LINKING_TEMPLATES = ('renovate.html', 'issue_rules/list.html', 'issue_rules/form.html',
                     'issue_rules/detail.html', 'config/connected_features.html')


def _group(key):
    return '|'.join(SWITCHES[key][0])


class SwitchesPageTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    def setUp(self):
        from models import AuditLog, SystemSetting, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.session.query(SystemSetting).filter(SystemSetting.key.in_(list(SWITCHES))).delete(
            synchronize_session=False)
        db.session.query(AuditLog).filter(AuditLog.action == 'settings_update',
                                          AuditLog.target_id.in_(list(SWITCHES))).delete(synchronize_session=False)
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def client_for(self, role):
        from flask_babel import refresh
        from models import User
        uid = f'intg15-{role}'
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

    def row(self, key):
        from models import SystemSetting
        self.db.session.expire_all()
        return self.db.session.get(SystemSetting, key)

    def audits(self, key):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='settings_update', target_id=key).all()

    @staticmethod
    def field(html, key):
        """The <select> of one switch as the page draws it."""
        start = html.index(f'<select id="reg-{key}"')
        return html[start:html.index('</select>', start)]

    def form(self, key, value, confirmed=False, original='false'):
        data = {'group': _group(key), key: value, f'original__{key}': original}
        if confirmed:
            data[f'confirm__{key}'] = 'yes'
        return data

    # -- the page, per role -------------------------------------------------------------------------------------

    def test_the_page_renders_the_three_sections_under_the_heading(self):
        html = self.client_for('admin').get(PAGE).get_data(as_text=True)
        self.assertIn('id="integration-switches"', html)
        for key, (group, anchor, _confirm) in SWITCHES.items():
            with self.subTest(key=key):
                self.assertIn(f'id="{anchor}"', html)
                self.assertIn(f'data-registry-group="{_group(key)}"', html)
                self.assertIn(f'id="{registry.anchor_of(group)}"', html)
                self.assertIn(f'name="{key}"', html)
        self.assertLess(html.index('id="integration-switches"'), html.index('data-outbound-summary'))

    def test_an_admin_can_edit_all_three_and_a_stored_one_shows_as_it_was_saved(self):
        self.app.config['SETTINGS_SERVICE'].set('RENOVATE_REFRESH_ENABLED', '1')   # the old tab stored 1/0
        html = self.client_for('admin').get(PAGE).get_data(as_text=True)
        for key in SWITCHES:
            with self.subTest(key=key):
                self.assertNotIn('disabled', self.field(html, key).split('>')[0])
        self.assertRegex(self.field(html, 'RENOVATE_REFRESH_ENABLED'), r'<option value="true"\s+selected>')
        self.assertRegex(self.field(html, 'ISSUE_RULES_ENABLED'), r'<option value="false"\s+selected>')

    def test_a_sec_admin_edits_dependency_updates_and_reads_the_two_admin_switches(self):
        html = self.client_for('sec_admin').get(PAGE).get_data(as_text=True)
        self.assertNotIn('disabled', self.field(html, 'RENOVATE_REFRESH_ENABLED').split('>')[0])
        for key in ('INTEGRATION_WEBHOOKS_ENABLED', 'ISSUE_RULES_ENABLED'):
            with self.subTest(key=key):
                self.assertIn('disabled', self.field(html, key).split('>')[0])

    def test_a_manager_reads_the_page_and_every_switch_is_disabled_without_a_save_button(self):
        response = self.client_for('manager').get(PAGE)
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for key in SWITCHES:
            with self.subTest(key=key):
                self.assertIn('disabled', self.field(html, key).split('>')[0])
        self.assertNotIn('Save changes', html)

    def test_a_plain_user_cannot_open_the_page(self):
        self.assertIn(self.client_for('user').get(PAGE).status_code, (302, 403))

    def test_the_renovate_switch_carries_its_network_note(self):
        html = self.client_for('admin').get(PAGE).get_data(as_text=True)
        self.assertIn('data-network-note="RENOVATE_REFRESH_ENABLED" data-outbound-path="renovate"', html)

    # -- saving --------------------------------------------------------------------------------------------------

    def test_an_admin_saves_dependency_updates_and_it_is_audited(self):
        key = 'RENOVATE_REFRESH_ENABLED'
        response = self.client_for('admin').post(SAVE, data=self.form(key, 'true'))
        self.assertEqual(response.status_code, 302)
        location = response.headers['Location']
        self.assertIn('/config/connected-features#', location)
        self.assertTrue(location.endswith('#' + registry.anchor_of(registry.DEPENDENCY_UPDATES_PAGE)), location)
        self.assertEqual(self.row(key).value, 'true')
        self.assertTrue(self.app.config['SETTINGS_SERVICE'].get_bool(key, False))
        [audit] = self.audits(key)
        self.assertEqual(audit.user_id, 'intg15-admin')
        self.assertIn(f'{key}:', audit.detail)
        self.assertIn('true', audit.detail)

    def test_a_sec_admin_saves_dependency_updates(self):
        key = 'RENOVATE_REFRESH_ENABLED'
        response = self.client_for('sec_admin').post(SAVE, data=self.form(key, 'true'))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.row(key).value, 'true')
        [audit] = self.audits(key)
        self.assertEqual(audit.user_id, 'intg15-sec_admin')

    def test_the_two_admin_switches_ask_for_their_confirmation_then_save(self):
        for key in ('INTEGRATION_WEBHOOKS_ENABLED', 'ISSUE_RULES_ENABLED'):
            with self.subTest(key=key):
                admin = self.client_for('admin')
                first = admin.post(SAVE, data=self.form(key, 'true'), follow_redirects=True)
                self.assertEqual(first.status_code, 200)
                self.assertIsNone(self.row(key))                    # not written without the confirmation
                self.assertEqual(self.audits(key), [])
                page = first.get_data(as_text=True)
                self.assertIn(f'data-confirmation="{key}"', page)   # the page shows the confirmation step
                self.assertIn('Confirm change', page)
                confirmed = admin.post(SAVE, data=self.form(key, 'true', confirmed=True))
                self.assertEqual(confirmed.status_code, 302)
                self.assertTrue(confirmed.headers['Location'].endswith('#' + registry.anchor_of(SWITCHES[key][0])))
                self.assertEqual(self.row(key).value, 'true')
                [audit] = self.audits(key)
                self.assertEqual(audit.user_id, 'intg15-admin')
                self.db.session.delete(self.row(key))
                self.db.session.commit()

    def test_a_sec_admin_cannot_save_an_admin_switch_and_a_manager_cannot_save_any(self):
        for key in ('INTEGRATION_WEBHOOKS_ENABLED', 'ISSUE_RULES_ENABLED'):
            with self.subTest(key=key, role='sec_admin'):
                self.client_for('sec_admin').post(SAVE, data=self.form(key, 'true', confirmed=True))
                self.assertIsNone(self.row(key))
                self.assertEqual(self.audits(key), [])
        for key in SWITCHES:
            with self.subTest(key=key, role='manager'):
                response = self.client_for('manager').post(SAVE, data=self.form(key, 'true', confirmed=True))
                self.assertIn(response.status_code, (302, 403))
                self.assertIsNone(self.row(key))
                self.assertEqual(self.audits(key), [])

    def test_the_registry_save_knows_the_new_pages_and_not_the_old_ones(self):
        from routes.config import _REGISTRY_PAGES
        for key in SWITCHES:
            self.assertEqual(_REGISTRY_PAGES[SWITCHES[key][0]], 'config.connected_features')
        self.assertNotIn(('scm-integration', 'Inbound webhooks'), _REGISTRY_PAGES)
        self.assertNotIn(('scm-integration', 'Automatic issues'), _REGISTRY_PAGES)

    def test_the_stored_keys_defaults_and_roles_did_not_change(self):
        expected = {'RENOVATE_REFRESH_ENABLED': ('bool', False, registry.SECURITY_CONFIG, False),
                    'INTEGRATION_WEBHOOKS_ENABLED': ('bool', False, registry.ADMIN, True),
                    'ISSUE_RULES_ENABLED': ('bool', False, registry.ADMIN, True)}
        for key, values in expected.items():
            with self.subTest(key=key):
                spec = registry.spec_for(key)
                self.assertEqual((spec.type, spec.default, spec.edit_role, spec.confirm), values)

    # -- the old tab ---------------------------------------------------------------------------------------------

    def test_a_post_of_the_moved_switch_through_the_old_form_writes_nothing(self):
        self.client_for('admin').post('/config/settings/update', data={
            'active_category': 'scm-integration', 'RENOVATE_REFRESH_ENABLED': '1'})
        self.assertIsNone(self.row('RENOVATE_REFRESH_ENABLED'))

    # -- links ---------------------------------------------------------------------------------------------------

    def test_every_link_to_a_switch_points_at_an_anchor_the_page_has(self):
        html = self.client_for('admin').get(PAGE).get_data(as_text=True)
        ids = set(re.findall(r'\bid="([^"]+)"', html))
        anchors = {}
        for name in LINKING_TEMPLATES:
            path = os.path.join(ROOT, 'templates', name)
            with open(path, encoding='utf-8') as handle:
                source = handle.read()
            for anchor in re.findall(r"url_for\('config\.connected_features',\s*_anchor='([^']+)'", source):
                anchors.setdefault(anchor, []).append(os.path.relpath(path, ROOT))
        self.assertEqual(set(anchors), {'dependency-updates', 'automatic-issues'})
        for anchor, files in anchors.items():
            with self.subTest(anchor=anchor, files=files):
                self.assertIn(anchor, ids)
        # The Inbound card's own link is the page-local anchor.
        self.assertIn('href="#inbound-webhooks"', html)
        self.assertIn('inbound-webhooks', ids)

    def test_no_template_links_the_tab_for_a_switch(self):
        for name in ('renovate.html', 'issue_rules/list.html', 'issue_rules/form.html', 'issue_rules/detail.html',
                     'issue_rules/_macros.html', 'config/connected_features.html'):
            with open(os.path.join(ROOT, 'templates', name), encoding='utf-8') as handle:
                source = handle.read()
            with self.subTest(template=name):
                self.assertNotIn("category='scm-integration'", source)
                self.assertNotIn('SCM integration', source)

    def test_the_outbound_row_for_dependency_updates_links_its_switch(self):
        from services.outbound_registry import BY_KEY
        self.assertEqual(BY_KEY['renovate'].settings_link,
                         ('config.connected_features', {'_anchor': 'dependency-updates'}))
        html = self.client_for('admin').get(PAGE).get_data(as_text=True)
        start = html.index('id="outbound-renovate"')
        self.assertIn('href="/config/connected-features#dependency-updates"', html[start:html.index('</tr>', start)])

    def test_the_renovate_page_and_the_rules_pages_link_the_new_anchors(self):
        admin = self.client_for('admin')
        renovate = admin.get('/renovate').get_data(as_text=True)
        self.assertIn('/config/connected-features#dependency-updates', renovate)
        self.assertIn('Integrations › Connected features › Dependency updates', renovate)
        rules = admin.get('/issue-rules/').get_data(as_text=True)
        band = rules[rules.index('data-status-band="issue-rules-off"'):]
        band = band[:band.index('status-band-link')]
        self.assertIn('Integrations › Connected features', band)
        self.assertNotIn('scm-integration', band)
        self.assertIn('/config/connected-features#automatic-issues', rules)

    def test_the_inbound_card_names_the_switch_above_not_the_old_tab(self):
        self.app.config['SETTINGS_SERVICE'].set('INTEGRATION_WEBHOOKS_ENABLED', 'false')
        html = self.client_for('admin').get(PAGE).get_data(as_text=True)
        start = html.index('data-inbound')
        card = html[start:html.index('data-outbound-group', start)]
        self.assertIn('the Inbound webhooks switch above', card)
        self.assertNotIn('SCM integration', card)
        self.assertNotIn('/config/settings/scm-integration', card)


if __name__ == '__main__':
    unittest.main()
