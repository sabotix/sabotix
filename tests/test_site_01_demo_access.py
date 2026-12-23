"""SITE-01: what the public demo's shared account opens, that it changes nothing, and what it is not shown.

The account's stored role is the read-only `manager`; services/demo_mode.py lets it read as a security administrator on
the pages services/demo_routes.py lists. The walks below cover the whole URL map: a new route fails here until somebody
has looked at it for the demo. What the pages show with the demo's data is in tests/test_site_01_demo_seed.py.
"""
import os
import unittest
from pathlib import Path
from unittest import mock

from tests import pg_support

ROOT = Path(__file__).resolve().parents[1]
WRITE_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}
VISITOR = 'visitor@example.com'

REQUEST_URL = 'https://demo.example.com/ask'
SWITCHED_OFF = 'This is a demo; changes are switched off.'
NOT_OPEN = 'This page is not open in the demo.'

#: Every write route that answers the shared account (demo_routes.OPEN_WRITES), copied on purpose. A change here means:
#: decide what one visitor can now do to the others.
SHARED_ACCOUNT_CAN_WRITE = {
    'auth.start',                # the Continue button of the sign-in page
    'auth.logout',               # ends this visitor's session only
    'preferences.set_locale',    # kept in the visitor's session for the shared account
}

#: Menu items a manager does not have and the shared account does, by endpoint.
NEW_IN_THE_MENU = {
    'dashboard.my_queue', 'dashboard.triage_queue', 'dashboard.review_queue', 'config.config_products',
    'manual_scans.run_scan_form', 'manual_scans.schedules', 'integration.wizard', 'manual_scans.api_guide',
    'help.api_v3', 'config.scan_coverage', 'config.scan_streams', 'config.job_health',
    'developer.developer_list', 'config.config_rules', 'config.no_fix_auto_ra_dashboard', 'config.sla_index',
    'config.prioritization_engines', 'oss_licence_policy.config', 'internal_advisories.index', 'config.list_parsers',
    'config.config_vuln_intel', 'issue_rules.list_rules', 'teams.list_teams',
}
#: And what a security administrator has there and the shared account does not.
NOT_IN_THE_MENU = {
    'config.users', 'config.audit_log', 'config.api_tokens', 'config.package_registries', 'config.discover_projects',
    'config.connected_features', 'config_retro.index', 'setup.index', 'scan_runners.list_runners', 'integration_connections.list_connections', 'licence.page',
}


class DemoAccess(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        # No application context stays open: a request under one would share its `g`, and with it the language.
        with cls.app.app_context():
            from models import db
            from models.dashboard import User
            for uid, email, role in (('shared', VISITOR, 'manager'), ('other', 'other@example.com', 'user'),
                                     ('chosen', 'chosen@example.com', 'manager'),
                                     ('sec', 'sec@example.com', 'sec_admin'),
                                     ('real', 'jane.roe@customer.test', 'user')):
                user = User(uid, 'Jane Roe' if uid == 'real' else uid, email)
                user.role = role
                user.locale = 'en' if uid == 'chosen' else None   # without the first-sign-in language dialog
                db.session.add(user)
            db.session.commit()

    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': VISITOR, 'DEMO_REQUEST_URL': REQUEST_URL})
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self, uid=None):
        client = self.app.test_client()
        if uid:
            with client.session_transaction() as session:
                session['_user_id'] = uid
                session['_fresh'] = True
        return client

    def user(self, uid):
        from models import db
        from models.dashboard import User
        with self.app.app_context():
            return db.session.get(User, uid)

    def locale_of(self, uid):
        return self.user(uid).locale

    def language(self, client):
        return client.get('/').get_data(as_text=True).split('<html lang="', 1)[1].split('"', 1)[0]

    # -- one visitor does not change the others --------------------------------------------------------------------

    def test_the_language_of_the_shared_account_is_the_visitors_own(self):
        first, second = self.client('shared'), self.client('shared')
        self.assertEqual(first.post('/preferences/locale', data={'locale': 'tr'}).status_code, 302)
        self.assertIsNone(self.locale_of('shared'))
        self.assertEqual(self.language(first), 'tr')
        self.assertEqual(self.language(second), 'en')
        first.post('/preferences/locale', data={'locale': ''})
        self.assertEqual(self.language(first), 'en')

    def test_the_shared_account_is_not_shown_the_whats_new_window(self):
        marker = 'data-whats-new-src'
        self.assertIn(marker, self.client('chosen').get('/').get_data(as_text=True))
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': 'chosen@example.com'}):
            self.assertNotIn(marker, self.client('chosen').get('/').get_data(as_text=True))

    def test_anybody_else_keeps_their_choice_on_their_account(self):
        self.client('other').post('/preferences/locale', data={'locale': 'tr'})
        self.assertEqual(self.locale_of('other'), 'tr')

    def test_without_the_setting_nothing_is_different(self):
        from services import demo_mode
        user = self.user('shared')
        self.assertTrue(demo_mode.is_shared_account(user))
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': ''}):
            self.assertFalse(demo_mode.is_shared_account(user))

    # -- the write routes --------------------------------------------------------------------------------------------

    def fingerprint(self):
        """Every table with a digest of its rows: an insert, a delete and a change of one column all show."""
        from models import db
        with self.app.app_context():
            names = [row[0] for row in db.session.execute(db.text(
                'SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()'))]
            return {name: db.session.execute(db.text(
                f"SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM \"{name}\" t")).scalar()
                for name in names}

    def assertUnchanged(self, before):
        after = self.fingerprint()
        self.assertEqual([name for name in after if before.get(name) != after[name]], [])

    def write_rules(self):
        from werkzeug.routing import IntegerConverter
        for rule in self.app.url_map.iter_rules():
            methods = sorted((rule.methods or set()) & WRITE_METHODS)
            if not methods:
                continue
            values = dict(rule.defaults or {})
            for argument in rule.arguments:
                values.setdefault(argument, 1 if isinstance(rule._converters.get(argument), IntegerConverter) else 'x')
            path = rule.build(values, append_unknown=False)[1]
            for method in methods:
                yield rule.endpoint, method, path

    def test_every_other_write_is_refused_and_changes_no_row(self):
        client, reached, walked = self.client('shared'), set(), 0
        before = self.fingerprint()
        for endpoint, method, path in self.write_rules():
            if endpoint in SHARED_ACCOUNT_CAN_WRITE:
                reached.add(endpoint)
                continue
            walked += 1
            answer = client.open(path, method=method, data={'x': '1'}, headers={'Sec-Fetch-Mode': 'cors'})
            self.assertEqual((answer.status_code, (answer.get_json() or {}).get('code')), (403, 'demo_read_only'),
                             f'{method} {path} ({endpoint})')
            form = client.open(path, method=method, data={'x': '1'}, headers={'Sec-Fetch-Mode': 'navigate'})
            self.assertEqual((form.status_code, form.headers.get('Location')), (303, '/'), f'{method} {path}')
        self.assertGreater(walked, 200)
        self.assertEqual(reached, SHARED_ACCOUNT_CAN_WRITE)
        self.assertUnchanged(before)

    def test_the_listed_writes_change_no_row_either(self):
        before = self.fingerprint()
        client = self.client('shared')
        self.assertEqual(client.post('/preferences/locale', data={'locale': 'tr'}).status_code, 302)
        self.assertLess(client.post('/auth/logout').status_code, 400)
        after = self.fingerprint()
        changed = {name for name in after if before.get(name) != after[name]}
        self.assertLessEqual(changed, {'audit_log', 'audit_log_outbox'})      # signing out is audited

    def test_a_method_nobody_listed_and_an_address_nobody_has_are_refused_too(self):
        client = self.client('shared')
        for method, path in (('PROPFIND', '/'), ('POST', '/no-such-page'), ('DELETE', '/triage')):
            self.assertEqual(client.open(path, method=method, headers={'Sec-Fetch-Mode': 'cors'}).status_code, 403, path)

    def test_the_writes_are_refused_whatever_role_is_stored(self):
        from models import db
        from models.dashboard import User
        with self.app.app_context():
            db.session.get(User, 'shared').role = 'admin'
            db.session.commit()
        try:
            client = self.client('shared')
            answer = client.post('/teams', data={'name': 'made in the demo'}, headers={'Sec-Fetch-Mode': 'cors'})
            self.assertEqual(answer.status_code, 403)
            self.assertEqual(client.get('/config/runners/').status_code, 403)
        finally:
            with self.app.app_context():
                db.session.get(User, 'shared').role = 'manager'
                db.session.commit()

    # -- what a refusal says --------------------------------------------------------------------------------------

    def test_a_refused_form_goes_back_with_the_sentence_and_the_link(self):
        client = self.client('shared')
        answer = client.post('/teams', data={'name': 'x'}, headers={
            'Sec-Fetch-Mode': 'navigate', 'Referer': 'http://localhost/false-positives/?page=1'})
        self.assertEqual((answer.status_code, answer.headers['Location']), (303, '/false-positives/?page=1'))
        page = client.get('/false-positives/').get_data(as_text=True)
        self.assertIn(SWITCHED_OFF, page)
        self.assertIn(f'<a href="{REQUEST_URL}" class="alert-link" target="_blank" rel="noopener noreferrer">', page)
        elsewhere = client.post('/teams', headers={'Referer': 'https://elsewhere.example/x'})
        self.assertEqual(elsewhere.headers['Location'], '/')

    def test_a_refused_script_gets_json_with_the_plain_address(self):
        body = self.client('shared').post('/teams', headers={'Accept': 'application/json'}).get_json()
        self.assertEqual(body['error'], f'{SWITCHED_OFF} Request a demo: {REQUEST_URL}')
        self.assertEqual((body['ok'], body['message'], body['detail']), (False, body['error'], body['error']))

    def test_without_an_address_there_is_no_link(self):
        for address in ('', 'javascript:alert(1)'):
            with mock.patch.dict(os.environ, {'DEMO_REQUEST_URL': address}):
                client = self.client('shared')
                body = client.post('/teams', headers={'Accept': 'application/json'}).get_json()
                self.assertEqual(body['error'], SWITCHED_OFF)
                client.post('/teams')
                page = client.get('/').get_data(as_text=True)
                self.assertIn(SWITCHED_OFF, page)
                self.assertNotIn('Request a demo', page)

    def test_the_sentence_is_in_the_visitors_language(self):
        client = self.client('shared')
        client.post('/preferences/locale', data={'locale': 'tr'})
        body = client.post('/teams', headers={'Accept': 'application/json'}).get_json()
        self.assertIn('Bu bir demo; değişiklikler kapalı.', body['error'])
        self.assertIn('Bu sayfa demoda açık değil.', client.get('/config/users').get_data(as_text=True))

    # -- what it opens --------------------------------------------------------------------------------------------

    def test_every_page_of_the_application_was_looked_at_for_the_demo(self):
        from services.demo_routes import CLOSED_ARGUMENTS, CLOSED_PAGES, OPEN_PAGES, OPEN_WRITES
        pages = {rule.endpoint for rule in self.app.url_map.iter_rules() if 'GET' in (rule.methods or ())}
        self.assertEqual(pages - OPEN_PAGES - set(CLOSED_PAGES), set(), 'name these in services/demo_routes.py')
        self.assertEqual((OPEN_PAGES | set(CLOSED_PAGES)) - pages, set(), 'no such page')
        self.assertEqual(OPEN_PAGES & set(CLOSED_PAGES), set())
        self.assertLessEqual(set(CLOSED_ARGUMENTS), OPEN_PAGES)
        self.assertEqual(OPEN_WRITES, SHARED_ACCOUNT_CAN_WRITE)

    def test_the_closed_pages_are_refused(self):
        from werkzeug.routing import IntegerConverter
        from services.demo_routes import CLOSED_PAGES
        client, before = self.client('shared'), self.fingerprint()
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint not in CLOSED_PAGES or 'GET' not in (rule.methods or ()):
                continue
            values = {a: 1 if isinstance(rule._converters.get(a), IntegerConverter) else 'x' for a in rule.arguments}
            path = rule.build(values, append_unknown=False)[1]
            answer = client.get(path, headers={'Sec-Fetch-Mode': 'cors'})
            self.assertEqual((answer.status_code, (answer.get_json() or {}).get('code')), (403, 'demo_read_only'), path)
        for path in ('/config/settings/authentication', '/config/settings/mail', '/config/settings/scans',
                     '/config/settings/siem', '/config/settings/branding', '/config/settings/anything',
                     '/scans/run?environment_id=1&ref=main'):
            page = client.get(path)
            self.assertEqual(page.status_code, 403, path)
            self.assertIn(NOT_OPEN, page.get_data(as_text=True))
            self.assertIn(REQUEST_URL, page.get_data(as_text=True))
        for path in ('/config/settings/application', '/config/settings/ai-review', '/scans/run', '/scans/run?ref='):
            self.assertEqual(client.get(path).status_code, 200, path)
        self.assertUnchanged(before)

    def menu(self, uid):
        """The endpoints of the menu links on a page `uid` opens."""
        import re
        page = self.client(uid).get('/').get_data(as_text=True)
        adapter = self.app.url_map.bind('localhost')
        found = set()
        for href in re.findall(r'<a\s[^>]*href="(/[^"#?]*)', page.split('<main', 1)[0]):
            try:
                found.add(adapter.match(href, method='GET')[0])
            except Exception:
                continue
        return found

    def test_the_menu_has_the_daily_work_and_none_of_the_closed_pages(self):
        menu, manager = self.menu('shared'), self.menu('chosen')
        self.assertLessEqual(NEW_IN_THE_MENU, menu)
        self.assertEqual(NEW_IN_THE_MENU & manager, set())
        self.assertEqual(NOT_IN_THE_MENU & menu, set())
        from services.demo_routes import OPEN_PAGES
        self.assertLessEqual(menu, OPEN_PAGES)
        client = self.client('shared')
        for path in ('/triage', '/review-queue', '/my-queue', '/config/job-health', '/config/sla', '/teams'):
            self.assertEqual(client.get(path).status_code, 200, path)

    # -- the wider role is only for reading, and only for this account ------------------------------------------------

    def test_the_role_is_wider_only_while_an_open_page_is_read(self):
        from flask_login import current_user
        from utils.roles import is_read_only

        def role(uid, path, method='GET'):
            with self.app.test_request_context(path, method=method):
                from flask import session
                session['_user_id'] = uid
                return current_user.role, is_read_only(current_user)
        self.assertEqual(role('shared', '/triage'), ('sec_admin', False))
        self.assertEqual(role('shared', '/triage', 'HEAD'), ('sec_admin', False))
        self.assertEqual(role('shared', '/teams', 'POST'), ('manager', True))
        self.assertEqual(role('shared', '/preferences/locale', 'POST'), ('manager', True))
        self.assertEqual(role('shared', '/config/users'), ('manager', True))
        self.assertEqual(role('shared', '/no-such-page'), ('manager', True))
        self.assertEqual(role('chosen', '/triage'), ('manager', True))
        self.assertEqual(role('sec', '/teams', 'POST'), ('sec_admin', False))
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': ''}):
            self.assertEqual(role('shared', '/triage'), ('manager', True))
        self.assertEqual(self.user('shared').role, 'manager')

    def test_the_account_of_a_request_cannot_be_changed(self):
        from flask_login import current_user
        with self.app.test_request_context('/triage'):
            from flask import session
            session['_user_id'] = 'shared'
            with self.assertRaises(AttributeError):
                current_user.role = 'admin'
            with self.assertRaises(AttributeError):
                current_user.locale = 'tr'

    def test_without_the_variable_the_account_is_a_manager(self):
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': ''}):
            self.assertEqual(self.menu('shared'), self.menu('chosen'))
            client = self.client('shared')
            for path in ('/config/job-health', '/config/sla', '/teams'):
                self.assertNotEqual(client.get(path).status_code, 200, path)
            self.assertEqual(client.get('/config/settings/mail').status_code, 200)
            answer = client.post('/teams', data={'name': 'x'}, headers={'Accept': 'application/json'})
            self.assertEqual((answer.status_code, answer.get_json()), (403, {'error': 'read_only_role'}))

    def test_a_manager_and_a_security_administrator_are_as_they_were(self):
        from models import db
        from models.native import NativeTeam
        manager = self.client('chosen')
        self.assertEqual(manager.get('/config/settings/mail').status_code, 200)
        self.assertNotEqual(manager.get('/config/job-health').status_code, 200)
        answer = manager.post('/teams', data={'name': 'x'}, headers={'Accept': 'application/json'})
        self.assertEqual(answer.get_json(), {'error': 'read_only_role'})
        self.assertNotEqual(manager.post('/hints/off').status_code, 403)
        sec = self.client('sec')
        self.assertEqual(sec.get('/config/audit').status_code, 200)
        self.assertIn('jane.roe@customer.test', sec.get('/config/users').get_data(as_text=True))
        self.assertEqual(sec.post('/config/sla/instance', data={}).status_code, 302)
        with self.app.app_context():
            self.assertEqual(db.session.query(NativeTeam).count(), 0)

    # -- what it is not shown, and tokens ------------------------------------------------------------------------------

    def test_the_names_and_addresses_of_real_accounts_are_taken_out(self):
        import json
        from services import demo_mode
        with self.app.app_context():
            accounts = demo_mode._real_accounts()
        self.assertEqual(accounts, ({'jane.roe@customer.test'}, {'Jane Roe'}))
        text = ('Jane Roe <jane.roe@customer.test> JANE.ROE@customer.test jane.roe%40customer.test Jane Roedeer '
                'sec@example.com sec_live_0a1 lodash@4.17.21')
        self.assertEqual(demo_mode._mask(text, *accounts),
                         '*** <***@***> ***@*** ***@*** Jane Roedeer '
                         'sec@example.com sec_live_*** lodash@4.17.21')
        self.assertEqual(demo_mode._mask(json.dumps('Ayşe Öz'), set(), {'Ayşe Öz'}), '"***"')

    def test_a_page_that_cannot_be_checked_is_not_sent(self):
        with mock.patch('services.demo_mode._real_accounts', side_effect=RuntimeError('secret detail')):
            page = self.client('shared').get('/teams')
            self.assertEqual(page.status_code, 500)
            self.assertNotIn('secret detail', page.get_data(as_text=True))
            self.assertEqual(self.client('chosen').get('/').status_code, 200)

    def test_the_shared_account_has_no_token(self):
        from models import db
        from models.dashboard import ApiToken
        from services.api_token_service import generate_api_token, resolve_api_token
        with self.app.app_context():
            with self.assertRaises(PermissionError):
                generate_api_token('demo', created_by_email=VISITOR.upper(), all_projects=True)
            db.session.rollback()
            with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': ''}):
                token, raw = generate_api_token('made before', created_by_email=VISITOR, all_projects=True)
                self.assertIsNotNone(resolve_api_token(raw))
            try:
                self.assertIsNone(resolve_api_token(raw))
                self.assertEqual(self.client().get('/api/v1/products', headers={'X-API-Key': raw}).status_code, 401)
            finally:
                db.session.delete(db.session.get(ApiToken, token.id))
                db.session.commit()

    def test_a_visitor_who_has_not_signed_in_writes_nothing(self):
        answered = []
        for endpoint, method, path in self.write_rules():
            if endpoint in ('auth.start', 'auth.logout'):
                continue
            response = self.client().open(path, method=method, data={'x': '1'})
            if response.status_code < 300:
                answered.append((endpoint, method, response.status_code))
        self.assertEqual(answered, [])

    # -- the pieces the installation needs ----------------------------------------------------------------------------

    def test_the_reset_is_switched_on_only_in_its_own_pod(self):
        templates = ROOT / 'charts' / 'dashboard' / 'templates'
        with_flag = [p.name for p in templates.iterdir() if 'DEMO_SEED_ENABLED' in p.read_text(encoding='utf-8')]
        self.assertEqual(with_flag, ['demo-reset.yaml'])
        self.assertIn('{{- if .Values.demo.enabled }}', (templates / 'demo-reset.yaml').read_text(encoding='utf-8'))
        values = (ROOT / 'charts' / 'dashboard' / 'values.yaml').read_text(encoding='utf-8')
        self.assertIn('demo:\n  enabled: false\n', values)
        image_filter = (ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines()
        self.assertEqual([line for line in image_filter if line.startswith('!deploy/demo')],
                         ['!deploy/demo/*.py', '!deploy/demo/ai_reviews.json',
                          '!deploy/demo/advisories.json'])

    def test_every_switch_the_seed_writes_is_one_the_application_reads(self):
        from deploy.demo import load
        code = ''.join(path.read_text(encoding='utf-8') for folder in ('services', 'routes')
                       for path in (ROOT / folder).rglob('*.py'))
        for key in list(load.SETTINGS) + ['HEADER_TEXT', 'FOOTER_TEXT']:
            self.assertIn(f"'{key}'", code, key)

    def test_keycloak_is_told_to_refuse_what_would_close_the_shared_account(self):
        script = (ROOT / 'deploy' / 'demo' / 'keycloak-demo.sh').read_text(encoding='utf-8')
        for needed in ('authentication/required-actions', 'enabled=false', 'permanentLockout=false',
                       'group-by-path/manager', 'default-roles-$REALM', 'temporary":false'):
            self.assertIn(needed, script)


if __name__ == '__main__':
    unittest.main()
