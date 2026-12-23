"""SITE-01 part F: what the public demo's shared account can write, and what one visitor cannot change for the others.

The shared account has the read-only role `manager`. The two walks below name every state-changing route that answers it,
and every one that answers a visitor who has not signed in: a new route that answers either fails here and has to be
looked at for the demo (G7 of internal plan SITE-01).
"""
import os
import unittest
from pathlib import Path
from unittest import mock

from tests import pg_support

ROOT = Path(__file__).resolve().parents[1]
WRITE_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}
VISITOR = 'visitor@example.com'

#: Every write route the shared account's requests reach (read_only_guard.ALLOWED_WRITE_ENDPOINTS), and what the demo
#: does about each. A change here means: decide what one visitor can now do to the others.
SHARED_ACCOUNT_CAN_WRITE = {
    'auth.start',                      # the Continue button of the sign-in page
    'auth.logout',                     # ends this visitor's session only
    'preferences.set_locale',          # kept in the visitor's session for the shared account (services/demo_mode.py)
    'preferences.save_hints',          # page hints are off for the demo (HINTS_ENABLED)
    'preferences.reset_hints',
    'preferences.save_report_emails',  # no mail server
    'whats_new.dismiss',               # the window is not shown to the shared account
    'hints.next_hint', 'hints.dismiss', 'hints.turn_off',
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
                                     ('chosen', 'chosen@example.com', 'manager')):
                user = User(uid, uid, email)
                user.role = role
                user.locale = 'en' if uid == 'chosen' else None   # without the first-sign-in language dialog
                db.session.add(user)
            db.session.commit()

    def setUp(self):
        patcher = mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': VISITOR})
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

    def test_the_shared_account_reaches_only_the_listed_write_routes(self):
        client, reached, walked = self.client('shared'), set(), 0
        for endpoint, method, path in self.write_rules():
            if endpoint in SHARED_ACCOUNT_CAN_WRITE:
                reached.add(endpoint)
                continue
            walked += 1
            response = client.open(path, method=method, data={'x': '1'})
            self.assertEqual(response.status_code, 403, f'{method} {path} ({endpoint})')
        self.assertGreater(walked, 200)
        self.assertEqual(reached, SHARED_ACCOUNT_CAN_WRITE)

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
                         ['!deploy/demo/*.py', '!deploy/demo/ai_reviews.json'])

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
