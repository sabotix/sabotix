"""INT-03 part 2: the intel feed's settings, the registry's write-only `secret` type, and the licence form.

Plan: internal plan INT-03, section 4 (K11) and section 2 ("Yükleme formu"). Checked here:

- the `secret` type is write-only by construction: a secret has that type, no default and no confirmation step; `url`
  accepts an empty value when its default is empty;
- the licence key is in no answer: not on the Vuln Intelligence page (no value, no hidden `original__` field, a
  password field), not on the other settings pages, the audit log or its export, not through the reveal endpoint, not
  in a flash or a field error, and not in the log when the write fails. A key from the environment shows as
  "Set (environment)", a saved one as "Set (database)";
- saving: an empty field keeps the key, a typed key is always written (never compared with the stored one, so the
  answer cannot confirm a guess), Reset deletes it; each audit row shows `***`; only an admin changes the address and
  the key, a security admin may turn the switch;
- the address is https only and one the download client accepts; the key has the client's bearer-token form;
- the licence form: admin only; a declared length over the limit is refused unread (413); a refusal says the fixed
  text of its reason, in the viewer's language, and nothing of the file; a licence is installed and audited as the
  admin; the same licence again changes nothing.

The licence keys are the test's own (`FeedSigner`), set in `licence_keys.LICENCE_KEYS` as a release would.
"""
import ast
import io
import logging
import os
import re
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_keys, licence_keys, licence_service as ls
from services import setting_registry as registry
from services.setting_registry import SettingValueError
from tests.intel_feed_support import FeedSigner, LicenceBuilder, licence_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SWITCH, ADDRESS, KEY = 'INTEL_FEED_ENABLED', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY'
FEED_KEYS = (SWITCH, ADDRESS, KEY)
GROUP = 'threat-intel|Intel feed'
PAGE = '/config/vuln-intel'
SAVE = '/config/settings/registry/save'
RESET = '/config/settings/registry/reset'
LICENCE = '/config/vuln-intel/licence'

#: Distinctive keys: a fragment that could survive partial printing is checked on its own too.
SECRET = 'sfk_saved-key-for-tests-SAVEDMARK.~+/=='
SECRET_FRAGMENT = 'saved-key-for-tests'
ENV_SECRET = 'sfk_environment-key-ENVMARK'
ENV_FRAGMENT = 'environment-key'


def _spec(key):
    spec = registry.spec_for(key)
    assert spec is not None, f'{key} is not registered'
    return spec


def _rule_error(key, value):
    """What the registry's rules say about `value` for `key` (None: accepted)."""
    values = {spec.key: spec.default for spec in registry.SETTINGS.values()}
    values[key] = value
    messages = [rule.check(lambda k: values[k]) for rule in registry._RULES if key in rule.writes]
    return next((m for m in messages if m), None)


def _page_accepts(key, value):
    """Whether a save of `value` would pass the key's type and its rules."""
    try:
        parsed = registry.parse(_spec(key), value)
    except SettingValueError:
        return False
    return _rule_error(key, parsed) is None


@contextmanager
def _english():
    """A request in English, for lazy texts read outside the application."""
    from flask import Flask
    from flask_babel import Babel, force_locale
    app = Flask(__name__)
    Babel(app)
    with app.test_request_context(), force_locale('en'):
        yield


def _client_accepts(address=None, key=None):
    from services.intel_feed_client import FeedHttpClient, FeedHttpError
    try:
        client = FeedHttpClient(address or 'https://feed.example/v1/', key or 'sfk_key', version='0.9.0')
    except FeedHttpError:
        return False
    client.close()
    return True


# ---------------------------------------------------------------------------
# The registry (no database)
# ---------------------------------------------------------------------------

class RegistryTestCase(unittest.TestCase):

    def test_the_three_keys_are_registered_in_their_section(self):
        self.assertEqual([spec.key for spec in registry.specs_in(registry.INTEL_FEED_PAGE)], list(FEED_KEYS))
        self.assertEqual(registry.INTEL_FEED_PAGE, ('threat-intel', 'Intel feed'))
        switch, address, key = (_spec(k) for k in FEED_KEYS)
        self.assertEqual((switch.type, switch.default, switch.edit_role), ('bool', False, 'security_config'))
        self.assertEqual((address.type, address.default, address.edit_role), ('url', '', 'admin'))
        self.assertEqual((key.type, key.default, key.edit_role, key.secret), ('secret', '', 'admin', True))
        self.assertFalse(switch.confirm or address.confirm or key.confirm)

    def test_a_secret_is_write_only_by_construction(self):
        """A secret is the `secret` type (which the page never prints), has no default in the code (that would be a
        credential in the repository) and no confirmation step (which carries the new value through the session and
        the page)."""
        for spec in registry.SETTINGS.values():
            with self.subTest(spec.key):
                self.assertEqual(spec.secret, spec.type == 'secret')
                if spec.secret:
                    self.assertEqual((spec.default, spec.confirm), ('', False))
        spec = registry.SettingSpec
        with self.assertRaises(ValueError):
            spec('X_TOKEN', 'url', '', registry.INTEL_FEED_PAGE, 'x', secret=True)
        with self.assertRaises(ValueError):
            spec('X_TOKEN', 'secret', 'built-in-credential', registry.INTEL_FEED_PAGE, 'x')
        with self.assertRaises(ValueError):
            spec('X_TOKEN', 'secret', '', registry.INTEL_FEED_PAGE, 'x', confirm=True, warning='w')
        self.assertTrue(spec('X_TOKEN', 'secret', '', registry.INTEL_FEED_PAGE, 'x').secret)
        self.assertLessEqual(registry.SECRET_KEYS, set(registry.SETTINGS))
        self.assertIn(KEY, registry.SECRET_KEYS)

    def test_the_secret_type(self):
        key = _spec(KEY)
        self.assertEqual(registry.parse(key, ''), '')
        self.assertEqual(registry.parse(key, '  '), '')
        self.assertEqual(registry.parse(key, f' {SECRET}\n'), SECRET)      # a pasted line break is not part of it
        for bad in ('two words', 'tab\there', 'line\nbreak', 'x' * 513):
            with self.subTest(bad=bad[:20]), self.assertRaises(SettingValueError) as caught:
                registry.parse(key, bad)
            self.assertNotIn(bad.strip(), str(caught.exception))           # the value is never in the message
        self.assertEqual(registry.stored(key, SECRET), SECRET)
        self.assertEqual(registry.shown(key, SECRET), '***')
        self.assertEqual(registry.shown(key, ''), '***')

    def test_a_url_with_an_empty_default_may_be_empty(self):
        self.assertEqual(registry.parse(_spec(ADDRESS), ''), '')
        with self.assertRaises(SettingValueError):
            registry.parse(registry.spec_for('VULN_INTEL_EPSS_URL'), '')    # its default is an address

    def test_the_address_is_https_and_one_the_client_accepts(self):
        accepted = ('https://feed.example/', 'https://feed.example:8443/v1', 'https://FEED.example/v1/', '')
        refused = ('http://feed.example/', 'http://127.0.0.1:8080/', 'ftp://feed.example/', 'https://feed.example/?a=1',
                   'https://feed.example/#part', 'https://@feed.example/', 'https://user:pw@feed.example/',
                   'feed.example', 'https:///path')
        for value in accepted:
            with self.subTest(value=value):
                self.assertTrue(_page_accepts(ADDRESS, value))
                if value:
                    self.assertTrue(_client_accepts(address=value))
        for value in refused:
            with self.subTest(value=value):
                self.assertFalse(_page_accepts(ADDRESS, value))
        # The page is stricter than the client in one place only: http to this machine, which the client keeps for
        # the test server and the page never stores.
        self.assertTrue(_client_accepts(address='http://127.0.0.1:8080/'))

    def test_the_key_has_the_clients_form(self):
        """RFC 6750's b64token, with `_` (INT-05's keys start `sfk_`) and at most 512 characters: what the client
        sends. The page and the client agree on every sample."""
        samples = ('sfk_AbC-._~+/==', 'x' * 512, 'x' * 513, 'abc=def', '=abc', 'ключ', 'a b', 'a,b', 'a;b',
                   'a"b', "a'b", 'a\\b', 'sfk_' + 'Z' * 100 + '=')
        for value in samples:
            with self.subTest(value=value[:20]):
                self.assertEqual(_page_accepts(KEY, value), _client_accepts(key=value))
        self.assertTrue(_page_accepts(KEY, 'sfk_AbC-._~+/=='))
        self.assertFalse(_page_accepts(KEY, 'x' * 513))
        self.assertIsNone(_rule_error(KEY, ''))                               # empty: kept, nothing to check

    def test_the_advisory_ecosystems_help_names_the_feed(self):
        with _english():
            self.assertIn('The intel feed follows the same list', str(_spec('VULN_INTEL_ADVISORY_ECOSYSTEMS').help))


class RefusalTextsTestCase(unittest.TestCase):

    def test_every_refusal_reason_has_a_fixed_text(self):
        with open(os.path.join(ROOT, 'services/licence_service.py'), encoding='utf-8') as f:
            tree = ast.parse(f.read())
        raised = {node.args[0].value for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'LicenceRejected'
                  and node.args and isinstance(node.args[0], ast.Constant)}
        self.assertEqual(len(raised), 15)
        self.assertEqual(set(ls.REFUSAL_TEXTS), raised)
        with _english():
            for reason, text in ls.REFUSAL_TEXTS.items():
                with self.subTest(reason):
                    self.assertNotIn('%(', str(text))                     # nothing from the file goes into it
                    self.assertEqual(ls.refusal_text(reason), str(text))
            self.assertEqual(ls.refusal_text('something new'), 'The licence file was refused.')


# ---------------------------------------------------------------------------
# Pages and forms (PostgreSQL)
# ---------------------------------------------------------------------------

class _PageCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for key in FEED_KEYS + (ls.REQUIRED_ENV,):
            os.environ.pop(key, None)
        # ONBOARD-01 S5: a build that trusts a feed key draws the card (and its settings) before the feed is set up.
        feed_keys = mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', (FeedSigner().key,))
        feed_keys.start()
        self.addCleanup(feed_keys.stop)
        self._clean()

    def tearDown(self):
        ls.invalidate_cache()
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, SystemSetting
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(FEED_KEYS + (ls.SETTING_KEY,))).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.action.in_(
            ('settings_update', 'settings_reset', 'secret_reveal', 'intel_licence_installed',
             'intel_licence_renewed'))).delete(synchronize_session=False)
        self.db.session.commit()
        ls.invalidate_cache()

    # -- people and requests --------------------------------------------------

    def client_for(self, role, *, locale=None):
        from flask_babel import refresh
        from models import User
        uid = f'int03s-{role}' + (f'-{locale}' if locale else '')
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            user.locale = locale
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    @staticmethod
    def flashes(client):
        with client.session_transaction() as sess:
            return [tuple(item) for item in sess.pop('_flashes', [])]

    @staticmethod
    def form(**changes):
        """The section as the page posts it: each field with the value it showed, the secret's field empty."""
        data = {'group': GROUP}
        for spec in registry.specs_in(registry.INTEL_FEED_PAGE):
            if spec.type == 'secret':
                data[spec.key] = ''
                continue
            value, _source = registry.current(spec)
            data[spec.key] = value
            data[f'original__{spec.key}'] = value
        data.update(changes)
        return data

    def save(self, client, **changes):
        return client.post(SAVE, data=self.form(**changes))

    def page(self, client):
        response = client.get(PAGE)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def row(self, key):
        from models import SystemSetting
        self.db.session.expire_all()
        return self.db.session.get(SystemSetting, key)

    def audits(self, action):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    def set_row(self, key, value):
        self.app.config['SETTINGS_SERVICE'].set(key, value, is_secret=key == KEY)

    def assertNoSecret(self, text, where=''):
        for secret in (SECRET, SECRET_FRAGMENT, ENV_SECRET, ENV_FRAGMENT):
            self.assertNotIn(secret, text, where)

    @staticmethod
    def field_html(html, key):
        start = html.index(f'data-setting="{key}"')
        end = min(i for i in (html.find('data-setting="', start + 1), html.find('</section>', start)) if i != -1)
        return html[start:end]


class SecretInNoAnswerTestCase(_PageCase):

    def test_the_page_never_carries_the_saved_key(self):
        self.set_row(KEY, SECRET)
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                html = self.page(self.client_for(role))
                self.assertNoSecret(html, role)
                field = self.field_html(html, KEY)
                self.assertNotIn(f'name="original__{KEY}"', html)
                self.assertRegex(field, r'<input[^>]*name="INTEL_FEED_LICENCE_KEY"[^>]*type="password"')
                self.assertRegex(field, r'<input[^>]*name="INTEL_FEED_LICENCE_KEY"[^>]*autocomplete="new-password"')
                self.assertRegex(field, r'<input[^>]*name="INTEL_FEED_LICENCE_KEY"[^>]*value=""')
                self.assertIn('data-secret-state="database"', field)
                self.assertIn('Set (database)', field)
                self.assertIn('Write-only: the value is never shown.', field)
        admin_field = self.field_html(self.page(self.client_for('admin')), KEY)
        self.assertIn('name="key" value="INTEL_FEED_LICENCE_KEY"', admin_field)       # Reset, for a saved key
        sec_field = self.field_html(self.page(self.client_for('sec_admin')), KEY)
        self.assertRegex(sec_field, r'<input[^>]*name="INTEL_FEED_LICENCE_KEY"[^>]*disabled')

    def test_a_key_from_the_environment_shows_as_set_environment(self):
        os.environ[KEY] = ENV_SECRET
        html = self.page(self.client_for('admin'))
        self.assertNoSecret(html)
        field = self.field_html(html, KEY)
        self.assertIn('data-secret-state="env"', field)
        self.assertIn('Set (environment)', field)
        self.assertNotIn('name="key" value="INTEL_FEED_LICENCE_KEY"', field)          # nothing saved to reset

    def test_no_key_shows_as_not_set(self):
        field = self.field_html(self.page(self.client_for('admin')), KEY)
        self.assertIn('data-secret-state="unset"', field)
        self.assertIn('Not set', field)

    def test_the_section_is_on_the_intel_feed_card_with_the_switchs_network_note(self):
        html = self.page(self.client_for('admin'))
        card = html.index('id="intel-feed"')
        section = html.index(f'data-registry-group="{GROUP}"')
        self.assertLess(card, section)
        self.assertIn('id="registry-threat-intel-intel-feed"', html)
        self.assertIn(f'data-network-note="{SWITCH}" data-outbound-path="intel_feed"', self.field_html(html, SWITCH))

    def test_no_other_page_or_answer_carries_it(self):
        admin = self.client_for('admin')
        self.assertEqual(self.save(admin, **{KEY: SECRET}).status_code, 302)
        self.assertNoSecret(repr(self.flashes(admin)), 'flash')
        self.assertEqual(self.row(KEY).value, SECRET)
        os.environ[KEY] = ENV_SECRET          # the database row wins; the environment's key is in no answer either
        for url in (PAGE, '/config/connected-features', '/config/audit', '/config/audit/export',
                    '/config/settings/application', '/config/settings/advisory', '/config/settings/ai-review',
                    '/config/job-health'):
            with self.subTest(url=url):
                response = admin.get(url)
                self.assertIn(response.status_code, (200, 302), url)
                self.assertNoSecret(response.get_data(as_text=True), url)
        revealed = admin.post('/config/settings/reveal', json={'key': KEY})
        self.assertEqual(revealed.status_code, 404)
        self.assertNoSecret(revealed.get_data(as_text=True), 'reveal')
        self.assertEqual(self.audits('secret_reveal'), [])
        # The old settings form does not write it either.
        admin.post('/config/settings/update', data={KEY: 'sfk_other', 'active_category': 'application'})
        self.assertEqual(self.row(KEY).value, SECRET)

    def test_a_refused_key_is_not_echoed(self):
        admin = self.client_for('admin')
        typed = 'sfk_saved-key-for-tests with-a-space'
        self.save(admin, **{KEY: typed})
        with admin.session_transaction() as sess:
            errors = dict(sess.get('registry_errors') or {})
        self.assertEqual(set(errors), {KEY})
        self.assertNoSecret(repr(errors), 'session')
        html = self.page(admin)
        self.assertNoSecret(html)
        self.assertIn('data-error="INTEL_FEED_LICENCE_KEY"', html)
        self.assertIsNone(self.row(KEY))
        self.save(admin, **{KEY: 'sfk_saved-key-for-tests=not-at-the-end'})
        with admin.session_transaction() as sess:
            errors = dict(sess.get('registry_errors') or {})
        self.assertIn('bearer token', errors[KEY])
        self.assertNoSecret(repr(errors), 'session')
        self.assertIsNone(self.row(KEY))

    def test_a_failed_write_does_not_log_the_key(self):
        from sqlalchemy.exc import DataError
        from services.settings_service import SettingsService
        error = DataError('UPDATE system_setting SET value=%(value)s', {'value': SECRET}, Exception('value too long'))
        self.assertIn(SECRET, str(error))                 # what SQLAlchemy would have put in the log line
        with mock.patch.object(self.db.session, 'commit', side_effect=error), \
                self.assertLogs('services.settings_service', logging.ERROR) as logged:
            self.assertFalse(SettingsService().set(KEY, SECRET, is_secret=True))
        self.assertNoSecret('\n'.join(logged.output), 'log')
        self.assertIn(KEY, '\n'.join(logged.output))
        self.assertIsNone(self.row(KEY))


class SaveResetAuditTestCase(_PageCase):

    def test_a_saved_key_is_a_secret_row_audited_as_stars(self):
        admin = self.client_for('admin')
        response = self.save(admin, **{KEY: f'  {SECRET}\n'})
        self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#registry-threat-intel-intel-feed'))
        self.assertEqual(self.flashes(admin), [('success', f'Saved: {KEY}.')])
        row = self.row(KEY)
        self.assertEqual((row.value, row.is_secret), (SECRET, True))
        [audit] = self.audits('settings_update')
        self.assertEqual((audit.target_id, audit.user_id, audit.detail),
                         (KEY, 'int03s-admin', f'{KEY}: *** (default) → *** (database)'))
        field = self.field_html(self.page(admin), KEY)
        self.assertIn('data-secret-state="database"', field)

    def test_an_empty_field_keeps_the_key(self):
        self.set_row(KEY, SECRET)
        admin = self.client_for('admin')
        for empty in ('', '   '):
            with self.subTest(empty=repr(empty)):
                self.save(admin, **{KEY: empty})
                self.assertEqual(self.flashes(admin), [('info', 'Nothing changed.')])
        self.assertEqual(self.row(KEY).value, SECRET)
        self.assertEqual(self.audits('settings_update'), [])

    def test_a_typed_key_is_written_even_when_it_is_the_same(self):
        """The page never had the stored key, so it is not compared: "Nothing changed" would confirm a guess."""
        self.set_row(KEY, SECRET)
        admin = self.client_for('admin')
        self.save(admin, **{KEY: SECRET})
        self.assertEqual(self.flashes(admin), [('success', f'Saved: {KEY}.')])
        self.assertEqual([a.detail for a in self.audits('settings_update')],
                         [f'{KEY}: *** (database) → *** (database)'])

    def test_reset_deletes_the_saved_key_and_the_environments_applies_again(self):
        admin = self.client_for('admin')
        self.save(admin, **{KEY: SECRET})
        os.environ[KEY] = ENV_SECRET
        response = admin.post(RESET, data={'key': KEY})
        self.assertTrue(response.headers['Location'].endswith('#registry-threat-intel-intel-feed'))
        self.assertIsNone(self.row(KEY))
        [audit] = self.audits('settings_reset')
        self.assertEqual(audit.detail, f'{KEY}: *** (database) → *** (env)')
        self.assertNoSecret(repr(self.flashes(admin)))
        html = self.page(admin)
        self.assertNoSecret(html)
        self.assertIn('data-secret-state="env"', self.field_html(html, KEY))

    def test_only_an_admin_changes_the_address_and_the_key(self):
        self.set_row(KEY, SECRET)
        sec = self.client_for('sec_admin')
        self.save(sec, **{KEY: 'sfk_other', ADDRESS: 'https://feed.example/v1/'})
        self.assertEqual(self.flashes(sec),
                         [('warning', '2 settings can only be changed by an admin and were not saved.')])
        self.assertEqual(self.row(KEY).value, SECRET)
        self.assertIsNone(self.row(ADDRESS))
        sec.post(RESET, data={'key': KEY})
        self.assertEqual(self.flashes(sec), [('warning', f'{KEY} was not reset.')])
        self.assertEqual(self.row(KEY).value, SECRET)
        self.assertEqual(self.audits('settings_update') + self.audits('settings_reset'), [])
        self.save(sec, **{SWITCH: 'true'})
        self.assertEqual(self.flashes(sec), [('success', f'Saved: {SWITCH}.')])
        self.assertEqual(self.row(SWITCH).value, 'true')
        field = self.field_html(self.page(sec), ADDRESS)
        self.assertRegex(field, r'<input[^>]*name="INTEL_FEED_URL"[^>]*disabled')

    def test_the_switch_turns_the_connected_features_row(self):
        from services.outbound_registry import evaluate
        admin = self.client_for('admin')
        self.save(admin, **{ADDRESS: 'https://feed.example:8443/v1/', KEY: SECRET})
        states = {row['key']: row for row in evaluate(self.app.config['SETTINGS_SERVICE'])}
        self.assertEqual((states['intel_feed']['state'], states['intel_feed']['destination'],
                          states['intel_feed']['group']), ('off', 'feed.example:8443', 'threat_intel'))
        self.save(admin, **{SWITCH: 'true'})
        states = {row['key']: row for row in evaluate(self.app.config['SETTINGS_SERVICE'])}
        self.assertEqual(states['intel_feed']['state'], 'on')
        self.assertNoSecret(repr(states['intel_feed']))


class AddressAndKeyRulesTestCase(_PageCase):

    def test_only_an_https_address_is_saved(self):
        admin = self.client_for('admin')
        for refused in ('http://feed.example/v1/', 'http://127.0.0.1:8080/', 'https://feed.example/v1/?key=1',
                        'https://@feed.example/'):
            with self.subTest(refused=refused):
                self.save(admin, **{ADDRESS: refused})
                with admin.session_transaction() as sess:
                    errors = dict(sess.pop('registry_errors', None) or {})
                self.assertIn('https only', errors.get(ADDRESS, ''))
                self.assertIsNone(self.row(ADDRESS))
                self.flashes(admin)
        self.save(admin, **{ADDRESS: 'https://feed.example/v1/'})
        self.assertEqual(self.row(ADDRESS).value, 'https://feed.example/v1/')
        self.save(admin, **{ADDRESS: ''})                    # emptied: the feed is not configured
        self.assertEqual(self.row(ADDRESS).value, '')
        self.assertEqual([a.detail for a in self.audits('settings_update')],
                         [f'{ADDRESS}:  (default) → https://feed.example/v1/ (database)',
                          f'{ADDRESS}: https://feed.example/v1/ (database) →  (database)'])

    def test_the_key_rule_and_the_type_hold_on_save(self):
        admin = self.client_for('admin')
        for refused, words in (('x' * 513, 'at most 512 characters'), ('abc=def', 'bearer token'),
                               ('ключ', 'bearer token'), ('two words', 'without spaces')):
            with self.subTest(refused=refused[:10]):
                self.save(admin, **{KEY: refused})
                with admin.session_transaction() as sess:
                    errors = dict(sess.pop('registry_errors', None) or {})
                self.assertIn(words, errors.get(KEY, ''))
                self.assertNotIn(refused, errors.get(KEY, ''))
                self.assertIsNone(self.row(KEY))
        self.save(admin, **{KEY: 'x' * 512})
        self.assertEqual(self.row(KEY).value, 'x' * 512)


class LicenceFormTestCase(_PageCase):

    def setUp(self):
        super().setUp()
        self.signer = FeedSigner()
        keys = mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.signer.key,))
        keys.start()
        self.addCleanup(keys.stop)

    def upload(self, client, data, *, filename='acme.secops-licence', **kwargs):
        return client.post(LICENCE, data={'licence_file': (io.BytesIO(data), filename)},
                           content_type='multipart/form-data', **kwargs)

    def assertNothingInstalled(self):
        self.assertIsNone(self.row(ls.SETTING_KEY))
        self.assertEqual(self.audits('intel_licence_installed'), [])

    def assertNothingOfTheLicence(self, text, builder):
        for part in (builder.licence_id, builder.customer_id, builder.customer_name, self.signer.key_id):
            self.assertNotIn(part, text)

    def test_only_an_admin_installs_a_licence(self):
        data = LicenceBuilder().file(self.signer)
        for role in ('user', 'sec_admin'):
            with self.subTest(role=role):
                client = self.client_for(role)
                response = self.upload(client, data)
                self.assertEqual(response.status_code, 302)
                self.assertNotIn('/config/vuln-intel', response.headers['Location'])
                self.assertEqual(self.flashes(client), [('danger', 'You do not have permission to access this page.')])
                self.assertNothingInstalled()
        sec_page = self.page(self.client_for('sec_admin'))
        self.assertIn('data-licence-admin-only', sec_page)
        self.assertNotIn('data-licence-upload', sec_page)
        admin_page = self.page(self.client_for('admin'))
        form = re.search(r'<form action="([^"]+)" method="POST" enctype="multipart/form-data"[^>]*data-licence-upload>'
                         r'(.*?)</form>', admin_page, re.S)
        self.assertEqual(form.group(1), LICENCE)
        self.assertEqual(set(re.findall(r'<input[^>]*name="([^"]+)"', form.group(2))), {'csrf_token', 'licence_file'})

    def test_no_licence_signing_key_is_said_on_the_card(self):
        """The notice sits in the Licence section, which a build that trusts no licence key draws only while a licence
        is in force: here one is installed, then the build trusts none (tests/test_oss_01_open_edition_ui.py)."""
        self.set_row(ADDRESS, 'https://feed.example.com/feed/v1/')
        self.set_row(KEY, SECRET)
        self.upload(self.client_for('admin'), LicenceBuilder().file(self.signer))
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', ()):
            ls.invalidate_cache()
            html = self.page(self.client_for('admin'))
        self.assertIn('data-intel-licence-no-key', html)
        self.assertNotIn('data-intel-licence-no-key', self.page(self.client_for('admin')))

    def test_an_admin_installs_a_licence_and_it_is_audited(self):
        admin = self.client_for('admin')
        builder = LicenceBuilder()
        response = self.upload(admin, builder.file(self.signer))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-licence'))
        flashes = self.flashes(admin)
        self.assertEqual(flashes, [('success', 'The licence was installed.')])
        self.assertNothingOfTheLicence(repr(flashes) + response.get_data(as_text=True), builder)
        self.assertEqual(ls.licence_status()['licence']['licence_id'], builder.licence_id)
        [audit] = self.audits('intel_licence_installed')
        self.assertEqual((audit.user_id, audit.target_id), ('int03s-admin', builder.licence_id))
        self.assertIn('installed from upload', audit.detail)

        again = self.upload(admin, builder.file(self.signer))
        self.assertEqual(again.status_code, 302)
        self.assertEqual(self.flashes(admin), [('info', 'This licence is already installed; nothing changed.')])
        self.assertEqual(len(self.audits('intel_licence_installed')), 1)

    def test_each_refusal_says_its_fixed_text_and_nothing_of_the_file(self):
        admin = self.client_for('admin')
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expired = LicenceBuilder(issued_at=now - timedelta(days=400), not_after=now - timedelta(days=35))
        builder = LicenceBuilder()
        other = FeedSigner()
        cases = (
            ('not_a_licence', b'LIC-2026-0007 acme not a licence', LicenceBuilder()),
            ('unknown_key', builder.file(other), builder),
            ('expired', expired.file(self.signer), expired),
            ('bad_signature', _tamper(builder, self.signer), builder),
        )
        for reason, data, source in cases:
            with self.subTest(reason=reason):
                response = self.upload(admin, data)
                self.assertEqual(response.status_code, 302)
                flashes = self.flashes(admin)
                self.assertEqual(flashes, [('danger', str(ls.REFUSAL_TEXTS[reason]))])
                self.assertNothingOfTheLicence(repr(flashes) + response.get_data(as_text=True), source)
                self.assertNotIn(other.key_id, repr(flashes))
                self.assertNothingInstalled()

    def test_an_older_licence_is_refused_with_its_text(self):
        admin = self.client_for('admin')
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.upload(admin, LicenceBuilder(licence_id='LIC-NEW', issued_at=now - timedelta(hours=1)).file(self.signer))
        self.flashes(admin)
        older = LicenceBuilder(licence_id='LIC-OLD', issued_at=now - timedelta(days=3))
        self.upload(admin, older.file(self.signer))
        flashes = self.flashes(admin)
        self.assertEqual(flashes, [('danger', str(ls.REFUSAL_TEXTS['older_licence']))])
        self.assertNotIn('LIC-OLD', repr(flashes))
        self.assertNotIn('LIC-NEW', repr(flashes))
        self.assertEqual(ls.licence_status()['licence']['licence_id'], 'LIC-NEW')

    def test_the_refusal_is_in_the_viewers_language(self):
        turkish = self.client_for('admin', locale='tr')
        self.upload(turkish, b'not a licence')
        self.assertEqual(self.flashes(turkish), [(
            'danger', 'Dosya bir lisans dosyası değil (licence.json ve imzasını içeren bir JSON dosyası).')])
        self.assertNothingInstalled()

    def test_a_declared_length_over_the_limit_is_refused_unread(self):
        """The request's declared length (the test client declares the real one) over the file's limit and the form
        around it: a 413 with the page, and the file is never handed to install_licence."""
        from routes import config as config_routes
        admin = self.client_for('admin')
        self.assertEqual(ls.MAX_FILE_BYTES, 64 * 1024)
        with mock.patch.object(ls, 'install_licence') as install:
            response = self.upload(admin, b' ' * (ls.MAX_FILE_BYTES + config_routes.LICENCE_FORM_ALLOWANCE))
        self.assertEqual(response.status_code, 413)
        install.assert_not_called()
        html = response.get_data(as_text=True)
        self.assertIn(str(ls.REFUSAL_TEXTS['too_large']), html)
        self.assertIn('id="intel-feed"', html)
        self.assertNothingInstalled()

        # A file of exactly the limit passes the declared length with its form, and is judged by its content.
        at_the_limit = self.upload(admin, b' ' * ls.MAX_FILE_BYTES)
        self.assertEqual(at_the_limit.status_code, 302)
        self.assertEqual(self.flashes(admin), [('danger', str(ls.REFUSAL_TEXTS['not_a_licence']))])

    def test_a_file_over_the_limit_that_declares_less_is_refused_by_its_bytes(self):
        admin = self.client_for('admin')
        response = self.upload(admin, b' ' * (ls.MAX_FILE_BYTES + 1))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.flashes(admin), [('danger', str(ls.REFUSAL_TEXTS['too_large']))])
        self.assertNothingInstalled()

    def test_no_file(self):
        admin = self.client_for('admin')
        response = admin.post(LICENCE, data={}, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.flashes(admin), [('danger', 'No licence file selected.')])


def _tamper(builder, signer):
    """A licence file whose licence.json changed after it was signed: the signature no longer verifies."""
    _raw, signature = builder.signed(signer)
    return licence_file(LicenceBuilder.encode(dict(builder.licence(), customer_name='Someone Else')), signature)


if __name__ == '__main__':
    unittest.main()
