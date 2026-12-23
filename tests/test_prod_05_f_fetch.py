"""PROD-05-F: fetching the licence from the feed service with the licence key (services/licence_fetch_service.py and
POST /licence/fetch), against a local feed service (tests/intel_feed_http_support.FeedServer) and PostgreSQL.

Every request goes to 127.0.0.1; every key and licence is made by the test (tests/intel_feed_support.py). The key is a
placeholder (`KEY`); nothing realistic is used.

Checked here:
- one request, `GET licence`, with the bearer key and one attempt (a 503 is not asked again); the client's rules hold: no
  redirect followed, http only to this machine;
- every answer has its outcome: 200 installed / already installed / not newer / refused (the file did not verify, and no
  field is read before the signature does), 401 key, 402 inactive with the known reason, 404, 403, a redirect, the network;
- nothing is installed or saved for an answer that is not a verified licence; an address and key typed on the page are
  saved (key as the write-only secret) only after one is back, and a role that may not edit settings fetches without saving;
- the page: the form for an administrator or security administrator, a 403 for everyone else on the page and the POST, the
  empty fields use the saved settings, a typed address is held to https and netcheck, a hostile `next` is not followed, a
  locked installation can fetch (that is the point), an unexpected error is a generic message, and the key is in no
  response, log line, audit row or stored licence record.
"""
import logging
import os
import pathlib
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_client as client_module, licence_fetch_service as fetcher, licence_service as ls
from tests.intel_feed_http_support import KEY, FeedServer, free_port, make_certificates
from tests.intel_feed_support import FeedSigner, LicenceBuilder
from tests.prod_05_support import ORDINARY_PAGE, Prod05Case, now as utc_now

_PROXY = ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
          'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'NETRC', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY')
SETTINGS = ('INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY')


class FetchCase(Prod05Case):

    def setUp(self):
        super().setUp()
        for name in _PROXY:
            os.environ.pop(name, None)
        os.environ['NO_PROXY'] = '127.0.0.1,localhost,::1'
        for name, value in (('CONNECT_TIMEOUT', 2), ('READ_TIMEOUT', 2), ('SMALL_FILE_DEADLINE', 5)):
            patcher = mock.patch.object(client_module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.server = FeedServer()
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.sleeps = []

    def clean(self):
        super().clean()
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(SETTINGS)).delete(synchronize_session=False)
        self.db.session.commit()

    # -- helpers -------------------------------------------------------------------------------------------------------

    def actor(self):
        from utils.audit import system_actor
        return system_actor('prod05f-tests')

    def fetch(self, **kwargs):
        kwargs.setdefault('address', self.server.url)
        kwargs.setdefault('key', KEY)
        kwargs.setdefault('role', 'admin')
        return fetcher.fetch_licence(actor=self.actor(), sleep=self.sleeps.append, **kwargs)

    def serve(self, **kwargs):
        builder = LicenceBuilder(**kwargs)
        self.server.put_licence(builder.file(self.licence_signer))
        return builder

    def setting(self, key):
        from services.settings_service import SettingsService
        return SettingsService().get(key) or ''

    def put_setting(self, key, value):
        from services.settings_service import SettingsService
        SettingsService().set(key, value, is_secret=(key == 'INTEL_FEED_LICENCE_KEY'))

    def installed_id(self):
        state = ls.licence_status(self.db.session)
        return (state['licence'] or {}).get('licence_id')

    def assertNothingInstalled(self):
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.NOT_INSTALLED)
        self.assertEqual(self.audits('intel_licence_renewed'), [])


class AnswersTestCase(FetchCase):

    def test_a_newer_licence_is_installed_with_one_request(self):
        self.serve(licence_id='LIC-2026-0100')
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.licence.licence_id, outcome.http_status),
                         (fetcher.INSTALLED, 'LIC-2026-0100', 200))
        self.assertTrue(outcome.ok)
        self.assertEqual(self.installed_id(), 'LIC-2026-0100')
        self.assertEqual(self.server.paths(), ['licence'])
        [seen] = self.server.seen
        self.assertEqual(seen.headers['authorization'], f'Bearer {KEY}')
        self.assertEqual(seen.headers['cache-control'], 'no-cache')
        [audit] = self.audits('intel_licence_renewed')
        self.assertEqual(audit.target_id, 'LIC-2026-0100')
        self.assertEqual(self.sleeps, [])

    def test_the_installed_customer_goes_in_the_header_for_the_services_logs(self):
        self.install(licence_id='LIC-2026-0001', customer_id='acme', issued_at=utc_now() - timedelta(days=2))
        self.serve(licence_id='LIC-2026-0002')
        self.fetch()
        self.assertEqual(self.server.seen[0].headers['x-customer-id'], 'acme')

    def test_the_same_licence_again_changes_nothing(self):
        builder = self.serve()
        self.assertEqual(self.fetch().status, fetcher.INSTALLED)
        self.assertEqual(self.fetch().status, fetcher.UNCHANGED)
        self.assertEqual(len(self.audits('intel_licence_renewed')), 1)
        self.assertEqual(self.installed_id(), builder.licence_id)

    def test_an_older_licence_never_replaces_the_newest(self):
        self.install(licence_id='LIC-2026-0200', issued_at=utc_now() - timedelta(hours=1))
        self.serve(licence_id='LIC-2026-0100', issued_at=utc_now() - timedelta(days=3))
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.reason, outcome.ok), (fetcher.NOT_NEWER, 'older_licence', False))
        self.assertEqual(self.installed_id(), 'LIC-2026-0200')

    def test_a_newer_one_replaces_the_installed(self):
        self.install(licence_id='LIC-2026-0100', issued_at=utc_now() - timedelta(days=3))
        self.serve(licence_id='LIC-2026-0200', issued_at=utc_now() - timedelta(hours=1))
        self.assertEqual(self.fetch().status, fetcher.INSTALLED)
        self.assertEqual(self.installed_id(), 'LIC-2026-0200')

    def test_a_file_that_does_not_verify_is_refused_before_any_field_is_read(self):
        # A valid envelope around a licence.json whose fields are garbage, signed by a key this version does not trust:
        # the answer is the signature's, not "bad_licence" (a field of the unverified file).
        outsider = FeedSigner()
        builder = LicenceBuilder()
        builder.overrides = {'licence_id': None, 'not_after': 'never'}
        self.server.put_licence(builder.file(outsider))
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.reason), (fetcher.REJECTED, 'unknown_key'))
        self.assertNothingInstalled()

    def test_a_licence_changed_after_it_was_signed_is_refused(self):
        builder = LicenceBuilder()
        raw, signature = builder.signed(self.licence_signer)
        from tests.intel_feed_support import licence_file
        self.server.put_licence(licence_file(raw.replace(b'"acme"', b'"evil"'), signature))
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.reason), (fetcher.REJECTED, 'bad_signature'))
        self.assertNothingInstalled()

    def test_something_that_is_not_a_licence_is_refused(self):
        self.server.put_licence(b'<html>captive portal</html>')
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.reason), (fetcher.REJECTED, 'not_a_licence'))
        self.assertNothingInstalled()

    def test_an_expired_licence_is_refused(self):
        self.serve(issued_at=utc_now() - timedelta(days=500), not_before=utc_now() - timedelta(days=500),
                   not_after=utc_now() - timedelta(days=1))
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.reason), (fetcher.REJECTED, 'expired'))

    def test_401_is_the_key(self):
        outcome = self.fetch(key='sfk_not-the-key')
        self.assertEqual((outcome.status, outcome.http_status), (fetcher.KEY_REJECTED, 401))
        self.assertNothingInstalled()

    def test_402_is_the_services_word_and_only_its_known_reason_is_kept(self):
        self.server.licence_inactive(verdict={'status': 'inactive', 'reason': 'unpaid', 'since': '2026-09-01',
                                              'message': 'Pay <b>now</b>'})
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.reason, outcome.http_status), (fetcher.INACTIVE, 'unpaid', 402))
        self.server._rules.clear()
        self.server.licence_inactive(verdict={'reason': 'because I said so'})
        self.assertIsNone(self.fetch().reason)
        self.assertNothingInstalled()

    def test_a_402_is_not_recorded_anywhere(self):
        from models.native import NativeIntelFeedFetch
        self.server.licence_inactive()
        self.fetch()
        self.assertEqual(self.db.session.query(NativeIntelFeedFetch).count(), 0)

    def test_404_403_and_a_redirect(self):
        self.assertEqual(self.fetch().status, fetcher.NOT_FOUND)              # the service holds none
        with FeedServer() as other:
            self.server.redirect('licence', other.url + 'licence', status=302)
            self.assertEqual(self.fetch().status, fetcher.REFUSED)
            self.assertEqual(other.seen, [])                                     # never followed
        self.server.answer('licence', 403)
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.http_status), (fetcher.REFUSED, 403))

    def test_a_server_error_is_asked_once_and_is_unreachable(self):
        self.server.answer('licence', 503, times=None)
        outcome = self.fetch()
        self.assertEqual(outcome.status, fetcher.UNREACHABLE)
        self.assertEqual(len(self.server.requests_for('licence')), 1)         # a person is waiting: no retry, no backoff
        self.assertEqual(self.sleeps, [])

    def test_nothing_listening_is_unreachable(self):
        outcome = self.fetch(address=f'http://127.0.0.1:{free_port()}/feed/v1/')
        self.assertEqual(outcome.status, fetcher.UNREACHABLE)

    def test_a_licence_larger_than_the_limit_is_not_read(self):
        self.server.put_licence(b'x' * (ls.MAX_FILE_BYTES + 1))
        self.assertEqual(self.fetch().status, fetcher.UNREACHABLE)
        self.assertNothingInstalled()


class ConfigurationTestCase(FetchCase):

    def test_nothing_typed_and_nothing_saved_makes_no_request(self):
        for address, key in (('', ''), (self.server.url, ''), ('', KEY), ('   ', '   ')):
            with self.subTest(address=bool(address.strip()), key=bool(key.strip())):
                outcome = fetcher.fetch_licence(actor=self.actor(), role='admin', address=address, key=key)
                self.assertEqual(outcome.status, fetcher.NOT_CONFIGURED)
        self.assertEqual(self.server.seen, [])

    def test_empty_fields_use_the_saved_settings(self):
        self.put_setting('INTEL_FEED_URL', self.server.url)
        self.put_setting('INTEL_FEED_LICENCE_KEY', KEY)
        self.serve(licence_id='LIC-2026-0300')
        outcome = fetcher.fetch_licence(actor=self.actor(), role='admin', address='', key='')
        self.assertEqual((outcome.status, outcome.saved), (fetcher.INSTALLED, False))
        self.assertEqual(self.server.seen[0].headers['authorization'], f'Bearer {KEY}')

    def test_typed_values_win_over_the_saved_ones(self):
        self.put_setting('INTEL_FEED_URL', f'http://127.0.0.1:{free_port()}/feed/v1/')
        self.put_setting('INTEL_FEED_LICENCE_KEY', 'sfk_old')
        self.serve()
        self.assertEqual(self.fetch().status, fetcher.INSTALLED)

    def test_http_to_another_host_and_a_key_that_is_not_a_token_make_no_request(self):
        for address, key in (('http://feed.example.com/v1/', KEY), (self.server.url, 'a b'), (self.server.url, 'x' * 513),
                             ('https://user:pw@feed.example.com/v1/', KEY), ('https://feed.example.com/?a=1', KEY)):
            with self.subTest(address=address[:30], key=key[:5]):
                self.assertEqual(self.fetch(address=address, key=key).status, fetcher.NOT_CONFIGURED)
        self.assertEqual(self.server.seen, [])

    def test_a_typed_loopback_address_over_http_is_not_saved(self):
        """The registry holds the saved address to https; the client's http-to-this-machine is for the tests only."""
        self.serve()
        outcome = self.fetch()
        self.assertEqual((outcome.status, outcome.saved), (fetcher.INSTALLED, False))
        self.assertEqual(self.setting('INTEL_FEED_URL'), '')


class RememberTestCase(FetchCase):
    """A real https server (a throwaway CA from REQUESTS_CA_BUNDLE), because the settings hold an https address only."""

    def setUp(self):
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        ca, certificate, key = make_certificates(pathlib.Path(directory.name))
        os.environ['REQUESTS_CA_BUNDLE'] = ca
        self.tls = FeedServer(tls=(certificate, key))
        self.tls.__enter__()
        self.addCleanup(self.tls.__exit__, None, None, None)

    def test_the_address_and_key_are_saved_after_a_licence_came_back(self):
        self.tls.put_licence(LicenceBuilder(licence_id='LIC-2026-0400').file(self.licence_signer))
        outcome = self.fetch(address=self.tls.url)
        self.assertEqual((outcome.status, outcome.saved), (fetcher.INSTALLED, True))
        self.assertEqual(self.setting('INTEL_FEED_URL'), self.tls.url)
        self.assertEqual(self.setting('INTEL_FEED_LICENCE_KEY'), KEY)
        from models import AuditLog, SystemSetting
        row = self.db.session.get(SystemSetting, 'INTEL_FEED_LICENCE_KEY')
        self.assertTrue(row.is_secret)
        details = ' '.join(a.detail or '' for a in self.db.session.query(AuditLog).filter_by(action='settings_update'))
        self.assertIn('INTEL_FEED_LICENCE_KEY', details)
        self.assertNotIn(KEY, details)

    def test_the_unchanged_licence_saves_too(self):
        self.tls.put_licence(LicenceBuilder().file(self.licence_signer))
        self.fetch(address=self.tls.url)
        self.put_setting('INTEL_FEED_URL', 'https://old.example.com/')
        outcome = self.fetch(address=self.tls.url)
        self.assertEqual((outcome.status, outcome.saved), (fetcher.UNCHANGED, True))
        self.assertEqual(self.setting('INTEL_FEED_URL'), self.tls.url)

    def test_nothing_is_saved_for_an_answer_that_is_not_a_verified_licence(self):
        for answer in (lambda: self.tls.answer('licence', 401), lambda: self.tls.licence_inactive(),
                       lambda: self.tls.put_licence(b'not a licence')):
            answer()
            with self.subTest():
                self.assertFalse(self.fetch(address=self.tls.url).saved)
                self.assertEqual((self.setting('INTEL_FEED_URL'), self.setting('INTEL_FEED_LICENCE_KEY')), ('', ''))
                self.tls._rules.clear()
                self.tls.files.pop('licence', None)

    def test_an_older_licence_is_not_a_reason_to_save(self):
        self.install(licence_id='LIC-2026-0500', issued_at=utc_now() - timedelta(hours=1))
        self.tls.put_licence(LicenceBuilder(licence_id='LIC-2026-0100', issued_at=utc_now() - timedelta(days=4))
                             .file(self.licence_signer))
        self.assertFalse(self.fetch(address=self.tls.url).saved)

    def test_a_security_admin_fetches_without_saving(self):
        self.tls.put_licence(LicenceBuilder().file(self.licence_signer))
        outcome = self.fetch(address=self.tls.url, role='sec_admin')
        self.assertEqual((outcome.status, outcome.saved), (fetcher.INSTALLED, False))
        self.assertEqual(self.setting('INTEL_FEED_LICENCE_KEY'), '')

    def test_remember_can_be_turned_off(self):
        self.tls.put_licence(LicenceBuilder().file(self.licence_signer))
        self.assertFalse(self.fetch(address=self.tls.url, remember=False).saved)
        self.assertEqual(self.setting('INTEL_FEED_URL'), '')

    def test_only_what_was_typed_is_written(self):
        """A key typed against a saved address saves the key only, and the saved key stays when none is typed."""
        self.put_setting('INTEL_FEED_URL', self.tls.url)
        self.tls.put_licence(LicenceBuilder().file(self.licence_signer))
        outcome = fetcher.fetch_licence(actor=self.actor(), role='admin', address='', key=KEY)
        self.assertEqual((outcome.status, outcome.saved), (fetcher.INSTALLED, True))
        self.assertEqual(self.setting('INTEL_FEED_LICENCE_KEY'), KEY)
        self.assertEqual(self.setting('INTEL_FEED_URL'), self.tls.url)


class PageTestCase(FetchCase):

    def post(self, role='admin', **fields):
        client = self.client_for(role)
        fields.setdefault('feed_url', self.server.url)
        fields.setdefault('licence_key', KEY)
        return client, client.post('/licence/fetch', data=fields)

    def flashes(self, client):
        with client.session_transaction() as session:
            return [tuple(item) for item in session.get('_flashes', [])]

    def test_the_form_is_for_an_administrator_or_security_administrator(self):
        for role in ('admin', 'sec_admin'):
            html = self.client_for(role).get('/licence/').get_data(as_text=True)
            self.assertIn('action="/licence/fetch"', html)
            self.assertIn('name="licence_key"', html)
            self.assertIn('type="password"', html)
            self.assertIn('name="feed_url"', html)
        self.assertNotIn('/licence/fetch', self.client_for('user').get('/licence/').get_data(as_text=True))

    def test_the_form_shows_the_saved_address_and_never_the_key(self):
        self.put_setting('INTEL_FEED_URL', 'https://feed.example.com/v1/')
        self.put_setting('INTEL_FEED_LICENCE_KEY', KEY)
        response = self.client_for('admin').get('/licence/')
        html = response.get_data(as_text=True)
        self.assertIn('value="https://feed.example.com/v1/"', html)
        self.assertNotIn(KEY, html)
        self.assertIn('A key is saved', html)
        self.assertNotIn('id="licence_key" name="licence_key" maxlength="512" autocomplete="off" spellcheck="false" required',
                         html)

    def test_other_roles_get_a_403_and_nothing_is_asked(self):
        for role in ('po', 'user'):
            _, response = self.post(role)
            self.assertEqual(response.status_code, 403)
        self.assertIn(self.anonymous().post('/licence/fetch', data={}).status_code, (302, 401, 403))
        self.assertEqual(self.server.seen, [])

    def test_the_licence_is_fetched_installed_and_the_person_goes_on(self):
        self.put_setting('INTEL_FEED_URL', self.server.url)         # a saved loopback address: not typed, not netchecked
        self.serve(licence_id='LIC-2026-0600')
        client, response = self.post(feed_url='')
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('/licence', response.headers['Location'])
        self.assertEqual(self.installed_id(), 'LIC-2026-0600')
        self.assertIn(('success', 'The licence was installed.'), self.flashes(client))

    def test_a_locked_installation_can_fetch_and_then_opens(self):
        self.flag()
        self.put_setting('INTEL_FEED_URL', self.server.url)
        admin = self.client_for('admin')
        self.assertEqual(admin.get(ORDINARY_PAGE).status_code, 302)
        self.serve(licence_id='LIC-2026-0601')
        response = admin.post('/licence/fetch', data={'feed_url': '', 'licence_key': KEY, 'next': ORDINARY_PAGE})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(ORDINARY_PAGE))
        self.assertEqual(ls.licence_status(self.db.session)['status'], ls.ACTIVE)
        self.assertEqual(admin.get(ORDINARY_PAGE).status_code, 200)

    def test_a_hostile_next_is_not_followed(self):
        self.put_setting('INTEL_FEED_URL', self.server.url)
        self.serve()
        for hostile in ('//evil.example.com/x', 'https://evil.example.com/', '/\\evil.example.com'):
            with self.subTest(next=hostile):
                self.clean()
                self.put_setting('INTEL_FEED_URL', self.server.url)
                _, response = self.post(feed_url='', next=hostile)
                self.assertEqual(response.status_code, 302)
                self.assertNotIn('evil.example.com', response.headers['Location'])

    def test_every_failure_goes_back_to_the_page_with_one_fixed_sentence(self):
        self.put_setting('INTEL_FEED_URL', self.server.url)
        cases = (
            (lambda: None, 'The feed service has no licence for this key.'),
            (lambda: self.server.answer('licence', 401), 'The feed service did not accept the licence key.'),
            (lambda: self.server.licence_inactive(), 'The feed service reports the licence as unpaid.'),
            (lambda: self.server.answer('licence', 403), 'The feed service refused the request.'),
            (lambda: self.server.answer('licence', 503, times=None),
             'The feed service could not be reached. Try again in a moment.'),
            (lambda: self.server.put_licence(b'no'), 'The file is not a licence file (a JSON file holding licence.json '
                                                     'and its signature).'),
        )
        for setup, message in cases:
            self.server._rules.clear()
            self.server.files.pop('licence', None)
            setup()
            with self.subTest(message=message[:30]):
                client, response = self.post(feed_url='')
                self.assertEqual(response.status_code, 302)
                self.assertIn('/licence/', response.headers['Location'])
                self.assertEqual([text for _, text in self.flashes(client)], [message])
                self.assertNothingInstalled()

    def test_an_older_licence_is_a_warning_not_an_error(self):
        self.put_setting('INTEL_FEED_URL', self.server.url)
        self.install(licence_id='LIC-2026-0700', issued_at=utc_now() - timedelta(hours=1))
        self.serve(licence_id='LIC-2026-0100', issued_at=utc_now() - timedelta(days=4))
        client, _ = self.post(feed_url='')
        [(category, _text)] = self.flashes(client)
        self.assertEqual(category, 'warning')

    def test_a_typed_address_is_held_to_https_and_netcheck(self):
        for address in ('http://feed.example.com/v1/', 'https://127.0.0.1/v1/', 'https://localhost/v1/',
                        'https://169.254.169.254/latest/', 'https://user:pw@feed.example.com/', 'ftp://feed.example.com/',
                        'https://feed.example.com/?x=1'):
            with self.subTest(address=address):
                client, response = self.post(feed_url=address)
                self.assertEqual(response.status_code, 302)
                [(category, _text)] = self.flashes(client)
                self.assertEqual(category, 'danger')
        self.assertEqual(self.server.seen, [])

    def test_a_key_that_is_not_a_token_is_refused_on_the_page(self):
        client, _ = self.post(feed_url='', licence_key='a b')
        self.assertEqual([text for _, text in self.flashes(client)],
                         ['The licence key has letters, digits and - . _ ~ + / only, with = only at the end.'])
        self.assertEqual(self.server.seen, [])

    def test_an_unexpected_error_is_a_generic_message_without_its_text(self):
        self.put_setting('INTEL_FEED_URL', self.server.url)
        with mock.patch.object(fetcher, 'fetch_licence', side_effect=RuntimeError('secret detail SELECT 1')):
            client, response = self.post(feed_url='')
        self.assertEqual(response.status_code, 302)
        flashed = ' '.join(text for _, text in self.flashes(client))
        self.assertIn('The licence could not be fetched.', flashed)
        self.assertNotIn('secret detail', flashed)

    def test_the_key_is_nowhere(self):
        records = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage() + ' ' + str(record.exc_info and record.exc_info[1]))

        handler = Capture(level=logging.DEBUG)
        logging.getLogger().addHandler(handler)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        previous = logging.getLogger().level
        logging.getLogger().setLevel(logging.DEBUG)
        self.addCleanup(logging.getLogger().setLevel, previous)
        self.put_setting('INTEL_FEED_URL', self.server.url)
        self.serve()
        client, response = self.post(feed_url='')
        self.server.answer('licence', 401)
        client2, response2 = self.post(feed_url='')
        self.assertNotIn(KEY, response.get_data(as_text=True) + response2.get_data(as_text=True))
        self.assertNotIn(KEY, ' '.join(text for _, text in self.flashes(client) + self.flashes(client2)))
        self.assertFalse([line for line in records if KEY in line], 'the key is in a log line')
        from models import AuditLog, SystemSetting
        self.db.session.expire_all()
        self.assertFalse([a for a in self.db.session.query(AuditLog).all()
                          if KEY in ' '.join(str(v) for v in (a.detail, a.target_id, a.target_type))])
        stored = self.db.session.get(SystemSetting, ls.SETTING_KEY)
        self.assertNotIn(KEY, stored.value)


if __name__ == '__main__':
    unittest.main()
