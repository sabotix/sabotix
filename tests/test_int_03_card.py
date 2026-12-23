"""INT-03 part 7: the Intel feed card's licence and download sections (services/intel_feed_card_service.py, the card
in templates/config/vuln_intel.html) and the sentences under them. Plan: internal plan INT-03,
section 11 (K10, K23), against PostgreSQL and, for the end-to-end checks, the local feed service of part 3.

Checked here:
- the reasons: every code of `intel_feed_client.REASONS` has one fixed sentence, and nothing else does; each exists in
  both languages and writes no clock time; a value that comes with a sentence (an exception's class, a reference, an
  HTTP status, a 402 reason) is used only when it has the expected form, and a reason this version does not know is
  said without being echoed;
- the licence section draws every state of `licence_status` (none, none but required, active, ending soon, not active
  by each reason the feed service gives, no longer verifying, not valid yet, expired, unreadable): the chip, the
  sentence, and, for a licence that verified, the customer, the licence, how long it is valid, how it came and which
  rights it grants and which it does not; a licence that does not verify shows nothing of its own fields;
- the download section draws the switch off, on without an address or a key, on with no check yet, a check running,
  every status of a run, every reason, the failing streak with its count (skipped checks count for nothing), the last
  five checks newest first, and a state that cannot be read; the address is shown as its host and port only; the proxy
  as its host and port only, as the client's session would choose it from the environment; the next check takes its
  time from the timetable and says today or tomorrow;
- the licence key and a 402's free text never reach the page: not the key in any form, not the text of a stored error,
  not a stored verdict's free text or a reason that is not one of the four, end to end against the feed service and with
  hostile rows;
- roles: a developer is turned away, a security admin sees both sections without the licence form, an admin sees it;
  the rollback note shows only while the download is enabled;
- the Turkish card: no English of the new texts is left on it, dates day first.

Every key is made by the test (tests/intel_feed_support.py). The pure helpers are checked without a database.
"""
import html as htmllib
import os
import re
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_card_service as card_service, licence_gate
from services import intel_feed_client as client_module
from services import licence_keys, licence_service as ls
from services.schedule import clock
from tests.intel_feed_http_support import KEY
from tests.intel_feed_support import LicenceBuilder
from tests.test_int_03_fetch import _FetchCase
from utils.errors import N_

UTC = timezone.utc
PAGE = '/config/vuln-intel'
NOW = datetime.now(UTC).replace(microsecond=0)
#: A key that shows up nowhere: its middle is what a partial print would leave.
KEY_FRAGMENT = 'int03-test-key'


def _text(fragment):
    """The visible text of a piece of page: tags gone, entities read, white space folded."""
    return re.sub(r'\s+', ' ', htmllib.unescape(re.sub(r'<[^>]+>', ' ', fragment))).strip()


@contextmanager
def _english():
    """A request in English, for texts built outside the application."""
    from flask import Flask
    from flask_babel import Babel, force_locale
    app = Flask(__name__)
    Babel(app)
    with app.test_request_context(), force_locale('en'):
        yield


def _run(reason=None, **fields):
    """A run as `feed_client_status()` gives it (the keys the card service reads)."""
    run = {'id': 1, 'trigger': 'schedule', 'started_at': NOW, 'finished_at': NOW, 'status': 'failed', 'reason': reason,
           'http_status': None, 'latest_sequence': None, 'applies': [], 'bytes_downloaded': 0, 'licence_id': None,
           'customer_id': None, 'service_verdict': None, 'requested_by_id': None, 'error': None, 'error_i18n': None}
    run.update(fields)
    return run


# ---------------------------------------------------------------------------
# The sentences (no database)
# ---------------------------------------------------------------------------

class ReasonTextsTestCase(unittest.TestCase):

    def test_every_reason_has_one_sentence_and_nothing_else_has(self):
        self.assertEqual(set(card_service.REASON_TEXTS), set(client_module.REASONS))
        self.assertEqual(len(client_module.REASONS), len(set(client_module.REASONS)))
        with _english():
            sentences = [str(text) for text in card_service.REASON_TEXTS.values()]
        self.assertEqual(len(sentences), len(set(sentences)), 'two reasons share a sentence')
        for sentence in sentences:
            self.assertTrue(sentence.endswith('.'), sentence)
            self.assertNotIn('%(', sentence)                          # a fixed sentence: no value to fill in
            self.assertNotRegex(sentence, r'\d{1,2}:\d{2}')           # never a clock time (the timetable's job)

    def test_the_service_reason_sentences_cover_the_four_codes_the_client_keeps(self):
        self.assertEqual(set(card_service.SERVICE_REASON_TEXTS), set(client_module.VERDICT_REASONS))
        self.assertEqual(set(card_service.SERVICE_REASON_TEXTS), set(ls.SERVICE_REASONS))

    def test_a_run_that_worked_says_nothing(self):
        with _english():
            for status in ('running', 'up_to_date', 'applied'):
                self.assertIsNone(card_service.reason_text(_run(None, status=status)))

    def test_a_network_failure_names_the_class_and_the_reference_when_both_have_their_form(self):
        with _english():
            ok = card_service.reason_text(_run('network', error_i18n={'msgid': 'x', 'params': {
                'problem': 'ConnectTimeout', 'reference': 'a1b2c3d4e5f6', 'path': 'latest/manifest.json'}}))
            self.assertEqual(ok, 'The feed service could not be reached (ConnectTimeout, reference a1b2c3d4e5f6).')
            status = card_service.reason_text(_run('network', error_i18n={'msgid': 'x', 'params': {
                'problem': 'HTTP 503', 'reference': 'a1b2c3d4e5f6'}}))
            self.assertIn('(HTTP 503, reference a1b2c3d4e5f6)', status)
            fixed = str(card_service.REASON_TEXTS['network'])
            for params in ({}, {'problem': 'ConnectTimeout'}, {'reference': 'a1b2c3d4e5f6'},
                           {'problem': '<b>x</b>', 'reference': 'a1b2c3d4e5f6'},
                           {'problem': 'ConnectTimeout', 'reference': 'NOT-A-REFERENCE'},
                           {'problem': 'C' * 200, 'reference': 'a1b2c3d4e5f6'},
                           {'problem': 'ConnectTimeout', 'reference': 'A1B2C3D4E5F6'}):
                with self.subTest(params=params):
                    self.assertEqual(card_service.reason_text(_run('network', error_i18n={'msgid': 'x',
                                                                                          'params': params})), fixed)
            for i18n in (None, 'text', ['list'], {'params': 'x'}, {'params': ['x']}):
                self.assertEqual(card_service.reason_text(_run('network', error_i18n=i18n)), fixed)

    def test_an_unexpected_failure_names_its_reference_only_when_it_has_its_form(self):
        with _english():
            self.assertEqual(
                card_service.reason_text(_run('unexpected', error_i18n={'msgid': 'x', 'params': {
                    'reference': '0123456789ab'}})),
                'The check failed unexpectedly (reference 0123456789ab); the application log has the details.')
            self.assertEqual(card_service.reason_text(_run('unexpected', error_i18n={'msgid': 'x', 'params': {
                'reference': 'ab'}})), str(card_service.REASON_TEXTS['unexpected']))

    def test_an_http_error_names_its_status_when_it_is_one(self):
        with _english():
            self.assertEqual(card_service.reason_text(_run('http_error', http_status=301)),
                             'The feed service answered with an unexpected HTTP status (301).')
            for status in (None, 99, 600, True, '301', 3.5):
                with self.subTest(status=status):
                    self.assertEqual(card_service.reason_text(_run('http_error', http_status=status)),
                                     str(card_service.REASON_TEXTS['http_error']))

    def test_payment_required_says_the_services_reason_only_when_it_is_one_of_the_four(self):
        with _english():
            for code, text in card_service.SERVICE_REASON_TEXTS.items():
                with self.subTest(code):
                    self.assertEqual(card_service.reason_text(_run('payment_required',
                                                                   service_verdict={'reason': code})), str(text))
            generic = str(card_service.REASON_TEXTS['payment_required'])
            for verdict in (None, {}, {'reason': None}, {'reason': 'pay at https://evil.example'},
                            {'reason': '<script>'}, {'reason': ['unpaid']}, 'unpaid', ['unpaid']):
                with self.subTest(verdict=verdict):
                    self.assertEqual(card_service.reason_text(_run('payment_required', service_verdict=verdict)),
                                     generic)

    def test_a_reason_this_version_does_not_know_is_said_without_being_echoed(self):
        with _english():
            said = card_service.reason_text(_run('a_reason_from_the_future'))
        self.assertEqual(said, 'The check ended for a reason this version does not recognise.')
        self.assertNotIn('future', said)

    def test_the_stored_error_text_is_never_the_sentence(self):
        with _english():
            said = card_service.reason_text(_run('rejected', error='LEAKED-ERROR-TEXT',
                                                 error_i18n={'msgid': 'LEAKED %(x)s', 'params': {'x': 'LEAKED'}}))
        self.assertEqual(said, str(card_service.REASON_TEXTS['rejected']))


class HelpersTestCase(unittest.TestCase):

    def test_sizes(self):
        with _english():
            self.assertIsNone(card_service.size_text(None))
            self.assertIsNone(card_service.size_text(0))
            self.assertIsNone(card_service.size_text(-5))
            self.assertIsNone(card_service.size_text(True))
            self.assertIsNone(card_service.size_text('12'))
            self.assertEqual(card_service.size_text(200), '< 1 KB')
            self.assertEqual(card_service.size_text(999), '< 1 KB')
            self.assertEqual(card_service.size_text(1_000), '1 KB')
            self.assertEqual(card_service.size_text(3_400), '3 KB')
            self.assertEqual(card_service.size_text(999_400), '999 KB')
            self.assertEqual(card_service.size_text(1_000_000), '1.0 MB')
            self.assertEqual(card_service.size_text(217_015_248), '217.0 MB')
            self.assertEqual(card_service.size_text(1_500_000_000), '1.50 GB')

    def test_the_host_is_all_that_is_shown_of_an_address(self):
        host = card_service.host_of
        self.assertEqual(host('https://feed.example.com/v1/'), 'feed.example.com')
        self.assertEqual(host('https://Feed.Example.com:8443/v1/?k=secret#frag'), 'feed.example.com:8443')
        self.assertEqual(host('https://user:hunter2@feed.example.com/v1/'), 'feed.example.com')
        self.assertEqual(host('https://[::1]:8443/'), '[::1]:8443')
        self.assertEqual(host('http://127.0.0.1:8080/feed/'), '127.0.0.1:8080')
        for bad in ('', None, 'feed', 'https:///x', 'https://feed.example.com:notaport/', 42):
            with self.subTest(bad=bad):
                self.assertIsNone(host(bad))

    def test_the_proxy_is_the_one_the_clients_session_picks_from_the_environment(self):
        address = 'https://feed.example.com/v1/'

        def line(env, url=address):
            with mock.patch.dict(os.environ, env, clear=True), _english():
                return card_service.proxy_line(url)

        direct = 'Requests to the feed service go directly: no proxy applies to this address.'
        self.assertEqual(line({}), direct)
        self.assertEqual(line({'HTTPS_PROXY': 'http://proxy.corp.example:3128'}),
                         'Requests to the feed service go through the proxy proxy.corp.example:3128.')
        self.assertIn('proxy.corp.example:3128', line({'https_proxy': 'http://proxy.corp.example:3128'}))
        self.assertIn('proxy.corp.example:3128', line({'HTTPS_PROXY': 'proxy.corp.example:3128'}))   # no scheme
        self.assertIn('proxy.corp.example:3128', line({'ALL_PROXY': 'http://proxy.corp.example:3128'}))
        self.assertIn('[::1]:3128', line({'HTTPS_PROXY': 'http://[::1]:3128'}))
        # a proxy is for the scheme it is named for, and NO_PROXY takes the host out of it
        self.assertEqual(line({'HTTP_PROXY': 'http://proxy.corp.example:3128'}), direct)
        proxy = 'http://proxy.corp.example:3128'
        self.assertEqual(line({'HTTPS_PROXY': proxy, 'NO_PROXY': 'feed.example.com'}), direct)
        self.assertEqual(line({'HTTPS_PROXY': proxy, 'NO_PROXY': '.example.com'}), direct)
        # a login in the variable never reaches the line
        said = line({'HTTPS_PROXY': 'http://alice:s3cret-pw@proxy.corp.example:3128'})
        self.assertIn('proxy.corp.example:3128', said)
        for leaked in ('alice', 's3cret', 'pw@'):
            self.assertNotIn(leaked, said)
        # no usable address, no line
        for bad in ('', 'feed', 'http://feed.example.com/', 'https://user:pw@feed.example.com/'):
            with self.subTest(bad=bad):
                self.assertIsNone(line({'HTTPS_PROXY': 'http://proxy.corp.example:3128'}, bad))

    def test_the_next_check_is_today_before_the_chains_time_and_tomorrow_after_it(self):
        at = clock(card_service.CHAIN_JOB)
        hour, minute = (int(part) for part in at.split(':'))
        # Turkey is UTC+3 all year: the chain's time in UTC
        first = datetime(2026, 10, 1, hour, minute, tzinfo=UTC) - timedelta(hours=3)
        with _english():
            self.assertEqual(card_service.next_check(first - timedelta(hours=1)),
                             f'Next check: today at {at} Turkey time.')
            self.assertEqual(card_service.next_check(first), f'Next check: today at {at} Turkey time.')
            self.assertEqual(card_service.next_check(first + timedelta(minutes=5)),
                             f'Next check: tomorrow at {at} Turkey time.')
            # half an hour after midnight in Turkey (the Turkish date is what counts) the coming check is today's
            midnight = first - timedelta(hours=hour, minutes=minute)
            self.assertEqual(card_service.next_check(midnight + timedelta(minutes=30)),
                             f'Next check: today at {at} Turkey time.')


# ---------------------------------------------------------------------------
# The card
# ---------------------------------------------------------------------------

class _CardCase(_FetchCase):
    """_FetchCase (a migrated schema, the keys, the feed service, the address and the key set, every limit shrunk) and
    the helpers of a page."""

    def setUp(self):
        super().setUp()
        # PROD-05 (K18 b): the request gate in front of the pages is tested in tests/test_prod_05_gate.py; the card is
        # tested here with the flag set and no licence, which the gate would send to the licence page.
        gate = mock.patch.object(licence_gate, 'locked', return_value=None)
        gate.start()
        self.addCleanup(gate.stop)
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.settings('INTEL_FEED_ENABLED', None)            # the switch off, as a fresh installation has it
        self.reset_state()

    def tearDown(self):
        self.settings('INTEL_FEED_ENABLED', None)
        self.reset_state()
        super().tearDown()

    def reset_state(self):
        """No runs, no licence, the cached states dropped: a new state inside one test."""
        from models import SystemSetting
        self.db.session.rollback()
        self.clear_runs()
        self.db.session.query(SystemSetting).filter(SystemSetting.key == ls.SETTING_KEY).delete(
            synchronize_session=False)
        self.db.session.commit()
        client_module.invalidate_client_cache()
        ls.invalidate_cache()

    def clear_runs(self):
        from models.native import NativeIntelFeedFetch
        self.db.session.query(NativeIntelFeedFetch).delete()
        self.db.session.commit()
        client_module.invalidate_client_cache()

    # -- people and pages -------------------------------------------------------------------------------------------

    def client_for(self, role, *, locale=None):
        from flask_babel import refresh
        from models import User
        uid = f'int03c-{role}' + (f'-{locale}' if locale else '')
        user = self.db.session.get(User, uid)
        if user is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            user.locale = locale
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        web = self.app.test_client()
        with web.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return web

    def page(self, role='admin', locale=None):
        response = self.client_for(role, locale=locale).get(PAGE)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def card(page):
        return page.split('id="intel-feed"', 1)[1]

    @classmethod
    def licence_part(cls, page):
        return cls.card(page).split('id="intel-licence"', 1)[1].split('id="intel-download"', 1)[0]

    @classmethod
    def download_part(cls, page):
        return cls.card(page).split('id="intel-download"', 1)[1].split('data-intel-feed-settings', 1)[0]

    # -- state ------------------------------------------------------------------------------------------------------

    def switch(self, on=True):
        self.settings('INTEL_FEED_ENABLED', 'true' if on else 'false')

    def add_run(self, status='up_to_date', reason=None, *, ago=timedelta(hours=1), trigger='schedule', http_status=200,
                latest=7, size=3_000, error=None, verdict=None, finished=True):
        from models.native import NativeIntelFeedFetch
        started = NOW - ago
        text, i18n = error if error is not None else (None, None)
        self.db.session.add(NativeIntelFeedFetch(
            trigger=trigger, started_at=started.replace(tzinfo=None),
            finished_at=(started + timedelta(minutes=4)).replace(tzinfo=None) if finished else None, status=status,
            reason=reason, http_status=http_status, latest_sequence=latest, applies=[], bytes_downloaded=size,
            service_verdict=verdict, error=text, error_i18n=i18n))
        self.db.session.commit()
        client_module.invalidate_client_cache()

    def network_error(self, problem='ConnectTimeout', reference='a1b2c3d4e5f6'):
        error = client_module.FeedHttpError(
            client_module.NETWORK, N_('%(path)s could not be downloaded (%(problem)s, reference %(reference)s).'),
            path='latest/manifest.json', problem=problem, reference=reference)
        return str(error), error.i18n

    def install_licence(self, builder=None, *, source='upload', now=None):
        return ls.install_licence((builder or LicenceBuilder()).file(self.licence_signer), source=source,
                                  actor=self.admin(), now=now)

    @staticmethod
    def english(text):
        """A lazy text in English, whatever the language the test left the application in."""
        from flask_babel import force_locale
        with force_locale('en'):
            return str(text)


# ---------------------------------------------------------------------------
# The licence section
# ---------------------------------------------------------------------------

class LicenceSectionTestCase(_CardCase):

    def test_no_licence_and_none_required_says_nothing_depends_on_one(self):
        licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-status="not_installed"', licence)
        text = _text(licence)
        self.assertIn('No licence', text)
        self.assertIn('No licence is installed, and this installation does not require one.', text)
        self.assertNotIn('data-intel-licence-facts', licence)
        self.assertNotIn('data-intel-licence-rights', licence)
        self.assertNotIn('alert-danger', licence)

    def test_no_licence_where_one_is_required_is_a_problem(self):
        with mock.patch.dict(os.environ, {ls.REQUIRED_ENV: 'true'}):
            licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-status="not_installed"', licence)
        self.assertIn('Licence required', _text(licence))
        self.assertIn('This installation requires a licence, and none is installed.', _text(licence))
        self.assertIn('alert-danger', licence)

    def test_an_active_licence_shows_the_customer_the_licence_how_long_and_how_it_came(self):
        builder = LicenceBuilder(customer_name='Ürün & Söz <Ltd>')
        self.install_licence(builder)
        licence = self.licence_part(self.page())
        text = _text(licence)
        self.assertIn('data-intel-licence-status="active"', licence)
        self.assertIn('Ürün & Söz <Ltd>', text)                         # escaped on the page, read back here
        self.assertNotIn('<Ltd>', licence)
        self.assertIn(builder.licence_id, text)
        self.assertRegex(text, r'Valid until \w{3} \d{1,2}, \d{4} \d+ days left')
        self.assertRegex(text, r'Installed \w{3} \d{1,2}, \d{4}, \d{2}:\d{2} UTC Uploaded')
        self.assertNotIn('data-intel-licence-sentence', licence)
        self.assertNotIn('data-intel-licence-expiring', licence)
        for right in ('intel_feed', 'ai_review'):
            self.assertIn(f'data-intel-licence-right="{right}" data-granted="true"', licence)
        self.assertIn('Intel feed', text)
        self.assertIn('AI review', text)
        self.assertNotIn('not in this licence', text)
        self.assertNotIn('alert-danger', licence)

    def test_a_licence_from_the_feed_service_says_so(self):
        self.install_licence(source='feed_service')
        self.assertIn('From the feed service', _text(self.licence_part(self.page())))

    def test_a_right_the_licence_leaves_out_says_so(self):
        self.install_licence(LicenceBuilder(rights=('intel_feed',)))
        licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-right="intel_feed" data-granted="true"', licence)
        self.assertIn('data-intel-licence-right="ai_review" data-granted="false"', licence)
        self.assertIn('AI review: not in this licence', _text(licence))
        self.install_licence(LicenceBuilder(rights=('ai_review',), issued_at=datetime.now(UTC).replace(microsecond=0)))
        licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-right="intel_feed" data-granted="false"', licence)
        self.assertIn('Intel feed: not in this licence', _text(licence))

    def test_a_right_this_version_does_not_know_is_not_listed(self):
        builder = LicenceBuilder(rights=('intel_feed', 'trivy_images'))
        self.install_licence(builder)
        licence = self.licence_part(self.page())
        self.assertNotIn('trivy_images', licence)
        self.assertEqual(licence.count('data-intel-licence-right='), 2)

    def test_a_licence_ending_within_two_weeks_says_how_soon(self):
        issued = NOW - timedelta(days=356)
        self.install_licence(LicenceBuilder(issued_at=issued, not_before=issued, not_after=NOW + timedelta(days=9)),
                             now=NOW)
        licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-status="active"', licence)
        self.assertIn('data-intel-licence-expiring', licence)
        self.assertRegex(_text(licence), r'Ends in [89] days')
        self.assertRegex(_text(licence), r'[89] days left')

    def test_the_feed_service_saying_not_active_shows_its_reason_as_a_fixed_sentence(self):
        self.install_licence()
        for code, sentence in (('unpaid', 'The feed service reports the licence as unpaid.'),
                               ('expired', 'The feed service reports the licence as expired.'),
                               ('suspended', 'The feed service reports the licence as suspended.'),
                               ('revoked', 'The feed service reports the licence as revoked.'),
                               (None, 'The feed service reports the licence as not active.')):
            with self.subTest(code):
                self.clear_runs()
                self.add_run('licence_inactive', 'payment_required', http_status=402, latest=None, size=200,
                             verdict={'reason': code, 'since': '2026-09-12'})
                licence = self.licence_part(self.page())
                text = _text(licence)
                self.assertIn('data-intel-licence-status="inactive"', licence)
                self.assertIn('Not active', text)
                self.assertIn(sentence, text)
                self.assertIn('Not active since Sep 12, 2026.', text)
                self.assertIn('data-intel-licence-facts', licence)             # the file itself verified
                self.assertIn('alert-danger', licence)

    def test_a_402_without_a_date_says_no_date(self):
        self.install_licence()
        self.add_run('licence_inactive', 'payment_required', http_status=402, latest=None, size=200,
                     verdict={'reason': 'suspended', 'since': None})
        text = _text(self.licence_part(self.page()))
        self.assertIn('The feed service reports the licence as suspended.', text)
        self.assertNotIn('Not active since', text)

    def test_a_stored_row_that_is_not_a_licence_file_is_named_by_its_reason_and_nothing_else(self):
        from models import SystemSetting
        self.db.session.add(SystemSetting(key=ls.SETTING_KEY, value='this is not json {', is_secret=False))
        self.db.session.commit()
        ls.invalidate_cache()
        licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-status="invalid"', licence)
        self.assertIn('The file is not a licence file (a JSON file holding licence.json and its signature).',
                      _text(licence))
        self.assertNotIn('data-intel-licence-facts', licence)

    def test_a_licence_that_no_longer_verifies_shows_the_reasons_sentence_and_nothing_of_its_own(self):
        builder = LicenceBuilder(customer_name='Invalid Customer Name')
        self.install_licence(builder)
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', ()):
            ls.invalidate_cache()
            licence = self.licence_part(self.page())
        text = _text(licence)
        self.assertIn('data-intel-licence-status="invalid"', licence)
        self.assertIn('Cannot be verified', text)
        self.assertIn('The installed licence no longer verifies. The licence is signed with a key this version of the '
                      'application does not know. Update the application.', text)
        self.assertNotIn('data-intel-licence-facts', licence)
        self.assertNotIn('data-intel-licence-rights', licence)
        self.assertNotIn(builder.customer_name, licence)
        self.assertNotIn(builder.licence_id, licence)
        # a revoked key says so in its own words
        with mock.patch.object(licence_keys, 'REVOKED_LICENCE_KEY_IDS', frozenset({self.licence_signer.key_id})):
            ls.invalidate_cache()
            self.assertIn('signed with a key that has been revoked', _text(self.licence_part(self.page())))

    def test_a_licence_not_yet_valid_and_an_expired_one(self):
        self.install_licence(LicenceBuilder(not_before=NOW + timedelta(days=10), not_after=NOW + timedelta(days=375)))
        licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-status="not_yet_valid"', licence)
        self.assertIn('Not valid yet', _text(licence))
        self.assertRegex(_text(licence), r'The licence is valid from \w{3} \d{1,2}, \d{4}\.')
        self.assertIn('alert-warning', licence)
        self.assertNotIn('alert-danger', licence)

        self.reset_state()
        issued = NOW - timedelta(days=400)
        self.install_licence(LicenceBuilder(issued_at=issued, not_before=issued, not_after=NOW - timedelta(days=35)),
                             now=NOW - timedelta(days=36))
        licence = self.licence_part(self.page())
        self.assertIn('data-intel-licence-status="expired"', licence)
        self.assertRegex(_text(licence), r'The licence expired on \w{3} \d{1,2}, \d{4}\.')
        self.assertIn('alert-danger', licence)
        self.assertNotIn('days left', _text(licence))                   # nothing is left of it

    def test_a_licence_that_is_not_active_does_not_show_its_rights_as_in_effect(self):
        self.install_licence()
        self.add_run('licence_inactive', 'payment_required', http_status=402, latest=None, size=200,
                     verdict={'reason': 'unpaid', 'since': '2026-09-12'})
        rights = self.licence_part(self.page()).split('data-intel-licence-rights', 1)[1].split('data-licence-upload')[0]
        self.assertIn('data-granted="true"', rights)
        self.assertNotIn('var(--ok)', rights)                            # green is for a licence in effect
        self.clear_runs()
        rights = self.licence_part(self.page()).split('data-intel-licence-rights', 1)[1].split('data-licence-upload')[0]
        self.assertIn('var(--ok)', rights)

    def test_an_unreadable_licence_state_does_not_take_the_card_down(self):
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('the setting is gone')):
            page = self.page()
        licence = self.licence_part(page)
        self.assertIn('data-intel-licence-unreadable', licence)
        self.assertIn('The licence state could not be read.', _text(licence))
        self.assertIn('data-licence-upload', licence)                   # the form is still there
        self.assertIn('data-intel-download', page)                      # and so is the rest of the card


# ---------------------------------------------------------------------------
# The download section
# ---------------------------------------------------------------------------

class DownloadSectionTestCase(_CardCase):

    def test_the_download_off(self):
        page = self.page()
        download = self.download_part(page)
        text = _text(download)
        self.assertRegex(text, r'Automatic download Off')
        self.assertIn('The download is off. Packages are applied only when you upload them.', text)
        self.assertNotIn('Next check', text)                            # nothing is scheduled while it is off
        self.assertNotIn('data-intel-feed-next-check', download)
        self.assertNotIn('No check has run yet.', text)
        disabled = re.search(r'<form[^>]*data-intel-feed-check>.*?<button[^>]*?( disabled)?>', download, re.S)
        self.assertIsNotNone(disabled.group(1))
        self.assertIn('Turn on the download and set the feed service address and the licence key to check now.', text)
        self.assertNotIn('data-intel-feed-rollback-note', page)

    def test_the_switch_on_without_an_address_or_a_key_says_what_is_missing(self):
        self.switch()
        self.settings('INTEL_FEED_URL', None)
        self.settings('INTEL_FEED_LICENCE_KEY', None)
        download = self.download_part(self.page())
        self.assertIn('data-intel-download-needs-setup', download)
        self.assertIn(self.english(card_service.REASON_TEXTS['not_configured']), _text(download))
        self.assertIn('Not set', _text(download))                       # the feed service
        self.assertIn('data-intel-feed-next-check', download)
        # once the check has said so, the warning does not say it twice
        self.add_run('failed', 'not_configured', http_status=None, latest=None, size=0)
        download = self.download_part(self.page())
        self.assertNotIn('data-intel-download-needs-setup', download)
        self.assertEqual(_text(download).count(self.english(card_service.REASON_TEXTS['not_configured'])), 1)
        self.assertIn('data-intel-feed-failing', download)

    def test_configured_with_no_check_yet(self):
        self.switch()
        page = self.page()
        download = self.download_part(page)
        text = _text(download)
        self.assertRegex(text, r'Automatic download On')
        self.assertIn('No check has run yet.', text)
        self.assertRegex(text, r'Feed service 127\.0\.0\.1:\d+')
        self.assertRegex(text, rf'Next check: (today|tomorrow) at {re.escape(clock("intel_chain_job"))} Turkey time\.')
        self.assertIn('Requests to the feed service go directly', text)          # the loopback is not proxied
        self.assertNotIn('data-intel-feed-failing', download)
        self.assertNotIn('data-intel-feed-checks', download)
        self.assertIn('Asks the feed service for the licence and the newest package now', text)
        disabled = re.search(r'<form[^>]*data-intel-feed-check>.*?<button[^>]*?( disabled)?>', download, re.S)
        self.assertIsNone(disabled.group(1))
        self.assertIn('data-intel-feed-rollback-note', page)

    def test_a_check_that_is_running_is_said_and_does_not_count_as_the_last(self):
        self.switch()
        self.add_run('up_to_date', ago=timedelta(days=1))
        self.add_run('running', ago=timedelta(minutes=6), trigger='manual', finished=False, http_status=None,
                     latest=None, size=None)
        download = self.download_part(self.page())
        self.assertIn('data-intel-feed-check-running', download)
        self.assertRegex(_text(download), r'A check has been running since \w{3} \d{1,2}, \d{4}, \d{2}:\d{2} UTC\. '
                                          r'Refresh this page to follow it\.')
        self.assertIn('data-status="up_to_date"', download)             # the last check is the one that finished

    def test_a_row_left_running_by_a_process_that_died_is_not_shown_as_running(self):
        self.switch()
        self.add_run('up_to_date', ago=timedelta(days=2))
        self.add_run('running', ago=timedelta(hours=3), finished=False, http_status=None, latest=None, size=None)
        download = self.download_part(self.page())
        self.assertNotIn('data-intel-feed-check-running', download)           # older than a run may last
        self.assertIn('data-status="up_to_date"', download)
        self.clear_runs()
        self.add_run('running', ago=timedelta(minutes=90), trigger='manual', finished=False, http_status=None,
                     latest=None, size=None)
        self.assertIn('data-intel-feed-check-running', self.download_part(self.page()))   # within the limit: running

    def test_every_status_of_a_run_has_its_chip_its_trigger_and_its_package(self):
        self.switch()
        wanted = {'up_to_date': 'Up to date', 'applied': 'Applied', 'partial': 'Partly applied', 'failed': 'Failed',
                  'licence_inactive': 'Licence not active', 'skipped': 'Skipped'}
        for status, label in wanted.items():
            with self.subTest(status):
                self.reset_state()
                self.add_run(status, None, trigger='manual', latest=1234, size=12_345_678)
                download = self.download_part(self.page())
                text = _text(download)
                self.assertIn(f'data-status="{status}"', download)
                self.assertIn(label, text)
                self.assertIn('Manual check', text)
                self.assertIn('#1234', text)
                self.assertIn('12.3 MB', text)
        self.reset_state()
        self.add_run('up_to_date', trigger='schedule', latest=None, size=0)
        text = _text(self.download_part(self.page()))
        self.assertIn('Daily check', text)
        self.assertRegex(text, r'Newest package — Downloaded —')        # nothing known, nothing downloaded

    def test_failing_counts_the_failed_and_licence_stopped_checks_since_the_last_one_that_got_through(self):
        self.switch()
        self.add_run('up_to_date', ago=timedelta(days=5))
        self.add_run('failed', 'network', ago=timedelta(days=4), error=self.network_error(), http_status=None)
        self.add_run('skipped', 'busy', ago=timedelta(days=3))          # counts for neither
        self.add_run('licence_inactive', 'payment_required', ago=timedelta(days=2), http_status=402,
                     verdict={'reason': 'unpaid', 'since': '2026-09-12'})
        self.add_run('failed', 'key_rejected', ago=timedelta(days=1), http_status=401)
        download = self.download_part(self.page())
        text = _text(download)
        self.assertIn('data-intel-feed-failing', download)
        self.assertRegex(text, r'Failing since \w{3} \d{1,2}, \d{4}, \d{2}:\d{2} UTC \(3 checks\)')
        self.assertIn('data-failing="true"', download)
        # the alert carries the last check's sentence
        sentence = re.search(r'data-intel-feed-failing>.*?data-intel-feed-check-sentence>(.*?)</div>', download, re.S)
        self.assertEqual(_text(sentence.group(1)), self.english(card_service.REASON_TEXTS['key_rejected']))

        self.reset_state()
        self.add_run('up_to_date', ago=timedelta(days=2))
        self.add_run('failed', 'not_found', ago=timedelta(days=1), http_status=404)
        self.assertRegex(_text(self.download_part(self.page())), r'Failing since .* \(1 check\)')

        self.reset_state()                                               # a success ends the streak
        self.add_run('failed', 'network', ago=timedelta(days=3), error=self.network_error(), http_status=None)
        self.add_run('up_to_date', ago=timedelta(days=1))
        download = self.download_part(self.page())
        self.assertNotIn('data-intel-feed-failing', download)
        self.assertIn('data-failing="false"', download)

    def test_a_partial_run_says_why_without_calling_it_a_failure(self):
        self.switch()
        self.add_run('partial', 'deadline', size=240_000_000)
        download = self.download_part(self.page())
        self.assertNotIn('data-intel-feed-failing', download)
        self.assertIn('The download ran out of time before it finished; the next check picks up what is missing.',
                      _text(download))
        self.assertIn('240.0 MB', _text(download))

    def test_every_reason_is_said_on_the_card_by_its_sentence(self):
        self.switch()
        for reason in client_module.REASONS:
            with self.subTest(reason):
                self.reset_state()
                status = {'busy': 'skipped', 'payment_required': 'licence_inactive', 'no_right': 'licence_inactive',
                          'licence_missing': 'licence_inactive', 'licence_invalid': 'licence_inactive',
                          'licence_expired': 'licence_inactive', 'licence_not_yet_valid': 'licence_inactive',
                          'deadline': 'partial'}.get(reason, 'failed')
                self.add_run(status, reason, http_status=None, latest=None, size=0)
                text = _text(self.download_part(self.page()))
                self.assertIn(_text(self.english(card_service.REASON_TEXTS[reason])), text)

    def test_the_sentences_that_carry_a_value_carry_it_on_the_card(self):
        self.switch()
        self.add_run('failed', 'network', error=self.network_error('SSLError', '0123456789ab'), http_status=None)
        self.assertIn('The feed service could not be reached (SSLError, reference 0123456789ab).',
                      _text(self.download_part(self.page())))
        self.reset_state()
        self.add_run('failed', 'http_error', http_status=302)
        self.assertIn('The feed service answered with an unexpected HTTP status (302).',
                      _text(self.download_part(self.page())))
        self.reset_state()
        unexpected = client_module.FetchFailed('unexpected', N_('The intel feed check failed unexpectedly (reference '
                                                                '%(reference)s).'), reference='fedcba987654')
        self.add_run('failed', 'unexpected', error=(str(unexpected), unexpected.i18n), http_status=None)
        self.assertIn('The check failed unexpectedly (reference fedcba987654); the application log has the details.',
                      _text(self.download_part(self.page())))

    def test_the_recent_checks_are_the_last_five_newest_first(self):
        self.switch()
        for day in range(7, 0, -1):
            self.add_run('up_to_date' if day % 2 else 'applied', ago=timedelta(days=day), latest=1000 + day)
        download = self.download_part(self.page())
        rows = re.findall(r'data-intel-feed-check-row="(\d+)" data-status="(\w+)"', download)
        self.assertEqual(len(rows), 5)
        ids = [int(row_id) for row_id, _ in rows]
        self.assertEqual(ids, sorted(ids, reverse=True))
        self.assertIn('data-intel-feed-checks', download)
        self.assertLess(download.index('data-intel-feed-check-row="%d"' % ids[0]),
                        download.index('data-intel-feed-check-row="%d"' % ids[-1]))

    def test_a_status_or_a_trigger_this_version_does_not_know_is_not_echoed(self):
        """A row a newer version wrote in a rolling update: the chip says nothing rather than repeat the stored word."""
        self.switch()
        self.add_run('up_to_date', ago=timedelta(days=1))
        self.add_run('status_from_future', trigger='trigger_from_future')
        text = _text(self.download_part(self.page()))
        self.assertNotIn('status_from_future', text)
        self.assertNotIn('trigger_from_future', text)
        self.assertIn('Last check —', text)

    def test_one_check_is_the_last_check_and_no_table(self):
        self.switch()
        self.add_run('up_to_date')
        download = self.download_part(self.page())
        self.assertNotIn('data-intel-feed-checks', download)
        self.assertNotIn('Recent checks', download)
        self.assertIn('data-status="up_to_date"', download)

    def test_the_address_is_shown_as_its_host_and_port_only(self):
        self.switch()
        self.settings('INTEL_FEED_URL', 'https://user:hunter2@Feed.Example.com:8443/v1/?token=query-secret#frag')
        page = self.page()
        host = re.search(r'data-intel-feed-host>(.*?)</div>', self.download_part(page), re.S).group(1)
        self.assertEqual(_text(host), 'feed.example.com:8443')
        for leaked in ('user:', 'hunter2', 'query-secret', 'frag'):
            self.assertNotIn(leaked, self.download_part(page))

    def test_the_proxy_the_environment_gives_the_download_is_named_by_host_and_port(self):
        self.switch()
        self.settings('INTEL_FEED_URL', 'https://feed.example.com/v1/')
        with mock.patch.dict(os.environ, {'HTTPS_PROXY': 'http://alice:s3cret-pw@proxy.corp.example:3128',
                                          'NO_PROXY': '127.0.0.1'}):
            download = self.download_part(self.page())
        self.assertIn('data-intel-feed-proxy', download)
        self.assertIn('Requests to the feed service go through the proxy proxy.corp.example:3128.', _text(download))
        for leaked in ('alice', 's3cret'):
            self.assertNotIn(leaked, download)
        with mock.patch.dict(os.environ, {'HTTPS_PROXY': 'http://proxy.corp.example:3128',
                                          'NO_PROXY': 'feed.example.com'}):
            self.assertIn('go directly', _text(self.download_part(self.page())))

    def test_an_unreadable_download_state_does_not_take_the_card_down(self):
        self.switch()
        with mock.patch.object(client_module, 'feed_client_status', side_effect=RuntimeError('relation is gone')):
            page = self.page()
        download = self.download_part(page)
        self.assertIn('data-intel-download-unreadable', download)
        self.assertIn('The download state could not be read.', _text(download))
        self.assertIn('data-intel-feed-check', download)                # the button is still there
        self.assertIn('data-intel-licence', page)                       # and so is the licence
        self.assertIn('data-intel-feed-settings', page)
        self.assertNotIn('Recent checks', page)

    def test_the_rollback_note_shows_only_while_the_download_is_enabled(self):
        self.assertNotIn('data-intel-feed-rollback-note', self.page())
        self.switch()
        self.settings('INTEL_FEED_LICENCE_KEY', None)
        self.assertNotIn('data-intel-feed-rollback-note', self.page())            # on, but not set up: not enabled
        self.settings('INTEL_FEED_LICENCE_KEY', KEY)
        page = self.page()
        self.assertIn('data-intel-feed-rollback-note', page)
        self.assertIn('While the download is on, a rollback lasts only until the next check; turn the download off to '
                      'keep it.', _text(page))
        # beside the roll-back box, before the upload button
        self.assertLess(page.index('name="allow_older"'), page.index('data-intel-feed-rollback-note'))
        self.assertLess(page.index('data-intel-feed-rollback-note'), page.index('Upload and apply'))


# ---------------------------------------------------------------------------
# What never reaches the page
# ---------------------------------------------------------------------------

class NothingSecretTestCase(_CardCase):

    def assertNoKey(self, page, where=''):
        for part in (KEY, KEY_FRAGMENT):
            self.assertNotIn(part, page, f'the licence key is on the page {where}')
        self.assertNotIn(htmllib.escape(KEY), page)

    def test_the_key_is_on_no_state_of_the_card(self):
        self.switch()
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role, state='no check yet'):
                page = self.page(role)
                self.assertNoKey(page, role)
                self.assertIn('Set (database)', _text(page))
        self.add_run('failed', 'key_rejected', http_status=401)
        self.assertNoKey(self.page(), 'after a 401')
        # a key that only the environment has
        self.settings('INTEL_FEED_LICENCE_KEY', None)
        os.environ['INTEL_FEED_LICENCE_KEY'] = 'sfk_ENVIRONMENT-KEY-MARK'
        page = self.page()
        self.assertIn('Set (environment)', _text(page))
        self.assertNotIn('ENVIRONMENT-KEY-MARK', page)

    def test_a_402s_free_text_never_reaches_the_card_end_to_end(self):
        """The real run against the feed service: a 402 whose body says more than the contract allows."""
        self.switch()
        self.install_licence(source='feed_service')
        self.server.licence_inactive(verdict={
            'status': 'inactive', 'reason': 'unpaid', 'since': '2026-09-01',
            'message': 'ZXMARK-MESSAGE pay at https://evil.example/pay?token=ZXMARK-SECRET now',
            'invoice': 'ZXMARK-INVOICE', 'note': '<script>alert("ZXMARK-SCRIPT")</script>'})
        result = self.run_fetch()
        self.assertEqual((result.status, result.reason), ('licence_inactive', 'payment_required'))
        for role in ('admin', 'sec_admin'):
            page = self.page(role)
            self.assertIn('The feed service reports the licence as unpaid.', _text(page))
            for leaked in ('ZXMARK', 'evil.example'):
                self.assertNotIn(leaked, page, f'{leaked} is on the page for {role}')
            self.assertNoKey(page, role)

    def test_a_reason_the_service_made_up_is_not_shown(self):
        self.switch()
        self.install_licence(source='feed_service')
        self.server.licence_inactive(verdict={'status': 'inactive', 'reason': '<b>pay me</b>', 'since': 'yesterday'})
        result = self.run_fetch()
        self.assertEqual(result.status, 'licence_inactive')
        page = self.page()
        self.assertIn('The feed service reports the licence as not active.', _text(page))
        for leaked in ('pay me', '<b>', 'yesterday'):
            self.assertNotIn(leaked, page)

    def test_hostile_rows_leak_nothing(self):
        """Whatever a row holds (a version that wrote more, a hand-edited one), the card shows its fixed sentence."""
        self.switch()
        self.install_licence()
        hostile = {'msgid': 'LEAKED-MSGID %(x)s', 'params': {'x': 'LEAKED-PARAM', 'problem': '<b>LEAKED-CLASS</b>',
                                                               'reference': 'LEAKED-REFERENCE', 'path': 'LEAKED-PATH'}}
        self.add_run('failed', 'network', error=('LEAKED-ERROR-TEXT', hostile), http_status=None)
        self.add_run('failed', 'rejected', error=('LEAKED-ERROR-TEXT-2', hostile))
        self.add_run('licence_inactive', 'payment_required', http_status=402,
                     error=('LEAKED-ERROR-TEXT-3', hostile),
                     verdict={'reason': '<i>LEAKED-REASON</i>', 'since': 'LEAKED-SINCE', 'message': 'LEAKED-MESSAGE',
                              'nested': {'text': 'LEAKED-NESTED'}})
        self.add_run('failed', 'a_reason_from_the_future_LEAKED', http_status=418)
        page = self.page()
        self.assertIn('data-intel-feed-checks', page)
        self.assertNotIn('LEAKED', page)
        self.assertIn('The feed service could not be reached.', _text(page))                # the fixed sentence
        self.assertIn('The check ended for a reason this version does not recognise.', _text(page))


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

class RolesTestCase(_CardCase):

    def test_a_developer_is_turned_away(self):
        response = self.client_for('user').get(PAGE)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn(b'intel-licence', response.get_data())

    def test_a_security_admin_sees_both_sections_but_not_the_licence_form(self):
        self.switch()
        self.install_licence()
        self.add_run('up_to_date')
        page = self.page('sec_admin')
        self.assertIn('data-intel-licence-status="active"', page)
        self.assertIn('data-intel-download', page)
        self.assertIn('data-licence-admin-only', page)
        self.assertNotIn('data-licence-upload', page)
        self.assertIn('Only an admin can install a licence.', _text(page))
        self.assertIn('data-intel-feed-check', page)        # "Check now" is theirs (security_config_required)

    def test_an_admin_sees_the_licence_form(self):
        page = self.page('admin')
        self.assertIn('data-licence-upload', page)
        self.assertNotIn('data-licence-admin-only', page)
        self.assertIn('data-intel-feed-check', page)


# ---------------------------------------------------------------------------
# Turkish
# ---------------------------------------------------------------------------

class TurkishTestCase(_CardCase):

    def test_each_reason_and_service_reason_sentence_is_in_turkish(self):
        from flask_babel import force_locale
        for code, text in {**card_service.REASON_TEXTS, **card_service.SERVICE_REASON_TEXTS}.items():
            with self.subTest(code):
                with force_locale('tr'):
                    turkish = str(text)
                self.assertNotEqual(turkish, self.english(text))
                self.assertTrue(turkish.strip())

    def test_the_card_is_in_turkish_with_no_english_of_the_new_texts_left(self):
        self.switch()
        self.install_licence(LicenceBuilder(rights=('intel_feed',), customer_name='ACME A.Ş.'))
        self.add_run('up_to_date', ago=timedelta(days=3))
        for day in (2, 1, 0):
            self.add_run('failed', 'network', ago=timedelta(days=day, hours=1), http_status=None,
                         error=self.network_error('ProxyError', f'{day}b2c3d4e5f60'[:12].ljust(12, '0')))
        self.add_run('licence_inactive', 'payment_required', ago=timedelta(minutes=30), http_status=402,
                     verdict={'reason': 'unpaid', 'since': '2026-09-12'})
        self.settings('INTEL_FEED_URL', 'https://feed.example.com/v1/')
        with mock.patch.dict(os.environ, {'HTTPS_PROXY': 'http://proxy.corp.example:3128'}):
            page = self.page(locale='tr')
        licence, download = self.licence_part(page), self.download_part(page)
        text = _text(licence) + ' ' + _text(download)
        for turkish in ('Lisans', 'Etkin değil', 'Müşteri', 'Lisans kimliği', 'Geçerlilik sonu', 'Kurulu', 'Yüklendi',
                        'Haklar', 'AI incelemesi: bu lisansta yok', 'Otomatik indirme', 'Açık', 'Besleme hizmeti',
                        'Sonraki denetim:', 'Türkiye saatiyle', 'Son denetim', 'Lisans etkin değil',
                        'Son denetimler', 'Günlük denetim', 'Başarısız'):
            self.assertIn(turkish, text)
        for english in ('Not active', 'Customer', 'Licence ID', 'Valid until', 'Rights', 'Automatic download',
                        'Next check', 'Turkey time', 'Last check', 'Recent checks', 'Daily check', 'Manual check',
                        'Failing since', 'The feed service could not be reached', 'not in this licence',
                        'Requests to the feed service', 'Newest package', 'Check now'):
            self.assertNotIn(english, text)
        self.assertRegex(text, r'\d{1,2} \w{3} 20\d\d \d{2}:\d{2} UTC')          # day first, as Turkish writes it
        self.assertNotRegex(text, r'[A-Z][a-z]{2} \d{1,2}, 20\d\d, \d{2}:\d{2}')
        self.assertIn('proxy.corp.example:3128', text)
        self.assertIn('ProxyError', text)                                      # an identifier, never translated

    def test_the_licence_states_are_in_turkish(self):
        self.install_licence()
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', ()):
            ls.invalidate_cache()
            text = _text(self.licence_part(self.page(locale='tr')))
        self.assertIn('Doğrulanamıyor', text)
        self.assertNotIn('Cannot be verified', text)
        self.assertNotIn('no longer verifies', text)


if __name__ == '__main__':
    unittest.main()
