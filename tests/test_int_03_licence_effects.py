"""INT-03 part 6: what the licence changes (plan, sections 3 and 11; user decisions K1 = 2, K3 = 1, K8 = 1, K10 = 1).

Checked here, against PostgreSQL with licences signed by a key made in the test:

- AI review's one gate (`ai_review_service.should_trigger_ai_review`): without a licence and without
  SECOPS_LICENCE_REQUIRED it answers exactly as it did before licences, and never reads the download runs; with the
  flag and no licence it is closed; an installed licence opens it only while active and granting `ai_review` (an
  expired, not yet valid, revoked or unpaid licence, or one without the right, closes it); the switch is read before
  the licence, and a licence that cannot be read closes it;
- the intel feed upload (K8 = 1): while a licence in force is not active, or is active but leaves the `intel_feed`
  right out (follow-up to part 6), a package is refused at once, a rollback too, with the reason, and nothing is
  recorded, stored or started; without a licence, and with an active one that grants the right, it works as before;
- the band (K10 = 1): none while no licence is in force; everyone signed in reads that the licence is not active
  and since when; only an admin or security admin reads why and gets the link, and only they are reminded before the
  licence ends; a 402's own words never reach it; it is drawn by the component macro with theme tokens only; a warm
  cache costs it no query, called on its own and inside a page;
- the feed band (follow-up to part 6; plan, section 11): an admin or security admin alone reads that the feed, while
  it is on, has downloaded nothing for 48 hours, since when and why, with a link to the feed; the clock, the feed
  being off or half set, the licence band taking its place, and the expiry reminder coming after it; a warm cache
  costs it no query, and saving one of the feed's settings ends the cached answer at once;
- the AI Review settings page says so when an active licence leaves AI review out.

The Turkish texts are checked in the reader's language (the catalogue). The feed keys and licence keys are the
test's own, set in `intel_feed_keys.TRUSTED_KEYS` and `licence_keys.LICENCE_KEYS` as a release would.
"""
import io
import json
import os
import re
import sys
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from babel.dates import format_skeleton

from services import intel_feed_client as client_module, licence_gate, licence_keys, licence_service as ls
from tests import test_int_02_feed_apply as base
from tests import test_int_02_feed_upload as uploads
from tests.intel_feed_support import FeedSigner, LicenceBuilder
from tests import sql_counter

UTC = timezone.utc
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREFERENCES = '/profile/'
AI_SETTINGS = '/config/settings/ai-review'
LICENCE_LINK = '/config/vuln-intel#intel-licence'
FEED_LINK = '/config/vuln-intel#intel-feed'
ROLES = ('admin', 'sec_admin', 'po', 'user')
MANAGERS = ('admin', 'sec_admin')
SWITCH, ADDRESS, KEY = client_module.FEED_SETTING_KEYS
FEED_GROUP = 'threat-intel|Intel feed'
SAVE = '/config/settings/registry/save'
RESET = '/config/settings/registry/reset'
FEED_URL = 'https://feed.example.test/v1/'
FEED_KEY = 'sfk_band-test-key'

PAUSED = ('Threat intelligence updates and AI review are paused because the licence is not active. Findings, scans, '
          'risk acceptance and reports keep working.')


def _paused_since(day):
    return (f'Threat intelligence updates and AI review have been paused since {day} because the licence is not '
            'active. Findings, scans, risk acceptance and reports keep working.')


def _now():
    return datetime.now(UTC).replace(microsecond=0)


def _english_day(moment):
    return format_skeleton('yMMMd', moment, locale='en')


def _unpaid_since():
    """The day the test's 402 says the licence stopped: ten days ago, midnight UTC."""
    return (_now() - timedelta(days=10)).replace(hour=0, minute=0, second=0)


#: A licence that ended in 2025, and one that starts in 2030: fixed dates, so the texts are fixed too.
EXPIRED = dict(issued_at=datetime(2025, 1, 1, 9, tzinfo=UTC), not_before=datetime(2025, 1, 1, tzinfo=UTC),
               not_after=datetime(2025, 12, 1, tzinfo=UTC))


def _not_yet_valid():
    return dict(issued_at=_now() - timedelta(hours=1), not_before=datetime(2030, 1, 1, tzinfo=UTC),
                not_after=datetime(2031, 1, 1, tzinfo=UTC))


class _EffectsCase(uploads._UploadCase):
    """The INT-02 upload case (a migrated schema, the feed key, a temporary directory, people and requests), with a
    licence key of the test's own, no licence flag from the shell, and nothing of a licence or a download run left
    from another test."""

    def setUp(self):
        super().setUp()
        self.licence_signer = FeedSigner()
        keys = mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,))
        keys.start()
        self.addCleanup(keys.stop)
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(ls.REQUIRED_ENV, None)
        # PROD-05 (K18 b): with the flag set, the request gate sends every page of a locked installation to the licence
        # page. These tests exercise the layer below it (the band, the feed upload's refusal, AI review's gate), which
        # is also what an installation that holds a licence without requiring one runs; the gate itself is tested in
        # tests/test_prod_05_gate.py.
        gate = mock.patch.object(licence_gate, 'locked', return_value=None)
        gate.start()
        self.addCleanup(gate.stop)
        self._clean_licence()

    def tearDown(self):
        self._clean_licence()                                # inside the app context the base tearDown pops
        super().tearDown()

    def _clean_licence(self):
        from models import SystemSetting
        from models.native import NativeIntelFeedFetch
        self.db.session.rollback()
        self.db.session.query(NativeIntelFeedFetch).delete()
        self.db.session.query(SystemSetting).filter_by(key=ls.SETTING_KEY).delete()
        self.db.session.commit()
        ls.invalidate_cache()
        client_module.invalidate_client_cache()

    # -- the licence ---------------------------------------------------------------------------------------------------

    def flag(self, value='true'):
        os.environ[ls.REQUIRED_ENV] = value

    def install(self, builder=None):
        from utils.audit import system_actor
        builder = builder or LicenceBuilder()
        return ls.install_licence(builder.file(self.licence_signer), source='upload',
                                  actor=system_actor('int03-effects'))

    def store(self, builder):
        """A licence row as an install left it, for a state install_licence refuses to reach (an expired licence)."""
        from models import SystemSetting
        record = {'file': builder.file(self.licence_signer).decode('utf-8'), 'installed_at': '2025-01-01T10:00:00+00:00',
                  'source': 'upload', 'installed_by': 'Licence Admin'}
        self.db.session.add(SystemSetting(key=ls.SETTING_KEY, value=json.dumps(record), description='test',
                                          is_secret=False))
        self.db.session.commit()
        ls.invalidate_cache()

    def unpaid(self, *, reason='unpaid', since=None):
        """A download run the feed service answered with a 402 (by default: unpaid since UNPAID_DAYS ago); the licence
        is `inactive` until a newer 200."""
        from models.native import NativeIntelFeedFetch
        since = since or _unpaid_since().date().isoformat()
        started = _now().replace(tzinfo=None) - timedelta(hours=2)
        self.db.session.add(NativeIntelFeedFetch(
            trigger='schedule', started_at=started, finished_at=started + timedelta(seconds=3),
            status=client_module.LICENCE_INACTIVE, reason=client_module.PAYMENT_REQUIRED, http_status=402,
            service_verdict={'reason': reason, 'since': since}))
        self.db.session.commit()
        client_module.invalidate_client_cache()

    def revoked(self):
        """This release revokes the key the installed licence was signed with."""
        patcher = mock.patch.object(licence_keys, 'REVOKED_LICENCE_KEY_IDS', frozenset({self.licence_signer.key_id}))
        patcher.start()
        self.addCleanup(patcher.stop)

    # -- people --------------------------------------------------------------------------------------------------------

    def user(self, role, *, locale=None):
        from models import User
        uid = f'int02-up-{role}' + (f'-{locale}' if locale else '')
        self.client_for(role, locale=locale)
        return self.db.session.get(User, uid)

    def band(self, role, *, locale=None, now=None):
        """What `intel_band` gives a person with `role`, in a request in their language (at `now`, when given)."""
        from flask_babel import force_locale
        user = self.user(role, locale=locale)
        with self.app.test_request_context('/'), force_locale(locale or 'en'):
            return ls.intel_band(user, now=now)

    def assertNoBand(self, roles=ROLES):
        for role in roles:
            with self.subTest(role=role):
                self.assertIsNone(self.band(role))
                client, _ = self.client_for(role)
                self.assertNotIn('data-status-band', self.page(client))

    def page(self, client, path=PREFERENCES):
        response = client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    @staticmethod
    def band_html(html, kind=r'licence_[a-z_]+'):
        """The band's markup on a page (the licence's, by default), or None."""
        match = re.search(r'<div class="status-band[^"]*"[^>]*data-status-band="(' + kind + r')"[^>]*>(.*?)</div>\s*</div>\s*</div>',
                          html, re.S)
        return match

    @contextmanager
    def statements(self):
        """The SQL statements run inside the block, each with its parameters, as text."""
        with sql_counter.statements(self.db.engine, include_parameters=True) as seen:
            yield seen


# ---------------------------------------------------------------------------
# AI review's gate (plan, section 3; K1 = 2, K3 = 1, K7)
# ---------------------------------------------------------------------------

class AiReviewGateTestCase(_EffectsCase):

    def setUp(self):
        super().setUp()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENAI_API_KEY', 'sk-or-int03-test')

    def tearDown(self):
        self._clean_settings()
        super().tearDown()

    def _clean_settings(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(('AI_REVIEW_ENABLED', 'OPENAI_API_KEY'))).delete(
            synchronize_session=False)
        self.db.session.commit()

    @staticmethod
    def gate():
        from services.ai_review_service import should_trigger_ai_review
        return should_trigger_ai_review()

    def test_without_a_licence_and_without_the_flag_nothing_changes(self):
        """Every installation today: no licence, SECOPS_LICENCE_REQUIRED unset (or off). The gate answers what it
        answered before licences existed, for every setting of the switch and the provider key, and the licence
        costs it no read of the download runs."""
        import services.ai_review_service as ai
        for flag in (None, '', 'false', '0', 'off'):
            if flag is None:
                os.environ.pop(ls.REQUIRED_ENV, None)
            else:
                self.flag(flag)
            for switch, key in (('1', 'sk-or-int03-test'), ('0', 'sk-or-int03-test'), ('1', '')):
                with self.subTest(flag=flag, switch=switch, key=key):
                    self.settings.set('AI_REVIEW_ENABLED', switch)
                    self.settings.set('OPENAI_API_KEY', key)
                    with mock.patch.object(ai, '_licence_allows_ai_review', return_value=True):
                        before = self.gate()                 # the gate as it was: the licence always allows
                    self.assertEqual(self.gate(), before)
                    self.assertEqual(before, switch == '1' and bool(key))
            self.assertTrue(ls.allows('ai_review'))
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENAI_API_KEY', 'sk-or-int03-test')
        ls.invalidate_cache()
        client_module.invalidate_client_cache()
        with self.statements() as seen, \
                mock.patch.object(client_module, 'current_service_verdict',
                                  wraps=client_module.current_service_verdict) as runs_read:
            self.assertTrue(self.gate())
        runs_read.assert_not_called()                        # cold caches, and still no read of the runs
        self.assertFalse([s for s in seen if 'n_intel_feed_fetch' in s])
        self.assertEqual(len([s for s in seen if ls.SETTING_KEY in s]), 1)   # the licence row: one cached read

    def test_the_flag_without_a_licence_closes_the_gate(self):
        for flag in ('true', '1', 'yes', 'on'):
            with self.subTest(flag=flag):
                self.flag(flag)
                self.assertFalse(self.gate())
        self.install()
        self.assertTrue(self.gate())                         # the flag and an active licence with the right
        self.install(LicenceBuilder(licence_id='LIC-FEED-ONLY', rights=['intel_feed'],
                                    issued_at=_now() - timedelta(minutes=5)))
        self.assertFalse(self.gate())

    def test_an_installed_licence_opens_the_gate_only_while_active_and_granting_ai_review(self):
        """K1 = 2 keeps Part 1's rule: an installed licence decides whether the flag is set or not."""
        self.install()
        self.assertTrue(self.gate())
        self.unpaid()
        self.assertEqual(ls.licence_status()['status'], 'inactive')
        self.assertFalse(self.gate())
        self._clean_licence()

        self.install(LicenceBuilder(rights=['intel_feed']))
        self.assertEqual(ls.licence_status()['status'], 'active')
        self.assertFalse(self.gate())
        self._clean_licence()

        self.install(LicenceBuilder(**_not_yet_valid()))
        self.assertEqual(ls.licence_status()['status'], 'not_yet_valid')
        self.assertFalse(self.gate())
        self._clean_licence()

        self.store(LicenceBuilder(**EXPIRED))
        self.assertEqual(ls.licence_status()['status'], 'expired')
        self.assertFalse(self.gate())
        self._clean_licence()

        self.install()
        self.revoked()
        self.assertEqual(ls.licence_status()['status'], 'invalid')
        self.assertFalse(self.gate())

    def test_the_switch_is_read_before_the_licence(self):
        with mock.patch.object(ls, 'allows', return_value=True) as allows:
            self.settings.set('AI_REVIEW_ENABLED', '0')
            self.assertFalse(self.gate())
            allows.assert_not_called()
            self.settings.set('AI_REVIEW_ENABLED', '1')
            self.assertTrue(self.gate())
            allows.assert_called_once_with('ai_review')

    def test_a_licence_that_cannot_be_read_closes_the_gate(self):
        with mock.patch.object(ls, 'allows', side_effect=RuntimeError('database gone')), \
                self.assertLogs('services.ai_review_service', level='ERROR') as logs:
            self.assertFalse(self.gate())
        self.assertIn('the licence could not be read', logs.output[0])

    def test_a_warm_cache_costs_the_gate_no_licence_query(self):
        self.install()
        self.unpaid()
        self.gate()
        with self.statements() as seen:
            for _ in range(3):
                self.assertFalse(self.gate())
        self.assertTrue(seen)                                # the switch is still read, as before
        self.assertFalse([s for s in seen if 'n_intel_feed_fetch' in s or ls.SETTING_KEY in s])


# ---------------------------------------------------------------------------
# The intel feed upload (K8 = 1)
# ---------------------------------------------------------------------------

class FeedUploadTestCase(_EffectsCase):

    REFUSED = 'Intel feed packages are not applied while the licence is not active. '
    #: An active licence that leaves the intel feed out: not "while the licence is not active", it is active.
    NOT_INCLUDED = 'Intel feed packages are not applied. '
    RIGHT = 'The licence does not include the intel feed.'

    def assertRefused(self, client, reason, *, prefix=None, **form):
        """An upload is answered at once with the licence's reason; nothing is recorded, stored or started."""
        response = self.upload(client, base._snapshot().bundle(self.signer), **form)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-feed'))
        self.assertEqual(self.flashes(client), [('warning', (self.REFUSED if prefix is None else prefix) + reason)])
        self.assertEqual(uploads._join_upload_threads(), [])
        self.assertEqual(self.runs(), [])                    # not the card's "last failed attempt"
        self.assertEqual(self.audits('intel_feed_rejected'), [])
        self.assert_nothing_applied()

    def assertApplied(self, client):
        response = self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(response.status_code, 302)
        self.assertEqual([category for category, _ in self.flashes(client)], ['info'])
        self.assertEqual(uploads._join_upload_threads(), [])
        self.assertEqual([(row.status, row.source) for row in self.runs()], [('success', 'upload')])

    def test_without_a_licence_and_without_the_flag_the_upload_is_as_before(self):
        client, _ = self.client_for('admin')
        self.assertApplied(client)

    def test_the_flag_without_a_licence_refuses_a_package_at_once(self):
        self.flag()
        for role in MANAGERS:
            with self.subTest(role=role):
                client, _ = self.client_for(role)
                self.assertRefused(client, 'This installation requires a licence, and none is installed.')

    def test_a_licence_that_is_not_active_refuses_a_package_and_a_rollback(self):
        client, _ = self.client_for('admin')
        self.install()
        self.unpaid()
        self.assertRefused(client, 'The feed service reports the licence as unpaid.')
        self.assertRefused(client, 'The feed service reports the licence as unpaid.', allow_older='1')
        self._clean_licence()
        self.store(LicenceBuilder(**EXPIRED))
        self.assertRefused(client, 'The licence expired on Dec 1, 2025.')
        self._clean_licence()
        self.install(LicenceBuilder(**_not_yet_valid()))
        self.assertRefused(client, 'The licence is valid from Jan 1, 2030.')
        self._clean_licence()
        self.install()
        self.revoked()
        self.assertRefused(client, 'The installed licence no longer verifies. The licence is signed with a key that has '
                                   'been revoked. Ask for a new licence.')

    def test_an_active_licence_that_grants_the_intel_feed_lets_the_package_through(self):
        """The `ai_review` right is not the upload's business: a licence with the intel feed applies a package
        whether or not it also grants AI review."""
        for rights in (['intel_feed'], ['intel_feed', 'ai_review']):
            with self.subTest(rights=rights):
                self._clean()
                self._clean_licence()
                self.install(LicenceBuilder(rights=rights))
                client, _ = self.client_for('admin')
                self.assertApplied(client)

    def test_an_active_licence_without_the_intel_feed_right_refuses_a_package_and_a_rollback(self):
        """K8 also covers the `intel_feed` right (organizer, follow-up to part 6): the download's gate already says
        `no_right` for such a licence, and a package applied by hand is refused the same way, a rollback too. A right
        this release does not know grants nothing, so a licence naming only that one is refused as well."""
        for role in MANAGERS:
            client, _ = self.client_for(role)
            for rights in (['ai_review'], [], ['not_a_right_of_this_release']):
                with self.subTest(role=role, rights=rights):
                    self._clean_licence()
                    self.install(LicenceBuilder(rights=rights))
                    self.assertEqual(ls.licence_status()['status'], 'active')
                    self.assertRefused(client, self.RIGHT, prefix=self.NOT_INCLUDED)
                    self.assertRefused(client, self.RIGHT, prefix=self.NOT_INCLUDED, allow_older='1')

    def test_the_flag_does_not_change_what_an_active_licence_without_the_right_is_told(self):
        """With SECOPS_LICENCE_REQUIRED set the licence still decides, and the reason is the missing right, not
        "requires a licence": one is installed. A licence with the right passes with the flag set too."""
        self.flag()
        self.install(LicenceBuilder(rights=['ai_review']))
        client, _ = self.client_for('admin')
        self.assertRefused(client, self.RIGHT, prefix=self.NOT_INCLUDED)
        self._clean_licence()
        self.install(LicenceBuilder(rights=['intel_feed']))
        self.assertApplied(client)

    def test_a_licence_that_is_not_active_is_told_by_its_state_whatever_its_rights(self):
        """The state comes first: an expired licence that also lacks the right says it expired (nothing is granted
        while a licence is not active), and the right is not mentioned."""
        client, _ = self.client_for('admin')
        self.store(LicenceBuilder(rights=['ai_review'], **EXPIRED))
        state = ls.licence_status()
        self.assertEqual(state['status'], 'expired')
        self.assertRefused(client, 'The licence expired on Dec 1, 2025.')
        self.assertEqual(ls.state_text(state, ls.RIGHT_INTEL_FEED), ls.state_text(state))

    def test_state_text_explains_a_missing_right_only_when_the_right_has_a_sentence(self):
        """`state_text(state, right)`: the sentence for an active licence that leaves `right` out, and nothing for a
        licence that grants it, for no licence, or for a right without a sentence of its own (AI review has a note
        on its settings page)."""
        self.assertIsNone(ls.state_text(ls.licence_status(), ls.RIGHT_INTEL_FEED))       # no licence, no flag
        self.install(LicenceBuilder(rights=['intel_feed']))
        state = ls.licence_status()
        self.assertIsNone(ls.state_text(state, ls.RIGHT_INTEL_FEED))                     # granted
        self.assertIsNone(ls.state_text(state, ls.RIGHT_AI_REVIEW))                      # left out, no sentence
        self._clean_licence()
        self.install(LicenceBuilder(rights=['ai_review']))
        state = ls.licence_status()
        self.assertEqual(ls.state_text(state, ls.RIGHT_INTEL_FEED), self.RIGHT)
        self.assertIsNone(ls.state_text(state))                                          # without a right: as before
        self.assertIsNone(ls.state_text(state, ls.RIGHT_AI_REVIEW))                      # granted

    def test_the_refusal_is_in_the_readers_language(self):
        self.flag()
        client, _ = self.client_for('admin', locale='tr')
        self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(self.flashes(client), [(
            'warning', 'Lisans etkin değilken istihbarat besleme arşivleri uygulanmaz. Bu kurulum bir lisans '
                       'gerektiriyor ve kurulu lisans yok.')])
        self.assert_nothing_applied()

    def test_the_missing_right_is_refused_in_the_readers_language(self):
        self.install(LicenceBuilder(rights=['ai_review']))
        client, _ = self.client_for('admin', locale='tr')
        self.upload(client, base._snapshot().bundle(self.signer))
        self.assertEqual(self.flashes(client), [(
            'warning', 'İstihbarat besleme arşivleri uygulanmaz. Lisans istihbarat beslemesini kapsamıyor.')])
        self.assert_nothing_applied()


# ---------------------------------------------------------------------------
# The band (plan, section 11; K10 = 1)
# ---------------------------------------------------------------------------

class BandTestCase(_EffectsCase):

    def test_no_band_while_no_licence_is_in_force(self):
        self.assertNoBand()
        self.install()                                       # active, a year to go
        self.assertNoBand()

    def test_everyone_reads_that_the_licence_is_not_active_and_only_managers_read_why(self):
        self.flag()
        for role in ROLES:
            with self.subTest(role=role):
                band = self.band(role)
                manager = role in MANAGERS
                self.assertEqual((band['kind'], band['tone'], band['status'], band['message']),
                                 ('licence_not_active', 'warning', 'not_installed', PAUSED))
                self.assertEqual(band['detail'], 'This installation requires a licence, and none is installed.'
                                 if manager else None)
                self.assertEqual((band['href'], band['link_label']),
                                 (LICENCE_LINK, 'Open the licence') if manager else (None, None))
                client, _ = self.client_for(role)
                html = self.page(client)
                found = self.band_html(html)
                self.assertIsNotNone(found)
                self.assertEqual(found.group(1), 'licence_not_active')
                self.assertIn(PAUSED, found.group(2))
                self.assertEqual('This installation requires a licence' in found.group(2), manager)
                self.assertEqual(f'href="{LICENCE_LINK}"' in found.group(2), manager)
                self.assertEqual(html.count('data-status-band='), 1)

    def test_the_band_says_since_when_and_managers_read_why(self):
        cases = (
            ('inactive', lambda: (self.install(), self.unpaid()), _paused_since(_english_day(_unpaid_since())),
             'The feed service reports the licence as unpaid.'),
            ('expired', lambda: self.store(LicenceBuilder(**EXPIRED)), _paused_since('Dec 1, 2025'),
             'The licence expired on Dec 1, 2025.'),
            ('not_yet_valid', lambda: self.install(LicenceBuilder(**_not_yet_valid())), PAUSED,
             'The licence is valid from Jan 1, 2030.'),
        )
        for status, arrange, message, why in cases:
            with self.subTest(status):
                self._clean_licence()
                arrange()
                admin, user = self.band('admin'), self.band('user')
                self.assertEqual((admin['status'], admin['message'], admin['detail']), (status, message, why))
                self.assertEqual((user['status'], user['message'], user['detail'], user['href']),
                                 (status, message, None, None))
        self._clean_licence()
        self.install()
        self.revoked()
        self.assertEqual(self.band('sec_admin')['detail'], 'The installed licence no longer verifies. The licence is '
                                                           'signed with a key that has been revoked. Ask for a new '
                                                           'licence.')
        self.assertEqual(self.band('po')['message'], PAUSED)

    def test_a_402s_own_words_never_reach_the_band(self):
        self.install()
        self.unpaid(reason='<script>alert(1)</script> call +1 555', since='soon')
        band = self.band('admin')
        self.assertEqual((band['message'], band['detail']), (PAUSED, 'The feed service reports the licence as not active.'))
        client, _ = self.client_for('admin')
        html = self.page(client)
        self.assertNotIn('<script>alert(1)', html)
        self.assertNotIn('555', self.band_html(html).group(0))

    def test_the_expiry_reminder_is_for_managers_only(self):
        ends = _now() + timedelta(days=10)
        self.install(LicenceBuilder(not_after=ends))
        for role in MANAGERS:
            with self.subTest(role=role):
                band = self.band(role)
                self.assertEqual((band['kind'], band['tone'], band['status']), ('licence_expiring', 'info', 'active'))
                self.assertEqual((band['message'], band['detail'], band['href']),
                                 (f'The licence expires on {_english_day(ends)}.', 'Install a renewed licence before '
                                  'then.', LICENCE_LINK))
                client, _ = self.client_for(role)
                self.assertEqual(self.band_html(self.page(client)).group(1), 'licence_expiring')
        self.assertNoBand(('po', 'user'))
        self._clean_licence()
        self.install(LicenceBuilder(not_after=_now() + timedelta(days=15)))
        self.assertNoBand()

    def test_the_band_in_turkish(self):
        self.install()
        self.unpaid()
        band = self.band('admin', locale='tr')
        day = format_skeleton('yMMMd', _unpaid_since(), locale='tr')
        self.assertEqual(band['message'], 'Tehdit istihbaratı güncellemeleri ve AI incelemesi, lisans etkin olmadığı '
                                          f'için {day} tarihinden beri duraklatıldı. Bulgular, taramalar, risk '
                                          'kabulü ve raporlar çalışmaya devam ediyor.')
        self.assertEqual(band['detail'], 'Besleme hizmetine göre lisansın ödemesi yapılmamış.')
        self.assertEqual(band['link_label'], 'Lisansı aç')
        client, _ = self.client_for('user', locale='tr')
        self.assertIn('lisans etkin olmadığı için', self.band_html(self.page(client)).group(2))

    def test_a_person_who_is_not_signed_in_gets_no_band(self):
        from flask_login import AnonymousUserMixin
        self.flag()
        with self.app.test_request_context('/'):
            self.assertIsNone(ls.intel_band(AnonymousUserMixin()))
            self.assertIsNone(ls.intel_band(None))

    def test_a_warm_cache_costs_the_band_no_query(self):
        arrangements = (('no licence', lambda: None), ('the flag', self.flag),
                        ('unpaid', lambda: (self.install(), self.unpaid())),
                        ('expiring', lambda: self.install(LicenceBuilder(not_after=_now() + timedelta(days=3)))))
        for label, arrange in arrangements:
            with self.subTest(label):
                self._clean_licence()
                os.environ.pop(ls.REQUIRED_ENV, None)
                arrange()
                user = self.user('admin')
                with self.app.test_request_context('/'):
                    first = ls.intel_band(user)                  # fills the cache
                    with self.statements() as seen:
                        for _ in range(3):
                            self.assertEqual(ls.intel_band(user), first)
                self.assertEqual(seen, [])

    def test_a_page_pays_nothing_for_the_band_once_the_cache_is_warm(self):
        """Measured inside a real request: the statements run while the context processor builds the band."""
        self.install()
        self.unpaid()
        real, costs = ls.intel_band, []

        def counted(user, **kwargs):
            with self.statements() as seen:
                band = real(user, **kwargs)
            costs.append(len(seen))
            return band

        client, _ = self.client_for('user')
        with mock.patch.object(ls, 'intel_band', counted):
            self.assertIsNotNone(self.band_html(self.page(client)))      # the cache was cold: the band read it
            self.assertGreater(costs[0], 0)
            del costs[:]
            for _ in range(2):
                self.assertIsNotNone(self.band_html(self.page(client)))
        self.assertGreaterEqual(len(costs), 2)                           # one build per render, at least one a page
        self.assertEqual(set(costs), {0})

    def test_the_band_is_the_component_macro_with_tokens_only(self):
        """No raw colour in the macro, in its markup, or in its CSS: the tokens follow the theme (light and dark)."""
        from flask import render_template_string
        with self.app.test_request_context('/'):
            html = render_template_string(
                "{% import 'partials/components.html' as ui %}"
                "{{ ui.status_band('m <b>', detail='d', href='/x', link_label='l', kind='k') }}"
                "{{ ui.status_band('m', tone='info') }}{{ ui.status_band('') }}")
        self.assertEqual(html.count('data-status-band='), 2)
        self.assertIn('class="status-band status-band-warning no-print" role="status" data-status-band="k"', html)
        self.assertIn('class="status-band status-band-info no-print"', html)
        self.assertIn('m &lt;b&gt;', html)                 # the caller's text is escaped
        with open(os.path.join(ROOT, 'templates', 'partials', 'components.html'), encoding='utf-8') as source:
            text = source.read()
        macro = text[text.index('{% macro status_band('):]
        macro = macro[:macro.index('{% endmacro %}')]
        with open(os.path.join(ROOT, 'static', 'css', 'components.css'), encoding='utf-8') as source:
            css = source.read()
        rules = ''.join(re.findall(r'\.status-band[^{]*\{[^}]*\}', css))
        self.assertIn('var(--warning)', rules)
        self.assertIn('var(--accent-weak)', rules)
        for where, content in (('macro', macro), ('markup', html), ('css', rules)):
            self.assertIsNone(re.search(r'#[0-9a-fA-F]{3,8}\b|rgba?\(', content), where)
        with open(os.path.join(ROOT, 'templates', 'base.html'), encoding='utf-8') as source:
            self.assertIn('status_band(intel_band.message', source.read())


# ---------------------------------------------------------------------------
# The feed band (follow-up to part 6; plan, section 11: "download failing")
# ---------------------------------------------------------------------------

class FeedBandTestCase(_EffectsCase):
    """An admin or security admin reads that the feed is on and has downloaded nothing for 48 hours."""

    def setUp(self):
        super().setUp()
        for key in client_module.FEED_SETTING_KEYS:
            os.environ.pop(key, None)
        self._clean_feed()

    def tearDown(self):
        self._clean_feed()                                   # inside the app context the base tearDown pops
        super().tearDown()

    def _clean_feed(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.in_(client_module.FEED_SETTING_KEYS)).delete(synchronize_session=False)
        self.db.session.commit()
        client_module.invalidate_enabled_cache()

    # -- the feed ------------------------------------------------------------------------------------------------------

    def turn_on(self, *, saved_ago=timedelta(days=90), switch='1', url=FEED_URL, key=FEED_KEY):
        """The feed's three settings in the database, as an admin saved them `saved_ago` ago; None leaves one unset."""
        from models import SystemSetting
        saved = _now().replace(tzinfo=None) - saved_ago
        for name, value in ((SWITCH, switch), (ADDRESS, url), (KEY, key)):
            if value is not None:
                self.db.session.add(SystemSetting(key=name, value=value, description='test', is_secret=name == KEY,
                                                  updated_at=saved))
        self.db.session.commit()
        client_module.invalidate_enabled_cache()
        return saved.replace(tzinfo=UTC)

    def saved(self, name, ago):
        """One of the settings was saved `ago` ago (the clock runs from the newest of the three)."""
        from models import SystemSetting
        self.db.session.get(SystemSetting, name).updated_at = _now().replace(tzinfo=None) - ago
        self.db.session.commit()
        client_module.invalidate_enabled_cache()

    def check(self, status, *, ago, took=20, reason=None, http_status=None, error=None):
        """A download run that started `ago` ago and ended `took` seconds later; returns when it ended. `error` is a
        LocalizedError, stored as the run stores it: English text and the message beside it."""
        from models.native import NativeIntelFeedFetch
        from services import intel_feed_service as feed
        text, i18n = feed._stored(error) if error is not None else (None, None)
        started = _now().replace(tzinfo=None) - ago
        self.db.session.add(NativeIntelFeedFetch(
            trigger='schedule', started_at=started, finished_at=started + timedelta(seconds=took), status=status,
            reason=reason, http_status=http_status, error=text, error_i18n=i18n))
        self.db.session.commit()
        client_module.invalidate_client_cache()
        return (started + timedelta(seconds=took)).replace(tzinfo=UTC)

    @staticmethod
    def refused():
        """The 403 a run's error says when the feed service refuses the request: a real message with its msgid."""
        return client_module._status_error('latest/manifest.json', 403)

    REFUSED = 'latest/manifest.json was not downloaded: the feed service refused the request (HTTP 403).'

    def feed_html(self, html):
        return self.band_html(html, 'feed_failing')

    # -- who reads it, and what -----------------------------------------------------------------------------------------

    def test_managers_read_since_when_and_why_and_nobody_else_does(self):
        self.turn_on()
        ended = self.check('applied', ago=timedelta(days=4))
        self.check('failed', ago=timedelta(hours=30), reason='refused', http_status=403, error=self.refused())
        self.check('failed', ago=timedelta(hours=6), reason='refused', http_status=403, error=self.refused())
        for role in MANAGERS:
            with self.subTest(role=role):
                band = self.band(role)
                self.assertEqual((band['kind'], band['tone'], band['status']), ('feed_failing', 'warning', 'not_installed'))
                self.assertEqual(band['message'], f'The intel feed has not been downloaded since {_english_day(ended)}.')
                self.assertEqual(band['detail'], self.REFUSED)
                self.assertEqual((band['href'], band['link_label']), (FEED_LINK, 'Open the intel feed'))
                client, _ = self.client_for(role)
                html = self.page(client)
                found = self.feed_html(html)
                self.assertIsNotNone(found)
                self.assertIn(f'The intel feed has not been downloaded since {_english_day(ended)}.', found.group(2))
                self.assertIn(self.REFUSED, found.group(2))
                self.assertIn(f'href="{FEED_LINK}"', found.group(2))
                self.assertEqual(html.count('data-status-band='), 1)
                self.assertNotIn(FEED_KEY, html)
        self.assertNoBand(('po', 'user'))

    def test_failing_feed_gives_raw_facts_and_no_text(self):
        """What the card can read too: when it was last downloaded (or where the clock started), whether it ever was,
        and the last failed check's code and message as the run stored them. Nothing in it is a sentence to show."""
        self.assertIsNone(client_module.failing_feed())                       # the feed is off
        saved = self.turn_on(saved_ago=timedelta(days=5))
        facts = client_module.failing_feed()
        self.assertEqual(facts, {'since': saved, 'downloaded': False, 'reason': None, 'error': None, 'error_i18n': None})
        ended = self.check('applied', ago=timedelta(days=4))
        self.check('failed', ago=timedelta(hours=6), reason='refused', http_status=403, error=self.refused())
        facts = client_module.failing_feed()
        self.assertEqual((facts['since'], facts['downloaded'], facts['reason']), (ended, True, 'refused'))
        self.assertEqual(facts['error'], self.REFUSED)
        self.assertEqual(facts['error_i18n'], {'msgid': '%(path)s was not downloaded: the feed service refused the '
                                                        'request (HTTP 403).',
                                               'params': {'path': 'latest/manifest.json', 'status': 403}})
        self.assertIsNone(client_module.failing_feed(now=ended + timedelta(hours=47)))   # a moment inside 48 hours

    def test_nothing_is_drawn_while_the_feed_is_not_on(self):
        """Whatever the runs say: the switch off, the address or the key missing (K9's "feed enabled") is no feed."""
        self.check('failed', ago=timedelta(days=5), reason='refused', error=self.refused())
        for label, arrange in (('no settings at all', lambda: None), ('switch off', lambda: self.turn_on(switch='0')),
                               ('no address', lambda: self.turn_on(url=None)), ('no key', lambda: self.turn_on(key=None))):
            with self.subTest(label):
                self._clean_feed()
                arrange()
                self.assertNoBand()

    def test_a_feed_with_a_download_inside_48_hours_says_nothing(self):
        self.turn_on()
        self.check('up_to_date', ago=timedelta(hours=20))
        self.check('failed', ago=timedelta(hours=2), reason='refused', error=self.refused())
        self.assertNoBand()

    def test_the_clock_is_48_hours_from_the_end_of_the_last_download(self):
        self.turn_on()
        ended = self.check('applied', ago=timedelta(days=10))
        for gap, shown in ((timedelta(hours=47, minutes=59), False), (timedelta(hours=48, minutes=1), True)):
            with self.subTest(gap=gap):
                self.assertEqual(self.band('admin', now=ended + gap) is not None, shown)

    def test_what_counts_as_a_download(self):
        """A check that reached the service and did what there was to do: up to date, applied or partial. A failure, a
        licence that stopped it, or a busy lock is not a download."""
        for status in ('up_to_date', 'applied', 'partial'):
            with self.subTest(status):
                self._clean_feed()
                self._clean_licence()
                self.turn_on()
                self.check(status, ago=timedelta(hours=20))
                self.assertIsNone(self.band('admin'))
                self._clean_licence()
                self.check(status, ago=timedelta(hours=72))
                self.assertEqual(self.band('admin')['kind'], 'feed_failing')
        for status in ('failed', 'licence_inactive', 'skipped'):
            with self.subTest(status):
                self._clean_licence()
                self.check('applied', ago=timedelta(hours=72))
                self.check(status, ago=timedelta(hours=2), reason='refused')
                self.assertEqual(self.band('admin')['kind'], 'feed_failing')

    def test_a_download_ends_the_band_at_once(self):
        self.turn_on()
        self.check('applied', ago=timedelta(days=4))
        self.assertEqual(self.band('admin')['kind'], 'feed_failing')     # warm: the runs' cache holds it
        self.check('up_to_date', ago=timedelta(seconds=30))               # a run closing drops the cache
        self.assertNoBand()

    # -- the clock: a feed that never downloaded ---------------------------------------------------------------------------

    def test_a_feed_that_never_downloaded_counts_from_when_it_was_turned_on(self):
        for saved_ago, shown in ((timedelta(hours=47), False), (timedelta(hours=49), True)):
            with self.subTest(saved_ago=saved_ago):
                self._clean_feed()
                self._clean_licence()
                saved = self.turn_on(saved_ago=saved_ago)
                band = self.band('admin')
                self.assertEqual(band is not None, shown)
                if shown:
                    self.assertEqual(band['message'],
                                     f'The intel feed has not been downloaded since {_english_day(saved)}.')
                    self.assertEqual(band['detail'], 'No check has completed since then.')     # none ran at all

    def test_with_failed_checks_the_band_quotes_the_last_one(self):
        saved = self.turn_on(saved_ago=timedelta(days=5))
        self.check('failed', ago=timedelta(days=3), reason='refused', error=client_module._status_error('latest/x', 404))
        self.check('failed', ago=timedelta(hours=3), reason='refused', error=self.refused())
        band = self.band('sec_admin')
        self.assertEqual(band['message'], f'The intel feed has not been downloaded since {_english_day(saved)}.')
        self.assertEqual(band['detail'], self.REFUSED)

    def test_settings_from_the_environment_count_from_the_first_failed_check(self):
        """An environment value (a Kubernetes secret, say) has no date. A feed that never downloaded then counts from its
        first failed check; with no check at all there is nothing to count from, and the band says nothing."""
        os.environ.update({SWITCH: 'true', ADDRESS: FEED_URL, KEY: FEED_KEY})
        client_module.invalidate_enabled_cache()
        self.assertTrue(client_module.feed_enabled())
        self.assertIsNone(self.band('admin'))                                     # no check at all
        self.check('failed', ago=timedelta(hours=30), reason='refused', error=self.refused())
        self.assertIsNone(self.band('admin'))                                     # its first failed check is 30 h old
        self._clean_licence()
        first = self.check('failed', ago=timedelta(hours=60), reason='refused', error=self.refused())
        self.check('failed', ago=timedelta(hours=30), reason='refused', error=self.refused())
        band = self.band('admin')
        self.assertEqual(band['message'],
                         f'The intel feed has not been downloaded since {_english_day(first - timedelta(seconds=20))}.')
        self.assertEqual(band['detail'], self.REFUSED)

    def test_saving_a_setting_restarts_the_clock_but_not_the_date_shown(self):
        """The clock runs from the later of the last download and the last save of the feed's settings: a feed given a
        new key has two days to prove itself. The date shown stays the last download's."""
        self.turn_on()
        ended = self.check('applied', ago=timedelta(days=10))
        self.assertEqual(self.band('admin')['kind'], 'feed_failing')
        self.saved(KEY, timedelta(hours=3))
        self.assertIsNone(self.band('admin'))
        self.saved(KEY, timedelta(hours=60))
        self.assertEqual(self.band('admin')['message'],
                         f'The intel feed has not been downloaded since {_english_day(ended)}.')

    # -- the licence ------------------------------------------------------------------------------------------------------

    def test_the_licence_band_takes_the_feed_band_s_place(self):
        """One band at most. A licence that is not active is why the feed stopped, and its band says so."""
        self.turn_on()
        self.install()
        self.check('applied', ago=timedelta(days=5))
        self.unpaid()
        for role in MANAGERS:
            with self.subTest(role=role):
                self.assertEqual(self.band(role)['kind'], 'licence_not_active')
                client, _ = self.client_for(role)
                html = self.page(client)
                self.assertEqual(html.count('data-status-band='), 1)
                self.assertIsNone(self.feed_html(html))
        with mock.patch.object(client_module, 'failing_feed') as asked:
            self.band('admin')
        asked.assert_not_called()                                   # not even asked while the licence band stands

    def test_without_a_licence_a_402_is_the_feed_band_s_to_say(self):
        """No licence installed and no flag: the licence is not in force, so its band is not drawn; the run that the
        service answered 402 is the feed band's reason."""
        from services.intel_feed_client import FetchFailed
        from utils.errors import N_
        self.turn_on()
        self.check('licence_inactive', ago=timedelta(days=3), reason='payment_required', http_status=402,
                   error=FetchFailed('payment_required', N_('The feed service says the licence is not active; the '
                                                            'intel feed is not downloaded.')))
        band = self.band('admin')
        self.assertEqual(band['kind'], 'feed_failing')
        self.assertEqual(band['detail'], 'The feed service says the licence is not active; the intel feed is not '
                                         'downloaded.')

    def test_a_licence_without_the_intel_feed_right_leaves_the_band_to_quote_the_run(self):
        from services.intel_feed_client import FetchFailed
        from utils.errors import N_
        self.turn_on()
        self.install(LicenceBuilder(rights=['ai_review']))
        self.check('licence_inactive', ago=timedelta(days=3), reason='no_right',
                   error=FetchFailed('no_right', N_('Licence %(licence_id)s does not include the intel feed.'),
                                     licence_id='LIC-2026-0007'))
        band = self.band('admin')
        self.assertEqual((band['kind'], band['status']), ('feed_failing', 'active'))
        self.assertEqual(band['detail'], 'Licence LIC-2026-0007 does not include the intel feed.')

    def test_the_feed_band_comes_before_the_expiry_reminder(self):
        """Both are for managers and both warn; the feed is the more urgent, and it renews the licence when it works."""
        self.turn_on()
        self.install(LicenceBuilder(not_after=_now() + timedelta(days=5)))
        self.check('applied', ago=timedelta(days=4))
        for role in MANAGERS:
            with self.subTest(role=role):
                self.assertEqual(self.band(role)['kind'], 'feed_failing')
                client, _ = self.client_for(role)
                self.assertEqual(self.page(client).count('data-status-band='), 1)
        self.check('up_to_date', ago=timedelta(minutes=5))                # the feed works again
        self.assertEqual(self.band('admin')['kind'], 'licence_expiring')

    # -- what is read, and how ------------------------------------------------------------------------------------------

    def test_only_managers_are_asked_about_the_feed(self):
        self.turn_on()
        self.check('applied', ago=timedelta(days=4))
        with mock.patch.object(client_module, 'failing_feed', wraps=client_module.failing_feed) as asked:
            self.band('user')
            self.band('po')
            asked.assert_not_called()
            self.band('admin')
            self.band('sec_admin')
        self.assertEqual(asked.call_count, 2)

    def test_the_quoted_sentence_is_escaped(self):
        from services.intel_feed_client import FetchFailed
        from utils.errors import N_
        self.turn_on()
        self.check('failed', ago=timedelta(days=3), reason='unexpected',
                   error=FetchFailed('unexpected', N_('<script>alert(1)</script> & more')))
        client, _ = self.client_for('admin')
        html = self.page(client)
        self.assertNotIn('<script>alert(1)', html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt; &amp; more', self.feed_html(html).group(2))

    def test_a_feed_that_cannot_be_read_takes_no_licence_band_down(self):
        """A failure in the feed's part is logged and means no feed band; the licence's own band is still drawn. A
        database error is not swallowed: the context processor rolls the session back."""
        from sqlalchemy.exc import OperationalError
        self.install(LicenceBuilder(not_after=_now() + timedelta(days=5)))
        with mock.patch.object(client_module, 'failing_feed', side_effect=RuntimeError('cache exploded')), \
                self.assertLogs('services.licence_service', level='WARNING') as logs:
            band = self.band('admin')
        self.assertEqual(band['kind'], 'licence_expiring')
        self.assertIn('could not tell whether the intel feed is failing', logs.output[0])
        database_error = OperationalError('SELECT 1', {}, Exception('the database is gone'))
        with mock.patch.object(client_module, 'failing_feed', side_effect=database_error):
            with self.assertRaises(OperationalError):
                self.band('admin')

    def test_the_feed_band_in_turkish(self):
        self.turn_on()
        ended = self.check('applied', ago=timedelta(days=4))
        self.check('failed', ago=timedelta(hours=5), reason='refused', http_status=403, error=self.refused())
        band = self.band('admin', locale='tr')
        self.assertEqual(band['message'], f'İstihbarat beslemesi {format_skeleton("yMMMd", ended, locale="tr")} '
                                          'tarihinden beri indirilmedi.')
        self.assertEqual(band['detail'], 'latest/manifest.json indirilmedi: besleme hizmeti isteği reddetti (HTTP 403).')
        self.assertEqual(band['link_label'], 'İstihbarat beslemesini aç')
        self._clean_feed()
        self._clean_licence()
        self.turn_on(saved_ago=timedelta(days=4))
        self.assertEqual(self.band('admin', locale='tr')['detail'], 'O tarihten beri tamamlanan bir denetim yok.')

    # -- cost -----------------------------------------------------------------------------------------------------------

    def test_a_warm_cache_costs_the_feed_band_no_query(self):
        """No query once warm, whichever way the feed stands: off (almost every installation), failing, healthy, never
        downloaded, and set by the environment with no check to count from."""
        def environment():
            os.environ.update({SWITCH: 'true', ADDRESS: FEED_URL, KEY: FEED_KEY})
        arrangements = (('feed off', lambda: None),
                        ('failing', lambda: (self.turn_on(), self.check('applied', ago=timedelta(days=4)))),
                        ('healthy', lambda: (self.turn_on(), self.check('up_to_date', ago=timedelta(hours=3)))),
                        ('never downloaded', lambda: self.turn_on(saved_ago=timedelta(days=4))),
                        ('environment', environment))
        for label, arrange in arrangements:
            with self.subTest(label):
                self._clean_feed()
                self._clean_licence()
                for key in client_module.FEED_SETTING_KEYS:
                    os.environ.pop(key, None)
                arrange()
                client_module.invalidate_enabled_cache()
                user = self.user('admin')
                with self.app.test_request_context('/'):
                    first = ls.intel_band(user)                      # fills the caches
                    with self.statements() as seen:
                        for _ in range(3):
                            self.assertEqual(ls.intel_band(user), first)
                self.assertEqual(seen, [])
                self.assertEqual(first is not None, label in ('failing', 'never downloaded'))

    def test_a_page_pays_nothing_for_the_feed_band_once_the_cache_is_warm(self):
        """Measured inside a real request, as the licence band's is."""
        self.turn_on()
        self.check('applied', ago=timedelta(days=4))
        real, costs = ls.intel_band, []

        def counted(user, **kwargs):
            with self.statements() as seen:
                band = real(user, **kwargs)
            costs.append(len(seen))
            return band

        client, _ = self.client_for('admin')
        with mock.patch.object(ls, 'intel_band', counted):
            self.assertIsNotNone(self.feed_html(self.page(client)))        # cold: the band read the caches
            self.assertGreater(costs[0], 0)
            del costs[:]
            for _ in range(2):
                self.assertIsNotNone(self.feed_html(self.page(client)))
        self.assertGreaterEqual(len(costs), 2)
        self.assertEqual(set(costs), {0})

    # -- the cached answer follows the settings -----------------------------------------------------------------------------

    def test_the_three_settings_drop_the_cached_answer_when_saved_or_reset(self):
        from services import setting_registry as registry
        self.assertEqual(registry.INTEL_FEED_ENABLED_CACHE_KEYS, (client_module.ENABLED_CACHE_KEY,))
        for key in client_module.FEED_SETTING_KEYS:
            with self.subTest(key):
                self.assertEqual(registry.spec_for(key).invalidates, (client_module.ENABLED_CACHE_KEY,))

    def test_saving_or_resetting_a_setting_changes_the_band_at_once_not_after_the_cache_ends(self):
        self.turn_on()
        self.check('applied', ago=timedelta(days=4))
        self.assertEqual(self.band('admin')['kind'], 'feed_failing')      # warm: the cache says the feed is on
        client, _ = self.client_for('admin')
        form = {'group': FEED_GROUP, SWITCH: 'false', f'original__{SWITCH}': 'true', ADDRESS: FEED_URL,
                f'original__{ADDRESS}': FEED_URL, KEY: ''}
        self.assertEqual(client.post(SAVE, data=form).status_code, 302)
        self.assertIsNone(self.band('admin'))                              # the save dropped it: off, at once
        self._clean_feed()
        os.environ[SWITCH] = 'true'                                        # the environment says on ...
        self.turn_on(switch='0')                                           # ... the database row says off, and wins
        self.assertIsNone(self.band('admin'))                              # warm: off
        self.assertEqual(client.post(RESET, data={'key': SWITCH}).status_code, 302)
        self.assertEqual(self.band('admin')['kind'], 'feed_failing')      # the reset dropped it: on again, at once


# ---------------------------------------------------------------------------
# The AI Review settings page (plan, section 3: "not in the licence")
# ---------------------------------------------------------------------------

class AiReviewPageTestCase(_EffectsCase):

    NOTE = ('AI review is not included in the licence, so no finding is sent for AI review. These settings are kept '
            'and apply once a licence that includes AI review is installed.')

    def note(self, role='admin'):
        client, _ = self.client_for(role)
        html = self.page(client, AI_SETTINGS)
        match = re.search(r'<div class="status-band[^"]*"[^>]*data-status-band="ai_review_not_licensed"[^>]*>(.*?)'
                          r'</div>\s*</div>\s*</div>', html, re.S)
        return match.group(1) if match else None, html

    def test_an_active_licence_without_ai_review_says_so_on_the_page(self):
        self.install(LicenceBuilder(rights=['intel_feed']))
        for role in MANAGERS:
            with self.subTest(role=role):
                note, html = self.note(role)
                self.assertIn(self.NOTE, note)
                self.assertIn(f'href="{LICENCE_LINK}"', note)
                self.assertIsNone(self.band_html(html))      # active: no band

    def test_no_note_otherwise(self):
        self.assertEqual(self.note()[0], None)               # no licence
        self.install()
        self.assertEqual(self.note()[0], None)               # the licence grants AI review
        self._clean_licence()
        self.flag()
        note, html = self.note()
        self.assertIsNone(note)                              # not active: the band says it instead
        self.assertEqual(self.band_html(html).group(1), 'licence_not_active')


if __name__ == '__main__':
    unittest.main()
