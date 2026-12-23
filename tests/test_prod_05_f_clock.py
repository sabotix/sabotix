"""PROD-05-F: a clock moved backwards (services/licence_service.py `note_trusted_time`, `_evaluate`), on PostgreSQL.

The highest time that SIGNED data named is kept in `system_setting` `LICENCE_TRUSTED_TIME`; an installed licence reads as
`invalid` (`clock_rollback`) while the server clock is more than a day behind it. Only while `SECOPS_LICENCE_REQUIRED` is
set: with the flag unset nothing is written and nothing is read.

Checked here:
- the flag unset: no write, no read of the row, a clock far behind changes nothing;
- what feeds it: a licence's `issued_at` when it is installed (in the install's transaction), again when the same licence
  arrives, never the server's own clock (a clock far ahead at install time leaves the row at the licence's time);
- the row only moves up (a later time, an earlier one, a malformed value), and writing it never raises;
- the check: a day's tolerance to the second, a small skew locks nothing, the attack (an expired licence that would be
  running again at the rolled back date) reads `invalid`, an honest clock is not touched, the state carries the time;
- the effects: the gate locks and the licence page names the date, a machine reads a fixed sentence and the state
  `invalid`, `state_text` and the card say it, `refusal_text` has a fixed sentence that is not in the refusal table;
- the state is worked out on every read, so it opens by itself when the clock is right (the row is gone / the clock moves);
- the clock's own last seen time (review M2, user decision 2026-10-14 (b), `INTEL_LICENCE_LAST_SEEN`): a trial with no
  feed cannot be stretched by setting the clock back, the ratchet is capped at the licence's `not_after`, belongs to
  one licence (a newer one starts its own), moves only from the real clock, at most once an hour, never raises.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_service as ls
from tests.intel_feed_support import LicenceBuilder
from tests.prod_05_support import EXPIRED, ORDINARY_PAGE, Prod05Case, now as utc_now

UTC = timezone.utc


def _stamp(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%SZ')


class ClockCase(Prod05Case):

    def clean(self):
        super().clean()
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter_by(key=ls.TRUSTED_TIME_KEY).delete()
        self.db.session.commit()
        ls.invalidate_cache()

    def trusted(self):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, ls.TRUSTED_TIME_KEY)
        return row.value if row is not None else None

    def put_trusted(self, value):
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter_by(key=ls.TRUSTED_TIME_KEY).delete()
        self.db.session.add(SystemSetting(key=ls.TRUSTED_TIME_KEY, value=value, description='test', is_secret=False))
        self.db.session.commit()
        ls.invalidate_cache()

    def builder(self, issued_at=None):
        """A licence issued an hour ago that began long before and ends long after: only the clock check can decide."""
        issued_at = issued_at or (utc_now() - timedelta(hours=1))
        return LicenceBuilder(issued_at=issued_at, not_before=issued_at - timedelta(days=100),
                              not_after=issued_at + timedelta(days=200))

    def status(self, now=None):
        return ls.licence_status(self.db.session, now=now)


class FlagUnsetTestCase(ClockCase):

    def test_nothing_is_written_when_a_licence_is_installed(self):
        builder = self.builder()
        self.install(builder)
        self.assertIsNone(self.trusted())
        self.assertFalse(ls.note_trusted_time(utc_now()))
        self.assertIsNone(self.trusted())

    def test_the_row_is_not_read_and_a_clock_far_behind_changes_nothing(self):
        builder = self.builder()
        self.install(builder)
        self.put_trusted(_stamp(utc_now() + timedelta(days=30)))
        ls.invalidate_cache()
        with mock.patch.object(ls, '_read_trusted_time') as read:
            state = self.status(now=builder.issued_at - timedelta(days=40))
        read.assert_not_called()
        self.assertEqual(state['status'], ls.ACTIVE)
        self.assertNotIn('trusted_time', state)

    def test_the_state_has_the_keys_it_always_had(self):
        self.install(self.builder())
        self.assertEqual(sorted(self.status()), sorted(['status', 'reason', 'since', 'expiring', 'days_left', 'required',
                                                        'in_force', 'licence', 'installed_at', 'installed_source',
                                                        'installed_by']))


class FeedsTheTimeTestCase(ClockCase):

    def setUp(self):
        super().setUp()
        self.flag()

    def test_installing_a_licence_keeps_its_issue_time(self):
        builder = self.builder()
        self.install(builder)
        self.assertEqual(self.trusted(), _stamp(builder.issued_at))

    def test_it_is_in_the_installs_own_transaction(self):
        """A refused install (an older licence) leaves the row as it was: the write rolls back with the install."""
        newer = self.builder()
        self.install(newer)
        older = self.builder(issued_at=newer.issued_at - timedelta(days=3))
        older.licence_id = 'LIC-2026-0001'
        from utils.audit import system_actor
        with self.assertRaises(ls.LicenceRejected) as caught:
            ls.install_licence(older.file(self.licence_signer), source='upload', actor=system_actor('prod05f-tests'))
        self.assertEqual(caught.exception.reason, 'older_licence')
        self.assertEqual(self.trusted(), _stamp(newer.issued_at))

    def test_the_same_licence_again_keeps_it_for_an_installation_that_began_counting_later(self):
        builder = self.builder()
        os.environ.pop(ls.REQUIRED_ENV)
        self.install(builder)                           # installed while the flag was off: no row
        self.assertIsNone(self.trusted())
        self.flag()
        self.assertEqual(self.install(builder).status, ls.UNCHANGED)
        self.assertEqual(self.trusted(), _stamp(builder.issued_at))

    def test_the_servers_own_clock_is_never_the_source(self):
        builder = self.builder()
        far_ahead = utc_now() + timedelta(days=400)
        builder.not_after = far_ahead + timedelta(days=100)
        from utils.audit import system_actor
        ls.install_licence(builder.file(self.licence_signer), source='upload', actor=system_actor('prod05f-tests'),
                           now=far_ahead)
        self.assertEqual(self.trusted(), _stamp(builder.issued_at))

    def test_it_only_moves_up(self):
        base = utc_now().replace(microsecond=0)
        self.assertTrue(ls.note_trusted_time(base))
        self.assertEqual(self.trusted(), _stamp(base))
        self.assertFalse(ls.note_trusted_time(base - timedelta(hours=5)))
        self.assertFalse(ls.note_trusted_time(base))                        # the same time: nothing to move
        self.assertEqual(self.trusted(), _stamp(base))
        self.assertTrue(ls.note_trusted_time(base + timedelta(minutes=1)))
        self.assertEqual(self.trusted(), _stamp(base + timedelta(minutes=1)))

    def test_a_naive_time_is_taken_as_utc_and_anything_else_is_ignored(self):
        base = utc_now().replace(microsecond=0)
        self.assertTrue(ls.note_trusted_time(base.replace(tzinfo=None)))
        self.assertEqual(self.trusted(), _stamp(base))
        for value in (None, '2030-01-01T00:00:00Z', 5):
            with self.subTest(value=value):
                self.assertFalse(ls.note_trusted_time(value))
        self.assertEqual(self.trusted(), _stamp(base))

    def test_a_value_that_is_not_a_time_is_replaced_not_trusted(self):
        for junk in ('', 'soon', '9999-99-99', '2999-01-01T00:00:00+00:00', None):
            with self.subTest(junk=junk):
                self.put_trusted(junk)
                self.assertIsNone(ls._read_trusted_time(self.db.session))
                base = utc_now().replace(microsecond=0)
                self.assertTrue(ls.note_trusted_time(base))
                self.assertEqual(self.trusted(), _stamp(base))

    def test_writing_it_never_raises_and_leaves_the_session_usable(self):
        with mock.patch.object(self.db.session, 'execute', side_effect=RuntimeError('boom')), \
                self.assertLogs('services.licence_service', level='WARNING') as logs:
            self.assertFalse(ls.note_trusted_time(utc_now()))
        self.assertIn('could not record the trusted time', logs.output[0])
        self.assertEqual(self.db.session.execute(text('select 1')).scalar(), 1)
        self.assertIsNone(self.trusted())

    def test_a_write_drops_the_cached_state_at_once(self):
        builder = self.builder()
        self.install(builder)
        self.assertEqual(self.status()['status'], ls.ACTIVE)            # cached
        ls.note_trusted_time(utc_now() + timedelta(days=3))
        state = self.status()
        self.assertEqual((state['status'], state['reason']), (ls.INVALID, 'clock_rollback'))


class CheckTestCase(ClockCase):

    def setUp(self):
        super().setUp()
        self.flag()
        self.builder_ = self.builder()
        self.install(self.builder_)
        self.issued = self.builder_.issued_at

    def test_a_clock_a_day_behind_is_fine_and_one_second_more_is_not(self):
        edge = self.issued - ls.CLOCK_ROLLBACK_TOLERANCE
        self.assertEqual(self.status(now=edge)['status'], ls.ACTIVE)
        state = self.status(now=edge - timedelta(seconds=1))
        self.assertEqual((state['status'], state['reason']), (ls.INVALID, ls.CLOCK_ROLLBACK))

    def test_the_tolerance_is_the_skew_a_licence_may_be_issued_ahead_of_the_clock(self):
        """A licence that installs is never rolled back in the same minute: verify_licence takes `issued_at` up to
        CLOCK_SKEW ahead of the clock, and the check starts only beyond the same distance."""
        self.assertEqual(ls.CLOCK_ROLLBACK_TOLERANCE, ls.CLOCK_SKEW)
        ahead = LicenceBuilder(licence_id='LIC-2026-0099', issued_at=utc_now() + ls.CLOCK_SKEW - timedelta(minutes=1),
                               not_before=utc_now() - timedelta(days=100), not_after=utc_now() + timedelta(days=300))
        self.install(ahead)
        self.assertEqual(self.status()['status'], ls.ACTIVE)

    def test_a_small_skew_locks_nothing(self):
        for hours in (0, 1, 6, 23):
            with self.subTest(hours=hours):
                self.assertEqual(self.status(now=self.issued - timedelta(hours=hours))['status'], ls.ACTIVE)

    def test_the_state_carries_the_time_and_no_other_state_does(self):
        state = self.status(now=self.issued - timedelta(days=5))
        self.assertEqual(state['trusted_time'], self.issued)
        self.assertIsNone(state['since'])
        self.assertNotIn('trusted_time', self.status())

    def test_the_feeds_time_counts_beyond_the_licence(self):
        later = utc_now() + timedelta(hours=10)
        self.assertTrue(ls.note_trusted_time(later))
        self.assertEqual(self.status(now=later - timedelta(hours=23))['status'], ls.ACTIVE)
        state = self.status(now=later - timedelta(hours=25))
        self.assertEqual((state['status'], state['trusted_time']), (ls.INVALID, later.replace(microsecond=0)))

    def test_an_honest_clock_is_untouched_whatever_the_row_holds(self):
        self.put_trusted(_stamp(utc_now() + timedelta(hours=20)))       # within a day ahead: a feed's `created_at`
        self.assertEqual(self.status()['status'], ls.ACTIVE)

    def test_the_attack_an_expired_licence_does_not_run_again_at_a_rolled_back_date(self):
        self.clean()
        self.store(LicenceBuilder(**EXPIRED))
        rolled_back = datetime(2025, 6, 1, tzinfo=UTC)                  # inside the stored licence's dates
        self.assertEqual(self.status(now=rolled_back)['status'], ls.ACTIVE)         # nothing signed is newer yet
        self.assertEqual(self.status()['status'], ls.EXPIRED)                       # the honest clock
        ls.note_trusted_time(utc_now())                                 # a verified feed package arrives
        state = self.status(now=rolled_back)
        self.assertEqual((state['status'], state['reason']), (ls.INVALID, ls.CLOCK_ROLLBACK))
        self.assertEqual(self.status()['status'], ls.EXPIRED)                       # the honest clock still says why

    def test_not_installed_has_nothing_to_roll_back(self):
        self.clean()
        ls.note_trusted_time(utc_now() + timedelta(days=3))
        self.assertEqual(self.status()['status'], ls.NOT_INSTALLED)

    def test_it_comes_before_the_date_rows_and_after_a_licence_that_does_not_verify(self):
        self.clean()
        from tests.intel_feed_support import FeedSigner
        self.store(LicenceBuilder(), signer=FeedSigner())               # a key this version does not trust
        ls.note_trusted_time(utc_now() + timedelta(days=3))
        state = self.status()
        self.assertEqual((state['status'], state['reason']), (ls.INVALID, 'unknown_key'))

    def test_it_opens_by_itself_when_the_clock_is_right(self):
        ls.note_trusted_time(utc_now() + timedelta(days=3))
        self.assertEqual(self.status()['reason'], ls.CLOCK_ROLLBACK)
        self.assertEqual(self.status(now=utc_now() + timedelta(days=3))['status'], ls.ACTIVE)


class LastSeenTestCase(ClockCase):
    """Review M2: the server clock's own last seen time is a second floor, capped at the licence's `not_after`."""

    def setUp(self):
        super().setUp()
        self.flag()
        self.real = utc_now().replace(microsecond=0)
        self.trial = LicenceBuilder(kind='trial', issued_at=self.real - timedelta(hours=1),
                                    not_before=self.real - timedelta(days=1), not_after=self.real + timedelta(days=14))
        self.install(self.trial)

    def clean(self):
        super().clean()
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter_by(key=ls.LAST_SEEN_KEY).delete()
        self.db.session.commit()
        ls.invalidate_cache()

    def at(self, moment):
        """`licence_status` with the server clock at `moment`."""
        with mock.patch.object(ls, '_wall_clock', return_value=moment):
            return ls.licence_status(self.db.session)

    def last_seen(self):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, ls.LAST_SEEN_KEY)
        return row.value if row is not None else None

    def owner(self, builder):
        return f'{builder.licence_id} {_stamp(builder.issued_at)}'

    def test_a_no_feed_trial_cannot_be_stretched_by_setting_the_clock_back(self):
        """The scenario of the review: 13 days in, the clock is set back to the second day. Nothing signed is newer than
        the licence's `issued_at`, so only the clock's own memory catches it."""
        day_13 = self.real + timedelta(days=13)
        self.assertEqual(self.at(day_13)['status'], ls.ACTIVE)
        self.assertEqual(self.last_seen(), f'{_stamp(day_13)} {self.owner(self.trial)}')
        state = self.at(self.real + timedelta(days=1))
        self.assertEqual((state['status'], state['reason']), (ls.INVALID, ls.CLOCK_ROLLBACK))
        self.assertEqual(state['trusted_time'], day_13)
        self.assertEqual(self.trusted(), _stamp(self.trial.issued_at))       # the signed floor is untouched
        with mock.patch.object(ls, '_wall_clock', return_value=self.real + timedelta(days=1)):
            response = self.client_for('admin').get(ORDINARY_PAGE)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/licence/', response.headers['Location'])

    def test_a_day_of_tolerance_to_the_second(self):
        seen = self.real + timedelta(days=5)
        self.at(seen)
        self.assertEqual(self.at(seen - ls.CLOCK_ROLLBACK_TOLERANCE)['status'], ls.ACTIVE)
        state = self.at(seen - ls.CLOCK_ROLLBACK_TOLERANCE - timedelta(seconds=1))
        self.assertEqual((state['status'], state['reason']), (ls.INVALID, ls.CLOCK_ROLLBACK))
        self.assertEqual(self.last_seen(), f'{_stamp(seen)} {self.owner(self.trial)}')   # never moved down

    def test_the_ratchet_is_capped_at_not_after(self):
        """A clock that ran far ahead remembers no more than the licence's end: the licence reads `expired` meanwhile,
        and once the clock is right again it is locked only until a newer licence is installed."""
        state = self.at(self.trial.not_after + timedelta(days=300))
        self.assertEqual(state['status'], ls.EXPIRED)
        self.assertEqual(self.last_seen(), f'{_stamp(self.trial.not_after)} {self.owner(self.trial)}')
        self.assertEqual(self.at(self.trial.not_after - timedelta(hours=23))['status'], ls.ACTIVE)
        state = self.at(self.real)
        self.assertEqual((state['status'], state['trusted_time']), (ls.INVALID, self.trial.not_after))

        newer = LicenceBuilder(licence_id='LIC-2026-0008', issued_at=self.real,
                               not_before=self.real - timedelta(days=1), not_after=self.real + timedelta(days=365))
        self.install(newer)
        self.assertEqual(self.at(self.real)['status'], ls.ACTIVE)            # the old licence's ratchet is not its own
        self.assertEqual(self.last_seen(), f'{_stamp(self.real)} {self.owner(newer)}')

    def test_only_the_real_clock_moves_it(self):
        state = ls.licence_status(self.db.session, now=self.real + timedelta(days=10))
        self.assertEqual(state['status'], ls.ACTIVE)
        self.assertIsNone(self.last_seen())
        self.assertEqual(ls.licence_status(self.db.session, now=self.real + timedelta(days=2))['status'], ls.ACTIVE)

    def test_it_is_written_at_most_once_an_hour(self):
        self.at(self.real)
        first = self.last_seen()
        self.assertEqual(first, f'{_stamp(self.real)} {self.owner(self.trial)}')
        self.at(self.real + ls.LAST_SEEN_STEP - timedelta(seconds=1))
        self.assertEqual(self.last_seen(), first)
        self.at(self.real + ls.LAST_SEEN_STEP)
        self.assertEqual(self.last_seen(), f'{_stamp(self.real + ls.LAST_SEEN_STEP)} {self.owner(self.trial)}')

    def test_another_licences_row_or_a_malformed_one_is_replaced_not_trusted(self):
        from models import SystemSetting
        for junk in (f'{_stamp(self.real + timedelta(days=9))} LIC-2026-0001 {_stamp(self.real)}',
                     'soon', f'{_stamp(self.real + timedelta(days=9))}'):
            with self.subTest(junk=junk):
                self.db.session.query(SystemSetting).filter_by(key=ls.LAST_SEEN_KEY).delete()
                self.db.session.add(SystemSetting(key=ls.LAST_SEEN_KEY, value=junk, description='test',
                                                  is_secret=False))
                self.db.session.commit()
                ls.invalidate_cache()
                self.assertEqual(self.at(self.real)['status'], ls.ACTIVE)
                self.assertEqual(self.last_seen(), f'{_stamp(self.real)} {self.owner(self.trial)}')

    def test_a_licence_that_does_not_verify_has_no_ratchet(self):
        self.clean()
        from tests.intel_feed_support import FeedSigner
        self.store(LicenceBuilder(), signer=FeedSigner())
        self.assertEqual(self.at(self.real)['reason'], 'unknown_key')
        self.assertIsNone(self.last_seen())

    def test_the_flag_unset_writes_and_reads_nothing(self):
        os.environ.pop(ls.REQUIRED_ENV)
        ls.invalidate_cache()
        with mock.patch.object(ls, '_read_last_seen') as read:
            self.assertEqual(self.at(self.real + timedelta(days=13))['status'], ls.ACTIVE)
            self.assertEqual(self.at(self.real)['status'], ls.ACTIVE)
        read.assert_not_called()
        self.assertIsNone(self.last_seen())

    def test_a_failed_write_never_raises_leaves_the_session_alone_and_waits(self):
        from models import SystemSetting
        self.db.session.add(SystemSetting(key='PROD05_PENDING', value='x', description='test', is_secret=False))
        with mock.patch.object(ls, '_NOTE_LAST_SEEN_SQL', 'SELECT no_such_column FROM system_setting'):
            with self.assertLogs('services.licence_service', level='WARNING') as logs:
                self.assertEqual(self.at(self.real)['status'], ls.ACTIVE)
            self.assertIn('could not record the last seen time', logs.output[0])
            with self.assertNoLogs('services.licence_service', level='WARNING'):
                self.assertEqual(self.at(self.real + timedelta(hours=2))['status'], ls.ACTIVE)
        self.assertIsNotNone(self.db.session.get(SystemSetting, 'PROD05_PENDING'))     # the caller's pending work
        self.db.session.rollback()
        self.assertIsNone(self.last_seen())


class EffectsTestCase(ClockCase):

    def setUp(self):
        super().setUp()
        self.flag()
        self.install(self.builder())
        self.future = utc_now() + timedelta(days=3)
        ls.note_trusted_time(self.future)

    def test_the_sentences(self):
        from flask_babel import force_locale
        state = self.status()
        with self.app.test_request_context(), force_locale('en'):
            text = ls.state_text(state)
            self.assertIn('clock', text)
            self.assertIn(str(self.future.year), text)
            self.assertNotIn('no longer verifies', text)
            self.assertEqual(ls.refusal_text(ls.CLOCK_ROLLBACK), str(ls.STATE_REASON_TEXTS[ls.CLOCK_ROLLBACK]))
            self.assertNotEqual(ls.refusal_text(ls.CLOCK_ROLLBACK), ls.refusal_text('something new'))
        self.assertNotIn(ls.CLOCK_ROLLBACK, ls.REFUSAL_TEXTS)

    def test_the_card_says_it(self):
        from flask_babel import force_locale
        from services import intel_feed_card_service as card
        with self.app.test_request_context(), force_locale('en'):
            text = card.licence_sentence(self.status())
        self.assertIn("server's clock", text)
        self.assertNotIn('no longer verifies', text)

    def test_the_installation_is_locked_and_the_page_names_the_date(self):
        admin = self.client_for('admin')
        response = admin.get(ORDINARY_PAGE, follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/licence/', response.headers['Location'])
        page = admin.get('/licence/')
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn("The server&#39;s clock is wrong", html)
        self.assertIn(str(self.future.year), html)
        self.assertNotIn('The installed licence is not valid', html)

    def test_other_roles_read_the_plain_note_and_never_the_date(self):
        user = self.client_for('user')
        response = user.get('/licence/')
        self.assertEqual(response.status_code, 403)
        self.assertNotIn(str(self.future.year), response.get_data(as_text=True))

    def test_a_machine_reads_a_fixed_sentence_and_the_state(self):
        response = self.anonymous().get('/api/v3/openapi.json')
        self.assertEqual(response.status_code, 403)
        body = response.get_json()
        self.assertEqual((body['error'], body['reason']), ('licence_not_valid', 'invalid'))
        self.assertIn("server's clock", body['message'])
        self.assertEqual(sorted(body), ['error', 'message', 'reason'])

    def test_it_opens_again_when_the_clock_is_right(self):
        from models import SystemSetting
        admin = self.client_for('admin')
        self.assertEqual(admin.get(ORDINARY_PAGE).status_code, 302)
        self.db.session.query(SystemSetting).filter_by(key=ls.TRUSTED_TIME_KEY).delete()
        self.db.session.commit()
        ls.invalidate_cache()
        self.assertEqual(self.status()['status'], ls.ACTIVE)
        self.assertNotEqual(admin.get(ORDINARY_PAGE).status_code, 302)


if __name__ == '__main__':
    unittest.main()
