"""INT-03 part 5: the scheduled run as the first step of the nightly threat intel chain, "Check now", and the direct
downloads stepping aside while the feed is on (K9). Plan: internal plan INT-03, sections 6 and 9;
OPS-02 R16 (the download is the chain's first step, not a separate cron).

Checked here, against the local feed service (tests/intel_feed_http_support.FeedServer) and PostgreSQL:
- the scheduled run: with INTEL_FEED_ENABLED off, no claim, no row and no Job Health run; one claim a day across
  workers; the whole run under `job_run('intel_feed_fetch')` (read from the code), with the outcome of each kind of
  run (applied, up to date, failed with the row's text, stopped by the licence, a busy lock, a switch on without an
  address);
- the chain: the feed download is its first step, before EPSS/KEV and the advisories, and its time is the chain's;
- "Check now": `run_manual_check` records the person and takes no daily claim; the route needs a security admin,
  refuses while the download is off or unconfigured and while a run holds the lock, and otherwise starts a daemon
  thread named intel-feed-check that records the check under `job_run('intel_feed_check')`;
- K9: while the feed is on, the EPSS/KEV step and the advisory download step take their claims, record a skipped
  run and fetch nothing; the advisory sweeps still run alone; with the feed off the steps run as before;
  `feed_enabled` needs the switch, the address and the key.

Every key is made by the test (tests/intel_feed_support.py).
"""
import ast
import os
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_client as client_module
from services import intel_chain_service as chain
from services.intel_feed_client import (CHECK_JOB_NAME, CHECK_THREAD_NAME, FETCH_CLAIM_NAME, FETCH_JOB_NAME,
                                        feed_enabled, run_manual_check, run_scheduled_fetch)
from tests.test_int_03_fetch import _FetchCase, _delta, _snapshot

ROOT = Path(__file__).resolve().parent.parent
CHECK_URL = '/config/vuln-intel/feed/check'
#: The daily claims the chain's first three steps take.
CLAIMS = (FETCH_CLAIM_NAME, 'vuln_intel_fetch_job', 'advisory_intel_fetch_job')
DIRECT = ('VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED')


class _JobCase(_FetchCase):
    """_FetchCase (the server, the keys, the address and the key set, every limit shrunk), plus: no Job Health runs,
    no daily claims of the chain's steps, the switches unset, and the "Check now" thread joined before teardown."""

    def setUp(self):
        super().setUp()
        self.app.config['WTF_CSRF_ENABLED'] = False
        os.environ.pop('INTEL_FEED_ENABLED', None)
        for key in DIRECT:
            os.environ.pop(key, None)
        self._clean_jobs()

    def tearDown(self):
        self.join_check()
        self._clean_jobs()
        super().tearDown()

    def _clean_jobs(self):
        from models import ScheduledJobClaim, ScheduledJobRun, SystemSetting
        self.db.session.rollback()
        self.db.session.query(ScheduledJobRun).delete()
        self.db.session.query(ScheduledJobClaim).filter(ScheduledJobClaim.job_name.in_(CLAIMS)).delete(
            synchronize_session=False)
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(('INTEL_FEED_ENABLED',) + DIRECT)).delete(
            synchronize_session=False)
        self.db.session.commit()

    # -- helpers ----------------------------------------------------------------------------------------------------

    def switch(self, on=True):
        self.settings('INTEL_FEED_ENABLED', 'true' if on else 'false')

    def job_runs(self, name):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return (self.db.session.query(ScheduledJobRun).filter_by(job_name=name)
                .order_by(ScheduledJobRun.id).all())

    def claim(self, name=FETCH_CLAIM_NAME):
        from models import ScheduledJobClaim
        self.db.session.expire_all()
        return self.db.session.get(ScheduledJobClaim, name)

    def check_threads(self):
        return [thread for thread in threading.enumerate() if thread.name == CHECK_THREAD_NAME]

    def join_check(self):
        for thread in self.check_threads():
            thread.join(30)
            self.assertFalse(thread.is_alive(), 'the check thread did not end')

    def user(self, role):
        from models import User
        uid = f'int03j-{role}'
        user = self.db.session.get(User, uid)
        if user is None:
            user = User(id=uid, name=f'Job {role}', email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        return user

    def client_for(self, role):
        user = self.user(role)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True
        return client

    @staticmethod
    def flashes(client):
        with client.session_transaction() as sess:
            return [tuple(item) for item in sess.pop('_flashes', [])]

    def hold_download_lock(self):
        """A connection of its own holding the download lock; `release()` lets it go."""
        from sqlalchemy import text
        other = self.db.engine.connect()
        other.execute(text('SELECT pg_advisory_lock(hashtext(current_schema() || :key))'),
                      {'key': ':' + client_module.FETCH_LOCK_NAME})
        held = [True]

        def release():
            if held:
                held.clear()
                other.execute(text('SELECT pg_advisory_unlock_all()'))
                other.commit()
                other.close()
        self.addCleanup(release)
        return release


# ---------------------------------------------------------------------------
# The scheduled run (section 6)
# ---------------------------------------------------------------------------

class ScheduledRunTestCase(_JobCase):

    def test_with_the_switch_off_nothing_is_claimed_or_recorded(self):
        self.publish(_snapshot(1))
        for stored in (None, False):
            with self.subTest(stored=stored):
                if stored is not None:
                    self.switch(stored)
                self.assertIsNone(run_scheduled_fetch(self.app))
                self.assertIsNone(self.claim())
                self.assertEqual((self.rows(), self.job_runs(FETCH_JOB_NAME), self.server.paths()), ([], [], []))

    def test_one_run_a_day_across_every_worker(self):
        from services.job_claim_service import utc_today
        self.switch()
        self.publish(_snapshot(1))
        result = run_scheduled_fetch(self.app)
        self.assertRun(result, 'applied')
        self.assertEqual(self.claim().last_run_date, utc_today())
        self.assertIsNone(run_scheduled_fetch(self.app), 'a second scheduler the same day runs nothing')
        self.assertEqual(len(self.rows()), 1)
        (run,) = self.job_runs(FETCH_JOB_NAME)
        self.assertEqual((run.status, run.items_processed, run.error), ('success', 1, None))
        self.assertEqual(self.rows()[0].trigger, 'schedule')

    def test_the_outcome_of_each_kind_of_run_reaches_job_health(self):
        self.switch()
        # Two packages, both applied: processed 2. Then up to date: a success that did nothing.
        snapshot, delta = _snapshot(1), _delta(2, base=1)
        self.publish(snapshot, latest=False)
        self.publish(delta)
        self.assertRun(run_scheduled_fetch(self.app), 'applied')
        (run,) = self.job_runs(FETCH_JOB_NAME)
        self.assertEqual((run.status, run.items_processed), ('success', 2))
        self._clean_jobs()
        self.switch()
        self.assertRun(run_scheduled_fetch(self.app), 'up_to_date')
        (run,) = self.job_runs(FETCH_JOB_NAME)
        self.assertEqual((run.status, run.items_processed, run.error), ('success', 0, None))

    def test_a_failed_run_is_a_failed_job_with_the_rows_text_and_raises_nothing(self):
        self.switch()
        self.settings('INTEL_FEED_LICENCE_KEY', 'sfk_not-the-servers-key')
        self.publish(_snapshot(1))
        result = run_scheduled_fetch(self.app)
        row = self.assertRun(result, 'failed', 'key_rejected')
        (run,) = self.job_runs(FETCH_JOB_NAME)
        self.assertEqual(run.status, 'failed')
        self.assertEqual(run.error, row.error)
        self.assertEqual(run.error, 'licence was not downloaded: the feed service did not accept the licence key '
                                    '(HTTP 401).')
        self.assertNotIn('sfk_', run.error)

    def test_a_run_the_licence_stopped_is_a_success_that_skipped(self):
        """Section 3: not a fault; the band and the card explain."""
        self.switch()
        self.install()
        self.publish(_snapshot(1))
        self.server.licence_inactive(times=1)
        self.assertRun(run_scheduled_fetch(self.app), 'licence_inactive', 'payment_required')
        (run,) = self.job_runs(FETCH_JOB_NAME)
        self.assertEqual((run.status, run.error), ('success', None))

    def test_a_busy_download_lock_is_a_skipped_success_and_the_day_is_spent(self):
        """K19 = A: no second try the same day; the next morning's delta, or "Check now", closes it."""
        self.switch()
        self.publish(_snapshot(1))
        release = self.hold_download_lock()
        result = run_scheduled_fetch(self.app)
        release()
        self.assertEqual((result.status, result.reason, result.row_id), ('skipped', 'busy', None))
        (run,) = self.job_runs(FETCH_JOB_NAME)
        self.assertEqual((run.status, run.error), ('success', None))
        self.assertIsNotNone(self.claim())
        self.assertIsNone(run_scheduled_fetch(self.app))

    def test_the_switch_on_without_an_address_records_why_nothing_is_downloaded(self):
        self.switch()
        self.settings('INTEL_FEED_URL', None)
        result = run_scheduled_fetch(self.app)
        self.assertRun(result, 'failed', 'not_configured')
        (run,) = self.job_runs(FETCH_JOB_NAME)
        self.assertEqual(run.status, 'failed')
        self.assertEqual(self.server.paths(), [])

    def test_the_download_is_the_chains_first_step_and_takes_the_chains_time(self):
        """OPS-02 R16 and the plan's note on K16: the feed runs before the sweeps, No-Fix and the automatic risk
        acceptance rules that read its data; its time is the timetable's, not a second cron."""
        from services import schedule
        self.assertEqual(chain.INTEL_CHAIN_STEPS[:3], ('intel_feed_fetch', 'vuln_intel_fetch', 'advisory_intel_fetch'))
        self.assertEqual(schedule.TIMETABLE['intel_chain_job'].runs[0], FETCH_JOB_NAME)
        self.assertNotIn('intel_feed_fetch_job', schedule.TIMETABLE)
        self.assertEqual(schedule.clock('intel_chain_job'), '05:15')
        with mock.patch('services.intel_feed_client.run_scheduled_fetch') as run:
            chain.run_intel_feed_fetch(self.app)
        run.assert_called_once_with(self.app)

    def test_job_run_wraps_the_whole_run_under_one_constant_each(self):
        """The scheduler rule: the `with job_run(...)` block encloses the run, in both callers; each name is a
        module-level constant, as the Job Health registry test reads them."""
        tree = ast.parse((ROOT / 'services' / 'intel_feed_client.py').read_text(encoding='utf-8'))
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        for function, constant in (('run_scheduled_fetch', 'FETCH_JOB_NAME'), ('run_manual_check', 'CHECK_JOB_NAME')):
            with self.subTest(function):
                node = functions[function]
                blocks = [with_ for with_ in ast.walk(node) if isinstance(with_, ast.With)
                          and any(isinstance(item.context_expr, ast.Call)
                                  and getattr(item.context_expr.func, 'id', None) == 'job_run'
                                  and isinstance(item.context_expr.args[0], ast.Name)
                                  and item.context_expr.args[0].id == constant for item in with_.items)]
                self.assertEqual(len(blocks), 1)
                inside = {call.func.id for statement in blocks[0].body for call in ast.walk(statement)
                          if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)}
                self.assertIn('_run_fetch', inside)
                outside = [call for call in ast.walk(node) if isinstance(call, ast.Call)
                           and getattr(call.func, 'id', None) == '_run_fetch'
                           and not any(call is inner for statement in blocks[0].body for inner in ast.walk(statement))]
                self.assertEqual(outside, [], 'a _run_fetch call outside the job_run block')


# ---------------------------------------------------------------------------
# "Check now" (section 6)
# ---------------------------------------------------------------------------

class ManualCheckTestCase(_JobCase):

    def test_run_manual_check_records_the_person_and_takes_no_daily_claim(self):
        app_user = self.app_user()
        self.publish(_snapshot(1))
        result = run_manual_check(self.app, actor=self.admin(), requested_by_id=app_user.id)
        row = self.assertRun(result, 'applied')
        self.assertEqual((row.trigger, row.requested_by_id), ('manual', app_user.id))
        (run,) = self.job_runs(CHECK_JOB_NAME)
        self.assertEqual((run.status, run.items_processed), ('success', 1))
        self.assertEqual(self.job_runs(FETCH_JOB_NAME), [])
        self.assertIsNone(self.claim(), 'the scheduled run still runs today')
        [audit] = self.audits('intel_feed_applied')
        self.assertEqual(audit.user_name, 'Fetch Admin')

    def test_a_failed_manual_check_is_a_failed_job_and_returns_the_result(self):
        self.settings('INTEL_FEED_LICENCE_KEY', 'sfk_not-the-servers-key')
        self.publish(_snapshot(1))
        result = run_manual_check(self.app, actor=self.admin())
        self.assertRun(result, 'failed', 'key_rejected')
        (run,) = self.job_runs(CHECK_JOB_NAME)
        self.assertEqual((run.status, run.error), ('failed', str(result.error)))

    def test_the_route_needs_a_security_admin(self):
        self.switch()
        response = self.client_for('user').post(CHECK_URL)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('/config/vuln-intel', response.headers['Location'])
        self.assertEqual((self.check_threads(), self.rows(), self.job_runs(CHECK_JOB_NAME)), ([], [], []))

    def test_the_route_refuses_while_the_download_is_off_or_unconfigured(self):
        for switch, address in ((False, self.server.url), (True, None)):
            with self.subTest(switch=switch, address=address):
                self.switch(switch)
                self.settings('INTEL_FEED_URL', address)
                client = self.client_for('admin')
                response = client.post(CHECK_URL)
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-feed'))
                [(category, message)] = self.flashes(client)
                self.assertEqual(category, 'warning')
                self.assertIn('Turn on the download and set the feed service address and the licence key', message)
                self.assertEqual((self.check_threads(), self.rows()), ([], []))

    def test_the_route_refuses_while_a_run_holds_the_download_lock(self):
        self.switch()
        self.publish(_snapshot(1))
        release = self.hold_download_lock()
        client = self.client_for('admin')
        response = client.post(CHECK_URL)
        release()
        self.assertEqual(response.status_code, 302)
        [(category, message)] = self.flashes(client)
        self.assertEqual(category, 'warning')
        self.assertIn('already running', message)
        self.assertEqual((self.check_threads(), self.rows(), self.server.paths()), ([], [], []))

    def test_the_route_starts_the_check_in_a_thread_that_records_it(self):
        from models.native import NativeAppUser, NativeIntelFeedFetch
        self.publish(_snapshot(1))
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                # Back to a fresh installation: no applied package, no runs, no audit rows, the switch on.
                self._clean()
                self.db.session.query(NativeIntelFeedFetch).delete()
                self.db.session.commit()
                self._clean_jobs()
                self.switch()
                client = self.client_for(role)
                response = client.post(CHECK_URL)
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.headers['Location'].endswith('/config/vuln-intel#intel-feed'))
                [(category, message)] = self.flashes(client)
                self.assertEqual(category, 'info')
                self.assertIn('The intel feed check has started', message)
                self.join_check()
                (row,) = self.rows()
                app_user = self.db.session.query(NativeAppUser).filter_by(email=f'int03j-{role}@example.com').first()
                self.assertIsNotNone(app_user)
                self.assertEqual((row.trigger, row.requested_by_id), ('manual', app_user.id))
                (run,) = self.job_runs(CHECK_JOB_NAME)
                self.assertEqual(run.status, 'success')
                self.assertIsNone(self.claim())
                [audit] = self.audits('intel_feed_applied')
                self.assertEqual(audit.user_id, f'int03j-{role}')

    def test_the_card_offers_the_button_and_says_when_it_cannot(self):
        from services.schedule import clock
        client = self.client_for('admin')
        page = client.get('/config/vuln-intel').get_data(as_text=True)
        self.assertIn('data-intel-feed-check', page)
        self.assertIn('Turn on the download and set the feed service address and the licence key to check now.', page)
        self.assertIn(f'the package is fetched every day at {clock("intel_chain_job")}', page)
        self.assertNotIn('is not part of this version yet', page)
        self.switch()
        page = client.get('/config/vuln-intel').get_data(as_text=True)
        self.assertIn('Asks the feed service for the licence and the newest package now', page)
        self.assertIn(f'Download the intel feed daily ({clock("intel_chain_job")})', page)


# ---------------------------------------------------------------------------
# K9: the direct downloads step aside while the feed is on (section 9)
# ---------------------------------------------------------------------------

class DirectDownloadsTestCase(_JobCase):

    def test_feed_enabled_needs_the_switch_the_address_and_the_key(self):
        settings = self.app.config['SETTINGS_SERVICE']
        self.assertFalse(feed_enabled(settings))
        self.switch()
        self.assertTrue(feed_enabled(settings))
        self.settings('INTEL_FEED_URL', None)
        self.assertFalse(feed_enabled(settings))
        self.settings('INTEL_FEED_URL', self.server.url)
        self.settings('INTEL_FEED_LICENCE_KEY', None)
        self.assertFalse(feed_enabled(settings))
        self.assertFalse(feed_enabled())

    def _epss_kev(self):
        return (mock.patch('services.vuln_intel_service.fetch_and_ingest_epss'),
                mock.patch('services.vuln_intel_service.fetch_and_ingest_kev'))

    def test_the_epss_kev_step_skips_with_a_recorded_run_while_the_feed_is_on(self):
        from services.job_claim_service import utc_today
        self.settings('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        self.switch()
        epss, kev = self._epss_kev()
        with epss as fetch_epss, kev as fetch_kev, self.assertLogs(chain.logger, level='INFO') as logs:
            chain.run_vuln_intel_fetch(self.app)
            chain.run_vuln_intel_fetch(self.app)      # a second scheduler the same day: the claim is taken
        fetch_epss.assert_not_called()
        fetch_kev.assert_not_called()
        self.assertTrue(any('skipped: the intel feed is on' in record.getMessage() for record in logs.records))
        (run,) = self.job_runs('vuln_intel_fetch')
        self.assertEqual((run.status, run.error), ('success', None))
        self.assertEqual(self.claim('vuln_intel_fetch_job').last_run_date, utc_today())
        self.assertEqual(self.server.paths(), [])

    def test_with_the_feed_off_the_epss_kev_step_runs_as_before(self):
        self.settings('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        epss, kev = self._epss_kev()
        with epss as fetch_epss, kev as fetch_kev:
            chain.run_vuln_intel_fetch(self.app)
        fetch_epss.assert_called_once()
        fetch_kev.assert_called_once()
        (run,) = self.job_runs('vuln_intel_fetch')
        self.assertEqual(run.status, 'success')

    def test_the_advisory_step_skips_the_download_and_runs_the_sweeps_alone(self):
        """R4 still holds while the feed is on: the sweeps run over the data the feed applied this morning; a sweep
        the feed's apply already ran finds its claim taken there."""
        self.settings('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'true')
        self.switch()
        with mock.patch('services.vuln_intel_service.fetch_and_ingest_advisories') as download:
            chain.run_advisory_intel_fetch(self.app)
            chain.run_advisory_intel_fetch(self.app)
        download.assert_not_called()
        self.assertEqual((self.verdict_sweep.call_count, self.content_sweep.call_count), (1, 1))
        (run,) = self.job_runs('advisory_intel_fetch')
        self.assertEqual((run.status, run.error), ('success', None))
        self.assertIsNotNone(self.claim('advisory_intel_fetch_job'))

    def test_with_the_feed_off_the_advisory_step_downloads(self):
        self.settings('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'true')
        with mock.patch('services.vuln_intel_service.fetch_and_ingest_advisories',
                        return_value={'processed': 2}) as download:
            chain.run_advisory_intel_fetch(self.app)
        download.assert_called_once()
        self.assertEqual((self.verdict_sweep.call_count, self.content_sweep.call_count), (1, 1))

    def test_the_switches_say_the_feed_takes_their_place(self):
        from services import setting_registry as registry
        for key in DIRECT:
            with self.subTest(key):
                self.assertIn('while the intel feed is on', str(registry.spec_for(key).help))
        self.assertIn('EPSS, KEV and OSV downloads are skipped', str(registry.spec_for('INTEL_FEED_ENABLED').help))


if __name__ == '__main__':
    unittest.main()
