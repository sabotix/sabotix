"""RUNNER-01 part 1.5b: the runner summary on Job Health (`/config/job-health`, plan 5.3 and part 1.5).

Run with `vm_pytest.sh --guard-lite <wt> runner01-p15c tests/test_runner_01_job_health_summary.py -q -n 2`.

- `direct` mode: no card, and no statement reads `scan_runner` or counts jobs for runners (the page's only extra cost is
  the one read of `MANUAL_SCAN_DISPATCH_MODE`); this page has no query-budget test of its own;
- `runner` mode: the card counts runners by status (online, offline, stale, never contacted, paused; a deleted runner
  not at all), the jobs in runners' hands, and the scans waiting for a runner (queued, or failed with an attempt left,
  and not being cancelled); one SELECT on `scan_runner` and one aggregate on `manual_scan_job`, however many rows;
- who sees what: `admin` and `sec_admin` open the page and see the counts, only `admin` gets the link to the Runners
  page, no runner name is on the card, any other role is sent away;
- a card that cannot be read leaves the rest of the page.
"""
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from models import db  # noqa: E402
from models.manual_scan import ManualScanJob, ScanRunner  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import scan_runner_registry as registry  # noqa: E402
from tests import sql_counter  # noqa: E402
from tests.manual_scan_test_utils import ManualScanTestBase  # noqa: E402
from utils.audit import system_actor  # noqa: E402

PAGE = '/config/job-health'
SECRET_NAME = 'zz-private-runner-name'


class JobHealthRunnerSummaryTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        for uid, role in (('jh-admin', 'admin'), ('jh-secadmin', 'sec_admin'), ('jh-user', 'user'),
                          ('jh-manager', 'manager')):
            self.make_user(uid, role)

    # -- seeding ---------------------------------------------------------------------------------------------------

    def runner(self, name, *, contact=None, paused=False, deleted=False):
        runner, _raw = registry.create_runner(name=name, actor=system_actor('test'))
        runner.last_contact_at = contact
        runner.paused = paused
        runner.deleted_at = datetime.now(timezone.utc).replace(tzinfo=None) if deleted else None
        db.session.commit()
        return runner.id

    def job(self, status, *, runner_id=None, attempt=1, max_attempts=2, cancel=False):
        db.session.add(ManualScanJob(
            environment_id=self.environment.id, project_id=self.project.id, status=status, ref='main',
            commit_sha='a' * 40, runner_id=runner_id, attempt=attempt, max_attempts=max_attempts,
            cancel_requested_at=datetime.now(timezone.utc).replace(tzinfo=None) if cancel else None))
        db.session.commit()

    def seed(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        online = self.runner(SECRET_NAME, contact=now - timedelta(seconds=5))
        self.runner('offline-one', contact=now - timedelta(hours=1))
        self.runner('stale-one', contact=now - timedelta(days=30))
        self.runner('never-one')
        self.runner('paused-one', contact=now - timedelta(seconds=5), paused=True)
        self.runner('deleted-one', contact=now - timedelta(seconds=5), deleted=True)
        # In runners' hands: running and importing count, a finished job does not, a direct job (no runner) does not.
        self.job(ms.RUNNING, runner_id=online)
        self.job(ms.IMPORTING, runner_id=online)
        self.job(ms.SUCCEEDED, runner_id=online)
        self.job(ms.RUNNING)
        # Waiting: queued, and failed with an attempt left; not a failed job without one, not a cancelled request.
        self.job(ms.QUEUED)
        self.job(ms.QUEUED)
        self.job(ms.FAILED, attempt=1, max_attempts=2)
        self.job(ms.FAILED, attempt=2, max_attempts=2)
        self.job(ms.QUEUED, cancel=True)
        return online

    def page(self, uid='jh-admin'):
        self.login(uid)
        return self.client.get(PAGE)

    @staticmethod
    def counts(html):
        return {key: int(num) for key, num in
                re.findall(r'data-runner-count="([a-z ]+)"><span>[^<]*</span> <strong>(\d+)</strong>', html)}

    def use_runner_mode(self):
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='runner')

    # -- the modes --------------------------------------------------------------------------------------------------

    def test_direct_mode_shows_no_card_and_reads_no_runner_table(self):
        self.seed()
        self.page()                                                      # warm what is cached across requests
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
            response = self.page()
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('data-runner-summary', html)
        self.assertNotIn(SECRET_NAME, html)
        self.assertEqual([s for s in seen if 'scan_runner' in s], [])
        self.assertEqual([s for s in seen if 'FILTER' in s and 'manual_scan_job' in s], [])

    def test_an_unknown_mode_reads_as_direct(self):
        self.seed()
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='bogus')
        self.assertNotIn('data-runner-summary', self.page().get_data(as_text=True))

    def test_runner_mode_counts_runners_by_status_and_the_jobs(self):
        self.seed()
        self.use_runner_mode()
        html = self.page().get_data(as_text=True)
        self.assertIn('data-runner-summary="5"', html)             # the deleted runner is not counted
        self.assertEqual(self.counts(html), {'online': 1, 'offline': 1, 'stale': 1, 'never contacted': 1, 'paused': 1})
        self.assertRegex(html, r'data-runner-held>[^<]*<strong>2</strong>')
        self.assertRegex(html, r'data-runner-waiting>[^<]*<strong>3</strong>')
        self.assertIn('5 runners', html)

    def test_an_empty_runner_mode_installation_shows_zeros(self):
        self.use_runner_mode()
        html = self.page().get_data(as_text=True)
        self.assertIn('data-runner-summary="0"', html)
        self.assertEqual(self.counts(html), {'online': 0, 'offline': 0, 'stale': 0, 'never contacted': 0, 'paused': 0})
        self.assertNotIn('data-runner-summary-stuck', html)

    def test_waiting_scans_and_no_online_runner_say_so(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.runner('offline-one', contact=now - timedelta(hours=1))
        self.job(ms.QUEUED)
        self.use_runner_mode()
        self.assertIn('data-runner-summary-stuck', self.page().get_data(as_text=True))
        self.runner('online-one', contact=now)
        self.assertNotIn('data-runner-summary-stuck', self.page().get_data(as_text=True))

    # -- the statements ---------------------------------------------------------------------------------------------

    def test_runner_mode_is_one_select_on_runners_and_one_aggregate_on_jobs_whatever_the_size(self):
        self.seed()
        self.use_runner_mode()
        self.page()
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as few:
            self.assertEqual(self.page().status_code, 200)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        for index in range(15):
            runner_id = self.runner(f'many-{index}', contact=now)
            self.job(ms.RUNNING, runner_id=runner_id)
            self.job(ms.QUEUED)
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as many:
            html = self.page().get_data(as_text=True)
        self.assertIn('data-runner-summary="20"', html)
        for seen in (few, many):
            self.assertEqual(len([s for s in seen if 'FROM scan_runner' in s]), 1, seen)
            self.assertEqual(len([s for s in seen if 'FILTER' in s and 'manual_scan_job' in s]), 1, seen)

    # -- who sees what ----------------------------------------------------------------------------------------------

    def test_admin_sees_the_counts_and_the_link_to_the_runners_page(self):
        self.seed()
        self.use_runner_mode()
        html = self.page('jh-admin').get_data(as_text=True)
        self.assertIn('data-runner-summary-link', html)
        self.assertIn('/config/runners', html)
        self.assertNotIn(SECRET_NAME, html)

    def test_sec_admin_sees_the_counts_without_the_link_and_without_any_runner_name(self):
        self.seed()
        self.use_runner_mode()
        response = self.page('jh-secadmin')
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-runner-summary="5"', html)
        self.assertEqual(self.counts(html)['online'], 1)
        self.assertNotIn('data-runner-summary-link', html)
        self.assertNotIn('/config/runners', html)
        self.assertNotIn(SECRET_NAME, html)

    def test_other_roles_are_sent_away_and_see_nothing_of_it(self):
        self.seed()
        self.use_runner_mode()
        for uid in ('jh-user', 'jh-manager'):
            with self.subTest(uid=uid):
                response = self.page(uid)
                self.assertEqual(response.status_code, 302)
                self.assertNotIn('data-runner-summary', response.get_data(as_text=True))

    # -- a failure leaves the page ----------------------------------------------------------------------------------

    def test_a_card_that_cannot_be_read_leaves_the_rest_of_the_page(self):
        self.use_runner_mode()
        with patch('services.scan_runner_summary_service.runner_summary', side_effect=RuntimeError('boom text')):
            response = self.page()
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('data-runner-summary', html)
        self.assertNotIn('boom text', html)

    def test_a_paused_runner_is_counted_only_as_paused(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.runner('paused-online', contact=now, paused=True)
        self.use_runner_mode()
        counts = self.counts(self.page().get_data(as_text=True))
        self.assertEqual((counts['paused'], counts['online']), (1, 0))


if __name__ == '__main__':
    import unittest
    unittest.main()
