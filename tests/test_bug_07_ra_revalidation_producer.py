"""BUG-07 — the risk-acceptance revalidation producer never ran.

`review_case_service.run_daily_sweeps` runs four producers; the scheduled `review_case_sweep_job` in app.py listed its
own three and left out `sync_due_risk_acceptance_revalidations`. Only tests called `run_daily_sweeps`, so the test of
the producer passed while production never opened a revalidation case (since v0.4.0).

These tests call the job the scheduler actually registered, not the helper: `create_app()` builds it with the lock
taken and the scheduler never started (the pattern test_scheduler_leak_harness uses, plus a stopped `start`).
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

RA_RESULT = {'due': 0, 'cases': 0, 'cursor': None, 'wrapped': False}


class ScheduledReviewCaseSweepTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        with patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '',
                                     'REDIS_URL': ''}), \
                patch('fcntl.lockf'), patch('flask_apscheduler.APScheduler.start'):
            from app import create_app
            cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.job = cls.app.apscheduler.get_job('review_case_sweep_job')

    def setUp(self):
        from models import db, ScheduledJobClaim, ScheduledJobRun
        self.assertIsNotNone(self.job, 'review_case_sweep_job is registered')
        with self.app.app_context():
            db.session.query(ScheduledJobClaim).filter_by(job_name='review_case_sweep').delete()
            db.session.query(ScheduledJobRun).filter_by(job_name='review_case_sweep').delete()
            db.session.commit()

    def test_the_scheduled_job_runs_every_producer_through_the_tested_helper(self):
        from services import review_case_service
        real = review_case_service.run_daily_sweeps
        with patch.object(review_case_service, 'run_daily_sweeps', wraps=real) as sweeps, \
                patch.object(review_case_service, 'sync_due_risk_acceptance_revalidations',
                             return_value=RA_RESULT) as ra:
            self.job.func()
        sweeps.assert_called_once()
        ra.assert_called_once()

    def test_the_job_is_recorded_once_and_a_lost_claim_runs_nothing(self):
        from models import db, ScheduledJobRun
        from services import review_case_service
        with patch.object(review_case_service, 'sync_due_risk_acceptance_revalidations',
                          return_value=RA_RESULT) as ra:
            self.job.func()
            self.job.func()   # same day: the claim is taken
        ra.assert_called_once()
        with self.app.app_context():
            runs = db.session.query(ScheduledJobRun).filter_by(job_name='review_case_sweep').all()
            self.assertEqual(len(runs), 1, 'the process that lost the claim reports no run')
            self.assertEqual(runs[0].status, 'success')


if __name__ == '__main__':
    unittest.main()
