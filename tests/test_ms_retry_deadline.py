"""MS-RETRY-DEADLINE: a manual Retry starts a fresh bounded run, with a fresh deadline.

`deadline_at` used to be set at enqueue only. A person retrying a timed-out job, or any job later than timeout plus
grace after it was queued, got a credential born expired (every runner callback 401), a Kubernetes Job with the
60 s floor as `activeDeadlineSeconds`, and a first reconcile pass that timed it out again. Checked, through the code
the retry route and the scheduler run:
- a retried TIMED_OUT job and a day-old DEAD_LETTER job get a deadline one timeout from now;
- the credential issued at dispatch is usable, the manifest carries the full timeout, the first reconcile leaves the job;
- an automatic retry (FAILED, attempt left) keeps the deadline it had.
"""
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanJob
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

TIMEOUT_MINUTES = 60   # ENABLED_SETTINGS of the manual scan test base
GRACE_MINUTES = 10


class RetryDeadlineTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.settings = ms.get_settings(self.app)

    def _dispatched(self):
        job = self.enqueue()
        result = runner.dispatch_job(db.session, job, settings=self.settings, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        return db.session.get(ManualScanJob, job.id)

    def _timed_out(self):
        job = self._dispatched()
        now = ms._now()
        job.deadline_at = now - timedelta(hours=2)
        db.session.commit()
        runner.reconcile_job(db.session, job, settings=self.settings, client=self.k8s, now=now)
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)
        self.assertEqual(job.status, ms.TIMED_OUT)
        return job

    def _day_old_dead_letter(self):
        job = self.enqueue()
        old = ms._now() - timedelta(hours=25)
        job.queued_at = old
        job.deadline_at = old + timedelta(minutes=TIMEOUT_MINUTES)
        job.status = ms.DEAD_LETTER
        job.finished_at = old + timedelta(minutes=5)
        db.session.commit()
        ms.release_active_slot(db.session, job.environment_id, job_id=job.id)
        db.session.commit()
        return job

    def _assert_a_fresh_bounded_run(self, job):
        before = ms._now()
        self.assertTrue(ms.reset_for_manual_retry(db.session, job))
        after = ms._now()
        deadline = ms.as_utc(job.deadline_at)
        self.assertGreaterEqual(deadline, before + timedelta(minutes=TIMEOUT_MINUTES))
        self.assertLessEqual(deadline, after + timedelta(minutes=TIMEOUT_MINUTES))

        result = runner.dispatch_job(db.session, job, settings=self.settings, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)

        credential = max(job.credentials, key=lambda c: c.id)
        self.assertTrue(credential.is_usable())
        self.assertGreater(ms.as_utc(credential.expires_at), ms._now() + timedelta(minutes=TIMEOUT_MINUTES))

        manifest = self.transport.jobs[job.k8s_job_name]
        # The full timeout, less the seconds the test itself took (never the 60 s floor).
        self.assertGreaterEqual(manifest['spec']['activeDeadlineSeconds'], TIMEOUT_MINUTES * 60 - 10)
        self.assertLessEqual(manifest['spec']['activeDeadlineSeconds'], TIMEOUT_MINUTES * 60)

        outcome = runner.reconcile_job(db.session, job, settings=self.settings, client=self.k8s)
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)
        self.assertNotEqual(job.status, ms.TIMED_OUT, outcome)
        self.assertFalse(job.is_terminal, (job.status, outcome))

    def test_a_retried_timed_out_job_gets_a_fresh_deadline(self):
        self._assert_a_fresh_bounded_run(self._timed_out())

    def test_a_day_old_dead_letter_job_gets_a_fresh_deadline(self):
        self._assert_a_fresh_bounded_run(self._day_old_dead_letter())

    def test_an_automatic_retry_keeps_the_deadline(self):
        job = self._dispatched()
        deadline = job.deadline_at
        # The first attempt failed with an attempt left: the next dispatch is the automatic retry.
        job.status = ms.FAILED
        runner.release_lease(db.session, job, now=ms._now())
        db.session.commit()
        self.assertTrue(ms.retry_available(job))
        result = runner.dispatch_job(db.session, job, settings=self.settings, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)
        self.assertEqual(job.attempt, 2)
        self.assertEqual(job.deadline_at, deadline)
