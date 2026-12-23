"""I18N-09 A2: where a scan error is written, its {msgid, params} is written beside the English text.

Driven through the same code the runner and the scheduler run, as the phase 04 tests do. Checked:
- a dispatch failure stores the English sentence unchanged, and the msgid on the job and its tasks;
- the scan page shows it through the catalog, the API's job summary stays as it was (no new key);
- a Kubernetes condition message is stored as it is, without a msgid;
- a schedule run keeps one message per target, a reason from a refusal nested in it;
- a manual retry clears both.
"""
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanJob, ScanSchedule
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

NO_CLONE_TOKEN = ('No clone credential found. Checked: project override, product override, global SCM token '
                  '(by host), MANUAL_SCAN_CLONE_TOKEN. Configure a token in project/product settings or in System '
                  'Settings for the matching SCM provider.')


class StoredErrorWritesTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def _failed_dispatch(self):
        job = self.enqueue()
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_API_TOKEN='', GITLAB_URL='')
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        db.session.expire_all()
        return result, db.session.get(ManualScanJob, job.id)

    def test_a_dispatch_failure_stores_the_english_and_its_msgid(self):
        result, job = self._failed_dispatch()
        self.assertEqual(result['reason'], NO_CLONE_TOKEN)
        self.assertEqual(job.error, NO_CLONE_TOKEN)
        self.assertEqual(job.error_i18n, {'msgid': NO_CLONE_TOKEN, 'params': {}})
        for task in job.tasks:
            self.assertEqual((task.error, task.error_i18n), (NO_CLONE_TOKEN, job.error_i18n))

    def test_the_page_translates_it_and_the_api_summary_is_unchanged(self):
        from flask_babel import refresh
        _result, job = self._failed_dispatch()
        summary = ms.job_summary(job, settings=ms.get_settings(self.app))
        self.assertEqual(summary['error'], NO_CLONE_TOKEN)
        self.assertNotIn('error_i18n', summary)

        self.login(self.maintainer.id)
        refresh()
        with patch('utils.stored_text.gettext', lambda s: '«' + s + '»'):
            html = self.client.get(f'/scans/{job.id}').get_data(as_text=True)
        self.assertIn('«' + NO_CLONE_TOKEN + '»', html)

    def test_a_kubernetes_condition_is_stored_as_it_is(self):
        task = self.enqueue().tasks[0]
        ms.set_error(task, 'BackoffLimitExceeded: Job has reached the specified backoff limit')
        self.assertEqual(task.error, 'BackoffLimitExceeded: Job has reached the specified backoff limit')
        self.assertIsNone(task.error_i18n)

    def test_a_manual_retry_clears_both(self):
        _result, job = self._failed_dispatch()
        self.assertTrue(ms.reset_for_manual_retry(db.session, job))
        self.assertEqual((job.error, job.error_i18n), (None, None))
        self.assertTrue(all(t.error is None and t.error_i18n is None for t in job.tasks))

    def test_a_schedule_run_keeps_one_message_per_target(self):
        from services.scan_schedule_service import run_due_schedules
        now = datetime(2026, 9, 30, 8, 0, tzinfo=timezone.utc)
        schedule = ScanSchedule(product_id=self.portfolio.id, project_id=self.project.id, enabled=True,
                                cadence='daily', local_time='10:30', timezone='Europe/Istanbul',
                                scanners=['Trivy'], scope_paths=[],
                                next_run_at=now.replace(tzinfo=None) - timedelta(minutes=1))
        db.session.add(schedule)
        db.session.commit()
        run_due_schedules(self.app, session=db.session, now=now)       # the environment has no scanned ref yet
        db.session.expire_all()
        schedule = db.session.get(ScanSchedule, schedule.id)
        self.assertEqual(schedule.last_error, 'Tag Release: no previous scan ref is available')
        self.assertEqual(schedule.last_error_i18n, [{'msgid': '%(environment)s: no previous scan ref is available',
                                                     'params': {'environment': 'Tag Release'}}])

    def test_a_refusal_is_nested_in_the_schedule_message(self):
        from utils.stored_text import i18n_text
        from utils.errors import N_
        refusal = ms.ManualScanConflict(N_('Scanner %(scanner)r is not enabled for manual scans.'), scanner='OSV')
        stored = {'msgid': '%(environment)s: %(reason)s', 'params': {'environment': 'Tag Release',
                                                                      'reason': refusal.i18n}}
        with patch('utils.stored_text.gettext', lambda s: '«' + s + '»'):
            shown = i18n_text(f'Tag Release: {refusal}', [stored])
        self.assertEqual(shown, "«Tag Release: «Scanner 'OSV' is not enabled for manual scans.»»")
