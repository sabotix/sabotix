"""AIR-07: readiness warns when the last scan used a scanner database older than a week.

Trivy with `--skip-db-update` uses a database of any age without a word, and an old database misses new CVEs while
the report reads "clean". AIR-06 records each task's database date (`task.db_version`); readiness now reads the
latest one per scanner family. A `warning` is a check status only: the overall `status`/`ready` stay what they were,
so the Run control and clients that read the overall answer behave as before. Warning keys are listed under
`warnings`.
"""
from datetime import datetime, timedelta, timezone

from models import db
from models.manual_scan import ManualScanJob, ManualScanTask
from services import manual_scan_service as ms
from services.scan_readiness_service import MAX_SCANNER_DB_AGE, check_readiness
from tests.manual_scan_test_utils import ManualScanTestBase


class _Unavailable:
    @staticmethod
    def available():
        return False


def _stamp(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime('%Y-%m-%dT%H:%M:%S')


class ReadinessDbAgeTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner')
        self.job = self.enqueue()

    def _task(self, scanner, db_version, *, status=ManualScanTask.STATUS_SUCCEEDED, finished_days_ago=0):
        # One task per scanner per job (uq_manual_scan_task_job_scanner): each task gets a copy of the enqueued job.
        job = ManualScanJob(**{column.key: getattr(self.job, column.key)
                               for column in ManualScanJob.__table__.columns if column.key != 'id'})
        db.session.add(job)
        db.session.flush()
        task = ManualScanTask(job_id=job.id, scanner=scanner, db_version=db_version, status=status,
                              expected_report_kinds=['r'], scope_paths=[],
                              finished_at=datetime.now(timezone.utc) - timedelta(days=finished_days_ago))
        db.session.add(task)
        db.session.commit()
        return task

    def _readiness(self, session=True):
        return check_readiness(db.session if session else None, settings=ms.get_settings(), client=_Unavailable())

    def _row(self, readiness):
        return next(row for row in readiness['checks'] if row['key'] == 'scanner_db')

    def test_the_threshold_is_a_week(self):
        self.assertEqual(MAX_SCANNER_DB_AGE, timedelta(days=7))

    def test_a_current_database_is_ready(self):
        self._task('Trivy', f'trivy-db 2 {_stamp(2)}Z; java-db 1 {_stamp(3)}Z')
        readiness = self._readiness()
        self.assertEqual(self._row(readiness)['status'], 'ready')
        self.assertEqual(readiness['warnings'], [])

    def test_an_old_trivy_database_warns_without_changing_the_overall_answer(self):
        self._task('Trivy', f'trivy-db 2 {_stamp(2)}Z')
        fresh = self._readiness()
        self._task('Trivy', f'trivy-db 2 {_stamp(10)}Z', finished_days_ago=0)
        old = self._readiness()
        row = self._row(old)
        self.assertEqual(row['status'], 'warning')
        self.assertIn('10 days', row['detail'])
        self.assertIn('Trivy', row['detail'])
        self.assertTrue(row['remediation'])
        self.assertEqual(old['warnings'], ['scanner_db'])
        self.assertEqual((old['status'], old['ready']), (fresh['status'], fresh['ready']))

    def test_the_latest_task_decides_and_failed_tasks_do_not_count(self):
        self._task('Trivy', f'trivy-db 2 {_stamp(12)}Z', finished_days_ago=3)
        self._task('Trivy', f'trivy-db 2 {_stamp(1)}Z', finished_days_ago=1)
        self._task('Trivy Image', f'trivy-db 2 {_stamp(30)}Z', status=ManualScanTask.STATUS_FAILED)
        self.assertEqual(self._row(self._readiness())['status'], 'ready')

    def test_an_old_offline_osv_database_warns_and_online_osv_has_no_age(self):
        self._task('OSV-Scanner', 'osv online')
        self.assertEqual(self._row(self._readiness())['status'], 'ready')
        self._task('OSV-Scanner', f'osv offline {_stamp(9)} (3 ecosystems)')
        row = self._row(self._readiness())
        self.assertEqual(row['status'], 'warning')
        self.assertIn('OSV-Scanner', row['detail'])

    def test_no_recorded_date_and_no_session_leave_the_row_ready(self):
        row = self._row(self._readiness())
        self.assertEqual(row['status'], 'ready')
        self.assertIn('No scan has recorded', row['detail'])
        self._task('Trivy', f'trivy-db 2 {_stamp(10)}Z')
        self.assertEqual(self._row(self._readiness(session=False))['status'], 'ready')

    def test_a_warning_never_hides_the_run_control(self):
        from services.action_capability_service import ActionCapabilityService
        self._task('Trivy', f'trivy-db 2 {_stamp(10)}Z')
        readiness = self._readiness()
        self.assertNotEqual(readiness['status'], 'blocked', readiness)
        self.assertTrue(hasattr(ActionCapabilityService, 'can_project_run_scan'))

    def test_the_run_form_shows_the_warning_on_a_ready_answer(self):
        from unittest.mock import patch

        class Reachable:
            @staticmethod
            def available():
                return True

            @staticmethod
            def list_jobs(namespace=None, label_selector=None):
                return []
        self._task('Trivy', f'trivy-db 2 {_stamp(10)}Z')
        self.login(self.maintainer.id)
        with patch('services.k8s_scan_job_service.default_client', return_value=Reachable()):
            html = self.client.get('/scans/run').get_data(as_text=True)
        row = html[html.index('data-check-status="warning"'):]
        self.assertIn('triangle-alert', row[:400])
        self.assertIn('10 days', row[:2000])
        self.assertIn('ready, with warnings', html)          # the overall answer is ready; the chip says so, warned
        self.assertNotIn('data-check-status="unknown"', html)
