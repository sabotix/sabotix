"""SEC-10 (4, 5, 12): manual scan pages show a reference, never an exception's text.

(4) the run form's manifest preview rendered ``str(exc)`` for ANY exception (a GitLab outage, a requests error with an
internal URL); (5) a scheduled run stored ``'<env>: <exc>'`` in ``schedule.last_error``, which the schedules page shows
in a tooltip; (12) saving a schedule flashed ``str(exc)`` for any ``ValueError`` from ``next_run_at``. Each case raises
an exception carrying a fake secret and checks every place its text used to reach.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ScanSchedule
from models.native import NativeScanTool, NativeTest, NativeTestImport
from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
from tests.manual_scan_test_utils import ManualScanTestBase


class RunFormPreviewTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()

    def test_a_preview_that_raises_shows_a_reference_not_the_exception(self):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans._manifest_preview',
                   side_effect=RuntimeError(f'https://ci:{FAKE_SECRET}@gitlab.internal/api/v4 timed out')), \
             captured_logs() as logs:
            response = self.client.get(f'/scans/run?environment_id={self.environment.id}&ref=main')
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertNotIn(FAKE_SECRET, body)
        start = body.find('Could not build the scan preview')
        self.assertGreater(start, -1, 'the preview failure is not shown at all')
        assert_hidden(self, body[start:start + 200], logs)

    def test_a_preview_refusal_of_our_own_is_still_shown(self):
        from services import manual_scan_service as ms
        self.login(self.maintainer.id)
        with patch('routes.manual_scans._manifest_preview',
                   side_effect=ms.ManualScanError('The ref main could not be resolved.')):
            response = self.client.get(f'/scans/run?environment_id={self.environment.id}&ref=main')
        self.assertIn('The ref main could not be resolved.', response.get_data(as_text=True))


class ScheduledRunErrorTest(ManualScanTestBase):

    def _due_schedule(self, now):
        tool = NativeScanTool(name='CI scanner')
        db.session.add(tool)
        db.session.flush()
        test = NativeTest(environment_id=self.environment.id, scan_tool_id=tool.id,
                          title='CI scan', branch_tag='release/current')
        db.session.add(test)
        db.session.flush()
        db.session.add(NativeTestImport(test_id=test.id, created=datetime(2026, 9, 22, 10, 0), status='ok'))
        schedule = ScanSchedule(
            product_id=self.portfolio.id, project_id=self.project.id,
            enabled=True, cadence='daily', local_time='10:30',
            timezone='Europe/Istanbul', scanners=['Trivy'], scope_paths=[],
            next_run_at=now.replace(tzinfo=None) - timedelta(minutes=1))
        db.session.add(schedule)
        db.session.commit()
        return schedule.id

    def test_a_scheduled_run_that_raises_stores_a_reference_not_the_exception(self):
        from services.scan_schedule_service import run_due_schedules
        now = datetime(2026, 9, 23, 8, 0, tzinfo=timezone.utc)
        schedule_id = self._due_schedule(now)
        with patch('services.scan_schedule_service.scm.prepare_and_enqueue',
                   side_effect=RuntimeError(f'INSERT INTO manual_scan_job ... {FAKE_SECRET}')), \
             captured_logs() as logs:
            summary = run_due_schedules(self.app, session=db.session, now=now)
        self.assertEqual(summary['failed'], 1)
        db.session.expire_all()
        stored = db.session.get(ScanSchedule, schedule_id).last_error
        assert_hidden(self, stored, logs, contains=f'{self.environment.name}: ')


class ScheduleSaveTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()

    def _save(self, **overrides):
        data = {'project_id': self.project.id, 'cadence': 'daily', 'local_time': '02:00',
                'scanners': 'Trivy', 'enabled': 'on'}
        data.update(overrides)
        self.login(self.maintainer.id)
        return self.client.post('/scans/schedules', data=data)

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return ' '.join(message for _category, message in sess.get('_flashes', []))

    def test_a_value_error_from_elsewhere_is_flashed_with_a_reference(self):
        with patch('services.scan_schedule_service.next_run_at',
                   side_effect=ValueError(f'invalid literal for int(): {FAKE_SECRET}')), \
             captured_logs() as logs:
            self._save()
        assert_hidden(self, self._flashes(), logs, contains='Could not save the scan schedule')

    def test_our_own_time_message_is_still_shown(self):
        self._save(local_time='25:00')
        self.assertIn('Time must use HH:MM in 24-hour format.', self._flashes())


if __name__ == '__main__':
    unittest.main()
