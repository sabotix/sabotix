"""TEST-HARNESS-04: a thread an import started ends with the test that started it.

The conftest's `background_threads_end_with_their_test` joins every thread a test started before the next test runs.
Without it, the post-import advisory verdict thread kept working after its test: the release-train 0.7.8 full suite
deadlocked on `DROP SCHEMA ... CASCADE` in the next test's teardown (test_lifecycle_07, 2026-09-29).

test_1 imports a report whose verdict thread is slowed down (it sleeps, then reads the database); test_2 does what
the next test does, resets the schema, and then looks at what the thread met. Without the fixture the thread is still
asleep when test_2 starts and then reads a schema that is no longer its test's. The two depend on running in order in
one process (as test_scheduler_leak_harness does); run alone, test_2 skips.
"""
import io
import json
import os
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

#: What test_1 left, for test_2 to inspect.
_left = {}

SLEEP_SECONDS = 2


def _report():
    return io.BytesIO(json.dumps({
        'reportSchema': '1.1', 'scanInfo': {'engineVersion': '12.1.0'}, 'projectInfo': {'name': 'demo'},
        'dependencies': [{'fileName': 'demo-lib:1.2.3', 'filePath': '/src/package-lock.json?demo-lib',
                          'packages': [{'id': 'pkg:npm/demo-lib@1.2.3'}],
                          'vulnerabilities': [{'name': 'CVE-2024-0001', 'severity': 'HIGH', 'description': 'd'}]}],
    }).encode())


class ImportThreadLeakTest(unittest.TestCase):

    @patch('services.notification_service.NotificationService.schedule_scan_notification')
    @patch('services.ai_review_service.trigger_batch_ai_review')
    def test_1_an_import_leaves_its_verdict_thread_working(self, _ai, _notif):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        app = create_app()
        app.config['TESTING'] = True
        outcome, entered = [], threading.Event()

        def slow_verdicts(session=None, finding_ids=None, **_kw):
            # The import's own thread, made slow: it outlives the test by SLEEP_SECONDS, then reads.
            entered.set()
            time.sleep(SLEEP_SECONDS)
            from sqlalchemy import text
            try:
                session.execute(text('SELECT count(*) FROM n_finding')).scalar()
                outcome.append('read its own schema')
            except Exception as exc:
                outcome.append(f'failed: {type(exc).__name__}')
                session.rollback()

        with app.app_context():
            run_migrations(app)
            from models import db
            from models.native import NativeProject
            from services.import_service import ImportService
            db.session.add(NativeProject(name='th04-project', dedup_enabled=True))
            db.session.commit()
            before = set(threading.enumerate())
            with patch('services.advisory_verdict_service.recompute_advisory_verdicts', side_effect=slow_verdicts):
                ImportService(db.session).import_scan(
                    file_obj=_report(), filename='dc.json', product_name='th04-project', project_name='web',
                    environment_name='dev', scan_type='Dependency Check Scan', service='web', branch_tag='main',
                    test_title='OWASP Dependency Check', build_id='1')
                db.session.commit()
                self.assertTrue(entered.wait(10), 'the import started its advisory verdict thread')
            db.session.remove()
        threads = [t for t in threading.enumerate() if t not in before and t.is_alive()]
        self.assertTrue(threads, 'the thread is still working when the test returns')
        _left.update(threads=threads, outcome=outcome)

    def test_2_the_next_test_finds_it_finished_against_its_own_schema(self):
        if not _left:
            self.skipTest('checks what test_1 left; run the whole file in one process')
        alive_at_start = [t.name for t in _left['threads'] if t.is_alive()]
        pg_support.reset_schema()          # what the next test does first
        for thread in _left['threads']:
            thread.join(SLEEP_SECONDS + 5)
        # Both facts at once, so a red run shows what the late thread met after the reset as well.
        self.assertEqual({'still running when test_2 began': alive_at_start, 'what the thread met': _left['outcome']},
                         {'still running when test_2 began': [], 'what the thread met': ['read its own schema']})


if __name__ == '__main__':
    unittest.main()
