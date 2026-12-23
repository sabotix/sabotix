"""RUNNER-01 finding F11: a report delivery that collided with another transaction on the same job lost its attempt.

Measured on the acceptance cluster (job 37, attempt 1): the report callback and the runner's state report for the same
job ran at once; PostgreSQL chose the callback as the deadlock's victim. The callback had committed its receipt as
`received` in an earlier transaction, so the uploader's five retries each got 409 (the delivery lease is 300 s) and the
attempt was lost. The callback marked the task and then wrote the job; the state report locks the job and then writes
the task.

What this file pins:

* the lock order: the callback takes the job row (`FOR NO KEY UPDATE`) before it writes the credential or the task,
  seen in the statements and from a second connection; the F11 interleaving (another transaction holds the job and
  then writes the task) now waits instead of deadlocking, and nothing is retried;
* a collision (40P01, 40001) is tried again in the request: imported once, the same import when the first try's import
  had committed, the job's status brought in line when only that step collided;
* a collision on every try answers 503 and leaves the receipt `failed`, not `received`, and the next delivery is taken;
* a release never touches a receipt another request holds; an IntegrityError that is not 23505 at the receipt is not
  read as a concurrent delivery;
* the reconcile sweep takes the job row again after its receipt recovery commits.

A collision is simulated by raising SQLAlchemy's `OperationalError` around the driver's error with the SQLSTATE, from
the statement hook of `tests/sql_counter.py` (this thread only), at the statement that collided.
"""
import hashlib
import os
import sys
import threading
import time
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import psycopg2.errors
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from models import db
from models.manual_scan import ManualScanActiveSlot, ManualScanJob, ManualScanReport, ManualScanTask
from models.native import NativeTestImport
from services import manual_scan_callback_service as callback
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from tests import sql_counter
from tests.manual_scan_test_utils import TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase


class _PgError(Exception):
    """A driver error carrying only its SQLSTATE, as psycopg2 exposes it."""

    def __init__(self, pgcode):
        super().__init__(f'simulated {pgcode}')
        self.pgcode = pgcode


def _deadlock(statement, parameters):
    return OperationalError(statement, parameters, psycopg2.errors.DeadlockDetected('deadlock detected'))


def _serialization_failure(statement, parameters):
    return OperationalError(statement, parameters, _PgError('40001'))


class _Collide:
    """Raise `make(statement, parameters)` at the statements `match` picks, `times` times (None: every time)."""

    def __init__(self, match, make=_deadlock, times=1):
        self.match, self.make, self.times, self.raised = match, make, times, 0

    def __call__(self, statement, parameters):
        if self.match(statement, parameters) and (self.times is None or self.raised < self.times):
            self.raised += 1
            raise self.make(statement, parameters)
        return False


def _task_marked_importing(statement, parameters):
    return statement.lstrip().upper().startswith('UPDATE MANUAL_SCAN_TASK') and "'importing'" in repr(parameters)


def _receipt_linked(statement, parameters):
    return statement.lstrip().upper().startswith('UPDATE MANUAL_SCAN_REPORT') and "'imported'" in repr(parameters)


def _job_succeeded(statement, parameters):
    return statement.lstrip().upper().startswith('UPDATE MANUAL_SCAN_JOB') and "'succeeded'" in repr(parameters)


def _receipt_inserted(statement, parameters):
    return statement.lstrip().upper().startswith('INSERT INTO MANUAL_SCAN_REPORT')


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.job = self.enqueue(scope_paths='services/api')
        result = runner.dispatch_job(db.session, self.job, k8s_client=self.k8s_client(self.transport))
        self.assertTrue(result['dispatched'], result)
        self.job_id = self.job.id
        self.task_id = self.job.tasks[0].id
        self.attempt = self.job.tasks[0].attempt

    def _token(self):
        return self.transport.secret_data(f'mscan-callback-{self.job_id}-{self.attempt}')['token']

    def _post(self, payload=TRIVY_REPORT, **fields):
        fields.setdefault('attempt', self.attempt)
        fields.setdefault('report_kind', 'trivy_report')
        fields.setdefault('exit_code', 0)
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        return self.client.post(self.report_url(self.job_id, self.task_id), data=self.multipart(payload, **fields),
                                headers={'Authorization': f'Bearer {self._token()}'},
                                content_type='multipart/form-data')

    def _post_colliding(self, collide, payload=TRIVY_REPORT, **fields):
        with sql_counter.statements(db.engine, where=collide):
            return self._post(payload, **fields)

    def _fresh(self):
        db.session.expire_all()
        job = db.session.get(ManualScanJob, self.job_id)
        task = db.session.get(ManualScanTask, self.task_id)
        receipts = db.session.query(ManualScanReport).filter_by(task_id=self.task_id).all()
        return job, task, receipts

    def _imports(self):
        return db.session.query(NativeTestImport).count()

    def _assert_imported_once(self, response):
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        job, task, receipts = self._fresh()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0].status, ManualScanReport.STATUS_IMPORTED)
        self.assertEqual(receipts[0].result_test_import_id, response.get_json()['import_id'])
        self.assertEqual(self._imports(), 1)
        self.assertEqual(task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(job.status, ms.SUCCEEDED)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, job.environment_id))
        return receipts[0]

    def _other_connection_can_lock(self, table, row_id):
        """Whether a second connection can lock the row at once (`FOR UPDATE NOWAIT`); it lets go again."""
        with db.engine.connect() as other:
            try:
                other.execute(text(f'SELECT id FROM {table} WHERE id = :id FOR UPDATE NOWAIT'), {'id': row_id})
                return True
            except OperationalError as exc:
                self.assertEqual(getattr(exc.orig, 'pgcode', None), '55P03', exc)
                return False
            finally:
                other.rollback()


class LockOrderTestCase(_Base):

    def test_the_callback_locks_the_job_row_before_it_writes_the_credential_or_the_task(self):
        with sql_counter.statements(db.engine) as seen:
            response = self._post()
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        texts = [statement.lstrip().upper() for statement in seen]
        inserted = next(i for i, s in enumerate(texts) if s.startswith('INSERT INTO MANUAL_SCAN_REPORT'))
        marked = next(i for i, (s, p) in enumerate(seen.records) if _task_marked_importing(s, p))
        locks = [i for i in range(inserted + 1, marked)
                 if 'FROM MANUAL_SCAN_JOB' in texts[i] and 'FOR NO KEY UPDATE' in texts[i]]
        self.assertTrue(locks, 'no job row lock between the receipt commit and the task update')
        writes_before_lock = [texts[i] for i in range(inserted + 1, locks[0])
                              if texts[i].startswith(('UPDATE ', 'INSERT ', 'DELETE '))]
        self.assertEqual(writes_before_lock, [])

    def test_a_second_connection_finds_the_job_held_and_the_task_free_when_the_marking_starts(self):
        seen = {}
        real_touch = callback._touch_credential

        def look(credential, now):
            if not seen:
                seen['job'] = self._other_connection_can_lock('manual_scan_job', self.job_id)
                seen['task'] = self._other_connection_can_lock('manual_scan_task', self.task_id)
            return real_touch(credential, now)

        with patch.object(callback, '_touch_credential', side_effect=look):
            response = self._post()
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(seen, {'job': False, 'task': True})

    def test_the_state_report_order_meets_the_callback_without_a_deadlock(self):
        """The F11 interleaving: another transaction locks the job, then writes the task, while the callback marks it."""
        engine = db.engine
        locked, errors = threading.Event(), []

        def state_report():
            try:
                with engine.connect() as other:
                    other.execute(text('SELECT id FROM manual_scan_job WHERE id = :id FOR UPDATE'), {'id': self.job_id})
                    locked.set()
                    time.sleep(0.3)             # the callback now waits for the job row, holding nothing of the task
                    other.execute(text('UPDATE manual_scan_task SET image_digest = image_digest WHERE id = :id'),
                                  {'id': self.task_id})
                    other.commit()
            except Exception as exc:            # reported below; the test thread must end either way
                errors.append(exc)
            finally:
                locked.set()

        worker = threading.Thread(target=state_report, name='f11-state-report', daemon=True)
        real_lock = ms.lock_job_row

        def lock_after_the_state_report(session, job):
            if not worker.is_alive() and not locked.is_set():
                worker.start()
                self.assertTrue(locked.wait(10))
            return real_lock(session, job)

        try:
            with patch.object(ms, 'lock_job_row', side_effect=lock_after_the_state_report), \
                    patch.object(callback, '_release_claim', wraps=callback._release_claim) as release:
                response = self._post()
        finally:
            if worker.is_alive() or locked.is_set():
                worker.join(15)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        release.assert_not_called()             # no collision, nothing retried
        self._assert_imported_once(response)


class CollisionRetryTestCase(_Base):

    def test_a_deadlock_at_the_task_update_is_tried_again_and_imported_once(self):
        collide = _Collide(_task_marked_importing)
        with self.assertLogs('services.manual_scan_callback_service', level='WARNING') as logs:
            response = self._post_colliding(collide)
        self.assertEqual(collide.raised, 1)
        self._assert_imported_once(response)
        self.assertTrue(any('collided' in line for line in logs.output), logs.output)
        self.assertFalse(any('deadlock detected' in line for line in logs.output), logs.output)

    def test_a_serialization_failure_is_tried_again_too(self):
        collide = _Collide(_task_marked_importing, make=_serialization_failure)
        response = self._post_colliding(collide)
        self.assertEqual(collide.raised, 1)
        self._assert_imported_once(response)

    def test_a_collision_after_the_import_committed_reuses_that_import(self):
        collide = _Collide(_receipt_linked)
        response = self._post_colliding(collide)
        self.assertEqual(collide.raised, 1)
        receipt = self._assert_imported_once(response)
        self.assertFalse(response.get_json()['duplicate'])
        self.assertEqual(receipt.scan_status, 'ok')

    def test_a_collision_in_the_job_status_step_after_the_link_brings_the_job_in_line(self):
        collide = _Collide(_job_succeeded)
        response = self._post_colliding(collide)
        self.assertEqual(collide.raised, 1)
        self._assert_imported_once(response)
        self.assertTrue(response.get_json()['duplicate'])
        self.assertEqual(response.get_json()['job_status'], ms.SUCCEEDED)

    def test_a_collision_on_every_try_answers_503_and_does_not_keep_the_receipt(self):
        collide = _Collide(_task_marked_importing, times=None)
        response = self._post_colliding(collide)
        self.assertEqual(collide.raised, callback.LOCK_CONFLICT_ATTEMPTS)
        self.assertEqual(response.status_code, 503, response.get_data(as_text=True))
        answer = response.get_data(as_text=True)
        for leaked in ('deadlock', 'Traceback', 'UPDATE', 'manual_scan_task'):
            self.assertNotIn(leaked, answer)
        job, task, receipts = self._fresh()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0].status, ManualScanReport.STATUS_FAILED)
        self.assertIsNone(receipts[0].result_test_import_id)
        self.assertIn('reference', receipts[0].error)
        self.assertNotIn('deadlock', receipts[0].error)
        self.assertEqual(self._imports(), 0)
        self.assertNotIn(task.status, (ManualScanTask.STATUS_FAILED, ManualScanTask.STATUS_SUCCEEDED))

        # The uploader's next retry is taken at once, not answered 409 for the delivery lease.
        again = self._post()
        receipt = self._assert_imported_once(again)
        self.assertEqual(receipt.id, receipts[0].id)
        self.assertIsNone(receipt.error)

    def test_a_retry_while_the_delivery_is_held_is_still_409_and_imports_nothing(self):
        held = ManualScanReport(job_id=self.job_id, task_id=self.task_id, attempt=self.attempt,
                                report_kind='trivy_report', filename='trivy.json',
                                checksum_sha256=hashlib.sha256(TRIVY_REPORT).hexdigest(), size_bytes=len(TRIVY_REPORT),
                                status=ManualScanReport.STATUS_RECEIVED, received_at=ms._now())
        db.session.add(held)
        db.session.commit()
        response = self._post()
        self.assertEqual(response.status_code, 409)
        self.assertIn('already being processed', response.get_json()['detail'])
        _job, _task, receipts = self._fresh()
        self.assertEqual([r.status for r in receipts], [ManualScanReport.STATUS_RECEIVED])
        self.assertEqual(self._imports(), 0)

    def test_a_release_leaves_a_receipt_another_request_holds(self):
        held = ManualScanReport(job_id=self.job_id, task_id=self.task_id, attempt=self.attempt,
                                report_kind='trivy_report', filename='trivy.json',
                                checksum_sha256=hashlib.sha256(TRIVY_REPORT).hexdigest(), size_bytes=len(TRIVY_REPORT),
                                status=ManualScanReport.STATUS_RECEIVED, received_at=ms._now())
        db.session.add(held)
        db.session.commit()
        stored = held.received_at

        mine = callback._Claim()
        mine.receipt_id, mine.received_at = held.id, stored.replace(microsecond=(stored.microsecond + 1) % 1_000_000)
        self.assertFalse(callback._release_claim(db.session, mine))
        _job, _task, receipts = self._fresh()
        self.assertEqual(receipts[0].status, ManualScanReport.STATUS_RECEIVED)

        mine.received_at = stored
        self.assertTrue(callback._release_claim(db.session, mine))
        _job, _task, receipts = self._fresh()
        self.assertEqual(receipts[0].status, ManualScanReport.STATUS_FAILED)
        self.assertIsNone(receipts[0].error)
        self.assertFalse(callback._release_claim(db.session, callback._Claim()))

    def test_an_integrity_error_other_than_23505_at_the_receipt_is_not_a_concurrent_delivery(self):
        collide = _Collide(_receipt_inserted,
                           make=lambda statement, parameters: IntegrityError(statement, parameters, _PgError('23503')))
        response = self._post_colliding(collide)
        self.assertEqual(collide.raised, 1)
        self.assertEqual(response.status_code, 500, response.get_data(as_text=True))
        self.assertNotIn('Another delivery', response.get_data(as_text=True))
        _job, _task, receipts = self._fresh()
        self.assertEqual(receipts, [])
        self.assertEqual(self._imports(), 0)

    def test_the_lock_conflict_test_reads_the_sqlstate_and_the_chain(self):
        self.assertTrue(ms.is_lock_conflict(_deadlock('UPDATE x', {})))
        self.assertTrue(ms.is_lock_conflict(_serialization_failure('UPDATE x', {})))
        try:
            try:
                raise _deadlock('UPDATE x', {})
            except OperationalError as inner:
                raise RuntimeError('the import pipeline failed') from inner
        except RuntimeError as wrapped:
            self.assertTrue(ms.is_lock_conflict(wrapped))
        self.assertFalse(ms.is_lock_conflict(OperationalError('UPDATE x', {}, _PgError('55P03'))))
        self.assertFalse(ms.is_lock_conflict(IntegrityError('INSERT x', {}, _PgError('23505'))))
        self.assertFalse(ms.is_lock_conflict(RuntimeError('boom')))


class SweepLockOrderTestCase(_Base):

    def test_the_reconciliation_takes_the_job_row_again_after_its_receipt_recovery_commits(self):
        self.assertEqual(self._post().status_code, 200)
        db.session.query(ManualScanReport).filter_by(task_id=self.task_id).delete()
        task = db.session.get(ManualScanTask, self.task_id)
        task.status = ManualScanTask.STATUS_IMPORTING
        db.session.commit()

        job = db.session.get(ManualScanJob, self.job_id)
        self.assertEqual(runner._recover_missing_receipts(db.session, job, now=ms._now()), 1)
        try:
            self.assertFalse(self._other_connection_can_lock('manual_scan_job', self.job_id))
        finally:
            db.session.rollback()
        _job, task, receipts = self._fresh()
        self.assertEqual(task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(len(receipts), 1)
