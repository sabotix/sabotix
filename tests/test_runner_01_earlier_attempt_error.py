"""RUNNER-01 cluster acceptance, finding 3: a scan that succeeded (or is running) at a later attempt no longer shows the
error of an earlier attempt as a red failure.

The job's `error` is written when an attempt fails and is not cleared by an automatic retry, so a job that went on to
succeed still holds it. The record is not changed; the page shows it as what it is: one neutral sentence, "Attempt 1
ended: ...", in the `status_band` macro (tone info), and the scan list a muted line. A job that failed keeps its red
error as before.
"""
from datetime import timedelta

from models import db
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from tests.test_scan_detail_page import STATIC, T0, DetailPageBase
from utils.errors import LocalizedError

LOST = 'The runner stopped reporting.'


class EarlierAttemptErrorTestCase(DetailPageBase):

    def job_with_error(self, status, attempt, **fields):
        text, i18n = ms.stored_error(LocalizedError(lease.RUNNER_LOST))
        finished = {} if status in (ms.RUNNING, ms.DISPATCHING, ms.IMPORTING) else {
            'finished_at': T0 + timedelta(minutes=2)}
        task_status = ('succeeded' if status == ms.SUCCEEDED else
                       'running' if status in (ms.RUNNING, ms.DISPATCHING, ms.IMPORTING) else 'failed')
        return self.make_job(status=status, attempt=attempt, task_status=task_status, error=text, error_i18n=i18n,
                             **finished, **fields)

    def test_the_rule_by_status_and_attempt(self):
        cases = [(ms.SUCCEEDED, 2, True), (ms.SUCCEEDED, 3, True), (ms.RUNNING, 2, True), (ms.DISPATCHING, 2, True),
                 (ms.IMPORTING, 2, True),
                 # the first attempt has no earlier one; a parked, timed out or dead-lettered job's error is current
                 (ms.SUCCEEDED, 1, False), (ms.RUNNING, 1, False), (ms.FAILED, 2, False),
                 (ms.DEAD_LETTER, 2, False), (ms.TIMED_OUT, 2, False), (ms.PARTIAL_SUCCESS, 2, False),
                 (ms.CANCELLED, 2, False)]
        for status, attempt, expected in cases:
            with self.subTest(status=status, attempt=attempt):
                job = self.job_with_error(status, attempt, max_attempts=3)
                self.assertEqual(ms.error_is_from_earlier_attempt(job), expected)
        job = self.make_job(status=ms.SUCCEEDED, attempt=2, finished_at=T0 + timedelta(minutes=2))
        self.assertFalse(ms.error_is_from_earlier_attempt(job))

    def test_a_job_that_succeeded_at_attempt_two_names_attempt_one_in_a_neutral_band(self):
        job = self.job_with_error(ms.SUCCEEDED, 2, max_attempts=3)
        html = self.page(job)
        self.assertIn('data-status-band="earlier-attempt"', html)
        self.assertIn(f'Attempt 1 ended: {LOST}', html)
        self.assertIn('status-band-info', html)
        self.assertNotIn('alert alert-danger', html)
        live = self.initial(html)['job']
        self.assertIsNone(live['reason'])
        self.assertEqual(live['earlier_attempt'], f'Attempt 1 ended: {LOST}')
        self.assertEqual(live['status'], ms.SUCCEEDED)

    def test_the_record_is_left_alone(self):
        job = self.job_with_error(ms.SUCCEEDED, 2, max_attempts=3)
        self.page(job)
        db.session.expire_all()
        job = db.session.get(type(job), job.id)
        self.assertEqual(job.error, LOST)
        self.assertEqual(job.error_i18n['msgid'], lease.RUNNER_LOST)

    def test_after_the_second_attempt_the_text_does_not_say_which_attempt(self):
        job = self.job_with_error(ms.SUCCEEDED, 3, max_attempts=3)
        live = self.initial(self.page(job))['job']
        self.assertEqual(live['earlier_attempt'], f'An earlier attempt ended: {LOST}')

    def test_a_running_retry_shows_the_same_neutral_band(self):
        job = self.job_with_error(ms.RUNNING, 2, max_attempts=3)
        html = self.page(job)
        self.assertIn(f'Attempt 1 ended: {LOST}', html)
        self.assertNotIn('alert alert-danger', html)

    def test_a_job_that_failed_keeps_its_red_error(self):
        for status in (ms.FAILED, ms.DEAD_LETTER):
            with self.subTest(status=status):
                job = self.job_with_error(status, 2, max_attempts=2 if status == ms.DEAD_LETTER else 3)
                html = self.page(job)
                self.assertRegex(html, r'class="alert alert-danger[^"]*"\s+role="alert"')
                self.assertNotIn('data-status-band="earlier-attempt"', html)
                live = self.initial(html)['job']
                self.assertEqual(live['reason'], LOST)
                self.assertIsNone(live['earlier_attempt'])

    def test_a_first_attempt_is_untouched(self):
        job = self.job_with_error(ms.SUCCEEDED, 1)
        html = self.page(job)
        self.assertNotIn('data-status-band="earlier-attempt"', html)
        self.assertEqual(self.initial(html)['job']['reason'], LOST)

    def test_the_text_is_masked_like_the_reason_was(self):
        token = 'glpat-earlier-attempt-1234'
        job = self.make_job(status=ms.SUCCEEDED, attempt=2, task_status='succeeded', max_attempts=3,
                            finished_at=T0 + timedelta(minutes=2),
                            error=f'Clone failed: Authorization: Bearer {token}')
        html = self.page(job)
        self.assertNotIn(token, html)
        self.assertIn('Attempt 1 ended: Clone failed', html)

    def test_the_scan_list_shows_a_muted_line_for_it_and_a_red_one_for_a_failed_job(self):
        succeeded = self.job_with_error(ms.SUCCEEDED, 2, max_attempts=3)
        self.login(self.maintainer.id)
        html = self.client.get('/scans').get_data(as_text=True)
        self.assertIn('<div class="small text-muted" data-earlier-attempt>Attempt 1 ended: ' + LOST + '</div>', html)
        self.assertNotIn(f'<div class="small text-danger">{LOST}</div>', html)
        succeeded.status = ms.DEAD_LETTER
        db.session.commit()
        html = self.client.get('/scans').get_data(as_text=True)
        self.assertIn(f'<div class="small text-danger">{LOST}</div>', html)
        self.assertNotIn('data-earlier-attempt', html)

    def test_the_script_draws_the_same_band_from_the_answer(self):
        source = (STATIC / 'scan_detail.js').read_text(encoding='utf-8')
        self.assertIn('job.earlier_attempt', source)
        self.assertIn("'status-band status-band-info no-print'", source)
        self.assertIn("'earlier-attempt'", source)
        self.assertNotIn('innerHTML', source)
