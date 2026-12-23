"""
A provider failure is retried for real.

A failed model call resolves the job's pending AIReview row to 'failed'
(`_mark_review_failed`) and `run_job` then calls `mark_failed` (FAILED, backoff).
When the backoff expired the same job ran again, but the reviewer refuses to run
on a row that is not 'pending' (`_still_owns_pending_review`), so the attempt
returned 'skipped' before any provider call, `run_job` recorded a success, the
dead letter was unreachable and Job Health counted a skip.

These tests run `_perform_review` and `_review_one_batch_finding` unmocked, with
only the model call (`_call_llm`) and the outside world patched.
"""
import os
import sys
import unittest
from datetime import timedelta
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_lifecycle_12_durable_ai_review_jobs import _DurableJobsBase


def _no_verdict():
    from services.ai_review_service import LLMReviewResult
    return LLMReviewResult(verdict=None, reasoning=None, metadata={})


def _confirmed():
    from services.ai_review_service import LLMReviewResult
    return LLMReviewResult(verdict='confirmed', reasoning='the decision is sound',
                           routing_detail='test-model', metadata={})


class AIJobRetryTestCase(_DurableJobsBase):

    # -- helpers -----------------------------------------------------------

    def _review_and_job(self, flow):
        from models.dashboard import AIReview
        from services import ai_review_jobs
        finding = self._finding(f'retry-{flow}')
        decision_ref = 'fp:1' if flow != 'AUTO_TRIAGE' else None
        review = AIReview(finding_id=finding.id, status_type=flow,
                          user_email='analyst@t.com', user_name='Analyst',
                          verdict='pending', reasoning='pending',
                          decision_ref=decision_ref)
        self.db.session.add(review)
        self.db.session.commit()
        job, _ = self._enqueue(
            finding.id, flow=flow, review_id=review.id,
            decision_ref=decision_ref or '',
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding))
        return finding, review, job

    def _make_due(self, job_id):
        from sqlalchemy import update
        from models.dashboard import AIReviewJob
        from services import ai_review_jobs
        self.db.session.execute(
            update(AIReviewJob).where(AIReviewJob.id == job_id)
            .values(next_attempt_at=ai_review_jobs._now() - timedelta(seconds=1)))
        self.db.session.commit()

    def _attempt(self, job_id, llm_results):
        """One run_job with the model patched; returns (outcome, llm mock)."""
        from services.ai_review_service import run_job
        with patch('services.ai_review_service._call_llm', side_effect=llm_results) as llm, \
             patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.finding_ai_scope_allows', return_value=True), \
             patch('services.ai_review_service._resolve_repository',
                   return_value=MagicMock(path='group/repo')), \
             patch('services.ai_review_service._read_source_file', return_value='print(1)'), \
             patch('services.ai_review_service._open_review_case'), \
             patch('services.ai_review_service._handle_verdict', return_value=(False, False)), \
             patch('services.ai_review_service._send_result_email', return_value=True), \
             patch('services.ai_review_service._add_bot_note', return_value=True), \
             patch('services.ai_review_service._log_ai_audit'), \
             patch('services.ai_review_service._maybe_auto_apply_false_positive'):
            outcome = run_job(self.app, job_id)
        self.db.session.expire_all()
        return outcome, llm

    def _three_failures(self, flow):
        from models.dashboard import AIReview, AIReviewJob
        _finding, review, job = self._review_and_job(flow)
        calls = 0
        outcomes = []
        for _ in range(3):
            self._make_due(job.id)
            outcome, llm = self._attempt(job.id, [_no_verdict()])
            calls += llm.call_count
            outcomes.append(outcome)
        self.assertEqual(outcomes, ['failed', 'failed', 'failed'])
        self.assertEqual(calls, 3, 'the provider must be called on every attempt')
        row = self.db.session.get(AIReviewJob, job.id)
        self.assertEqual(row.status, AIReviewJob.STATUS_DEAD_LETTER)
        self.assertEqual(row.attempts, 3)
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'failed')

    # -- the retry really calls the provider --------------------------------

    def test_interactive_flow_calls_the_provider_on_each_of_three_attempts(self):
        self._three_failures('false_p')

    def test_auto_triage_flow_calls_the_provider_on_each_of_three_attempts(self):
        self._three_failures('AUTO_TRIAGE')

    def test_the_retry_after_a_failure_is_not_a_skip(self):
        from models.dashboard import AIReview, AIReviewJob
        _finding, review, job = self._review_and_job('false_p')
        outcome, _ = self._attempt(job.id, [_no_verdict()])
        self.assertEqual(outcome, 'failed')
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'failed')
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).status,
                         AIReviewJob.STATUS_FAILED)

        self._make_due(job.id)
        outcome, llm = self._attempt(job.id, [_no_verdict()])
        self.assertEqual(outcome, 'failed')
        self.assertEqual(llm.call_count, 1)

    # -- success on a later attempt -----------------------------------------

    def _second_attempt_succeeds(self, flow):
        from models.dashboard import AIReview, AIReviewJob
        _finding, review, job = self._review_and_job(flow)
        outcome, _ = self._attempt(job.id, [_no_verdict()])
        self.assertEqual(outcome, 'failed')

        self._make_due(job.id)
        outcome, llm = self._attempt(job.id, [_confirmed()])
        self.assertEqual(outcome, 'success')
        self.assertEqual(llm.call_count, 1)
        row = self.db.session.get(AIReview, review.id)
        self.assertEqual(row.verdict, 'confirmed')
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).status,
                         AIReviewJob.STATUS_SUCCEEDED)

    def test_interactive_flow_success_on_the_second_attempt_writes_the_verdict(self):
        self._second_attempt_succeeds('false_p')

    def test_auto_triage_flow_success_on_the_second_attempt_writes_the_verdict(self):
        self._second_attempt_succeeds('AUTO_TRIAGE')

    # -- the reopen is conditional and only this job's own row ---------------

    def test_a_row_that_moved_on_is_not_reopened(self):
        from models.dashboard import AIReview
        from services import ai_review_jobs
        _finding, review, job = self._review_and_job('false_p')
        review.verdict = 'confirmed'
        job.attempts = 1
        self.db.session.commit()
        self.assertFalse(ai_review_jobs.reopen_review_for_retry(self.db.session, job))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'confirmed')

    def test_the_first_attempt_never_touches_the_row(self):
        from models.dashboard import AIReview
        from services import ai_review_jobs
        _finding, review, job = self._review_and_job('false_p')
        review.verdict = 'failed'
        self.db.session.commit()
        self.assertEqual(job.attempts, 0)
        self.assertFalse(ai_review_jobs.reopen_review_for_retry(self.db.session, job))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'failed')

    def test_a_newer_pending_row_for_the_flow_blocks_the_reopen(self):
        from models.dashboard import AIReview
        from services import ai_review_jobs
        finding, review, job = self._review_and_job('false_p')
        review.verdict = 'failed'
        job.attempts = 1
        self.db.session.add(AIReview(
            finding_id=finding.id, status_type='false_p', user_email='analyst@t.com',
            user_name='Analyst', verdict='pending', reasoning='newer', decision_ref='fp:2'))
        self.db.session.commit()
        self.assertFalse(ai_review_jobs.reopen_review_for_retry(self.db.session, job))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'failed')

    # -- the catch-up sweep ---------------------------------------------------

    def _sweep(self):
        from services.ai_review_service import run_ai_review_catchup_sweep
        with patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.finding_ids_ai_scope_allowed',
                   side_effect=lambda ids, session=None: set(ids)):
            run_ai_review_catchup_sweep(self.app)
        self.db.session.expire_all()

    def _failed_auto_triage(self, job_status):
        """A finding whose AUTO_TRIAGE review failed and whose identity-matched
        job (same fingerprint the sweep computes) is in `job_status`, or no job."""
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs
        from services.ai_review_service import AI_REVIEW_PROMPT_VERSION
        finding = self._finding('swept')
        review = AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE',
                          user_email='system@ai-review', user_name='AI-Review-Bot',
                          verdict='failed', reasoning='The AI model call failed')
        self.db.session.add(review)
        self.db.session.commit()
        if job_status is not None:
            job, _ = self._enqueue(
                finding.id, flow='AUTO_TRIAGE', review_id=review.id,
                evidence_fingerprint=ai_review_jobs.evidence_fingerprint(
                    finding, prompt_version=AI_REVIEW_PROMPT_VERSION))
            job.status = job_status
            self.db.session.commit()
        return finding, review

    def test_a_sweep_with_a_dead_lettered_job_leaves_the_row_failed(self):
        from models.dashboard import AIReview, AIReviewJob
        _finding, review = self._failed_auto_triage(AIReviewJob.STATUS_DEAD_LETTER)
        self._sweep()
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'failed')

    def test_a_sweep_with_a_succeeded_job_leaves_the_row_failed(self):
        from models.dashboard import AIReview, AIReviewJob
        _finding, review = self._failed_auto_triage(AIReviewJob.STATUS_SUCCEEDED)
        self._sweep()
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'failed')

    def test_a_sweep_with_no_job_still_schedules_the_retry(self):
        from models.dashboard import AIReview, AIReviewJob
        finding, review = self._failed_auto_triage(None)
        self._sweep()
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'pending')
        self.assertEqual(
            self.db.session.query(AIReviewJob).filter_by(finding_id=finding.id).count(), 1)


if __name__ == '__main__':
    unittest.main()
