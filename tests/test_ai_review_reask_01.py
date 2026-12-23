"""
AI-REASK-01 — a new false-positive decision is reviewed as that decision.

Production, 2026-10-22, finding 236792: an analyst marked a Fortify hardcoded password false positive with note A. The
review flagged it and reverted the finding. A minute later the analyst marked it false positive again with note B.
`trigger_ai_review` wrote a new pending row, but `enqueue` matched the finished job on all four identity fields
(finding, flow `false_p`, decision_ref '', fingerprint), and `reopen_for_new_question` re-pointed it at the new row
while keeping note A. The re-run built the same prompt, the response cache answered, and review two flagged with the
first reasoning word for word two seconds later and reverted the finding again. Note B was never reviewed.

Covered here, with `_perform_review` and `_handle_verdict` unmocked and only the model call and the outside world
patched:

1. The production sequence: FP with note A, flagged, reverted; FP again with note B. The second decision has its own
   job (`fp:<new bundle>`), the model is called again with note B and not note A, and a "confirmed" for B keeps the
   finding false positive.
2. The same decision asked about again with other words (a person marking an FP finding again: the bundle in force is
   reused) re-points the known job AND gives it the new note, user and exemption.
3. RUNNING: the same decision is asked again while its job is in flight. The in-flight answer lands on nothing (its
   row was superseded), reverts nothing, and the job is queued again; the next run carries the new note.
4. The catch-up sweep replays a failed false_p row through the job of the row's own decision, not a new '' job
   (AI-REASK-01-F1 does the same for every flow; its risk-acceptance cases are in test_ai_sweep_scope_batch.py).
"""
import os
import sys
import threading
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_lifecycle_12_durable_ai_review_jobs import _DurableJobsBase

NOTE_A = 'JUSTIFICATION-ALPHA deliberately put there, it is a test application'
NOTE_B = 'JUSTIFICATION-BRAVO the value comes from a variable elsewhere'
NOTE_C = 'JUSTIFICATION-CHARLIE same decision, said again'


def _flagged():
    from services.ai_review_service import LLMReviewResult
    return LLMReviewResult(verdict='flagged', reasoning='the hardcoded password is real',
                           routing_detail='test-model',
                           metadata={'assessment': 'reject_false_positive'})


def _confirmed():
    from services.ai_review_service import LLMReviewResult
    return LLMReviewResult(verdict='confirmed', reasoning='the value is not the real password',
                           routing_detail='test-model',
                           metadata={'assessment': 'uphold_false_positive'})


class AIReviewReAskTestCase(_DurableJobsBase):

    # -- helpers -----------------------------------------------------------

    def _mark_fp(self, finding_id, note):
        from services.finding_state_service import transition_finding_status
        from utils.audit import system_actor
        ok, err = transition_finding_status(
            self.db.session, finding_id, 'false_p', True,
            actor=system_actor('AI-REASK-01 analyst'),
            actor_email='analyst@t.com', actor_name='Analyst', reason=note)
        self.assertTrue(ok, err)
        self.db.session.commit()

    def _bundle_id(self, finding_id):
        from services.finding_state_service import false_positive_bundle_in_force
        bundle = false_positive_bundle_in_force(self.db.session, finding_id)
        return bundle.id if bundle is not None else None

    def _trigger(self, finding_id, note, *, is_sec_admin=False, email='analyst@t.com', name='Analyst'):
        from services.ai_review_service import trigger_ai_review
        with patch('services.ai_review_service._dispatch_job'):
            return trigger_ai_review(self.app, finding_id, 'false_p', email, name, note,
                                     is_sec_admin=is_sec_admin)

    def _run(self, job_id, llm_side_effect):
        """One run_job with the model patched; the verdict is applied for real. Returns (outcome, llm mock)."""
        from services.ai_review_service import run_job
        with patch('services.ai_review_service._call_llm', side_effect=llm_side_effect) as llm, \
             patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.finding_ai_scope_allows', return_value=True), \
             patch('services.ai_review_service._resolve_repository',
                   return_value=MagicMock(path='group/repo')), \
             patch('services.ai_review_service._read_source_file', return_value='password = "secretpassword"'), \
             patch('services.ai_review_service._guard_interactive_reversal',
                   side_effect=lambda result, *args, **kwargs: result), \
             patch('services.ai_review_service._open_review_case'), \
             patch('services.ai_review_service._send_result_email', return_value=True), \
             patch('services.ai_review_service._add_bot_note', return_value=True), \
             patch('services.ai_review_service._log_ai_audit'), \
             patch('services.ai_review_service._maybe_auto_apply_false_positive'):
            outcome = run_job(self.app, job_id)
        self.db.session.expire_all()
        return outcome, llm

    @staticmethod
    def _prompt_of(llm, call=0):
        return llm.call_args_list[call].args[0]

    def _finding_row(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding_id)

    # -- 1. the production sequence ------------------------------------------

    def test_a_second_fp_decision_with_a_new_note_is_judged_on_that_note(self):
        from models.dashboard import AIReview, AIReviewJob

        finding = self._finding('Password Management: Hardcoded Password')
        self._mark_fp(finding.id, NOTE_A)
        first_bundle = self._bundle_id(finding.id)
        first_job_id = self._trigger(finding.id, NOTE_A)
        first_job = self.db.session.get(AIReviewJob, first_job_id)
        self.assertEqual(first_job.decision_ref, f'fp:{first_bundle}')
        first_review_id = first_job.review_id

        outcome, llm = self._run(first_job_id, [_flagged()])
        self.assertEqual(outcome, 'success')
        self.assertIn(NOTE_A, self._prompt_of(llm))
        self.assertFalse(self._finding_row(finding.id).false_p, 'the flagged review reverts the decision')
        self.assertTrue(self.db.session.get(AIReview, first_review_id).reverted)

        # The analyst marks it false positive again, with a new justification.
        self._mark_fp(finding.id, NOTE_B)
        second_bundle = self._bundle_id(finding.id)
        self.assertNotEqual(second_bundle, first_bundle, 'a new decision is recorded on a new bundle')
        second_job_id = self._trigger(finding.id, NOTE_B)

        self.assertIsNotNone(second_job_id)
        self.assertNotEqual(second_job_id, first_job_id, 'a new decision is a new job, not the earlier one reopened')
        second_job = self.db.session.get(AIReviewJob, second_job_id)
        self.assertEqual(second_job.decision_ref, f'fp:{second_bundle}')
        self.assertEqual(second_job.user_note, NOTE_B)
        self.assertEqual(self.db.session.get(AIReviewJob, first_job_id).user_note, NOTE_A,
                         'the earlier job keeps the record of the earlier question')
        second_review_id = second_job.review_id
        self.assertNotEqual(second_review_id, first_review_id)

        outcome, llm = self._run(second_job_id, [_confirmed()])
        self.assertEqual(outcome, 'success')
        self.assertEqual(llm.call_count, 1, 'the new decision gets its own model call')
        prompt = self._prompt_of(llm)
        self.assertIn(NOTE_B, prompt)
        self.assertNotIn(NOTE_A, prompt)
        review = self.db.session.get(AIReview, second_review_id)
        self.assertEqual(review.verdict, 'confirmed')
        self.assertEqual(review.decision_ref, f'fp:{second_bundle}')
        self.assertFalse(review.reverted)
        self.assertTrue(self._finding_row(finding.id).false_p, 'a confirmed review keeps the false positive')

    # -- 2. the same decision asked again, in other words --------------------

    def test_the_same_decision_asked_again_carries_the_new_context(self):
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs

        finding = self._finding('same decision')
        self._mark_fp(finding.id, NOTE_A)
        job_id = self._trigger(finding.id, NOTE_A)
        owner = ai_review_jobs.claim_job(self.db.session, job_id)
        ai_review_jobs.mark_succeeded(self.db.session, job_id, owner=owner)

        # Marked again while still a false positive: the bundle in force is reused, so it is the same decision.
        bundle = self._bundle_id(finding.id)
        self._mark_fp(finding.id, NOTE_C)
        self.assertEqual(self._bundle_id(finding.id), bundle)
        again = self._trigger(finding.id, NOTE_C, is_sec_admin=True, email='lead@t.com', name='Lead')

        self.assertEqual(again, job_id, 'the same decision over the same evidence is the same job')
        self.db.session.expire_all()
        job = self.db.session.get(AIReviewJob, job_id)
        newest = (self.db.session.query(AIReview).filter_by(finding_id=finding.id)
                  .order_by(AIReview.id.desc()).first())
        self.assertEqual(job.status, AIReviewJob.STATUS_QUEUED)
        self.assertEqual(job.review_id, newest.id)
        self.assertEqual((job.user_note, job.user_email, job.user_name, job.is_sec_admin),
                         (NOTE_C, 'lead@t.com', 'Lead', True))

        outcome, llm = self._run(job_id, [_confirmed()])
        self.assertEqual(outcome, 'success')
        self.assertIn(NOTE_C, self._prompt_of(llm))
        self.assertNotIn(NOTE_A, self._prompt_of(llm))

    def test_reopen_keeps_the_stored_context_its_caller_does_not_name(self):
        from models.dashboard import AIReviewJob
        from services import ai_review_jobs

        finding = self._finding('reopen defaults')
        job, _ = self._enqueue(finding.id, decision_ref='fp:7', user_note=NOTE_A, is_sec_admin=True)
        self.db.session.commit()
        self.assertTrue(ai_review_jobs.reopen_for_new_question(self.db.session, job.id, review_id=None))
        job = self.db.session.get(AIReviewJob, job.id)
        self.assertEqual((job.user_note, job.user_email, job.is_sec_admin), (NOTE_A, 'analyst@t.com', True))

    # -- 3. RUNNING ----------------------------------------------------------

    def test_a_re_ask_while_the_job_runs_queues_it_again_for_the_new_question(self):
        from models.dashboard import AIReview, AIReviewJob

        finding = self._finding('re-ask in flight')
        self._mark_fp(finding.id, NOTE_A)
        job_id = self._trigger(finding.id, NOTE_A)
        first_review_id = self.db.session.get(AIReviewJob, job_id).review_id
        app = self.app
        finding_id = finding.id
        reask = {}

        def re_ask_from_another_request():
            # Another request, its own session: the analyst asks again while the model is still answering.
            with app.app_context():
                from models import db
                try:
                    reask['job_id'] = self._trigger(finding_id, NOTE_C)
                finally:
                    db.session.remove()

        def llm_answers_after_the_re_ask(prompt, **kwargs):
            thread = threading.Thread(target=re_ask_from_another_request)
            thread.start()
            thread.join(timeout=30)
            self.assertFalse(thread.is_alive(), 'the re-ask must not wait on the running review')
            return _flagged()

        outcome, llm = self._run(job_id, llm_answers_after_the_re_ask)

        self.assertIsNone(reask.get('job_id'), 'an in-flight job is not dispatched a second time')
        self.assertEqual(outcome, 'requeued')
        self.assertIn(NOTE_A, self._prompt_of(llm))
        job = self.db.session.get(AIReviewJob, job_id)
        self.assertEqual(job.status, AIReviewJob.STATUS_QUEUED, 'the job runs again for the new question')
        self.assertIsNone(job.lease_owner)
        self.assertEqual(job.user_note, NOTE_C)
        second_review_id = job.review_id
        self.assertNotEqual(second_review_id, first_review_id)
        self.assertEqual(self.db.session.get(AIReview, first_review_id).verdict, 'superseded')
        self.assertEqual(self.db.session.get(AIReview, second_review_id).verdict, 'pending',
                         'the old question answer does not land on the new row')
        self.assertTrue(self._finding_row(finding.id).false_p,
                        'an answer to the superseded question reverts nothing')

        outcome, llm = self._run(job_id, [_confirmed()])
        self.assertEqual(outcome, 'success')
        self.assertIn(NOTE_C, self._prompt_of(llm))
        self.assertNotIn(NOTE_A, self._prompt_of(llm))
        self.assertEqual(self.db.session.get(AIReview, second_review_id).verdict, 'confirmed')
        self.assertEqual(self.db.session.get(AIReviewJob, job_id).status, AIReviewJob.STATUS_SUCCEEDED)
        self.assertTrue(self._finding_row(finding.id).false_p)

    def test_requeue_after_reask_needs_the_lease_and_a_rebinding(self):
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs

        finding = self._finding('requeue guard')
        self._mark_fp(finding.id, NOTE_A)
        job_id = self._trigger(finding.id, NOTE_A)
        review_id = self.db.session.get(AIReviewJob, job_id).review_id
        owner = ai_review_jobs.claim_job(self.db.session, job_id)

        self.assertFalse(ai_review_jobs.requeue_after_reask(
            self.db.session, job_id, owner=owner, ran_for_review_id=review_id), 'not re-pointed: nothing to do')
        self.assertFalse(ai_review_jobs.requeue_after_reask(
            self.db.session, job_id, owner='someone-else', ran_for_review_id=review_id - 1),
            'a worker without the lease does not touch the job')
        self.assertEqual(self.db.session.get(AIReviewJob, job_id).status, AIReviewJob.STATUS_RUNNING)

        # Re-pointed, and the old run resolved the new row to 'failed' on its way out.
        self._trigger(finding.id, NOTE_C)
        self.db.session.expire_all()
        new_review_id = self.db.session.get(AIReviewJob, job_id).review_id
        self.db.session.get(AIReview, new_review_id).verdict = 'failed'
        self.db.session.commit()
        self.assertTrue(ai_review_jobs.requeue_after_reask(
            self.db.session, job_id, owner=owner, ran_for_review_id=review_id))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReviewJob, job_id).status, AIReviewJob.STATUS_QUEUED)
        self.assertEqual(self.db.session.get(AIReview, new_review_id).verdict, 'pending')

    # -- 4. the catch-up sweep keys a false_p replay on the row's decision --

    def test_the_sweep_replays_a_failed_fp_row_through_its_own_job(self):
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs
        from services.ai_review_service import _finished_job_finding_ids, _sweep_decision_ref

        finding = self._finding('sweep')
        self._mark_fp(finding.id, NOTE_A)
        job_id = self._trigger(finding.id, NOTE_A)
        job = self.db.session.get(AIReviewJob, job_id)
        review = self.db.session.get(AIReview, job.review_id)
        self.assertEqual(_sweep_decision_ref('false_p', review), job.decision_ref)
        # AI-REASK-01-F1: the row's own ref for every flow, not '' outside false_p.
        self.assertEqual(_sweep_decision_ref('risk_accepted', review), job.decision_ref)
        self.assertEqual(_sweep_decision_ref('false_p', None), '')

        # The job gave up (dead letter) and its row shows 'failed'.
        job.status = AIReviewJob.STATUS_DEAD_LETTER
        job.attempts = ai_review_jobs.MAX_ATTEMPTS
        review.verdict = 'failed'
        self.db.session.commit()

        pending = [(finding.id, 'App', 'false_p', 'analyst@t.com', 'Analyst', review.id)]
        self.assertEqual(_finished_job_finding_ids(pending), {finding.id},
                         "the row's own dead-lettered job is finished; a '' job would not be")


if __name__ == '__main__':
    unittest.main()
