"""
Lifecycle 12 — AI review work that survives a restart.

An AI review was a daemon thread plus a row stuck at `verdict='pending'`. A pod
restart took the thread and left the row orphaned forever: nothing knew work had
been promised, so nothing retried it and nothing reported it missing.

Three more things fell out of the same design:

* `trigger_ai_review` DELETED the finding's pending rows before inserting its
  own, so a newer decision destroyed the record that an older review had ever
  been asked for;
* the analyst's note and their sec_admin exemption were never stored, so the
  catch-up sweep replayed reviews with an empty note and `is_sec_admin=False` —
  judging a different decision than the one a human actually made;
* every import opened its own worker pool and every retry click spawned its own
  thread, so there was no ceiling on concurrent model calls at all.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _naive(dt=None):
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)

from tests import pg_support


class _DurableJobsBase(unittest.TestCase):
    """Isolated two-bind SQLite app; no network."""

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENAI_API_KEY', 'fake-key')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _finding(self, title="SQLi"):
        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool, NativeTest, NativeFinding)
        pt = self.db.session.query(NativeProduct).first()
        if pt is None:
            pt = NativeProduct(name="Portfolio"); self.db.session.add(pt); self.db.session.flush()
            proj = NativeProject(name="App", prod_type_id=pt.id)
            self.db.session.add(proj); self.db.session.flush()
            env = NativeEnvironment(name="dev", product_id=proj.id)
            self.db.session.add(env); self.db.session.flush()
            tool = NativeScanTool(name="SARIF")
            self.db.session.add(tool); self.db.session.flush()
            self._test = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                                    scan_date=date.today())
            self.db.session.add(self._test); self.db.session.flush()
        f = NativeFinding(test_id=self._test.id, title=title, severity="High",
                          date=date.today(), file_path="app.py", line=10, active=True,
                          risk_level="medium")
        self.db.session.add(f); self.db.session.commit()
        return f

    def _enqueue(self, finding_id, flow='false_p', **kw):
        from services import ai_review_jobs
        kw.setdefault('user_email', 'analyst@t.com')
        kw.setdefault('user_name', 'Analyst')
        job, created = ai_review_jobs.enqueue(self.db.session, finding_id=finding_id,
                                              flow=flow, **kw)
        return job, created

    def _jobs(self):
        from models.dashboard import AIReviewJob
        return self.db.session.query(AIReviewJob).order_by(AIReviewJob.id.asc()).all()


class Lifecycle12DurableJobsTestCase(_DurableJobsBase):

    # =====================================================================
    # 1. The work is durable and identified
    # =====================================================================

    def test_the_same_question_enqueues_once(self):
        f = self._finding()
        job, created = self._enqueue(f.id, decision_ref='ra_revision:1', evidence_fingerprint='abc')
        again, created_again = self._enqueue(f.id, decision_ref='ra_revision:1', evidence_fingerprint='abc')
        self.assertTrue(created)
        self.assertFalse(created_again)
        self.assertEqual(again.id, job.id)
        self.assertEqual(len(self._jobs()), 1)

    def test_a_new_decision_is_a_different_job(self):
        f = self._finding()
        self._enqueue(f.id, decision_ref='ra_revision:1', evidence_fingerprint='abc')
        self._enqueue(f.id, decision_ref='ra_revision:2', evidence_fingerprint='abc')
        self.assertEqual(len(self._jobs()), 2)

    def test_changed_evidence_is_a_different_job(self):
        """Same decision, different evidence, is a genuinely different question
        — reusing the old answer would answer it from stale material."""
        f = self._finding()
        self._enqueue(f.id, decision_ref='ra_revision:1', evidence_fingerprint='abc')
        self._enqueue(f.id, decision_ref='ra_revision:1', evidence_fingerprint='def')
        self.assertEqual(len(self._jobs()), 2)

    def test_the_evidence_fingerprint_follows_the_finding(self):
        from services.ai_review_jobs import evidence_fingerprint
        f = self._finding()
        before = evidence_fingerprint(f)
        f.description = "now with a proof of concept"
        self.db.session.commit()
        self.assertNotEqual(before, evidence_fingerprint(f))
        self.assertEqual(evidence_fingerprint(None), '')

    # =====================================================================
    # 2. A dead worker's job is recovered
    # =====================================================================

    def test_only_one_worker_claims_a_job(self):
        from services import ai_review_jobs
        f = self._finding()
        self._enqueue(f.id)
        first = ai_review_jobs.claim_batch(self.db.session, owner='w1')
        second = ai_review_jobs.claim_batch(self.db.session, owner='w2')
        self.assertEqual(len(first), 1)
        self.assertEqual(second, [])

    def test_a_dead_workers_job_is_reclaimed_when_its_lease_expires(self):
        """The bug this replaces: the work vanished with the process and the
        AIReview row sat at 'pending' forever."""
        from services import ai_review_jobs
        f = self._finding()
        self._enqueue(f.id)
        ai_review_jobs.claim_batch(self.db.session, owner='dead', lease_seconds=1)

        later = _naive() + timedelta(seconds=60)
        recovered = ai_review_jobs.claim_batch(self.db.session, owner='w2', now=later)
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0].lease_owner, 'w2')

    def test_a_finished_job_is_not_reclaimed(self):
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        self._enqueue(f.id)
        job = ai_review_jobs.claim_batch(self.db.session, owner='w1')[0]
        self.assertTrue(ai_review_jobs.mark_succeeded(self.db.session, job.id, owner='w1'))

        self.db.session.expire_all()
        self.assertEqual(self._jobs()[0].status, AIReviewJob.STATUS_SUCCEEDED)
        self.assertEqual(ai_review_jobs.claim_batch(
            self.db.session, owner='w2', now=_naive() + timedelta(days=1)), [])

    def test_a_result_is_recorded_only_by_the_lease_holder(self):
        from services import ai_review_jobs
        f = self._finding()
        self._enqueue(f.id)
        job = ai_review_jobs.claim_batch(self.db.session, owner='w1')[0]
        self.assertFalse(ai_review_jobs.mark_succeeded(self.db.session, job.id, owner='w2'))
        self.assertTrue(ai_review_jobs.mark_succeeded(self.db.session, job.id, owner='w1'))

    # =====================================================================
    # 3. Retryable failure, terminal result, and no infinite retry
    # =====================================================================

    def test_a_provider_outage_is_retried_with_bounded_backoff(self):
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        self._enqueue(f.id)
        job = ai_review_jobs.claim_batch(self.db.session, owner='w1')[0]
        status = ai_review_jobs.mark_failed(self.db.session, job.id, 'provider 503', owner='w1')

        self.assertEqual(status, AIReviewJob.STATUS_FAILED)
        self.db.session.expire_all()
        row = self._jobs()[0]
        self.assertEqual(row.attempts, 1)
        self.assertEqual(ai_review_jobs.claim_batch(self.db.session, owner='w2'), [],
                         "not due yet")
        due = row.next_attempt_at + timedelta(seconds=1)
        self.assertEqual(len(ai_review_jobs.claim_batch(self.db.session, owner='w2', now=due)), 1)

    def test_repeated_failure_stops_instead_of_retrying_forever(self):
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        self._enqueue(f.id)
        job_id = self._jobs()[0].id
        status = None
        for attempt in range(ai_review_jobs.MAX_ATTEMPTS):
            claimed = ai_review_jobs.claim_batch(
                self.db.session, owner='w1', now=_naive() + timedelta(seconds=10 ** 4 * (attempt + 1)))
            self.assertEqual(len(claimed), 1, f"attempt {attempt}")
            status = ai_review_jobs.mark_failed(self.db.session, job_id, 'always down', owner='w1')

        self.assertEqual(status, AIReviewJob.STATUS_DEAD_LETTER)
        self.assertEqual(ai_review_jobs.claim_batch(
            self.db.session, owner='w1', now=_naive() + timedelta(days=30)), [])

    def test_an_under_evidenced_answer_is_terminal_not_a_failure(self):
        """A truncated or under-evidenced response is a real answer: the
        evidence cannot settle the question. Retrying it automatically just
        spends money to be told the same thing."""
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        self._enqueue(f.id)
        job = ai_review_jobs.claim_batch(self.db.session, owner='w1')[0]
        self.assertTrue(ai_review_jobs.mark_manual_review(
            self.db.session, job.id, owner='w1', reason='truncated response'))

        self.db.session.expire_all()
        self.assertEqual(self._jobs()[0].status, AIReviewJob.STATUS_MANUAL_REVIEW)
        self.assertEqual(ai_review_jobs.claim_batch(
            self.db.session, owner='w1', now=_naive() + timedelta(days=1)), [],
            "manual review is terminal until a person asks again")

    def test_a_person_can_explicitly_retry_a_terminal_job(self):
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        self._enqueue(f.id)
        job = ai_review_jobs.claim_batch(self.db.session, owner='w1')[0]
        ai_review_jobs.mark_manual_review(self.db.session, job.id, owner='w1', reason='truncated')

        self.assertTrue(ai_review_jobs.requeue(self.db.session, job.id))
        self.db.session.expire_all()
        self.assertEqual(self._jobs()[0].status, AIReviewJob.STATUS_QUEUED)
        self.assertEqual(len(ai_review_jobs.claim_batch(self.db.session, owner='w1')), 1)

    def test_a_running_job_cannot_be_requeued_behind_its_workers_back(self):
        from services import ai_review_jobs
        f = self._finding()
        self._enqueue(f.id)
        job = ai_review_jobs.claim_batch(self.db.session, owner='w1')[0]
        self.assertFalse(ai_review_jobs.requeue(self.db.session, job.id))

    # =====================================================================
    # 4. The three-day boundary and the concurrency ceiling
    # =====================================================================

    def test_work_older_than_the_discovery_window_moves_to_the_backlog(self):
        """The sweep only discovers findings from the last three days, so
        anything still unresolved past that would sit queued forever with
        nobody looking."""
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        self._enqueue(f.id)
        job = self._jobs()[0]
        job.created_at = _naive() - timedelta(days=5)
        self.db.session.commit()

        moved = ai_review_jobs.escalate_stale_jobs(self.db.session, older_than_days=3)
        self.assertEqual(moved, 1)
        self.db.session.expire_all()
        row = self._jobs()[0]
        self.assertEqual(row.status, AIReviewJob.STATUS_MANUAL_REVIEW)
        self.assertIn('manual backlog', row.last_error)

    def test_work_inside_the_window_is_left_alone(self):
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        self._enqueue(f.id)
        self.assertEqual(ai_review_jobs.escalate_stale_jobs(self.db.session, older_than_days=3), 0)
        self.assertEqual(self._jobs()[0].status, AIReviewJob.STATUS_QUEUED)

    def test_the_concurrency_ceiling_is_enforced_across_the_deployment(self):
        """Previously: one worker pool per import plus one thread per retry
        click, which is no ceiling at all."""
        from services import ai_review_jobs
        self.settings.set('AI_REVIEW_MAX_CONCURRENT_JOBS', '2')
        for i in range(5):
            self._enqueue(self._finding(title=f"F{i}").id)

        first = ai_review_jobs.claim_batch(self.db.session, owner='w1')
        self.assertEqual(len(first), 2)
        self.assertEqual(ai_review_jobs.claim_batch(self.db.session, owner='w2'), [],
                         "the ceiling counts work already in flight, not per worker")

        ai_review_jobs.mark_succeeded(self.db.session, first[0].id, owner='w1')
        self.assertEqual(len(ai_review_jobs.claim_batch(self.db.session, owner='w2')), 1)

    def test_an_expired_lease_does_not_count_against_the_ceiling(self):
        from services import ai_review_jobs
        self.settings.set('AI_REVIEW_MAX_CONCURRENT_JOBS', '1')
        self._enqueue(self._finding(title="A").id)
        self._enqueue(self._finding(title="B").id)

        ai_review_jobs.claim_batch(self.db.session, owner='dead', lease_seconds=1)
        later = _naive() + timedelta(seconds=60)
        self.assertEqual(len(ai_review_jobs.claim_batch(self.db.session, owner='w2', now=later)), 1)

    # =====================================================================
    # 5. A newer decision supersedes; it does not erase
    # =====================================================================

    def test_a_newer_decision_supersedes_the_older_job(self):
        from services import ai_review_jobs
        from models.dashboard import AIReviewJob
        f = self._finding()
        old_job, _ = self._enqueue(f.id, decision_ref='ra_revision:1')
        new_job, _ = self._enqueue(f.id, decision_ref='ra_revision:2')

        ai_review_jobs.supersede_open_jobs(self.db.session, f.id, 'false_p', keep_job_id=new_job.id)

        self.db.session.expire_all()
        by_id = {j.id: j for j in self._jobs()}
        self.assertEqual(by_id[old_job.id].status, AIReviewJob.STATUS_SUPERSEDED)
        self.assertEqual(by_id[new_job.id].status, AIReviewJob.STATUS_QUEUED)
        self.assertEqual(len(self._jobs()), 2,
                         "the older question is kept on record, not deleted")

    def test_trigger_supersedes_the_previous_pending_review_instead_of_deleting_it(self):
        """`trigger_ai_review` used to DELETE the finding's pending rows, so a
        newer decision destroyed the record that an older review was ever
        asked for."""
        from services.ai_review_service import trigger_ai_review, VERDICT_SUPERSEDED
        from models.dashboard import AIReview
        f = self._finding()

        with patch('services.ai_review_service.threading.Thread'):
            trigger_ai_review(self.app, f.id, 'false_p', 'first@t.com', 'First',
                              'original note', decision_ref='fp:1')
            trigger_ai_review(self.app, f.id, 'false_p', 'second@t.com', 'Second',
                              'new note', decision_ref='fp:2')

        rows = (self.db.session.query(AIReview)
                .filter_by(finding_id=f.id).order_by(AIReview.id.asc()).all())
        self.assertEqual(len(rows), 2, "the earlier question must still be on record")
        self.assertEqual(rows[0].verdict, VERDICT_SUPERSEDED)
        self.assertEqual(rows[1].verdict, 'pending')

    def test_asking_for_the_same_review_again_actually_runs_it(self):
        """Regression: the second request left the review pending forever.

        `enqueue` keys a job on (finding, flow, decision_ref,
        evidence_fingerprint). Asking the same question twice with nothing
        about the finding changed matches all four, so it returns the FINISHED
        job rather than creating one — while trigger_ai_review has already
        written a new pending AIReview row. That job is terminal, so the claim
        refuses it and nothing runs. Confirmed live on finding #173946.
        """
        from services.ai_review_service import trigger_ai_review
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs

        f = self._finding()

        with patch('services.ai_review_service.threading.Thread'):
            first_job_id = trigger_ai_review(self.app, f.id, 'false_p', 'a@t.com', 'A',
                                             'note', decision_ref='fp:1')

        # The first review reaches a terminal state, as a needs_review does.
        owner = ai_review_jobs.claim_job(self.db.session, first_job_id)
        ai_review_jobs.mark_manual_review(self.db.session, first_job_id, owner=owner,
                                          reason='the model could not decide')
        self.assertEqual(self.db.session.get(AIReviewJob, first_job_id).status,
                         AIReviewJob.STATUS_MANUAL_REVIEW)

        # Same question, asked again by a person.
        with patch('services.ai_review_service.threading.Thread'):
            second_job_id = trigger_ai_review(self.app, f.id, 'false_p', 'a@t.com', 'A',
                                              'note', decision_ref='fp:1')

        self.assertEqual(second_job_id, first_job_id,
                         "identity is unchanged, so it is the same job")

        job = self.db.session.get(AIReviewJob, first_job_id)
        newest_review = (self.db.session.query(AIReview)
                         .filter_by(finding_id=f.id)
                         .order_by(AIReview.id.desc()).first())

        self.assertEqual(job.status, AIReviewJob.STATUS_QUEUED,
                         "a terminal job must go back to queued to be claimable")
        self.assertEqual(job.review_id, newest_review.id,
                         "the verdict must land on the row the UI is showing")
        self.assertEqual(newest_review.verdict, 'pending')
        self.assertIsNone(job.finished_at)
        self.assertIsNotNone(ai_review_jobs.claim_job(self.db.session, first_job_id),
                             "and it must actually be claimable now")

    def test_a_re_ask_does_not_reset_a_job_that_is_still_running(self):
        """Resetting a leased job would race its worker. The job is only
        re-pointed; `run_job` queues it again when the in-flight run ends
        (AI-REASK-01, tests/test_ai_review_reask_01.py)."""
        from services.ai_review_service import trigger_ai_review
        from models.dashboard import AIReview, AIReviewJob
        from services import ai_review_jobs

        f = self._finding()
        with patch('services.ai_review_service.threading.Thread'):
            job_id = trigger_ai_review(self.app, f.id, 'false_p', 'a@t.com', 'A',
                                       'note', decision_ref='fp:1')

        owner = ai_review_jobs.claim_job(self.db.session, job_id)
        self.assertIsNotNone(owner)
        self.assertEqual(self.db.session.get(AIReviewJob, job_id).status,
                         AIReviewJob.STATUS_RUNNING)

        with patch('services.ai_review_service.threading.Thread'):
            trigger_ai_review(self.app, f.id, 'false_p', 'a@t.com', 'A',
                              'note', decision_ref='fp:1')

        job = self.db.session.get(AIReviewJob, job_id)
        newest_review = (self.db.session.query(AIReview)
                         .filter_by(finding_id=f.id)
                         .order_by(AIReview.id.desc()).first())
        self.assertEqual(job.status, AIReviewJob.STATUS_RUNNING)
        self.assertEqual(job.lease_owner, owner, "the worker keeps its lease")
        self.assertEqual(job.review_id, newest_review.id)

    # =====================================================================
    # 6. The decision's own context survives a replay
    # =====================================================================

    def test_the_analyst_note_and_exemption_are_stored_with_the_job(self):
        from services.ai_review_service import trigger_ai_review
        from models.dashboard import AIReviewJob
        f = self._finding()

        with patch('services.ai_review_service.threading.Thread'):
            trigger_ai_review(self.app, f.id, 'risk_accepted', 'sec@t.com', 'Sec',
                              'accepted for Q3, compensating control in place',
                              is_sec_admin=True, decision_ref='ra_revision:7')

        job = self.db.session.query(AIReviewJob).filter_by(finding_id=f.id).first()
        self.assertIsNotNone(job)
        self.assertIn('compensating control', job.user_note)
        self.assertTrue(job.is_sec_admin)
        self.assertEqual(job.decision_ref, 'ra_revision:7')

    def test_a_replay_recovers_the_note_and_exemption(self):
        """The sweep replayed with an empty note and is_sec_admin=False, which
        judged a different decision than the analyst actually made."""
        from services.ai_review_service import _decision_context, trigger_ai_review
        f = self._finding()

        with patch('services.ai_review_service.threading.Thread'):
            trigger_ai_review(self.app, f.id, 'risk_accepted', 'sec@t.com', 'Sec',
                              'accepted for Q3', is_sec_admin=True)

        note, sec_admin = _decision_context(f.id, 'risk_accepted')
        self.assertEqual(note, 'accepted for Q3')
        self.assertTrue(sec_admin)

    def test_an_unrecorded_decision_gives_no_exemption(self):
        """Fail-closed: an exemption that cannot be proven is not an exemption."""
        from services.ai_review_service import _decision_context
        f = self._finding()
        note, sec_admin = _decision_context(f.id, 'risk_accepted')
        self.assertEqual(note, '')
        self.assertFalse(sec_admin)


class Round2DurableQueueTestCase(_DurableJobsBase):
    """Review round 1, R1–R4: a table is not a queue, and a limit is not a cap."""

    # -- R2: the deployment ceiling is the deployment's, not the caller's ----

    def test_a_batch_limit_cannot_raise_the_deployment_ceiling(self):
        """Round8 repro. `cap = max_concurrent_jobs() if limit is None else limit`
        let any caller passing limit=20 run twenty concurrent model calls
        against a configured cap of one."""
        from unittest.mock import patch
        from services import ai_review_jobs
        a, b = self._finding('a'), self._finding('b')
        self._enqueue(a.id)
        self._enqueue(b.id)
        with patch.object(ai_review_jobs, 'max_concurrent_jobs', return_value=1):
            claimed = ai_review_jobs.claim_batch(self.db.session, owner='w', limit=20)
        self.assertEqual(len(claimed), 1)

    def test_a_batch_limit_still_narrows_below_the_ceiling(self):
        from unittest.mock import patch
        from services import ai_review_jobs
        a, b = self._finding('a'), self._finding('b')
        self._enqueue(a.id)
        self._enqueue(b.id)
        with patch.object(ai_review_jobs, 'max_concurrent_jobs', return_value=10):
            claimed = ai_review_jobs.claim_batch(self.db.session, owner='w', limit=1)
        self.assertEqual(len(claimed), 1)

    def test_the_ceiling_counts_work_another_worker_already_holds(self):
        from unittest.mock import patch
        from services import ai_review_jobs
        a, b = self._finding('a'), self._finding('b')
        self._enqueue(a.id)
        self._enqueue(b.id)
        with patch.object(ai_review_jobs, 'max_concurrent_jobs', return_value=1):
            first = ai_review_jobs.claim_batch(self.db.session, owner='worker-1')
            second = ai_review_jobs.claim_batch(self.db.session, owner='worker-2')
        self.assertEqual(len(first), 1)
        self.assertEqual(second, [], 'the second worker claimed past the ceiling')

    def test_claiming_one_job_respects_the_same_ceiling(self):
        from unittest.mock import patch
        from services import ai_review_jobs
        a, b = self._finding('a'), self._finding('b')
        job_a, _ = self._enqueue(a.id)
        job_b, _ = self._enqueue(b.id)
        with patch.object(ai_review_jobs, 'max_concurrent_jobs', return_value=1):
            self.assertIsNotNone(ai_review_jobs.claim_job(self.db.session, job_a.id))
            self.assertIsNone(ai_review_jobs.claim_job(self.db.session, job_b.id))

    # -- R4: the identity has to cover the evidence -------------------------

    def test_changed_fix_evidence_is_a_different_question(self):
        """Round8 repro: `mitigation` — whether a fix is known to exist — is the
        single most decision-relevant field and was not in the identity at all."""
        from types import SimpleNamespace
        from services.ai_review_jobs import evidence_fingerprint
        a = SimpleNamespace(title='CVE', component_version='1.0', mitigation='No patch')
        b = SimpleNamespace(title='CVE', component_version='1.0', mitigation='Fixed in 1.1')
        self.assertNotEqual(evidence_fingerprint(a), evidence_fingerprint(b))

    def test_a_change_past_the_old_truncation_point_changes_the_identity(self):
        """The first version hashed only the first 2000 characters of the
        description, so anything past that was invisible to the identity."""
        from types import SimpleNamespace
        from services.ai_review_jobs import evidence_fingerprint
        base = 'x' * 3000
        a = SimpleNamespace(description=base + 'ORIGINAL')
        b = SimpleNamespace(description=base + 'REWRITTEN')
        self.assertNotEqual(evidence_fingerprint(a), evidence_fingerprint(b))

    def test_a_different_scanned_commit_is_different_evidence(self):
        from types import SimpleNamespace
        from services.ai_review_jobs import evidence_fingerprint
        a = SimpleNamespace(title='t', test=SimpleNamespace(commit_hash='aaa', branch_tag='main'))
        b = SimpleNamespace(title='t', test=SimpleNamespace(commit_hash='bbb', branch_tag='main'))
        self.assertNotEqual(evidence_fingerprint(a), evidence_fingerprint(b))

    def test_identical_evidence_is_the_same_question(self):
        from types import SimpleNamespace
        from services.ai_review_jobs import evidence_fingerprint
        fields = dict(title='t', severity='High', mitigation='none', description='d')
        self.assertEqual(evidence_fingerprint(SimpleNamespace(**fields)),
                         evidence_fingerprint(SimpleNamespace(**fields)))

    def test_evidence_is_rechecked_against_the_live_finding(self):
        from services import ai_review_jobs
        finding = self._finding('drifting')
        job, _ = self._enqueue(
            finding.id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding))
        self.assertTrue(ai_review_jobs.evidence_still_current(self.db.session, job.id))

        finding.mitigation = 'A patch was released after the review was queued'
        self.db.session.commit()
        self.assertFalse(ai_review_jobs.evidence_still_current(self.db.session, job.id))

    def test_a_job_with_no_recorded_evidence_is_not_current(self):
        """Fail-closed: a job from before the identity carried evidence cannot
        assert that its evidence still holds."""
        from services import ai_review_jobs
        finding = self._finding('legacy')
        job, _ = self._enqueue(finding.id, evidence_fingerprint='')
        self.assertFalse(ai_review_jobs.evidence_still_current(self.db.session, job.id))

    def test_a_missing_job_or_finding_is_not_current(self):
        from services import ai_review_jobs
        self.assertFalse(ai_review_jobs.evidence_still_current(self.db.session, 999999))
        self.assertFalse(ai_review_jobs.evidence_still_current(self.db.session, None))

    # -- R1: enqueue and dispatch are one path ------------------------------

    def test_a_job_whose_evidence_moved_is_not_dispatched(self):
        from unittest.mock import patch
        from services import ai_review_jobs
        from services.ai_review_service import run_job
        from models.dashboard import AIReviewJob

        finding = self._finding('moved')
        job, _ = self._enqueue(
            finding.id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding))
        finding.component_version = '2.0.0'
        self.db.session.commit()

        with patch('services.ai_review_service._perform_review') as mock_review:
            outcome = run_job(self.app, job.id)

        self.assertEqual(outcome, 'superseded')
        mock_review.assert_not_called()
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).status,
                         AIReviewJob.STATUS_MANUAL_REVIEW)

    def test_a_run_job_carries_the_stored_decision_context(self):
        from unittest.mock import patch
        from services import ai_review_jobs
        from services.ai_review_service import run_job

        finding = self._finding('ctx')
        job, _ = self._enqueue(
            finding.id, user_email='analyst@t.com', user_name='Analyst',
            user_note='sanitised upstream', is_sec_admin=True, decision_ref='fp:7',
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding))

        with patch('services.ai_review_service._perform_review',
                   return_value='success') as mock_review:
            run_job(self.app, job.id)

        mock_review.assert_called_once()
        args = mock_review.call_args.args
        self.assertEqual(args[3], 'analyst@t.com')
        self.assertEqual(args[5], 'sanitised upstream')
        self.assertTrue(args[6])
        self.assertEqual(mock_review.call_args.kwargs['decision_ref'], 'fp:7')

    def test_a_finished_job_is_terminal_not_left_running(self):
        from unittest.mock import patch
        from services import ai_review_jobs
        from services.ai_review_service import run_job
        from models.dashboard import AIReviewJob

        finding = self._finding('terminal')
        job, _ = self._enqueue(
            finding.id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding))
        with patch('services.ai_review_service._perform_review', return_value='success'):
            run_job(self.app, job.id)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).status,
                         AIReviewJob.STATUS_SUCCEEDED)

    def test_a_raising_review_is_recorded_as_a_retryable_failure(self):
        from unittest.mock import patch
        from services import ai_review_jobs
        from services.ai_review_service import run_job
        from models.dashboard import AIReviewJob

        finding = self._finding('boom')
        job, _ = self._enqueue(
            finding.id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding))
        with patch('services.ai_review_service._perform_review',
                   side_effect=RuntimeError('provider exploded')):
            self.assertEqual(run_job(self.app, job.id), 'failed')
        self.db.session.expire_all()
        row = self.db.session.get(AIReviewJob, job.id)
        self.assertEqual(row.status, AIReviewJob.STATUS_FAILED)
        self.assertEqual(row.attempts, 1)
        self.assertIn('provider exploded', row.last_error)

    def test_the_worker_recovers_work_a_dead_worker_left_behind(self):
        """The point of the lease: a process that dies mid-review must not
        strand the job."""
        from datetime import datetime, timedelta, timezone
        from unittest.mock import patch
        from services import ai_review_jobs
        from services.ai_review_service import process_ai_review_jobs
        from models.dashboard import AIReviewJob

        finding = self._finding('orphan')
        job, _ = self._enqueue(
            finding.id,
            evidence_fingerprint=ai_review_jobs.evidence_fingerprint(finding))
        # A worker claimed it and never came back.
        job.status = AIReviewJob.STATUS_RUNNING
        job.lease_owner = 'dead-worker'
        job.lease_expires_at = (datetime.now(timezone.utc).replace(tzinfo=None)
                                - timedelta(minutes=30))
        self.db.session.commit()

        with patch('services.ai_review_service._perform_review', return_value='success'):
            stats = process_ai_review_jobs(self.app)

        self.assertEqual(stats['claimed'], 1)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).status,
                         AIReviewJob.STATUS_SUCCEEDED)

    def test_the_promise_and_its_durable_record_are_one_transaction(self):
        """A pending AIReview row must never exist without the job that says the
        work was promised — that gap is how a restart lost work silently."""
        from unittest.mock import patch
        from models.dashboard import AIReview, AIReviewJob
        from services.ai_review_service import trigger_ai_review

        finding = self._finding('atomic')
        self.db.session.commit()

        with patch('services.ai_review_jobs.enqueue',
                   side_effect=RuntimeError('durable write failed')), \
             patch('services.ai_review_service._dispatch_job') as mock_dispatch:
            result = trigger_ai_review(self.app, finding.id, 'false_p',
                                       'analyst@t.com', 'Analyst', 'note', False)

        self.assertIsNone(result)
        mock_dispatch.assert_not_called()
        self.db.session.expire_all()
        self.assertEqual(
            self.db.session.query(AIReview).filter_by(finding_id=finding.id).count(), 0,
            'a promise survived without the durable record behind it')
        self.assertEqual(
            self.db.session.query(AIReviewJob).filter_by(finding_id=finding.id).count(), 0)


class Round3RuntimeGuaranteesTestCase(_DurableJobsBase):
    """Review round 2, R1/R2/R4: what has to hold at the decision boundary."""

    def _job_for(self, finding, **kw):
        from services import ai_review_jobs
        kw.setdefault('evidence_fingerprint', ai_review_jobs.evidence_fingerprint(finding))
        job, _ = self._enqueue(finding.id, **kw)
        return job

    # -- R1: the job state has to match what the review actually produced ----

    def test_a_needs_review_result_lands_in_the_manual_backlog(self):
        """Round10 repro. Every non-failed, non-skipped outcome was recorded as
        succeeded, so a review that settled nothing dropped out of the
        escalation and requeue contract entirely."""
        from unittest.mock import patch
        from services.ai_review_service import run_job
        from models.dashboard import AIReviewJob

        job = self._job_for(self._finding('undecided'))
        with patch('services.ai_review_service._perform_review',
                   return_value='needs_review'):
            outcome = run_job(self.app, job.id)

        self.assertEqual(outcome, 'needs_review')
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).status,
                         AIReviewJob.STATUS_MANUAL_REVIEW)

    def test_the_pipeline_reports_needs_review_from_the_stored_verdict(self):
        """The mapping has to come from what the review PERSISTED, not from a
        stub's return value — the helper test alone proves nothing about the
        pipeline."""
        from unittest.mock import patch
        from services.ai_review_service import run_job
        from models.dashboard import AIReview, AIReviewJob

        finding = self._finding('truncated')
        review = AIReview(finding_id=finding.id, status_type='false_p',
                          user_email='analyst@t.com', user_name='Analyst',
                          verdict='pending', reasoning='pending', decision_ref='fp:1')
        self.db.session.add(review)
        self.db.session.commit()
        job = self._job_for(finding, review_id=review.id, decision_ref='fp:1')

        # A model reply that cannot be parsed into a decision. The pipeline
        # converts that to needs_review, and the job must follow it there.
        with patch('services.ai_review_service._call_llm',
                   return_value=_llm_needs_review()), \
             patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.finding_ai_scope_allows', return_value=True), \
             patch('services.ai_review_service._send_result_email', return_value=True):
            run_job(self.app, job.id)

        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReview, review.id).verdict, 'needs_review')
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).status,
                         AIReviewJob.STATUS_MANUAL_REVIEW)

    # -- R2: an immediate retry is a no-op ---------------------------------

    def test_an_interactive_claim_cannot_skip_a_backoff(self):
        """Round10 repro: claim_job checked only the status, so a job that had
        just failed and earned a retry delay was claimable again immediately."""
        from services import ai_review_jobs as jobs
        job = self._job_for(self._finding('backoff'))
        now = jobs._now()
        self.assertTrue(jobs.claim_job(self.db.session, job.id, owner='a', now=now))
        jobs.mark_failed(self.db.session, job.id, 'retry later', owner='a', now=now)
        self.assertIsNone(jobs.claim_job(self.db.session, job.id, owner='b', now=now))

    def test_the_backoff_expires_and_the_job_becomes_claimable_again(self):
        from datetime import timedelta
        from services import ai_review_jobs as jobs
        job = self._job_for(self._finding('backoff2'))
        now = jobs._now()
        jobs.claim_job(self.db.session, job.id, owner='a', now=now)
        jobs.mark_failed(self.db.session, job.id, 'retry later', owner='a', now=now)
        later = now + timedelta(seconds=max(jobs.BACKOFF_SCHEDULE) + 1)
        self.assertIsNotNone(jobs.claim_job(self.db.session, job.id, owner='b', now=later))

    def test_a_batch_claim_also_repeats_the_due_predicate(self):
        from services import ai_review_jobs as jobs
        job = self._job_for(self._finding('batchdue'))
        now = jobs._now()
        jobs.claim_job(self.db.session, job.id, owner='a', now=now)
        jobs.mark_failed(self.db.session, job.id, 'down', owner='a', now=now)
        self.assertEqual(jobs.claim_batch(self.db.session, owner='b', now=now), [])

    # -- R4: fencing at the mutation, not at the ACK ------------------------

    def test_a_worker_that_lost_its_lease_cannot_reverse_a_decision(self):
        """A lease that expired while the model was thinking used to be noticed
        only when the job was finalized — after the decision had already been
        mutated, which a rejected ACK does not undo."""
        from services.ai_review_service import _worker_still_owns_job
        from services import ai_review_jobs as jobs

        job = self._job_for(self._finding('fenced'))
        owner_a = jobs.claim_job(self.db.session, job.id, owner='worker-a')
        self.assertTrue(_worker_still_owns_job(job.id, owner_a))

        # B reclaims after A's lease expires.
        from datetime import timedelta
        later = jobs._now() + timedelta(seconds=jobs.DEFAULT_LEASE_SECONDS + 60)
        self.db.session.expire_all()
        owner_b = jobs.claim_job(self.db.session, job.id, owner='worker-b', now=later)
        self.assertIsNotNone(owner_b)

        # A wakes up with a verdict. It no longer owns the work.
        self.assertFalse(_worker_still_owns_job(job.id, owner_a))
        self.assertTrue(_worker_still_owns_job(job.id, owner_b))

    def test_a_direct_caller_outside_the_queue_is_not_fenced_out(self):
        """A review dispatched outside the queue has no lease to check; the
        decision and evidence guards still apply to it."""
        from services.ai_review_service import _worker_still_owns_job
        self.assertTrue(_worker_still_owns_job(None, None))
        self.assertTrue(_worker_still_owns_job(1, None))

    def test_a_vanished_job_is_not_owned(self):
        from services.ai_review_service import _worker_still_owns_job
        self.assertFalse(_worker_still_owns_job(999999, 'worker-a'))

    def test_a_finished_job_is_no_longer_owned(self):
        from services.ai_review_service import _worker_still_owns_job
        from services import ai_review_jobs as jobs
        job = self._job_for(self._finding('finished'))
        owner = jobs.claim_job(self.db.session, job.id, owner='worker-a')
        jobs.mark_succeeded(self.db.session, job.id, owner=owner)
        self.assertFalse(_worker_still_owns_job(job.id, owner))


def _llm_needs_review():
    """A model reply the pipeline cannot turn into a decision."""
    from services.ai_review_service import LLMReviewResult
    return LLMReviewResult(verdict='needs_review',
                           reasoning='the supplied evidence cannot settle this',
                           metadata={'parse_mode': 'strict_json', 'schema_valid': True,
                                     'assessment': 'insufficient_evidence',
                                     'evidence_quality': 'insufficient',
                                     'missing_evidence': ['reachability']})


class Round4FencingAndCapacityTestCase(_DurableJobsBase):
    """Review round 3, R1/R2/R4: an expired lease, a re-read due time, a shared lock."""

    # -- R4: verdict fencing -------------------------------------------------

    def test_an_expired_lease_is_not_authority_to_apply_a_verdict(self):
        """Round12 repro. Nobody reclaimed the job, so the owner still matched —
        but the lease had run out and the recovery path was already free to hand
        the work to somebody else."""
        from datetime import timedelta
        from services import ai_review_jobs as jobs
        from services.ai_review_service import _worker_still_owns_job

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)
        self.assertTrue(_worker_still_owns_job(job.id, owner))

        job.lease_expires_at = jobs._now() - timedelta(seconds=1)
        self.db.session.commit()
        self.assertFalse(_worker_still_owns_job(job.id, owner))

    def test_a_job_with_no_lease_at_all_is_not_owned(self):
        from services import ai_review_jobs as jobs
        from services.ai_review_service import _worker_still_owns_job

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)
        job.lease_expires_at = None
        self.db.session.commit()
        self.assertFalse(_worker_still_owns_job(job.id, owner))

    def test_holding_for_mutation_requires_a_live_lease_and_the_right_owner(self):
        from datetime import timedelta
        from services import ai_review_jobs as jobs

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)

        self.assertFalse(jobs.hold_for_mutation(self.db.session, job.id, 'a-different-worker'))
        self.assertTrue(jobs.hold_for_mutation(self.db.session, job.id, owner))
        self.db.session.commit()

        job = self.db.session.get(type(job), job.id)
        job.lease_expires_at = jobs._now() - timedelta(seconds=1)
        self.db.session.commit()
        self.assertFalse(jobs.hold_for_mutation(self.db.session, job.id, owner))

    def test_holding_for_mutation_extends_the_lease(self):
        """A slow revert must not have the lease expire underneath it."""
        from services import ai_review_jobs as jobs

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)
        job = self.db.session.get(type(job), job.id)
        before = job.lease_expires_at

        later = jobs._now() + timedelta_seconds(60)
        self.assertTrue(jobs.hold_for_mutation(self.db.session, job.id, owner, now=later))
        self.db.session.commit()
        self.db.session.refresh(job)
        self.assertGreater(job.lease_expires_at, before)

    def test_a_reclaim_between_the_check_and_the_mutation_blocks_the_reversal(self):
        """The ownership pre-check is a SELECT; the reclaim happens after it."""
        from services import ai_review_service as svc
        from services import ai_review_jobs as jobs

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)

        # The pre-check passes...
        self.assertTrue(svc._worker_still_owns_job(job.id, owner))
        # ...and the reclaim slips in before the mutation.
        self.assertIsNotNone(jobs.claim_job(
            self.db.session, job.id, owner='another-worker',
            now=jobs._now() + timedelta_seconds(jobs.DEFAULT_LEASE_SECONDS + 60)))
        # The write refuses, so no verdict is applied on a lease we lost.
        self.assertFalse(svc._hold_job_for_mutation(job.id, owner))

    def test_a_direct_caller_with_no_job_is_not_fenced_out(self):
        from services.ai_review_service import _hold_job_for_mutation
        self.assertTrue(_hold_job_for_mutation(None, None))

    # -- R1 ek: the write re-checks the due time ----------------------------

    def test_a_backoff_set_after_the_candidate_read_still_blocks_the_claim(self):
        """The candidate SELECT saw the job as due. Another worker then pushed
        it into a backoff. The claiming UPDATE used to check only the status."""
        from unittest.mock import patch
        from services import ai_review_jobs as jobs
        from models.dashboard import AIReviewJob

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        job = self.db.session.get(AIReviewJob, job.id)
        job.status = AIReviewJob.STATUS_FAILED
        job.next_attempt_at = None
        self.db.session.commit()

        now = jobs._now()
        real_claimable = jobs._claimable
        calls = []

        def defer_between_the_read_and_the_write(when):
            # Call 1 is the candidate SELECT, call 2 is the claiming UPDATE.
            # Another worker pushes the job into a backoff in between.
            calls.append(when)
            if len(calls) == 2:
                self.db.session.execute(
                    self.db.update(AIReviewJob).where(AIReviewJob.id == job.id)
                    .values(next_attempt_at=now + timedelta_seconds(600)))
                self.db.session.flush()
            return real_claimable(when)

        with patch.object(jobs, '_claimable', side_effect=defer_between_the_read_and_the_write):
            claimed = jobs.claim_batch(self.db.session, now=now)
        self.assertEqual(len(calls), 2, 'the claiming write did not re-check eligibility')
        self.assertEqual(claimed, [], 'a job in backoff was claimed anyway')

    # -- R2: deployment-wide capacity ---------------------------------------

    def test_the_capacity_gate_takes_a_shared_lock_on_postgresql(self):
        """The scalar subquery locks only its own row, so two workers claiming
        two different jobs never contend. The gate is the shared thing."""
        from unittest.mock import MagicMock, patch
        from services import ai_review_jobs as jobs

        session = MagicMock()
        session.get_bind.return_value.dialect.name = 'postgresql'
        with jobs.capacity_gate(session):
            pass
        statements = [str(call.args[0]) for call in session.execute.call_args_list]
        self.assertTrue(any('pg_advisory_xact_lock' in text for text in statements),
                        'no shared lock was taken before slot reservation')
        session.commit.assert_called_once()

    def test_the_gate_commits_so_the_reservation_is_durable_before_the_lock_drops(self):
        from unittest.mock import MagicMock
        from services import ai_review_jobs as jobs

        session = MagicMock()
        session.get_bind.return_value.dialect.name = 'postgresql'
        order = []
        session.execute.side_effect = lambda *a, **kw: order.append('execute')
        session.commit.side_effect = lambda: order.append('commit')
        with jobs.capacity_gate(session):
            session.execute('claim')
        self.assertEqual(order[-1], 'commit')

    def test_the_gate_rolls_back_and_re_raises_on_failure(self):
        from unittest.mock import MagicMock
        from services import ai_review_jobs as jobs

        session = MagicMock()
        session.get_bind.return_value.dialect.name = 'postgresql'
        with self.assertRaises(RuntimeError):
            with jobs.capacity_gate(session):
                raise RuntimeError('boom')
        session.rollback.assert_called_once()
        session.commit.assert_not_called()

    def test_a_full_deployment_claims_nothing_more(self):
        from unittest.mock import patch
        from services import ai_review_jobs as jobs

        first = self._finding('one')
        second = self._finding('two')
        self._enqueue(first.id)
        self._enqueue(second.id)
        with patch.object(jobs, 'max_concurrent_jobs', return_value=1):
            claimed_a = jobs.claim_batch(self.db.session)
            claimed_b = jobs.claim_batch(self.db.session)
        self.assertEqual(len(claimed_a), 1)
        self.assertEqual(claimed_b, [], 'the cap was exceeded by a second worker')

    def test_an_interactive_claim_respects_the_same_ceiling(self):
        from unittest.mock import patch
        from services import ai_review_jobs as jobs

        first = self._finding('one')
        second = self._finding('two')
        self._enqueue(first.id)
        job_b, _ = self._enqueue(second.id)
        with patch.object(jobs, 'max_concurrent_jobs', return_value=1):
            jobs.claim_batch(self.db.session)
            self.assertIsNone(jobs.claim_job(self.db.session, job_b.id))


def timedelta_seconds(seconds):
    from datetime import timedelta
    return timedelta(seconds=seconds)



class Round4TransactionalFencingTestCase(_DurableJobsBase):
    """Review round 4, R4: the lock has to still be held when the decision moves."""

    def _verdict(self, finding, *, job_id=None, job_owner=None, reviewed_decision=None):
        """The real public path, with only the outward-facing parts stubbed."""
        from unittest.mock import MagicMock, patch
        from services import ai_review_service as svc

        dojo = MagicMock()
        dojo.resolve_auth_user_id.return_value = 1
        with patch.object(svc, '_send_result_email'), \
             patch.object(svc, '_open_review_case'):
            return svc._handle_verdict(
                self.app, dojo, finding.id, finding, 'risk_accepted', 'flagged',
                'the acceptance does not hold', 'someone@example.com', 'Someone',
                'Product', False,
                reviewed_decision=reviewed_decision or {'ra_ids': []},
                job_id=job_id, job_owner=job_owner)

    def test_the_hold_does_not_commit_before_the_caller_mutates(self):
        """Round13 repro. COMMIT releases the row lock, so committing right after
        the ownership UPDATE left the "held" lease as nothing but a later expiry
        date — another worker was free to reclaim before the revert ran."""
        from unittest.mock import patch
        from services import ai_review_jobs as jobs
        from services.ai_review_service import _hold_job_for_mutation
        from models import db as _db

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)
        with patch.object(_db.session, 'commit', wraps=_db.session.commit) as commit:
            self.assertTrue(_hold_job_for_mutation(job.id, owner))
        self.assertEqual(commit.call_count, 0,
                         'the guard released the row lock before the mutation')
        self.db.session.commit()

    def test_the_job_and_the_finding_are_in_one_database(self):
        """The premise the previous delivery got wrong: there is no second bind,
        so the ownership assertion and the mutation really can share a
        transaction."""
        from models import db as _db
        from models.dashboard import AIReviewJob
        from models.native import NativeFinding

        self.assertEqual(self.app.config.get('SQLALCHEMY_BINDS'), {})
        self.assertIs(_db.session.get_bind(mapper=AIReviewJob),
                      _db.session.get_bind(mapper=NativeFinding))

    def test_a_reclaim_after_the_precheck_stops_the_public_verdict_path(self):
        """hold → reclaim → verdict, through _handle_verdict itself."""
        from unittest.mock import patch
        from services import ai_review_service as svc
        from services import ai_review_jobs as jobs

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)

        original = svc._worker_still_owns_job

        def reclaim_after_the_last_select(job_id, job_owner):
            passed = original(job_id, job_owner)
            jobs.claim_job(self.db.session, job_id, owner='another-worker',
                           now=jobs._now() + timedelta_seconds(jobs.DEFAULT_LEASE_SECONDS + 60))
            return passed

        with patch.object(svc, '_worker_still_owns_job',
                          side_effect=reclaim_after_the_last_select), \
             patch.object(svc, '_reviewed_decision_still_stands', return_value=True), \
             patch.object(svc, '_evidence_moved_since_review', return_value=False), \
             patch.object(svc, '_revert_reviewed_decision') as revert:
            reverted, _overridden = self._verdict(finding, job_id=job.id, job_owner=owner)
        revert.assert_not_called()
        self.assertFalse(reverted)

    def test_an_expired_lease_stops_the_public_verdict_path(self):
        from datetime import timedelta
        from unittest.mock import patch
        from services import ai_review_service as svc
        from services import ai_review_jobs as jobs
        from models.dashboard import AIReviewJob

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)
        row = self.db.session.get(AIReviewJob, job.id)
        row.lease_expires_at = jobs._now() - timedelta(seconds=1)
        self.db.session.commit()

        with patch.object(svc, '_reviewed_decision_still_stands', return_value=True), \
             patch.object(svc, '_evidence_moved_since_review', return_value=False), \
             patch.object(svc, '_revert_reviewed_decision') as revert:
            reverted, _ = self._verdict(finding, job_id=job.id, job_owner=owner)
        revert.assert_not_called()
        self.assertFalse(reverted)

    def test_a_live_lease_still_lets_the_verdict_through(self):
        """The fence must not block the worker that legitimately owns the job."""
        from unittest.mock import patch
        from services import ai_review_service as svc
        from services import ai_review_jobs as jobs

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)

        with patch.object(svc, '_reviewed_decision_still_stands', return_value=True), \
             patch.object(svc, '_evidence_moved_since_review', return_value=False), \
             patch.object(svc, '_revert_reviewed_decision', return_value=True) as revert:
            reverted, _ = self._verdict(finding, job_id=job.id, job_owner=owner)
        revert.assert_called_once()
        self.assertTrue(reverted)

    def test_a_rolled_back_mutation_takes_the_lease_extension_with_it(self):
        """The assertion and the mutation land together or not at all."""
        from unittest.mock import patch
        from services import ai_review_service as svc
        from services import ai_review_jobs as jobs
        from models import db as _db
        from models.dashboard import AIReviewJob

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        owner = jobs.claim_job(self.db.session, job.id)
        before = self.db.session.get(AIReviewJob, job.id).lease_expires_at

        def blow_up(*args, **kwargs):
            _db.session.rollback()
            raise RuntimeError('the mutation failed')

        with patch.object(svc, '_reviewed_decision_still_stands', return_value=True), \
             patch.object(svc, '_evidence_moved_since_review', return_value=False), \
             patch.object(svc, '_revert_reviewed_decision', side_effect=blow_up):
            self._verdict(finding, job_id=job.id, job_owner=owner)

        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(AIReviewJob, job.id).lease_expires_at, before,
                         'the lease was extended by a mutation that never happened')

    def test_a_failed_hold_does_not_leave_the_transaction_holding_the_row(self):
        from unittest.mock import patch
        from services import ai_review_service as svc
        from services import ai_review_jobs as jobs
        from models import db as _db

        finding = self._finding()
        job, _ = self._enqueue(finding.id)
        jobs.claim_job(self.db.session, job.id)
        with patch.object(_db.session, 'rollback', wraps=_db.session.rollback) as rollback:
            self.assertFalse(svc._hold_job_for_mutation(job.id, 'not-the-owner'))
        rollback.assert_called_once()

    def test_auto_triage_does_not_mutate_a_human_decision(self):
        """A direct advisory call without a durable claim cannot apply FP."""
        from services import ai_review_service as svc
        with patch('services.false_positive_service.mark_false_positive') as mutate:
            self.assertFalse(svc._maybe_auto_apply_false_positive(self.app, None, None, None))
        mutate.assert_not_called()


if __name__ == '__main__':
    unittest.main()
